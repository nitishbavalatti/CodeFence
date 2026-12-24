"""
Git Integration.

Turns the current working-tree changes (staged + unstaged + untracked) into
a structured Diff the rest of CodeFence's engines can reason about: which
files were added/modified/deleted, how many lines were added/removed per
file, and the raw unified diff text (for the LLM reviewer).

Uses the system `git` binary via subprocess rather than a library, to avoid
an extra dependency and match how a developer's own repo already works.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field


@dataclass
class FileChange:
    path: str
    change_type: str  # "added" | "modified" | "deleted" | "renamed" | "untracked"
    added_lines: int = 0
    removed_lines: int = 0
    old_path: str | None = None  # set for renames


@dataclass
class Diff:
    base_ref: str
    files: list[FileChange] = field(default_factory=list)
    raw_patch: str = ""
    patch_truncated: bool = False  # the tracked patch exceeded MAX_PATCH_BYTES and was cut off

    @property
    def total_added_lines(self) -> int:
        return sum(f.added_lines for f in self.files)

    @property
    def total_removed_lines(self) -> int:
        return sum(f.removed_lines for f in self.files)

    @property
    def new_files(self) -> list[str]:
        return [f.path for f in self.files if f.change_type in ("added", "untracked")]

    @property
    def modified_files(self) -> list[str]:
        return [f.path for f in self.files if f.change_type == "modified"]

    @property
    def changed_paths(self) -> list[str]:
        return [f.path for f in self.files]


def _run_git(repo_root: str, args: list[str], fs: bool = False) -> str:
    """`fs=True` for output that is a list of PATHS (`-z`): those are decoded with the filesystem
    encoding (`os.fsdecode`) so each name round-trips to the real file even when Python's
    filesystem encoding is not UTF-8 (LANG=C, legacy Windows). Patch text stays UTF-8."""
    # core.quotepath=false: never let git octal-escape non-ASCII bytes in
    # human-readable output (e.g. the patch text sent to the reviewer).
    # Read BYTES and decode ourselves. `text=True` would (a) apply universal-newline
    # translation, silently rewriting a `\r` inside a `-z` file name into `\n` -- the
    # path then names no real file and the file is never scanned -- and (b) decode
    # strictly, so a name that is not valid UTF-8 would crash the whole scan.
    # `surrogateescape` keeps every byte, so the str round-trips to the real file
    # name when it is passed back to open() or to git.
    result = _run(
        ["git", "-c", "core.quotepath=false", "-C", repo_root, *args],
        capture_output=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {result.stderr.decode('utf-8', 'replace').strip()}")
    return os.fsdecode(result.stdout) if fs else result.stdout.decode("utf-8", errors="surrogateescape")


def _status_change_type(xy: str) -> str:
    xy = xy.strip()
    if xy.startswith("A"):
        return "added"
    if xy.startswith("D"):
        return "deleted"
    if xy.startswith("R"):
        return "renamed"
    if xy == "??":
        return "untracked"
    return "modified"


_ALWAYS_EXCLUDE_PREFIXES = (".codefence/",)
_ALWAYS_EXCLUDE_DIR_NAMES = {
    "__pycache__", ".pytest_cache", ".mypy_cache", "node_modules",
    ".venv", "venv", ".tox", ".git",
}
_ALWAYS_EXCLUDE_SUFFIXES = (".pyc", ".pyo", ".DS_Store")


def _is_codefence_internal(path: str) -> bool:
    """Filters out things that are never part of "the agent's proposed
    change" even though they can appear as untracked files in the working
    tree: CodeFence's own bookkeeping (.codefence/), and build/test
    artifacts like __pycache__ that get created as a side effect of running
    the Test Engine itself. Counting these as "new files" would be noise at
    best and, for __pycache__, an artifact of CodeFence's own prior scan."""
    if any(path.startswith(prefix) for prefix in _ALWAYS_EXCLUDE_PREFIXES):
        return True
    if any(part in _ALWAYS_EXCLUDE_DIR_NAMES for part in path.split("/")):
        return True
    if path.endswith(_ALWAYS_EXCLUDE_SUFFIXES):
        return True
    return False


_EMPTY_TREE_CACHE: dict[str, str] = {}


MAX_PATCH_BYTES = 50_000_000


def _git_timeout() -> float:
    """Wall-clock bound for any single git call. A wedged git (dead network filesystem, stuck lock helper) used to hang the whole scan."""
    try:
        v = float(os.environ.get("CODEFENCE_GIT_TIMEOUT", "120"))
        return v if v > 0 else 120.0
    except ValueError:
        return 120.0


def _kill_proc_group(proc) -> None:
    from codefence.procutil import _kill_group

    _kill_group(proc)


def _run(argv, **kw):
    """subprocess.run for git with a timeout; a timeout is an error (never an empty/clean result)."""
    from codefence.procutil import run_group

    kw.pop("capture_output", None)
    kw.pop("check", None)
    try:
        return run_group(argv, timeout=_git_timeout(), **kw)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"git {' '.join(str(a) for a in argv[1:])[:120]} timed out after {_git_timeout():g}s (CODEFENCE_GIT_TIMEOUT)") from None


def _run_git_capped(repo_root: str, args: list[str], max_bytes: int | None = None) -> tuple[str, bool]:
    """Like _run_git, but never holds more than `max_bytes` of output in memory:
    a modified 1 GB tracked file would otherwise make `git diff` produce a 1 GB
    string. Returns (text, truncated)."""
    import tempfile

    limit = MAX_PATCH_BYTES if max_bytes is None else max_bytes
    with tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(
            ["git", "-c", "core.quotepath=false", "-C", repo_root, *args], stdout=subprocess.PIPE, stderr=err,
            start_new_session=(os.name == "posix"),
        )
        chunks: list[bytes] = []
        total = 0
        truncated = False
        assert proc.stdout is not None
        import threading

        timed_out = threading.Event()

        def stop_git() -> None:
            timed_out.set()
            _kill_proc_group(proc)

        timer = threading.Timer(_git_timeout(), stop_git)
        timer.daemon = True
        timer.start()
        while True:
            chunk = proc.stdout.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                truncated = True
                proc.kill()
                break
            chunks.append(chunk)
        timer.cancel()
        proc.stdout.close()
        proc.wait()
        if timed_out.is_set():
            raise RuntimeError(f"git {' '.join(args)[:120]} timed out after {_git_timeout():g}s (CODEFENCE_GIT_TIMEOUT)")
        if not truncated and proc.returncode != 0:
            err.seek(0)
            raise RuntimeError(f"git {' '.join(args)} failed: {err.read().decode('utf-8', 'replace').strip()}")
    return b"".join(chunks).decode("utf-8", errors="surrogateescape"), truncated


def ref_exists(repo_root: str, ref: str) -> bool:
    """True if `ref` resolves to a commit in this repository."""
    result = _run(
        ["git", "-C", repo_root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
        capture_output=True, check=False,
    )
    return result.returncode == 0


def has_commits(repo_root: str) -> bool:
    return ref_exists(repo_root, "HEAD")


def _empty_tree(repo_root: str) -> str:
    """Hash of git's empty tree: what a repository with no commits yet is
    effectively diffed against."""
    result = _run(
        ["git", "-C", repo_root, "hash-object", "-t", "tree", "--stdin"],
        input=b"", capture_output=True, check=False,
    )
    return result.stdout.decode("ascii", "replace").strip() or "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


def _z_tokens(output: str) -> list[str]:
    """Split NUL-terminated git output (`-z`). With -z git never quotes or
    escapes paths, so non-ASCII names, tabs, quotes and backslashes arrive
    verbatim -- the only reliable way to get real paths out of git."""
    return output.split("\0")


def _parse_numstat_z(output: str) -> list[tuple[str, str, str, str | None]]:
    """-> [(added, removed, path, old_path_if_rename)]"""
    tokens = _z_tokens(output)
    out: list[tuple[str, str, str, str | None]] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if not tok:
            i += 1
            continue
        parts = tok.split("\t", 2)
        if len(parts) != 3:
            i += 1
            continue
        added, removed, path = parts
        if path == "":                       # rename/copy: "a\tr\t\0old\0new\0"
            if i + 2 < len(tokens):
                out.append((added, removed, tokens[i + 2], tokens[i + 1]))
            i += 3
        else:
            out.append((added, removed, path, None))
            i += 1
    return out


def _parse_name_status_z(output: str) -> dict[str, tuple[str, str | None]]:
    """-> {path: (change_type, old_path_if_rename)}"""
    tokens = _z_tokens(output)
    out: dict[str, tuple[str, str | None]] = {}
    i = 0
    while i < len(tokens):
        code = tokens[i]
        if not code:
            i += 1
            continue
        if code[0] in "RC" and i + 2 < len(tokens):
            out[tokens[i + 2]] = (_status_change_type(code), tokens[i + 1])
            i += 3
        elif i + 1 < len(tokens):
            out[tokens[i + 1]] = (_status_change_type(code), None)
            i += 2
        else:
            i += 1
    return out


def get_diff(repo_root: str, base_ref: str = "HEAD") -> Diff:
    """Compute the diff between `base_ref` and the current working tree,
    including untracked files (so a brand-new file the agent just wrote is
    visible even before `git add`).

    All git output is read with `-z` so file names are never quoted or
    escaped. Without that, git prints a non-ASCII name like `café.py` as the
    literal string `"caf\\303\\251.py"`, which does not exist on disk -- every
    engine would then silently skip the file, and a secret committed in it
    would sail through the scan.
    """
    diff = Diff(base_ref=base_ref)

    # A repository with no commits has no HEAD to diff against; compare to
    # the empty tree so staged-but-uncommitted files are still seen.
    effective_base = base_ref
    if base_ref == "HEAD" and not has_commits(repo_root):
        effective_base = _empty_tree(repo_root)

    exclude_pathspec = ["--", ".", ":!.codefence"]

    # Numstat gives us clean added/removed counts per path for tracked changes.
    try:
        numstat_out = _run_git(repo_root, ["diff", "--numstat", "-z", effective_base, *exclude_pathspec], fs=True)
    except RuntimeError:
        numstat_out = ""

    tracked_paths: set[str] = set()
    for added_s, removed_s, path, old_path in _parse_numstat_z(numstat_out):
        if _is_codefence_internal(path):
            continue
        added = 0 if added_s == "-" else int(added_s)
        removed = 0 if removed_s == "-" else int(removed_s)
        tracked_paths.add(path)
        diff.files.append(
            FileChange(path=path, change_type="modified", added_lines=added, removed_lines=removed, old_path=old_path)
        )

    # name-status tells us added/deleted/renamed vs modified for tracked diffs.
    try:
        name_status_out = _run_git(repo_root, ["diff", "--name-status", "-z", effective_base, *exclude_pathspec], fs=True)
    except RuntimeError:
        name_status_out = ""

    status_by_path = _parse_name_status_z(name_status_out)
    for fc in diff.files:
        if fc.path in status_by_path:
            fc.change_type, old = status_by_path[fc.path]
            if old and not fc.old_path:
                fc.old_path = old

    # Untracked files: brand-new files the agent created that aren't staged yet.
    try:
        untracked_out = _run_git(repo_root, ["ls-files", "--others", "--exclude-standard", "-z"], fs=True)
    except RuntimeError:
        untracked_out = ""

    for path in _z_tokens(untracked_out):
        if not path or path in tracked_paths or _is_codefence_internal(path):
            continue
        from codefence import safeio

        # Count lines only of a regular, size-capped file: this must not block on a
        # FIFO, spin on /dev/zero, or load a huge file.
        text, _problem = safeio.read_text(os.path.join(repo_root, path))
        added = len(text.splitlines()) if text is not None else 0
        diff.files.append(FileChange(path=path, change_type="untracked", added_lines=added))

    try:
        diff.raw_patch, diff.patch_truncated = _run_git_capped(repo_root, ["diff", effective_base, *exclude_pathspec])
    except RuntimeError:
        diff.raw_patch = ""

    return diff


def is_git_repo(repo_root: str) -> bool:
    result = _run(
        ["git", "-C", repo_root, "rev-parse", "--is-inside-work-tree"],
        capture_output=True, check=False,
    )
    return result.returncode == 0 and result.stdout.strip() == b"true"


def show_file_at_ref(repo_root: str, ref: str, path: str) -> str | None:
    """Contents of `path` as committed at `ref`, or None if it does not exist
    there (or the ref is invalid). Used to read policy that has been through
    review (the base) rather than the working tree an agent may have edited."""
    result = _run(
        ["git", "-C", repo_root, "show", f"{ref}:{path}"],
        capture_output=True, check=False,
    )
    from codefence.yamlutil import decode_config_bytes

    return decode_config_bytes(result.stdout) if result.returncode == 0 else None


_NEW_FILE_MAX_LINES = 200


def _synthetic_new_file_patch(repo_root: str, path: str) -> str:
    """A diff-shaped view of an untracked file (git's own `diff` omits them),
    capped so one huge generated file can't swamp the review."""
    from codefence import safeio

    result = safeio.read_regular_file(os.path.join(repo_root, path))
    if result.data is None:
        return f"diff --git a/{path} b/{path}\nnew file (not shown: {result.problem})\n"
    raw = result.data
    if b"\0" in raw[:8192]:
        return f"diff --git a/{path} b/{path}\nnew file (binary content omitted)\n"
    lines = raw.decode("utf-8", errors="ignore").splitlines()
    shown = lines[:_NEW_FILE_MAX_LINES]
    body = "".join(f"+{ln}\n" for ln in shown)
    more = len(lines) - len(shown)
    tail = f"+... (truncated: {more} more line(s) not shown)\n" if more > 0 else ""
    return (f"diff --git a/{path} b/{path}\nnew file\n--- /dev/null\n+++ b/{path}\n"
            f"@@ -0,0 +1,{len(shown)} @@\n{body}{tail}")


def build_llm_safe_patch(repo_root: str, base_ref: str, diff: Diff, boundary) -> tuple[str, list[str]]:
    """The patch text that may be sent to an external reviewer.

    `Diff.raw_patch` is the unfiltered `git diff`: it contains the content of
    any protected file that changed (`.env`, `secrets/*`). Sending it would put
    exactly the material CodeFence exists to keep out of model context into
    the model's context. So this builds the patch per file instead:

      * a file the Confidentiality Boundary blocks -- judged by its resolved
        on-disk location, and for renames BOTH the old and new path -- is
        withheld entirely and listed by name only;
      * everything that remains goes through secret redaction (including
        whole PEM key blocks), tracked changes and untracked new files alike.

    Returns (patch_text, withheld_paths).
    """
    effective_base = base_ref
    if base_ref == "HEAD" and not has_commits(repo_root):
        effective_base = _empty_tree(repo_root)

    def allowed(path: str | None) -> bool:
        return path is None or boundary.classify_on_disk(repo_root, path).allowed

    sections: list[str] = []
    withheld: list[str] = []
    for fc in diff.files:
        if not (allowed(fc.path) and allowed(fc.old_path)):
            withheld.append(fc.path)
            continue
        if fc.change_type == "untracked":
            sections.append(_synthetic_new_file_patch(repo_root, fc.path))
            continue
        pathspecs = [p for p in (fc.old_path, fc.path) if p]
        try:
            sections.append(_run_git(repo_root, ["--literal-pathspecs", "diff", "-M", effective_base, "--", *pathspecs]))
        except RuntimeError:
            continue

    text, _ = boundary.redact_content("".join(sections))
    if withheld:
        note = ("# CodeFence note: the diff for the following protected file(s) was withheld from this review "
                "and their contents were never read: " + ", ".join(sorted(withheld)) + "\n")
        text = note + text
    return text, withheld


def allowed_tracked_patch(repo_root: str, diff: Diff, boundary) -> str:
    """The patch of TRACKED changes to files the boundary allows. `Diff.raw_patch`
    also contains protected files' diffs, so anything that derives findings from
    patch text (new-dependency detection reads its `import` lines) must use this."""
    effective_base = diff.base_ref
    if diff.base_ref == "HEAD" and not has_commits(repo_root):
        effective_base = _empty_tree(repo_root)

    def allowed(path: str | None) -> bool:
        return path is None or boundary.classify_on_disk(repo_root, path).allowed

    paths: list[str] = []
    blocked_any = False
    for fc in diff.files:
        if fc.change_type == "untracked":
            continue
        if not (allowed(fc.path) and allowed(fc.old_path)):
            blocked_any = True
            continue
        paths += [p for p in (fc.old_path, fc.path) if p]
    out: list[str] = []
    try:
        for i in range(0, len(paths), 100):
            text, _ = _run_git_capped(repo_root, ["--literal-pathspecs", "diff", "-M", effective_base, "--", *paths[i:i + 100]])
            out.append(text)
    except RuntimeError:
        # Not a usable git repo (e.g. a hand-built Diff): never fall back to a patch that
        # might contain protected content.
        return "" if blocked_any else diff.raw_patch
    return "".join(out)


# ------------------------------------------------------------------ which lines did the change ADD?

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def _unquote_git_path(raw: str) -> str:
    raw = raw.strip()
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        try:
            return raw[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape").encode("latin-1").decode("utf-8")
        except (UnicodeError, ValueError):
            return raw[1:-1]
    return raw


def added_line_map(diff: Diff) -> dict[str, set[int] | None]:
    """For every changed path: the set of (new-file) line numbers the change ADDED or modified, or None when
    the whole file counts as added (a new/untracked file, or one that could not be mapped).

    Analysers use this so they report what a change INTRODUCED, not whatever already lived in a file it
    touched: changing one line of a 3,000-line module must not blame the author for its pre-existing
    complexity, its 75 `assert`s, or an old fixture. When in doubt a path maps to None (whole file): noisier,
    never blind. A pure rename maps to the empty set (nothing was added)."""
    result: dict[str, set[int] | None] = {p: None for p in diff.changed_paths}
    cur: str | None = None
    new_ln = 0
    in_hunk = False
    for line in diff.raw_patch.splitlines():
        if line.startswith("diff --git "):
            cur, in_hunk = None, False
            continue
        if line.startswith("new file mode"):
            cur = None                       # whole file is new; leave None
            continue
        if line.startswith("rename to "):
            path = _unquote_git_path(line[len("rename to "):])
            if path in result:
                result[path] = set()
            cur, in_hunk = None, False
            continue
        if line.startswith("+++ "):
            tgt = line[4:]
            if tgt.strip() == "/dev/null":
                cur = None
            else:
                if tgt.startswith('"b/'):
                    path = _unquote_git_path(tgt)[2:]
                elif tgt.startswith("b/"):
                    path = tgt[2:]
                else:
                    path = _unquote_git_path(tgt)
                cur = path if path in result else None
                if cur is not None and result[cur] is None:
                    result[cur] = set()
            in_hunk = False
            continue
        m = _HUNK_RE.match(line)
        if m and cur is not None:
            new_ln, in_hunk = int(m.group(1)), True
            continue
        if not in_hunk or cur is None:
            continue
        if line.startswith("+") and not line.startswith("+++"):
            result[cur].add(new_ln)          # type: ignore[union-attr]
            new_ln += 1
        elif line.startswith("-"):
            continue
        elif line.startswith("\\"):
            continue
        else:
            new_ln += 1
    return result


def touches(lines: set[int] | None, start: int, end: int) -> bool:
    """Does the added-line set intersect [start, end]? None (whole file added) always does."""
    return lines is None or any(start <= n <= end for n in lines)


def include_ignored(repo_root: str, diff: Diff, patterns: list[str]) -> None:
    """Explicitly scoped ignored files are new inputs. The usual boundary checks still apply."""
    from fnmatch import fnmatchcase
    data, truncated = _run_git_capped(repo_root, ["ls-files", "--others", "--ignored", "--exclude-standard", "-z"],
                                      max_bytes=4_000_000)
    if truncated:
        raise ValueError("ignored path list incomplete")
    existing = set(diff.changed_paths)
    selected = {p for p in _z_tokens(data) if p not in existing and not _is_codefence_internal(p)
                and any(fnmatchcase(p, pattern) for pattern in patterns)}
    if len(selected) > 1000:
        raise ValueError("too many ignored paths")
    diff.files.extend(FileChange(path=p, change_type="untracked") for p in sorted(selected))
