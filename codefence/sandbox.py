"""
Permission Engine + Sandbox & Command Control.

For a local MVP this is a policy-driven command gate around subprocess
execution: explicit allow/review/block rules for commands, plus basic
environment scrubbing so an executed command doesn't inherit secrets from
the CodeFence process's own environment. It's the enforcement point for
"what can the AI do?" (distinct from "what can the AI see?", which is
confidentiality.py's job).

This is intentionally simple for the MVP. A production sandbox would add
OS-level isolation (containers/VMs, seccomp, network namespaces); the spec
explicitly says not to build a full new coding agent or heavy infra first.
The rule engine and audit hook here are what production hardening plugs
into later.
"""

from __future__ import annotations

import glob as _glob
import os
import re
import sys
import shlex
import subprocess
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from codefence.confidentiality import ConfidentialityBoundary
    from codefence.network_control import NetworkPolicy

# Commands that are always blocked outright, regardless of policy — these
# are almost never legitimate for an AI coding agent to run unsupervised.
DEFAULT_DENY_PATTERNS = [
    r"^rm\s+-rf\s+/(\s|$)",       # rm -rf /
    r"^rm\s+-rf\s+~",             # rm -rf ~
    r"\bsudo\b",
    r"\bcurl\b.*\|\s*sh\b",       # curl | sh style remote execution
    r"\bwget\b.*\|\s*sh\b",
    r":\(\)\{\s*:\|:&\s*\};:",    # fork bomb
    r"\bchmod\s+-R\s+777\b",
    r"\bdd\s+if=",
    r"\bmkfs\b",
]

# Commands allowed to run without extra confirmation — the common,
# low-risk developer-workflow commands a coding agent legitimately needs.
DEFAULT_ALLOW_PREFIXES = [
    "pytest", "python -m pytest", "python3 -m pytest",
    "git status", "git diff", "git log", "git show",
    "pip list", "pip show",
    "ls", "cat", "echo", "grep", "find .", "head", "tail", "wc",
    "black --check", "ruff check", "flake8", "mypy",
]

# Commands that read file *content* given a path argument -- these must be
# cross-checked against the Confidentiality Boundary before being allowed,
# or an agent could bypass READ-level protection entirely just by using a
# shell command instead of an explicit read operation (confirmed live:
# `check-read .env` blocked, `check-command "cat .env"` allowed, before
# this fix -- the exact same effective outcome, two inconsistent answers).
_FILE_READING_COMMANDS = {
    "cat", "head", "tail", "less", "more", "grep", "strings", "xxd", "hexdump", "od", "cut", "sed", "awk", "wc",
    # more POSIX readers/transformers that print or encode a file's content
    "nl", "tac", "rev", "sort", "uniq", "fold", "paste", "column", "diff", "cmp", "comm", "base64", "tar", "zip",
    "gzip", "bzip2", "xz", "7z", "file",
    # Windows / PowerShell (matched case-insensitively)
    "type", "get-content", "gc", "select-string", "sls", "findstr",
}
_GIT_SHOW_LIKE_SUBCOMMANDS = {
    "show", "cat-file", "log", "diff", "blame", "annotate", "grep", "stash", "format-patch", "whatchanged", "archive",
}

# Commands whose effective outcome is deleting or overwriting a file
# given as an argument -- the WRITE/DELETE analog of _FILE_READING_COMMANDS.
# Confirmed live: `check-write --delete .env` correctly BLOCKed, but
# `check-command "rm .env"` -- the identical effective outcome via shell --
# fell through to generic REVIEW, with zero cross-reference to the
# Confidentiality Boundary. mv/cp are included because each of their file
# arguments (source AND destination) gets checked independently by the
# same loop below, so copying a protected file to a new unprotected
# location, or overwriting an unprotected file's path with something
# read from a protected one, are both caught.
_FILE_WRITE_OR_DELETE_COMMANDS = {
    "rm", "unlink", "shred", "mv", "cp", "truncate", "tee", "dd", "install", "ln", "rsync", "scp",
    # Windows / PowerShell (matched case-insensitively)
    "copy", "xcopy", "robocopy", "move", "ren", "rename", "del", "erase", "rmdir", "rd", "remove-item", "ri",
    "copy-item", "cpi", "move-item", "mi", "rename-item", "rni", "set-content", "add-content", "ac", "out-file",
    "clear-content", "new-item",
}
# Commands that run ANOTHER command given in their arguments. The inner command is judged too
# (it can still BLOCK), so `bash -c 'cat .env'` / `cmd /c type .env` are not an easy way round.
_SHELL_WRAPPERS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh"}
_SHELL_COMMAND_FLAGS = {"-c", "-lc", "-ic", "/c", "/k", "-command", "-cmd"}
_PREFIX_WRAPPERS = {"sudo", "doas", "env", "nohup", "time", "exec", "command", "nice", "stdbuf", "timeout", "watch", "xargs", "setsid", "ionice"}
_MAX_NESTING = 3
MAX_COMMAND_CHARS = 20_000
MAX_COMMAND_SEGMENTS = 200

# Redirection target check is universal (not gated on command name), since
# `>`/`>>` can follow ANY command -- confirmed live: `echo hacked > .env`
# was ALLOWED purely because `echo` is an allow-listed prefix, with zero
# awareness that its redirection target is a protected file. This matters
# even though CodeFence's own sandbox execution (subprocess with a list of
# args, no shell=True) doesn't actually interpret `>` as redirection --
# `check-command` is the authority an EXTERNAL agent's own shell-based
# execution layer is expected to consult before running a command for
# real, where redirection absolutely does work.
_REDIRECT_TARGET_RE = re.compile(r'(?:>>|>)\s*([^\s|;&]+)')

# Commands capable of reaching the network directly, given a URL/host
# argument -- these must be cross-checked against NetworkPolicy before
# being allowed, for the same reason file-reading commands are
# cross-checked against the Confidentiality Boundary: `check-network`
# hard-blocks the cloud metadata endpoint and other always-blocked hosts,
# but `evaluate_command` had no awareness of NetworkPolicy at all, so
# `curl http://169.254.169.254/...` only got generic REVIEW instead of the
# BLOCK the identical destination gets via check-network.
_NETWORK_CAPABLE_COMMANDS = {"curl", "wget", "nc", "ncat", "ssh", "scp", "rsync", "ftp", "http", "httpie"}


def _looks_like_network_target(token: str) -> bool:
    if token.startswith(("-", "@", ".", "/")):
        return False
    if "://" in token:
        return True
    host_part = token.split("/")[0].split(":")[0]
    return "." in host_part


BLOCKED_NETWORK_HOSTS_ENV = "CODEFENCE_BLOCKED_HOSTS"


class Decision(str, Enum):
    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"


@dataclass
class CommandDecision:
    command: str
    decision: Decision
    reason: str


@dataclass
class SandboxResult:
    command: str
    decision: CommandDecision
    executed: bool = False
    timed_out: bool = False
    isolation: str = "none"          # "network-namespace" when the command ran without network access
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""


# ---------------------------------------------------------------------------
# Command-line analysis helpers.
#
# `evaluate_command` used to allow-list on `startswith(prefix)` of the WHOLE
# string, so `ls; rm -rf ~` and `echo hi; cat .env` were ALLOWED. A command
# line is now split into its simple commands at unquoted `; && || | &` and
# newlines, every one is judged on its own, and the verdict is the most
# restrictive. Anything this static analysis cannot see through (command or
# process substitution, variable expansion, heredocs, unbalanced quotes) can
# never be ALLOWed.
# ---------------------------------------------------------------------------

_MAX_EXPANSIONS = 256
_MAX_WALK_ENTRIES = 20000
_FIND_DANGEROUS = {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"}
_GREP_COMMANDS = {"grep", "egrep", "fgrep"}
_NO_CONTENT_GIT_FLAGS = {
    "--name-only", "--name-status", "--stat", "--numstat", "--shortstat", "--summary", "--check", "--quiet",
    "-q", "-s", "--no-patch", "--oneline", "--dirstat",
}
_GIT_PATCH_FLAGS_FOR_LOG = {"-p", "--patch", "-u", "--cc", "-c", "--full-diff"}
_SUBSTITUTION_RE = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")


def _split_command(command: str) -> tuple[list[str] | None, bool]:
    """-> (simple commands, opaque).

    `simple commands` is None when the line cannot be parsed (unbalanced
    quote). `opaque` is True when it contains something static analysis cannot
    resolve: `$(...)`/backticks, `<(...)`/`>(...)`, `${...}`, `$VAR`, heredocs.
    Operators inside quotes (or escaped) do not split.
    """
    segments: list[str] = []
    cur: list[str] = []
    quote: str | None = None
    opaque = False
    i, n = 0, len(command)

    def flush() -> None:
        text = "".join(cur).strip()
        if text:
            segments.append(text)
        cur.clear()

    while i < n:
        c = command[i]
        nxt = command[i + 1] if i + 1 < n else ""
        if quote == "'":
            cur.append(c)
            if c == "'":
                quote = None
            i += 1
            continue
        if c == "\\":
            cur.append(c)
            if nxt:
                cur.append(nxt)
            i += 2
            continue
        if quote == '"':
            cur.append(c)
            if c == '"':
                quote = None
            elif c == "`" or (c == "$" and (nxt in ("(", "{", "[") or nxt.isalnum() or nxt in "_@*?$!#-")):
                opaque = True
            i += 1
            continue
        # ---- unquoted ----
        if c in ("'", '"'):
            quote = c
            cur.append(c)
        elif c == "`" or (c == "$" and (nxt in ("(", "{", "[", "'", '"') or nxt.isalnum() or nxt in "_@*?$!#-")):
            # `$'e'nv` (ANSI-C quoting) and `$"..."` are decoded by the shell: `.$'e'nv` IS `.env`.
            opaque = True
            cur.append(c)
        elif c in "<>" and nxt == "(":
            opaque = True
            cur.append(c)
        elif c == "<" and nxt == "<":
            opaque = True                    # heredoc / here-string
            cur.append(c)
        elif c in ";\n":
            flush()
        elif c in "&|":
            if c == "&" and (nxt == ">" or (cur and cur[-1] == ">")):
                cur.append(c)                # `&>file`, `2>&1`: a redirect, not an operator
            else:
                if nxt == c:
                    i += 1                   # `&&` / `||`
                flush()
        else:
            cur.append(c)
        i += 1
    if quote is not None:
        return None, True
    flush()
    return segments, opaque


def _substitution_bodies(command: str, depth: int = 4) -> list[str]:
    """Text inside `$(...)` and backticks, innermost first, so the commands a
    substitution would run are judged too (they can still BLOCK)."""
    out: list[str] = []
    text = command
    for _ in range(depth):
        found = _SUBSTITUTION_RE.findall(text)
        if not found:
            break
        bodies = [a or b for a, b in found]
        out += [b for b in bodies if b.strip()]
        text = _SUBSTITUTION_RE.sub(lambda m: " ", text)
    return out


def _brace_expand(token: str) -> list[str] | None:
    """Bash-style `{a,b}` expansion (nested and prefixed/suffixed), or None if
    it would exceed _MAX_EXPANSIONS (treated as opaque by the caller)."""
    results = [token]
    for _ in range(12):
        nxt: list[str] = []
        changed = False
        for item in results:
            m = re.search(r"\{([^{}]*,[^{}]*)\}", item)
            if not m:
                nxt.append(item)
                continue
            changed = True
            for alt in m.group(1).split(","):
                nxt.append(item[:m.start()] + alt + item[m.end():])
            if len(nxt) > _MAX_EXPANSIONS:
                return None
        results = nxt
        if not changed:
            return results
    return None



def _command_key(token: str) -> str:
    """Lower-cased command name without directory (either separator) or Windows extension:
    `C:\\Windows\\System32\\CMD.EXE` -> `cmd`."""
    name = re.split(r"[\\/]", token)[-1].lower()
    return re.sub(r"\.(exe|com|bat|cmd|ps1)$", "", name)


def _tokenize(command: str) -> list[list[str]]:
    """Two tokenisations of one command. POSIX mode treats a backslash as an escape, so
    `type secrets\\prod.txt` becomes `secretsprod.txt` and no pattern would ever match it;
    non-POSIX mode keeps backslashes (and quotes, which are stripped). Both are scanned."""
    out: list[list[str]] = []
    try:
        out.append(shlex.split(command))
    except ValueError:
        pass
    try:
        out.append([t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'" else t for t in shlex.split(command, posix=False)])
    except ValueError:
        pass
    return [t for t in out if t]


def _wrapped_commands(tokens: list[str]) -> list[str]:
    """Every command a wrapper (`bash -c X`, `cmd /c X`, `sudo X`, `env A=b X`, `timeout 5 X`) might run.

    For a shell, the text after its command flag. For a prefix wrapper, the remaining arguments
    read from EVERY starting position: per-tool tables of "flags that take a value" are always
    wrong somewhere (`env -i` takes none, `sudo -u` takes one), and guessing wrong would skip
    the real command. If any reading of what runs is BLOCKed, the whole line is.
    """
    if not tokens:
        return []
    key, args = _command_key(tokens[0]), tokens[1:]
    if key in _SHELL_WRAPPERS:
        for i, a in enumerate(args):
            if a.lower() in _SHELL_COMMAND_FLAGS and i + 1 < len(args):
                return [" ".join(args[i + 1:])]
        return []
    if key in _PREFIX_WRAPPERS:
        return [" ".join(args[i:]) for i in range(min(len(args), 8)) if args[i:]]
    return []


def _starts_with_words(unit: str, prefix: str) -> bool:
    """Does the command begin with `prefix` as WHOLE WORDS? (`lsof` does not
    start with `ls`; `git statusx` does not start with `git status`.)"""
    try:
        tokens, ptokens = shlex.split(unit), shlex.split(prefix)
    except ValueError:
        return False
    return bool(ptokens) and tokens[: len(ptokens)] == ptokens


def _grep_is_recursive(args: list[str]) -> bool:
    for i, a in enumerate(args):
        if a in ("--recursive", "--dereference-recursive"):
            return True
        if a == "-d" and i + 1 < len(args) and args[i + 1] == "recurse":
            return True
        if a == "--directories=recurse":
            return True
        if a.startswith("-") and not a.startswith("--") and ("r" in a[1:] or "R" in a[1:]):
            return True              # clusters such as -rn, -nr, -ril
    return False


# Files whose CONTENT EXECUTES somewhere other than the agent's current edit: in CI with its secrets, at the next commit,
# at the next import, or at the next test run. An agent changing them is a high-impact change, so the spec's "human
# control for high-impact changes" applies: `check-write` answers REVIEW, not ALLOW.
# (Override with `permissions.review_write_patterns` in the policy.)
DEFAULT_REVIEW_WRITE_PATTERNS = [
    ".github/workflows/**", ".github/actions/**", ".gitlab-ci.yml", "Jenkinsfile", ".circleci/**", "azure-pipelines.yml",
    ".pre-commit-config.yaml", ".pre-commit-hooks.yaml", ".husky/**", ".githooks/**",
    ".gitattributes", ".gitmodules",
    "conftest.py", "**/conftest.py", "sitecustomize.py", "**/sitecustomize.py", "usercustomize.py",
    "setup.py", "noxfile.py", "tox.ini", "Makefile",
]


def write_scope_decision(rel_path: str, repo_root: str | None, review_patterns: list[str]) -> CommandDecision:
    """Where may an agent write? Inside the repository: yes, except execution-surface files, which need a human.
    Outside the repository (an absolute path, or a relative one that resolves out): only the system temp directory is
    fine; anything else (`/etc/cron.d/x`, another project) needs a human."""
    import tempfile

    from codefence.architecture_guard import path_matches

    target = f"write:{rel_path}"
    if repo_root is not None:
        try:
            real_root = os.path.realpath(repo_root)
            real_target = os.path.realpath(os.path.join(repo_root, rel_path))
            inside = real_target == real_root or real_target.startswith(real_root + os.sep)
            if not inside:
                tmp = os.path.realpath(tempfile.gettempdir())
                if real_target == tmp or real_target.startswith(tmp + os.sep):
                    return CommandDecision(target, Decision.ALLOW, "scratch file in the system temp directory")
                return CommandDecision(
                    target, Decision.REVIEW,
                    f"writes outside the repository ({real_target}) are not covered by this project's boundaries "
                    f"— requires human review",
                )
            rel = os.path.relpath(real_target, real_root).replace(os.sep, "/")
        except (OSError, ValueError):
            return CommandDecision(target, Decision.REVIEW, "target could not be resolved safely — requires human review")
    else:
        rel = rel_path.replace(os.sep, "/")
        while rel.startswith("./"):
            rel = rel[2:]
    for pattern in review_patterns:
        if path_matches(pattern, rel):
            return CommandDecision(
                target, Decision.REVIEW,
                f"'{rel}' executes in CI, at commit time or at the next test run (matches {pattern!r}) — "
                f"changing it requires human review",
            )
    return CommandDecision(target, Decision.ALLOW, "no confidentiality restriction on path")


@dataclass
class PermissionEngine:
    allow_prefixes: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOW_PREFIXES))
    deny_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_DENY_PATTERNS))
    protected_read_boundary: "ConfidentialityBoundary | None" = None  # optional
    repo_root: str | None = None  # when set, evaluate_file_write also checks symlink escapes
    network_policy: "NetworkPolicy | None" = None  # optional -- see _find_blocked_network_argument
    review_write_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_REVIEW_WRITE_PATTERNS))

    def evaluate_command(self, command: str, _depth: int = 0) -> CommandDecision:
        """ALLOW only if EVERY simple command in the line is allowable and
        nothing in it is opaque to static analysis; BLOCK if any part touches
        something protected; otherwise REVIEW (a human decides)."""
        stripped = command.strip()

        # Deny patterns run on the whole line and again on every simple
        # command: several are anchored (`^rm -rf /`), so a leading `ls;`
        # would otherwise move the dangerous command out of their reach.
        for pattern in self.deny_patterns:
            if re.search(pattern, stripped):
                return CommandDecision(command, Decision.BLOCK, f"matched deny pattern: {pattern}")

        # Size limits come BEFORE the splitter, which walks the string character by
        # character. The hooks sit on the agent's critical path, so over-limit input is not
        # "analysed slowly": it goes to a human.
        if len(stripped) > MAX_COMMAND_CHARS:
            return CommandDecision(
                command, Decision.REVIEW,
                f"command is too long to analyse safely ({len(stripped)} characters; limit {MAX_COMMAND_CHARS}) — requires human review",
            )
        segments, opaque = _split_command(stripped)
        if segments is not None and len(segments) > MAX_COMMAND_SEGMENTS:
            return CommandDecision(
                command, Decision.REVIEW,
                f"too many chained commands ({len(segments)}; limit {MAX_COMMAND_SEGMENTS}) to analyse safely — requires human review",
            )

        if segments is None:
            whole = self._evaluate_simple(stripped, command, _depth)
            if whole.decision == Decision.BLOCK:
                return whole
            return CommandDecision(
                command, Decision.REVIEW, "could not be parsed safely (unbalanced quote) — requires human review",
            )

        units = list(segments)
        for body in _substitution_bodies(stripped):   # what a $(...) / `...` would run is judged too
            inner, _ = _split_command(body)
            units += inner or [body]
        if not units:
            return CommandDecision(command, Decision.REVIEW, "empty command — requires human review")

        rank = {Decision.ALLOW: 0, Decision.REVIEW: 1, Decision.BLOCK: 2}
        worst: CommandDecision | None = None
        for unit in units:
            verdict = None
            for pattern in self.deny_patterns:
                if re.search(pattern, unit):
                    verdict = CommandDecision(command, Decision.BLOCK, f"matched deny pattern: {pattern}")
                    break
            if verdict is None:
                verdict = self._evaluate_simple(unit, command, _depth)
            if worst is None or rank[verdict.decision] > rank[worst.decision]:
                worst = verdict
            if worst.decision == Decision.BLOCK:
                break
        assert worst is not None

        if worst.decision == Decision.ALLOW and opaque:
            return CommandDecision(
                command, Decision.REVIEW,
                "contains a substitution, variable expansion or heredoc that cannot be checked "
                "statically — requires human review",
            )
        if worst.decision == Decision.ALLOW and len(units) > 1:
            return CommandDecision(command, Decision.ALLOW, f"every command in the chain is allowed ({len(units)} commands)")
        return worst

    def _evaluate_simple(self, unit: str, original: str, _depth: int = 0) -> CommandDecision:
        """Judge ONE simple command (no unquoted operators)."""
        if self.network_policy is not None:
            blocked_target = self._find_blocked_network_argument(unit)
            if blocked_target is not None:
                return CommandDecision(
                    original, Decision.BLOCK,
                    f"command reaches '{blocked_target}', which NetworkPolicy blocks",
                )

        if self.protected_read_boundary is not None:
            blocked_path = self._find_blocked_file_argument(unit)
            if blocked_path is not None:
                return CommandDecision(
                    original, Decision.BLOCK,
                    f"command references '{blocked_path}', which is classified SECRET/CONFIDENTIAL by policy",
                )

        # A wrapper (`bash -c`, `cmd /c`, `sudo`, `env`, ...) runs another command: judge it too.
        # It can only make the verdict WORSE (BLOCK); the wrapper itself is never on the allow-list.
        if _depth < _MAX_NESTING:
            # Extract the inner command from EVERY tokenisation: POSIX parsing eats backslashes,
            # so `bash -c cat secrets\\prod.txt` only reveals its real target in the Windows reading.
            inners = dict.fromkeys(i for t in _tokenize(unit) for i in _wrapped_commands(t) if i)
            for inner in inners:
                nested = self.evaluate_command(inner, _depth + 1)
                if nested.decision == Decision.BLOCK:
                    return CommandDecision(original, Decision.BLOCK, f"inner command: {nested.reason}")

        restriction = self._structural_restriction(unit, original)
        if restriction is not None:
            return restriction

        for prefix in self.allow_prefixes:
            if _starts_with_words(unit, prefix):
                return CommandDecision(original, Decision.ALLOW, f"matched allow-list prefix: {prefix!r}")

        return CommandDecision(
            original, Decision.REVIEW,
            "not on the allow-list and not explicitly denied — requires human review",
        )

    # ---- structural rules: things an allow-listed command can still do -------------------------

    def _structural_restriction(self, unit: str, original: str) -> CommandDecision | None:
        try:
            tokens = shlex.split(unit)
        except ValueError:
            return CommandDecision(original, Decision.REVIEW, "could not be parsed safely — requires human review")
        if not tokens:
            return None
        cmd, args = _command_key(tokens[0]), tokens[1:]

        def review(reason: str) -> CommandDecision:
            return CommandDecision(original, Decision.REVIEW, reason + " — requires human review")

        if cmd == "find" and any(a in _FIND_DANGEROUS for a in args):
            return review("`find` with -delete/-exec/-ok/-fprint can modify files or run arbitrary commands")

        reads_files = cmd in _FILE_READING_COMMANDS or cmd in _GREP_COMMANDS or cmd in _FILE_WRITE_OR_DELETE_COMMANDS
        if reads_files:
            for a in args:
                if "{" in a and "," in a and _brace_expand(a) is None:
                    return review("brace expansion too large to check")

        if cmd in _GREP_COMMANDS and _grep_is_recursive(args):
            return self._recursive_search_restriction(args, original)

        if cmd == "git":
            return self._git_restriction(args, original)

        if (cmd in _FILE_READING_COMMANDS or cmd in _GREP_COMMANDS) and self.repo_root is not None:
            root_real = os.path.realpath(self.repo_root)
            for a in args:
                if a.startswith("-") or a.startswith("@"):
                    continue
                cand = os.path.expanduser(a) if a.startswith("~") else a
                if os.path.isabs(cand):
                    real = os.path.realpath(cand)
                    if not (real == root_real or real.startswith(root_real + os.sep)):
                        return review(f"reads '{a}', a path outside the repository")
        return None

    def _recursive_search_restriction(self, args: list[str], original: str) -> CommandDecision | None:
        """`grep -r` names a DIRECTORY, not the protected files inside it, so
        the per-argument scan cannot see what it will read."""
        if self.repo_root is None or self.protected_read_boundary is None:
            return None
        root_real = os.path.realpath(self.repo_root)
        positionals = [a for a in args if not a.startswith("-")]
        explicit_pattern = any(a in ("-e", "-f") or a.startswith(("--regexp", "--file")) for a in args)
        targets = positionals if explicit_pattern else positionals[1:]
        dirs: list[str] = []
        if not targets:
            dirs = [root_real]                       # `grep -r pat` searches the current directory
        for t in targets:
            path = os.path.expanduser(t) if t.startswith("~") else t
            path = path if os.path.isabs(path) else os.path.join(self.repo_root, path)
            if os.path.isdir(path):
                dirs.append(os.path.realpath(path))
        follow = any(a in ("-R", "--dereference-recursive") or (a.startswith("-") and not a.startswith("--") and "R" in a[1:])
                     for a in args)
        count = 0
        for d in dirs:
            if not (d == root_real or d.startswith(root_real + os.sep)):
                return CommandDecision(original, Decision.REVIEW,
                                       "recursive search outside the repository — requires human review")
            for dp, dn, fn in os.walk(d, followlinks=follow):
                # CodeFence's own state and git internals are not searched for
                # protected content (otherwise `grep -r x .` would be blocked in
                # every initialised repo).
                dn[:] = [x for x in dn if x not in (".git", ".codefence")]
                rel_dir = os.path.relpath(dp, root_real).replace(os.sep, "/")
                if rel_dir != "." and not self.protected_read_boundary.classify_on_disk(self.repo_root, rel_dir).allowed:
                    return CommandDecision(original, Decision.BLOCK,
                                           f"recursive search would read protected directory '{rel_dir}'")
                for f in fn:
                    count += 1
                    if count > _MAX_WALK_ENTRIES:
                        return CommandDecision(original, Decision.REVIEW,
                                               "recursive search covers too many files to check — requires human review")
                    rel = (f if rel_dir == "." else f"{rel_dir}/{f}")
                    if not self.protected_read_boundary.classify_on_disk(self.repo_root, rel).allowed:
                        return CommandDecision(original, Decision.BLOCK,
                                               f"recursive search would read protected file '{rel}'")
        return None

    def _git_restriction(self, args: list[str], original: str) -> CommandDecision | None:
        """`git diff/show/log -p` print file CONTENT without naming a path, so
        they can reveal a protected file that is (or ever was) tracked."""
        def review(reason: str) -> CommandDecision:
            return CommandDecision(original, Decision.REVIEW, reason + " — requires human review")

        if not args:
            return None
        if args[0].startswith("-"):
            return review("git global options (-C, -c, --git-dir, ...) are not analysed")
        sub, rest = args[0], args[1:]
        if any(a == "--output" or a.startswith("--output=") for a in rest):
            return review("git writing its output to a file")
        if sub not in ("diff", "show", "log"):
            return None
        if "--" in rest or any(":" in a and not a.startswith("-") for a in rest):
            return None          # explicit paths: the argument scan has already classified each of them
        if sub == "log":
            if any(a in _GIT_PATCH_FLAGS_FOR_LOG for a in rest):
                return review("`git log` with a patch can print protected files from history")
            return None
        if any(a in _NO_CONTENT_GIT_FLAGS for a in rest):
            return None
        if sub == "show":
            return review("`git show` can print the patch of a protected file")
        if self._tracked_protected_files():
            return review("`git diff` can print changes to a tracked protected file")
        return None

    def _tracked_protected_files(self) -> bool:
        if self.repo_root is None or self.protected_read_boundary is None:
            return False
        cached = getattr(self, "_tracked_protected_cache", None)
        if cached is None:
            try:
                raw_listing = subprocess.run(["git", "-C", self.repo_root, "ls-files", "-z"],
                                             capture_output=True, check=False).stdout
                out = os.fsdecode(raw_listing)
            except OSError:
                out = ""
            cached = any(
                not self.protected_read_boundary.classify_on_disk(self.repo_root, path).allowed
                for path in out.split("\0") if path and not path.startswith(".codefence")
            )
            self._tracked_protected_cache = cached
        return cached

    def _expansions(self, token: str) -> list[str]:
        """What the SHELL would turn this argument into: brace expansion, then
        globbing against the real filesystem, so `cat .e*` is judged by the
        file it actually names. The literal token is always included too."""
        if self.repo_root is None or not re.search(r"[*?\[{]", token):
            return [token]
        braced = _brace_expand(token)
        if braced is None:
            return [token]
        out: list[str] = []
        root_real = os.path.realpath(self.repo_root)
        for b in braced:
            out.append(b)
            if re.search(r"[*?\[]", b):
                base = os.path.expanduser(b)
                pattern = base if os.path.isabs(base) else os.path.join(self.repo_root, base)
                for m in sorted(_glob.glob(pattern, recursive=True))[:_MAX_EXPANSIONS]:
                    real = os.path.realpath(m)
                    inside = real == root_real or real.startswith(root_real + os.sep)
                    out.append((os.path.relpath(m, self.repo_root) if inside else m).replace(os.sep, "/"))
        return out

    def _find_blocked_network_argument(self, command: str) -> str | None:
        """Scan a network-capable command's arguments for a destination
        NetworkPolicy would BLOCK (always-blocked patterns like the cloud
        metadata endpoint, or an explicit policy blocklist entry).

        Same heuristic caveats as _find_blocked_file_argument: shlex
        tokenization, a recognized command-name set, and only tokens that
        look URL/host-shaped. A REVIEW-level result from
        evaluate_network_request does NOT short-circuit the command here
        (an unrecognized host still just falls through to this command's
        normal allow/review logic) -- only an outright BLOCK does.
        """
        from codefence.network_control import evaluate_network_request  # lazy: avoids a circular import

        try:
            tokens = shlex.split(command)
        except ValueError:
            return None
        if not tokens:
            return None

        cmd_name = os.path.basename(tokens[0])
        if cmd_name not in _NETWORK_CAPABLE_COMMANDS:
            return None

        for token in tokens[1:]:
            if not _looks_like_network_target(token):
                continue
            decision = evaluate_network_request(token, self.network_policy)
            if decision.decision == Decision.BLOCK:
                return token
        return None

    def _find_blocked_file_argument(self, command: str) -> str | None:
        """Scan a command's arguments for a path the Confidentiality
        Boundary would block. Covers three overlapping cases, confirmed
        live as three separate gaps before being unified here:
          1. A defined set of file-content-reading commands (cat, grep,
             git show, ...) -- `cat .env` vs. the equivalent `check-read`.
          2. Any command's `@file` argument (curl/httpie's file-upload
             convention) -- `curl ... -d @.env`.
          3. Any command's `>`/`>>` redirection target, and a defined set
             of file-write/delete commands (rm, mv, cp, ...) -- `echo
             hacked > .env` and `rm .env` vs. the equivalent `check-write`.

        Same heuristic caveats throughout this module: shlex tokenization
        plus regex for redirection, recognized command-name sets, only
        tokens/targets that look like plain paths. It will NOT catch
        every possible bypass -- see the module's KNOWN_LIMITATION-style
        tests for what still gets through.
        """
        token_lists = _tokenize(command)
        if not token_lists:
            return None
        for tokens in token_lists:
            blocked = self._find_blocked_in_tokens(command, tokens)
            if blocked is not None:
                return blocked
        return None

    def _find_blocked_in_tokens(self, command: str, tokens: list[str]) -> str | None:
        cmd_name = _command_key(tokens[0])
        args = tokens[1:]

        # Universal check, any command: an `@file` argument (curl/httpie's
        # "read this file and send its contents" convention) is checked
        # regardless of whether the command itself is a recognized
        # file-reading command.
        for token in tokens:
            if token.startswith("@") and len(token) > 1:
                candidate = token[1:]
                decision = self._classify_command_argument(candidate)
                if not decision.allowed:
                    return candidate

        # Universal check, any command: a `>`/`>>` redirection target is
        # checked regardless of command name -- `echo x > .env` must be
        # caught even though `echo` is otherwise an allow-listed prefix.
        for match in _REDIRECT_TARGET_RE.finditer(command):
            candidate = match.group(1).strip("\"'")
            decision = self._classify_command_argument(candidate)
            if not decision.allowed:
                return candidate

        if cmd_name == "git" and len(args) >= 1 and args[0] in _GIT_SHOW_LIKE_SUBCOMMANDS:
            args = args[1:]
        elif cmd_name in _FILE_WRITE_OR_DELETE_COMMANDS:
            pass  # fall through to the generic argument scan below
        elif cmd_name not in _FILE_READING_COMMANDS:
            return None

        for token in args:
            if token.startswith("-") or token.startswith("@"):
                continue
            for expanded in self._expansions(token):
                candidate = expanded.split(":", 1)[-1]  # handle `git show HEAD:.env`-style refs
                decision = self._classify_command_argument(candidate)
                if not decision.allowed:
                    return candidate
                # `dd if=.env`, `--file=secrets/x`: the path is the value after `=`
                if "=" in expanded:
                    value = expanded.split("=", 1)[1]
                    if value and not self._classify_command_argument(value).allowed:
                        return value
                # the unsplit spelling too: `C:\\repo\\.env`, `.env::$DATA` contain ':'
                if not self._classify_command_argument(expanded).allowed:
                    return expanded
        return None

    def _classify_command_argument(self, candidate: str):
        boundary = self.protected_read_boundary
        if boundary is None:
            # Callers only reach here after checking for a boundary. If one ever does not, fail loudly and closed (an
            # internal error, exit 4) rather than with an opaque AttributeError inside a security check.
            raise RuntimeError("_classify_command_argument needs a protected_read_boundary")
        if self.repo_root is not None and hasattr(boundary, "classify_on_disk"):
            return boundary.classify_on_disk(self.repo_root, candidate)
        return boundary.classify_path(candidate)

    def evaluate_file_write(self, rel_path: str) -> CommandDecision:
        if self.protected_read_boundary is None:
            return write_scope_decision(rel_path, self.repo_root, self.review_write_patterns)
        # classify_on_disk (not is_blocked) when a repo_root is available,
        # so a symlink resolving outside the repo is caught even when its
        # own name/pattern looks fine -- see confidentiality.py's
        # resolves_within_repo for the concrete exploit this closes.
        if self.repo_root is not None:
            decision = self.protected_read_boundary.classify_on_disk(self.repo_root, rel_path)
        else:
            decision = self.protected_read_boundary.classify_path(rel_path)
        if not decision.allowed:
            return CommandDecision(
                f"write:{rel_path}", Decision.BLOCK,
                f"target path is classified {decision.classification.value} by policy",
            )
        return write_scope_decision(rel_path, self.repo_root, self.review_write_patterns)


# Whole-word tokens (split on `_`) that mark an environment variable as a
# credential. Token-based rather than substring so GIT_AUTHOR_NAME (AUTHOR),
# KEYBOARD_LAYOUT and MONKEY_PATCH survive, while SSH_AUTH_SOCK, NPM_TOKEN,
# MY_COMPANY_API_KEY and GOOGLE_APPLICATION_CREDENTIALS do not.
_SECRET_ENV_TOKENS = frozenset({
    "SECRET", "SECRETS", "TOKEN", "TOKENS", "PASSWORD", "PASSWD", "PASSPHRASE", "CREDENTIAL", "CREDENTIALS",
    "AUTH", "APIKEY", "DSN", "COOKIE", "KEY", "PRIVATE",
})
_URL_WITH_PASSWORD_RE = re.compile(r"://[^/\s:@]*:[^/\s@]+@")


def _env_var_is_secret(name: str, value: str) -> bool:
    if set(re.split(r"[^A-Z0-9]+", name.upper())) & _SECRET_ENV_TOKENS:
        return True
    # An innocent NAME can still hold a credential: judge the VALUE too.
    if _URL_WITH_PASSWORD_RE.search(value):
        return True
    from codefence.confidentiality import ConfidentialityBoundary

    return ConfidentialityBoundary(block_patterns=[]).redact_content(value)[1] > 0


def _scrubbed_env(extra_block_vars: list[str] | None = None) -> dict[str, str]:
    """Build a subprocess environment with secrets stripped out.

    This is what agent-written code (including the repository's own tests,
    which the Test Engine runs) inherits. It removes any variable whose NAME
    contains a credential word (TOKEN, SECRET, PASSWORD, KEY, AUTH, DSN, ...),
    any whose VALUE looks like a credential (cloud keys, API tokens, URLs with
    an embedded password), and anything named in `extra_block_vars`. It is a
    filter on the environment, not isolation: the process still runs as you.
    """
    block_names = set(extra_block_vars or [])
    return {
        k: v for k, v in os.environ.items()
        if k not in block_names and not _env_var_is_secret(k, v)
    }


_NETNS_AVAILABLE: bool | None = None


def network_isolation_available() -> bool:
    """Can a command be run in a fresh network namespace here? (Linux, `unshare`, unprivileged user namespaces.)
    Probed once by actually doing it, not by guessing from the platform."""
    global _NETNS_AVAILABLE
    if _NETNS_AVAILABLE is None:
        import shutil

        ok = False
        if sys.platform.startswith("linux") and shutil.which("unshare"):
            try:
                from codefence.procutil import run_bounded

                probe = run_bounded(["unshare", "--user", "--map-root-user", "--net", sys.executable, "-c",
                                     "import sys; sys.exit(0)"], cwd="/", timeout=10, env=_scrubbed_env())
                ok = (not probe.timed_out) and probe.returncode == 0
            except OSError:
                ok = False
        _NETNS_AVAILABLE = ok
    return _NETNS_AVAILABLE


def run_in_sandbox(
    command: str,
    cwd: str,
    engine: PermissionEngine,
    timeout: float = 60,
    force: bool = False,
    isolate_network: bool = False,
) -> SandboxResult:
    """Evaluate a command against the Permission Engine, then execute it
    only if ALLOWed (or `force=True`, used by trusted internal callers like
    the Test Engine that already know the exact command they're invoking)."""
    decision = engine.evaluate_command(command)
    result = SandboxResult(command=command, decision=decision)

    if decision.decision == Decision.BLOCK:
        return result
    if decision.decision == Decision.REVIEW and not force:
        return result

    from codefence.procutil import run_bounded

    argv = shlex.split(command)
    # The trusted test engine checks this exact command against policy. Windows
    # venvs provide python.exe, while python3 may be a Store launcher alias.
    if os.name == "nt" and force and argv == ["python3", "-m", "pytest", "-q"]:
        argv[0] = sys.executable
    if isolate_network and network_isolation_available():
        argv = ["unshare", "--user", "--map-root-user", "--net", sys.executable, "-m", "codefence._isolated_exec", "--", *argv]
        result.isolation = "network-namespace"
    try:
        proc = run_bounded(argv, cwd=cwd, timeout=timeout, env=_scrubbed_env())
        result.executed = True
        result.returncode = proc.returncode if not proc.timed_out else -1
        result.timed_out = proc.timed_out
        result.stdout = proc.stdout
        result.stderr = proc.stderr
        if proc.timed_out:
            result.stderr = (result.stderr + f"\nCommand timed out after {timeout}s").strip()
    except OSError as exc:
        result.executed = False
        result.stderr = str(exc)

    return result
