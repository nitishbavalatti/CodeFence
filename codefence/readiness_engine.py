"""
Production-readiness engine (spec §5: application security, data integrity, reliability, performance, supply
chain, testing, observability, privacy, deployment, configuration, accessibility).

What it is
----------
A set of small, EVIDENCE-DRIVEN checks over the files a change touches. Each check looks for a concrete construct
(a CORS wildcard, a database query inside a loop, a Dockerfile whose last stage never drops root, a workflow that
pastes an issue title into a shell command) and reports it as a stable rule (CF019+) with a fingerprint, severity,
confidence, evidence, impact and recommendation, like every other CodeFence finding.

How relevance is decided (spec §5 "must be determined by project context")
----------------------------------------------------------------------------------------
Applicability here comes from EVIDENCE IN THE REPOSITORY, never from a checklist:

  * a rule fires only on a construct that is present in the changed code. There is no "you should have a CDN / a
    queue / Kubernetes" rule, because nothing in a diff can show that a project needs one;
  * the few rules about something ABSENT (no rate limiting on a login route, no security headers on an app that
    renders HTML, no `USER` in a Dockerfile) first require positive evidence that the thing is relevant (the login
    route exists, the app renders HTML, the Dockerfile exists) and are non-blocking notes;
  * rules whose importance depends on scale (an unbounded `.all()`, an unindexed foreign key) default to a
    non-blocking `note`. The declared project profile can raise them later through the committed policy
    (Constitution v2); it can never silence the rules that guard against a defect rather than a scale.

Like the other engines it is scoped to what the change ADDED or modified (`added_line_map`), so editing one line
of an old file does not blame the author for the file's history; adopt on a legacy repository with a findings
baseline (`cf baseline create`).

Fail-safe (spec §2, §9)
-----------------------
A check that cannot run is never a pass. A changed Python file that does not parse, a YAML workflow that is
malformed, or a check that raises is recorded in `ReadinessReport.problems`, and the Decision Engine turns each
problem into REVISE ("did not run"). Files too large / special / unreadable are already reported as CF013 by the
Security Engine and are skipped here rather than reported twice.

Readiness findings are never hard boundaries: none can produce a REJECT on its own. Warnings and errors
(spec severity medium / high) make the verdict REVISE; notes (low) are reported and do not block.
"""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

from codefence.rules import RULES

# Bounds on how much of the repository the "repo facts" layer may read (a rule that needs repository-wide evidence
# must not turn one scan into a full read of a huge tree).
MAX_FACT_FILES = 4000
MAX_FACT_FILE_BYTES = 400_000

_TEST_DIRS = {"test", "tests", "testing", "spec", "specs", "__tests__"}


def is_test_file(path: str) -> bool:
    """Test code: lives under a tests directory, or is named test_*.py / *_test.py / conftest.py."""
    p = path.replace("\\", "/")
    parts = p.split("/")
    base = parts[-1]
    if any(seg in _TEST_DIRS for seg in parts[:-1]):
        return True
    return base == "conftest.py" or base.startswith("test_") or base.endswith("_test.py") or base.endswith("_tests.py")


# ------------------------------------------------------------------------------------------------ findings

@dataclass
class ReadinessFinding:
    rule_id: str
    file: str
    line: int
    key: str            # the finding's identity inside the file (symbol / construct), NEVER a line number
    detail: str         # concrete evidence: what was found and why it matters here
    level: str | None = None   # per-finding override of the rule's default level (error | warning | note)

    @property
    def effective_level(self) -> str:
        return self.level or RULES[self.rule_id].level

    @property
    def blocking(self) -> bool:
        """Warnings and errors (spec: medium / high) make the verdict REVISE; notes (low) are reported only."""
        return self.effective_level in ("error", "warning")

    def message(self) -> str:
        return f"{self.detail} ({self.file}:{self.line})"


@dataclass
class ReadinessReport:
    findings: list[ReadinessFinding] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)      # checks that did not run: never a pass
    notes: list[str] = field(default_factory=list)         # context for the reader (e.g. "disabled by policy")
    files_checked: int = 0
    completed: set[str] = field(default_factory=set)

    def of_rule(self, rule_id: str) -> list[ReadinessFinding]:
        return [f for f in self.findings if f.rule_id == rule_id]

    @property
    def blocking(self) -> list[ReadinessFinding]:
        return [f for f in self.findings if f.blocking]

    @property
    def advisory(self) -> list[ReadinessFinding]:
        return [f for f in self.findings if not f.blocking]

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_checked": self.files_checked,
            "completed_rules": sorted(self.completed),
            "findings": len(self.findings),
            "blocking": len(self.blocking),
            "advisory": len(self.advisory),
            "problems": list(self.problems),
            "notes": list(self.notes),
        }


@dataclass
class Hit:
    """What a check yields: where, an identity key, and the evidence sentence."""
    line: int
    key: str
    detail: str
    end_line: int | None = None
    level: str | None = None


# ------------------------------------------------------------------------------------------------ repository facts

class DictRepo:
    """An in-memory repository (used by unit tests and by callers that already hold the sources)."""

    def __init__(self, files: Mapping[str, str]):
        self._files = dict(files)

    def paths(self) -> list[str]:
        return sorted(self._files)

    def read(self, path: str) -> str | None:
        return self._files.get(path)

    def exists(self, path: str) -> bool:
        return path in self._files


class FsRepo:
    """A repository on disk. `listed` are the paths CodeFence already decided are inside the confidentiality
    boundary (the architecture graph's files); only those are ever read for repository-wide evidence."""

    def __init__(self, repo_root: str, listed: Iterable[str], boundary: Any = None):
        self.repo_root = repo_root
        self._listed = sorted(set(listed))
        self._boundary = boundary

    def paths(self) -> list[str]:
        return list(self._listed)

    def read(self, path: str) -> str | None:
        from codefence import safeio

        full = os.path.join(self.repo_root, path)
        if self._boundary is not None and not self._boundary.classify_on_disk(self.repo_root, path).allowed:
            return None
        text, _problem = safeio.read_text(full, max_bytes=MAX_FACT_FILE_BYTES)
        return text

    def exists(self, path: str) -> bool:
        if self._boundary is not None and not self._boundary.classify_on_disk(self.repo_root, path).allowed:
            return False
        return os.path.exists(os.path.join(self.repo_root, path))


_WEB_FRAMEWORK_RE = re.compile(
    r"^\s*(?:from|import)\s+(flask|fastapi|django|starlette|aiohttp|sanic|tornado|bottle|falcon|quart|pyramid)\b",
    re.M,
)


class RepoFacts:
    """Repository-wide evidence a rule may need ("is there a rate limiter anywhere?", "does this app render HTML?").

    Everything is computed lazily and cached, bounded by MAX_FACT_FILES / MAX_FACT_FILE_BYTES. When the bound is hit
    `truncated` is set: a rule that concludes "X is absent" from a truncated scan must say so rather than assert it.
    """

    def __init__(self, repo: Any):
        self.repo = repo
        self.changed: set[str] = set()
        self.truncated = False
        self._py_texts: dict[str, str] | None = None
        self._regex_cache: dict[tuple[str, bool], bool] = {}
        self._frameworks: set[str] | None = None

    # -- file access
    def exists(self, path: str) -> bool:
        return self.repo.exists(path)

    def read(self, path: str) -> str | None:
        return self.repo.read(path)

    def paths(self) -> list[str]:
        return self.repo.paths()

    def _py(self) -> dict[str, str]:
        if self._py_texts is None:
            texts: dict[str, str] = {}
            py_paths = [p for p in self.repo.paths() if p.endswith(".py")]
            if len(py_paths) > MAX_FACT_FILES:
                self.truncated = True
                py_paths = py_paths[:MAX_FACT_FILES]
            for p in py_paths:
                t = self.repo.read(p)
                if t is not None:
                    texts[p] = t
            self._py_texts = texts
        return self._py_texts

    def any_text(self, pattern: str, include_tests: bool = False) -> bool:
        """Does `pattern` (a regex) occur in any Python source of the repository?"""
        key = (pattern, include_tests)
        if key not in self._regex_cache:
            rx = re.compile(pattern)
            self._regex_cache[key] = any(
                rx.search(t) for p, t in self._py().items() if include_tests or not is_test_file(p)
            )
        return self._regex_cache[key]

    def any_path(self, predicate: Callable[[str], bool]) -> bool:
        return any(predicate(p) for p in self.repo.paths())

    @property
    def web_frameworks(self) -> set[str]:
        if self._frameworks is None:
            found: set[str] = set()
            for p, t in self._py().items():
                if is_test_file(p):
                    continue
                found.update(m.group(1) for m in _WEB_FRAMEWORK_RE.finditer(t))
            self._frameworks = found
        return self._frameworks

    @property
    def serves_web(self) -> bool:
        return bool(self.web_frameworks)


# ------------------------------------------------------------------------------------------------ per-file context

def dotted(node: ast.AST | None) -> str | None:
    """`a.b.c` for a Name/Attribute chain, else None."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def chain(node: ast.AST | None) -> list[str]:
    """Root-first names along an expression, looking THROUGH calls, subscripts and awaits:
    `Model.query.filter_by(x=1).first()` -> ['Model', 'query', 'filter_by', 'first']."""
    parts: list[str] = []
    while True:
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, (ast.Subscript, ast.Await)):
            node = node.value
        elif isinstance(node, ast.Name):
            parts.append(node.id)
            break
        else:
            break
    return list(reversed(parts))


def kw(call: ast.Call, name: str) -> ast.expr | None:
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def const_value(node: ast.AST | None, default: Any = None) -> Any:
    return node.value if isinstance(node, ast.Constant) else default


def is_true(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def is_false(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def str_values(node: ast.AST | None) -> list[str]:
    """String constants of a str / list / tuple / set literal."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    return []


class FileCtx:
    """One changed file as a check sees it."""

    def __init__(self, path: str, source: str, facts: RepoFacts):
        self.path = path
        self.source = source
        self.notes: set[str] = set()
        self.facts = facts
        self.lines = source.splitlines()
        self.tree: ast.Module | None = None
        self.is_test = is_test_file(path)
        self._aliases: dict[str, str] | None = None
        self._parents: dict[int, ast.AST] | None = None

    # -- python parsing
    def parse(self) -> None:
        self.tree = ast.parse(self.source, filename=self.path)

    @property
    def aliases(self) -> dict[str, str]:
        """local name -> fully qualified module path, from this file's imports."""
        if self._aliases is None:
            al: dict[str, str] = {}
            if self.tree is not None:
                for n in ast.walk(self.tree):
                    if isinstance(n, ast.Import):
                        for a in n.names:
                            al[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
                    elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
                        for a in n.names:
                            al[a.asname or a.name] = f"{n.module}.{a.name}"
            self._aliases = al
        return self._aliases

    def qual(self, node: ast.AST | None) -> str:
        """The fully-qualified dotted name of a Name/Attribute chain, import aliases resolved
        (`import requests as rq; rq.get` -> `requests.get`; `from time import sleep; sleep` -> `time.sleep`)."""
        d = dotted(node)
        if not d:
            return ""
        head, _, rest = d.partition(".")
        base = self.aliases.get(head, head)
        return f"{base}.{rest}" if rest else base

    @property
    def parents(self) -> dict[int, ast.AST]:
        if self._parents is None:
            ps: dict[int, ast.AST] = {}
            if self.tree is not None:
                for p in ast.walk(self.tree):
                    for c in ast.iter_child_nodes(p):
                        ps[id(c)] = p
            self._parents = ps
        return self._parents

    def ancestors(self, node: ast.AST) -> Iterator[ast.AST]:
        cur = self.parents.get(id(node))
        while cur is not None:
            yield cur
            cur = self.parents.get(id(cur))

    def enclosing_function(self, node: ast.AST) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
        for a in self.ancestors(node):
            if isinstance(a, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return a
        return None

    def enclosing_class(self, node: ast.AST) -> ast.ClassDef | None:
        for a in self.ancestors(node):
            if isinstance(a, ast.ClassDef):
                return a
        return None

    def symbol(self, node: ast.AST) -> str:
        """`Class.func` for the function/class a node sits in (an identity component, never a line number)."""
        names: list[str] = []
        for a in self.ancestors(node):
            if isinstance(a, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.append(a.name)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.insert(0, node.name)
        return ".".join(reversed(names)) or "<module>"

    def end(self, node: ast.AST) -> int:
        return getattr(node, "end_lineno", None) or getattr(node, "lineno", 1)


# ------------------------------------------------------------------------------------------------ registry

def py_src(path: str) -> bool:
    return path.endswith(".py") and not is_test_file(path)


def py_test(path: str) -> bool:
    return path.endswith(".py") and is_test_file(path)


@dataclass(frozen=True)
class Check:
    rule_id: str
    when: Callable[[str], bool]
    fn: Callable[[FileCtx], Iterable[Hit]]
    kind: str = "py"            # "py": needs a parsed AST; "text": raw text / YAML / HTML


CHECKS: list[Check] = []


def register(rule_id: str, when: Callable[[str], bool], kind: str = "py"):
    """Decorator: register a check for `rule_id` that runs on every changed file for which `when(path)` is true."""
    def deco(fn: Callable[[FileCtx], Iterable[Hit]]):
        if rule_id not in RULES:
            raise KeyError(f"check registered for unknown rule {rule_id}")
        CHECKS.append(Check(rule_id, when, fn, kind))
        return fn
    return deco


def candidate_paths(paths: Iterable[str]) -> list[str]:
    """Changed paths at least one registered check wants to look at."""
    _load_checks()
    return [p for p in paths if any(c.when(p) for c in CHECKS)]


_LOADED = False


def _load_checks() -> None:
    """Import the check modules once (they register themselves on import)."""
    global _LOADED
    if _LOADED:
        return
    from codefence import readiness_py, readiness_files, readiness_tasks, readiness_markup, readiness_infra, readiness_config, readiness_service, readiness_operations  # noqa: F401
    _LOADED = True


# ------------------------------------------------------------------------------------------------ dispatch

def analyze_sources(
    sources: Mapping[str, str],
    facts: RepoFacts,
    added: Mapping[str, set[int] | None] | None = None,
    enabled_rules: Iterable[str] | None = None,
) -> ReadinessReport:
    """Run every applicable check over `sources` (path -> text).

    `added` maps a path to the set of line numbers the change added or modified (None = the whole file is new);
    a path missing from it counts as wholly new. A finding is kept only if the construct it points at touches an
    added line, so pre-existing code in a touched file is not re-reported."""
    from codefence.git_integration import touches

    _load_checks()
    enabled = set(enabled_rules) if enabled_rules is not None else None
    facts.changed = set(sources)
    added = added or {}
    report = ReadinessReport()
    seen: set[tuple[str, str, str, int]] = set()

    for path in sorted(sources):
        checks = [c for c in CHECKS if c.when(path) and (enabled is None or c.rule_id in enabled)]
        if not checks:
            continue
        report.files_checked += 1
        ctx = FileCtx(path, sources[path], facts)
        if any(c.kind == "py" for c in checks):
            try:
                ctx.parse()
            except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
                report.problems.append(
                    f"{path} could not be parsed ({type(exc).__name__}: {exc}), so its production-readiness checks did not run"
                )
                checks = [c for c in checks if c.kind != "py"]
        for check in checks:
            try:
                hits = list(check.fn(ctx))
                report.completed.add(check.rule_id)
            except Exception as exc:  # a crashing check must be visible, never a silent pass
                report.problems.append(
                    f"{check.rule_id} could not analyse {path} ({type(exc).__name__}: {exc})"
                )
                continue
            for h in hits:
                if not touches(added.get(path), h.line, h.end_line or h.line):
                    continue
                ident = (check.rule_id, path, h.key, h.line)
                if ident in seen:
                    continue
                seen.add(ident)
                report.findings.append(
                    ReadinessFinding(check.rule_id, path, h.line, h.key, h.detail, h.level)
                )
        report.notes.extend(sorted(ctx.notes))
    report.findings.sort(key=lambda f: (f.rule_id, f.file, f.line, f.key))
    return report


def analyze_readiness(repo_root: str, diff: Any, cfg: Any, boundary: Any, graph: Any) -> ReadinessReport:
    """Entry point used by the pipeline: reads the changed files the boundary allows and runs the checks."""
    from codefence import safeio
    from codefence.git_integration import added_line_map

    if not cfg.get("readiness.enabled", True):
        r = ReadinessReport()
        r.notes.append("Production-readiness checks are disabled by policy (readiness.enabled: false).")
        return r

    deleted = {f.path for f in diff.files if f.change_type == "deleted"}
    paths = [
        p for p in candidate_paths(diff.changed_paths)
        if p not in deleted and os.path.exists(os.path.join(repo_root, p))
        # A protected file's contents are never read: findings derived from them would be content-derived.
        and (boundary is None or boundary.classify_on_disk(repo_root, p).allowed)
    ]
    sources: dict[str, str] = {}
    for p in paths:
        text, _problem = safeio.read_text(os.path.join(repo_root, p))
        if text is not None:
            sources[p] = text                    # unreadable / oversized files are reported as CF013 elsewhere
    listed = list(getattr(graph, "files", {}) or {})
    facts = RepoFacts(FsRepo(repo_root, _all_listed(repo_root, listed, boundary), boundary))
    report = analyze_sources(sources, facts, added_line_map(diff), enabled_rules=_enabled_rules(cfg))
    from codefence.constitution import apply_controls
    apply_controls(report, cfg)
    return report


def _enabled_rules(cfg: Any) -> set[str] | None:
    """Severity floors are applied after checks run. A preset never excludes checks."""
    return None


def _all_listed(repo_root: str, graph_paths: Sequence[str], boundary: Any) -> list[str]:
    """Paths repository-wide checks may consult: the graph's Python files plus a bounded listing of tracked files."""
    from codefence.project_profile import _list_files

    try:
        listing = _list_files(repo_root)
    except Exception:  # pragma: no cover - listing is best-effort evidence, never a reason to fail the scan
        listing = []
    return sorted(set(graph_paths) | set(listing))
