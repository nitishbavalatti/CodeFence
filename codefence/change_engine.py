"""
Change Planner, Minimal Change Engine, and Architecture & Maintainability Guard.

This is the "right amount of code" feature from the spec: not a line-count
limit, but detection of unnecessary new files, duplicate functionality
(reinventing an existing AuthService), needless new abstractions, and
new third-party dependencies — using the Architecture Graph built from the
*pre-change* repo state plus the new files the diff introduces.
"""

from __future__ import annotations

import ast
import os
import re
from typing import Any
from dataclasses import dataclass, field

from codefence.config import CodeFenceConfig
from codefence.git_integration import Diff
from codefence.repo_intel import ArchitectureGraph, local_top_level_modules

DEPENDENCY_FILES = [
    "requirements.txt", "pyproject.toml", "Pipfile", "setup.py",
    "package.json",
]

_IMPORT_LINE_RE = re.compile(r"^\+\s*(?:import|from)\s+([A-Za-z0-9_\.]+)")

# Standard-library-ish / already-ubiquitous modules we don't flag as "new deps"
_STDLIB_OR_LOCAL_HINT = {
    "os", "sys", "re", "json", "typing", "dataclasses", "itertools", "functools",
    "collections", "subprocess", "pathlib", "datetime", "enum", "abc", "asyncio",
    "unittest", "logging", "math", "random", "app", "codefence", "tests",
}


@dataclass
class DuplicationFinding:
    new_symbol: str
    new_file: str
    existing_symbol: str
    existing_file: str
    kind: str  # "class" | "function"
    basis: str = "name"  # "name": similar names; "structure": near-identical body under a different name
    similarity: float = 0.0  # structural match ratio (0 for name-based findings)

    def message(self) -> str:
        if self.basis == "structure":
            return (
                f"'{self.new_symbol}' in {self.new_file} has a body {self.similarity:.0%} structurally identical "
                f"to existing {self.kind} '{self.existing_symbol}' in {self.existing_file}; reuse it instead."
            )
        return (
            f"'{self.new_symbol}' in {self.new_file} looks like a duplicate of "
            f"existing {self.kind} '{self.existing_symbol}' in {self.existing_file}."
        )


@dataclass
class NewDependencyFinding:
    package: str
    file: str

    def message(self) -> str:
        return f"New third-party dependency '{self.package}' introduced in {self.file}."


@dataclass
class ScopeFinding:
    message: str
    severity: str  # "info" | "warning"
    kind: str = ""  # "max_new_files" | "max_added_lines"; stable identity for fingerprints


@dataclass
class MinimalChangeReport:
    duplications: list[DuplicationFinding] = field(default_factory=list)
    new_dependencies: list[NewDependencyFinding] = field(default_factory=list)
    scope_findings: list[ScopeFinding] = field(default_factory=list)
    new_files_count: int = 0
    added_lines: int = 0

    @property
    def has_blocking_issues(self) -> bool:
        return bool(self.duplications)

    @property
    def has_review_issues(self) -> bool:
        return bool(self.new_dependencies) or any(
            f.severity == "warning" for f in self.scope_findings
        )

    def all_messages(self) -> list[str]:
        msgs = [d.message() for d in self.duplications]
        msgs += [d.message() for d in self.new_dependencies]
        msgs += [f.message for f in self.scope_findings]
        return msgs


def _new_files_symbols(repo_root: str, new_files: list[str]) -> ArchitectureGraph:
    """Parse just the new files (they may not be tracked by git yet, but they
    exist on disk) into a lightweight graph for symbol comparison."""
    graph = ArchitectureGraph(repo_root=os.path.abspath(repo_root))
    from codefence.repo_intel import _parse_file  # local import to avoid circularity concerns

    for rel_path in new_files:
        if rel_path.endswith(".py") and os.path.exists(os.path.join(repo_root, rel_path)):
            graph.files[rel_path] = _parse_file(repo_root, rel_path)
    return graph


def _looks_like_test_symbol(file_path: str, symbol_name: str) -> bool:
    """A test function/file naturally has a name very similar to the thing
    it tests (test_handle_logout <-> handle_logout) -- that's expected
    reuse via testing, not code duplication, and must never be flagged as
    such by the Minimal Change Engine."""
    normalized_path = file_path.replace("\\", "/").lower()
    is_test_file = (
        "/tests/" in f"/{normalized_path}"
        or normalized_path.startswith("tests/")
        or os.path.basename(normalized_path).startswith("test_")
        or normalized_path.endswith("_test.py")
    )
    is_test_name = symbol_name.lower().startswith("test_") or symbol_name.lower().startswith("test")
    return is_test_file or is_test_name


def detect_duplication(
    baseline_graph: ArchitectureGraph, new_symbols_graph: ArchitectureGraph
) -> list[DuplicationFinding]:
    findings: list[DuplicationFinding] = []
    for cls in new_symbols_graph.all_classes():
        if _looks_like_test_symbol(cls.file, cls.name) or _in_example_dir(cls.file):
            continue                         # tutorials/examples are parallel by design (see _EXAMPLE_DIRS)
        matches = baseline_graph.find_classes_by_name_similarity(cls.name)
        for m in matches:
            if m.file == cls.file or _looks_like_test_symbol(m.file, m.name) or _in_example_dir(m.file):
                continue
            findings.append(
                DuplicationFinding(
                    new_symbol=cls.name, new_file=cls.file,
                    existing_symbol=m.name, existing_file=m.file, kind="class",
                )
            )
    for fn in new_symbols_graph.all_functions():
        if _looks_like_test_symbol(fn.file, fn.name) or _in_example_dir(fn.file):
            continue
        fmatches = baseline_graph.find_functions_by_name_similarity(fn.name)
        for fm in fmatches:
            if fm.file == fn.file or _looks_like_test_symbol(fm.file, fm.name) or _in_example_dir(fm.file):
                continue
            findings.append(
                DuplicationFinding(
                    new_symbol=fn.name, new_file=fn.file,
                    existing_symbol=fm.name, existing_file=fm.file, kind="function",
                )
            )
    return findings


def detect_new_dependencies(
    diff: Diff, baseline_graph: ArchitectureGraph, new_symbols_graph: ArchitectureGraph | None = None,
    patch_text: str | None = None,
) -> list[NewDependencyFinding]:
    """Find third-party imports introduced by this change.

    Two sources are checked: (1) added ("+") import lines in the tracked
    git diff (covers modified files), and (2) the full import list of any
    brand-new files (covers untracked files, which `git diff` does not show
    the content of at all).
    """
    candidates: list[tuple[str, str, str | None]] = []  # (module, label shown to the user, repo path if known)

    # `patch_text` is the patch of ALLOWED files only; falling back to the raw patch
    # (which contains protected files' diffs) is for callers that built a Diff by hand.
    # Only ADDED lines of PYTHON files count. The patch also carries prose (docs, READMEs, changelogs) where a
    # line starting `from the ...` or `import shout` (a code sample) is not an import of this project.
    current_is_python = False
    current_path: str | None = None
    for line in (diff.raw_patch if patch_text is None else patch_text).splitlines():
        if line.startswith("+++ "):
            current_is_python = line.rstrip().endswith((".py", ".pyi"))
            target = line[4:].strip()
            current_path = target[2:] if target.startswith("b/") else (None if target == "/dev/null" else target)
            continue
        if not current_is_python:
            continue
        match = _IMPORT_LINE_RE.match(line)
        if match:
            candidates.append((match.group(1).split(".")[0], "(modified file diff)", current_path))

    if new_symbols_graph is not None:
        for rel_path, file_info in new_symbols_graph.files.items():
            for imp in file_info.imports:
                candidates.append((imp.split(".")[0], rel_path, rel_path))

    stdlib_names = _stdlib_module_names()
    local_names = local_top_level_modules(baseline_graph)
    if new_symbols_graph is not None:
        local_names |= local_top_level_modules(new_symbols_graph)
    seen: set[str] = set()
    findings: list[NewDependencyFinding] = []
    touched = set(diff.changed_paths) | (set(new_symbols_graph.files) if new_symbols_graph is not None else set())
    used_elsewhere: set[str] | None = None            # top-level modules imported by files this change did NOT touch
    for module, file, path in candidates:
        if not module:                       # relative import (`from .x import y`): always project-local
            continue
        if module in _STDLIB_OR_LOCAL_HINT or module in stdlib_names or module in local_names:
            continue
        if baseline_graph.has_dependency_declared(module, DEPENDENCY_FILES):
            continue
        # Imported only for the type checker (`if TYPE_CHECKING:`): nothing is needed at runtime, so no new dependency.
        info = None
        if path is not None:
            info = baseline_graph.files.get(path) or (new_symbols_graph.files.get(path) if new_symbols_graph is not None else None)
        if info is not None and any(n.split(".")[0] == module for n in info.type_only_imports) \
                and not any(n.split(".")[0] == module and n not in info.type_only_imports for n in info.imports):
            continue
        # Already used elsewhere in the project: this change adds a use, not a new dependency (any undeclared-ness is
        # pre-existing debt, which is not this change's to answer for).
        if used_elsewhere is None:
            used_elsewhere = {n.split(".")[0] for p, fi in baseline_graph.files.items() if p not in touched for n in fi.imports}
        if module in used_elsewhere:
            continue
        if module in seen:
            continue
        seen.add(module)
        findings.append(NewDependencyFinding(package=module, file=file))
    return findings


def _stdlib_module_names() -> set[str]:
    import sys
    names = set(sys.stdlib_module_names) if hasattr(sys, "stdlib_module_names") else set()
    return names


def analyze_scope(diff: Diff, cfg: CodeFenceConfig) -> list[ScopeFinding]:
    findings: list[ScopeFinding] = []
    max_files = cfg.get("architecture.max_new_files_per_change", 3)
    max_lines = cfg.get("changes.max_added_lines", 400)

    if len(diff.new_files) > max_files:
        findings.append(
            ScopeFinding(
                message=(
                    f"{len(diff.new_files)} new files introduced, more than the "
                    f"configured soft cap of {max_files}. Confirm each file is necessary."
                ),
                severity="warning",
                kind="max_new_files",
            )
        )
    if diff.total_added_lines > max_lines:
        findings.append(
            ScopeFinding(
                message=(
                    f"{diff.total_added_lines} lines added, above the configured soft cap "
                    f"of {max_lines}. Large diffs are harder to review safely."
                ),
                severity="warning",
                kind="max_added_lines",
            )
        )
    return findings


# --- structural duplicate detection --------------------------------------------------------------------
_MIN_BODY_NODES = 6          # smaller bodies (return x.y, pass-throughs) are never compared
_LARGE_BODY_NODES = 30       # at/above this a high similarity alone is enough evidence
_LARGE_SIMILARITY = 0.92
_IDIOM_COUNT = 4             # a shape already present in this many existing functions is an idiom, not a copy
_COMPARISON_BUDGET = 300_000
_PROPERTY_LIKE = ("property", "cached_property", "setter", "getter", "deleter", "abstractmethod", "overload")


def _words(name: str) -> set[str]:
    return {w for w in re.split(r"[_\W]+|(?<=[a-z])(?=[A-Z])", name.lower()) if len(w) > 2}


# Tutorials and examples are parallel BY DESIGN (FastAPI's docs_src has dozens of near-identical `read_item`s).
_EXAMPLE_DIRS = {"docs", "doc", "docs_src", "examples", "example", "samples", "sample", "tutorial", "tutorials", "demo", "demos",
                 "benchmarks", "benchmark", "bench", "asv_bench"}   # benchmark suites repeat setup/time_* by design (found by 2026-12-20 run)


def _in_example_dir(path: str) -> bool:
    return any(part.lower() in _EXAMPLE_DIRS for part in path.replace("\\", "/").split("/")[:-1])


def _structurally_comparable(fn: Any) -> bool:
    if not getattr(fn, "shape", "") or fn.body_nodes < _MIN_BODY_NODES or _in_example_dir(fn.file):
        return False
    if _looks_like_test_symbol(fn.file, fn.name) or (fn.name.startswith("__") and fn.name.endswith("__")):
        return False
    return not any(d.split(".")[-1].split("(")[0] in _PROPERTY_LIKE for d in fn.decorators)


def detect_structural_duplication(
    existing: list[Any], candidates: list[Any], budget: int = _COMPARISON_BUDGET
) -> tuple[list[DuplicationFinding], bool]:
    """Candidates (functions the change added) whose BODY matches an existing function in another file even
    though the name differs. Returns (findings, truncated)."""
    from collections import Counter
    from difflib import SequenceMatcher

    pool = [f for f in existing if _structurally_comparable(f)]
    cand_keys = {(c.file, c.qualname) for c in candidates}
    pool = [f for f in pool if (f.file, f.qualname) not in cand_keys]
    idiom = Counter(f.shape for f in pool)
    by_shape: dict[str, list[Any]] = {}
    for f in pool:
        by_shape.setdefault(f.shape, []).append(f)
    findings: list[DuplicationFinding] = []
    truncated = False
    spent = 0
    for c in candidates:
        if not _structurally_comparable(c) or idiom.get(c.shape, 0) >= _IDIOM_COUNT:
            continue
        best: tuple[float, Any] | None = None
        if c.body_nodes < _LARGE_BODY_NODES:
            # Small body: identical shape AND a shared word in the names, else it is coincidence.
            for m in by_shape.get(c.shape, []):
                if m.file != c.file and _words(c.name) & _words(m.name):
                    best = (1.0, m)
                    break
        else:
            for m in pool:
                if m.file == c.file or m.body_nodes < _LARGE_BODY_NODES // 2:
                    continue
                if abs(m.body_nodes - c.body_nodes) > 0.25 * max(m.body_nodes, c.body_nodes):
                    continue
                spent += c.body_nodes
                if spent > budget:
                    truncated = True
                    break
                sm = SequenceMatcher(None, c.shape, m.shape, autojunk=False)
                if sm.real_quick_ratio() < _LARGE_SIMILARITY or sm.quick_ratio() < _LARGE_SIMILARITY:
                    continue
                r = sm.ratio()
                if r >= _LARGE_SIMILARITY and (best is None or r > best[0]):
                    best = (r, m)
        if best:
            findings.append(DuplicationFinding(
                new_symbol=c.name, new_file=c.file, existing_symbol=best[1].name,
                existing_file=best[1].file, kind="function", basis="structure", similarity=round(best[0], 2),
            ))
        if truncated:
            break
    return findings, truncated


def added_functions(repo_root: str, diff: Diff, graph: ArchitectureGraph, base_ref: str | None) -> list[Any]:
    """Functions the change ADDED to files that already existed: qualified name absent at `base_ref` and
    overlapping an added line."""
    from codefence.git_integration import added_line_map, show_file_at_ref, touches

    lines = added_line_map(diff)
    out: list[Any] = []
    for path in diff.modified_files:
        added = lines.get(path)
        info = graph.files.get(path)
        if not path.endswith(".py") or info is None or not added:
            continue
        before: set[str] = set()
        if base_ref:
            text = show_file_at_ref(repo_root, base_ref, path)
            if text is None:
                continue
            try:
                before = {q for q in _qualnames(ast.parse(text))}
            except (SyntaxError, ValueError, RecursionError):
                continue
        for fn in info.functions:
            if fn.qualname not in before and touches(added, fn.start_lineno, fn.end_lineno):
                out.append(fn)
    return out


def _qualnames(tree: Any) -> list[str]:
    names: list[str] = []

    def visit(node: Any, prefix: str) -> None:
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, ast.ClassDef):
                visit(ch, f"{prefix}{ch.name}.")
            elif isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names.append(f"{prefix}{ch.name}")
                visit(ch, f"{prefix}{ch.name}.")
            else:
                visit(ch, prefix)

    visit(tree, "")
    return names


def run_minimal_change_engine(
    repo_root: str, diff: Diff, cfg: CodeFenceConfig, baseline_graph: ArchitectureGraph | None = None,
    base_ref: str | None = None,
) -> MinimalChangeReport:
    """Entry point: the Change Planner + Minimal Change Engine + Architecture Guard,
    run together against a computed Diff."""
    baseline_graph = baseline_graph or cfg.build_graph()
    # Content-derived findings (duplicate symbols, imported packages) are only ever
    # computed from files the boundary allows: a protected file contributes nothing.
    boundary = cfg.build_confidentiality_boundary()
    allowed_new_files = [p for p in diff.new_files if boundary.classify_on_disk(repo_root, p).allowed]
    new_symbols_graph = _new_files_symbols(repo_root, allowed_new_files)
    from codefence.git_integration import allowed_tracked_patch

    patch_text = allowed_tracked_patch(repo_root, diff, boundary)

    report = MinimalChangeReport(
        new_files_count=len(diff.new_files),
        added_lines=diff.total_added_lines,
    )

    if cfg.get("architecture.prevent_duplication", True):
        report.duplications = detect_duplication(baseline_graph, new_symbols_graph)
        if cfg.get("architecture.structural_duplication", True):
            candidates = list(new_symbols_graph.all_functions()) + added_functions(
                repo_root, diff, baseline_graph, base_ref
            )
            found, _truncated = detect_structural_duplication(baseline_graph.all_functions(), candidates)
            seen = {(d.new_symbol, d.new_file, d.existing_symbol, d.existing_file) for d in report.duplications}
            report.duplications += [
                d for d in found if (d.new_symbol, d.new_file, d.existing_symbol, d.existing_file) not in seen
            ]

    if cfg.get("dependencies.require_approval", True):
        report.new_dependencies = detect_new_dependencies(diff, baseline_graph, new_symbols_graph, patch_text=patch_text)

    if cfg.get("changes.enforce_minimal_changes", True):
        report.scope_findings = analyze_scope(diff, cfg)

    return report
