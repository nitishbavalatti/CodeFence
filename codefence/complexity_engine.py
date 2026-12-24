"""
Complexity risk scoring.

The spec (section 5, Risk Scoring) lists six risk dimensions: "security,
architecture, complexity, dependency, testing, and scope." Every engine
existed for the other five; this module is what "complexity" actually
measures -- McCabe-style cyclomatic complexity for functions touched by
the diff, flagged when they cross a configurable threshold.

Deliberately simple for the MVP: counts decision points (if/for/while/
except/with/assert/boolean-operator branches/comprehensions) per function,
+1 base path, using the standard library `ast` module -- consistent with
the rest of Repository Intelligence's Python-first, no-new-dependency
approach.
"""

from __future__ import annotations

import ast
import os
from dataclasses import dataclass
from typing import TYPE_CHECKING

from codefence.git_integration import Diff

if TYPE_CHECKING:
    from codefence.confidentiality import ConfidentialityBoundary

DEFAULT_COMPLEXITY_THRESHOLD = 10

_DECISION_NODE_TYPES = (
    ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.ExceptHandler,
    ast.With, ast.AsyncWith, ast.Assert, ast.BoolOp, ast.IfExp,
    ast.comprehension,
)


@dataclass
class ComplexityFinding:
    file: str
    function: str
    lineno: int
    complexity: int
    threshold: int
    previous: int | None = None      # complexity before this change, when it already existed

    def message(self) -> str:
        grew = f"; it was {self.previous} before this change" if self.previous is not None else ""
        return (
            f"'{self.function}' in {self.file}:{self.lineno} has high cyclomatic complexity "
            f"({self.complexity}, threshold {self.threshold}{grew}); consider breaking it up."
        )


def _function_complexity(node: ast.AST) -> int:
    """+1 base path, +1 per decision point, +1 per extra branch of a
    boolean expression (each `and`/`or` operand beyond the first is its
    own logical branch)."""
    complexity = 1
    for child in ast.walk(node):
        if isinstance(child, _DECISION_NODE_TYPES):
            if isinstance(child, ast.BoolOp):
                complexity += max(len(child.values) - 1, 0)
            else:
                complexity += 1
    return complexity


def _qualified_functions(tree: ast.AST) -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    """(qualified name, node) for every function; qualified so the `__init__` of two classes are not confused."""
    out: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]] = []

    def visit(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                q = f"{prefix}{child.name}"
                out.append((q, child))
                visit(child, q + ".<locals>.")
            elif isinstance(child, ast.ClassDef):
                visit(child, f"{prefix}{child.name}.")
            else:
                visit(child, prefix)

    visit(tree, "")
    return out


def _base_scores(repo_root: str, base_ref: str, rel_path: str) -> dict[str, int]:
    """Complexity of each function as it was at `base_ref` (the max if a name repeats); empty if the file is new."""
    from codefence.git_integration import show_file_at_ref

    text = show_file_at_ref(repo_root, base_ref, rel_path)
    if text is None:
        return {}
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return {}
    scores: dict[str, int] = {}
    for q, node in _qualified_functions(tree):
        scores[q] = max(scores.get(q, 0), _function_complexity(node))
    return scores


def analyze_complexity(
    repo_root: str, diff: Diff, threshold: int = DEFAULT_COMPLEXITY_THRESHOLD, boundary: "ConfidentialityBoundary | None" = None,
    scope_to_added_lines: bool = True, base_ref: str | None = None, include_tests: bool = False,
) -> list[ComplexityFinding]:
    """Flags functions this change made COMPLEX: over the threshold AND (a) new, or (b) more complex than they
    were at `base_ref`. A function the change merely edited, that was already over the limit and did not get
    worse, is pre-existing debt, not something this change introduced. Only functions the change touched are
    considered (a line of the function, decorators included, was added or modified); new/untracked files count in
    full. With `base_ref=None` there is no before/after comparison (used to inventory a whole repository)."""
    from codefence import safeio
    from codefence.git_integration import added_line_map, touches
    from codefence.repo_intel import is_test_path

    added = added_line_map(diff) if scope_to_added_lines else None

    changed_py = [
        p for p in diff.changed_paths if p.endswith(".py") and os.path.exists(os.path.join(repo_root, p))
        # A protected file's contents are never read: function names and scores derived
        # from them would be content-derived findings about it.
        and (boundary is None or boundary.classify_on_disk(repo_root, p).allowed)
        # Test functions are branchy by nature (several cases per test); complexity there is not the
        # maintainability smell this rule targets. `architecture.complexity_include_tests: true` to check them.
        and (include_tests or not is_test_path(p))
    ]
    findings: list[ComplexityFinding] = []
    for rel_path in changed_py:
        source, _problem = safeio.read_text(os.path.join(repo_root, rel_path))
        if source is None:
            continue                          # surfaced as CF013 by the Security Engine
        try:
            tree = ast.parse(source, filename=rel_path)
        except (SyntaxError, ValueError):
            continue
        before: dict[str, int] | None = None
        for qualname, node in _qualified_functions(tree):
            if added is not None:
                start = min([node.lineno, *[d.lineno for d in node.decorator_list]])
                if not touches(added.get(rel_path), start, getattr(node, "end_lineno", None) or node.lineno):
                    continue
            score = _function_complexity(node)
            if score <= threshold:
                continue
            previous = None
            if base_ref is not None:
                if before is None:
                    before = _base_scores(repo_root, base_ref, rel_path)
                previous = before.get(qualname)
                if previous is not None and score <= previous:
                    continue                  # already this complex; not made worse by this change
            findings.append(
                ComplexityFinding(file=rel_path, function=node.name, lineno=node.lineno,
                                  complexity=score, threshold=threshold, previous=previous)
            )
    return findings
