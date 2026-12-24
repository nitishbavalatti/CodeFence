"""
Change Planner (spec section 5 & 6).

"Determines the smallest reasonable implementation scope for the
requested task." This is the proactive half of "minimum necessary
change" -- the Minimal Change Engine (change_engine.py) only checks
whether a change was too large *after* the agent already wrote it. The
Change Planner runs *before*: given a task description, it searches the
existing Architecture Graph for symbols/files that plausibly already
solve (part of) the task, and produces the "Expected scope: existing
auth route/service + required tests" statement the spec's own worked
example (section 6) shows but this codebase never actually generated
until now.

MVP implementation: heuristic keyword-overlap against existing class/
function/route names, using difflib the same way repo_intel.py's own
duplication-similarity matching does. No LLM call required -- this
always works, is fully deterministic, and is testable with zero network
access. This is a floor, not a fallback: a future LLM-assisted planner
(layered on top when an API key is present, the same way the optional
LLM Reviewer works) can give richer task-aware suggestions, but the
heuristic path must keep working on its own, since local-first operation
(spec section 12.6) cannot depend on network/API access.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher

from codefence.repo_intel import ArchitectureGraph

_STOPWORDS = {
    "a", "an", "the", "to", "for", "of", "in", "on", "and", "or", "with", "that", "this",
    "add", "create", "implement", "make", "build", "write", "new", "please", "need", "want",
    "endpoint", "feature", "route", "function", "method", "support", "so", "we", "can",
}


def _keywords(text: str) -> set[str]:
    words = re.findall(r"[a-zA-Z]+", text.lower())
    return {w for w in words if w not in _STOPWORDS and len(w) > 2}


def _normalize(name: str) -> str:
    return re.sub(r"[^a-z]", "", name.lower())


def _relevance(symbol_name: str, keywords: set[str]) -> float:
    """0.0-1.0 relevance of an existing symbol name to the task's keywords.
    Substring containment scores higher than pure fuzzy similarity, since
    a keyword literally appearing inside a symbol name (e.g. "logout" in
    "AuthService.logout") is a much stronger signal than mere spelling
    resemblance."""
    normalized = _normalize(symbol_name)
    if not normalized or not keywords:
        return 0.0
    best = 0.0
    for kw in keywords:
        if len(kw) < 3:
            continue
        if kw in normalized or normalized in kw:
            best = max(best, 0.7 + 0.3 * SequenceMatcher(a=kw, b=normalized).ratio())
        else:
            ratio = SequenceMatcher(a=kw, b=normalized).ratio()
            if ratio > 0.55:
                best = max(best, ratio * 0.55)
    return min(best, 1.0)


@dataclass
class ExistingSymbolMatch:
    kind: str  # "class" | "function"
    name: str
    file: str
    lineno: int
    relevance: float

    def to_dict(self) -> dict:
        return {"kind": self.kind, "name": self.name, "file": self.file, "lineno": self.lineno, "relevance": round(self.relevance, 3)}


@dataclass
class ChangePlan:
    task_description: str
    keywords: list[str] = field(default_factory=list)
    reusable_symbols: list[ExistingSymbolMatch] = field(default_factory=list)
    likely_files: list[str] = field(default_factory=list)
    expected_scope: str = ""
    warning: str | None = None

    def to_dict(self) -> dict:
        return {
            "task_description": self.task_description,
            "keywords": self.keywords,
            "reusable_symbols": [m.to_dict() for m in self.reusable_symbols],
            "likely_files": self.likely_files,
            "expected_scope": self.expected_scope,
            "warning": self.warning,
        }

    def render_text(self) -> str:
        lines = [f"Change plan for: {self.task_description}"]
        if self.warning:
            lines.append(f"\n⚠ {self.warning}")
        lines.append(f"\nExpected scope:\n  {self.expected_scope}")
        if self.reusable_symbols:
            lines.append("\nRelevant existing symbols found (consider reusing rather than reimplementing):")
            for m in self.reusable_symbols:
                lines.append(f"  - {m.kind} '{m.name}' in {m.file}:{m.lineno} (relevance {m.relevance:.2f})")
        if self.likely_files:
            lines.append("\nFiles this task will likely touch:")
            for f in self.likely_files:
                lines.append(f"  - {f}")
        return "\n".join(lines)


_RELEVANCE_THRESHOLD = 0.4
_MAX_MATCHES = 5


def plan_change(task_description: str, graph: ArchitectureGraph) -> ChangePlan:
    keywords = sorted(_keywords(task_description))
    matches: list[ExistingSymbolMatch] = []

    for cls in graph.all_classes():
        score = _relevance(cls.name, set(keywords))
        if score >= _RELEVANCE_THRESHOLD:
            matches.append(ExistingSymbolMatch("class", cls.name, cls.file, cls.lineno, score))
    for fn in graph.all_functions():
        score = _relevance(fn.name, set(keywords))
        if score >= _RELEVANCE_THRESHOLD:
            matches.append(ExistingSymbolMatch("function", fn.name, fn.file, fn.lineno, score))

    matches.sort(key=lambda m: -m.relevance)
    top = matches[:_MAX_MATCHES]
    likely_files = sorted({m.file for m in top})

    warning = None
    if top:
        best = top[0]
        warning = (
            f"An existing {best.kind} ('{best.name}' in {best.file}) already looks related to this "
            f"task. Reusing it is very likely cheaper than a new implementation -- check it before writing new code."
        )
        expected_scope = (
            f"Reuse existing {best.kind} '{best.name}' in {best.file}"
            + (f" (and {len(top) - 1} related symbol(s))" if len(top) > 1 else "")
            + " + any required tests. Avoid introducing a new class/service or dependency for this."
        )
    else:
        expected_scope = (
            "No existing symbol closely matches this task's keywords; a new implementation is "
            "plausibly warranted. Still keep it to the minimum necessary files -- this plan finding "
            "nothing existing is not itself permission for a large diff."
        )

    return ChangePlan(
        task_description=task_description, keywords=keywords, reusable_symbols=top,
        likely_files=likely_files, expected_scope=expected_scope, warning=warning,
    )
