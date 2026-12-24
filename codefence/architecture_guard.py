"""
Architecture Guard: coupling, layering and drift (spec §5.2, roadmap item 11).

Three checks over the project's *import graph*, each a stable rule:

  CF014 layering-violation   A changed file imports something its layer may not depend on
                             (`architecture.layers` / `architecture.forbidden_imports`).
  CF015 circular-dependency  A changed file is part of an import cycle. Imports that only run
                             lazily (inside a function, or under `if TYPE_CHECKING:`) are the
                             standard way to BREAK a cycle, so they are not counted.
  CF016 architecture-drift   A changed file introduces a dependency between two parts of the
                             system that the *reviewed architecture snapshot* does not contain.

Like every other engine, findings are scoped to the files in the diff, so pre-existing
structure is not re-flagged on every scan (adopt on a legacy repo with a findings baseline).

Two different "baselines" exist on purpose and must not be confused:
  * the FINDINGS baseline (baseline.py) silences legacy findings;
  * the ARCHITECTURE SNAPSHOT (`.codefence/architecture.json`, `cf architecture snapshot`) is the
    approved structural reference used to detect NEW coupling.

Trust: the snapshot, like policy and exceptions, is only honoured when it is COMMITTED at the
base ref. `.codefence/` is not part of the diff, so otherwise an agent could add its own new
dependency to the snapshot and approve it. A working-tree-only snapshot is reported as pending
and not applied.

Rules that cannot be evaluated never pass silently: malformed layer config is rejected at policy
load (policy_schema.py), and a snapshot that exists but is unreadable is reported as a problem.
"""

from __future__ import annotations

import fnmatch
import json
import os
from dataclasses import dataclass, field
from typing import Any, Iterable

from codefence.git_integration import show_file_at_ref
from codefence.repo_intel import ArchitectureGraph

SNAPSHOT_REL = ".codefence/architecture.json"
SNAPSHOT_FORMAT = 1
MAX_CYCLE_MEMBERS_SHOWN = 6


# ------------------------------------------------------------------ path matching

def path_matches(pattern: str, path: str) -> bool:
    """Glob match on repo-relative POSIX paths. `dir/` matches everything under dir; `**`
    spans directories (and may match zero of them: `app/**/x.py` matches `app/x.py`)."""
    pattern = pattern.replace("\\", "/")
    while pattern.startswith("./"):
        pattern = pattern[2:]
    if pattern.endswith("/"):
        return path.startswith(pattern)
    if fnmatch.fnmatchcase(path, pattern):
        return True
    return "/**/" in pattern and fnmatch.fnmatchcase(path, pattern.replace("/**/", "/"))


def _posix(path: str) -> str:
    return path.replace(os.sep, "/") if os.sep != "/" else path


# ------------------------------------------------------------------ module resolution

def _dotted_names(rel_path: str) -> list[str]:
    parts = _posix(rel_path).split("/")
    if not parts[-1].endswith(".py"):
        return []
    parts[-1] = parts[-1][:-3]
    if parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts:
        return []
    names = [".".join(parts)]
    if parts[0] == "src" and len(parts) > 1:      # src layout: `src/pkg/x.py` is importable as `pkg.x`
        names.append(".".join(parts[1:]))
    return names


class ModuleIndex:
    """dotted module name -> repo file, for resolving imports to the files that provide them."""

    def __init__(self, graph: ArchitectureGraph) -> None:
        self.by_name: dict[str, str] = {}
        for rel in sorted(graph.files):
            for name in _dotted_names(rel):
                self.by_name.setdefault(name, _posix(rel))

    def resolve(self, importer: str, imported: str) -> str | None:
        """The repo file `imported` (as recorded in the graph) refers to, or None when it is
        not part of this repository (stdlib / third party / not resolvable)."""
        importer = _posix(importer)
        if imported.startswith("."):
            level = len(imported) - len(imported.lstrip("."))
            rest = imported[level:]
            pkg_parts = importer.split("/")[:-1]                    # the importing file's package
            if level - 1 > len(pkg_parts):
                return None
            pkg_parts = pkg_parts[: len(pkg_parts) - (level - 1)]
            base = ".".join(pkg_parts)
            candidates = [f"{base}.{rest}".strip(".") if rest else base]
            if rest and pkg_parts and pkg_parts[0] == "src":        # src layout
                candidates.append(".".join(pkg_parts[1:] + rest.split(".")))
            for cand in candidates:
                hit = self._longest_prefix(cand)
                if hit:
                    return hit
            return None
        return self._longest_prefix(imported)

    def _longest_prefix(self, dotted: str) -> str | None:
        parts = [p for p in dotted.split(".") if p]
        for k in range(len(parts), 0, -1):
            hit = self.by_name.get(".".join(parts[:k]))
            if hit:
                return hit
        return None


def _is_reexport_edge(src: str, dst: str) -> bool:
    """`pkg/sub.py` -> `pkg/__init__.py`: a submodule importing its own package (`from pkg import other`,
    `import pkg`). Mature packages do this constantly because `__init__` re-exports the submodules, so counting
    it would make nearly every package one big cycle. Cross-package imports of an `__init__` still count."""
    if not dst.endswith("/__init__.py") and dst != "__init__.py":
        return False
    pkg_dir = dst[: -len("__init__.py")]
    return src.startswith(pkg_dir) and src != dst


@dataclass
class ImportEdges:
    """File-level dependency edges. `all` counts every import; `eager` drops lazy ones."""
    all: set[tuple[str, str]] = field(default_factory=set)
    eager: set[tuple[str, str]] = field(default_factory=set)


def build_edges(graph: ArchitectureGraph) -> ImportEdges:
    """An edge is *lazy* only if every import statement producing it is lazy; one eager import
    of the same target makes it an eager edge."""
    index = ModuleIndex(graph)
    edges = ImportEdges()
    for rel, info in graph.files.items():
        src = _posix(rel)
        lazy_left: dict[str, int] = {}
        for imp in info.lazy_imports:
            lazy_left[imp] = lazy_left.get(imp, 0) + 1
        for imp in info.imports:
            dst = index.resolve(src, imp)
            is_lazy = lazy_left.get(imp, 0) > 0
            if is_lazy:
                lazy_left[imp] -= 1
            if dst is None or dst == src:
                continue
            edges.all.add((src, dst))
            if not is_lazy and not _is_reexport_edge(src, dst):
                edges.eager.add((src, dst))
    return edges


# ------------------------------------------------------------------ layers & units

@dataclass(frozen=True)
class Layer:
    name: str
    paths: tuple[str, ...]
    may_import: frozenset[str]


@dataclass(frozen=True)
class ForbiddenImport:
    source: str
    target: str
    reason: str


def parse_layers(raw: Any) -> list[Layer]:
    """Defensive parse (the policy schema has already validated it; a malformed entry is skipped)."""
    layers: list[Layer] = []
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            continue
        paths = item.get("paths")
        if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            continue
        may = item.get("may_import") or []
        if not isinstance(may, list):
            continue
        layers.append(Layer(item["name"], tuple(paths), frozenset(m for m in may if isinstance(m, str))))
    return layers


def parse_forbidden(raw: Any) -> list[ForbiddenImport]:
    out: list[ForbiddenImport] = []
    for item in raw if isinstance(raw, list) else []:
        if isinstance(item, dict) and isinstance(item.get("from"), str) and isinstance(item.get("to"), str):
            out.append(ForbiddenImport(item["from"], item["to"], str(item.get("reason") or "")))
    return out


def layer_of(path: str, layers: list[Layer]) -> Layer | None:
    for layer in layers:
        if any(path_matches(p, path) for p in layer.paths):
            return layer
    return None


def unit_of(path: str, layers: list[Layer]) -> str:
    """The coarse part of the system a file belongs to, for drift: its layer when layers are
    configured, otherwise its first two directory levels."""
    layer = layer_of(path, layers)
    if layer is not None:
        return f"layer:{layer.name}"
    parts = _posix(path).split("/")[:-1]
    return "/".join(parts[:2]) or "(root)"


# ------------------------------------------------------------------ findings

@dataclass
class ArchitectureViolation:
    kind: str                       # "layering" | "cycle" | "drift"
    file: str                       # the changed file the finding is anchored to
    target: str | None = None       # the file/unit it depends on
    members: tuple[str, ...] = ()   # cycle members (sorted)
    reason: str = ""
    detail: str = ""

    def message(self) -> str:
        if self.kind == "layering":
            extra = f" ({self.reason})" if self.reason else ""
            return f"{self.file} imports {self.target}, which its layer may not depend on{extra}. {self.detail}".strip()
        if self.kind == "cycle":
            shown = ", ".join(self.members[:MAX_CYCLE_MEMBERS_SHOWN])
            more = f", … +{len(self.members) - MAX_CYCLE_MEMBERS_SHOWN} more" if len(self.members) > MAX_CYCLE_MEMBERS_SHOWN else ""
            return f"{self.file} is part of an import cycle of {len(self.members)} modules: {shown}{more}."
        return (f"{self.file} introduces a dependency {self.detail} that is not in the reviewed "
                f"architecture snapshot ({SNAPSHOT_REL}).")


@dataclass
class ArchitectureReport:
    violations: list[ArchitectureViolation] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)          # informational: e.g. snapshot pending (not applied)
    problems: list[str] = field(default_factory=list)       # a check could not run: never a pass (-> REVISE)
    snapshot_status: str = "none"                           # none | committed | pending | invalid
    checks_run: list[str] = field(default_factory=list)

    def of_kind(self, kind: str) -> list[ArchitectureViolation]:
        return [v for v in self.violations if v.kind == kind]

    @property
    def has_issues(self) -> bool:
        return bool(self.violations)

    def to_dict(self) -> dict[str, Any]:
        return {
            "checks_run": list(self.checks_run), "snapshot_status": self.snapshot_status,
            "notes": list(self.notes), "problems": list(self.problems), "violations": len(self.violations),
        }


# ------------------------------------------------------------------ cycles

def strongly_connected_components(nodes: Iterable[str], edges: set[tuple[str, str]]) -> list[list[str]]:
    """Tarjan's algorithm, iterative (a deep import chain must not hit the recursion limit)."""
    adj: dict[str, list[str]] = {n: [] for n in nodes}
    for a, b in sorted(edges):
        adj.setdefault(a, []).append(b)
        adj.setdefault(b, [])
    index_of: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    result: list[list[str]] = []
    counter = 0
    for root in sorted(adj):
        if root in index_of:
            continue
        work = [(root, iter(adj[root]))]
        index_of[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            node, it = work[-1]
            advanced = False
            for nxt in it:
                if nxt not in index_of:
                    index_of[nxt] = low[nxt] = counter
                    counter += 1
                    stack.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, iter(adj[nxt])))
                    advanced = True
                    break
                if nxt in on_stack:
                    low[node] = min(low[node], index_of[nxt])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index_of[node]:
                comp = []
                while True:
                    w = stack.pop()
                    on_stack.discard(w)
                    comp.append(w)
                    if w == node:
                        break
                result.append(sorted(comp))
    return result


# ------------------------------------------------------------------ snapshot

def build_snapshot(graph: ArchitectureGraph, layers: list[Layer]) -> dict[str, Any]:
    edges = build_edges(graph)
    units = sorted({unit_of(p, layers) for p in map(_posix, graph.files)})
    unit_edges = sorted({
        (unit_of(a, layers), unit_of(b, layers)) for a, b in edges.all if unit_of(a, layers) != unit_of(b, layers)
    })
    return {
        "format": SNAPSHOT_FORMAT,
        "units": units,
        "edges": [list(e) for e in unit_edges],
    }


def parse_snapshot(text: str) -> tuple[set[tuple[str, str]] | None, str | None]:
    """-> (edge set, None) or (None, problem)."""
    try:
        data = json.loads(text)
        if not isinstance(data, dict) or data.get("format") != SNAPSHOT_FORMAT:
            return None, f"unsupported or missing 'format' (expected {SNAPSHOT_FORMAT})"
        edges = data["edges"]
        if not isinstance(edges, list) or not all(
            isinstance(e, list) and len(e) == 2 and all(isinstance(x, str) for x in e) for e in edges
        ):
            return None, "'edges' must be a list of [from, to] string pairs"
        return {(e[0], e[1]) for e in edges}, None
    except (ValueError, KeyError, TypeError) as exc:
        return None, f"not valid JSON snapshot ({exc})"


def write_snapshot(repo_root: str, snapshot: dict[str, Any]) -> str:
    path = os.path.join(repo_root, SNAPSHOT_REL)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(snapshot, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)
    return path


def _read_working_snapshot(repo_root: str) -> str | None:
    from codefence import safeio

    result = safeio.read_regular_file(os.path.join(repo_root, SNAPSHOT_REL))
    return result.data.decode("utf-8", "replace") if result.data is not None else None


# ------------------------------------------------------------------ the engine

def _cycles_at_base(repo_root: str, base_ref: str, graph: ArchitectureGraph, changed: set[str]) -> set[frozenset[str]] | None:
    """Member sets of the import cycles that existed at `base_ref`; None if that cannot be reconstructed (then every
    cycle is reported, the safe direction). Only changed files can differ from the base, so the base graph is the
    current one with each changed file re-read from `base_ref` (absent there: it is new, so it is dropped)."""
    from codefence.repo_intel import ArchitectureGraph as _Graph, _parse_source

    by_posix = {_posix(k): k for k in graph.files}
    files = dict(graph.files)
    for path in changed:
        text = show_file_at_ref(repo_root, base_ref, path)
        key = by_posix.get(path, path)
        if text is None:
            files.pop(key, None)
        else:
            files[path] = _parse_source(path, text)
            if key != path:
                files.pop(key, None)
    base = _Graph(repo_root=repo_root, files=files)
    try:
        edges = build_edges(base)
    except Exception:  # pragma: no cover - defensive: an unusual graph must never hide a cycle
        return None
    return {frozenset(c) for c in strongly_connected_components({_posix(p) for p in files}, edges.eager) if len(c) >= 2}


def analyze_architecture(
    repo_root: str, changed_paths: list[str], graph: ArchitectureGraph, cfg: Any, base_ref: str = "HEAD",
    trust_working_tree_snapshot: bool = False,
) -> ArchitectureReport:
    report = ArchitectureReport()
    changed = {_posix(p) for p in changed_paths if p.endswith(".py")}
    layers = parse_layers(cfg.get("architecture.layers", []))
    forbidden = parse_forbidden(cfg.get("architecture.forbidden_imports", []))
    check_cycles = bool(cfg.get("architecture.check_cycles", True))
    drift_enabled = bool(cfg.get("architecture.check_drift", True))

    need_edges = bool(layers or forbidden or check_cycles or drift_enabled)
    if not need_edges or not changed:
        return report
    edges = build_edges(graph)

    # --- CF014 layering / forbidden imports
    if layers or forbidden:
        report.checks_run.append("layering")
        seen: set[tuple[str, str]] = set()
        for src, dst in sorted(edges.all):
            if src not in changed or (src, dst) in seen:
                continue
            reason = None
            detail = ""
            sl, dl = layer_of(src, layers), layer_of(dst, layers)
            if sl is not None and dl is not None and sl.name != dl.name and dl.name not in sl.may_import:
                allowed = ", ".join(sorted(sl.may_import)) or "nothing else"
                detail = f"Layer '{sl.name}' may import: {allowed}; '{dl.name}' is not among them."
                reason = ""
            for rule in forbidden:
                if path_matches(rule.source, src) and path_matches(rule.target, dst):
                    reason = rule.reason
                    detail = detail or "Matches a forbidden_imports rule."
                    break
            if reason is not None:
                seen.add((src, dst))
                report.violations.append(ArchitectureViolation("layering", src, dst, reason=reason, detail=detail))

    # --- CF015 cycles
    if check_cycles:
        report.checks_run.append("cycles")
        touching = [comp for comp in strongly_connected_components({_posix(p) for p in graph.files}, edges.eager)
                    if len(comp) >= 2 and any(m in changed for m in comp)]
        # A cycle that already existed at the base ref (same member set) is pre-existing debt, not this change's.
        existing = _cycles_at_base(repo_root, base_ref, graph, changed) if touching else None
        skipped = 0
        for comp in touching:
            if existing is not None and frozenset(comp) in existing:
                skipped += 1
                continue
            for member in comp:
                if member in changed:
                    report.violations.append(ArchitectureViolation("cycle", member, members=tuple(comp)))
        if skipped:
            report.notes.append(f"{skipped} import cycle(s) touching changed files already existed at {base_ref} and were "
                                f"not reported as introduced by this change.")

    # --- CF016 drift against the reviewed snapshot
    if drift_enabled:
        committed = show_file_at_ref(repo_root, base_ref, SNAPSHOT_REL)
        working = _read_working_snapshot(repo_root)
        text = None
        if trust_working_tree_snapshot and working is not None:
            # An explicit choice by whoever runs the CLI (local work): the working tree wins.
            text, report.snapshot_status = working, "working-tree-trusted"
        elif committed is not None:
            text, report.snapshot_status = committed, "committed"
        elif working is not None:
            report.snapshot_status = "pending"
            report.notes.append(
                f"{SNAPSHOT_REL} exists only in the working tree, so drift was NOT checked: only a snapshot "
                f"committed at {base_ref} is trusted (an agent must not be able to approve its own new "
                f"dependencies). Review and commit it, or pass --trust-working-tree-exceptions for local use."
            )
        if text is not None:
            known, problem = parse_snapshot(text)
            if known is None:
                report.snapshot_status = "invalid"
                report.problems.append(f"{SNAPSHOT_REL} is unusable ({problem}), so architecture drift was NOT "
                                       f"checked. Regenerate it with `cf architecture snapshot` and commit it.")
            else:
                report.checks_run.append("drift")
                emitted: set[tuple[str, str]] = set()
                for src, dst in sorted(edges.all):
                    if src not in changed:
                        continue
                    ue = (unit_of(src, layers), unit_of(dst, layers))
                    if ue[0] == ue[1] or ue in known or ue in emitted:
                        continue
                    emitted.add(ue)
                    report.violations.append(
                        ArchitectureViolation("drift", src, dst, detail=f"{ue[0]} → {ue[1]}")
                    )
    return report
