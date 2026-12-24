"""
Findings baseline (spec roadmap item 4): adopt CodeFence on a repository that already has
problems, and fail only on the NEW ones.

A baseline is NOT a suppression. They are separate mechanisms with separate meaning:

  * a SUPPRESSION (suppression.py) is a deliberate decision to accept one risk, with a reason and
    an optional expiry;
  * the BASELINE is a snapshot of "what was already there when we adopted the tool". It carries no
    judgement that the findings are acceptable, only that they are not new.

Safety properties (each has a test):

  * Hard boundaries and change-shaped rules are never baselined (Rule.baselinable): a secret, a
    failing test suite, an unfinished check or an oversized diff always reaches a human.
  * An entry matches ONE finding: same rule AND same fingerprint. There are no wildcards, so a
    baseline cannot grow into a blanket exception.
  * Like policy and exceptions, only a baseline COMMITTED at the base ref takes effect. `.codefence/`
    is not part of the diff, so otherwise an agent could add its own new findings to the baseline.
    A working-tree-only baseline is reported as pending and not applied.
  * Baselined findings are never hidden: they are listed in the report (`baselined_findings`), and
    `--no-baseline` makes every one of them count again.
  * `cf baseline update` only REMOVES resolved entries unless `--add-new` is given, so the baseline
    can shrink on its own but can only grow by an explicit, reviewable act.
  * An unreadable committed baseline is reported (and the scan is not approved on a false premise:
    its findings simply count), never silently treated as "everything is baselined".
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any

from codefence.config import CodeFenceConfig
from codefence.findings import FINGERPRINT_LENGTH, Finding
from codefence.git_integration import _empty_tree, get_diff, show_file_at_ref
from codefence.rules import RULES

BASELINE_REL = ".codefence/baseline.json"
BASELINE_FORMAT = 1
_HEX = set("0123456789abcdef")


@dataclass(frozen=True)
class BaselineEntry:
    rule: str
    fingerprint: str
    file: str | None = None
    message: str = ""

    @property
    def key(self) -> tuple[str, str]:
        return (self.rule, self.fingerprint)

    def to_dict(self) -> dict[str, Any]:
        return {"rule": self.rule, "fingerprint": self.fingerprint, "file": self.file, "message": self.message}


@dataclass
class BaselineSet:
    entries: list[BaselineEntry] = field(default_factory=list)   # effective (committed, or trusted working tree)
    status: str = "none"          # none | committed | working-tree-trusted | pending | invalid | disabled
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def keys(self) -> set[tuple[str, str]]:
        return {e.key for e in self.entries}


# ------------------------------------------------------------------ (de)serialisation

def parse_baseline(text: str) -> tuple[list[BaselineEntry] | None, list[str]]:
    """-> (entries, problems). entries is None when the file as a whole is unusable. Individual
    bad entries are dropped and reported (a dropped entry makes its finding count: fail safe)."""
    try:
        data = json.loads(text)
    except ValueError as exc:
        return None, [f"not valid JSON ({exc})"]
    if not isinstance(data, dict) or data.get("format") != BASELINE_FORMAT:
        return None, [f"unsupported or missing 'format' (expected {BASELINE_FORMAT})"]
    raw = data.get("entries")
    if not isinstance(raw, list):
        return None, ["'entries' must be a list"]
    entries: list[BaselineEntry] = []
    problems: list[str] = []
    for i, item in enumerate(raw, start=1):
        where = f"entry #{i}"
        if not isinstance(item, dict):
            problems.append(f"{where}: must be an object; ignored")
            continue
        unknown = sorted(set(item) - {"rule", "fingerprint", "file", "message"})
        if unknown:
            problems.append(f"{where}: unknown key(s) {', '.join(map(str, unknown))}; ignored")
            continue
        rule, fp = item.get("rule"), item.get("fingerprint")
        if not isinstance(rule, str) or rule not in RULES:
            problems.append(f"{where}: unknown rule {rule!r}; ignored")
            continue
        if not RULES[rule].suppressible or not RULES[rule].baselinable:
            problems.append(f"{where}: {rule} can never be baselined; ignored")
            continue
        if not isinstance(fp, str) or len(fp) != FINGERPRINT_LENGTH or not set(fp) <= _HEX:
            problems.append(f"{where}: fingerprint must be {FINGERPRINT_LENGTH} lowercase hex characters; ignored")
            continue
        f, m = item.get("file"), item.get("message", "")
        if (f is not None and not isinstance(f, str)) or not isinstance(m, str):
            problems.append(f"{where}: 'file'/'message' have the wrong type; ignored")
            continue
        entries.append(BaselineEntry(rule, fp, f, m[:200]))
    return entries, problems


def serialise(entries: list[BaselineEntry]) -> str:
    ordered = sorted(set(entries), key=lambda e: (e.rule, e.file or "", e.fingerprint))
    doc = {"format": BASELINE_FORMAT, "entries": [e.to_dict() for e in ordered]}
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def baseline_path(cfg: CodeFenceConfig) -> str:
    return os.path.join(cfg.repo_root, BASELINE_REL)


def _read_working(cfg: CodeFenceConfig) -> str | None:
    from codefence import safeio

    r = safeio.read_regular_file(baseline_path(cfg))
    return r.data.decode("utf-8", "replace") if r.data is not None else None


def write_baseline(cfg: CodeFenceConfig, entries: list[BaselineEntry]) -> str:
    path = baseline_path(cfg)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(serialise(entries))
    os.replace(tmp, path)
    return path


# ------------------------------------------------------------------ loading (scan time)

def load_baseline(cfg: CodeFenceConfig, base_ref: str, trust_working_tree: bool = False, enabled: bool = True) -> BaselineSet:
    result = BaselineSet()
    if not enabled or not cfg.get("baseline.enabled", True):
        result.status = "disabled"
        return result
    committed = show_file_at_ref(cfg.repo_root, base_ref, BASELINE_REL)
    working = _read_working(cfg)
    text = None
    if trust_working_tree and working is not None:
        text, result.status = working, "working-tree-trusted"
    elif committed is not None:
        text, result.status = committed, "committed"
    elif working is not None:
        result.status = "pending"
        result.notes.append(
            f"{BASELINE_REL} exists only in the working tree, so it was NOT applied: only a baseline committed at "
            f"{base_ref} is trusted (an agent must not be able to hide its own findings). Review and commit it, "
            f"or pass --trust-working-tree-exceptions for local use."
        )
    if text is not None:
        entries, problems = parse_baseline(text)
        result.problems = problems
        if entries is None:
            result.status = "invalid"
            result.entries = []
        else:
            result.entries = entries
    return result


def apply_baseline(findings: list[Finding], baseline: BaselineSet) -> tuple[list[Finding], list[Finding], list[BaselineEntry]]:
    """-> (active, baselined, stale_entries). Stale = baseline entries that matched nothing in THIS
    scan. (For a diff scan that is normal -- most of the repo is not in the diff -- so it is only
    informative; `cf baseline diff` computes true staleness over the whole repository.)"""
    keys = baseline.keys
    active: list[Finding] = []
    baselined: list[Finding] = []
    matched: set[tuple[str, str]] = set()
    for f in findings:
        if f.baselinable and (f.rule_id, f.fingerprint) in keys:
            f.suppression = None
            f.origin = "preexisting"
            baselined.append(f)
            matched.add((f.rule_id, f.fingerprint))
        else:
            active.append(f)
    stale = [e for e in baseline.entries if e.key not in matched]
    return active, baselined, stale


# ------------------------------------------------------------------ whole-repository analysis

def collect_repo_findings(cfg: CodeFenceConfig, base_ref: str = "HEAD") -> tuple[list[Finding], list[Finding]]:
    """-> (baselinable findings, hard-boundary findings that were refused). The whole tree is analysed
    as if it were one big added change (diff against git's empty tree). Tests are not run
    (CF012/CF017 are never baselined anyway)."""
    from codefence.pipeline import run_engines

    repo_root = cfg.repo_root
    boundary = cfg.build_confidentiality_boundary()
    diff = get_diff(repo_root, base_ref=_empty_tree(repo_root))
    _, blocked = boundary.filter_paths_on_disk(repo_root, diff.changed_paths)
    graph = cfg.build_graph(boundary)
    engines = run_engines(cfg, diff, base_ref, boundary, blocked, graph, run_test_suite=False, compare_to_base=False)
    kept = [f for f in engines.findings if f.baselinable]
    # Hard boundaries (e.g. a secret already in the tree) are reported to the caller, never baselined.
    refused = [f for f in engines.findings if not f.baselinable and f.rule_id not in ("CF003", "CF004")]
    return kept, refused


def entries_from_findings(findings: list[Finding]) -> list[BaselineEntry]:
    return [BaselineEntry(f.rule_id, f.fingerprint, f.file, f.message[:200]) for f in findings]


@dataclass
class BaselineDiff:
    new: list[Finding]                     # in the repo now, not in the baseline
    resolved: list[BaselineEntry]          # in the baseline, no longer in the repo
    unchanged: int


def compare(current: list[Finding], baseline: BaselineSet) -> BaselineDiff:
    keys = baseline.keys
    now = {(f.rule_id, f.fingerprint) for f in current}
    return BaselineDiff(
        new=[f for f in current if (f.rule_id, f.fingerprint) not in keys],
        resolved=[e for e in baseline.entries if e.key not in now],
        unchanged=len(keys & now),
    )
