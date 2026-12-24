"""
Normalized findings: one flat, rule-addressable record per problem.

The individual engines (security, change, complexity, tests) each report in
their own shape. This module maps every one of those shapes onto a single
`Finding` that carries:

  * `rule_id`      -- stable ID from rules.py (CF001...), machine-addressable
  * `fingerprint`  -- stable identity of *this* finding across scans
  * `file`/`line`  -- where it is, when it has a location
  * `level`        -- error | warning | note

Fingerprints
------------
A fingerprint answers "is this the same finding as last time?" It is what
suppressions, baselines and SARIF deduplication need. So it is built from
what the finding IS (rule + file + symbol/package/pattern), and
deliberately NOT from where it currently sits:

  * line numbers are excluded -- adding an import above a finding must not
    make it a "new" finding;
  * counts and wording are excluded -- "5 new files" vs "6 new files" is
    the same scope finding;
  * secret fingerprints use the already-redacted excerpt, so no secret
    material is ever hashed or stored.

Two findings with identical identity in one scan (e.g. the same bandit rule
firing twice in one file) are told apart by occurrence order, so the first
keeps the plain fingerprint and a later-added twin cannot disturb it.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from codefence.rules import RULES

FINGERPRINT_LENGTH = 16
_SAST_LEVELS = {"high": "error", "medium": "warning", "low": "note"}


_PLACEHOLDER_FILE = "(modified file diff)"   # what change_engine uses when a new dependency came from a tracked diff


def normalize_path(path: str | None) -> str | None:
    """Canonical repo-relative POSIX form of a path that came from the
    filesystem or git. Only the platform's own separator is rewritten: on
    POSIX a backslash is a legal filename character (`back\\slash.py` is a
    real, different file from `back/slash.py`), so it must be left alone or
    findings would point at -- and exceptions could match -- the wrong file.
    The engine's placeholder for "no real file" maps to None."""
    if not path or path == _PLACEHOLDER_FILE:
        return None
    p = path.replace(os.sep, "/") if os.sep != "/" else path
    while p.startswith("./"):
        p = p[2:]
    return p or None


def normalize_pattern(pattern: str | None) -> str | None:
    """Like normalize_path, for a path/glob a human TYPED into policy. Policy
    files are shared across operating systems, so a backslash there is always
    read as a separator."""
    if not pattern:
        return None
    p = pattern.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p or None


def severity_for(rule: Any, level: str) -> str:
    """Spec §9 severity from the rule and the finding's level: critical = a hard boundary (a rule that can never be
    suppressed); high = other errors; medium = warnings; low = notes. No rule is 'informational' today."""
    if not rule.suppressible:
        return "critical"
    return {"error": "high", "warning": "medium", "note": "low"}.get(level, "low")


@dataclass
class Finding:
    rule_id: str
    kind: str
    message: str
    level: str
    fingerprint: str
    file: str | None = None
    line: int | None = None
    suppression: dict[str, Any] | None = None
    # "introduced" by this change, or "preexisting" (matched the reviewed baseline). Spec §9.
    origin: str = "introduced"
    # The engine-native object this came from. Used to remove a suppressed
    # finding from the report before the Decision Engine sees it.
    source: Any = field(default=None, repr=False, compare=False)

    @property
    def rule_name(self) -> str:
        return RULES[self.rule_id].name

    @property
    def suppressible(self) -> bool:
        return RULES[self.rule_id].suppressible

    @property
    def baselinable(self) -> bool:
        """Hard boundaries and change-shaped rules can never be hidden in a baseline."""
        rule = RULES[self.rule_id]
        return rule.suppressible and rule.baselinable

    def to_dict(self) -> dict[str, Any]:
        rule = RULES[self.rule_id]
        d: dict[str, Any] = {
            "rule_id": self.rule_id, "rule_name": self.rule_name, "level": self.level,
            "message": self.message, "file": self.file, "line": self.line,
            "fingerprint": self.fingerprint, "suppressible": self.suppressible,
            # Spec §9 record. `evidence` is the (already redacted) message; the engine-specific lists under
            # `structured_findings` carry the per-type detail, e.g. the redacted excerpt.
            "title": rule.name.replace("-", " ").capitalize(),
            "domain": rule.category,
            "severity": severity_for(rule, self.level),
            "confidence": rule.confidence,
            "location": {"file": self.file, "line": self.line},
            "evidence": self.message,
            "impact": rule.impact,
            "recommendation": rule.remediation,
            "references": list(rule.references),
            "policy_id": rule.policy_key,
            "baselinable": self.baselinable,
            "introduced_or_preexisting": self.origin,
        }
        if self.suppression is not None:
            d["suppression"] = self.suppression
        return d


@dataclass(frozen=True)
class _Kind:
    rule_id: str
    identity: Callable[[Any], tuple[str, ...]]   # what the finding IS (no line numbers/counts)
    file: Callable[[Any], str | None]
    line: Callable[[Any], int | None]
    message: Callable[[Any], str]
    level: Callable[[Any], str] | None = None    # None -> the rule's default level


def _line(n: int | None) -> int | None:
    return n if isinstance(n, int) and n > 0 else None


KINDS: dict[str, _Kind] = {
    "secret": _Kind(
        "CF001",
        identity=lambda f: (normalize_path(f.file) or "", f.pattern_name, f.excerpt),
        file=lambda f: normalize_path(f.file), line=lambda f: _line(f.lineno),
        message=lambda f: f"Possible secret ({f.pattern_name}) in {f.file}:{f.lineno} — {f.excerpt}",
    ),
    "heuristic_secret": _Kind(
        "CF018",
        identity=lambda f: (normalize_path(f.file) or "", f.pattern_name, f.excerpt),
        file=lambda f: normalize_path(f.file), line=lambda f: _line(f.lineno),
        message=lambda f: f"Possible hard-coded credential ({f.pattern_name}, heuristic) in {f.file}:{f.lineno} — {f.excerpt}",
    ),
    "protected_file": _Kind(
        "CF002",
        identity=lambda p: (normalize_path(p.path) or "", p.matched_pattern or ""),
        file=lambda p: normalize_path(p.path), line=lambda p: None,
        message=lambda p: f"Protected file changed (contents never read): {p.path}",
    ),
    "missing_tests": _Kind(
        "CF003",
        identity=lambda t: (t.message,),
        file=lambda t: None, line=lambda t: None, message=lambda t: t.message,
    ),
    "scope": _Kind(
        "CF004",
        identity=lambda s: (s.kind or s.message,),
        file=lambda s: None, line=lambda s: None, message=lambda s: s.message,
    ),
    "duplication": _Kind(
        "CF005",
        identity=lambda d: (d.kind, normalize_path(d.new_file) or "", d.new_symbol,
                            normalize_path(d.existing_file) or "", d.existing_symbol),
        file=lambda d: normalize_path(d.new_file), line=lambda d: None, message=lambda d: d.message(),
    ),
    "new_dependency": _Kind(
        "CF006",
        identity=lambda d: (d.package.lower(),),
        file=lambda d: normalize_path(d.file), line=lambda d: None, message=lambda d: d.message(),
    ),
    "sast": _Kind(
        "CF008",
        identity=lambda f: (normalize_path(f.file) or "", f.test_id, f.issue),
        file=lambda f: normalize_path(f.file), line=lambda f: _line(f.lineno),
        message=lambda f: f"[{f.scanner}:{f.test_id}] {f.severity.upper()} {f.file}:{f.lineno} — {f.issue}",
        level=lambda f: _SAST_LEVELS.get(f.severity, "warning"),
    ),
    "missing_auth": _Kind(
        "CF009",
        identity=lambda f: (normalize_path(f.file) or "", f.function),
        file=lambda f: normalize_path(f.file), line=lambda f: _line(f.lineno), message=lambda f: f.message(),
    ),
    "vulnerable_dependency": _Kind(
        "CF010",
        identity=lambda d: (d.package.lower(), d.vuln_id),
        file=lambda d: "requirements.txt", line=lambda d: None, message=lambda d: d.message(),
    ),
    "complexity": _Kind(
        "CF011",
        identity=lambda f: (normalize_path(f.file) or "", f.function),
        file=lambda f: normalize_path(f.file), line=lambda f: _line(f.lineno), message=lambda f: f.message(),
    ),
    "unscannable": _Kind(
        "CF013",
        identity=lambda u: (u.path,),
        file=lambda u: normalize_path(u.path), line=lambda u: None, message=lambda u: u.message(),
    ),
    "layering": _Kind(
        "CF014",
        identity=lambda v: (normalize_path(v.file) or "", normalize_path(v.target) or ""),
        file=lambda v: normalize_path(v.file), line=lambda v: None, message=lambda v: v.message(),
    ),
    "cycle": _Kind(
        "CF015",
        identity=lambda v: (normalize_path(v.file) or "", *v.members),
        file=lambda v: normalize_path(v.file), line=lambda v: None, message=lambda v: v.message(),
    ),
    "drift": _Kind(
        "CF016",
        identity=lambda v: (v.detail,),
        file=lambda v: normalize_path(v.file), line=lambda v: None, message=lambda v: v.message(),
    ),
    "check_incomplete": _Kind(
        "CF017",
        identity=lambda t: ("test-suite",),
        file=lambda t: None, line=lambda t: None,
        message=lambda t: f"Test suite did not complete: {t.inconclusive_reason}.",
    ),
    "tests_failed": _Kind(
        "CF012",
        identity=lambda t: ("test-suite",),
        file=lambda t: None, line=lambda t: None,
        message=lambda t: f"Test suite failed: {t.failed} failed, {t.errors} errored, {t.passed} passed.",
    ),
}

# Production-readiness rules (CF019+) share one finding shape (ReadinessFinding); one kind per rule keeps rule IDs exact.
for _rid, _rule in RULES.items():
    if _rule.engine == "readiness":
        KINDS[f"readiness_{_rid.lower()}"] = _Kind(
            _rid,
            identity=lambda f: (normalize_path(f.file) or "", f.key),
            file=lambda f: normalize_path(f.file), line=lambda f: _line(f.line),
            message=lambda f: f.message(),
            level=lambda f: f.effective_level,
        )


def readiness_kinds() -> list[tuple[str, str]]:
    """[(rule_id, kind)] for every production-readiness rule, in rule order."""
    return [(rid, f"readiness_{rid.lower()}") for rid in sorted(RULES) if RULES[rid].engine == "readiness"]


def readiness_records(readiness) -> list[dict[str, Any]]:
    """Feedback-loop records for every readiness finding (rule_id + fingerprint on each)."""
    out: list[dict[str, Any]] = []
    if readiness is None:
        return out
    for rid, kind in readiness_kinds():
        out += records_for(kind, readiness.of_rule(rid))
    return out


# structured_findings key -> kind (the Feedback Loop payload's section names)
STRUCTURED_KEY_TO_KIND = {
    "duplications": "duplication",
    "new_dependencies": "new_dependency",
    "scope_findings": "scope",
    "missing_auth": "missing_auth",
    "vulnerable_dependencies": "vulnerable_dependency",
    "sast_findings": "sast",
    "secret_findings": "secret",
    "heuristic_secret_findings": "heuristic_secret",
    "complexity_violations": "complexity",
    "test_coverage_gaps": "missing_tests",
    "unscanned_files": "unscannable",
    "layering_violations": "layering",
    "dependency_cycles": "cycle",
    "architecture_drift": "drift",
}


def _digest(rule_id: str, identity: tuple[str, ...], occurrence: int) -> str:
    h = hashlib.sha256("\x1f".join((rule_id, *identity)).encode("utf-8", "surrogateescape"))
    if occurrence:
        h.update(f"\x1f#{occurrence}".encode("utf-8"))
    return h.hexdigest()[:FINGERPRINT_LENGTH]


_STAMP = "_cf_fingerprint"


def fingerprints_for(kind: str, objs: list[Any]) -> list[str]:
    """Fingerprints for `objs`, in the same order as `objs`.

    Objects already stamped by build_findings keep their stamped value. That
    matters when one of two identical findings is suppressed: re-deriving
    occurrence numbers from the *remaining* list would renumber the
    survivor, and its fingerprint would differ between `rule_findings` and
    `structured_findings` within the same scan.
    """
    if objs and all(hasattr(o, _STAMP) for o in objs):
        return [getattr(o, _STAMP) for o in objs]
    spec = KINDS[kind]
    idents = [spec.identity(o) for o in objs]
    # Order duplicates by position in the file, then arrival order, so the
    # occurrence index does not depend on the order an engine happened to emit.
    order = sorted(range(len(objs)), key=lambda i: (spec.file(objs[i]) or "", spec.line(objs[i]) or 0, i))
    seen: dict[tuple[str, ...], int] = {}
    out = [""] * len(objs)
    for i in order:
        n = seen.get(idents[i], 0)
        seen[idents[i]] = n + 1
        out[i] = _digest(spec.rule_id, idents[i], n)
    return out


def records_for(kind: str, objs: list[Any]) -> list[dict[str, Any]]:
    """Engine records as plain dicts, plus `rule_id` and `fingerprint`
    (the structured Feedback Loop payload)."""
    spec = KINDS[kind]
    return [
        {**asdict(o), "rule_id": spec.rule_id, "fingerprint": fp}
        for o, fp in zip(objs, fingerprints_for(kind, objs))
    ]


def _make(kind: str, objs: list[Any]) -> list[Finding]:
    spec = KINDS[kind]
    level_default = RULES[spec.rule_id].level
    fps = fingerprints_for(kind, objs)
    for o, fp in zip(objs, fps):
        try:
            setattr(o, _STAMP, fp)
        except AttributeError:  # pragma: no cover - frozen/slots object: fall back to re-derivation
            pass
    return [
        Finding(
            rule_id=spec.rule_id, kind=kind, message=spec.message(o),
            level=spec.level(o) if spec.level else level_default,
            fingerprint=fp, file=spec.file(o), line=spec.line(o), source=o,
        )
        for o, fp in zip(objs, fps)
    ]


def build_findings(
    security, changes, tests, coverage_findings, blocked_context, complexity_findings, architecture=None,
    readiness=None,
) -> list[Finding]:
    """Flatten every engine report into one deterministic list of Findings."""
    out: list[Finding] = []
    out += _make("secret", [f for f in security.secret_findings if not f.is_heuristic])
    out += _make("heuristic_secret", [f for f in security.secret_findings if f.is_heuristic])
    out += _make("protected_file", list(blocked_context))
    out += _make("missing_tests", list(coverage_findings))
    out += _make("scope", list(changes.scope_findings))
    out += _make("duplication", list(changes.duplications))
    out += _make("new_dependency", list(changes.new_dependencies))
    out += _make("sast", list(security.sast_findings))
    out += _make("missing_auth", list(security.missing_auth))
    out += _make("vulnerable_dependency", list(security.vulnerable_dependencies))
    out += _make("complexity", list(complexity_findings or []))
    out += _make("unscannable", list(getattr(security, "unscanned_files", []) or []))
    if architecture is not None:
        for kind in ("layering", "cycle", "drift"):
            out += _make(kind, architecture.of_kind(kind))
    if readiness is not None:
        for rid, kind in readiness_kinds():
            out += _make(kind, readiness.of_rule(rid))
    if tests.inconclusive_reason:
        out += _make("check_incomplete", [tests])
    elif tests.ran and not tests.all_passed:
        out += _make("tests_failed", [tests])
    out.sort(key=lambda f: (f.rule_id, f.file or "", f.line or 0, f.fingerprint))
    return out
