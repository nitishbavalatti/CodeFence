"""
Suppression / accepted risk.

A real project has legitimate exceptions ("pipeline.py is an intentional
orchestration module"). This module lets a team record them -- but because
CodeFence exists to stop an AI agent from waiving its own engineering
standards, the mechanism is built so that it cannot become that loophole:

1. **Hard boundaries are not suppressible.** CF001 (secret), CF002
   (protected file), CF007 (prompt injection) and CF012 (tests failed)
   can't be waived by an exception or by `--ignore`. They are rejected at
   load time and reported, never silently honored.

2. **An exception must say why.** `reason` is required and non-empty.
   `expires` (optional but encouraged) makes an exception stop applying
   on a date, so accepted risk can't quietly become permanent.

3. **Typos can't widen an exception.** An entry with an unknown key is
   invalid and NOT applied. Otherwise `fingerprnt: ...` would silently turn
   a one-finding exception into a rule-wide one.

4. **An agent can't grant itself an exception.** `.codefence/` is excluded
   from the diff, so an agent could otherwise add an exception and
   CodeFence would never see the edit. By default only exceptions that are
   already committed at the base ref take effect. Ones that exist only in
   the working tree are "pending": reported to the user, not applied.
   (`trust_working_tree=True`, the CLI's `--trust-working-tree-exceptions`,
   is a deliberate choice made by whoever runs the CLI, for local use.)

5. **Never silent.** Suppressed findings are listed in the report and SARIF
   (with their reason), and the decision text states how many were
   suppressed. Suppression changes the verdict, never its visibility.

Exceptions live in two places, merged: a hand-edited `exceptions:` list in
`.codefence/policy.yaml`, and `.codefence/exceptions.yaml`, which
`cf ignore` manages (so the tool never rewrites -- and never strips the
comments from -- the hand-edited policy file).
"""

from __future__ import annotations

import datetime as _dt
import fnmatch
import os
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

import yaml

from codefence.yamlutil import YamlTooComplex, safe_load_limited

from codefence.config import CodeFenceConfig
from codefence.findings import Finding, FINGERPRINT_LENGTH, normalize_pattern
from codefence.git_integration import show_file_at_ref
from codefence.rules import RULES, get_rule

_ALLOWED_KEYS = {"rule", "path", "fingerprint", "reason", "expires", "added"}
_FP_RE = re.compile(rf"^[0-9a-f]{{{FINGERPRINT_LENGTH}}}$")
POLICY_REL = ".codefence/policy.yaml"
EXCEPTIONS_REL = ".codefence/exceptions.yaml"


@dataclass(frozen=True)
class ExceptionEntry:
    rule: str
    reason: str
    path: str | None = None
    fingerprint: str | None = None
    expires: _dt.date | None = None
    source: str = "policy"

    def identity(self) -> tuple:
        """Everything that defines what the exception does. Two entries with
        the same identity are the same exception; `source` is bookkeeping."""
        return (self.rule, self.path, self.fingerprint, self.reason, self.expires)

    def describe(self) -> str:
        target = self.fingerprint and f"fingerprint {self.fingerprint}" or self.path or "everywhere (rule-wide)"
        exp = f", expires {self.expires.isoformat()}" if self.expires else ""
        return f"{self.rule} @ {target}{exp}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule, "path": self.path, "fingerprint": self.fingerprint,
            "reason": self.reason, "expires": self.expires.isoformat() if self.expires else None,
            "source": self.source,
        }


@dataclass
class ExceptionSet:
    effective: list[ExceptionEntry] = field(default_factory=list)   # will be applied
    pending: list[ExceptionEntry] = field(default_factory=list)     # in working tree only; NOT applied
    problems: list[str] = field(default_factory=list)               # invalid entries / unreadable files
    expired: list[ExceptionEntry] = field(default_factory=list)     # filled by apply_exceptions


# ------------------------------------------------------------------ parsing

def _parse_date(value: Any) -> _dt.date:
    if isinstance(value, _dt.datetime):
        return value.date()
    if isinstance(value, _dt.date):
        return value
    if isinstance(value, str):
        return _dt.date.fromisoformat(value.strip())
    raise ValueError(f"unsupported date value {value!r}")


def validate_rule_for_suppression(rule_id: str) -> str | None:
    """Error message if `rule_id` can't be suppressed, else None."""
    rule = get_rule(rule_id)
    if rule is None:
        known = ", ".join(sorted(RULES))
        return f"unknown rule {rule_id!r} (known rules: {known})"
    if not rule.suppressible:
        return (f"{rule.id} ({rule.name}) is a hard boundary and cannot be suppressed; "
                f"it must always reach a human")
    return None


def parse_exceptions(raw: Any, source: str) -> tuple[list[ExceptionEntry], list[str]]:
    """Validate a raw `exceptions:` list. Invalid entries are dropped (never
    applied) and reported in `problems`."""
    if raw is None:
        return [], []
    if not isinstance(raw, list):
        return [], [f"{source}: 'exceptions' must be a list, got {type(raw).__name__}; none applied"]

    entries: list[ExceptionEntry] = []
    problems: list[str] = []
    for i, item in enumerate(raw, start=1):
        where = f"{source} exception #{i}"
        if not isinstance(item, dict):
            problems.append(f"{where}: must be a mapping; ignored")
            continue
        unknown = sorted(set(item) - _ALLOWED_KEYS)
        if unknown:
            problems.append(f"{where}: unknown key(s) {', '.join(map(str, unknown))}; ignored "
                            f"(a typo must not silently widen an exception)")
            continue
        rule = item.get("rule")
        if not isinstance(rule, str) or not rule.strip():
            problems.append(f"{where}: 'rule' is required; ignored")
            continue
        rule = rule.strip().upper()
        err = validate_rule_for_suppression(rule)
        if err:
            problems.append(f"{where}: {err}; ignored")
            continue
        reason = item.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            problems.append(f"{where} ({rule}): 'reason' is required and must be non-empty; ignored")
            continue
        path = item.get("path")
        if path is not None:
            norm = normalize_pattern(path) if isinstance(path, str) else None
            if not norm:
                problems.append(f"{where} ({rule}): 'path' must be a non-empty string; ignored")
                continue
            path = norm
        fp = item.get("fingerprint")
        if fp is not None and not (isinstance(fp, str) and _FP_RE.match(fp)):
            problems.append(f"{where} ({rule}): 'fingerprint' must be {FINGERPRINT_LENGTH} lowercase hex "
                            f"characters; ignored")
            continue
        expires = None
        if item.get("expires") is not None:
            try:
                expires = _parse_date(item["expires"])
            except (ValueError, TypeError):
                problems.append(f"{where} ({rule}): 'expires' is not a valid date (use YYYY-MM-DD); ignored")
                continue
        entries.append(ExceptionEntry(rule=rule, reason=reason.strip(), path=path,
                                      fingerprint=fp, expires=expires, source=source))
    return entries, problems


def _parse_yaml_exceptions(text: str | None, key: str | None, source: str) -> tuple[list[ExceptionEntry], list[str]]:
    """`key` set: read `data[key]` (policy.yaml); None: read the file's top-level `exceptions`."""
    if not text or not text.strip():
        return [], []
    try:
        data = safe_load_limited(text)
    except YamlTooComplex as exc:
        return [], [f"{source}: too large or complex to load safely ({exc}); no exceptions from it applied"]
    except yaml.YAMLError as exc:
        return [], [f"{source}: could not parse YAML ({str(exc).splitlines()[0]}); no exceptions from it applied"]
    if data is None:
        return [], []
    if not isinstance(data, dict):
        return [], [f"{source}: expected a mapping at the top level; no exceptions from it applied"]
    return parse_exceptions(data.get("exceptions"), source)


# ------------------------------------------------------------------ loading

def _read_text(path: str) -> str | None:
    # safeio: a FIFO or oversized file at this path must not hang or exhaust memory; decoding
    # is BOM/UTF-16 aware and never raises.
    from codefence import safeio
    from codefence.yamlutil import decode_config_bytes

    result = safeio.read_regular_file(path)
    return decode_config_bytes(result.data) if result.data is not None else None


def load_exception_set(
    cfg: CodeFenceConfig,
    base_ref: str,
    trust_working_tree: bool = False,
    cli_ignores: Iterable[str] = (),
) -> ExceptionSet:
    result = ExceptionSet()

    # Working tree: hand-edited policy list + the cf-ignore-managed file.
    # Read the policy FILE, not cfg.get(): cfg.raw is the COMMITTED policy, so
    # exceptions an agent added to the working-tree policy.yaml would be invisible
    # here and could never be reported as pending.
    wt_policy, p1 = _parse_yaml_exceptions(_read_text(cfg.policy_path), None, "policy.yaml")
    wt_file, p2 = _parse_yaml_exceptions(_read_text(cfg.exceptions_path), None, "exceptions.yaml")
    working = wt_policy + wt_file

    if trust_working_tree:
        result.effective = list(working)
        result.problems += p1 + p2
    else:
        # Only what has already been committed at the base ref is trusted.
        base_policy, b1 = _parse_yaml_exceptions(
            show_file_at_ref(cfg.repo_root, base_ref, POLICY_REL), None, f"policy.yaml@{base_ref}")
        base_file, b2 = _parse_yaml_exceptions(
            show_file_at_ref(cfg.repo_root, base_ref, EXCEPTIONS_REL), None, f"exceptions.yaml@{base_ref}")
        base = base_policy + base_file
        result.effective = list(base)
        base_ids = {e.identity() for e in base}
        result.pending = [e for e in working if e.identity() not in base_ids]
        # Problems in committed files are real; problems only in uncommitted
        # edits are still worth surfacing so the author can fix them.
        result.problems += b1 + b2 + p1 + p2

    for raw in cli_ignores:
        rule = (raw or "").strip().upper()
        err = validate_rule_for_suppression(rule)
        if err:
            result.problems.append(f"--ignore {raw}: {err}; still enforced")
            continue
        result.effective.append(ExceptionEntry(rule=rule, reason="--ignore on the command line", source="cli"))

    # de-duplicate problems, keep order
    result.problems = list(dict.fromkeys(result.problems))
    return result


# ------------------------------------------------------------------ applying

def _path_matches(pattern: str, file: str | None) -> bool:
    if file is None:
        return False
    if pattern.endswith("/"):
        return file.startswith(pattern)
    return file == pattern or fnmatch.fnmatchcase(file, pattern)


def _matches(entry: ExceptionEntry, finding: Finding) -> bool:
    if entry.rule != finding.rule_id:
        return False
    if entry.fingerprint is not None and entry.fingerprint != finding.fingerprint:
        return False
    if entry.path is not None and not _path_matches(entry.path, finding.file):
        return False
    return True


def apply_exceptions(
    findings: list[Finding], entries: list[ExceptionEntry], today: _dt.date | None = None,
    expired_out: list[ExceptionEntry] | None = None,
) -> tuple[list[Finding], list[Finding]]:
    """Split findings into (active, suppressed). Expired entries never match
    (and are appended to `expired_out` so the report can say so)."""
    today = today or _dt.date.today()
    live: list[ExceptionEntry] = []
    for e in entries:
        if e.expires is not None and today > e.expires:
            if expired_out is not None:
                expired_out.append(e)
        else:
            live.append(e)

    active: list[Finding] = []
    suppressed: list[Finding] = []
    for f in findings:
        hit = None
        if f.suppressible:   # defence in depth: parse already refuses hard rules
            hit = next((e for e in live if _matches(e, f)), None)
        if hit is None:
            active.append(f)
        else:
            f.suppression = {
                "reason": hit.reason, "source": hit.source,
                "expires": hit.expires.isoformat() if hit.expires else None,
                "matched": hit.describe(),
            }
            suppressed.append(f)
    return active, suppressed


def remove_suppressed_from_reports(
    suppressed: list[Finding], security, changes, coverage_findings, complexity_findings, architecture=None,
    readiness=None,
):
    """Drop suppressed findings from the engine reports so the Decision
    Engine (verdict AND risk score) never sees them. Returns the filtered
    (coverage_findings, complexity_findings) lists; the other two reports
    are filtered in place."""
    gone = {id(f.source) for f in suppressed}

    def keep(items):
        return [x for x in items if id(x) not in gone]

    security.sast_findings = keep(security.sast_findings)
    security.secret_findings = keep(security.secret_findings)
    security.missing_auth = keep(security.missing_auth)
    security.vulnerable_dependencies = keep(security.vulnerable_dependencies)
    security.unscanned_files = keep(security.unscanned_files)
    changes.duplications = keep(changes.duplications)
    changes.new_dependencies = keep(changes.new_dependencies)
    changes.scope_findings = keep(changes.scope_findings)
    if architecture is not None:
        architecture.violations = keep(architecture.violations)
    if readiness is not None:
        readiness.findings = keep(readiness.findings)
    return keep(coverage_findings), keep(complexity_findings or [])


def summarize_suppressed(suppressed: list[Finding]) -> str:
    by_rule: dict[str, int] = {}
    for f in suppressed:
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
    counts = ", ".join(f"{rid}×{n}" for rid, n in sorted(by_rule.items()))
    return (f"{len(suppressed)} finding(s) suppressed by accepted-risk exceptions ({counts}); "
            f"listed under 'suppressed_findings' in the report.")


# ------------------------------------------------------------------ managing the file (cf ignore)

def _load_raw_list(path: str) -> list[Any]:
    text = _read_text(path)
    if not text or not text.strip():
        return []
    try:
        data = safe_load_limited(text)
    except YamlTooComplex as exc:
        raise ValueError(f"{path} is too large or complex to load safely ({exc}); fix or delete it first. Nothing was changed") from None
    except yaml.YAMLError as exc:
        first = str(exc).strip().splitlines()[0] if str(exc).strip() else "syntax error"
        raise ValueError(f"{path} is not valid YAML ({first}); fix or delete it first. Nothing was changed") from None
    if data is None:
        return []
    if not isinstance(data, dict) or not isinstance(data.get("exceptions", []), list):
        raise ValueError(f"{path} is not a valid exceptions file (expected 'exceptions: [...]')")
    return list(data.get("exceptions") or [])


def _write_raw_list(path: str, items: list[Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    header = ("# CodeFence accepted-risk exceptions. Managed by `cf ignore`; safe to edit by hand.\n"
              "# Commit this file: only exceptions committed at the base ref are applied by default.\n")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(header)
        yaml.safe_dump({"exceptions": items}, fh, sort_keys=False)
    os.replace(tmp, path)


def add_exception(
    cfg: CodeFenceConfig, rule: str, reason: str, path: str | None = None,
    fingerprint: str | None = None, expires: _dt.date | None = None,
    today: _dt.date | None = None,
) -> ExceptionEntry:
    """Validate and append one exception to `.codefence/exceptions.yaml`.
    Raises ValueError (nothing is written) if it would be invalid."""
    raw: dict[str, Any] = {"rule": rule, "reason": reason}
    if path:
        raw["path"] = path
    if fingerprint:
        raw["fingerprint"] = fingerprint
    if expires:
        raw["expires"] = expires
    entries, problems = parse_exceptions([raw], "new exception")
    if problems or not entries:
        # parse_exceptions' messages are written for a config file ("exception #3: ...; ignored");
        # trim that framing for a direct `cf ignore` invocation.
        msg = problems[0].split(": ", 1)[-1].removesuffix("; ignored") if problems else "invalid exception"
        raise ValueError(msg)
    entry = entries[0]
    if entry.expires is not None and entry.expires < (today or _dt.date.today()):
        raise ValueError(f"'expires' ({entry.expires.isoformat()}) is already in the past")
    items = _load_raw_list(cfg.exceptions_path)
    stored: dict[str, Any] = {"rule": entry.rule}
    if entry.path:
        stored["path"] = entry.path
    if entry.fingerprint:
        stored["fingerprint"] = entry.fingerprint
    stored["reason"] = entry.reason
    if entry.expires:
        stored["expires"] = entry.expires
    stored["added"] = today or _dt.date.today()
    items.append(stored)
    _write_raw_list(cfg.exceptions_path, items)
    return entry


def list_exceptions(cfg: CodeFenceConfig) -> list[Any]:
    return _load_raw_list(cfg.exceptions_path)


def remove_exception(cfg: CodeFenceConfig, index: int) -> Any:
    """Remove the 1-based `index`-th entry from exceptions.yaml."""
    items = _load_raw_list(cfg.exceptions_path)
    if not 1 <= index <= len(items):
        raise ValueError(f"no exception #{index} (there are {len(items)})")
    removed = items.pop(index - 1)
    _write_raw_list(cfg.exceptions_path, items)
    return removed
