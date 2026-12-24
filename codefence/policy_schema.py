"""
Policy schema validation (spec §16 "versioned, validated, documented, tested" configuration).

The policy file is written by humans and, in the working tree, can be edited by an AI agent.
A wrong *type* or *value* for a key CodeFence reads (`fail_on_severity: "hgih"`,
`block_secrets: "false"`, `complexity_threshold: -3`, a layer that "may import" a layer that does
not exist) must never be silently coerced into something that weakens enforcement. So:

  * errors   -- a known key with an invalid value, or malformed structured config. The policy is
                REJECTED as a whole (fail closed -> exit code 3), exactly like an unparsable file.
  * warnings -- keys CodeFence does not know. Probably a typo (`fail_on_severty`), but rejecting
                them would make a policy written for a newer CodeFence unusable on an older one,
                so they are reported visibly and otherwise ignored.

Only the user's policy file is validated (not the merged defaults): the message then points at
what the person actually wrote.
"""

from __future__ import annotations

from typing import Any, Callable
import re

from codefence.applicability import CONTEXT_FIELDS
from codefence.scoring import MAX_WEIGHT, validate_weights  # noqa: F401

_SEVERITIES = {"low", "medium", "high"}
_MISSING = object()


def _is_bool(v: Any) -> bool:
    return isinstance(v, bool)


def _is_int(min_value: int | None = None) -> Callable[[Any], bool]:
    def check(v: Any) -> bool:
        return isinstance(v, int) and not isinstance(v, bool) and (min_value is None or v >= min_value)
    return check


def _is_positive_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0


# Upper bounds for the `timeouts:` block (seconds). A budget must be BOUNDED: an unbounded or absurd value (999999999,
# `.inf`) would let one hung scanner stall CI or a commit hook for days, which is a de-facto "never time out". Values above
# the cap are rejected as a configuration error (exit 3) rather than silently clamped, so the policy never says one thing
# while CodeFence does another.
TIMEOUT_MAX_SECONDS = {
    "tests_seconds": 3600,       # one hour: a suite slower than this belongs in a dedicated CI job, not a commit gate
    "bandit_seconds": 1800,
    "pip_audit_seconds": 600,
    "llm_seconds": 300,
}


def _bounded_seconds(key: str):
    cap = TIMEOUT_MAX_SECONDS[key]

    def check(v: Any) -> bool:
        return _is_positive_number(v) and v <= cap       # NaN and +/-inf fail the comparison / the > 0 test
    return check


def _is_str(v: Any) -> bool:
    return isinstance(v, str)


def _is_str_list(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def _optional(check: Callable[[Any], bool]) -> Callable[[Any], bool]:
    return lambda v: v is None or check(v)


def _one_of(*values: str) -> Callable[[Any], bool]:
    return lambda v: isinstance(v, str) and v in values


# section -> key -> (validator, human description of what is allowed)
_SCHEMA: dict[str, dict[str, tuple[Callable[[Any], bool], str]]] = {
    # Optional, declared by the developer; informs `cf profile` only and can never loosen enforcement (applicability.py).
    "project": {k: (_optional(_one_of(*allowed)), "one of: " + ", ".join(allowed)) for k, allowed in CONTEXT_FIELDS.items()},
    "security": {
        "semgrep": (_is_bool, "true or false"),
        "detect_secrets": (_is_bool, "true or false"),
        "block_secrets": (_is_bool, "true or false"),
        "require_auth_check": (_is_bool, "true or false"),
        "fail_on_severity": (_one_of(*_SEVERITIES), "one of low, medium, high"),
        "check_vulnerable_dependencies": (_is_bool, "true or false"),
        "test_isolation": (_one_of("auto", "required", "off", "strict"), "one of auto, required, strict, off"),
        "scan_ignored": (_is_str_list, "a list of gitignored path globs"),
        "bandit_skip_in_tests": (lambda v: _is_str_list(v) and all(re.fullmatch(r"B\d{3}", x) for x in v),
                                 "a list of bandit test IDs like B105"),
    },
    "architecture": {
        "prevent_duplication": (_is_bool, "true or false"),
        "structural_duplication": (_is_bool, "true or false"),
        "max_new_files_per_change": (_is_int(0), "an integer >= 0"),
        "check_complexity": (_is_bool, "true or false"),
        "complexity_threshold": (_is_int(1), "an integer >= 1"),
        "complexity_include_tests": (_is_bool, "true or false"),
        "check_cycles": (_is_bool, "true or false"),
        "check_drift": (_is_bool, "true or false"),
        "layers": (lambda v: isinstance(v, list), "a list of layer definitions"),
        "forbidden_imports": (lambda v: isinstance(v, list), "a list of {from, to, reason} rules"),
    },
    "readiness": {"enabled": (_is_bool, "true or false"),
                  "deny_licenses": (_is_str_list, "a list of license identifiers"),
                  "preset": (_one_of("student", "startup", "enterprise"), "student, startup or enterprise"),
                  "rules": (lambda v: isinstance(v, dict), "a mapping of rule IDs to levels"),
                  "domains": (lambda v: isinstance(v, dict), "a mapping of domain IDs to levels"),
                  "thresholds": (lambda v: isinstance(v, dict), "a mapping of rule IDs to counts")},
    "changes": {
        "enforce_minimal_changes": (_is_bool, "true or false"),
        "max_added_lines": (_is_int(0), "an integer >= 0"),
    },
    "dependencies": {"require_approval": (_is_bool, "true or false")},
    "confidentiality": {
        "block_patterns": (_is_str_list, "a list of glob strings"),
        "sensitive_patterns": (_is_str_list, "a list of glob strings"),
        "public_patterns": (_optional(_is_str_list), "a list of glob strings (or unset)"),
    },
    "tests": {"require_tests_for_new_endpoints": (_is_bool, "true or false")},
    "network": {
        "allowed_domains": (_is_str_list, "a list of host globs"),
        "blocked_domains": (_is_str_list, "a list of host globs"),
        "resolve_dns": (_is_bool, "true or false"),
    },
    "llm_reviewer": {
        "enabled": (_is_bool, "true or false"),
        "model": (_is_str, "a model name string"),
        "provider": (_one_of("anthropic", "gemini", "fake", "none"), "one of anthropic, gemini, fake, none"),
    },
    "audit": {
        "backend": (_one_of("sqlite", "postgres"), "sqlite or postgres"),
        "postgres_dsn": (_optional(_is_str), "a connection string (or null)"),
        "retention_days": (_optional(_is_int(1)), "an integer >= 1 (or null to keep everything)"),
        "max_events": (_optional(_is_int(1)), "an integer >= 1 (or null for no cap)"),
        "key_file": (_optional(_is_str), "a path OUTSIDE the repository holding the HMAC key (or null)"),
    },
    "ci": {"fail_on": (_one_of("reject", "revise"), "reject or revise")},
    "performance": {"graph_cache": (_is_bool, "true or false")},
    "timeouts": {
        "external_seconds": (lambda v: _is_positive_number(v) and v <= 240, "seconds > 0 and <= 240"),
        "tests_seconds": (_bounded_seconds("tests_seconds"), f"a number of seconds > 0 and <= {TIMEOUT_MAX_SECONDS['tests_seconds']}"),
        "bandit_seconds": (_bounded_seconds("bandit_seconds"), f"a number of seconds > 0 and <= {TIMEOUT_MAX_SECONDS['bandit_seconds']}"),
        "pip_audit_seconds": (_bounded_seconds("pip_audit_seconds"), f"a number of seconds > 0 and <= {TIMEOUT_MAX_SECONDS['pip_audit_seconds']}"),
        "llm_seconds": (_bounded_seconds("llm_seconds"), f"a number of seconds > 0 and <= {TIMEOUT_MAX_SECONDS['llm_seconds']}"),
    },
    "baseline": {"enabled": (_is_bool, "true or false")},
    "scoring": {"weights": (lambda v: v is None or not validate_weights(v), "a mapping of weight name to an integer 0-100 (see codefence/scoring.py)")},
    "permissions": {"review_write_patterns": (_is_str_list, "a list of path globs whose modification needs human review")},
}
_TOP_LEVEL_OTHER = {"exceptions"}        # validated by suppression.py

# The policy FORMAT version this CodeFence understands. A policy that declares a NEWER version is rejected (exit 3, strict
# defaults enforced) rather than half-applied: its keys may mean something this release does not implement, and silently
# ignoring them could weaken enforcement. A policy with no `version` key predates versioning and is read as version 1.
POLICY_FORMAT_VERSION = 2


def _validate_layers(layers: list, errors: list[str]) -> None:
    names: list[str] = []
    for i, item in enumerate(layers, start=1):
        where = f"architecture.layers[{i}]"
        if not isinstance(item, dict):
            errors.append(f"{where}: must be a mapping with name, paths and may_import")
            continue
        unknown = sorted(set(item) - {"name", "paths", "may_import"})
        if unknown:
            errors.append(f"{where}: unknown key(s) {', '.join(map(str, unknown))} (allowed: name, paths, may_import)")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"{where}: 'name' must be a non-empty string")
        else:
            if name in names:
                errors.append(f"{where}: duplicate layer name {name!r}")
            names.append(name)
        paths = item.get("paths")
        if not _is_str_list(paths) or not paths:
            errors.append(f"{where}: 'paths' must be a non-empty list of glob strings")
        may = item.get("may_import", [])
        if not _is_str_list(may):
            errors.append(f"{where}: 'may_import' must be a list of layer names")
    # may_import must refer to defined layers: a typo here would silently allow or forbid wrongly
    for i, item in enumerate(layers, start=1):
        if isinstance(item, dict) and _is_str_list(item.get("may_import", [])):
            for target in item.get("may_import", []):
                if target not in names:
                    errors.append(f"architecture.layers[{i}]: may_import refers to unknown layer {target!r} "
                                  f"(defined layers: {', '.join(names) or 'none'})")


def _validate_forbidden(rules: list, errors: list[str]) -> None:
    for i, item in enumerate(rules, start=1):
        where = f"architecture.forbidden_imports[{i}]"
        if not isinstance(item, dict):
            errors.append(f"{where}: must be a mapping with from, to and (optionally) reason")
            continue
        unknown = sorted(set(item) - {"from", "to", "reason"})
        if unknown:
            errors.append(f"{where}: unknown key(s) {', '.join(map(str, unknown))} (allowed: from, to, reason)")
        for key in ("from", "to"):
            if not isinstance(item.get(key), str) or not item.get(key, "").strip():
                errors.append(f"{where}: '{key}' must be a non-empty path glob string")
        if "reason" in item and not isinstance(item["reason"], str):
            errors.append(f"{where}: 'reason' must be a string")


def validate_policy(policy: dict[str, Any]) -> tuple[list[str], list[str]]:
    """-> (errors, warnings) for the user-written policy mapping."""
    errors: list[str] = []
    warnings: list[str] = []
    for section, body in policy.items():
        if section == "version":
            if not isinstance(body, int) or isinstance(body, bool) or body < 1:
                errors.append(f"'version' is {body!r}; expected a positive integer (this CodeFence reads format {POLICY_FORMAT_VERSION})")
            elif body > POLICY_FORMAT_VERSION:
                errors.append(f"'version' is {body}, but this CodeFence only understands policy format {POLICY_FORMAT_VERSION}; "
                              f"upgrade CodeFence (a newer policy may rely on rules this release does not enforce)")
            continue
        if section in _TOP_LEVEL_OTHER:
            continue
        schema = _SCHEMA.get(section)
        if schema is None:
            warnings.append(f"unknown policy section '{section}' (ignored; a typo?)")
            continue
        if body is None:
            continue
        if not isinstance(body, dict):
            errors.append(f"'{section}' must be a mapping, got {type(body).__name__}")
            continue
        for key, value in body.items():
            entry = schema.get(key)
            if entry is None:
                warnings.append(f"unknown policy key '{section}.{key}' (ignored; a typo?)")
                continue
            check, allowed = entry
            if not check(value):
                shown = repr(value) if len(repr(value)) <= 60 else repr(value)[:57] + "..."
                errors.append(f"'{section}.{key}' is {shown}; expected {allowed}")
    if isinstance(policy.get("readiness"), dict):
        from codefence.constitution import validate_controls
        from codefence.applicability import DOMAIN_IDS
        errors.extend(validate_controls(policy["readiness"], DOMAIN_IDS))
    scoring = policy.get("scoring")
    if isinstance(scoring, dict) and "weights" in scoring:
        # replace the generic message with the specific one (which weight, what is allowed)
        errors[:] = [e for e in errors if not e.startswith("'scoring.weights' is")]
        errors.extend(validate_weights(scoring["weights"]))
    arch = policy.get("architecture")
    if isinstance(arch, dict):
        if isinstance(arch.get("layers"), list):
            _validate_layers(arch["layers"], errors)
        if isinstance(arch.get("forbidden_imports"), list):
            _validate_forbidden(arch["forbidden_imports"], errors)
    return errors, warnings
