"""Readiness policy v2. Only raises severity on observed findings."""
from collections import Counter
from copy import deepcopy

from codefence.rules import RULES

LEVELS = ("note", "warning", "error")
PRESETS = {
    "student": set(),
    "startup": {"CF060", "CF061"},
    "enterprise": {"CF053", "CF055", "CF058", "CF060", "CF061", "CF070", "CF072", "CF073"},
}


def migrate(policy, preset=None):
    migrated = deepcopy(policy)
    migrated["version"] = 2
    readiness = migrated.get("readiness") or {}
    migrated["readiness"] = readiness
    if preset:
        readiness["preset"] = preset
    for field in ("rules", "domains", "thresholds"):
        readiness.setdefault(field, {})
    return migrated


def validate_controls(section, domain_ids):
    errors = []
    for field in ("rules", "domains", "thresholds"):
        entries = section.get(field, {})
        if not isinstance(entries, dict):
            continue
        for key, value in entries.items():
            label = f"readiness.{field}.{key}"
            if field == "domains":
                if key not in domain_ids:
                    errors.append(f"{label} requires a quoted domain ID such as '5.8'")
            elif key not in RULES or RULES[key].engine != "readiness":
                errors.append(f"{label} requires a readiness rule ID")
            if field == "thresholds":
                if type(value) is not int or not 1 <= value <= 10000:
                    errors.append(f"{label} must be an integer from 1 to 10000")
            elif value not in LEVELS:
                errors.append(f"{label} must be note, warning or error")
    return errors


def apply_controls(report, cfg):
    if cfg.get("version", 1) < 2:
        return
    section = cfg.get("readiness", {}) or {}
    promoted = set(PRESETS[section.get("preset", "student")])
    # Only a reviewed profile can add these floors. Inferred repository context is advisory.
    if cfg.policy_info.source == "committed":
        if cfg.get("project.workload") == "high":
            promoted.update(("CF035", "CF036", "CF069"))
        if cfg.get("project.data_sensitivity") == "regulated":
            promoted.add("CF068")
    counts = Counter(f.rule_id for f in report.findings)
    for f in report.findings:
        rid = f.rule_id
        floors = [f.effective_level, section.get("rules", {}).get(rid, "note")]
        floors.extend(section.get("domains", {}).get(d, "note") for d in RULES[rid].domains)
        threshold = section.get("thresholds", {}).get(rid)
        if rid in promoted or (threshold and counts[rid] >= threshold):
            floors.append("warning")
        effective = max(floors, key=LEVELS.index)
        if effective != f.effective_level:
            f.level = effective
            f.detail += f" (raised to {effective} by readiness policy)"
