import pytest

from codefence.config import CodeFenceConfig
from codefence.constitution import apply_controls, migrate
from codefence.policy_schema import validate_policy
from codefence.readiness_engine import ReadinessFinding, ReadinessReport


def report(count=1, rule="CF035", level="note"):
    return ReadinessReport([ReadinessFinding(rule, "a.py", i, "handler", "evidence", level) for i in range(count)])


@pytest.mark.parametrize("section", [
    {"rules": {"CF035": "ignore"}}, {"domains": {5.8: "note"}}, {"rules": {"CF001": "note"}},
    {"thresholds": {"CF035": True}}, {"thresholds": {"CF035": -1}}, {"preset": "fake"},
])
def test_invalid_controls(section):
    errors, _ = validate_policy({"version": 2, "readiness": section})
    assert errors and "readiness." in errors[0]


def test_migrate_preserves_original():
    source = {"security": {"block_secrets": True}, "version": 1}
    updated = migrate(source, "startup")
    assert updated["version"] == 2 and source["version"] == 1
    assert "readiness" not in source and updated["security"] == source["security"]
    assert validate_policy(updated) == ([], [])


def test_threshold_and_higher_existing_level():
    cfg = CodeFenceConfig(".", {"version": 2, "readiness": {"thresholds": {"CF035": 2}, "rules": {"CF035": "note"}}})
    one, two, strong = report(), report(2), report(level="error")
    for r in (one, two, strong):
        apply_controls(r, cfg)
    assert not one.blocking and len(two.blocking) == 2 and strong.findings[0].level == "error"


@pytest.mark.parametrize("policy,rid", [
    ({"preset": "startup"}, "CF060"), ({"preset": "enterprise"}, "CF070"),
    ({"domains": {"5.5": "warning"}}, "CF035"), ({"rules": {"CF035": "warning"}}, "CF035")
])
def test_policy_requires_a_finding(policy, rid):
    cfg = CodeFenceConfig(".", {"version": 2, "readiness": policy})
    real, empty = report(rule=rid), report(0)
    apply_controls(real, cfg)
    apply_controls(empty, cfg)
    assert real.blocking and not empty.findings


def test_workload_only_raises_from_committed_profile():
    cfg = CodeFenceConfig(".", {"version": 2, "project": {"workload": "high"}})
    data = report()
    apply_controls(data, cfg)
    assert not data.blocking
    cfg.policy_info.source = "committed"
    apply_controls(data, cfg)
    assert data.blocking
