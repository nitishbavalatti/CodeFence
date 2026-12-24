"""Spec §9: every finding is a machine-readable record with the recommended fields."""

import json

import pytest

from codefence.findings import Finding, severity_for
from codefence.rules import RULES, all_rules

SPEC_FIELDS = {"rule_id", "fingerprint", "title", "domain", "severity", "confidence", "location", "evidence", "impact",
               "recommendation", "references", "policy_id", "suppressible", "introduced_or_preexisting"}
SEVERITIES = {"critical", "high", "medium", "low", "informational"}


def make(rule_id, **kw):
    return Finding(rule_id=rule_id, kind="x", message="m", level=RULES[rule_id].level, fingerprint="abc", file="a.py", line=3, **kw)


@pytest.mark.parametrize("rule", all_rules(), ids=lambda r: r.id)
def test_every_rule_yields_the_full_spec_record(rule):
    d = make(rule.id).to_dict()
    assert SPEC_FIELDS <= set(d)
    assert d["severity"] in SEVERITIES and d["confidence"] in {"high", "medium", "low"}
    assert d["impact"].strip() and d["recommendation"].strip() and d["title"].strip()
    assert d["domain"] == rule.category and d["location"] == {"file": "a.py", "line": 3}
    assert isinstance(d["references"], list) and all(r.startswith("https://") for r in d["references"])
    json.dumps(d)


@pytest.mark.parametrize("rule", all_rules(), ids=lambda r: r.id)
def test_hard_boundaries_are_critical_and_nothing_else_is(rule):
    assert (severity_for(rule, rule.level) == "critical") == (not rule.suppressible)


def test_policy_ids_point_at_real_policy_keys():
    from codefence.config import load_builtin_defaults
    defaults = load_builtin_defaults()
    for r in all_rules():
        if r.policy_key:
            node = defaults
            for part in r.policy_key.split("."):
                assert isinstance(node, dict) and part in node, f"{r.id}: {r.policy_key} is not in the default policy"
                node = node[part]


def test_heuristic_rules_are_labelled_low_confidence():
    for rid in ("CF005", "CF011", "CF018"):
        assert RULES[rid].confidence == "low"
    assert RULES["CF001"].confidence == "high"


def test_new_findings_are_introduced_and_baselined_ones_preexisting():
    from codefence.baseline import BaselineEntry, BaselineSet, apply_baseline
    f = make("CF005")
    assert f.to_dict()["introduced_or_preexisting"] == "introduced"
    bs = BaselineSet(entries=[BaselineEntry(rule="CF005", fingerprint="abc")], status="committed")
    active, baselined, _ = apply_baseline([f], bs)
    assert not active and baselined[0].to_dict()["introduced_or_preexisting"] == "preexisting"


def test_fingerprint_does_not_depend_on_the_new_fields():
    a, b = make("CF005"), make("CF005", origin="preexisting")
    assert a.fingerprint == b.fingerprint
