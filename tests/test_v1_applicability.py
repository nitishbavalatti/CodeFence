"""Declared project context (spec §5/§6): relevance per domain, never a change to enforcement."""

import pytest
import yaml

from codefence.applicability import (CONTEXT_FIELDS, DOMAIN_IDS, DOMAINS, assess_applicability, coverage_gaps,
                                     declared_context, undeclared_fields)
from codefence.policy_schema import validate_policy


def rel(ctx):
    return {r.domain.id: r.relevance for r in assess_applicability(ctx)}


def test_there_are_exactly_the_twenty_spec_domains():
    assert len(DOMAINS) == 20 and DOMAIN_IDS == tuple(f"5.{i}" for i in range(1, 21))


def test_nothing_declared_means_unknown_not_a_guess():
    out = assess_applicability({})
    assert {r.relevance for r in out} == {"unknown"} and len(out) == 20
    assert coverage_gaps(out) == []


def test_a_portfolio_site_matches_the_spec_example():
    r = rel({"type": "static-site", "criticality": "personal", "data_sensitivity": "public"})
    assert r["5.19"] == "high"                                   # accessibility
    assert r["5.4"] in ("medium", "high")                        # basic security stays
    assert r["5.5"] == "medium" and r["5.10"] == "medium"        # performance, deployment hygiene
    assert r["5.6"] == "not-applicable" and r["5.9"] == "not-applicable"   # no database / queues
    assert r["5.20"] == "not-applicable"


def test_a_regulated_customer_facing_api_matches_the_spec_example():
    r = rel({"type": "api", "criticality": "customer-facing", "data_sensitivity": "regulated", "workload": "high"})
    for d in ("5.4", "5.6", "5.8", "5.12", "5.13", "5.16", "5.20"):   # access control, data, resilience, audit, privacy
        assert r[d] == "high", d
    assert r["5.19"] == "not-applicable"


def test_a_prototype_is_not_asked_for_recovery_plans():
    r = rel({"type": "web-app", "criticality": "prototype"})
    assert r["5.13"] == "not-applicable" and r["5.20"] == "not-applicable"


def test_explicit_not_applicable_always_beats_a_raise():
    r = rel({"type": "library", "criticality": "mission-critical"})
    assert r["5.13"] == "not-applicable" and r["5.20"] == "not-applicable"


def test_every_result_has_a_reason_and_a_valid_level():
    for ctx in ({"type": "cli"}, {"criticality": "mission-critical"}, {"workload": "high", "deployment": "multi-region"}):
        for item in assess_applicability(ctx):
            assert item.reasons and item.relevance in {"high", "medium", "low", "not-applicable"}


def test_gaps_are_relevant_domains_without_rules():
    gaps = {g.domain.id for g in coverage_gaps(assess_applicability({"type": "api", "criticality": "customer-facing"}))}
    assert "5.1" in gaps and "5.13" not in gaps and "5.8" not in gaps and "5.4" not in gaps and all(not g.assessed for g in coverage_gaps(assess_applicability({"type": "api"})))


def test_assessed_domains_point_at_real_rules():
    from codefence.rules import RULES
    for d in DOMAINS:
        assert all(rid in RULES for rid in d.assessed_by), d.id


def test_declared_context_ignores_junk_and_reports_what_is_missing():
    ctx = declared_context({"type": "api", "criticality": "nonsense", "team": 3})
    assert ctx == {"type": "api"} and "criticality" in undeclared_fields(ctx) and "type" not in undeclared_fields(ctx)
    assert declared_context(None) == {} and declared_context("api") == {}


def test_declared_context_cannot_appear_in_any_enforcement_path():
    """The module must stay report-only: nothing outside the profile/CLI/schema may import it."""
    import pathlib
    root = pathlib.Path(__file__).resolve().parent.parent / "codefence"
    importers = {p.name for p in root.glob("*.py") if p.name != "applicability.py" and "applicability" in p.read_text()}
    assert importers <= {"policy_schema.py", "project_profile.py", "cli.py"}, importers


# ---- schema -------------------------------------------------------------------------------------------------------

def test_schema_accepts_every_documented_value():
    for key, allowed in CONTEXT_FIELDS.items():
        for v in allowed:
            assert validate_policy({"project": {key: v}}) == ([], []), (key, v)


@pytest.mark.parametrize("bad", [{"type": "spaceship"}, {"criticality": "very"}, {"workload": 3}, {"team": True}])
def test_schema_rejects_values_it_does_not_know(bad):
    errors, _ = validate_policy({"project": bad})
    assert errors


def test_unknown_project_key_is_a_warning():
    errors, warnings = validate_policy({"project": {"colour": "red"}})
    assert not errors and any("project.colour" in w for w in warnings)


def test_the_shipped_default_policy_still_validates():
    from codefence.config import read_packaged_data
    assert validate_policy(yaml.safe_load(read_packaged_data("default_policy.yaml"))) == ([], [])
