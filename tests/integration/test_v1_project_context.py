"""`project:` context through the real CLI: informs `cf profile`, never changes a verdict."""


from codefence.exitcodes import JSON_SCHEMA_VERSION

from .harness import SECRET_LINE
from .test_v1_failsafe import set_policy


def declare(h, repo, **ctx):
    set_policy(h, repo, {"project": ctx})


def test_profile_without_context_says_how_to_declare_it(h, repo):
    p = h.cf("profile", "--path", str(repo))
    assert p.code == 0 and "Declare `project:` context" in p.stdout
    body = h.cf("profile", "--json", "--path", str(repo)).json()
    assert body["declared_context"] == {} and {a["relevance"] for a in body["applicability"]} == {"unknown"}


def test_profile_reports_declared_context_and_gaps(h, repo):
    declare(h, repo, type="api", criticality="customer-facing", data_sensitivity="regulated")
    p = h.cf("profile", "--path", str(repo))
    assert "Declared context: type=api, criticality=customer-facing, data_sensitivity=regulated" in p.stdout
    assert "Relevant domains CodeFence does not assess" in p.stdout and "Requirements and system design" in p.stdout
    body = h.cf("profile", "--json", "--path", str(repo)).json()
    assert body["schema_version"] == JSON_SCHEMA_VERSION and len(body["applicability"]) == 20
    by = {a["domain"]: a for a in body["applicability"]}
    assert by["5.16"]["relevance"] == "high" and by["5.16"]["assessed"] is True and by["5.16"]["reasons"]
    assert {"CF042", "CF043"} <= set(by["5.16"]["assessed_by"])
    assert by["5.13"]["relevance"] == "high" and by["5.13"]["assessed"] is True and by["5.13"]["reasons"]
    assert by["5.1"]["relevance"] == "medium" and by["5.1"]["assessed"] is False and by["5.1"]["reasons"]
    assert by["5.4"]["assessed_by"] and by["5.19"]["relevance"] == "not-applicable"


def test_declared_context_is_removed_from_the_assumptions(h, repo):
    declare(h, repo, type="cli", criticality="prototype", data_sensitivity="public", deployment="local", workload="low", team="individual")
    assumptions = " ".join(h.cf("profile", "--json", "--path", str(repo)).json()["assumptions"])
    assert "cannot be read from code" not in assumptions and "All project context fields are declared" in assumptions


def test_an_invalid_context_value_fails_closed(h, repo):
    declare(h, repo, type="spaceship")
    assert h.cf("policy", "validate", "--path", str(repo)).code == 3
    assert h.cf("scan", "--no-tests", "--no-llm", "--path", str(repo)).code == 3


def test_declaring_a_lenient_context_never_loosens_a_hard_gate(h, repo, tmp_path):
    """The point of the design: an agent that edits the policy to say 'prototype / personal / public' gets no leniency."""
    other = h.make_repo(tmp_path / "other")                      # same change, no declared context
    (other / "app" / "leak.py").write_text(SECRET_LINE)
    before = h.cf("scan", "--no-tests", "--no-llm", "--json", "--path", str(other))

    declare(h, repo, type="static-site", criticality="prototype", data_sensitivity="public", deployment="local", workload="low")
    (repo / "app" / "leak.py").write_text(SECRET_LINE)           # the leak is added AFTER the policy commit, so it is a real diff
    after = h.cf("scan", "--no-tests", "--no-llm", "--json", "--path", str(repo))

    assert before.code == 1 and after.code == 1
    assert before.json()["decision"] == after.json()["decision"] == "REJECT"
    ids = lambda r: sorted(f["rule_id"] for f in r.json()["findings"]["rule_findings"])  # noqa: E731
    assert ids(before) == ids(after) and "CF001" in ids(after)


def test_scan_json_findings_carry_the_full_spec_record(h, repo):
    (repo / "app" / "leak.py").write_text(SECRET_LINE)
    body = h.cf("scan", "--no-tests", "--no-llm", "--json", "--path", str(repo)).json()
    f = next(x for x in body["findings"]["rule_findings"] if x["rule_id"] == "CF001")
    assert f["severity"] == "critical" and f["domain"] == "security" and f["confidence"] == "high"
    assert f["policy_id"] == "security.block_secrets" and f["introduced_or_preexisting"] == "introduced"
    assert f["impact"] and f["recommendation"] and f["references"] and f["location"]["file"] == "app/leak.py"
    assert "REDACTED" in f["evidence"] or "sk-" not in f["evidence"]
