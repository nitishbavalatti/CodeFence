"""`cf policy show` / `cf policy validate`: read-only, fail-closed on an invalid policy."""

from codefence.exitcodes import JSON_SCHEMA_VERSION
import yaml

from .test_v1_failsafe import set_policy


def test_validate_passes_on_a_fresh_repository(h, repo):
    p = h.cf("policy", "validate", "--json", "--path", str(repo))
    body = p.json()
    assert p.code == 0 and body["ok"] is True and body["error"] is None and body["schema_version"] == JSON_SCHEMA_VERSION


def test_validate_text_output(h, repo):
    p = h.cf("policy", "validate", "--path", str(repo))
    assert p.code == 0 and "policy is valid" in p.stdout


def test_validate_fails_closed_on_an_invalid_value(h, repo):
    set_policy(h, repo, {"security": {"fail_on_severity": "hgih"}})
    p = h.cf("policy", "validate", "--json", "--path", str(repo))
    assert p.code == 3 and p.json()["ok"] is False and "fail_on_severity" in p.json()["error"]


def test_unknown_key_is_a_warning_not_an_error(h, repo):
    set_policy(h, repo, {"security": {"fail_on_severty": "high"}})
    p = h.cf("policy", "validate", "--json", "--path", str(repo))
    assert p.code == 0 and any("fail_on_severty" in w for w in p.json()["warnings"])


def test_show_prints_the_enforced_policy(h, repo):
    p = h.cf("policy", "show", "--json", "--path", str(repo))
    body = p.json()
    assert p.code == 0 and body["policy"]["security"]["block_secrets"] is True
    assert body["policy_info"]["source"] == "committed"


def test_show_reports_uncommitted_edits_as_not_applied_and_does_not_apply_them(h, repo):
    pol = repo / ".codefence" / "policy.yaml"
    data = yaml.safe_load(pol.read_text())
    data["security"]["block_secrets"] = False  # an agent weakening the policy without committing
    pol.write_text(yaml.safe_dump(data, sort_keys=False))
    p = h.cf("policy", "show", "--json", "--path", str(repo))
    body = p.json()
    assert body["policy"]["security"]["block_secrets"] is True
    assert "security.block_secrets" in body["policy_info"]["pending_changes"]


def test_show_text_output_lists_ignored_edits(h, repo):
    pol = repo / ".codefence" / "policy.yaml"
    data = yaml.safe_load(pol.read_text())
    data["security"]["block_secrets"] = False
    pol.write_text(yaml.safe_dump(data, sort_keys=False))
    p = h.cf("policy", "show", "--path", str(repo))
    assert "not applied" in p.stdout and "security.block_secrets" in p.stdout


def test_policy_commands_never_modify_the_policy_file(h, repo):
    pol = repo / ".codefence" / "policy.yaml"
    before = pol.read_bytes()
    h.cf("policy", "show", "--path", str(repo))
    h.cf("policy", "validate", "--path", str(repo))
    assert pol.read_bytes() == before


def test_a_fresh_init_declares_the_policy_format_version(h, repo):
    data = yaml.safe_load((repo / ".codefence" / "policy.yaml").read_text())
    assert data["version"] == 2


def test_a_newer_format_version_is_rejected_fail_closed(h, repo):
    pol = repo / ".codefence" / "policy.yaml"
    data = yaml.safe_load(pol.read_text())
    data["version"] = 3
    pol.write_text(yaml.safe_dump(data, sort_keys=False))
    h.commit_all(repo, "newer policy")
    p = h.cf("policy", "validate", "--json", "--path", str(repo))
    assert p.code == 3 and "only understands policy format 2" in p.json()["error"]
    scan = h.cf("scan", "--no-tests", "--no-llm", "--path", str(repo))
    assert scan.code == 3


def test_a_policy_without_a_version_is_still_read_as_version_1(h, repo):
    pol = repo / ".codefence" / "policy.yaml"
    data = yaml.safe_load(pol.read_text())
    del data["version"]
    pol.write_text(yaml.safe_dump(data, sort_keys=False))
    h.commit_all(repo, "legacy policy")
    p = h.cf("policy", "validate", "--json", "--path", str(repo))
    assert p.code == 0 and p.json()["ok"] is True
    assert "Policy format version: 1" in h.cf("policy", "show", "--path", str(repo)).stdout


def test_a_nonsense_version_is_rejected(h, repo):
    for bad in ("two", 0, -1, True):
        pol = repo / ".codefence" / "policy.yaml"
        data = yaml.safe_load(pol.read_text())
        data["version"] = bad
        pol.write_text(yaml.safe_dump(data, sort_keys=False))
        h.commit_all(repo, f"bad {bad!r}")
        assert h.cf("policy", "validate", "--path", str(repo)).code == 3, bad


def test_working_tree_cannot_remove_readiness_floor(h, repo):
    set_policy(h, repo, {"readiness": {"rules": {"CF056": "warning"}}})
    (repo / "page.html").write_text("<img src='photo'>")
    pol = repo / ".codefence/policy.yaml"
    pol.write_text("version: 2\nreadiness:\n  enabled: false\n")
    p = h.cf("scan", "--json", "--no-tests", "--no-llm", "--path", str(repo))
    assert p.json()["decision"] == "REVISE"
    assert "CF056" in {f["rule_id"] for f in p.json()["findings"]["rule_findings"]}


def test_migration_prints_candidate_without_editing_source(h, repo):
    pol = repo / ".codefence/policy.yaml"
    data = yaml.safe_load(pol.read_text())
    data["version"] = 1
    pol.write_text(yaml.safe_dump(data))
    h.commit_all(repo, "legacy format")
    original = pol.read_bytes()
    p = h.cf("policy", "migrate", "--path", str(repo), "--preset", "enterprise")
    assert p.code == 0 and pol.read_bytes() == original
    candidate = yaml.safe_load(p.stdout)
    assert candidate["version"] == 2 and candidate["readiness"]["preset"] == "enterprise"
