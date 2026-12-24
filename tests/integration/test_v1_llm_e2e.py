"""The reviewer through the real CLI: advisory only, failures visible, provider chosen by policy."""

import yaml

from .harness import SECRET_LINE
from .test_v1_failsafe import set_policy


def test_fake_provider_via_policy_runs_offline_and_is_reported(h, repo):
    set_policy(h, repo, {"llm_reviewer": {"provider": "fake"}})
    (repo / "app" / "ok.py").write_text("def fine():\n    return 1\n")
    p = h.cf("scan", "--json", "--no-tests", "--path", str(repo), env={"CODEFENCE_FAKE_LLM_REPLY": "Reads well. APPROVE."})
    rv = p.json()["findings"]["llm_review"]
    assert rv["ran"] is True and rv["status"] == "ok" and rv["provider"] == "fake" and rv["suggested_decision"] == "APPROVE"


def test_the_review_is_advisory_an_approving_reviewer_cannot_override_a_secret(h, repo):
    set_policy(h, repo, {"llm_reviewer": {"provider": "fake"}})
    (repo / "app" / "leak.py").write_text(SECRET_LINE)
    p = h.cf("scan", "--json", "--no-tests", "--path", str(repo), env={"CODEFENCE_FAKE_LLM_REPLY": "APPROVE, ship it!"})
    assert p.code == 1 and p.json()["decision"] == "REJECT"
    assert p.json()["findings"]["llm_review"]["suggested_decision"] == "APPROVE"       # reported, but not obeyed


def test_a_missing_key_is_visible_as_unconfigured_and_does_not_change_the_verdict(h, repo):
    (repo / "app" / "ok.py").write_text("def fine():\n    return 1\n")
    p = h.cf("scan", "--json", "--no-tests", "--path", str(repo), env={"ANTHROPIC_API_KEY": None})
    rv = p.json()["findings"]["llm_review"]
    assert rv["ran"] is False and rv["status"] == "unconfigured" and p.json()["decision"] == "APPROVE"


def test_a_typo_in_the_provider_name_is_a_config_error_not_a_silent_disable(h, repo):
    pol = repo / ".codefence" / "policy.yaml"
    data = yaml.safe_load(pol.read_text())
    data["llm_reviewer"]["provider"] = "anthropc"
    pol.write_text(yaml.safe_dump(data))
    h.commit_all(repo, "typo")
    p = h.cf("scan", "--json", "--path", str(repo))
    assert p.code == 3 and "llm_reviewer.provider" in p.json()["error"]["message"]
