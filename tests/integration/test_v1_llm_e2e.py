"""The reviewer through the real CLI: advisory only, failures visible, provider chosen by policy."""

import yaml
from click.testing import CliRunner

from codefence.cli import main
from codefence.llm_provider import PROVIDERS, FakeProvider, ProviderTimeoutError

from .harness import SECRET_LINE
from .test_v1_failsafe import set_policy


def test_plain_scan_reports_review_without_changing_approval(h, repo, monkeypatch):
    assert yaml.safe_load((repo / ".codefence/policy.yaml").read_text())["timeouts"]["llm_seconds"] == 90
    set_policy(h, repo, {"llm_reviewer": {"provider": "fake"}})
    (repo / "app/ok.py").write_text("def fine():\n    return 1\n")
    fake = FakeProvider(replies=["Needs work. REJECT."])
    monkeypatch.setitem(PROVIDERS, "fake", lambda: fake)
    monkeypatch.setenv("CODEFENCE_CACHE_DIR", str(h.cache_dir))

    def scan(*args):
        result = CliRunner().invoke(main, ["scan", "--no-tests", "--path", str(repo), *args])
        assert result.exit_code == 0 and "CodeFence decision: APPROVE" in result.output, result.output
        return result.output

    assert "AI review (advisory): skipped" in scan("--no-llm")
    assert not fake.calls
    report = scan()
    assert "AI review (advisory): ran (fake, suggested decision: REJECT)" in report
    assert "Needs work. REJECT." in report and fake.calls[0]["timeout"] == 90
    fake.replies = ["No opinion."]
    assert "ran (fake, suggested decision: none)" in scan()
    fake.fail_with = ProviderTimeoutError("HTTP request timed out")
    report = scan()
    assert "AI review (advisory): failed (timeout)" in report and "HTTP request timed out" in report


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
