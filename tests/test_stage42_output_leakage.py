"""
No finding may carry the secret it found.

Found by the re-audit: bandit's own message for hardcoded passwords embeds the
literal ("Possible hardcoded password: 'Tr0ub4dor&3xyz'"), and CodeFence copied it
verbatim into the finding -- so the password reached the text report, JSON,
SARIF, the PR comment (public on GitHub), the CLI output and the LLM prompt.
Secret-pattern findings were already masked; this pins every channel.
"""

import json
import subprocess
from unittest import mock

import pytest
from click.testing import CliRunner

from codefence.audit import get_audit_log
from codefence.ci_integration import render_pr_comment_markdown
from codefence.cli import main
from codefence.config import CodeFenceConfig
from codefence.pipeline import run_validation
from codefence.sarif import build_sarif

PASSWORD = "Tr0ub4dor&3xyz"
NEEDLES = {
    "aws": "AKIAIOSFODNN7EXAMPLE",
    "stripe": "sk_" "live_ABCDEFGHIJKLMNOPQRSTUVWX",
    "password-assign": PASSWORD,
    "password-funcarg": "Funcarg!Pw99zz",
    "password-default": "Default#Pw77yy",
    "github": "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
    "pem-body": "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun",
}

LEAKY = f'''
AWS = "{NEEDLES['aws']}"
STRIPE = "{NEEDLES['stripe']}"
DB_PASSWORD = "{NEEDLES['password-assign']}"
GH = "{NEEDLES['github']}"
KEY = """-----BEGIN RSA PRIVATE KEY-----
{NEEDLES['pem-body']}
-----END RSA PRIVATE KEY-----"""

def connect(host, password="{NEEDLES['password-default']}"):
    return host

def go():
    return connect("db", password="{NEEDLES['password-funcarg']}")
'''


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "r"
    (root / "app").mkdir(parents=True)
    (root / "app" / "ok.py").write_text("x = 1\n")
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    (root / "app" / "leaky.py").write_text(LEAKY)
    return root


def _cli(root, *args):
    return CliRunner().invoke(main, [*args, "--path", str(root)]).output


def test_no_secret_appears_in_any_output_channel(repo):
    res = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False)
    assert res.decision == "REJECT"
    channels = {
        "text report": res.render_text(),
        "result JSON": json.dumps(res.to_dict()),
        "SARIF": json.dumps(build_sarif(res)),
        "PR comment": render_pr_comment_markdown(res),
        "cf scan": _cli(repo, "scan"),
        "cf scan --json": _cli(repo, "scan", "--json"),
        "cf ci": CliRunner().invoke(main, ["ci", "--path", str(repo)]).output,
        "cf report": _cli(repo, "report"),
        "audit DB": json.dumps(get_audit_log(CodeFenceConfig.load(str(repo))).all_events()),
    }
    leaks = [(chan, name) for chan, text in channels.items() for name, needle in NEEDLES.items() if needle in text]
    assert leaks == [], f"secrets leaked: {leaks}"


def test_no_secret_reaches_the_llm_prompt(repo, monkeypatch):
    captured = {}

    class R:
        status_code = 200
        def raise_for_status(self): pass
        def json(self): return {"content": [{"type": "text", "text": "ok"}]}

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    with mock.patch("codefence.llm_reviewer.requests.post",
                    lambda url, headers=None, json=None, timeout=None, **k: captured.setdefault("b", json) and R() or R()):
        run_validation(CodeFenceConfig.load(str(repo)))
    body = json.dumps(captured.get("b", {}))
    assert body != "{}"
    assert [n for n, needle in NEEDLES.items() if needle in body] == []


def test_hardcoded_password_findings_are_still_reported_just_without_the_value(repo):
    res = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False)
    msgs = [f["message"] for f in res.findings["rule_findings"] if f["rule_id"] == "CF008" and "B105" in f["message"]]
    assert msgs, "the hardcoded-password finding must still be reported"
    assert all("hardcoded password: [REDACTED" in m and PASSWORD not in m for m in msgs), msgs


@pytest.mark.parametrize("test_id", ["B105", "B106", "B107"])
@pytest.mark.parametrize("literal", [
    "'Tr0ub4dor&3xyz'", "'it's got 'quotes' in it'", "\"double\"quoted\"", "'unicode-pässwörd-日本'", "''", "'a: b: c'", "'x' 'y'",
])
def test_every_hardcoded_credential_message_shape_is_masked_completely(test_id, literal):
    from codefence.security_engine import _safe_bandit_message
    out = _safe_bandit_message(test_id, f"Possible hardcoded password: {literal}")
    assert out == "Possible hardcoded password: [REDACTED-BY-CODEFENCE]", out
    for fragment in ("quotes", "double", "Tr0ub4dor", "pässwörd", "got"):
        if fragment in literal:
            assert fragment not in out


def test_other_bandit_messages_pass_through_unharmed():
    from codefence.security_engine import _safe_bandit_message
    assert _safe_bandit_message("B602", "subprocess call with shell=True identified, security issue.") == \
        "subprocess call with shell=True identified, security issue."
    assert "AKIAIOSFODNN7EXAMPLE" not in _safe_bandit_message("B999", "found AKIAIOSFODNN7EXAMPLE in code")


def test_fingerprints_of_redacted_findings_stay_distinct_and_stable(repo):
    a = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False).findings["rule_findings"]
    b = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False).findings["rule_findings"]
    fps = [f["fingerprint"] for f in a]
    assert len(fps) == len(set(fps)) and fps == [f["fingerprint"] for f in b]


def test_ordinary_bandit_messages_are_left_readable(repo):
    (repo / "app" / "shell.py").write_text("import subprocess\n\ndef run(c):\n    subprocess.call(c, shell=True)\n")
    res = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False)
    msgs = " ".join(f["message"] for f in res.findings["rule_findings"] if f["rule_id"] == "CF008")
    assert "shell=True" in msgs or "shell" in msgs.lower()
