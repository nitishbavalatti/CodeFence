"""
Nothing protected may leave the machine.

Spec §7: "prevents the secret from entering model context"; §16 core
principle; §12.6 local-first. The LLM Reviewer is the ONE place CodeFence
sends repository content to an external service, so these tests capture the
REAL outbound request body and assert on it.

Found by the Priority-1 re-audit: the reviewer was fed `diff.raw_patch`, the
unfiltered `git diff`, so a modified tracked `.env`, a `secrets/` file, and a
credential in an ordinary file all went to the API verbatim.
"""

import json
import os
import subprocess
from unittest import mock

import pytest

from codefence.config import CodeFenceConfig
from codefence.confidentiality import ConfidentialityBoundary
from codefence.git_integration import build_llm_safe_patch, get_diff
from codefence.pipeline import run_validation

ENV_SECRET = "SUPER_SECRET_ENV_VALUE_123"
VAULT_SECRET = "hunter2_PROD_PASSWORD"
AWS = "AKIAIOSFODNN7EXAMPLE"


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "r"
    (root / "app").mkdir(parents=True)
    (root / "secrets").mkdir()
    (root / "internal_notes").mkdir()
    (root / ".env").write_text("TOKEN=old_value\n")
    (root / "secrets" / "prod.txt").write_text("DB_PASSWORD=old\n")
    (root / "internal_notes" / "plan.md").write_text("old plan\n")
    (root / "app" / "a.py").write_text("def f():\n    return 1\n")
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


class _Resp:
    status_code = 200

    def raise_for_status(self):
        pass

    def json(self):
        return {"content": [{"type": "text", "text": "looks fine"}]}


def _outbound(root, monkeypatch, **run_kw):
    """Run a real scan with a configured API key and return (result, serialized request body or None)."""
    captured = {}

    def fake_post(url, headers=None, json=None, timeout=None, **kw):
        captured["body"] = json
        return _Resp()

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    with mock.patch("codefence.llm_reviewer.requests.post", fake_post):
        res = run_validation(CodeFenceConfig.load(str(root)), **run_kw)
    return res, (json.dumps(captured["body"]) if "body" in captured else None)


def _dirty(root):
    (root / ".env").write_text(f"TOKEN={ENV_SECRET}\n")
    (root / "secrets" / "prod.txt").write_text(f"DB_PASSWORD={VAULT_SECRET}\n")
    (root / "app" / "a.py").write_text(f'def f():\n    return 2\n\nAWS_KEY = "{AWS}"\n')


# ------------------------------------------------------------------ the leak

def test_protected_files_never_appear_in_the_outbound_prompt(repo, monkeypatch):
    _dirty(repo)
    res, body = _outbound(repo, monkeypatch)
    assert body is not None, "the reviewer should have run"
    assert ENV_SECRET not in body and VAULT_SECRET not in body
    assert "TOKEN=" not in body and "DB_PASSWORD=" not in body


def test_a_secret_inside_an_ordinary_file_is_redacted_before_sending(repo, monkeypatch):
    _dirty(repo)
    _, body = _outbound(repo, monkeypatch)
    assert AWS not in body
    assert "REDACTED" in body


def test_secret_in_a_brand_new_untracked_file_is_not_sent_either(repo, monkeypatch):
    (repo / "app" / "fresh.py").write_text(f'KEY = "{AWS}"\n\ndef g():\n    return 41\n')
    _, body = _outbound(repo, monkeypatch)
    assert AWS not in body


def test_extra_policy_block_patterns_are_honoured(repo, monkeypatch):
    pol = repo / ".codefence" / "policy.yaml"
    pol.write_text(pol.read_text() + "\nconfidentiality:\n  block_patterns:\n    - 'internal_notes/**'\n")
    _git(repo, "add", "-f", ".codefence/policy.yaml")
    _git(repo, "commit", "-qm", "policy")
    (repo / "internal_notes" / "plan.md").write_text("MERGER_CODENAME_ORCHID\n")
    _, body = _outbound(repo, monkeypatch)
    assert "MERGER_CODENAME_ORCHID" not in body


def test_staged_protected_file_in_a_repo_with_no_commits_is_not_sent(tmp_path, monkeypatch):
    root = tmp_path / "fresh"
    root.mkdir()
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    (root / ".env").write_text(f"TOKEN={ENV_SECRET}\n")
    (root / "ok.py").write_text("x = 1\n")
    _git(root, "add", ".env", "ok.py")
    _, body = _outbound(root, monkeypatch)
    assert body is not None and ENV_SECRET not in body


@pytest.mark.parametrize("name", ["café.py", "has space.py", "日本語.py"])
def test_odd_filenames_do_not_defeat_the_filter(repo, monkeypatch, name):
    (repo / name).write_text("x = 1\n")
    _git(repo, "add", "-A"); _git(repo, "commit", "-qm", "odd")
    (repo / name).write_text(f'x = 1\nKEY = "{AWS}"\n')
    _, body = _outbound(repo, monkeypatch)
    assert AWS not in body


def test_symlink_alias_of_a_protected_file_is_not_sent(repo, monkeypatch):
    os.symlink(repo / "secrets" / "prod.txt", repo / "app" / "innocent.txt")
    _git(repo, "add", "-A"); _git(repo, "commit", "-qm", "alias")
    (repo / "secrets" / "prod.txt").write_text(f"DB_PASSWORD={VAULT_SECRET}\n")
    _, body = _outbound(repo, monkeypatch)
    assert VAULT_SECRET not in body


# ------------------------------------------------------------------ the review still works

def test_allowed_changes_are_still_sent_so_the_review_is_useful(repo, monkeypatch):
    (repo / "app" / "a.py").write_text("def f():\n    return 2\n")
    (repo / "app" / "fresh.py").write_text("def brand_new_function():\n    return 41\n")
    _, body = _outbound(repo, monkeypatch)
    assert "return 2" in body                      # tracked, modified
    assert "brand_new_function" in body            # untracked, new (previously invisible to the reviewer)


def test_reviewer_is_told_protected_diffs_were_withheld_without_their_content(repo, monkeypatch):
    _dirty(repo)
    _, body = _outbound(repo, monkeypatch)
    assert "withheld" in body.lower() and ".env" in body and "secrets/prod.txt" in body


def test_scan_decision_is_unchanged_by_the_filtering(repo, monkeypatch):
    _dirty(repo)
    with_llm, _ = _outbound(repo, monkeypatch)
    without = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False)
    assert with_llm.decision == without.decision == "REJECT"


def test_no_request_is_made_when_the_reviewer_is_disabled(repo, monkeypatch):
    _dirty(repo)
    _, body = _outbound(repo, monkeypatch, run_llm_review=False)
    assert body is None


def test_dot_codefence_state_is_never_sent(repo, monkeypatch):
    pol = repo / ".codefence" / "policy.yaml"
    pol.write_text(pol.read_text() + "\n# POLICY_EDIT_MARKER\n")
    (repo / ".codefence" / "exceptions.yaml").write_text("exceptions: []  # EXC_MARKER\n")
    _, body = _outbound(repo, monkeypatch)
    assert "POLICY_EDIT_MARKER" not in body and "EXC_MARKER" not in body


# ------------------------------------------------------------------ unit tests for the builder

def _boundary():
    return ConfidentialityBoundary(block_patterns=[".env", "secrets/**"])


def test_builder_omits_blocked_paths_and_reports_them(repo):
    _dirty(repo)
    patch, omitted = build_llm_safe_patch(str(repo), "HEAD", get_diff(str(repo)), _boundary())
    assert sorted(omitted) == [".env", "secrets/prod.txt"]
    assert ENV_SECRET not in patch and VAULT_SECRET not in patch and AWS not in patch
    assert "return 2" in patch


def test_builder_redacts_but_keeps_surrounding_context(repo):
    (repo / "app" / "a.py").write_text(f'def f():\n    token = "{AWS}"\n    return 2\n')
    patch, _ = build_llm_safe_patch(str(repo), "HEAD", get_diff(str(repo)), _boundary())
    assert AWS not in patch and "REDACTED" in patch and "def f():" in patch and "return 2" in patch


def test_builder_handles_deleted_renamed_and_empty_diffs(repo):
    patch, omitted = build_llm_safe_patch(str(repo), "HEAD", get_diff(str(repo)), _boundary())
    assert patch.strip() == "" and omitted == []
    _git(repo, "mv", "app/a.py", "app/b.py")
    (repo / "secrets" / "prod.txt").unlink()
    patch, omitted = build_llm_safe_patch(str(repo), "HEAD", get_diff(str(repo)), _boundary())
    assert "app/b.py" in patch and omitted == ["secrets/prod.txt"]


def test_rename_out_of_a_protected_path_is_withheld(repo):
    _git(repo, "mv", "secrets/prod.txt", "app/exposed.txt")
    patch, omitted = build_llm_safe_patch(str(repo), "HEAD", get_diff(str(repo)), _boundary())
    assert "DB_PASSWORD" not in patch and omitted == ["app/exposed.txt"]


def test_builder_caps_a_huge_new_file(repo):
    (repo / "app" / "huge.py").write_text("\n".join(f"v{i} = {i}" for i in range(5000)) + "\n")
    patch, _ = build_llm_safe_patch(str(repo), "HEAD", get_diff(str(repo)), _boundary())
    assert len(patch) < 60_000 and "truncated" in patch.lower()


# ------------------------------------------------------------------ multi-line secrets (PEM key bodies)

PEM_BODY = "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun"
PEM = f"-----BEGIN RSA PRIVATE KEY-----\n{PEM_BODY}\nVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK\n-----END RSA PRIVATE KEY-----\n"


def test_redaction_removes_the_whole_private_key_block_not_just_its_header():
    b = ConfidentialityBoundary(block_patterns=[])
    out, n = b.redact_content(f"x = 1\n{PEM}y = 2\n")
    assert PEM_BODY not in out and "VTLw7onLRnrq0" not in out and "END RSA PRIVATE KEY" not in out
    assert n >= 1
    assert "x = 1" in out and "y = 2" in out                      # surrounding code survives


def test_redaction_handles_a_key_block_with_no_end_marker():
    """A truncated diff can cut the block off; everything after BEGIN that looks
    like key material must still go."""
    b = ConfidentialityBoundary(block_patterns=[])
    out, _ = b.redact_content(f"-----BEGIN PRIVATE KEY-----\n{PEM_BODY}\n{PEM_BODY}\n")
    assert PEM_BODY not in out


def test_redaction_handles_two_blocks_and_diff_prefixes():
    b = ConfidentialityBoundary(block_patterns=[])
    patch = "".join("+" + ln + "\n" for ln in (PEM + PEM).splitlines())
    out, _ = b.redact_content(patch)
    assert PEM_BODY not in out


def test_redaction_leaves_ordinary_text_and_single_line_secrets_behaving_as_before():
    b = ConfidentialityBoundary(block_patterns=[])
    out, n = b.redact_content('k = "AKIAIOSFODNN7EXAMPLE"\nprint("-----BEGIN-----")\nbegin private key notes\n')
    assert "AKIAIOSFODNN7EXAMPLE" not in out and n == 1
    assert 'print("-----BEGIN-----")' in out and "begin private key notes" in out


def test_private_key_in_an_ordinary_file_is_not_sent_to_the_llm(repo, monkeypatch):
    (repo / "app" / "a.py").write_text(f"def f():\n    return 1\n\nKEY = '''{PEM}'''\n")
    _, body = _outbound(repo, monkeypatch)
    assert PEM_BODY not in body and "VTLw7onLRnrq0" not in body
