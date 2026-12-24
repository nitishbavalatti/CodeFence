import subprocess
import sys
import textwrap

import pytest

from codefence.ci_integration import (
    exit_code_for_ci, gh_cli_available, post_pr_comment_via_gh, render_pr_comment_markdown,
)
from codefence.config import CodeFenceConfig
from codefence.pipeline import run_validation


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content))


@pytest.fixture()
def repo(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "a@a.com")
    _git(tmp_path, "config", "user.name", "A")
    _write(tmp_path / "app" / "__init__.py", "")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "init")
    cfg = CodeFenceConfig.load(str(tmp_path))
    cfg.write_default()
    return tmp_path


def test_exit_code_approve_and_revise_are_zero_reject_is_one():
    assert exit_code_for_ci("APPROVE") == 0
    assert exit_code_for_ci("REVISE") == 0
    assert exit_code_for_ci("REJECT") == 1


def test_render_pr_comment_for_clean_approve(repo):
    _write(
        repo / "app" / "routes.py",
        """
        def handle_ping():
            return "pong"
        """,
    )
    _write(repo / "tests" / "test_routes.py", "def test_ping():\n    assert True\n")
    cfg = CodeFenceConfig.load(str(repo))
    result = run_validation(cfg, base_ref="HEAD", run_llm_review=False)
    body = render_pr_comment_markdown(result)
    assert "APPROVE" in body
    assert "CodeFence" in body


def test_render_pr_comment_for_reject_includes_findings_and_resubmit_hint(repo):
    _write(
        repo / "app" / "settings.py",
        "API_KEY = 'sk_live_abcdEFGH12345678'\n",
    )
    cfg = CodeFenceConfig.load(str(repo))
    result = run_validation(cfg, base_ref="HEAD", run_llm_review=False)
    body = render_pr_comment_markdown(result)
    assert "REJECT" in body
    assert "Findings" in body
    assert "re-run CodeFence" in body


def test_gh_comment_gracefully_skips_when_gh_missing(tmp_path, monkeypatch):
    monkeypatch.setattr("codefence.ci_integration.shutil.which", lambda name: None)
    success, message = post_pr_comment_via_gh(str(tmp_path), "42", "hello")
    assert success is False
    assert "gh" in message.lower()


def test_cli_ci_command_exits_zero_on_revise_one_on_reject(repo):
    # REVISE case: new file that duplicates nothing, but with excessive new files
    for i in range(5):
        _write(repo / "app" / f"extra_{i}.py", f"def extra_{i}():\n    return {i}\n")
    proc = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "ci", "--path", str(repo)],
        capture_output=True, text=True, env={"PATH": "/usr/bin:/bin:/usr/local/bin"},
    )
    assert "CodeFence" in proc.stdout
    assert proc.returncode == 0  # REVISE does not fail CI


def test_cli_ci_command_fails_build_on_reject(repo):
    _write(repo / "app" / "settings.py", "API_KEY = 'sk_live_abcdEFGH12345678'\n")
    proc = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "ci", "--path", str(repo)],
        capture_output=True, text=True, env={"PATH": "/usr/bin:/bin:/usr/local/bin"},
    )
    assert proc.returncode == 1
    assert "REJECT" in proc.stdout


# ------------------------------------------------------------------ fail_on: how strict the CI gate is

def test_fail_on_defaults_keep_the_documented_behaviour():
    assert exit_code_for_ci("REVISE", "reject") == 0 and exit_code_for_ci("REJECT", "reject") == 1 and exit_code_for_ci("APPROVE", "reject") == 0
    assert exit_code_for_ci("REVISE") == 0


def test_fail_on_revise_fails_the_build_on_revise_and_reject_only():
    assert exit_code_for_ci("APPROVE", "revise") == 0
    assert exit_code_for_ci("REVISE", "revise") == 1
    assert exit_code_for_ci("REJECT", "revise") == 1


import pytest as _pytest


@_pytest.mark.parametrize("junk", ["", "Revise ", "strict", "none", None, 0, "reject2", "REVISE"])
def test_an_unrecognised_fail_on_value_fails_closed(junk):
    """A typo must never silently weaken the gate: anything but exactly 'reject' is strict
    ('REVISE' in capitals is a plausible spelling of the strict mode, so it is accepted as such)."""
    assert exit_code_for_ci("REVISE", junk) == 1
    assert exit_code_for_ci("APPROVE", junk) == 0
    assert exit_code_for_ci("REJECT", junk) == 1


def test_fail_on_never_turns_a_reject_into_a_pass():
    for mode in ("reject", "revise", "junk", None):
        assert exit_code_for_ci("REJECT", mode) == 1
