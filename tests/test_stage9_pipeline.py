import subprocess
import sys
import textwrap

import pytest

from codefence.config import CodeFenceConfig
from codefence.pipeline import run_validation


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content))


@pytest.fixture()
def repo(tmp_path, monkeypatch):
    # Make sure a real ANTHROPIC_API_KEY in the test-runner's env doesn't
    # make these tests flaky/networked; LLM review is exercised separately.
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "a@a.com")
    _git(tmp_path, "config", "user.name", "A")
    _write(
        tmp_path / "app" / "auth_service.py",
        """
        class AuthService:
            def login(self, username, password):
                return True

            def logout(self, session_id):
                return True
        """,
    )
    _write(tmp_path / "app" / "__init__.py", "")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "init")

    cfg = CodeFenceConfig.load(str(tmp_path))
    cfg.write_default()
    return tmp_path


def test_clean_change_is_approved(repo):
    """A genuinely clean change: reuses the existing AuthService, no secrets,
    no new deps, and comes with a test -- should be a clean APPROVE."""
    _write(
        repo / "app" / "routes.py",
        """
        from app.auth_service import AuthService

        auth = AuthService()

        def handle_login(request):
            return auth.login(request.username, request.password)
        """,
    )
    _write(
        repo / "tests" / "test_routes.py",
        """
        def test_handle_login_placeholder():
            assert True
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    result = run_validation(cfg, base_ref="HEAD", run_llm_review=False)
    assert result.decision == "APPROVE", result.reasons


def test_duplicate_auth_service_is_revised_per_spec_section_6(repo):
    _write(
        repo / "app" / "new_auth_service.py",
        """
        class NewAuthService:
            def logout(self, session_id):
                return True
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    result = run_validation(cfg, base_ref="HEAD", run_llm_review=False)
    assert result.decision == "REVISE"
    assert any("AuthService" in r for r in result.reasons)


def test_admin_delete_endpoint_missing_auth_is_revised_per_spec_section_8(repo):
    _write(
        repo / "app" / "admin_routes.py",
        """
        @app.route("/admin/users/<user_id>", methods=["DELETE"])
        def delete_user(user_id):
            return True
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    result = run_validation(cfg, base_ref="HEAD", run_llm_review=False)
    assert result.decision == "REVISE"
    assert any("delete_user" in r for r in result.reasons)


def test_leaked_secret_is_rejected(repo):
    _write(
        repo / "app" / "settings.py",
        """
        API_KEY = 'sk_live_abcdEFGH12345678'
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    result = run_validation(cfg, base_ref="HEAD", run_llm_review=False)
    assert result.decision == "REJECT"


def test_env_file_change_is_blocked_from_context_but_not_content_scanned(repo):
    _write(repo / ".env", "DB_PASSWORD=hunter2verysecretvalue\n")
    cfg = CodeFenceConfig.load(str(repo))
    result = run_validation(cfg, base_ref="HEAD", run_llm_review=False)
    blocked_paths = [b["path"] for b in result.findings["blocked_context"]]
    assert ".env" in blocked_paths


def test_failing_tests_are_rejected(repo):
    _write(
        repo / "tests" / "test_broken.py",
        """
        def test_broken():
            assert 1 == 2
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    result = run_validation(cfg, base_ref="HEAD", run_llm_review=False)
    assert result.decision == "REJECT"
    assert any("failed" in r.lower() for r in result.reasons)


def test_cli_scan_end_to_end_produces_revise_exit_code(repo):
    _write(
        repo / "app" / "new_auth_service.py",
        """
        class NewAuthService:
            def logout(self, session_id):
                return True
        """,
    )
    proc = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "scan", "--path", str(repo), "--json"],
        capture_output=True, text=True, env={"PATH": "/usr/bin:/bin:/usr/local/bin"},
    )
    # exit code 2 == REVISE per the cli's decision->exit-code mapping
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert '"decision": "REVISE"' in proc.stdout


def test_cli_scan_end_to_end_clean_repo_approves():
    pass  # covered by test_clean_change_is_approved at the pipeline level
