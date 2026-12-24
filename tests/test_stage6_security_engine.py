import subprocess
import textwrap

import pytest

from codefence.config import CodeFenceConfig
from codefence.git_integration import get_diff
from codefence.security_engine import run_security_engine


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content))


@pytest.fixture()
def repo(tmp_path):
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "a@a.com")
    _git(tmp_path, "config", "user.name", "A")
    _write(tmp_path / "app" / "__init__.py", "")
    _write(
        tmp_path / "app" / "auth_service.py",
        """
        class AuthService:
            def is_admin(self, user):
                return True
        """,
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "init")
    return tmp_path


def test_bandit_flags_eval_usage(repo):
    _write(
        repo / "app" / "risky.py",
        """
        def run_user_expression(expr):
            return eval(expr)
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    report = run_security_engine(str(repo), diff, cfg)

    assert report.bandit_available is True
    assert len(report.sast_findings) >= 1
    assert any("eval" in f.issue.lower() for f in report.sast_findings)


def test_secret_scan_flags_hardcoded_key_in_normal_file(repo):
    _write(
        repo / "app" / "settings.py",
        """
        API_KEY = 'sk_live_abcdEFGH12345678'
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    report = run_security_engine(str(repo), diff, cfg)

    assert report.has_secrets
    assert any(f.file == "app/settings.py" for f in report.secret_findings)


def test_secret_scan_skips_blocked_env_file_content(repo):
    _write(repo / ".env", "DB_PASSWORD=hunter2verysecret\n")
    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    report = run_security_engine(str(repo), diff, cfg)

    # .env itself is blocked outright, so it should not show up as a
    # "secret finding" needing redaction -- it was never read in the first place.
    assert not any(f.file == ".env" for f in report.secret_findings)


def test_missing_auth_check_on_admin_delete_endpoint(repo):
    """Mirrors the spec's end-to-end example: admin delete-user endpoint with
    no authorization check should be flagged."""
    _write(
        repo / "app" / "admin_routes.py",
        """
        @app.route("/admin/users/<user_id>", methods=["DELETE"])
        def delete_user(user_id):
            return True
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    report = run_security_engine(str(repo), diff, cfg)

    assert report.has_missing_auth
    assert any(f.function == "delete_user" for f in report.missing_auth)


def test_no_missing_auth_flag_when_decorator_present(repo):
    _write(
        repo / "app" / "admin_routes.py",
        """
        @app.route("/admin/users/<user_id>", methods=["DELETE"])
        @require_role("admin")
        def delete_user(user_id):
            return True
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    report = run_security_engine(str(repo), diff, cfg)

    assert not report.has_missing_auth


def test_severity_threshold_helper(repo):
    _write(
        repo / "app" / "risky2.py",
        """
        def run_user_expression(expr):
            return eval(expr)
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    report = run_security_engine(str(repo), diff, cfg)

    assert report.exceeds_severity_threshold("low") or report.max_severity() is not None
