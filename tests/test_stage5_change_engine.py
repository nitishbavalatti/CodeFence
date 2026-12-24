import subprocess
import textwrap

import pytest

from codefence.change_engine import run_minimal_change_engine
from codefence.config import CodeFenceConfig
from codefence.git_integration import get_diff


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
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "init")
    return tmp_path


def test_flags_duplicate_auth_service_from_spec_example(repo):
    """Mirrors section 6 of the spec: agent proposes a brand-new AuthService
    when one already exists -> should be flagged as duplication."""
    _write(
        repo / "app" / "new_auth_service.py",
        """
        class NewAuthService:
            def logout(self, session_id):
                return True
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    report = run_minimal_change_engine(str(repo), diff, cfg)

    assert report.has_blocking_issues
    class_dupe_msgs = [d.message() for d in report.duplications if d.kind == "class"]
    assert any("NewAuthService" in m and "AuthService" in m for m in class_dupe_msgs)


def test_no_duplication_when_reusing_existing_service(repo):
    """The 'good' path: agent reuses the existing AuthService instead of
    inventing a new one -> no duplication finding."""
    _write(
        repo / "app" / "routes.py",
        """
        from app.auth_service import AuthService

        auth = AuthService()

        def handle_logout(request):
            return auth.logout(request.session_id)
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    report = run_minimal_change_engine(str(repo), diff, cfg)

    assert not report.has_blocking_issues
    assert report.duplications == []


def test_test_function_for_new_code_is_never_flagged_as_duplicate(repo):
    """Regression: a test named test_handle_logout naturally has high name
    similarity to the handle_logout it's testing -- this must never be
    flagged as 'reinventing' handle_logout. Caught via live manual testing
    (see ARCHITECTURE_NOTES.md)."""
    _write(
        repo / "app" / "routes.py",
        """
        from app.auth_service import AuthService

        auth = AuthService()

        def handle_logout(request):
            return auth.logout(request.session_id)
        """,
    )
    _write(
        repo / "tests" / "test_routes.py",
        """
        def test_handle_logout():
            assert True
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    report = run_minimal_change_engine(str(repo), diff, cfg)

    assert report.duplications == []


def test_flags_new_third_party_dependency(repo):
    _write(
        repo / "app" / "weird_feature.py",
        """
        import somebrandnewpackage

        def do_thing():
            return somebrandnewpackage.run()
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    report = run_minimal_change_engine(str(repo), diff, cfg)

    assert any(d.package == "somebrandnewpackage" for d in report.new_dependencies)
    assert report.has_review_issues


def test_does_not_flag_stdlib_or_declared_dependency(repo):
    _write(repo / "requirements.txt", "requests==2.31.0\n")
    _git(repo, "add", "requirements.txt")
    _git(repo, "commit", "-q", "-m", "add reqs")

    _write(
        repo / "app" / "fine_feature.py",
        """
        import json
        import requests

        def do_thing():
            return requests.get("https://example.com")
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    report = run_minimal_change_engine(str(repo), diff, cfg)

    assert report.new_dependencies == []


def test_flags_excessive_new_files(repo):
    for i in range(6):
        _write(repo / "app" / f"extra_{i}.py", f"def extra_{i}():\n    return {i}\n")
    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    report = run_minimal_change_engine(str(repo), diff, cfg)

    assert any("more than the configured soft cap" in f.message for f in report.scope_findings)
    assert report.has_review_issues
