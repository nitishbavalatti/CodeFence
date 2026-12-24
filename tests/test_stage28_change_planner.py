"""
Tests for the Change Planner (spec section 5 & 6) -- the proactive half
of "minimum necessary change." Reproduces the spec's own worked example
from section 6 almost verbatim: task "add a logout endpoint" against a
repo that already has an AuthService with a logout method should surface
that existing symbol and recommend reuse, not a new implementation.
"""

import subprocess
import sys
import textwrap

import pytest

from codefence.change_planner import _keywords, _relevance, plan_change
from codefence.repo_intel import build_architecture_graph


def _write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content))


def test_keywords_strips_stopwords_and_short_words():
    kws = _keywords("Please add a new logout endpoint to the app")
    assert "logout" in kws
    assert "please" not in kws
    assert "add" not in kws
    assert "the" not in kws


def test_relevance_scores_exact_substring_highest():
    score_exact = _relevance("logout", {"logout"})
    score_unrelated = _relevance("logout", {"payment"})
    assert score_exact > 0.9
    assert score_unrelated < 0.4


def test_relevance_handles_compound_names():
    # "handle_logout" should still score well against keyword "logout"
    score = _relevance("handle_logout", {"logout"})
    assert score >= 0.4


@pytest.fixture()
def repo_with_auth_service(tmp_path):
    _write(
        tmp_path / "app" / "auth_service.py",
        """
        class AuthService:
            \"\"\"Handles login/logout for the app.\"\"\"

            def login(self, username, password):
                return True

            def logout(self, session_id):
                return True
        """,
    )
    _write(
        tmp_path / "app" / "routes.py",
        """
        from app.auth_service import AuthService

        auth = AuthService()

        def handle_login(request):
            return auth.login(request.username, request.password)
        """,
    )
    return tmp_path


def test_plan_change_finds_existing_logout_matching_spec_section_6(repo_with_auth_service):
    """Mirrors the spec's own worked example: a developer asks the agent
    to add a logout endpoint; CodeFence should identify that an
    AuthService.logout already exists, BEFORE any code is written."""
    graph = build_architecture_graph(str(repo_with_auth_service))
    plan = plan_change("add a logout endpoint", graph)

    assert plan.warning is not None
    assert "logout" in plan.warning.lower()
    matched_files = {m.file for m in plan.reusable_symbols}
    assert "app/auth_service.py" in matched_files
    assert "reuse" in plan.expected_scope.lower()
    assert "app/auth_service.py" in plan.likely_files


def test_plan_change_no_match_gives_new_implementation_guidance(repo_with_auth_service):
    graph = build_architecture_graph(str(repo_with_auth_service))
    plan = plan_change("implement a rate limiter for outbound webhooks", graph)

    assert plan.warning is None
    assert plan.reusable_symbols == []
    assert "new implementation" in plan.expected_scope.lower()


def test_plan_change_empty_task_description_does_not_crash(repo_with_auth_service):
    graph = build_architecture_graph(str(repo_with_auth_service))
    plan = plan_change("", graph)
    assert plan.reusable_symbols == []
    assert plan.expected_scope  # still produces something, doesn't crash


def test_plan_change_does_not_match_across_unrelated_names(repo_with_auth_service):
    """A task about something completely unrelated to auth/logout must not
    spuriously surface AuthService just because SOME class exists."""
    graph = build_architecture_graph(str(repo_with_auth_service))
    plan = plan_change("add CSV export for the analytics dashboard", graph)
    assert plan.reusable_symbols == []


def test_to_dict_round_trips_through_json(repo_with_auth_service):
    import json

    graph = build_architecture_graph(str(repo_with_auth_service))
    plan = plan_change("add a logout endpoint", graph)
    payload = json.dumps(plan.to_dict())
    parsed = json.loads(payload)
    assert parsed["reusable_symbols"][0]["file"] == "app/auth_service.py"


def test_render_text_includes_key_sections(repo_with_auth_service):
    graph = build_architecture_graph(str(repo_with_auth_service))
    plan = plan_change("add a logout endpoint", graph)
    text = plan.render_text()
    assert "Expected scope" in text
    assert "auth_service.py" in text


# --- CLI-level end-to-end ---

@pytest.fixture()
def initialized_repo(repo_with_auth_service):
    subprocess.run(["git", "init", "-q"], cwd=repo_with_auth_service, check=True)
    subprocess.run(["git", "config", "user.email", "a@a.com"], cwd=repo_with_auth_service, check=True)
    subprocess.run(["git", "config", "user.name", "A"], cwd=repo_with_auth_service, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo_with_auth_service, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_with_auth_service, check=True)
    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "init", "--path", str(repo_with_auth_service)],
        check=True, capture_output=True, text=True,
    )
    return repo_with_auth_service


def test_cli_plan_end_to_end(initialized_repo):
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "plan", "add a logout endpoint", "--path", str(initialized_repo)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert "auth_service.py" in result.stdout
    assert "Expected scope" in result.stdout


def test_cli_plan_json_output(initialized_repo):
    import json

    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "plan", "add a logout endpoint", "--path", str(initialized_repo), "--json"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0
    parsed = json.loads(result.stdout)
    assert parsed["reusable_symbols"][0]["name"] == "logout"


def test_cli_plan_requires_init_first(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "plan", "add something", "--path", str(tmp_path)],
        capture_output=True, text=True,
    )
    assert result.returncode == 3
    assert "NOT initialized" in result.stdout


def test_cli_plan_logs_to_audit_trail(initialized_repo):
    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "plan", "add a logout endpoint", "--path", str(initialized_repo)],
        capture_output=True, text=True,
    )
    status = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "status", "--path", str(initialized_repo)],
        capture_output=True, text=True,
    )
    assert "change_plan" in status.stdout


def test_cli_plan_works_identically_across_agent_binaries(initialized_repo):
    """Consistent with the rest of this codebase: no agent gets a
    different plan just because of which binary asked."""
    result_generic = subprocess.run(
        [sys.executable, "-c", "from codefence.cli import main; main()", "plan", "add a logout endpoint", "--path", str(initialized_repo)],
        capture_output=True, text=True,
    )
    result_cursor = subprocess.run(
        [sys.executable, "-c", "from codefence.cli import main_cursor; main_cursor()", "plan", "add a logout endpoint", "--path", str(initialized_repo)],
        capture_output=True, text=True,
    )
    assert result_generic.returncode == result_cursor.returncode == 0
    assert "auth_service.py" in result_generic.stdout
    assert "auth_service.py" in result_cursor.stdout
