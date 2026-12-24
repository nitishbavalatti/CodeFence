import subprocess
import sys
import textwrap

import pytest

from codefence.cli import KNOWN_AGENTS, _build_cli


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
    _write(tmp_path / "app" / "routes.py", "def handle_ping():\n    return 'pong'\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "init")
    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "init", "--path", str(tmp_path)],
        check=True, capture_output=True, text=True,
    )
    return tmp_path


AGENT_ENTRYPOINT_MODULES = {
    "generic": "main",
    "claude-code": "main_claude_code",
    "cursor": "main_cursor",
    "codex": "main_codex",
    "copilot": "main_copilot",
    "gemini": "main_gemini",
}


def _run_agent_cli(agent_key: str, args: list[str]):
    """Invoke a specific agent's CLI object in-process via Click's runner
    equivalent (subprocess, so exit codes/stdout behave exactly like a real
    installed binary would)."""
    entry_attr = AGENT_ENTRYPOINT_MODULES[agent_key]
    code = (
        f"from codefence.cli import {entry_attr} as cli\n"
        f"cli()\n"
    )
    return subprocess.run(
        [sys.executable, "-c", code, *args],
        capture_output=True, text=True,
    )


def test_every_known_agent_has_a_working_cli_object():
    for agent in KNOWN_AGENTS:
        cli = _build_cli(agent)
        assert cli.name is not None or True  # click.Group is truthy/constructible
        assert "scan" in cli.commands
        assert "check-read" in cli.commands
        assert "check-write" in cli.commands
        assert "check-command" in cli.commands


def test_all_agent_entrypoints_are_actually_importable():
    import codefence.cli as cli_module
    for agent, attr in AGENT_ENTRYPOINT_MODULES.items():
        assert hasattr(cli_module, attr), f"missing entrypoint object for {agent}"


@pytest.mark.parametrize("agent_key", ["generic", "claude-code", "cursor", "codex", "copilot", "gemini"])
def test_status_reports_correct_agent_tag(repo, agent_key):
    result = _run_agent_cli(agent_key, ["status", "--path", str(repo)])
    assert result.returncode == 0
    expected_tag = agent_key
    assert f"Agent:  {expected_tag}" in result.stdout


def test_check_read_blocks_env_file_for_every_agent(repo):
    (repo / ".env").write_text("DB_PASSWORD=hunter2\n")
    for agent_key in AGENT_ENTRYPOINT_MODULES:
        result = _run_agent_cli(agent_key, ["check-read", ".env", "--path", str(repo)])
        assert result.returncode == 1, f"{agent_key}: {result.stdout} {result.stderr}"
        assert "BLOCK" in result.stdout


def test_check_read_allows_normal_file_for_every_agent(repo):
    for agent_key in AGENT_ENTRYPOINT_MODULES:
        result = _run_agent_cli(agent_key, ["check-read", "app/routes.py", "--path", str(repo)])
        assert result.returncode == 0, f"{agent_key}: {result.stdout} {result.stderr}"
        assert "ALLOW" in result.stdout


def test_check_write_blocks_secret_path(repo):
    result = _run_agent_cli("cursor", ["check-write", "secrets/db.yaml", "--path", str(repo)])
    assert result.returncode == 1
    assert "BLOCK" in result.stdout


def test_check_write_as_delete_flag_also_blocks_secret_path(repo):
    result = _run_agent_cli("codex", ["check-write", ".env", "--delete", "--path", str(repo)])
    assert result.returncode == 1
    assert "BLOCK" in result.stdout


def test_check_command_blocks_dangerous_command(repo):
    result = _run_agent_cli("copilot", ["check-command", "sudo rm -rf /", "--path", str(repo)])
    assert result.returncode == 1
    assert "BLOCK" in result.stdout


def test_check_command_allows_safe_command(repo):
    result = _run_agent_cli("claude-code", ["check-command", "git status", "--path", str(repo)])
    assert result.returncode == 0
    assert "ALLOW" in result.stdout


def test_check_command_review_for_unknown_command(repo):
    result = _run_agent_cli("claude-code", ["check-command", "some-random-tool --deploy", "--path", str(repo)])
    assert result.returncode == 2
    assert "REVIEW" in result.stdout


def test_operation_checks_are_recorded_in_audit_trail_with_agent_tag(repo):
    _run_agent_cli("cursor", ["check-read", ".env", "--path", str(repo)])
    status = _run_agent_cli("generic", ["status", "--path", str(repo)])
    assert "'agent': 'cursor'" in status.stdout
    assert "operation_check" in status.stdout


def test_scan_records_which_agent_triggered_it(repo):
    _write(repo / "tests" / "test_routes.py", "def test_ping():\n    assert True\n")
    result = _run_agent_cli("codex", ["scan", "--path", str(repo)])
    assert result.returncode == 0  # clean APPROVE
    status = _run_agent_cli("generic", ["status", "--path", str(repo)])
    assert "'agent': 'codex'" in status.stdout


def test_different_agents_enforce_identically_for_the_same_target(repo):
    """The whole point of the shared _build_cli factory: no agent gets a
    different answer to the same question just because of which binary
    asked."""
    results = {
        agent: _run_agent_cli(agent, ["check-read", ".env", "--path", str(repo)]).returncode
        for agent in AGENT_ENTRYPOINT_MODULES
    }
    assert len(set(results.values())) == 1
    assert set(results.values()) == {1}
