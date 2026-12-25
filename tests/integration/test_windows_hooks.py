"""Run installed strings without an agent. Hook input describes actions, never executes them."""
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from codefence import agent_hooks

pytestmark = pytest.mark.skipif(os.name != "nt", reason="requires native Windows shells")


def installed(repo, agent):
    path = Path(agent_hooks.install(str(repo), agent).path)
    hooks = json.loads(path.read_text(encoding="utf-8"))["hooks"]
    if agent == "cursor":
        entry = hooks["beforeShellExecution"][0]
        assert entry["failClosed"]
        return entry["command"]
    if agent == "copilot":
        return hooks["preToolUse"][0]["powershell"]
    if agent == "gemini":
        return hooks["BeforeTool"][0]["hooks"][0]["command"]
    entry = hooks["PreToolUse"][0]["hooks"][0]
    if agent == "claude-code":
        assert entry["shell"] == "bash"
        return entry["command"]
    assert entry["onFailure"] == "block"
    return entry["commandWindows"]


def payload(agent, command):
    if agent == "cursor":
        data = dict(hook_event_name="beforeShellExecution", command=command)
    elif agent == "copilot":
        data = dict(toolName="powershell", toolArgs=dict(command=command))
    else:
        gemini = agent == "gemini"
        data = dict(hook_event_name="BeforeTool" if gemini else "PreToolUse",
                    tool_name="run_shell_command" if gemini else "Bash", tool_input=dict(command=command))
    return json.dumps(data, indent=2).encode()


def test_windows_powershell_51_reproduces_old_parser_failure():
    ps = ["powershell.exe", "-NoProfile", "-Command"]
    version = subprocess.check_output(ps + ["$PSVersionTable.PSVersion.ToString()"], timeout=20)
    assert version.startswith(b"5.1.")
    old = subprocess.run(ps + ["cf hook codex || exit 2"], input=b"{}", capture_output=True, timeout=20)
    assert old.returncode == 1 and b"||" in old.stderr


@pytest.mark.parametrize("agent,shell", [
    ("codex", "powershell.exe"), ("codex", "pwsh.exe"), ("cursor", "powershell.exe"),
    ("gemini", "powershell.exe"), ("copilot", "powershell.exe"), ("claude-code", "bash.exe"),
])
def test_installed_command(tmp_path, agent, shell):
    repo = tmp_path / "dummy repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    command = installed(repo, agent)
    if shell == "bash.exe":
        bash = Path(shutil.which("git.exe")).parents[1] / "bin" / "bash.exe"
        argv = [str(bash), "--noprofile", "--norc", "-c", command]
    else:
        argv = [shutil.which(shell), "-NoProfile", "-Command", command]
    env = dict(os.environ, CODEFENCE_CACHE_DIR=str(tmp_path / "cache"))
    env.pop("PYTHONUTF8", None)
    env.pop("BASH_ENV", None)

    def run(raw, expected):
        result = subprocess.run(argv, cwd=repo, input=raw, env=env, capture_output=True, timeout=30)
        assert result.returncode == expected, (result.stdout, result.stderr)
        return result

    good = payload(agent, "git status")
    run(good, 0)
    denied = run(payload(agent, "Get-Content .env"), 2)
    assert b"SECRET" in denied.stderr
    run(b"{bad", 2)
    run(b"", 2)
    # Abrupt interpreter termination before the bridge can handle the exception.
    crash = tmp_path / "crash"
    crash.mkdir()
    (crash / "sitecustomize.py").write_text("import os; os._exit(73)\n")
    env["PYTHONPATH"] = str(crash)
    assert subprocess.run(["cf.exe", "hook", agent], cwd=repo, input=good, env=env,
                          capture_output=True, timeout=30).returncode == 73
    crashed = run(good, 2)
    if agent == "codex":
        assert b"CodeFence" in crashed.stderr and b"73" in crashed.stderr
    del env["PYTHONPATH"]
    empty = tmp_path / "empty"
    empty.mkdir()
    env["PATH"] = str(empty)
    if agent == "codex":
        # Keep Git available for policy loading, but remove every cf installation.
        env["PATH"] = str(Path(shutil.which("git.exe")).parent)
        assert shutil.which("cf.exe", path=env["PATH"]) is None
        run(good, 0)
        assert b"SECRET" in run(payload(agent, "Get-Content .env"), 2).stderr
        return
    run(good, 2)
    # A real native stand-in that exits 1 when neither search pattern matches.
    stub = empty / "cf.exe"
    shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "where.exe", stub)
    assert subprocess.run([stub, "hook", agent], cwd=repo, env=env, capture_output=True).returncode == 1
    run(good, 2)


def test_codex_literal_path_and_missing_launcher(tmp_path, monkeypatch):
    exe = tmp_path / "O'Brien $HOME space" / "cf.exe"
    exe.parent.mkdir()
    shutil.copyfile(agent_hooks._current_cf_exe(), exe)
    monkeypatch.setattr(agent_hooks.sys, "argv", [str(exe)])
    ps = shutil.which("powershell.exe")
    monkeypatch.setenv("PATH", str(Path(shutil.which("git.exe")).parent))
    assert shutil.which("cf.exe") is None
    monkeypatch.delenv("CODEX_POWERSHELL_PATH", raising=False)
    command = installed(tmp_path, "codex")
    assert "O''Brien $HOME space" in command
    assert agent_hooks.command_issues(str(tmp_path)) == []
    exe.unlink()
    failed = subprocess.run([ps, "-NoProfile", "-Command", command], cwd=tmp_path,
                            input=payload("codex", "git status"), capture_output=True, timeout=30)
    assert failed.returncode == 2 and b"cannot start cf.exe" in failed.stderr
    assert "Cannot find cf.exe" in agent_hooks.command_issues(str(tmp_path))[0]
    with pytest.raises(agent_hooks.AgentHookError, match="Cannot find cf.exe"):
        agent_hooks.install(str(tmp_path / "fresh"), "codex")
    assert not (tmp_path / "fresh/.codex/hooks.json").exists()


def test_doctor_checks_real_windows_commands_and_rejects_legacy(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["cf.exe", "init"], cwd=tmp_path, input=b"", check=True, timeout=60)
    install = subprocess.run(["cf.exe", "install-agent-hooks", "all"], cwd=tmp_path,
                             capture_output=True, check=True, timeout=60)
    doctor = subprocess.run(["cf.exe", "doctor"], cwd=tmp_path, capture_output=True, timeout=90)
    for output in (install.stdout, doctor.stdout):
        assert agent_hooks.WINDOWS_CODEX_STATUS.encode() in output
        assert b"NOT WORKING" not in output and b"simulated hooks only" not in output
    assert b"agent hooks configured:" in doctor.stdout
    path = tmp_path / ".codex/hooks.json"
    data = json.loads(path.read_text())
    entry = data["hooks"]["PreToolUse"][0]["hooks"][0]
    entry["commandWindows"] = entry["commandWindows"].replace("cf.exe' hook", "stale.exe' hook")
    path.write_text(json.dumps(data))
    for agent in agent_hooks.AGENTS:
        if agent != "codex":
            agent_hooks.uninstall(str(tmp_path), agent)
    result = subprocess.run(["cf.exe", "doctor"], cwd=tmp_path, capture_output=True, timeout=90)
    assert result.returncode == 3
    assert b"codex: stale or incompatible" in result.stdout
    assert b"cf.exe path" in result.stdout
