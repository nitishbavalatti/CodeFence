"""`cf hook` as a real process: the command string an installed config registers is run through a real shell with
the agent's JSON on stdin, exactly as an agent would. See docs/AGENT_MEDIATION.md."""

import json
import os
import shutil
import stat
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(os.name == "nt", reason="uses /bin/sh and a shell shim; Windows is untested (see RELEASE_READINESS.md)")

SH = shutil.which("sh") or "/bin/sh"


@pytest.fixture()
def shim(tmp_path):
    """A directory holding a `cf` executable that runs THIS checkout, so `cf hook ...` resolves on PATH."""
    d = tmp_path / "bin"
    d.mkdir()
    f = d / "cf"
    f.write_text(f"#!{SH}\nexec {sys.executable} -c 'from codefence.cli import main as m; m()' \"$@\"\n")
    f.chmod(f.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return d


def registered_command(repo, agent):
    cfg = json.loads((repo / {"claude-code": ".claude/settings.json", "cursor": ".cursor/hooks.json",
                              "codex": ".codex/hooks.json", "copilot": ".github/hooks/codefence.json"}[agent]).read_text())
    found = []

    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                if k in ("command", "bash") and isinstance(v, str) and "cf hook" in v:
                    found.append(v)
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(cfg)
    assert found, f"no CodeFence command in {agent}'s config"
    return found[0]


def fire(h, repo, shim, agent, payload, path=None, raw=None):
    """Run the registered hook command exactly as the agent would: via sh, cwd = repo, payload on stdin."""
    cmd = registered_command(repo, agent)
    env = h.env({"PATH": f"{shim}{os.pathsep}/usr/bin{os.pathsep}/bin"} if path is None else {"PATH": path})
    r = subprocess.run([SH, "-c", cmd], cwd=repo, env=env, capture_output=True, timeout=120,
                       input=(raw if raw is not None else json.dumps(payload)).encode())
    return r.returncode, r.stdout.decode(), r.stderr.decode()


def test_claude_code_end_to_end_block_allow_and_review(h, repo, shim):
    (repo / ".env").write_text("X=1\n")
    assert h.cf("install-agent-hooks", "claude-code", "--path", str(repo)).code == 0

    code, out, err = fire(h, repo, shim, "claude-code", {"hook_event_name": "PreToolUse", "tool_name": "Read",
                                                          "tool_input": {"file_path": str(repo / ".env")}, "cwd": str(repo)})
    assert code == 2 and "SECRET" in err and out == ""

    code, out, err = fire(h, repo, shim, "claude-code", {"hook_event_name": "PreToolUse", "tool_name": "Write",
                                                          "tool_input": {"file_path": str(repo / "app" / "new.py")}, "cwd": str(repo)})
    assert (code, out, err) == (0, "", "")

    code, out, _ = fire(h, repo, shim, "claude-code", {"hook_event_name": "PreToolUse", "tool_name": "Write",
                                                        "tool_input": {"file_path": "/etc/cron.d/codefence-test"}, "cwd": str(repo)})
    assert code == 0 and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_a_missing_cf_blocks_instead_of_silently_disabling_the_control(h, repo, tmp_path):
    h.cf("install-agent-hooks", "claude-code", "--path", str(repo))
    empty = tmp_path / "empty-path"
    empty.mkdir()
    payload = {"tool_name": "Bash", "tool_input": {"command": "ls"}}
    code, _, err = fire(h, repo, empty, "claude-code", payload, path=str(empty))
    assert code == 2, "exit 127 would be a non-blocking hook failure in Claude Code and Cursor (fail-open)"
    # ...and the naive, unwrapped command is exactly that failure, which is why the installer never writes it:
    naive = subprocess.run([SH, "-c", "cf hook claude-code"], cwd=repo, env=h.env({"PATH": str(empty)}),
                           input=json.dumps(payload).encode(), capture_output=True)
    assert naive.returncode == 127


def test_garbage_on_stdin_blocks_through_the_real_process(h, repo, shim):
    h.cf("install-agent-hooks", "all", "--path", str(repo))
    for agent in ("claude-code", "cursor", "codex", "copilot"):
        code, _, err = fire(h, repo, shim, agent, None, raw="\x00 not json")
        assert code == 2 and "failing closed" in err, agent


def test_a_broken_policy_still_blocks_secrets_through_the_hook(h, repo, shim):
    (repo / ".env").write_text("X=1\n")
    h.cf("install-agent-hooks", "claude-code", "--path", str(repo))
    (repo / ".codefence" / "policy.yaml").write_text("confidentiality:\n  block_patterns: []\nsecurity: [not, a, mapping\n")
    code, _, err = fire(h, repo, shim, "claude-code", {"tool_name": "Read", "tool_input": {"file_path": ".env"}})
    assert code == 2 and "SECRET" in err


def test_cursor_gets_json_it_understands_and_exit_2_on_block(h, repo, shim):
    (repo / ".env").write_text("X=1\n")
    h.cf("install-agent-hooks", "cursor", "--path", str(repo))
    code, out, _ = fire(h, repo, shim, "cursor", {"hook_event_name": "beforeReadFile", "file_path": str(repo / ".env")})
    assert code == 2 and json.loads(out)["permission"] == "deny"
    code, out, _ = fire(h, repo, shim, "cursor", {"hook_event_name": "beforeShellExecution", "command": "git status", "cwd": str(repo)})
    assert code == 0 and json.loads(out) == {"permission": "allow"}


def test_codex_patch_touching_a_secret_is_blocked(h, repo, shim):
    h.cf("install-agent-hooks", "codex", "--path", str(repo))
    patch = "*** Begin Patch\n*** Update File: .env\n@@\n-a\n+b\n*** End Patch"
    code, _, err = fire(h, repo, shim, "codex", {"tool_name": "apply_patch", "tool_input": {"command": patch}, "cwd": str(repo)})
    assert code == 2 and "SECRET" in err


def test_copilot_tool_args_as_a_json_string(h, repo, shim):
    (repo / ".env").write_text("X=1\n")
    h.cf("install-agent-hooks", "copilot", "--path", str(repo))
    code, _, err = fire(h, repo, shim, "copilot", {"toolName": "bash", "toolArgs": json.dumps({"command": "cat .env"}), "cwd": str(repo)})
    assert code == 2 and ".env" in err


@pytest.mark.parametrize("payload,target_cmd", [
    ({"tool_name": "Read", "tool_input": {"file_path": ".env"}}, ["check-read", ".env"]),
    ({"tool_name": "Bash", "tool_input": {"command": "sudo rm -rf /"}}, ["check-command", "sudo rm -rf /"]),
    ({"tool_name": "Write", "tool_input": {"file_path": "app/ok.py"}}, ["check-write", "app/ok.py"]),
    ({"tool_name": "Write", "tool_input": {"file_path": ".github/workflows/x.yml"}}, ["check-write", ".github/workflows/x.yml"]),
])
def test_the_hook_and_cf_check_never_disagree(h, repo, shim, payload, target_cmd):
    """One source of truth: the hook's decision is the adapter's decision, re-expressed in the agent's signal."""
    (repo / ".env").write_text("X=1\n")
    h.cf("install-agent-hooks", "claude-code", "--path", str(repo))
    check = h.cf(*target_cmd, "--path", str(repo)).code                 # 0 ALLOW, 2 REVIEW, 1 BLOCK
    code, out, _ = fire(h, repo, shim, "claude-code", payload)
    if check == 0:
        assert (code, out) == (0, "")
    elif check == 2:
        assert code == 0 and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"
    else:
        assert code == 2


def test_install_uninstall_round_trip_through_the_cli_and_doctor(h, repo):
    assert "no agent hooks installed" in h.cf("doctor", "--path", str(repo)).out
    assert h.cf("install-agent-hooks", "all", "--path", str(repo)).code == 0
    assert "agent hooks configured: claude-code, cursor, codex, copilot" in h.cf("doctor", "--path", str(repo)).out
    assert h.cf("uninstall-agent-hooks", "all", "--path", str(repo)).code == 0
    assert "no agent hooks installed" in h.cf("doctor", "--path", str(repo)).out


def test_installing_over_a_corrupt_config_exits_3_and_leaves_it_alone(h, repo):
    p = repo / ".claude" / "settings.json"
    p.parent.mkdir()
    p.write_text("{ nope")
    r = h.cf("install-agent-hooks", "claude-code", "--path", str(repo))
    assert r.code == 3 and p.read_text() == "{ nope"
