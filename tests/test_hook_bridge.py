"""The hook bridge (codefence/hook_bridge.py) and its installer (codefence/agent_hooks.py).

What matters most, in order: (1) nothing it cannot understand is ever an allow, (2) BLOCK is the exit code every
agent documents as blocking, (3) the verdict comes from the shared adapter, not from logic copied here."""

import json
import os
from types import SimpleNamespace

import pytest

from codefence import agent_hooks, hook_bridge
from codefence.agent_adapter import OperationType
from codefence.sandbox import CommandDecision, Decision

ROOT = "/repo"


def fake_eval(verdicts=None, default=Decision.ALLOW, reason="ok"):
    """An evaluate() that records what it was asked and answers per (op_type, target)."""
    verdicts, seen = verdicts or {}, []

    def evaluate(op):
        seen.append((op.op_type, op.target))
        d = verdicts.get((op.op_type, op.target), default)
        return SimpleNamespace(decision=CommandDecision(op.target, d, reason if d != Decision.ALLOW else "allowed"))

    evaluate.seen = seen
    return evaluate


def run(agent, payload, evaluate=None, strict=False, raw=None):
    text = raw if raw is not None else json.dumps(payload)
    return hook_bridge.run_hook(agent, text, ROOT, evaluate or fake_eval(), strict=strict)


# ------------------------------------------------------------------------------------------------ parsing

def test_claude_bash_read_write_fetch_map_to_the_six_operation_types():
    ev = fake_eval()
    run("claude-code", {"tool_name": "Bash", "tool_input": {"command": "ls"}}, ev)
    run("claude-code", {"tool_name": "Read", "tool_input": {"file_path": "/repo/a.py"}, "cwd": ROOT}, ev)
    run("claude-code", {"tool_name": "Edit", "tool_input": {"file_path": "/repo/src/b.py"}}, ev)
    run("claude-code", {"tool_name": "WebFetch", "tool_input": {"url": "https://example.com"}}, ev)
    assert ev.seen == [
        (OperationType.RUN_COMMAND, "ls"),
        (OperationType.READ, "a.py"),
        (OperationType.WRITE, os.path.join("src", "b.py")),
        (OperationType.NETWORK_REQUEST, "https://example.com"),
    ]


def test_absolute_paths_inside_the_repo_become_relative_and_outside_stay_absolute():
    ev = fake_eval()
    run("claude-code", {"tool_name": "Write", "tool_input": {"file_path": "/repo/../etc/passwd"}}, ev)
    run("claude-code", {"tool_name": "Write", "tool_input": {"file_path": "docs/../x.py"}, "cwd": "/repo"}, ev)
    assert ev.seen[0] == (OperationType.WRITE, os.path.normpath("/etc/passwd"))      # `..` cannot smuggle a path into the repo
    assert ev.seen[1] == (OperationType.WRITE, "x.py")


def test_codex_apply_patch_yields_one_operation_per_file_including_delete_and_move():
    patch = ("*** Begin Patch\n*** Add File: new.py\n+x\n*** Update File: src/a.py\n@@\n-a\n+b\n"
             "*** Move to: src/b.py\n*** Delete File: old.py\n*** End Patch")
    ev = fake_eval()
    run("codex", {"tool_name": "apply_patch", "tool_input": {"command": patch}, "cwd": ROOT}, ev)
    assert ev.seen == [
        (OperationType.WRITE, "new.py"), (OperationType.WRITE, os.path.join("src", "a.py")),
        (OperationType.DELETE, "old.py"), (OperationType.WRITE, os.path.join("src", "b.py")),
    ]


def test_a_shell_wrapped_patch_is_judged_as_a_command_and_as_file_writes():
    cmd = "apply_patch <<'EOF'\n*** Begin Patch\n*** Update File: .env\n@@\n-a\n+b\n*** End Patch\nEOF"
    ev = fake_eval()
    run("codex", {"tool_name": "Bash", "tool_input": {"command": cmd}}, ev)
    assert (OperationType.RUN_COMMAND, cmd) in ev.seen and (OperationType.WRITE, ".env") in ev.seen


def test_a_patch_in_any_one_file_blocks_the_whole_call():
    patch = "*** Begin Patch\n*** Update File: ok.py\n*** Update File: .env\n*** End Patch"
    ev = fake_eval({(OperationType.WRITE, ".env"): Decision.BLOCK}, reason="secret")
    r = run("codex", {"tool_name": "apply_patch", "tool_input": {"command": patch}}, ev)
    assert r.exit_code == hook_bridge.BLOCK_EXIT and r.decision == "block"


def test_cursor_events():
    ev = fake_eval()
    run("cursor", {"hook_event_name": "beforeShellExecution", "command": "git status", "cwd": ROOT}, ev)
    run("cursor", {"hook_event_name": "beforeReadFile", "file_path": "/repo/a.py"}, ev)
    run("cursor", {"hook_event_name": "preToolUse", "tool_name": "Write", "tool_input": {"file_path": "/repo/w.py"}}, ev)
    assert ev.seen == [(OperationType.RUN_COMMAND, "git status"), (OperationType.READ, "a.py"), (OperationType.WRITE, "w.py")]


def test_cursor_after_edit_cannot_block_and_is_reported_as_not_judged():
    r = run("cursor", {"hook_event_name": "afterFileEdit", "file_path": "/repo/a.py"})
    assert r.exit_code == 0 and json.loads(r.stdout) == {"permission": "allow"}


def test_copilot_accepts_tool_args_as_an_object_or_a_json_string():
    ev = fake_eval()
    run("copilot", {"toolName": "bash", "toolArgs": {"command": "ls"}}, ev)
    run("copilot", {"toolName": "bash", "toolArgs": json.dumps({"command": "pwd"})}, ev)
    run("copilot", {"toolName": "edit", "toolArgs": {"path": "/repo/a.py"}}, ev)
    assert ev.seen == [(OperationType.RUN_COMMAND, "ls"), (OperationType.RUN_COMMAND, "pwd"), (OperationType.WRITE, "a.py")]


def test_an_unknown_tool_with_a_path_is_judged_as_a_write_not_waved_through():
    ev = fake_eval()
    run("claude-code", {"tool_name": "SomeNewTool", "tool_input": {"file_path": "/repo/x.py"}}, ev)
    assert ev.seen == [(OperationType.WRITE, "x.py")]


def test_a_tool_with_nothing_recognisable_passes_through_and_says_so():
    ev = fake_eval()
    r = run("claude-code", {"tool_name": "TodoWrite", "tool_input": {"todos": []}}, ev)
    assert r.exit_code == 0 and r.stdout == "" and ev.seen == []
    assert "no file, command or URL" in r.reason


# ------------------------------------------------------------------------------------------------ fail closed

@pytest.mark.parametrize("agent", hook_bridge.AGENTS)
@pytest.mark.parametrize("raw", ["", "not json", "[]", "null", "42", "{"])
def test_unparsable_input_is_a_block_for_every_agent(agent, raw):
    r = run(agent, None, raw=raw)
    assert r.exit_code == hook_bridge.BLOCK_EXIT and r.decision == "error"


@pytest.mark.parametrize("payload", [
    {"tool_name": "Bash", "tool_input": {}},                       # known tool, no command
    {"tool_name": "Write", "tool_input": {}},                      # known tool, no path
    {"tool_name": "Read", "tool_input": {"file_path": ""}},
    {"tool_name": "WebFetch", "tool_input": {"url": 5}},
    {"tool_name": "Bash", "tool_input": "not an object"},
    {"tool_name": "Bash", "tool_input": "{bad json"},
    {"tool_name": "apply_patch", "tool_input": {"command": "no headers here"}},
    {"tool_input": {"command": "ls"}},                             # no tool name
    {"tool_name": ["Bash"], "tool_input": {"command": "ls"}},
    {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}},
])
def test_a_payload_that_cannot_be_understood_is_never_an_allow(payload):
    for agent in ("claude-code", "codex"):
        r = run(agent, payload)
        assert r.exit_code == hook_bridge.BLOCK_EXIT, payload


def test_unsupported_cursor_event_and_missing_cursor_fields_block():
    assert run("cursor", {"hook_event_name": "somethingNew"}).exit_code == 2
    assert run("cursor", {"hook_event_name": "beforeShellExecution"}).exit_code == 2
    assert run("cursor", {"hook_event_name": "beforeReadFile"}).exit_code == 2


def test_an_exception_in_the_adapter_is_a_block_and_does_not_leak_the_message():
    def boom(op):
        raise RuntimeError("secret-token-123 in the traceback")
    r = run("claude-code", {"tool_name": "Bash", "tool_input": {"command": "ls"}}, boom)
    assert r.exit_code == 2 and "secret-token-123" not in r.stderr + r.stdout and "RuntimeError" in r.stderr


def test_run_hook_never_raises_even_on_a_hostile_object():
    class Hostile:
        def __getattr__(self, name):
            raise ZeroDivisionError

    r = hook_bridge.run_hook("claude-code", json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}}), ROOT,
                             lambda op: Hostile())
    assert r.exit_code == 2


# ------------------------------------------------------------------------------------------------ rendering

def test_block_is_exit_2_with_the_reason_on_stderr_for_every_agent():
    ev = fake_eval(default=Decision.BLOCK, reason="path classified SECRET")
    for agent, payload in {
        "claude-code": {"tool_name": "Read", "tool_input": {"file_path": ".env"}},
        "codex": {"tool_name": "Bash", "tool_input": {"command": "cat .env"}},
        "copilot": {"toolName": "view", "toolArgs": {"path": ".env"}},
        "cursor": {"hook_event_name": "beforeReadFile", "file_path": ".env"},
    }.items():
        r = run(agent, payload, ev)
        assert r.exit_code == 2, agent                 # never 1: Cursor treats 1 as a hook failure and proceeds
        assert "SECRET" in r.stderr, agent
    cur = run("cursor", {"hook_event_name": "beforeReadFile", "file_path": ".env"}, ev)
    assert json.loads(cur.stdout)["permission"] == "deny"


def test_allow_is_silent_except_on_cursor_and_never_an_explicit_allow_elsewhere():
    for agent, payload in {
        "claude-code": {"tool_name": "Bash", "tool_input": {"command": "ls"}},
        "codex": {"tool_name": "Bash", "tool_input": {"command": "ls"}},
        "copilot": {"toolName": "bash", "toolArgs": {"command": "ls"}},
    }.items():
        r = run(agent, payload)
        assert (r.exit_code, r.stdout, r.stderr) == (0, "", ""), agent   # an explicit allow would skip the agent's own prompts
    r = run("cursor", {"hook_event_name": "beforeShellExecution", "command": "ls"})
    assert r.exit_code == 0 and json.loads(r.stdout) == {"permission": "allow"}


def test_review_asks_where_the_agent_can_ask_and_denies_where_it_cannot():
    ev = fake_eval(default=Decision.REVIEW, reason="new dependency")
    claude = run("claude-code", {"tool_name": "Bash", "tool_input": {"command": "pip install x"}}, ev)
    assert claude.exit_code == 0
    out = json.loads(claude.stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "ask" and out["hookEventName"] == "PreToolUse"

    cursor_shell = run("cursor", {"hook_event_name": "beforeShellExecution", "command": "pip install x"}, ev)
    assert cursor_shell.exit_code == 0 and json.loads(cursor_shell.stdout)["permission"] == "ask"

    for agent, payload in {
        "cursor": {"hook_event_name": "beforeReadFile", "file_path": "x"},
        "codex": {"tool_name": "Bash", "tool_input": {"command": "pip install x"}},      # Codex rejects "ask"
        "copilot": {"toolName": "bash", "toolArgs": {"command": "pip install x"}},
    }.items():
        r = run(agent, payload, ev)
        assert r.exit_code == 2 and "human decision" in r.stderr, agent


def test_strict_turns_every_review_into_a_deny():
    ev = fake_eval(default=Decision.REVIEW, reason="new dependency")
    r = run("claude-code", {"tool_name": "Bash", "tool_input": {"command": "pip install x"}}, ev, strict=True)
    assert r.exit_code == 2 and "--strict" in r.stderr


def test_the_strictest_operation_wins():
    patch = "*** Begin Patch\n*** Update File: a.py\n*** Update File: b.py\n*** End Patch"
    ev = fake_eval({(OperationType.WRITE, "a.py"): Decision.REVIEW, (OperationType.WRITE, "b.py"): Decision.BLOCK})
    r = run("claude-code", {"tool_name": "apply_patch", "tool_input": {"command": patch}}, ev)
    assert r.decision == "block"


# ------------------------------------------------------------------------------------------------ installer

def read(path):
    with open(path) as fh:
        return json.load(fh)


@pytest.mark.parametrize("agent", hook_bridge.AGENTS)
def test_install_registers_a_fail_closed_command_and_is_idempotent(tmp_path, agent):
    first = agent_hooks.install(str(tmp_path), agent)
    assert first.created and first.changed
    text = open(first.path).read()
    assert agent_hooks.hook_command(agent) in text
    snapshot = read(first.path)
    again = agent_hooks.install(str(tmp_path), agent)
    assert not again.changed and read(first.path) == snapshot       # a second install adds nothing
    assert agent in agent_hooks.installed_agents(str(tmp_path))


def test_install_preserves_the_users_own_hooks_and_settings(tmp_path):
    path = tmp_path / ".claude" / "settings.json"
    path.parent.mkdir()
    mine = {"model": "x", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./mine.sh"}]}],
                                    "Stop": [{"hooks": [{"type": "command", "command": "./bye.sh"}]}]}}
    path.write_text(json.dumps(mine))
    agent_hooks.install(str(tmp_path), "claude-code")
    after = read(path)
    assert after["model"] == "x" and after["hooks"]["Stop"] == mine["hooks"]["Stop"]
    assert mine["hooks"]["PreToolUse"][0] in after["hooks"]["PreToolUse"] and len(after["hooks"]["PreToolUse"]) == 2
    agent_hooks.uninstall(str(tmp_path), "claude-code")
    assert read(path) == mine                                       # exactly what was there before


def test_uninstall_deletes_a_file_that_held_only_codefence_entries(tmp_path):
    res = agent_hooks.install(str(tmp_path), "codex")
    assert os.path.exists(res.path)
    assert agent_hooks.uninstall(str(tmp_path), "codex").changed and not os.path.exists(res.path)
    assert not agent_hooks.uninstall(str(tmp_path), "codex").changed


def test_a_config_that_is_not_valid_json_is_refused_not_overwritten(tmp_path):
    path = tmp_path / ".cursor" / "hooks.json"
    path.parent.mkdir()
    path.write_text("{ this is not json")
    with pytest.raises(agent_hooks.AgentHookError):
        agent_hooks.install(str(tmp_path), "cursor")
    assert path.read_text() == "{ this is not json"
    with pytest.raises(agent_hooks.AgentHookError):
        agent_hooks.uninstall(str(tmp_path), "cursor")


def test_unexpected_shapes_are_refused(tmp_path):
    path = tmp_path / ".claude" / "settings.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"hooks": {"PreToolUse": "oops"}}))
    with pytest.raises(agent_hooks.AgentHookError):
        agent_hooks.install(str(tmp_path), "claude-code")
    path.write_text("[]")
    with pytest.raises(agent_hooks.AgentHookError):
        agent_hooks.install(str(tmp_path), "claude-code")


def test_installing_for_one_agent_leaves_the_others_untouched(tmp_path):
    agent_hooks.install(str(tmp_path), "claude-code")
    assert agent_hooks.installed_agents(str(tmp_path)) == ["claude-code"]
    agent_hooks.install(str(tmp_path), "cursor")
    agent_hooks.uninstall(str(tmp_path), "claude-code")
    assert agent_hooks.installed_agents(str(tmp_path)) == ["cursor"]


def test_the_timeout_is_set_and_below_what_the_agents_allow_by_default():
    assert 0 < agent_hooks.TIMEOUT_SECONDS <= 30


def test_upgrade_legacy_codex_hook_preserves_sibling_and_refuses_unknown_code(tmp_path):
    path = tmp_path / ".codex/hooks.json"
    path.parent.mkdir()
    mine = {"type": "command", "command": "./mine"}
    old = {"type": "command", "command": "cf hook codex || exit 2"}
    path.write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [mine, old]}]}}))
    assert agent_hooks.command_issues(str(tmp_path))
    agent_hooks.install(str(tmp_path), "codex")
    data = read(path)
    groups = data["hooks"]["PreToolUse"]
    assert groups[0]["hooks"] == [mine]
    hook = groups[1]["hooks"][0]
    assert hook["command"] == "cf hook codex || exit 2"
    assert "||" not in hook["commandWindows"] and hook["onFailure"] == "block"
    hook["commandWindows"] = "exit 0"
    path.write_text(json.dumps(data))
    assert "incompatible" in agent_hooks.command_issues(str(tmp_path))[0]
