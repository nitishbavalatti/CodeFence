"""Gemini CLI as a governed agent: adapter, `cf-gemini`, hook bridge, installer.

Formats come from Gemini CLI's published hooks and tools reference (read 2026-12-13): BeforeTool event, stdin JSON
{tool_name, tool_input, cwd, hook_event_name}, stdout must be only JSON, exit 2 blocks, hook timeouts are in MILLISECONDS.
Simulated payloads only: never run against a real Gemini CLI session.

TestRegressions pins bugs found while building this (a `**` sweep, a brace pattern, an extglob and a symlinked directory each
read a secret past the first version of the glob expander). Each must stay a BLOCK."""

import json
import os
from types import SimpleNamespace

import pytest

from codefence import agent_hooks, hook_bridge
from codefence.agent_adapter import OperationType
from codefence.sandbox import CommandDecision, Decision

EVENT = "BeforeTool"


def make_repo(tmp_path, files=None):
    root = tmp_path / "repo"
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in (files or {".env": "S=1\n", "src/a.py": "x\n", "src/sub/b.py": "y\n", "README.md": "r\n", ".git/config": "g\n"}).items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return str(root)


def secret_aware(op):
    """Stands in for the real adapter: a path whose name is .env or ends in .pem is a BLOCK, everything else ALLOW."""
    bad = os.path.basename(op.target).lower() in (".env",) or op.target.lower().endswith(".pem")
    d = Decision.BLOCK if bad else Decision.ALLOW
    return SimpleNamespace(decision=CommandDecision(op.target, d, f"path classified SECRET: {op.target}" if bad else "allowed"))


class Recorder:
    def __init__(self, fn=secret_aware):
        self.fn, self.seen = fn, []

    def __call__(self, op):
        self.seen.append((op.op_type, op.target, op.agent_name))
        return self.fn(op)


def fire(root, tool, tool_input, ev=None, strict=False, event=EVENT, cwd=None):
    payload = {"hook_event_name": event, "cwd": cwd or root, "session_id": "s", "timestamp": "t", "tool_name": tool, "tool_input": tool_input}
    return hook_bridge.run_hook("gemini", json.dumps(payload), root, ev or Recorder(), strict=strict)


# ------------------------------------------------------------------------------------------------ registration

def test_gemini_is_registered_everywhere_the_other_agents_are():
    from codefence import cli
    from codefence.agent_adapter import ADAPTER_REGISTRY, GeminiCliAdapter

    assert "gemini" in hook_bridge.AGENTS and "gemini" in cli.KNOWN_AGENTS
    assert ADAPTER_REGISTRY["gemini"] is GeminiCliAdapter and GeminiCliAdapter.agent_name == "gemini"
    assert callable(cli.main_gemini) and "scan" in cli.main_gemini.commands and "hook" in cli.main_gemini.commands
    assert agent_hooks.config_path("/r", "gemini") == os.path.join("/r", ".gemini", "settings.json")


def test_the_cf_gemini_binary_is_declared_for_packaging():
    root = os.path.dirname(os.path.dirname(__file__))
    assert 'cf-gemini = "codefence.cli:main_gemini"' in open(os.path.join(root, "pyproject.toml")).read()
    assert "cf-gemini" in open(os.path.join(root, "scripts", "verify_packaging.sh")).read()


def test_operations_are_attributed_to_gemini(tmp_path):
    root = make_repo(tmp_path)
    rec = Recorder()
    fire(root, "run_shell_command", {"command": "ls"}, rec)
    fire(root, "read_file", {"file_path": "src/a.py"}, rec)
    assert {agent for _, _, agent in rec.seen} == {"gemini"}


# ------------------------------------------------------------------------------------------------ parsing built-in tools

@pytest.mark.parametrize("tool,tool_input,expected", [
    ("run_shell_command", {"command": "git status", "dir_path": "src"}, (OperationType.RUN_COMMAND, "git status")),
    ("read_file", {"file_path": "src/a.py", "start_line": 1}, (OperationType.READ, os.path.join("src", "a.py"))),
    ("read_file", {"absolute_path": "{root}/src/a.py"}, (OperationType.READ, os.path.join("src", "a.py"))),          # older argument name
    ("read_file", {"path": "src/a.py"}, (OperationType.READ, os.path.join("src", "a.py"))),
    ("write_file", {"file_path": "{root}/new.py", "content": "x"}, (OperationType.WRITE, "new.py")),
    ("replace", {"file_path": "src/a.py", "old_string": "a", "new_string": "b"}, (OperationType.WRITE, os.path.join("src", "a.py"))),
    ("list_directory", {"dir_path": "src"}, (OperationType.READ, "src")),
    ("glob", {"pattern": "*.py", "dir_path": "src"}, (OperationType.READ, "src")),
    ("grep_search", {"pattern": "x", "dir_path": "src"}, (OperationType.READ, "src")),
    ("search_file_content", {"pattern": "x", "path": "src"}, (OperationType.READ, "src")),          # legacy alias
])
def test_each_builtin_tool_maps_to_the_right_operation(tmp_path, tool, tool_input, expected):
    root = make_repo(tmp_path)
    rec = Recorder(lambda op: SimpleNamespace(decision=CommandDecision(op.target, Decision.ALLOW, "ok")))
    tool_input = {k: v.replace("{root}", root) if isinstance(v, str) else v for k, v in tool_input.items()}
    fire(root, tool, tool_input, rec)
    assert [(t, tgt) for t, tgt, _ in rec.seen] == [expected]


@pytest.mark.parametrize("tool", ["run_shell_command", "read_file", "write_file", "replace"])
def test_a_known_tool_missing_its_argument_is_a_block(tmp_path, tool):
    r = fire(make_repo(tmp_path), tool, {})
    assert r.exit_code == 2 and r.decision == "error"


def test_tools_with_no_file_command_or_url_pass_through_and_say_so(tmp_path):
    root = make_repo(tmp_path)
    for tool, inp in [("google_web_search", {"query": "x"}), ("write_todos", {"todos": []}), ("save_memory", {"fact": "x"}),
                      ("mcp_server_tool", {"anything": 1})]:
        rec = Recorder()
        r = fire(root, tool, inp, rec)
        assert r.exit_code == 0 and rec.seen == [], tool
        assert "no file, command or URL" in r.reason


def test_the_event_must_be_beforetool(tmp_path):
    root = make_repo(tmp_path)
    for event in ("AfterTool", "PreToolUse", "BeforeModel", "SessionStart"):
        assert fire(root, "read_file", {"file_path": "a"}, event=event).exit_code == 2, event
    assert fire(root, "read_file", {"file_path": "src/a.py"}, event=None).exit_code == 0     # a missing event field is tolerated


# ------------------------------------------------------------------------------------------------ web_fetch

def test_every_url_inside_a_web_fetch_prompt_is_judged_without_trailing_punctuation(tmp_path):
    root = make_repo(tmp_path)
    rec = Recorder()
    fire(root, "web_fetch", {"prompt": "Compare https://a.example/x?y=1, (see https://b.example/docs). Then summarise http://c.example/."}, rec)
    assert [t for _, t, _ in rec.seen] == ["https://a.example/x?y=1", "https://b.example/docs", "http://c.example/"]
    assert all(op == OperationType.NETWORK_REQUEST for op, _, _ in rec.seen)


def test_one_bad_url_among_several_blocks_the_call(tmp_path):
    ev = Recorder(lambda op: SimpleNamespace(decision=CommandDecision(
        op.target, Decision.BLOCK if "evil" in op.target else Decision.ALLOW, "blocked host")))
    r = fire(make_repo(tmp_path), "web_fetch", {"prompt": "https://ok.example and https://evil.example/x"}, ev)
    assert r.exit_code == 2 and "blocked host" in r.stderr


@pytest.mark.parametrize("prompt", ["summarise the docs", "", "ftp://x.example/a", "example.com/page"])
def test_a_web_fetch_with_no_url_to_judge_fails_closed(tmp_path, prompt):
    r = fire(make_repo(tmp_path), "web_fetch", {"prompt": prompt})
    assert r.exit_code == 2 and "no URL" in r.stderr


# ------------------------------------------------------------------------------------------------ rendering

def test_allow_is_json_only_on_stdout_exit_0(tmp_path):
    r = fire(make_repo(tmp_path), "read_file", {"file_path": "src/a.py"})
    assert (r.exit_code, r.stderr) == (0, "") and json.loads(r.stdout) == {"decision": "allow"}


def test_block_is_exit_2_with_stderr_reason_and_json_only_stdout(tmp_path):
    r = fire(make_repo(tmp_path), "read_file", {"file_path": ".env"})
    assert r.exit_code == 2 and "SECRET" in r.stderr
    out = json.loads(r.stdout)                                  # stdout must parse as JSON and contain nothing else
    assert out["decision"] == "deny" and "SECRET" in out["reason"]


def test_review_is_a_deny_because_gemini_has_no_ask_signal(tmp_path):
    ev = Recorder(lambda op: SimpleNamespace(decision=CommandDecision(op.target, Decision.REVIEW, "new dependency")))
    root = make_repo(tmp_path)
    for strict in (False, True):
        r = fire(root, "run_shell_command", {"command": "pip install x"}, ev, strict=strict)
        assert r.exit_code == 2 and json.loads(r.stdout)["decision"] == "deny"


@pytest.mark.parametrize("raw", ["", "nope", "[]", "{", "null"])
def test_unparsable_input_blocks_with_json_stdout(tmp_path, raw):
    r = hook_bridge.run_hook("gemini", raw, make_repo(tmp_path), Recorder())
    assert r.exit_code == 2 and json.loads(r.stdout)["decision"] == "deny"


def test_an_adapter_exception_blocks_and_does_not_leak_its_message(tmp_path):
    def boom(op):
        raise RuntimeError("token-xyz in a traceback")
    r = fire(make_repo(tmp_path), "run_shell_command", {"command": "ls"}, boom)
    assert r.exit_code == 2 and "token-xyz" not in r.stdout + r.stderr


def test_a_block_stops_judging_the_remaining_operations(tmp_path):
    root = make_repo(tmp_path, {f"d/f{i}.py": "x" for i in range(50)})
    rec = Recorder(lambda op: SimpleNamespace(decision=CommandDecision(op.target, Decision.BLOCK, "stop")))
    r = fire(root, "read_many_files", {"include": ["d/**"]}, rec)
    assert r.exit_code == 2 and len(rec.seen) == 1          # 50 files matched, one judged: nothing can outweigh a block


# ------------------------------------------------------------------------------------------------ read_many_files

def reads(tmp_path, include, files=None, **kw):
    root = make_repo(tmp_path, files)
    rec = Recorder()
    r = fire(root, "read_many_files", {"include": include}, rec, **kw)
    return r, sorted(t for _, t, _ in rec.seen)


def test_a_directory_and_a_trailing_slash_mean_everything_below(tmp_path):
    for inc in (["src"], ["src/"], ["src/**"]):
        r, seen = reads(tmp_path / ("r" + str(abs(hash(tuple(inc))))), inc)
        assert r.exit_code == 0 and seen == [os.path.join("src", "a.py"), os.path.join("src", "sub", "b.py")], inc


def test_glob_forms_select_the_right_files(tmp_path):
    r, seen = reads(tmp_path, ["src/*.py"])
    assert seen == [os.path.join("src", "a.py")]
    r, seen = reads(tmp_path / "b", ["b.py"])                  # a bare name is judged at the root AND at any depth (over-matching is safe)
    assert seen == ["b.py", os.path.join("src", "sub", "b.py")]
    r, seen = reads(tmp_path / "c", ["src/*.PY"])                          # below the literal prefix, globs match case-insensitively: over-matching is the safe side
    assert seen == [os.path.join("src", "a.py")]
    r, seen = reads(tmp_path / "d", ["SRC/A.PY"])                          # a plain path is judged exactly as given
    assert seen == [os.path.join("SRC", "A.PY")]


def test_a_bare_secret_name_is_judged_at_every_depth_not_just_the_root(tmp_path):
    """include ['x.pem'] might be matched at depth by Gemini; it was once judged only at the root."""
    root = make_repo(tmp_path, {"config/deep/x.pem": "k", "src/a.py": "x"})
    r = fire(root, "read_many_files", {"include": ["x.pem"]})
    assert r.exit_code == 2 and "x.pem" in r.stderr


def test_git_internals_are_never_expanded(tmp_path):
    """No secret in this tree, so the sweep cannot stop early and every enumerated file is recorded."""
    r, seen = reads(tmp_path, ["**"], {"src/a.py": "x", "README.md": "r", ".git/config": "g", ".git/objects/ab/cd": "o"})
    assert r.exit_code == 0 and seen == ["README.md", os.path.join("src", "a.py")]


def test_zero_matches_is_an_allow_that_says_nothing_was_read(tmp_path):
    r, seen = reads(tmp_path, ["nothing-here/**", "*.zzz"])
    assert r.exit_code == 0 and seen == [] and "matched no files" in r.reason


@pytest.mark.parametrize("include", [None, [], "src", [""], [1], {"a": 1}])
def test_a_missing_or_malformed_include_list_blocks(tmp_path, include):
    root = make_repo(tmp_path)
    inp = {} if include is None else {"include": include}
    assert fire(root, "read_many_files", inp).exit_code == 2


def test_the_legacy_paths_argument_is_still_judged(tmp_path):
    root = make_repo(tmp_path)
    rec = Recorder()
    assert fire(root, "read_many_files", {"paths": [".env"]}, rec).exit_code == 2 and rec.seen[0][1] == ".env"


def test_a_match_count_over_the_limit_is_refused_not_partially_judged(tmp_path, monkeypatch):
    monkeypatch.setattr(hook_bridge, "MAX_GLOB_MATCHES", 3)
    root = make_repo(tmp_path, {f"d/f{i}.py": "x" for i in range(10)})
    r = fire(root, "read_many_files", {"include": ["d/**"]})
    assert r.exit_code == 2 and "narrow the pattern" in r.stderr


def test_glob_outside_the_repository_or_climbing_out_is_refused(tmp_path):
    root = make_repo(tmp_path)
    for inc in (["../**"], ["src/../../**"], ["/etc/*"], [os.path.dirname(root) + "/*"]):
        r = fire(root, "read_many_files", {"include": inc})
        assert r.exit_code == 2 and "cannot be judged" in r.stderr or "climbs out" in r.stderr, inc


def test_a_plain_path_outside_the_repository_is_left_to_the_adapter(tmp_path):
    root = make_repo(tmp_path)
    rec = Recorder()
    fire(root, "read_many_files", {"include": ["../outside.txt"]}, rec)
    assert rec.seen and rec.seen[0][1].endswith("outside.txt") and rec.seen[0][1] != ".env"


# ------------------------------------------------------------------------------------------------ regressions

class TestRegressions:
    """Each of these once returned ALLOW for a call that reads `.env`."""

    @pytest.mark.parametrize("include", [
        ["**"], ["*"], ["**/*"], ["./**"], ["."],                       # `**` alone matched only directories under pathlib: zero files, then 'allow'
        ["**/{.env,x.pem}"], ["{.env,zzz}"], ["{src,.}/**"],             # braces were treated as literal characters: zero matches, then 'allow'
        [".env"], ["./.env"], ["**/.EnV"], [".e*"], ["?env"], [".[e]nv"],
        ["src/**", "**/.env"],                                          # one bad pattern among good ones
    ])
    def test_every_way_of_naming_the_secret_blocks(self, tmp_path, include):
        r, seen = reads(tmp_path, include)
        assert r.exit_code == 2 and ".env" in r.stderr, include

    @pytest.mark.parametrize("include", [["+(a|b)"], ["@(x)"], ["!(a)"], ["?(a)"], ["*(a)"], ["src/+(a|b).py"]])
    def test_extglob_syntax_is_refused_even_without_a_star_in_it(self, tmp_path, include):
        """`+(a|b)` contains no * or ? so it once looked like a plain filename and was waved through."""
        r, _ = reads(tmp_path, include)
        assert r.exit_code == 2 and "extglob" in r.stderr

    def test_a_symlinked_directory_is_enumerated_under_its_own_name(self, tmp_path):
        other = tmp_path / "other"
        other.mkdir()
        (other / ".env").write_text("S=1")
        root = make_repo(tmp_path / "r")
        os.makedirs(os.path.join(root, "lnk"))
        os.symlink(str(other), os.path.join(root, "lnk", "ext"))
        for include in (["lnk/**"], ["lnk/ext/.e*"], ["lnk/ext/{.env,x}"]):
            rec = Recorder(lambda op: SimpleNamespace(decision=CommandDecision(
                op.target, Decision.BLOCK if os.path.basename(op.target) == ".env" else Decision.ALLOW, "SECRET")))
            assert fire(root, "read_many_files", {"include": include}, rec).exit_code == 2, include

    def test_a_symlink_pointing_back_at_the_repository_is_still_enumerated_and_terminates(self, tmp_path):
        """Skipping any directory whose real path was already seen hid `lnk/loop/.env`; only a CYCLE may be cut."""
        root = make_repo(tmp_path)
        os.makedirs(os.path.join(root, "lnk"))
        os.symlink(root, os.path.join(root, "lnk", "loop"))
        for include in (["lnk/loop/.e*"], ["lnk/**"], ["lnk/loop/lnk/loop/.env"]):
            r = fire(root, "read_many_files", {"include": include})
            assert r.exit_code == 2 and ".env" in r.stderr, include
        r = fire(root, "read_many_files", {"include": ["lnk/loop/src/*.py"]})
        assert r.exit_code == 0

    def test_the_walker_lists_a_symlinked_directory_under_every_name_it_has(self, tmp_path):
        """Outcome-neutral for a name-based classifier, but the contract matters: two names for one directory are both listed."""
        other = tmp_path / "x"
        other.mkdir()
        (other / "k.pem").write_text("k")
        root = make_repo(tmp_path / "r", {"README.md": "r"})
        os.makedirs(os.path.join(root, "lnk"))
        for name in ("a", "b"):
            os.symlink(str(other), os.path.join(root, "lnk", name))
        listed = sorted(p.replace(os.sep, "/") for p in hook_bridge._walk_from(root, "lnk"))
        assert listed == ["lnk/a/k.pem", "lnk/b/k.pem"]

    def test_the_walker_cuts_only_a_real_cycle(self, tmp_path):
        root = make_repo(tmp_path, {"a/f.py": "x"})
        os.symlink(root, os.path.join(root, "a", "back"))
        listed = [p.replace(os.sep, "/") for p in hook_bridge._walk_from(root, "")]
        assert "a/f.py" in listed and not any(p.startswith("a/back/a/back") for p in listed)    # terminates

    def test_an_empty_expansion_is_never_confused_with_a_denied_one(self, tmp_path):
        """Zero operations used to be reported as a plain allow with no reason; it must say nothing was read."""
        r, seen = reads(tmp_path, ["*.nothing"])
        assert r.exit_code == 0 and seen == [] and "matched no files" in r.reason


# ------------------------------------------------------------------------------------------------ installer

def read(path):
    with open(path) as fh:
        return json.load(fh)


def test_install_writes_a_fail_closed_beforetool_hook_with_a_millisecond_timeout(tmp_path):
    res = agent_hooks.install(str(tmp_path), "gemini")
    cfg = read(res.path)
    (entry,) = cfg["hooks"]["BeforeTool"]
    (hook,) = entry["hooks"]
    assert hook["command"] == agent_hooks.hook_command("gemini") and hook["type"] == "command" and hook["name"] == "codefence"
    assert hook["timeout"] == 30_000                      # Gemini reads milliseconds; 30 would mean 30 ms
    assert res.path.endswith(os.path.join(".gemini", "settings.json"))


def test_the_matcher_covers_every_tool_the_bridge_mediates_and_nothing_else_is_pretended(tmp_path):
    matcher = read(agent_hooks.install(str(tmp_path), "gemini").path)["hooks"]["BeforeTool"][0]["matcher"].split("|")
    assert set(matcher) == {"run_shell_command", "read_file", "read_many_files", "write_file", "replace", "glob",
                            "grep_search", "search_file_content", "list_directory", "web_fetch"}
    root = make_repo(tmp_path / "r")
    minimal = {"run_shell_command": {"command": "ls"}, "read_file": {"file_path": "src/a.py"}, "read_many_files": {"include": ["src/**"]},
               "write_file": {"file_path": "n.py"}, "replace": {"file_path": "src/a.py"}, "glob": {"pattern": "*", "dir_path": "src"},
               "grep_search": {"pattern": "x", "dir_path": "src"}, "search_file_content": {"pattern": "x", "path": "src"},
               "list_directory": {"dir_path": "src"}, "web_fetch": {"prompt": "https://a.example"}}
    for tool in matcher:
        rec = Recorder()
        fire(root, tool, minimal[tool], rec)
        assert rec.seen, f"{tool} is in the matcher but the bridge judges nothing for it"


def test_install_preserves_other_settings_and_hooks_and_uninstall_restores_them_exactly(tmp_path):
    path = tmp_path / ".gemini" / "settings.json"
    path.parent.mkdir()
    mine = {"theme": "GitHub", "hooks": {"BeforeTool": [{"matcher": "write_file", "hooks": [{"type": "command", "command": "./mine.sh"}]}],
                                         "SessionStart": [{"hooks": [{"type": "command", "command": "./hi.sh"}]}]}}
    path.write_text(json.dumps(mine))
    agent_hooks.install(str(tmp_path), "gemini")
    after = read(path)
    assert after["theme"] == "GitHub" and after["hooks"]["SessionStart"] == mine["hooks"]["SessionStart"]
    assert mine["hooks"]["BeforeTool"][0] in after["hooks"]["BeforeTool"] and len(after["hooks"]["BeforeTool"]) == 2
    assert not agent_hooks.install(str(tmp_path), "gemini").changed                       # idempotent
    agent_hooks.uninstall(str(tmp_path), "gemini")
    assert read(path) == mine


def test_uninstall_deletes_a_settings_file_that_held_only_the_hook(tmp_path):
    res = agent_hooks.install(str(tmp_path), "gemini")
    assert agent_hooks.uninstall(str(tmp_path), "gemini").changed and not os.path.exists(res.path)


def test_a_corrupt_settings_file_is_refused_not_overwritten(tmp_path):
    path = tmp_path / ".gemini" / "settings.json"
    path.parent.mkdir()
    path.write_text("{ nope")
    with pytest.raises(agent_hooks.AgentHookError):
        agent_hooks.install(str(tmp_path), "gemini")
    assert path.read_text() == "{ nope"


def test_installed_agents_sees_gemini_and_only_gemini(tmp_path):
    agent_hooks.install(str(tmp_path), "gemini")
    assert agent_hooks.installed_agents(str(tmp_path)) == ["gemini"]
