"""
`cf install-agent-hooks <agent>` / `cf uninstall-agent-hooks <agent>`: write the vendor's hook configuration
so the agent calls `cf hook <agent>` before each action (docs/AGENT_MEDIATION.md §5 step 2).

Rules (each has a test):

  * Merge, never overwrite. The existing JSON is loaded; only CodeFence's own entries are added or replaced.
    A file that is not valid JSON is refused, not clobbered.
  * Idempotent: installing twice leaves one entry. Uninstall removes only entries carrying the marker
    command, and leaves the rest of the file (and the file, if anything else is in it) alone.
  * Fail closed at the shell level: the registered command is `cf hook <agent> || exit 2`. Agents treat
    most non-zero exits (including 127, "cf not found") as a hook FAILURE that lets the action proceed;
    only exit 2 blocks. Rewriting every failure to 2 means a broken or missing `cf` blocks instead of
    silently disabling the control.
  * Hook configuration is user-controlled. An agent run with hooks disabled, or on a surface that does not
    load them, is not mediated. `cf doctor` reports whether the config is present; it cannot report that
    the agent is actually loading it.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass

from codefence.hook_bridge import AGENTS

TIMEOUT_SECONDS = 30

# agent -> repo-relative config file
CONFIG_PATHS = {
    "claude-code": os.path.join(".claude", "settings.json"),
    "cursor": os.path.join(".cursor", "hooks.json"),
    "codex": os.path.join(".codex", "hooks.json"),
    "copilot": os.path.join(".github", "hooks", "codefence.json"),
    "gemini": os.path.join(".gemini", "settings.json"),
}

_CLAUDE_MATCHER = "Bash|PowerShell|Read|Edit|Write|MultiEdit|NotebookEdit|WebFetch|Glob|Grep"
_CODEX_MATCHER = "Bash|apply_patch|Edit|Write"
_CURSOR_PRE_TOOL_MATCHER = "Write|Delete|Shell|Read"
_GEMINI_MATCHER = "run_shell_command|read_file|read_many_files|write_file|replace|glob|grep_search|search_file_content|list_directory|web_fetch"
GEMINI_TIMEOUT_MS = TIMEOUT_SECONDS * 1000   # Gemini CLI hook timeouts are in MILLISECONDS


class AgentHookError(Exception):
    """A problem the user must resolve (maps to the configuration-error exit code)."""


def hook_command(agent: str) -> str:
    return f"cf hook {agent} || exit 2"


def _is_ours(entry: object, agent: str) -> bool:
    """True for an entry CodeFence wrote: any string value in it that contains `cf hook <agent>`."""
    needle = f"cf hook {agent}"
    if isinstance(entry, dict):
        return any(_is_ours(v, agent) for v in entry.values())
    if isinstance(entry, list):
        return any(_is_ours(v, agent) for v in entry)
    return isinstance(entry, str) and needle in entry


def _desired(agent: str) -> dict:
    cmd = hook_command(agent)
    if agent == "claude-code":
        return {"hooks": {"PreToolUse": [{"matcher": _CLAUDE_MATCHER,
                                          "hooks": [{"type": "command", "command": cmd, "timeout": TIMEOUT_SECONDS}]}]}}
    if agent == "codex":
        return {"hooks": {"PreToolUse": [{"matcher": _CODEX_MATCHER,
                                          "hooks": [{"type": "command", "command": cmd, "timeout": TIMEOUT_SECONDS}]}]}}
    if agent == "cursor":
        return {"version": 1, "hooks": {
            "beforeShellExecution": [{"command": cmd, "timeout": TIMEOUT_SECONDS}],
            "beforeReadFile": [{"command": cmd, "timeout": TIMEOUT_SECONDS}],
            # Whether preToolUse fires for file edits is not confirmed in Cursor's docs; registered because the
            # alternative (afterFileEdit) cannot block at all. The bridge handles the payload either way.
            "preToolUse": [{"command": cmd, "timeout": TIMEOUT_SECONDS, "matcher": _CURSOR_PRE_TOOL_MATCHER}],
        }}
    if agent == "gemini":
        return {"hooks": {"BeforeTool": [{"matcher": _GEMINI_MATCHER, "hooks": [{
            "name": "codefence", "type": "command", "command": cmd, "timeout": GEMINI_TIMEOUT_MS}]}]}}
    if agent == "copilot":
        return {"version": 1, "hooks": {"preToolUse": [{
            "type": "command",
            "bash": cmd,
            "powershell": f"cf hook {agent}; if ($LASTEXITCODE -ne 0) {{ exit 2 }}",
            "timeoutSec": TIMEOUT_SECONDS,
        }]}}
    raise AgentHookError(f"unknown agent {agent!r}; choose one of {', '.join(AGENTS)}")


def config_path(repo_root: str, agent: str) -> str:
    if agent not in CONFIG_PATHS:
        raise AgentHookError(f"unknown agent {agent!r}; choose one of {', '.join(AGENTS)}")
    return os.path.join(repo_root, CONFIG_PATHS[agent])


def _load(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise AgentHookError(f"{path} is not valid JSON ({exc}); fix or move it, CodeFence will not overwrite it") from exc
    if not isinstance(data, dict):
        raise AgentHookError(f"{path} does not contain a JSON object; CodeFence will not overwrite it")
    return data


def _write_atomic(path: str, data: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".cf-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _strip_ours(data: dict, agent: str) -> dict:
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return data
    for event in list(hooks):
        entries = hooks[event]
        if isinstance(entries, list):
            kept = [e for e in entries if not _is_ours(e, agent)]
            if kept:
                hooks[event] = kept
            else:
                del hooks[event]
    if not hooks:
        del data["hooks"]
    return data


@dataclass
class InstallResult:
    path: str
    created: bool
    changed: bool


def install(repo_root: str, agent: str) -> InstallResult:
    path = config_path(repo_root, agent)
    existed = os.path.exists(path)
    before = _load(path)
    data = _strip_ours(json.loads(json.dumps(before)), agent)   # deep copy, then drop any older CodeFence entry
    want = _desired(agent)
    for key, value in want.items():
        if key != "hooks":
            data.setdefault(key, value)
    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise AgentHookError(f"'hooks' in {path} is not an object; CodeFence will not overwrite it")
    for event, entries in want["hooks"].items():
        current = hooks.setdefault(event, [])
        if not isinstance(current, list):
            raise AgentHookError(f"hooks.{event} in {path} is not a list; CodeFence will not overwrite it")
        current.extend(entries)
    changed = data != before
    if changed:
        _write_atomic(path, data)
    return InstallResult(path, created=not existed, changed=changed)


def uninstall(repo_root: str, agent: str) -> InstallResult:
    path = config_path(repo_root, agent)
    if not os.path.exists(path):
        return InstallResult(path, created=False, changed=False)
    before = _load(path)
    data = _strip_ours(json.loads(json.dumps(before)), agent)
    if data == before:
        return InstallResult(path, created=False, changed=False)
    leftovers = {k: v for k, v in data.items() if k != "version"}
    if leftovers:
        _write_atomic(path, data)
    else:
        os.unlink(path)    # the file held nothing but CodeFence's entries
    return InstallResult(path, created=False, changed=True)


def installed_agents(repo_root: str) -> list[str]:
    """Agents whose config file in this repository carries a CodeFence entry."""
    found = []
    for agent in AGENTS:
        try:
            if _is_ours(_load(config_path(repo_root, agent)), agent):
                found.append(agent)
        except AgentHookError:
            continue
    return found
