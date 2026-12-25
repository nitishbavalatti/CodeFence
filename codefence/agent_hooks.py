"""
`cf install-agent-hooks <agent>` / `cf uninstall-agent-hooks <agent>`: write the vendor's hook configuration
so the agent calls `cf hook <agent>` before each action (docs/AGENT_MEDIATION.md §5 step 2).

Rules (each has a test):

  * Merge, never overwrite. The existing JSON is loaded; only CodeFence's own entries are added or replaced.
    A file that is not valid JSON is refused, not clobbered.
  * Idempotent: installing twice leaves one entry. Uninstall removes only entries carrying the marker
    command, and leaves the rest of the file (and the file, if anything else is in it) alone.
  * Shell-specific wrappers propagate stdin and normalize failures to exit 2.
  * Hook configuration is user-controlled. An agent run with hooks disabled, or on a surface that does not
    load them, is not mediated. `cf doctor` reports whether the config is present; it cannot report that
    the agent is actually loading it.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from dataclasses import dataclass

from codefence.hook_bridge import AGENTS

TIMEOUT_SECONDS = 30
WINDOWS_CODEX_STATUS = (
    "Windows Codex CLI 0.180.0 (CodeFence e610858), four live checks only. "
    "git status was allowed. Get-Content .env was blocked before execution. "
    "apply_patch on .env was blocked. apply_patch creating notes.txt was allowed. "
    "The desktop app, other versions, other tools and other agents remain unverified. "
    "CodeFence cannot tell whether your hook is trusted or working. "
    "Check /hooks and verify these four actions in a disposable repository with a dummy .env."
)

# agent -> repo-relative config file
CONFIG_PATHS = {
    "claude-code": os.path.join(".claude", "settings.json"),
    "cursor": os.path.join(".cursor", "hooks.json"),
    "codex": os.path.join(".codex", "hooks.json"),
    "copilot": os.path.join(".github", "hooks", "codefence.json"),
    "gemini": os.path.join(".gemini", "settings.json"),
}

_CLAUDE_MATCHER = "Bash|PowerShell|Read|Edit|Write|MultiEdit|NotebookEdit|WebFetch|Glob|Grep"
_CODEX_MATCHER = "Bash|PowerShell|Shell|exec_command|apply_patch|Edit|Write"
_CURSOR_PRE_TOOL_MATCHER = "Write|Delete|Shell|Read"
_GEMINI_MATCHER = "run_shell_command|read_file|read_many_files|write_file|replace|glob|grep_search|search_file_content|list_directory|web_fetch"
GEMINI_TIMEOUT_MS = TIMEOUT_SECONDS * 1000   # Gemini CLI hook timeouts are in MILLISECONDS


class AgentHookError(Exception):
    """A problem the user must resolve (maps to the configuration-error exit code)."""


def hook_command(agent: str) -> str:
    if os.name == "nt" and agent in ("cursor", "gemini"):
        return powershell_command(agent)
    return f"cf hook {agent} || exit 2"


def _current_cf_exe() -> str:
    """Prefer the running console script, including user installs. Never search PATH."""
    path = sys.argv[0] if sys.argv else ""
    if not os.path.isabs(path) or os.path.basename(path).lower() != "cf.exe":
        path = os.path.join(sysconfig.get_path("scripts"), "cf.exe")
    if not os.path.isabs(path) or not os.path.isfile(path):
        raise AgentHookError(f"Cannot find cf.exe for this installation at {path}. Reinstall CodeFence and retry.")
    return path


def powershell_command(agent: str) -> str:
    if agent == "codex" and os.name == "nt":
        exe = _current_cf_exe().replace("'", "''")
        return (
            "$ErrorActionPreference = 'Stop'; try { "
            f"& '{exe}' hook codex; "
            "if ($? -and $LASTEXITCODE -eq 0) { exit 0 }; "
            "[Console]::Error.WriteLine('CodeFence: cf.exe exited with code ' + $LASTEXITCODE) "
            "} catch { [Console]::Error.WriteLine('CodeFence: cannot start cf.exe. Run cf doctor.') }; exit 2"
        )
    # A native process inherits the JSON pipe. Keep the native call first for
    # Cursor, which can prepend a PowerShell pipeline to the command.
    call = f"cf.exe hook {agent}; if ($? -and $LASTEXITCODE -eq 0) {{ exit 0 }}"
    if agent == "cursor":
        return call + "; exit 2"
    return "$ErrorActionPreference = 'Stop'; try { " + call + " } catch { }; exit 2"


def _is_ours(entry: object, agent: str) -> bool:
    """True for an entry CodeFence wrote: any string value in it that contains `cf hook <agent>`."""
    needle = f"cf hook {agent}"
    if isinstance(entry, dict):
        return any(_is_ours(v, agent) for v in entry.values())
    if isinstance(entry, list):
        return any(_is_ours(v, agent) for v in entry)
    return isinstance(entry, str) and (needle in entry or f"cf.exe hook {agent}" in entry)


def _desired(agent: str) -> dict:
    cmd = hook_command(agent)
    if agent == "claude-code":
        return {"hooks": {"PreToolUse": [{"matcher": _CLAUDE_MATCHER,
                                          "hooks": [{"type": "command", "command": cmd, "shell": "bash",
                                                     "timeout": TIMEOUT_SECONDS}]}]}}
    if agent == "codex":
        return {"hooks": {"PreToolUse": [{"matcher": _CODEX_MATCHER,
                                          "hooks": [{"type": "command", "command": cmd, "commandWindows": powershell_command(agent),
                                                     "onFailure": "block", "timeout": TIMEOUT_SECONDS}]}]}}
    if agent == "cursor":
        return {"version": 1, "hooks": {
            "beforeShellExecution": [{"command": cmd, "failClosed": True, "timeout": TIMEOUT_SECONDS}],
            "beforeReadFile": [{"command": cmd, "failClosed": True, "timeout": TIMEOUT_SECONDS}],
            # Whether preToolUse fires for file edits is not confirmed in Cursor's docs; registered because the
            # alternative (afterFileEdit) cannot block at all. The bridge handles the payload either way.
            "preToolUse": [{"command": cmd, "failClosed": True, "timeout": TIMEOUT_SECONDS, "matcher": _CURSOR_PRE_TOOL_MATCHER}],
        }}
    if agent == "gemini":
        return {"hooks": {"BeforeTool": [{"matcher": _GEMINI_MATCHER, "hooks": [{
            "name": "codefence", "type": "command", "command": cmd, "timeout": GEMINI_TIMEOUT_MS}]}]}}
    if agent == "copilot":
        return {"version": 1, "hooks": {"preToolUse": [{
            "type": "command",
            "bash": cmd,
            "powershell": powershell_command(agent),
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
            kept = []
            for entry in entries:
                if not _is_ours(entry, agent):
                    kept.append(entry)
                elif isinstance(entry, dict) and isinstance(entry.get("hooks"), list):
                    entry["hooks"] = [h for h in entry["hooks"] if not _is_ours(h, agent)]
                    if entry["hooks"]:
                        kept.append(entry)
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


def command_issues(repo_root: str) -> list[str]:
    """Reject unknown launchers without ever interpreting repository-supplied code."""
    issues = []
    for agent in AGENTS:
        try:
            data = _load(config_path(repo_root, agent))
        except AgentHookError:
            issues.append(f"{agent}: invalid hook configuration")
            continue
        if not _is_ours(data, agent):
            continue
        try:
            desired = _desired(agent)
        except AgentHookError as exc:
            issues.append(f"{agent}: {exc}")
            continue
        pinned = os.name == "nt" and agent == "codex"
        hooks = data.get("hooks")
        if not isinstance(hooks, dict) or any(
            [e for e in entries if _is_ours(e, agent)] != desired["hooks"].get(event, [])
            for event, entries in hooks.items() if isinstance(entries, list)
        ) or any(event not in hooks or not isinstance(hooks[event], list) for event in desired["hooks"]):
            detail = "cf.exe path or hook command" if pinned else "hook command"
            issues.append(f"{agent}: stale or incompatible {detail} for this system")
            continue
        windows = os.name == "nt"
        if not pinned and not shutil.which("cf.exe" if windows else "cf"):
            issues.append(f"{agent}: cf is not on PATH")
            continue
        if not windows:
            if not shutil.which("sh" if agent in ("cursor", "codex") else "bash"):
                issues.append(f"{agent}: shell unavailable")
            continue

        # Never use the current directory to discover a Windows shell. In
        # particular, do not execute powershell.exe from the inspected checkout.
        system = os.path.join(os.environ["SystemRoot"], "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        shell = os.environ.get("CODEX_POWERSHELL_PATH") if agent == "codex" else None
        if shell and (not os.path.isabs(shell) or os.path.basename(shell).lower() not in ("powershell.exe", "pwsh.exe")):
            issues.append(f"{agent}: invalid CODEX_POWERSHELL_PATH")
            continue
        command = desired["hooks"]["PreToolUse"][0]["hooks"][0]["commandWindows"] if pinned else powershell_command(agent)
        argv = [shell or system, "-NoProfile", "-Command", command]
        if agent == "claude-code":
            git = shutil.which("git.exe") or ""
            bash = os.path.join(os.path.dirname(os.path.dirname(git)), "bin", "bash.exe")
            if not os.path.isabs(bash) or not os.path.isfile(bash):
                issues.append("claude-code: Git Bash unavailable")
                continue
            argv = [bash, "--noprofile", "--norc", "-c", hook_command(agent)]
        # Run only our built-in wrapper with synthetic input in an empty directory.
        # An always-blocking wrapper and a shell that drops stdin both fail this check.
        payload: dict = {"tool_name": "run_shell_command" if agent == "gemini" else "Bash",
                         "tool_input": {"command": "git status"}}
        if agent == "cursor":
            payload = {"hook_event_name": "beforeShellExecution", "command": "git status"}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                os.mkdir(os.path.join(tmp, ".git"))
                env = dict(os.environ, CODEFENCE_CACHE_DIR=tmp)
                env.pop("BASH_ENV", None)
                allow = json.dumps(payload).encode()
                deny = allow.replace(b"git status", b"Get-Content .env")
                for raw, expected in ((allow, 0), (deny, 2), (b"{", 2)):
                    result = subprocess.run(argv,
                                            cwd=tmp, input=raw, capture_output=True, timeout=TIMEOUT_SECONDS,
                                            env=env)
                    if result.returncode != expected:
                        issues.append(f"{agent}: hook returned {result.returncode}, expected {expected}")
                        break
        except (OSError, subprocess.TimeoutExpired):
            issues.append(f"{agent}: cannot run the hook")
    return issues
