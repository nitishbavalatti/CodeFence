"""
The hook bridge: `cf hook <agent>` (spec §10, Appendix B; docs/AGENT_MEDIATION.md §5 steps 1-2).

An agent's pre-action hook sends one JSON document on stdin and understands only its own answer
vocabulary. This module is the translation layer that `docs/AGENT_MEDIATION.md` said did not exist:

    agent payload  --parse-->  AgentOperation(s)  --AgentAdapter.evaluate-->  ALLOW / REVIEW / BLOCK
                                                                                   |
    agent's own signal (exit code + JSON)  <--render--------------------------------

Design rules (each has a test in tests/test_hook_bridge.py):

  * FAIL CLOSED. Unparsable JSON, a known tool missing the field we need, an unrecognised event, an
    adapter exception: every one of them is a BLOCK with an explanation, never an allow. (Spec §2.)
  * The verdict logic is NOT reimplemented here. Every operation goes through the same
    `AgentAdapter.evaluate` as `cf check-*`, so a hook and a direct check can never disagree.
  * ALLOW says nothing to Claude Code / Codex / Copilot (empty output, exit 0): an explicit "allow" would
    skip the agent's own permission prompts, which is looser than the user configured. Cursor requires JSON.
  * REVIEW means "a human must decide". Claude Code (and Cursor's shell hook) have an "ask" signal; Codex and
    Copilot do not (Codex rejects `ask`), so there REVIEW is a deny. `--strict` makes REVIEW a deny everywhere.
  * BLOCK is always exit 2 with the reason on stderr: the one signal all four agents document as "block".
    CodeFence's own exit code 1 for BLOCK (what `cf check-*` uses) would FAIL OPEN on Cursor.
  * What is not mediated is stated, not hidden: tools with no file / command / URL argument (and MCP tools)
    pass through un-judged. `cf scan` still judges the resulting diff.

Payload shapes come from each vendor's public documentation (read 2026-12-12). They have NOT been exercised
against the real tools by this project; see docs/AGENT_MEDIATION.md for the verification status.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from codefence.agent_adapter import AgentOperation, OperationType
from codefence.sandbox import Decision

AGENTS = ("claude-code", "cursor", "codex", "copilot", "gemini")

# Exit code every agent documents as "block this action".
BLOCK_EXIT = 2


class PayloadError(Exception):
    """The hook input could not be understood. Always rendered as a BLOCK (fail closed)."""


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


_CMD_TOOLS = {_norm(n) for n in ("Bash", "Shell", "PowerShell", "run_terminal_cmd", "terminal", "exec_command", "local_shell", "run_shell_command")}
_WRITE_TOOLS = {_norm(n) for n in (
    "Edit", "Write", "MultiEdit", "NotebookEdit", "str_replace", "str_replace_editor", "create", "edit_file",
    "write_file", "create_file", "apply_edit", "replace")}
_DELETE_TOOLS = {_norm(n) for n in ("Delete", "delete_file", "remove")}
_READ_TOOLS = {_norm(n) for n in ("Read", "view", "read_file", "NotebookRead")}
_SEARCH_TOOLS = {_norm(n) for n in ("Grep", "Glob", "LS", "list_directory", "search_files", "grep_search", "search_file_content")}
_MULTI_READ_TOOLS = {_norm("read_many_files")}
_NET_TOOLS = {_norm(n) for n in ("WebFetch", "web_fetch", "fetch", "fetch_url")}
_PATCH_TOOLS = {_norm("apply_patch")}

_PATH_KEYS = ("file_path", "path", "notebook_path", "target_file", "filepath", "filename", "dir_path", "absolute_path")
_PATCH_FILE = re.compile(r"^\*\*\* (Add|Update|Delete) File: (.+?)\s*$", re.MULTILINE)
_PATCH_MOVE = re.compile(r"^\*\*\* Move to: (.+?)\s*$", re.MULTILINE)
_URL = re.compile(r"https?://[^\s<>\"'`)\]]+", re.IGNORECASE)

# read_many_files takes glob patterns, so one call can read files it never names. We expand them against the repository and
# judge every file. More matches than this is refused (fail closed) rather than judged partially.
MAX_GLOB_MATCHES = 2000
_GLOB_MAGIC = re.compile(r"[*?\[{]")


@dataclass
class Parsed:
    operations: list[AgentOperation] = field(default_factory=list)
    mediated: bool = True          # False: a tool CodeFence cannot judge (passes through, disclosed)
    note: str = ""
    event: str = ""                # agent-specific event name, used when rendering


def _first(d: dict, keys: tuple[str, ...]) -> str | None:
    for k in keys:
        v = d.get(k)
        if isinstance(v, str) and v:
            return v
    return None


def _as_dict(value: Any, what: str) -> dict:
    if value is None:
        return {}
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError as exc:
            raise PayloadError(f"{what} is a string that is not valid JSON") from exc
    if not isinstance(value, dict):
        raise PayloadError(f"{what} is not an object")
    return value


def _rel(path: str, repo_root: str, cwd: str | None) -> str:
    """Repo-relative form of `path` when it is inside the repository, otherwise the absolute path (the
    adapter's scope check then sends an outside-the-repo write to review). `..` and symlinks are resolved
    on disk by the adapter itself (classify_on_disk), not here."""
    base = cwd or repo_root
    absolute = os.path.normpath(path if os.path.isabs(path) else os.path.join(base, path))
    root = os.path.normpath(repo_root)
    try:
        if os.path.commonpath([root, absolute]) == root:
            return os.path.relpath(absolute, root)
    except ValueError:  # different drives on Windows
        pass
    return absolute


def _ops_from_patch(text: str, agent: str, repo_root: str, cwd: str | None) -> list[AgentOperation]:
    ops: list[AgentOperation] = []
    for m in _PATCH_FILE.finditer(text):
        kind = OperationType.DELETE if m.group(1) == "Delete" else OperationType.WRITE
        ops.append(AgentOperation(kind, _rel(m.group(2), repo_root, cwd), agent))
    for m in _PATCH_MOVE.finditer(text):
        ops.append(AgentOperation(OperationType.WRITE, _rel(m.group(1), repo_root, cwd), agent))
    if not ops:
        raise PayloadError("an apply_patch input contains no recognisable '*** Add/Update/Delete File:' header")
    return ops


MAX_WALKED_FILES = 100_000
_EXTGLOB = re.compile(r"[!+@?*]\(")


def _brace_expand(pattern: str, limit: int = 64) -> list[str]:
    """`a/{b,c}.py` -> [`a/b.py`, `a/c.py`] (nested braces too). pathlib and fnmatch do not do this, and a pattern that silently
    matches nothing is a bypass, not a no-op."""
    out, todo = [], [pattern]
    while todo:
        p = todo.pop()
        m = re.search(r"\{([^{}]*)\}", p)
        if not m:
            out.append(p)
            continue
        if len(out) + len(todo) > limit:
            raise PayloadError(f"glob {pattern!r} expands to too many alternatives; cannot judge it")
        todo.extend(p[:m.start()] + alt + p[m.end():] for alt in m.group(1).split(","))
    return out


def _glob_regex(pattern: str) -> "re.Pattern[str]":
    """A deliberately OVER-matching translation of a glob (minimatch / fast-glob style) into a regex over repo-relative paths:
    case-insensitive; `**` crosses directories and a bare or trailing `**` means every file below; a pattern with no `/` also
    matches that name at any depth. Over-matching only ever judges extra files; under-matching would let a read through."""
    if _EXTGLOB.search(pattern):
        raise PayloadError(f"glob {pattern!r} uses extglob syntax CodeFence cannot judge; failing closed")
    pattern = pattern.replace("\\", "/")
    while pattern.startswith("./"):
        pattern = pattern[2:]
    if pattern.endswith("/"):
        pattern += "**"
    out: list[str] = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif c == "*":
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        elif c == "[":
            j = pattern.find("]", i + 2)
            if j == -1:
                raise PayloadError(f"glob {pattern!r} has an unclosed '['; cannot judge it")
            cls = pattern[i + 1:j]
            out.append("[" + ("^" + cls[1:] if cls[:1] in ("!", "^") else cls).replace("\\", "\\\\") + "]")
            i = j + 1
        else:
            out.append(re.escape(c))
            i += 1
    body = "".join(out)
    if "/" not in pattern:
        body = "(?:.*/)?" + body
    return re.compile(body, re.IGNORECASE)


def _walk_from(repo_root: str, start_rel: str) -> list[str]:
    """Every file below `start_rel` (repo-relative; '' = the whole repository), as repo-relative paths named the way the PATTERN
    names them: symlinked directories are followed and listed under the symlink's own path, so `lnk/loop/.env` is enumerated
    even when `lnk/loop` points back at a directory already visited. Only a directory whose real path is one of its own ancestors'
    (a cycle) is cut. `.git` is excluded (Gemini ignores it too)."""
    start = os.path.join(repo_root, start_rel) if start_rel else repo_root
    files: list[str] = []
    ancestors: dict[str, frozenset[str]] = {}
    for dirpath, dirnames, filenames in os.walk(start, followlinks=True):
        real = os.path.realpath(dirpath)
        parent = ancestors.get(os.path.dirname(dirpath), frozenset())
        if real in parent:
            dirnames[:] = []
            continue
        ancestors[dirpath] = parent | {real}
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for name in filenames:
            files.append(os.path.relpath(os.path.join(dirpath, name), repo_root))
            if len(files) > MAX_WALKED_FILES:
                raise PayloadError(f"more than {MAX_WALKED_FILES} files below {start_rel or '.'}; read_many_files cannot be judged")
    return files


def _static_prefix(glob_pattern: str) -> str:
    """The leading path components of a glob that contain no wildcard: where a walk for it can start."""
    parts: list[str] = []
    for part in glob_pattern.replace("\\", "/").split("/")[:-1]:
        if _GLOB_MAGIC.search(part) or part in ("", "."):
            break
        parts.append(part)
    return "/".join(parts)


def _expand_read_patterns(patterns: Any, agent: str, repo_root: str, cwd: str | None) -> list[AgentOperation]:
    """One READ operation per file a `read_many_files` call could read (it takes glob patterns, so one call can read files it
    never names). Zero matches is a legitimate empty read; more than MAX_GLOB_MATCHES is refused, not judged partially."""
    if not isinstance(patterns, list) or not patterns or not all(isinstance(p, str) and p for p in patterns):
        raise PayloadError("read_many_files has no usable 'include' list of patterns")
    for pattern in patterns:
        if _EXTGLOB.search(pattern):      # first: `+(a|b)` has no * or ? and would otherwise be mistaken for a plain filename
            raise PayloadError(f"glob {pattern!r} uses extglob syntax CodeFence cannot judge; failing closed")
    found: dict[str, None] = {}
    globs: list[str] = []
    for pattern in patterns:
        if os.path.isabs(pattern) and not _GLOB_MAGIC.search(pattern):
            rel = _rel(pattern, repo_root, cwd)
        elif os.path.isabs(pattern):
            rel = os.path.relpath(pattern, repo_root)
            if rel.startswith(".."):
                raise PayloadError(f"read_many_files pattern {pattern!r} is a glob outside the repository; it cannot be judged")
        else:
            rel = pattern
        if ".." in rel.replace("\\", "/").split("/"):
            if _GLOB_MAGIC.search(rel):
                raise PayloadError(f"read_many_files pattern {pattern!r} climbs out of the repository with '..'")
            found[_rel(pattern, repo_root, cwd)] = None      # a plain path: the adapter judges it (outside-repo included)
            continue
        if not _GLOB_MAGIC.search(rel):
            if os.path.isdir(os.path.join(repo_root, rel)):
                globs.append(rel.rstrip("/") + "/**")        # a directory means everything below it
            else:
                found[_rel(rel, repo_root, cwd)] = None      # a plain file path, whether or not it exists
                if "/" not in rel.replace("\\", "/"):
                    globs.append(rel)    # not confirmed whether Gemini also matches a bare name at depth: judge those too
            continue
        globs.extend(_brace_expand(rel))
    walked: dict[str, list[str]] = {}
    for g in globs:
        regex = _glob_regex(g)
        prefix = _static_prefix(g.lstrip("./") if g.startswith("./") else g)
        if prefix not in walked:
            walked[prefix] = _walk_from(repo_root, prefix) if os.path.isdir(os.path.join(repo_root, prefix)) else []
        for path in walked[prefix]:
            if regex.fullmatch(path.replace(os.sep, "/")):
                found[path] = None
                if len(found) > MAX_GLOB_MATCHES:
                    raise PayloadError(f"read_many_files matches more than {MAX_GLOB_MATCHES} files; narrow the pattern")
    return [AgentOperation(OperationType.READ, path, agent) for path in found]


def _ops_from_tool(tool: str, inp: dict, agent: str, repo_root: str, cwd: str | None) -> Parsed:
    key = _norm(tool)
    ops: list[AgentOperation] = []

    def need(value: str | None, what: str) -> str:
        if not value:
            raise PayloadError(f"tool {tool!r} has no {what}; refusing to guess what it does")
        return value

    if key in _CMD_TOOLS:
        command = need(_first(inp, ("command", "cmd")), "command")
        ops.append(AgentOperation(OperationType.RUN_COMMAND, command, agent))
        # A shell-wrapped `apply_patch <<EOF ... EOF` writes files the command parser cannot see.
        if "*** Begin Patch" in command:
            ops.extend(_ops_from_patch(command, agent, repo_root, cwd))
    elif key in _PATCH_TOOLS or (key in _WRITE_TOOLS and "*** Begin Patch" in str(inp.get("command", ""))):
        ops.extend(_ops_from_patch(need(_first(inp, ("command", "patch", "input")), "patch text"), agent, repo_root, cwd))
    elif key in _WRITE_TOOLS:
        ops.append(AgentOperation(OperationType.WRITE, _rel(need(_first(inp, _PATH_KEYS), "file path"), repo_root, cwd), agent))
    elif key in _DELETE_TOOLS:
        ops.append(AgentOperation(OperationType.DELETE, _rel(need(_first(inp, _PATH_KEYS), "file path"), repo_root, cwd), agent))
    elif key in _READ_TOOLS:
        ops.append(AgentOperation(OperationType.READ, _rel(need(_first(inp, _PATH_KEYS), "file path"), repo_root, cwd), agent))
    elif key in _SEARCH_TOOLS:
        p = _first(inp, _PATH_KEYS)
        if p:  # a search with no path searches the working directory, which is the repository
            ops.append(AgentOperation(OperationType.READ, _rel(p, repo_root, cwd), agent))
    elif key in _MULTI_READ_TOOLS:
        ops.extend(_expand_read_patterns(inp.get("include", inp.get("paths")), agent, repo_root, cwd))
    elif key in _NET_TOOLS:
        direct = _first(inp, ("url", "uri"))
        # Gemini's web_fetch carries its URLs inside a free-text `prompt`; every URL in it is judged.
        urls = [direct] if direct else [u.rstrip(".,;:!?'\"") for u in _URL.findall(_first(inp, ("prompt",)) or "")]
        if not urls:
            raise PayloadError(f"tool {tool!r} has no URL CodeFence can find to judge")
        ops.extend(AgentOperation(OperationType.NETWORK_REQUEST, u, agent) for u in urls)
    else:
        # An unknown tool is judged on whatever it carries that we DO recognise (stricter reading: a bare
        # path is treated as a write). With nothing recognisable it passes through, un-judged and disclosed.
        if _first(inp, ("command", "cmd")):
            ops.append(AgentOperation(OperationType.RUN_COMMAND, _first(inp, ("command", "cmd")) or "", agent))
        if _first(inp, _PATH_KEYS):
            ops.append(AgentOperation(OperationType.WRITE, _rel(_first(inp, _PATH_KEYS) or "", repo_root, cwd), agent))
        if _first(inp, ("url", "uri")):
            ops.append(AgentOperation(OperationType.NETWORK_REQUEST, _first(inp, ("url", "uri")) or "", agent))
        if not ops:
            return Parsed([], mediated=False, note=f"tool {tool!r} has no file, command or URL argument CodeFence understands")
    return Parsed(ops)


def parse_payload(agent: str, payload: Any, repo_root: str) -> Parsed:
    """Turn one agent hook payload into operations. Raises PayloadError for anything not understood."""
    if agent not in AGENTS:
        raise PayloadError(f"unknown agent {agent!r}")
    if not isinstance(payload, dict):
        raise PayloadError("hook input is not a JSON object")
    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None

    if agent == "cursor":
        event = str(payload.get("hook_event_name") or "")
        if event == "beforeShellExecution":
            cmd = payload.get("command")
            if not isinstance(cmd, str) or not cmd:
                raise PayloadError("beforeShellExecution has no command")
            parsed = Parsed([AgentOperation(OperationType.RUN_COMMAND, cmd, agent)])
            if "*** Begin Patch" in cmd:
                parsed.operations.extend(_ops_from_patch(cmd, agent, repo_root, cwd))
            parsed.event = event
            return parsed
        if event == "beforeReadFile":
            fp = payload.get("file_path")
            if not isinstance(fp, str) or not fp:
                raise PayloadError("beforeReadFile has no file_path")
            return Parsed([AgentOperation(OperationType.READ, _rel(fp, repo_root, cwd), agent)], event=event)
        if event == "afterFileEdit":  # runs AFTER the edit and cannot block: nothing to decide here
            return Parsed([], mediated=False, event=event, note="afterFileEdit cannot block; `cf scan` judges the edit")
        if event == "beforeMCPExecution":
            return Parsed([], mediated=False, event=event, note="MCP tool calls are not judged by CodeFence")
        if event == "preToolUse" or (not event and payload.get("tool_name")):
            parsed = _ops_from_tool(str(payload.get("tool_name") or ""), _as_dict(payload.get("tool_input"), "tool_input"),
                                    agent, repo_root, cwd)
            parsed.event = event or "preToolUse"
            return parsed
        raise PayloadError(f"unsupported Cursor hook event {event!r}")

    if agent == "copilot":
        tool = payload.get("toolName") or payload.get("tool_name")
        raw = payload.get("toolArgs") if "toolArgs" in payload else payload.get("tool_input")
        if not isinstance(tool, str) or not tool:
            raise PayloadError("no toolName in the hook input")
        return _ops_from_tool(tool, _as_dict(raw, "toolArgs"), agent, repo_root, cwd)

    # claude-code, codex and gemini share one shape: {tool_name, tool_input, cwd, hook_event_name}; only the event name differs.
    expected_event = "BeforeTool" if agent == "gemini" else "PreToolUse"
    hook_event = payload.get("hook_event_name")
    if hook_event not in (None, expected_event):
        raise PayloadError(f"this hook is only for {expected_event}, got {hook_event!r}")
    tool = payload.get("tool_name")
    if not isinstance(tool, str) or not tool:
        raise PayloadError("no tool_name in the hook input")
    return _ops_from_tool(tool, _as_dict(payload.get("tool_input"), "tool_input"), agent, repo_root, cwd)


# --------------------------------------------------------------------------------- verdicts and rendering

_ORDER = {Decision.ALLOW: 0, Decision.REVIEW: 1, Decision.BLOCK: 2}


@dataclass
class HookResult:
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    decision: str = "allow"   # allow | review | block | error (for tests and the audit record)
    reason: str = ""


def _render(agent: str, event: str, decision: str, reason: str, strict: bool) -> HookResult:
    if decision == "review" and (strict or not _can_ask(agent, event)):
        decision, reason = "block", f"{reason} (needs a human decision; {agent} has no 'ask' signal here, so it is denied)" \
            if not strict else f"{reason} (needs a human decision; --strict denies it)"
    msg = f"CodeFence {decision.upper()}: {reason}"

    if decision == "allow":
        if agent == "cursor":
            return HookResult(0, json.dumps({"permission": "allow"}), "", "allow", reason)
        if agent == "gemini":   # Gemini parses stdout as JSON on exit 0 and its own docs answer an allow explicitly
            return HookResult(0, json.dumps({"decision": "allow"}), "", "allow", reason)
        return HookResult(0, "", "", "allow", reason)

    if decision == "review":  # only reachable where an "ask" signal exists
        out: dict[str, Any]
        if agent == "cursor":
            out = {"permission": "ask", "user_message": msg, "agent_message": msg}
        else:  # claude-code
            out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                          "permissionDecisionReason": msg}}
        return HookResult(0, json.dumps(out), "", "review", reason)

    # block / error: exit 2 + reason on stderr is the one "block" signal all four agents document.
    stdout = ""
    if agent == "cursor":
        stdout = json.dumps({"permission": "deny", "user_message": msg, "agent_message": msg})
    elif agent == "gemini":   # stdout must be ONLY JSON for Gemini; the reason goes to the agent as the tool error
        stdout = json.dumps({"decision": "deny", "reason": msg})
    return HookResult(BLOCK_EXIT, stdout, msg + "\n", decision, reason)


def _can_ask(agent: str, event: str) -> bool:
    if agent == "claude-code":
        return True
    if agent == "cursor":
        return event == "beforeShellExecution"   # Cursor documents `ask` for the shell hook; other events deny
    return False                                 # Codex rejects `ask`; Copilot's coding agent treats it as deny


def run_hook(agent: str, stdin_text: str, repo_root: str, evaluate: Callable[[AgentOperation], Any],
             strict: bool = False) -> HookResult:
    """Judge one hook call. `evaluate` is `AgentAdapter.evaluate`. NEVER raises: any failure is a BLOCK."""
    event = ""
    try:
        try:
            payload = json.loads(stdin_text)
        except ValueError as exc:
            raise PayloadError("hook input is not valid JSON") from exc
        parsed = parse_payload(agent, payload, repo_root)
        event = parsed.event
        if not parsed.operations:
            why = parsed.note or ("the call names no file, command or URL to judge" if not parsed.mediated
                                  else "the call matched no files in the repository, so nothing is read")
            return _render(agent, event, "allow", why, strict)

        worst, worst_reason = Decision.ALLOW, "all operations allowed"
        for op in parsed.operations:
            result = evaluate(op)
            d = result.decision.decision
            if _ORDER[d] > _ORDER[worst] or (d == worst and worst == Decision.ALLOW):
                worst, worst_reason = d, result.decision.reason
            if worst == Decision.BLOCK:
                break                      # nothing can outweigh a block; do not spend the hook timeout on the rest
        return _render(agent, event, worst.value.lower(), worst_reason, strict)
    except PayloadError as exc:
        return _render(agent, event, "error", f"could not understand the hook input ({exc}); failing closed", strict)
    except Exception as exc:  # noqa: BLE001 - the bridge must never turn a failure into an allow
        return _render(agent, event, "error", f"internal error ({type(exc).__name__}); failing closed", strict)
