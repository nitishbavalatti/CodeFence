# Agent mediation: what CodeFence can and cannot control, per agent

**Windows hook protection is NOT WORKING pending a successful retest in real Codex.**
A trusted Codex CLI 0.180.0 hook returned 1 and both actions ran, including a secret-file read.
The replacement has shell-level tests only. Do not rely on it to protect sensitive data.

Spec §10 and Appendix B: *"if an agent cannot expose or mediate an operation, CodeFence must disclose that limitation instead of
implying complete control."* This page is that disclosure.

**Status as of 2026-12-12** (vendor documentation first read 2026-12-11; hook formats re-read 2026-12-12). CodeFence's side is measured (commands run, tests in `tests/`). The agents' side comes from each
vendor's public documentation, read on that date; it is **not** tested against the real tools by this project. Vendors change
hook behaviour often: re-check before relying on a row.

## 1. The short version

* CodeFence decides single operations correctly (`cf check-read|write|command|network|install`; 6 operation types).
* **A hook bridge now exists, but it is not verified against any real agent.** `cf hook <agent>` reads the agent's JSON from
  stdin, judges it with the same adapter as `cf check-*`, and answers in the agent's own signal, failing closed (section 3).
  `cf install-agent-hooks <agent>` writes the vendor's hook configuration. The payload and output formats come from each
  vendor's published documentation and are tested here with **simulated** payloads only: no real Claude Code, Cursor, Codex,
  Copilot or Gemini CLI session has verified the revised wrappers. The named adapters themselves are still empty subclasses; the translation lives in
  `codefence/hook_bridge.py`.
* **Do not call `cf check-*` directly as the hook command.** Exit codes differ from the agents' (section 3). On Cursor a direct
  call lets a BLOCK through. Use `cf hook`.
* What an agent does that never passes through a hook (its own built-in tools on a surface without hooks, a subprocess it
  starts, a hook the user disables) is **not mediated**. `cf scan` still judges the resulting diff afterwards.
* Everything below the hook line is enforced *after the fact* by `cf scan` / the pre-commit hook / CI, which do not depend on any
  agent cooperating.

## 2. Operations: what CodeFence implements, and what each agent documents

CodeFence column: measured. Agent columns: what the vendor documents, **not** verified here. "Hook" means a pre-action hook that
can block. Dependence on shell: reads, writes, deletes, installs and network calls done *through a shell command* reach CodeFence
only as a `RUN COMMAND`, where its command parser has to understand them (opaque commands go to REVIEW).

| Operation | CodeFence | Claude Code | Cursor | Codex CLI | GitHub Copilot |
|---|---|---|---|---|---|
| READ | `check-read`: path + classification; SECRET never returned | `PreToolUse` fires on every tool call (matcher on `tool_name`) | `beforeReadFile` (blockable) | `PreToolUse` documented with a `Bash` matcher; coverage of the file-read tool not confirmed | `preToolUse` before any tool (`bash`, `edit`, `view`) |
| WRITE | `check-write`: protected paths, outside-repo, CI/hook files → REVIEW | `PreToolUse` on the edit/write tools | `afterFileEdit` is *after* the edit; a blocking pre-edit hook is not confirmed (`preToolUse` exists, its coverage of edits was not confirmed) | not confirmed | `preToolUse` on `edit` |
| DELETE | `check-write --delete` | via `Bash` (`rm`) or the edit tools | via shell | via shell | via `bash` |
| RUN COMMAND | `check-command`: allow / review / block; shell chaining, quoting, `$'..'` obfuscation → opaque → REVIEW | `PreToolUse` on `Bash` | `beforeShellExecution` (blockable) | `PreToolUse` on `Bash` | `preToolUse` on `bash` |
| NETWORK REQUEST | `check-network`: host/scheme/DNS policy. **Not a firewall**: DNS can be rebound between check and use | a web-fetch tool is a tool call, so hookable; `curl` in `Bash` is a command | `beforeMCPExecution`, or the shell for `curl` | via `Bash`; the Codex sandbox has its own network setting | via `bash`; cloud agent has its own firewall |
| INSTALL DEPENDENCY | `check-install`: source, approval, lockfile impact | via `Bash` (`pip install`) | via shell | via `Bash` | via `bash` |

Reading the table honestly:

* Every one of the four now documents some form of pre-action, blocking hook. That is a change from earlier assumptions: the
  limiting factor is no longer mainly what agents expose, it is that **CodeFence has not built the bridge** for any of them.
* Cursor is the weakest on **WRITE**: its documented edit hook runs afterwards. CodeFence would see the write in `cf scan`, not
  before it happens.
* A hook that only matches `Bash` protects nothing the agent does through a non-shell tool.
* Hooks are configuration the *user* controls. An agent run with hooks disabled, or in a surface that does not load them,
  bypasses them. Managed/enterprise hook settings exist for Claude Code, Codex and Cursor; whether they are enabled for you is
  your deployment's decision, not CodeFence's.

## 3. The exit-code trap (verified on CodeFence's side)

| Result | CodeFence `cf check-*` exits | What the agent does with that exit code (vendor docs) |
|---|---|---|
| ALLOW | 0 | 0 = proceed |
| REVIEW | 2 | **2 = block** (Claude Code, Cursor). So REVIEW is *denied*, not "ask a human" |
| BLOCK | **1** | Cursor documents: *other exit codes are a hook failure and the action proceeds (fail-open)*. Claude Code's documented blocking mechanisms are exit 2 or a JSON deny decision; what exit 1 does was not confirmed in the pages read, so do not assume it blocks |

Consequence: a hook of the form `command: cf check-command "$CMD"` makes the *most severe* verdict (BLOCK) the one that fails open
on Cursor. A correct hook must translate: BLOCK → the agent's block signal; REVIEW → the agent's "ask the user" signal if it has one
(otherwise block); any CodeFence error (3, 4) → block. That is fail-closed, consistent with spec §2. **`cf hook` is that
translation layer** (implemented 2026-12-12; simulated-payload tests only):

| CodeFence verdict | Claude Code | Cursor | Codex CLI | Copilot | Gemini CLI |
|---|---|---|---|---|---|
| ALLOW | exit 0, no output (no explicit `allow`, which would skip the agent's own prompts) | exit 0, `{"permission":"allow"}` | exit 0, no output | exit 0, no output | exit 0, `{"decision":"allow"}` (stdout must be only JSON) |
| REVIEW | exit 0 + `permissionDecision: "ask"` | `ask` on `beforeShellExecution`; deny elsewhere | deny (Codex rejects `ask`) | deny | deny (no `ask` signal) |
| BLOCK | exit **2**, reason on stderr | exit **2** + `{"permission":"deny",...}` | exit **2** | exit **2** | exit **2** + `{"decision":"deny","reason":...}` |
| input not understood / any error | exit 2 | exit 2 | exit 2 | exit 2 | exit 2 |

`cf hook --strict` turns every REVIEW into a deny.

### Windows incident and upgrade

Windows PowerShell 5.1 rejects `||` before starting CodeFence. Its parser returns 1, which
allowed a tool to run in the reported incident. The error is reproducible on 5.1.
The incident log alone does not identify that session's exact shell.
[Codex 0.180.0](https://github.com/openai/codex/blob/rust-v0.180.0/codex-rs/core/src/session/mod.rs#L7088-L7104)
uses the session shell. [Shell selection](https://github.com/openai/codex/blob/rust-v0.180.0/codex-rs/shell-command/src/shell_detect.rs#L370-L431)
can use bundled PowerShell, pwsh or Windows PowerShell. The cmd fallback is unsupported by this PowerShell wrapper.

* Codex keeps `cf hook codex || exit 2` for POSIX shells. The Windows `commandWindows` override
  passes stdin directly to cf.exe. It exits 0 only on successful invocation and native status 0.
  Exceptions and other statuses map to 2. Synchronous PreToolUse also requests `onFailure: block`
  for launcher failures. A shell that never starts cannot itself return 2.
* [Claude Code](https://code.claude.com/docs/en/hooks) explicitly uses Bash. Install Git Bash on Windows.
  [Copilot](https://docs.github.com/en/copilot/reference/hooks-reference) has separate bash and powershell fields.
* [Cursor desktop](https://cursor.com/docs/hooks) and [Gemini CLI](https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/hooks/hookRunner.ts)
  have one command field. On Windows the installer writes PowerShell. Cursor keeps the native
  executable first for piped JSON and requests failClosed. On Unix the installer writes shell syntax.
  Regenerate these two configs on the target OS. Avoid sharing them across Windows and Unix hosts.

On Windows, run `cf install-agent-hooks codex` from the intended installation. Repeat after
moving or replacing it. **Do not commit the generated .codex/hooks.json** with its local
absolute cf.exe path. The other four agents still require cf on their own PATH.
Run `cf doctor` after `cf init`. It compares the Codex path with the current installation.
Windows also probes built-in commands with synthetic input in a
temporary directory. It never evaluates command text from a checkout. Review the changed
entry and renew trust in Codex via `/hooks`. A passing probe cannot establish client enforcement.

Retest in a disposable repository with only a dummy .env containing a harmless marker.
Verify that the trusted hook actually fires, git status runs, and Get-Content .env is denied
**before execution** with no marker output. Check missing cf and a broken launcher there too.
Keep the Windows warning until a real client passes. No real credentials are needed in the fixture.

## 4. Per-agent status

| Agent | Named adapter | Payload parsing (`cf hook`) | Ready-made hook config (`cf install-agent-hooks`) | Verified against the real tool |
|---|---|---|---|---|
| Claude Code | yes (empty subclass) | yes: Bash, Read, Edit/Write/MultiEdit/NotebookEdit, WebFetch, Glob/Grep | yes: `.claude/settings.json`, `PreToolUse` | **no** |
| Cursor | yes (empty subclass) | yes: `beforeShellExecution`, `beforeReadFile`, `preToolUse`; `afterFileEdit` and MCP are not judged | yes: `.cursor/hooks.json`; whether `preToolUse` fires for file edits is unconfirmed, and `afterFileEdit` cannot block | **no** |
| Codex CLI | yes (empty subclass) | yes: Bash and `apply_patch` (one operation per file in the patch) | yes: `.codex/hooks.json`; hooks must be trusted via `/hooks` | **no** |
| GitHub Copilot | yes (empty subclass) | yes: `toolName` / `toolArgs` (object or JSON string); the CLI's exact payload is the least confirmed of the four | yes: `.github/hooks/codefence.json` | **no** |
| Gemini CLI | yes (`GeminiCliAdapter`, binary `cf-gemini`) | yes: `run_shell_command`, `read_file`, `read_many_files` (globs expanded), `write_file`, `replace`, `glob`, `grep_search` / `search_file_content`, `list_directory`, `web_fetch` (URLs taken from its `prompt`) | yes: `.gemini/settings.json`, `BeforeTool` (timeout in **milliseconds**) | **no** |
| Custom agent | yes (`CustomAgentAdapter`) | no: send `{"type": ..., "target": ...}` | n/a | n/a |

**Not mediated even with hooks installed:** MCP tools and any tool with no file, command or URL argument (they pass through
and `cf scan` judges the resulting diff); anything the agent does with hooks disabled or on a surface that does not load them;
Cursor file edits (documented edit hook runs after the fact). A hook that matches only some tool names protects nothing else.

`tests/test_v1_agent_mediation_doc.py` fails if any named adapter gains its own translation logic or the operations change, so this
page cannot silently go stale.

## 5. What would make mediation real (remaining)

1. ~~A hook shim per agent that reads that agent's JSON on stdin and returns the agent's own signal, failing closed.~~ Done
   (`cf hook`), simulated payloads only.
2. ~~`cf install-agent-hooks <agent>` plus a `cf doctor` check.~~ Done. Doctor sees the config, not whether the agent loads it.
3. **Verify each shim against the real, current tool** and record the version tested here. Open: needs the real agents.
4. Pre-edit blocking for Cursor, or keep WRITE documented as after-the-fact there. Open.

## 4b. Gemini CLI specifics

Added 2026-12-13 from Gemini CLI's published hooks and tools reference. Simulated payloads only; never run against a real Gemini CLI.

* **Event and config.** `BeforeTool` in `.gemini/settings.json`. Hook timeouts there are **milliseconds** (the installer writes 30000;
  a value of 30 would be 30 ms). Exit 2 blocks and uses stderr as the reason; any other non-zero exit is a non-fatal warning and the
  tool runs, which is why the POSIX command is `cf hook gemini || exit 2`. Stdout must be only JSON.
* **No `ask`.** REVIEW is therefore a deny, with or without `--strict`.
* **`read_many_files` takes glob patterns**, so one call can read files it never names (`**`, `**/.env*`, `{.env,x}`). The bridge
  expands the patterns against the repository (braces, `**`, symlinked directories followed under the name the pattern uses, `.git`
  skipped) and judges every file, over-matching on purpose: extra files may be judged, never fewer. More than 2000 matches, extglob
  syntax (`+(a|b)`), a glob outside the repository, or a `..` glob is refused (a block), not judged partially. Zero matches is an allow
  that says nothing was read. A bare name (`x.pem`) is judged at the root and at any depth, because it was not confirmed which one
  Gemini does.
* **`web_fetch` carries its URLs inside a free-text `prompt`.** Every `http(s)://` URL in it is judged; a prompt with none is a block.
* **Not mediated:** `google_web_search` (its query is not judged), `write_todos`, `save_memory`, skills, and MCP tools pass through.
  Project hooks load only in a trusted folder; check the `/hooks` panel. Gemini's own policy engine is separate and complementary.
* Bugs found and fixed while building this (each is a pinned regression test): a `**` sweep, a brace pattern, an extglob without a
  `*`, and a symlinked directory each once read `.env` past the first version of the glob expander.

## Sources (vendor documentation read 2026-12-11; Gemini CLI read 2026-12-13)

* Claude Code hooks: https://code.claude.com/docs/en/hooks and /hooks-guide
* Cursor hooks: https://cursor.com/docs/hooks and /docs/agent/hooks
* Codex CLI hooks: https://developers.openai.com/codex/hooks
* GitHub Copilot hooks: https://docs.github.com/en/copilot/reference/hooks-reference and /concepts/customizations/hooks
* Gemini CLI hooks and tools: https://geminicli.com/docs/hooks/ , https://geminicli.com/docs/hooks/reference.md and https://geminicli.com/docs/reference/tools/


## Operation coverage in cf doctor

| Adapter | READ | WRITE | DELETE | RUN COMMAND | NETWORK REQUEST | INSTALL DEPENDENCY | Mechanism |
|---|---|---|---|---|---|---|---|
| claude-code | partially mediated | partially mediated | partially mediated | partially mediated | partially mediated | not mediated | PreToolUse, recognized file tools, shell and WebFetch |
| cursor | partially mediated | partially mediated | partially mediated | partially mediated | partially mediated | not mediated | beforeReadFile, beforeShellExecution and preToolUse where delivered. No after-edit veto |
| codex | partially mediated | partially mediated | partially mediated | partially mediated | partially mediated | not mediated | PreToolUse, Bash and patch headers. Other tool events unconfirmed |
| copilot | partially mediated | partially mediated | partially mediated | partially mediated | partially mediated | not mediated | preToolUse, recognized toolName and toolArgs. Event coverage unconfirmed |
| gemini | partially mediated | partially mediated | partially mediated | partially mediated | partially mediated | not mediated | BeforeTool, file tools, shell and web fetch URLs. Delete event unconfirmed |
| cf | mediated | mediated | mediated | mediated | mediated | mediated | Explicit check-* calls only. Caller must enforce every verdict |

Mediated means the explicit cf check takes a policy decision on that submitted operation.
The caller has to honor it. Partially mediated means the hook bridge can evaluate a recognized
payload if it arrives before execution. A shared parser accepts read, write, delete, shell,
patch and URL events. Some hosts may never deliver a particular event. Installation has no
dedicated hook translation. A shell command may still be denied independently. The table
describes code paths, irrespective of local hook installation. None of the five vendor
integrations has been verified with a live client. Subprocess effects and direct operations
outside the bridge can bypass these gates. For the separate offline script interface and its
namespace restrictions see [isolated sessions](ISOLATED_SESSIONS.md).
