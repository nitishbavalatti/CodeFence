# CodeFence

**Windows Codex CLI 0.180.0 at CodeFence commit `e610858`** passed four live checks.
The hook allowed `git status` and blocked `Get-Content .env` before execution.
It blocked `apply_patch` on `.env` and allowed `apply_patch` creating `notes.txt`.

These results cover only those four actions. The desktop app, other Codex versions, other tools
and other agents remain unverified. CodeFence cannot tell whether your hook is trusted or working.
Check `/hooks` and verify the four actions in a disposable repository with a dummy `.env`.

*A safety and engineering boundary for AI-generated code.*

Let AI write the code, but don't let AI decide the engineering standards,
security boundaries, or confidential-data permissions of the project.

CodeFence sits between an AI coding agent and your repository. It doesn't
replace the agent, and it isn't just another vulnerability scanner — it
controls **what an agent can see**, **what it can do**, and evaluates
**whether its proposed change is appropriate** for the codebase as a whole.

```
Developer → AI Coding Agent → Proposed Changes → CodeFence
  → Engineering Validation → APPROVE / REVISE / REJECT → Codebase / PR
```

## Install (local, from this repo)

```bash
pip install -e .
```

This installs the `cf` command (also available as `codefence`).

### Installing without PyPI

CodeFence is **not published on PyPI**, and `pip install codefence` is not the way to install it: that name is not owned by this project, so
it could install someone else's code (the generated CI workflow refuses it for that reason). Install from a source you control, and pin it.
Dependencies (click, bandit, ...) are still fetched from PyPI by pip as usual. Tested in fresh virtualenvs on Linux / Python 3.12 (the
`git+` forms against a local repository, not a real GitHub URL):

```bash
# a git source pinned to a FULL commit SHA (a tag or branch can be moved; a SHA cannot)
pip install "git+https://github.com/YOUR_ORG/codefence@<full-40-char-commit-sha>"

# an isolated CLI install (pipx needs the `name @ url` form for git sources)
pipx install "codefence @ git+https://github.com/YOUR_ORG/codefence@<full-40-char-commit-sha>"
uv tool install "git+https://github.com/YOUR_ORG/codefence@<full-40-char-commit-sha>"

# a wheel you built (python -m build) and attached to a GitHub Release, or copied to a shared folder
pip install https://github.com/YOUR_ORG/codefence/releases/download/v0.1.0/codefence-0.1.0-py3-none-any.whl
pip install --no-index --find-links ./wheelhouse codefence        # offline: wheel + dependency wheels in ./wheelhouse
```

For a verified install, lock every dependency with hashes (pip's `--require-hashes` mode requires ALL packages to be pinned, so a hash on
the CodeFence wheel alone is rejected):

```bash
echo "codefence @ file:///path/to/codefence-0.1.0-py3-none-any.whl" > in.txt
uv pip compile in.txt --generate-hashes -o lock.txt
pip install --require-hashes -r lock.txt
```

For CI, put the same spec in `CODEFENCE_INSTALL_SPEC` in `.github/workflows/codefence.yml` (`cf init --with-ci` writes it; it must be set
before the workflow can run). `scripts/verify_packaging.sh` builds the wheel and exercises it in a clean virtualenv, and
`scripts/verify_release_gates.sh` runs the checks that need a git that executes hooks.

## Quickstart

```bash
cd your-project
cf init            # detects your stack, writes .codefence/policy.yaml + a local audit log
git add -f .codefence/policy.yaml && git commit -m "CodeFence policy"   # only a COMMITTED policy is trusted
cf doctor          # checks git, scanners, policy, audit database, integrations
# ... let your AI coding agent make changes ...
cf scan            # validate the current diff against your repo's standards
```

On an **existing codebase** run `cf baseline create` first (see below) so you fail only on *new* findings.

`cf scan` is scriptable. Add `--json` for machine-readable output (schema version `1.1`).

| Exit code | Meaning |
|---|---|
| `0` | APPROVE: the checks that ran found nothing |
| `2` | REVISE: actionable findings, or a check that could not complete |
| `1` | REJECT: a hard boundary or unacceptable risk |
| `3` | Configuration/input error: not initialised, invalid policy, unknown base ref, bad usage. Nothing was approved. |
| `4` | Internal CodeFence failure. Nothing was approved. |
| `130` | Interrupted. No decision was made. |

Every non-zero code means "do not proceed", so a gate that only tests `$? != 0` stays fail-closed. The per-operation
commands (`check-read`, `check-write`, `check-command`, `check-network`, `check-install`) use `0` ALLOW, `2` REVIEW,
`1` BLOCK, and `3`/`4`/`130` as above. How verdicts and the risk score work: `docs/SCORING.md`.

```
CodeFence decision: REVISE

Reasons:
  - Duplicate functionality detected instead of reusing existing code:
    'NewAuthService' in app/new_auth_service.py looks like a duplicate of
    existing class 'AuthService' in app/auth_service.py.
  - 1 file(s) were classified SECRET/CONFIDENTIAL and were never exposed
    to the agent's context: .env

Next step: address the reasons above and resubmit for another CodeFence scan.
```

## CLI reference

CodeFence installs one CLI per supported AI coding agent, plus a generic
one — `cf`, `cf-claude-code`, `cf-cursor`, `cf-codex`, `cf-copilot`. They
are **identical** in behavior (same commands, same policy, same
decisions) except every audit event they write is tagged with which agent
triggered it, so `cf status` shows one unified trail across every agent
that's touched the repo. There's exactly one implementation shared by all
of them (`codefence/cli.py::_build_cli`) — no agent gets a different
answer to the same question just because of which binary asked.

| Command | What it does |
|---|---|
| `<cli> init [--with-ci]` | Initialize CodeFence in a repo. `--with-ci` also writes a starter GitHub Actions workflow. |
| `<cli> status` | Show the active policy, which agent this CLI is, and recent audit events (from every agent). |
| `<cli> scan` / `check` / `run` | Validate the current diff. With --agent-script and --task, run reviews an offline proposal. |
| `<cli> ci [--base REF] [--pr N]` | CI entrypoint: scans, prints a PR-comment-style report, optionally posts it via `gh`, exits non-zero on REJECT, or also on REVISE with `--fail-on revise` / a committed policy `ci.fail_on: revise` (strict gate). |
| `<cli> check-read PATH` | Check whether this agent may READ a file, before it does. Exit 0=ALLOW, 2=REVIEW, 1=BLOCK. |
| `<cli> check-write PATH [--delete]` | Check whether this agent may WRITE (or DELETE with the flag) a file, before it does. |
| `<cli> check-command "cmd"` | Check whether this agent may run a shell command, before it does. |
| `<cli> check-network URL_OR_HOST` | Check whether this agent may reach a network destination, before it does. |
| `<cli> report [--json]` | Evaluation summary (spec §15): aggregate metrics across every scan recorded — decisions breakdown, vulnerabilities found, lines changed, blocked access attempts, and more. |
| `<cli> check-install PACKAGE_NAME` | Check whether this agent may install a dependency, before it does. |
| `<cli> scan\|check\|run\|ci [--ignore RULE] [--sarif FILE] [--trust-working-tree-exceptions]` | Options shared by every scan-like command. |
| `<cli> readiness [--base REF] [--json]` | Static [domain evidence and scoring](docs/SCORING.md). |
| `<cli> policy migrate [--preset startup]` | Print a [v2 candidate](docs/CONSTITUTION_V2.md) for review. |
| `<cli> rules [ID]` | List rule IDs, or explain one. |
| `<cli> ignore RULE --reason "..." [--file GLOB] [--fingerprint FP] [--expires DATE]` | Record an accepted-risk exception (`--list`, `--remove N`). |
| `<cli> cache info\|clear` | Inspect or reset the architecture-graph cache. |
| `<cli> init [--dry-run]` | Detects language, framework, test runner, auth patterns and layout from the repository, and writes a policy that is only ever *more* conservative than the default (extra protected files, a commented-out layering suggestion). `--dry-run` shows the detection and writes nothing. |
| `<cli> profile [--json]` | What CodeFence can see about the project, with confidence, evidence and the assumptions it could not verify. |
| `<cli> doctor [--json]` | Diagnose setup: git, policy validity, scanners, audit schema/connectivity, hooks, CI. Exit 3 if something is broken. |
| `<cli> policy show [--json]` | Show the policy that is actually enforced, where it came from, and uncommitted edits that were NOT applied. |
| `<cli> policy validate [--json]` | Validate the policy; exit 3 if invalid (same fail-closed rule as `scan`). Read-only. |
| `<cli> --explain CF005` | What a rule means, how to fix it, and how to suppress or baseline it. |
| `<cli> baseline create\|update\|show\|diff` | Findings baseline: adopt on an existing repo, fail only on new findings. |
| `<cli> architecture snapshot\|show` | The reviewed structural reference used to detect drift (CF016). |
| `<cli> install-hook [--strict] [--force]` / `uninstall-hook` | A git pre-commit hook that runs `cf scan --no-tests --no-llm`. |
| `<cli> context "task" [--budget-chars N] [--json]` | Proactive Context Manager: the minimal permitted context for a task. |
| `<cli> audit info\|prune\|export` | Inspect, prune (retention) and export the audit log (JSONL/JSON/CSV). |
| `<cli> scan [--no-tests] [--no-llm] [--no-baseline]` | Skip running the suite / the LLM review (both reported as *not run*), or count baselined findings again. |
| `<cli> plan "task description" [--json]` | Change Planner: expected implementation scope for a task, before any code is written — surfaces existing symbols/files the task should probably reuse. |

The three `check-*` commands are the seam an agent's own tool-call
wrapper/hook should call *before* performing an action — `cf scan` judges
a change after the fact; these judge a single action before it happens.
They map directly onto the Agent Adapter's operation types
(`codefence/agent_adapter.py`):

```bash
$ cf-cursor check-read .env --path .
BLOCK: path classified SECRET/CONFIDENTIAL

$ cf-claude-code check-command "sudo rm -rf /" --path .
BLOCK: matched deny pattern: \bsudo\b

$ cf-codex check-command "git status" --path .
ALLOW: matched allow-list prefix: 'git status'
```

Every one of these also lands in the same audit trail as `scan`/`ci`, so
`cf status` shows a complete, agent-attributed history:

```
Recent audit events (2 shown):
  [...] operation_check: {'agent': 'cursor', 'op_type': 'READ', 'target': '.env', 'decision': 'BLOCK', ...}
  [...] scan_decision: {'agent': 'codex', 'verdict': 'APPROVE', ...}
```

## What leaves your machine

The optional LLM Reviewer can call Anthropic or Gemini. Disable it with
`llm_reviewer.enabled: false`. It is sent: the task text, symbol
names from the (boundary-filtered) architecture graph, CodeFence's own finding
messages, and a **sanitised patch**: diffs of protected files are withheld
(listed by name only), symlinks are judged by where they actually resolve,
and everything else is secret-redacted, including whole PEM private-key
blocks. New untracked files are included (redacted, capped at 200 lines each).
The raw `git diff` is never sent.

## Network control, in brief

`cf check-network URL` / `cf check-command "curl ..."` decide ALLOW / REVIEW / BLOCK. Always BLOCK:
any IP literal in any encoding (decimal, hex, octal, IPv6), `localhost`/`*.internal`/`*.local`/cloud
metadata names, `file://`/`gopher://`-style schemes, and any name that **resolves** to a private,
loopback, link-local or CGNAT address (`network.resolve_dns`, on by default, 2 s timeout). An
allow-listed domain means **web** access (http/https) only. Ambiguous URLs (userinfo, backslash,
`%`, odd ports, stray whitespace) are never ALLOWed. DNS resolution is a check, not a guarantee:
an answer can change between the check and the request (rebinding), so keep real egress filtering
at the network layer too.

## Policy trust: why `policy.yaml` must be committed

`.codefence/` is excluded from the diff, so an AI agent could edit
`policy.yaml` (turn off `security.block_secrets`, empty
`confidentiality.block_patterns`) and every check would obey. So CodeFence
does **not** simply read the working-tree file:

| Situation | Policy that applies |
|---|---|
| Policy is committed at the base ref (the normal state) | **That committed version.** Working-tree edits are ignored and listed in the report (`Policy edits ... were NOT applied`). |
| `--trust-working-tree-policy` (or `--trust-working-tree`) | The working-tree file. An explicit local choice by whoever runs the CLI. |
| Never committed (new repo, non-git dir) | The working-tree file, flagged **unreviewed**. |
| Policy file invalid | `REJECT` (scans) / strict built-in defaults (permission hooks). Never silently relaxed. |

This governs the live permission hooks (`check-read`, `check-write`,
`check-command`, ...) as well as `scan`/`ci`. In CI, `--base origin/main`
means **main's** policy governs a PR, not the PR's own. Separately,
`.codefence/` itself is un-removably off-limits to agent reads and writes.
`cf init` reminds you to commit the policy; `cf status` shows its source.

**CI:** `cf init --with-ci` writes `.github/workflows/codefence.yml` (least-privilege permissions,
SHA-pinned actions, no shell interpolation of untrusted values, SARIF upload). You must set
`CODEFENCE_INSTALL_SPEC` to a source you control; the workflow refuses the bare PyPI name
`codefence` because that name is not owned by this project.

## Rule IDs, suppression, SARIF, and the graph cache

**73 registered IDs**, including reserved CF007 and 55 [readiness checks](docs/PRODUCTION_READINESS_RULES.md)
from CF019 to CF073. Use `cf scan --explain CF052` for a rule explanation. The [evidence commands](docs/EVIDENCE.md)
compare requirements, inventory and file coverage.

**Rule IDs.** Every finding has a stable ID and a fingerprint. `cf rules`
lists them; `cf rules CF005` explains one.

| ID | Rule | | ID | Rule |
|---|---|---|---|---|
| CF001 | secret-detected 🔒 | | CF007 | prompt-injection 🔒 *(reserved: not emitted; see Known limitations)* |
| CF002 | protected-file-touched 🔒 | | CF008 | static-analysis-finding |
| CF003 | missing-tests | | CF009 | missing-authorization |
| CF004 | excessive-scope | | CF010 | vulnerable-dependency |
| CF005 | duplicate-functionality | | CF011 | high-complexity |
| CF006 | new-dependency | | CF012 | tests-failed 🔒 |
| | | | CF013 | unscannable-file |
| CF014 | layering-violation | | CF015 | circular-dependency |
| CF016 | architecture-drift | | CF017 | check-incomplete 🔒 |
| CF018 | possible-secret (heuristic) | | | |

🔒 = hard boundary: cannot be suppressed by any means. IDs are never
renumbered. `CF013` means something could not be checked, so it is flagged instead of silently skipped: a changed file
that is too large or not a regular file, `bandit` not being installed while Python changed, or the
near-duplicate search reaching its comparison budget. A **fingerprint** (`fp` in reports) identifies *what* a finding
is, not where it sits, so it survives line shifts and changing counts.

**Suppression / accepted risk.**

```bash
cf ignore CF005 --file codefence/pipeline.py --reason "Intentional orchestration module" --expires 2027-06-30
cf ignore --list          # numbered; --remove N deletes one
cf scan --ignore CF004    # one-off, this run only
cf scan --trust-working-tree   # local work: use uncommitted policy AND exceptions
```

Rules for exceptions: a `reason` is required; `expires` is optional but
encouraged; an entry with an unknown key (a typo) is rejected rather than
silently widened; suppressed findings are always still listed in the report
and SARIF. **Only exceptions committed at the base ref take effect**,
because `.codefence/` is excluded from the diff and an agent could
otherwise grant itself one. Uncommitted ones are reported as pending; pass
`--trust-working-tree-exceptions` for local work. Exceptions can also be
hand-written under `exceptions:` in `.codefence/policy.yaml`.

**SARIF** (GitHub code scanning): `cf ci --sarif codefence.sarif`, then
upload it with `github/codeql-action/upload-sarif`. Works on
`scan`/`check`/`run`/`ci`. Output validates against the official SARIF 2.1.0
schema; suppressed findings carry their justification.

GitHub security scores belong to rule descriptors. For CF008, SARIF uses
`CF008-high` (8.0), `CF008` (5.0) and `CF008-low` (2.0). These are category
representatives. CodeFence JSON, fingerprints, suppressions and policies still
use CF008. See [the upgrade notes](docs/GITHUB_SETUP.md#upgrading-an-existing-workflow).

**Graph cache.** Unchanged files aren't re-parsed (about 30x faster on a
515-file tree: 6.6s to 0.2s). Keyed by file content hash, stored outside
the repo, never contains blocked files. `cf cache info` / `cf cache clear`;
disable with `performance.graph_cache: false`.

## What a finding means: scoped to what your change added

CodeFence reports what a change **introduced**. Changing one line of a long module is not blamed for the
module's pre-existing complexity, old `assert`s or an old fixture:

* static-analysis (CF008) findings count only if one of their lines was added or modified;
* secrets (CF001/CF018) are scanned in the lines the change added;
* complexity (CF011) and missing-authorization (CF009) are reported for functions the change touched;
* a new or untracked file counts in full; a pure rename adds nothing.

Secret detection has two tiers. **CF001** recognises credential *formats* (AWS, GitHub, Stripe, Slack, Google,
LLM-provider keys, npm, SendGrid, GitLab, PEM keys, validated JWTs, credential URLs): a hard boundary, REJECT,
never suppressible or baselinable. **CF018** *guesses* from a line's shape (a `password = "..."` or
`"api_key": "..."` literal, bearer strings): REJECT in production code, REVISE in test files, and unlike CF001 it
can be accepted with an audited reason (`cf ignore CF018 --file <path> --reason "..."`) or baselined.
In code files only a **quoted literal** counts (`password = request.form["password"]` is just code); config-style
files (yaml, ini, cfg, sh, Dockerfile) also count bare values. Placeholders (`${VAR}`, `<your-password>`,
`********`, `changeme`) and throwaway URL credentials (`user:pass@host`, example hosts) are ignored.
Bandit checks that are noise in test code (`security.bandit_skip_in_tests`: B105-B108, B113, B311, B403, B404,
B603, B607) are skipped **for test files only**.

## Adopting on an existing codebase: the findings baseline

```bash
cf baseline create          # snapshot every existing finding into .codefence/baseline.json
git add -f .codefence/baseline.json && git commit -m "CodeFence baseline"   # review it first
cf scan                     # now fails only on findings that are not in the baseline
cf scan --no-baseline       # count everything again
cf baseline diff            # whole repo vs the baseline: what is new, what was resolved
cf baseline update          # prune resolved entries (adding needs an explicit --add-new)
```

A baseline is **not** a suppression: it records "this was already here", not "this is acceptable". Guarantees (each
tested): hard boundaries (CF001, CF002, CF007, CF012, CF017) and change-shaped rules (CF003, CF004) are never
baselined; an entry matches one finding by rule **and** fingerprint (no wildcards); like policy and exceptions, only a
baseline **committed at the base ref** takes effect, so an agent cannot hide its own findings by regenerating it;
baselined findings are always listed in the report and SARIF (`baselineState: unchanged`).

## Architecture guard

Configure layers in the policy (the default policy has a commented example); `cf init` suggests layers from your
directory layout but does not enable them.

```yaml
architecture:
  layers:
    - {name: api,     paths: ["app/api/**"],     may_import: [service]}
    - {name: service, paths: ["app/service/**"], may_import: [db]}
    - {name: db,      paths: ["app/db/**"],      may_import: []}
  forbidden_imports:
    - {from: "app/api/**", to: "app/db/**", reason: "API code must go through the service layer"}
```

* **CF014** a changed file imports something its layer may not depend on.
* **CF015** a changed file is part of an import cycle. Imports inside functions or under `if TYPE_CHECKING:` (the
  standard ways to break a cycle) and a package's own `__init__` re-exports are not counted.
* **CF016** a changed file adds a dependency between two parts of the system that the reviewed snapshot
  (`cf architecture snapshot`, commit `.codefence/architecture.json`) does not contain. The snapshot is the
  *architecture* baseline and is separate from the *findings* baseline; like them it is only trusted when committed.

Policy values are validated: a wrong type or value (`fail_on_severity: "hgih"`, a layer that imports an unknown
layer) is rejected with exit code 3 and names the key; unknown keys are a visible warning.

## Pre-commit and CI

```bash
cf install-hook             # blocks the commit on REJECT/errors; REVISE only warns (--strict blocks it too)
cf uninstall-hook           # removes only a hook CodeFence wrote; restores any hook it moved aside
cf init --with-ci           # GitHub Actions workflow (set CODEFENCE_INSTALL_SPEC to a source you control)
```

The hook never overwrites someone else's (`--force` moves it aside and chains to it), respects `core.hooksPath`,
fails closed if CodeFence has disappeared from its environment, and skips tests and the LLM review for speed (both
reported as *not run*). For [pre-commit.com](https://pre-commit.com) use `.pre-commit-hooks.yaml`.

The starter workflow runs static checks with read-only repository permissions.
It skips project tests, LLM calls and PR comments. A separate job uploads the
report without checking out the PR. Keep project tests in an independent,
unprivileged job. Local `cf ci` defaults are unchanged.

## Security model and known limits

See `docs/SECURITY_ASSESSMENT.md` for the review findings, the evidence legend (measured / simulated / mocked / unverified) and
the residual risks. The default test mode does not isolate files. See [isolated sessions](docs/ISOLATED_SESSIONS.md)
for strict test isolation, the offline agent protocol and optional ignored-file scanning. Adapters mediate only
operations routed through them. CF007 remains reserved. [Additional scanners](docs/EXTERNAL_SCANNERS.md)
are required once enabled.

## Audit log: retention, export, schema versions

SQLite (default) or Postgres. The schema is versioned and migrated in place in one transaction; a database written
by a **newer** CodeFence is refused rather than modified. Concurrent writers are safe (tested with real processes
on SQLite and a real PostgreSQL 16 server). Set `audit.retention_days` and/or `audit.max_events`; `cf audit prune`
applies them, scans apply them at most once a day, and every prune is itself recorded.
`cf audit export --format jsonl|json|csv [--since D] [--until D] [--type T] [-o FILE]` streams events (CSV cells
are neutralised against formula injection; files are written atomically, owner-only). If the log is unavailable a
scan still returns its verdict but says it was **not recorded**. The log is a local file protected by a **hash chain**: `cf audit verify [--anchor FILE]` exits 0 if intact, 1 on tampering, 3
if it cannot verify; `cf audit anchor` records the chain head (needed to notice deleted *recent* events); set
`CODEFENCE_AUDIT_KEY` or `audit.key_file` for HMAC, then `cf audit rotate --export FILE` to adopt the key. Limits: an unkeyed
chain does not stop an attacker who recomputes it, and a key readable by the audited party proves nothing
(`docs/SECURITY_ASSESSMENT.md` section 4).

## LLM reviewer and providers

Plain-text `cf scan` prints the advisory AI review status directly below the CodeFence decision.
A completed review shows the provider and suggested decision (or `none`). Disabled or unconfigured
reviews show `skipped`. A timeout, provider error or malformed reply shows `failed` with the reason.
The review never changes the scan decision or exit code.

The default budget for the whole review is **90 seconds**. Existing policies that explicitly set
`timeouts.llm_seconds` to 30 keep that limit. To adopt the new budget, change `llm_seconds` to
`90` under `timeouts` in `.codefence/policy.yaml` and commit the reviewed policy.

Set `llm_reviewer.provider` to `anthropic`, `gemini`, `fake` (offline, uses `CODEFENCE_FAKE_LLM_REPLY`),
or `none`. In one Windows test, `gemini-3.8-flash` timed out at 30 seconds and one real Gemini
review succeeded with the 90-second budget. Anthropic review remains unverified against the real API.

## Context manager

**Context selection is partial.** In the 11-commit FastAPI holdout the selector
found 13 of 24 changed Python paths. All five additional hits were release edits.
Non-release recall stayed at 8 of 19. See [evaluation](docs/EVALUATION.md#context-delivery-replay).

`cf context "add password reset to the auth service"` selects the files that matter for a task (symbol and path
matches, their import neighbours, their tests), reads them only through the confidentiality boundary (blocked paths
yield nothing, inline secrets are redacted, CONFIDENTIAL files are delivered as an outline only), fits a size budget
(best matches in full, the rest as signatures), and fences everything as untrusted repository text. Files whose text
looks like instructions to an AI are flagged. It is a keyword/graph heuristic, not semantic search: if nothing
matches the task's wording it says so rather than dumping files. It delivers context; it cannot stop an agent from
reading other files itself (that is `check-read`, in agents whose hooks support it).

## What it actually checks

- **Context / Confidentiality** — files matching policy patterns (`.env`,
  `secrets/**`, `*.pem`, ...) are classified SECRET and are never read for
  agent context; inline secrets in otherwise-allowed files are redacted.
  Enforced technically, not by asking the AI nicely.
- **Repository Intelligence** — an AST-derived architecture graph of
  classes, functions, imports, and routes.
- **Change Planner** — given a task description, searches the existing
  Architecture Graph for symbols that plausibly already solve (part of)
  the task, and produces an "Expected scope" recommendation *before* an
  agent writes any code (`cf plan "add a logout endpoint"`). This is the
  proactive half of "minimum necessary change" — the Minimal Change
  Engine only catches oversized/duplicate changes after the fact.
- **Minimal Change Engine** — flags reinvented functionality that
  duplicates something that already exists, new third-party dependencies,
  and excessively large/scattered diffs.
- **Complexity risk scoring** — McCabe-style cyclomatic complexity for
  functions touched by the diff, flagged above a configurable threshold
  (`architecture.complexity_threshold`, default 10).
- **Network Control** — outbound network destinations are checked against
  an allow/block domain list plus a small always-blocked set (bare IP
  literals, `.onion`, localhost, cloud metadata endpoints) via
  `check-network`, alongside `check-read`/`check-write`/`check-command`.
- **Confidentiality is genuinely 4-tier**: SECRET (blocked outright),
  CONFIDENTIAL (allowed but flagged for extra audit visibility, e.g.
  internal design docs), PUBLIC (README/LICENSE/etc, always safe),
  INTERNAL (everything else, ordinary caution).
- **Security Engine** — orchestrates [bandit](https://github.com/PyCQA/bandit)
  (SAST) scoped to the diff, secret scanning, missing-authorization
  checks on sensitive-looking new/changed functions (`delete_*`, `admin_*`, ...),
  and [pip-audit](https://github.com/pypa/pip-audit) dependency
  vulnerability scanning against `requirements.txt` (degrades gracefully,
  never blocks the pipeline, if pip-audit isn't installed or has no
  network access to its vulnerability database).
- **Test Engine** — `cf scan` and `cf doctor` show the Python selected for pytest.
  They prefer the activated virtual environment (`VIRTUAL_ENV`), then the Python running CodeFence.
  Activate the project environment before running either command. Strict isolation requires running
  CodeFence from that environment. If pytest cannot start, the scan reports an incomplete check
  (CF017). Explicit `--no-tests` and an empty suite remain distinct from a startup failure.
  CodeFence also flags new route files with no accompanying test.
- **LLM Reviewer** *(optional, advisory)* — uses the configured provider for a second opinion.
  A missing API key skips the review.
  Repository content sent to it is wrapped and explicitly marked as
  untrusted, so nothing in the repo (comments, README, docstrings) can
  override CodeFence's own instructions to the reviewer.
- **Decision Engine + Feedback Loop** — combines all of the above into
  APPROVE / REVISE / REJECT with a risk score and structured, actionable
  reasons an agent (or a human) can act on. `cf scan --json` includes a
  `structured_findings` field with real, parseable data per finding
  (e.g. `duplications[0].existing_file`/`.existing_symbol`) — not just
  the human-readable prose sentences, so an agent can act on a REVISE
  without parsing English.
- **Audit System** — every scan is logged. Defaults to a local SQLite
  file (`.codefence/audit.sqlite3`); can be pointed at Postgres instead
  (`audit.backend: postgres` + `audit.postgres_dsn` in policy) for the
  hosted/team version, where every repo's events land in one queryable
  table. Logging is always best-effort — a misconfigured/unreachable
  audit backend never blocks a scan result from being shown.
- **Sandbox / Permission Engine** — a command allow/review/block gate with
  a scrubbed subprocess environment, used by the Test Engine and available
  as a building block for agent tool-call enforcement.
- **Agent Adapter interface** — a common operation shape (READ / WRITE /
  DELETE / RUN_COMMAND / NETWORK_REQUEST / INSTALL_DEPENDENCY) so the same
  policy enforces identically regardless of which coding agent is asking.
- **CI Integration** — `cf ci` for GitHub Actions (or any CI), with a
  starter workflow (`cf init --with-ci`) and PR-comment rendering.

## Configuration

Policy lives in `.codefence/policy.yaml` (generated by `cf init`, based on
`codefence/data/default_policy.yaml`). Edit it to change strictness — e.g. loosen
`security.fail_on_severity`, raise `changes.max_added_lines`, or add more
`confidentiality.block_patterns`.

## Try it against the included demo repo

```bash
cd demo_repo
cf scan
```

`demo_repo/` reproduces the spec's own worked example: an `AuthService`
already exists; try adding a duplicate `NewAuthService` class and re-run
`cf scan` to see it get flagged, then remove it to see APPROVE.

## Running the test suite

```bash
pip install -e '.[dev]'          # pytest, pytest-randomly, pytest-timeout, hypothesis, jsonschema
python3 -m pytest tests/ -m "not slow"                       # exclude network-dependent checks
python3 -m pytest tests/ -m "not slow and not integration"   # unit + fuzz only
python3 -m pytest tests/integration -m integration           # black-box tests only
python3 -m pytest tests/ -m slow                             # network-dependent checks
```

See [release evidence](docs/RELEASE_READINESS.md) for the current test totals, static checks and
environmental skips. [Evaluation](docs/EVALUATION.md) separates regression cases from real-commit
measurements. These runs do not validate a live model, hosted CI or managed database.

Without `jsonschema` the SARIF schema checks are skipped rather than run, so install the `dev` extra.

## Known limitations (read before relying on it)

* **Python-first.** Architecture graph, complexity, layering, duplication and bandit are Python-only. For other
  languages the secret, path, command and network controls and the audit log still apply. Tree-sitter is not built.
* **Heuristics, not proofs.** Detection results and false-positive rates are in `docs/EVALUATION.md`, with the
  caveats about how they were measured. A clean scan means the checks that ran found nothing.
* **CF007 (prompt injection) is reserved and never emitted.** Prompt injection is mitigated by fencing repository text
  as untrusted, by CodeFence policy never coming from repository text, and by enforcing boundaries technically; the
  context manager flags instruction-like text as an advisory only.
* **Duplicate detection (CF005) is heuristic.** Classes are matched by name. Functions are matched by name *and* by body
  structure (a renamed copy is caught, in a new file or added to an existing one; policy key
  `architecture.structural_duplication`). Not compared: tests, dunders, property-like methods, trivial bodies (<6 AST nodes),
  same-file pairs, shapes common in the repo (idioms), and anything under `docs/`, `examples/`, `tutorials/` and similar.
  A copy that changes callees or literals, or restructures the logic, is *not* detected.
* **Findings are about this change.** CF006 ignores `TYPE_CHECKING`-only imports and packages the project already imports; CF015
  reports only cycles the change introduced (pre-existing ones are noted); CF010 reports only pins the change touched, so a
  vulnerable *transitive* dependency pulled in by a new direct pin is **not** reported (run `pip-audit` on a real lockfile in CI). On a whole-repo self-comparison it
  still reports some genuine-but-harmless near-copies (e.g. thin wrapper methods); see `docs/EVALUATION.md`.
* **Agent mediation depends on which actions reach the hook.** Five agents are wired: Claude Code, Cursor, Codex CLI, GitHub Copilot and **Gemini CLI** (`cf-gemini`, `cf install-agent-hooks gemini`). `cf install-agent-hooks <agent>` installs a shell-specific hook. Reinstall after upgrading and review trust again. Live evidence is limited to the four Windows Codex CLI checks above. See `docs/AGENT_MEDIATION.md` for what each agent documents, what is not mediated (MCP tools, edits on Cursor, anything with hooks disabled), the Gemini-specific handling (glob expansion for `read_many_files`, URLs inside `web_fetch` prompts, millisecond timeouts), and why `cf check-*` must not be used directly as a hook command.
* **LLM reviewer providers: `anthropic` and `gemini`** (plus `fake` for tests). `gemini` needs `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) and an explicit `llm_reviewer.model`: there is deliberately no default, because Gemini model names change quickly and the default Claude name is refused rather than sent to Google. Selecting it sends the (confidentiality-filtered) diff context to Google: a data-egress decision for you to make. Gemini as the reviewer and Gemini CLI as a governed agent are separate integrations: either, both or neither can be used.
* **Platform coverage.** [CodeFence CI](.github/workflows/ci.yml) runs the full Linux suite and a portable set of unit and integration tests on Windows and macOS. All three jobs require GitHub CLI, run Ruff and mypy, build the distribution and check the wheel in a clean environment. Native Windows has passed the portable selection locally. macOS and hosted runs are pending. Strict isolation requires Linux.
* **Agent mediation is per-agent.** `check-*` are the seam an agent's hook must call; CodeFence cannot stop an agent
  that does not call them. Adapter coverage is only as complete as each agent's hooks.
* **The audit log is tamper-evident, with limits.** Events form a SHA-256 hash chain (HMAC with `CODEFENCE_AUDIT_KEY` or
  `audit.key_file`); `cf audit verify` detects edits, deletions and insertions. An unkeyed chain does not stop an attacker who
  recomputes every hash, and deleting the newest events is undetectable without an anchor (`cf audit anchor`). See
  `docs/SECURITY_ASSESSMENT.md` section 4.
* **Network:** DNS checks can be rebound between check and use; keep real egress filtering at the network layer.
* **Postgres** was validated against a local PostgreSQL 16 server only, not managed cloud services or poolers.
* **Anthropic provider** is unverified against the live API (HTTP mocked in tests). No GitHub App, IDE integration or
  hosted dashboard exists.
* **No real before/after experiment has been run** (it needs a coding agent and a model): the harness exists
  (`benchmarks/before_after.py`) and was validated with a scripted stand-in only. Claims of reduced risk are untested.
* Risk-score weights are engineering judgement. They are configurable (`scoring.weights`, see `docs/SCORING.md`) but the defaults are not empirically fitted; weights only re-rank findings and never change a verdict.
