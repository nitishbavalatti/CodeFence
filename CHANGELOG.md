# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/). Versions follow semver once v1 is released.

## [Unreleased]

### Added
- **Configurable risk-score weights** (`scoring.weights` in the policy; `codefence/scoring.py`; spec section 9). Every weight in `docs/SCORING.md` can be
  overridden with an integer 0-100; unknown names or bad values are a policy error (exit 3), never a silent default. Weights only re-rank findings:
  all-zero and all-100 weights give the same verdict in every documented scenario (tested), and hard-wiring a weight back into the decision engine fails tests.
### Fixed
- **CF003 no longer treats route-named files under `examples/`, `docs_src/`, `samples/` and similar as the project's endpoints** (the one false positive in the
  2026-12-12 fresh-sample run). Uses the same example-directory list as duplicate detection. A real route file beside an example one is still flagged.
- **CF005 no longer compares benchmark suites** (`benchmarks/`, `bench/`, `asv_bench/`): they repeat `setup`/`time_*` by design (22 false findings on one pypa/packaging commit).
- **CF009 ignores private, undecorated helpers** (e.g. werkzeug's `_remove_entity_headers`); a route-decorated private function and any public destructive function are still flagged.
  Both found by the 2026-12-20 fresh-sample run (docs/EVALUATION.md); counter-tests in `tests/test_v1_fresh_sample_fixes.py`.
- **Scanners are also found in the interpreter's install-scheme `scripts` directory** (and the per-user one), not only beside the interpreter. A system-wide `pip install` on
  Debian/Ubuntu puts `cf`/`bandit`/`pip-audit` in `/usr/local/bin` while Python is `/usr/bin/python3`; a hook or cron job without that on `PATH` reported CF013. Found by
  running the integration suite (2 failures); `tests/test_v1_find_tool_install_dirs.py`. Still fails closed when a scanner is genuinely absent.

### Fixed (found by the Python 3.10/3.11 run, a clean-wheel walkthrough, and deliberately hanging/flooding each external tool)
- **Scanners are found when the venv is not activated.** `bandit` / `pip-audit` were looked up on `PATH` only, so a pipx / `uv tool` /
  bare-venv / git-hook install reported CF013 on every scan and could never APPROVE (a `shell=True` change was REVISE, not REJECT).
  `procutil.find_tool` now falls back to the interpreter's own directory. `CODEFENCE_TOOLS_FROM_PATH_ONLY=1` disables the fallback.
- **Changes of 150+ Python files no longer lose all bandit findings.** Bandit prints a progress bar to stdout for large runs, which broke the
  JSON parse (CF013 instead of the real findings; a 1,500-file vulnerable PR was REVISE, now REJECT). Bandit runs with `--quiet`, and the
  parser tolerates leading output (still strictly validated, still fail-closed).
- **Python 3.10:** the profiler fell back to a regex that cannot read Poetry's unquoted keys; `tomli` is now a declared dependency (`python_version < "3.11"`).
- **SARIF stays within GitHub's ingestion limits** (25,000 results/run, 10 MB gzip, otherwise the whole upload is rejected): lowest-priority results
  are dropped first (baselined, suppressed, low severity; hard-boundary rules never), the cut is recorded in the SARIF and printed by `cf ci`,
  and the decision is unaffected. Messages are clamped. The docstring no longer claims GitHub uses the `codefence/v1` fingerprint (it reads only `primaryLocationLineHash`).
- **PR comments:** capped lists (most severe first) and a hard 60,000-character guard (GitHub allows 65,536); the body is sent to `gh` on stdin
  (`--body-file -`) instead of as an argument, which crashed `cf ci` with "Argument list too long" and lost the verdict on large PRs;
  a `--pr` value that looks like an option is refused; gh failures and timeouts never change the decision.
- **Cancellation:** `pip-audit`, `git` and `gh` now run in their own process group and the whole group is killed on timeout / Ctrl-C / SIGTERM
  (pip-audit's children were orphaned). SIGTERM (CI cancel, `timeout`) now exits 143 with no decision and no orphans (it killed `cf` with no cleanup).
  `git` calls are bounded (`CODEFENCE_GIT_TIMEOUT`, default 120 s) and a timeout is an error, never a clean result; `gh` likewise (`CODEFENCE_GH_TIMEOUT`, 60 s).

### Added
- **Bounded timeouts, and Phase 2 gap-closing tests.** `timeouts.*` values above a cap (tests 3600 s, bandit 1800 s, pip-audit 600 s, LLM 300 s) and `.inf`/NaN
  are now a configuration error (exit 3) like zero or negative values, instead of being accepted (`tests_seconds: 999999999` used to pass validation).
  New tests: Ctrl-C mid-bandit and mid-LLM-call (exit 130, no decision, no orphaned processes), the authenticated Anthropic request path over real
  loopback HTTP against a local fake server (request shape, success, 401, 500, malformed body, a server that never answers), and the pre-commit.com
  manifest driven by the real `pre-commit` tool. The real Anthropic service was still NOT contacted.
### Documentation
- README: "Installing without PyPI" (pinned git URL, pipx/uv, release wheel, offline wheelhouse, hash-locked install), each form tested in a fresh virtualenv.
  The CI template test now also covers the `name @ url` install-spec form.
### Fixed
- `test_a_large_change_against_a_large_repo_finishes_quickly` measured wall-clock time and failed spuriously (29 s vs a 10 s bound) when run in parallel on one core;
  it now measures CPU time (3.9 s alone). Found by reproducing a one-off failure of `pytest -n 8`.
- A 200 reply whose body is not JSON was classified `failed` instead of `malformed` for the Anthropic and Gemini providers (requests' `JSONDecodeError`
  is both a `RequestException` and a `ValueError`, and the broader handler came first). The Anthropic request now also disables redirects, as Gemini's did,
  so the `x-api-key` header can never follow a redirect.
### Added
- **Gemini CLI as a first-class governed agent** (`cf-gemini`, `GeminiCliAdapter`, `cf hook gemini`, `cf install-agent-hooks gemini`, `cf doctor`):
  `BeforeTool` hook in `.gemini/settings.json` (timeout in milliseconds), JSON-only stdout, exit 2 blocks, REVIEW denies (Gemini has no `ask`).
  Handles Gemini's own tool shapes: `web_fetch` URLs inside its `prompt`; `read_many_files` glob patterns expanded against the repository and every file
  judged (braces, `**`, symlinked directories, `.git` skipped, over-matching by design, extglob / `..` / outside-repo globs / >2000 matches refused).
  Unit, regression and integration tests (82 + 26); mutation-checked: 42 of 43 breaks caught, the 43rd proven redundant (defense in depth).
  Bugs found and fixed while building it, each pinned as a regression test: `**` alone matched only directories, brace patterns matched nothing, an extglob
  with no `*` was mistaken for a filename, and symlinked directories were skipped; every one let `.env` be read. Simulated payloads only: NOT run against a real Gemini CLI.
- **Gemini LLM-reviewer provider** (`llm_reviewer.provider: gemini`, `codefence/llm_provider.py`): `generateContent`, key in the `x-goog-api-key` header (never the URL),
  no redirects, no default model (a Claude model name is refused, not sent), the generic Anthropic `api_key` argument is never forwarded to it, thinking-token
  exhaustion and blocked prompts are classified failures (never an empty approval). `cf doctor` checks it. 30 tests, mutation-checked: 46 deliberate breaks of the provider (key in URL, followed redirects, a Claude model name accepted, an Anthropic key forwarded, an empty reply accepted, HTTP status ignored, ...) each fail at least one test, and every one of the 30 tests fails under at least one break. The first mutation pass found two gaps (HTTP status never exercised; one redundant case) and a bug in the harness itself; all fixed.
  HTTP mocked only: NOT exercised against the real Gemini API. Gemini CLI is not integrated as an agent.
- **Agent hook bridge** (`codefence/hook_bridge.py`, `cf hook <agent>`): reads Claude Code / Cursor / Codex / Copilot hook payloads on stdin, judges every
  operation with the same adapter as `cf check-*`, answers in each agent's own signal and FAILS CLOSED (unparsable input, a known tool missing its
  argument, an adapter error: all exit 2). BLOCK is exit 2 everywhere (`cf check-*`'s exit 1 would fail open on Cursor). `--strict` denies REVIEW.
- `cf install-agent-hooks <agent|all>` / `cf uninstall-agent-hooks`: merge-safe, idempotent, exact-removal writers for `.claude/settings.json`,
  `.cursor/hooks.json`, `.codex/hooks.json`, `.github/hooks/codefence.json`. The registered command is `cf hook <agent> || exit 2`, so a missing `cf` blocks
  instead of disabling the control. `cf doctor` reports whether the config is present.
- 62 unit + 13 integration tests for the bridge (mutation-checked: 8 deliberate regressions each fail a test). Simulated payloads only.
- Fresh-sample precision run: `benchmarks/results/real_repos_fresh_2026-12-12.json` (24 commits, 3 unseen repos: 20 APPROVE / 4 REVISE / 0 REJECT; 1 false positive).
- `cf policy show` and `cf policy validate`: read-only inspection of the enforced policy; `validate` exits 3 on an invalid policy.
- `docs/05_API.md` (generated command / rule / policy reference) and `tests/test_docs.py`, which fails if it drifts from the code.
  `scripts/gen_docs.py` and `docs/02_DESIGN.md` already referred to both, but neither was in the checkpoint.

- Spec §9 finding record: every finding now carries `title`, `domain`, `severity` (critical/high/medium/low), `confidence`
  (high/medium/low; heuristics are labelled low), `location`, `evidence`, `impact`, `recommendation`, `references` (CWE),
  `policy_id` and `introduced_or_preexisting` (baselined findings are `preexisting`). JSON `schema_version` is now `1.1` (additive).
- Policy format versioning: `version: 1` in the policy. A policy declaring a NEWER version is rejected (exit 3, strict defaults
  enforced) rather than half-applied; a policy with no version is read as 1.
- Declared project context (`project:` in the policy: type, criticality, data_sensitivity, deployment, workload, team) and
  `codefence/applicability.py`: `cf profile` reports the relevance of each of the spec's 20 domains and lists relevant domains CodeFence
  does not assess. Report-only: it can never loosen a check (tested, including for a hard-gate secret).
- `docs/AGENT_MEDIATION.md`: per-agent, per-operation disclosure of what CodeFence implements and what each agent documents, including
  the exit-code mismatch that makes a direct `cf check-*` hook fail open on Cursor. Guarded by tests.

### Fixed
- README said the audit log "is not tamper-evident"; it has a SHA-256 / HMAC hash chain (limits in `docs/SECURITY_ASSESSMENT.md` §4).
- Test counts in `docs/EVALUATION.md` and `docs/RELEASE_READINESS.md` disagreed; both now state the measured counts (2,083 unit + 327 integration).
- `.gitignore` now excludes `build/`, `dist/`, `.hypothesis/` and tool caches.

- Git-hook tests (`test_v1_hooks.py`, `test_git_integration.py`) failed in environments whose git never runs hooks; they now probe once and
  skip with a stated reason instead of failing for reasons unrelated to CodeFence.

### Not yet done (see `docs/RELEASE_READINESS.md`)
- Real before/after experiment; verification of the new hook bridge against the real agents; authenticated Anthropic path; first GitHub run of the workflow;
  macOS / Windows; a LICENSE (owner's decision).

## [0.1.0] - checkpoint
- Local Python CLI: scan pipeline, confidentiality / permission / network / command gates, architecture guard, baseline,
  suppression, SARIF, hooks, CI workflow, audit hash chain, seeded corpus and real-repository benchmarks.

## Unreleased readiness work

* Register CF019 through CF073 and expose their explanations through both CLI forms.
* Report partial coverage by domain. Add requirements traceability, offline inventory and opt-in coverage comparison.
* Preserve protected environment files when checking startup documentation.
* Narrow CF040 for decoding smoke tests. See the real-commit evaluation for the two original advisories.
