# 05 · CLI and policy reference

The three tables below are **generated** from the code (`python scripts/gen_docs.py --write`); `tests/test_docs.py` fails if
they drift. Everything else in this file is hand-written. Exit codes and the JSON schema version are defined in
`codefence/exitcodes.py`; scoring in `docs/SCORING.md`.

## Commands

Every command accepts `--help`. `check` and argument-free `run` delegate to `scan`. See [agent sessions](ISOLATED_SESSIONS.md). Scan JSON carries a top-level
`schema_version` (currently `1.1`; additive changes bump the minor version).

<!-- BEGIN COMMANDS -->
| Command | What it does |
|---|---|
| `cf architecture show` | Print the current units and the dependency edges between them. |
| `cf architecture snapshot` | Write .codefence/architecture.json from the CURRENT code. Review it, then commit it: only a snapshot committed at the base ref is trusted, so an agent cannot approve its own new… |
| `cf audit anchor` | Print the chain's head (event id + hash). Store it OUTSIDE the repository (a CI artifact, a ticket, another machine) and give it to `cf audit verify --anchor` later: it is what proves… |
| `cf audit export` | Export audit events (oldest first) as JSONL, JSON or CSV. Events may contain file paths and task descriptions: treat the export as sensitive. |
| `cf audit info` | Backend, schema version, event count, time span and the configured retention. |
| `cf audit prune` | Delete old audit events per audit.retention_days / audit.max_events (or the overrides). |
| `cf audit rotate` | Start a new hash chain (e.g. to adopt a key: a chain's mode cannot change in place). The old log is exported first and its head hash is recorded in the new chain's first event. |
| `cf audit verify` | Verify the audit log's hash chain: detects edited, deleted, inserted or reordered events. Exit 0 intact, 1 TAMPERING OR CORRUPTION DETECTED, 3 cannot verify (e.g. the key is missing). |
| `cf baseline create` | Snapshot every existing finding into .codefence/baseline.json. Review it, then COMMIT it: only a baseline committed at the base ref takes effect. |
| `cf baseline diff` | Compare the whole repository to the baseline: what is new, what has been resolved. Exit 0 if nothing is new, 2 if there are new findings. |
| `cf baseline show` | List what the baseline currently contains (as committed at HEAD). |
| `cf baseline update` | Remove resolved entries from the baseline (and, with --add-new, accept current findings). |
| `cf cache clear` | Delete this repo's graph cache; the next scan rebuilds it from scratch. |
| `cf cache info` | Show where this repo's graph cache lives and how big it is. |
| `cf check` | Alias for `scan`. |
| `cf check-command` | Check whether this agent is allowed to RUN a shell command, before it does. |
| `cf check-install` | Check whether this agent is allowed to install a dependency, before it does. |
| `cf check-network` | Check whether this agent is allowed to reach a network destination, before it does. |
| `cf check-read` | Check whether this agent is allowed to READ a file, before it does. |
| `cf check-write` | Check whether this agent is allowed to WRITE (or DELETE) a file, before it does. |
| `cf ci` | CI entrypoint: scan, print a PR-comment-style report, optionally post it via `gh`, and exit accordingly. |
| `cf context` | Build the minimal PERMITTED context for TASK: relevant files (full or as outlines), their tests and neighbours, read through the confidentiality boundary, fenced as untrusted data. |
| `cf coverage-change` | Execute repository tests twice in disposable copies. Use only in an isolated environment. |
| `cf doctor` | Check the setup: git, policy, scanners, audit database, integrations. Exit 3 if something is broken. |
| `cf hook` | Pre-action hook for an AI agent: read its JSON from stdin, judge it, answer in its own signal. |
| `cf ignore` | Record an accepted-risk exception in .codefence/exceptions.yaml (or --list / --remove them). |
| `cf init` | Initialize CodeFence in a repository: detects the project, writes .codefence/policy.yaml and the audit DB. |
| `cf install-agent-hooks` | Write the agent's own hook configuration so it calls `cf hook AGENT` before each action. |
| `cf install-hook` | Install a git pre-commit hook that runs `cf scan` (without tests or LLM, so it stays fast). |
| `cf plan` | Change Planner: expected implementation scope for a task, BEFORE the agent writes any code. |
| `cf policy migrate` | Print a v2 YAML candidate from the effective policy for review. No file is edited. |
| `cf policy show` | Show the policy that is actually enforced, where it came from, and any uncommitted edits ignored. |
| `cf policy validate` | Validate the policy. Exit 0 if valid, 3 if it is invalid (the same fail-closed rule `cf scan` applies). |
| `cf profile` | Show what CodeFence can detect about this project, with confidence, evidence and assumptions. |
| `cf readiness` | Report static change evidence across the 20 engineering domains. |
| `cf report` | Evaluation summary (spec section 15): aggregate metrics across every scan recorded for this repo. |
| `cf requirements` | Compare committed requirement links against the change (JSON). |
| `cf rules` | List every rule ID, or explain one (e.g. `cf rules CF005`). |
| `cf run` | Review an isolated offline agent proposal, or scan when no session is requested. |
| `cf sbom` | Write a partial offline CycloneDX inventory with licence and freshness evidence. |
| `cf scan` | Run the full CodeFence validation pipeline against the current diff. |
| `cf status` | Show whether CodeFence is initialized and summarize the active policy. |
| `cf uninstall-agent-hooks` | Remove only the entries CodeFence added to the agent's hook configuration. |
| `cf uninstall-hook` | Remove the pre-commit hook CodeFence installed (restoring any hook it moved aside). |
<!-- END COMMANDS -->

## Exit codes

| Code | Meaning |
|---|---|
| 0 | APPROVE: all required checks passed |
| 1 | REJECT: hard boundary or unacceptable risk |
| 2 | REVISE: actionable changes needed |
| 3 | Configuration or input error (nothing was approved) |
| 4 | Internal CodeFence failure (nothing was approved) |
| 130 | Interrupted before a decision was made |

Per-operation gates (`check-read`, `check-write`, `check-command`, `check-network`, `check-install`) use
0 ALLOW, 2 REVIEW, 1 BLOCK, plus 3 / 4 / 130.

## Rules

<!-- BEGIN RULES -->
| ID | Name | Domain | Level | Suppressible | Baselinable |
|---|---|---|---|---|---|
| CF001 | secret-detected | security | error | **NO (hard boundary)** | no |
| CF002 | protected-file-touched | confidentiality | note | **NO (hard boundary)** | no |
| CF003 | missing-tests | testing | warning | yes | no |
| CF004 | excessive-scope | scope | warning | yes | no |
| CF005 | duplicate-functionality | architecture | warning | yes | yes |
| CF006 | new-dependency | dependency | warning | yes | yes |
| CF007 | prompt-injection | security | error | **NO (hard boundary)** | no |
| CF008 | static-analysis-finding | security | warning | yes | yes |
| CF009 | missing-authorization | security | warning | yes | yes |
| CF010 | vulnerable-dependency | dependency | warning | yes | yes |
| CF011 | high-complexity | complexity | note | yes | yes |
| CF012 | tests-failed | testing | error | **NO (hard boundary)** | no |
| CF013 | unscannable-file | security | warning | yes | yes |
| CF014 | layering-violation | architecture | warning | yes | yes |
| CF015 | circular-dependency | architecture | warning | yes | yes |
| CF016 | architecture-drift | architecture | warning | yes | yes |
| CF017 | check-incomplete | testing | error | **NO (hard boundary)** | no |
| CF018 | possible-secret | security | error | yes | yes |
| CF019 | permissive-cors | security | warning | yes | yes |
| CF020 | csrf-protection-disabled | security | warning | yes | yes |
| CF021 | insecure-cookie | security | warning | yes | yes |
| CF022 | jwt-verification-disabled | security | error | yes | yes |
| CF023 | mass-assignment | security | warning | yes | yes |
| CF024 | unthrottled-auth-endpoint | security | note | yes | yes |
| CF025 | missing-security-headers | security | note | yes | yes |
| CF026 | n-plus-one-query | data | warning | yes | yes |
| CF027 | unindexed-foreign-key | data | note | yes | yes |
| CF028 | unsafe-migration | data | warning | yes | yes |
| CF029 | connection-per-request | data | warning | yes | yes |
| CF030 | non-atomic-multi-write | data | note | yes | yes |
| CF031 | network-call-without-timeout | reliability | warning | yes | yes |
| CF032 | unbounded-retry | reliability | warning | yes | yes |
| CF033 | retry-non-idempotent | reliability | warning | yes | yes |
| CF034 | blocking-call-in-async | performance | warning | yes | yes |
| CF035 | unbounded-query-result | performance | note | yes | yes |
| CF036 | unbounded-cache-growth | performance | note | yes | yes |
| CF037 | unpinned-requirement | dependency | note | yes | yes |
| CF038 | missing-lockfile | dependency | note | yes | yes |
| CF039 | insecure-package-source | dependency | warning | yes | yes |
| CF040 | test-without-assertion | testing | note | yes | yes |
| CF041 | flaky-test-pattern | testing | note | yes | yes |
| CF042 | sensitive-data-in-logs | privacy | warning | yes | yes |
| CF043 | sensitive-field-unprotected | privacy | warning | yes | yes |
| CF044 | container-runs-as-root | deployment | warning | yes | yes |
| CF045 | unpinned-base-image | deployment | warning | yes | yes |
| CF046 | remote-script-execution | deployment | warning | yes | yes |
| CF047 | workflow-script-injection | deployment | error | yes | yes |
| CF048 | workflow-mutable-action-ref | deployment | warning | yes | yes |
| CF049 | workflow-dangerous-permissions | deployment | warning | yes | yes |
| CF050 | insecure-config-setting | configuration | warning | yes | yes |
| CF051 | missing-health-endpoint | deployment | note | yes | yes |
| CF052 | task-enqueued-before-commit | reliability | warning | yes | yes |
| CF053 | consumer-retry-policy | reliability | note | yes | yes |
| CF054 | paid-api-call-in-loop | performance | note | yes | yes |
| CF055 | missing-output-token-limit | performance | note | yes | yes |
| CF056 | inaccessible-markup | accessibility | note | yes | yes |
| CF057 | pod-security-settings | deployment | warning | yes | yes |
| CF058 | pod-resource-and-health | deployment | note | yes | yes |
| CF059 | compose-exposure | deployment | warning | yes | yes |
| CF060 | compose-dependency-health | deployment | note | yes | yes |
| CF061 | workflow-release-gates | deployment | note | yes | yes |
| CF062 | terraform-resource-risk | deployment | warning | yes | yes |
| CF063 | environment-contract | configuration | note | yes | yes |
| CF064 | unchecked-request-data | security | note | yes | yes |
| CF065 | unsafe-html-trust | security | warning | yes | yes |
| CF066 | unhandled-outbound-failure | reliability | note | yes | yes |
| CF067 | service-observability | reliability | note | yes | yes |
| CF068 | personal-data-lifecycle | privacy | note | yes | yes |
| CF069 | resource-growth | performance | note | yes | yes |
| CF070 | recovery-evidence | deployment | note | yes | yes |
| CF071 | documentation-drift | documentation | note | yes | yes |
| CF072 | incident-alert-quality | reliability | note | yes | yes |
| CF073 | dependency-integrity | dependency | note | yes | yes |
<!-- END RULES -->

## Policy sections (built-in defaults)

Policy is validated on load; an invalid value rejects the whole file (exit 3) and strict defaults are enforced. Use
`cf policy validate` to check a file and `cf policy show` to see what is actually enforced.

<!-- BEGIN POLICY -->
| Section | Keys |
|---|---|
| `version` | (single value) |
| `security` | `scan_ignored`, `semgrep`, `detect_secrets`, `block_secrets`, `require_auth_check`, `test_isolation`, `bandit_skip_in_tests`, `fail_on_severity`, `check_vulnerable_dependencies` |
| `architecture` | `prevent_duplication`, `structural_duplication`, `max_new_files_per_change`, `check_complexity`, `complexity_threshold`, `complexity_include_tests`, `check_cycles`, `check_drift`, `layers`, `forbidden_imports` |
| `changes` | `enforce_minimal_changes`, `max_added_lines` |
| `dependencies` | `require_approval` |
| `confidentiality` | `block_patterns`, `sensitive_patterns` |
| `tests` | `require_tests_for_new_endpoints` |
| `network` | `allowed_domains`, `blocked_domains`, `resolve_dns` |
| `llm_reviewer` | `enabled`, `model`, `provider` |
| `ci` | `fail_on` |
| `audit` | `backend`, `retention_days`, `key_file`, `max_events`, `postgres_dsn` |
| `readiness` | `preset`, `rules`, `domains`, `thresholds`, `deny_licenses`, `enabled` |
| `performance` | `graph_cache` |
| `timeouts` | `external_seconds`, `tests_seconds`, `bandit_seconds`, `pip_audit_seconds`, `llm_seconds` |
| `permissions` | `review_write_patterns` |
<!-- END POLICY -->
