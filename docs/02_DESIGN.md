# 02 · Design (CLI, reports, policy UX)

CodeFence has **no graphical UI**; its "design" is the command line, the reports it prints, and the policy file. A dashboard is a
deferred, optional future item (spec §10/§17). This file records the design rules; follow them when adding anything user-visible.

## 1. Principles

1. **Developers keep their agent; CodeFence fits around it.** No new coding environment.
2. **Say what, why, and how to fix it.** Every finding and every refusal names the rule, the evidence and the next step.
3. **Fail closed, visibly.** Anything that could not be checked is reported as *not checked* and is never an APPROVE.
4. **Conservative defaults; loosening is explicit.** Generated policy is never looser than the default; detection only adds protection
   or advice (`cf init`).
5. **Trust comes from git, not from the working tree.** Policy, exceptions, baseline and architecture snapshot are honoured only when
   **committed at the base ref**, so the party being judged cannot edit its own judge. A `--trust-working-tree*` flag is the explicit,
   local-use escape hatch.
6. **Progressive disclosure.** Short default output; `--json` for machines; `cf --explain CFxxx`, `cf doctor`, `cf profile` for depth.
7. **Honest wording.** "No findings" means *the checks that ran found nothing*; deliberately-skipped or degraded checks are listed.

## 2. Verdicts and exit codes

| Verdict | Meaning | Exit |
|---|---|---|
| APPROVE | the checks that ran found nothing; anything deliberately not run is stated | 0 |
| REJECT | hard boundary or unacceptable risk | 1 |
| REVISE | actionable findings, **or a check that could not finish** | 2 |
| (config/input error) | not initialised, invalid policy, unknown base ref, bad usage | 3 |
| (internal error) | CodeFence itself failed | 4 |
| (interrupted) | no decision was made | 130 |

Every non-zero code means "do not proceed", so `if cf scan; then …` stays fail-closed. Per-operation gates (`check-read/write/command/
network/install`) use **0 ALLOW · 2 REVIEW · 1 BLOCK**, plus 3/4/130. Click's own usage errors are remapped to 3 (they would
otherwise collide with REVISE=2). Source of truth: `codefence/exitcodes.py`. Calibration and worked examples: `docs/SCORING.md`.

## 3. Output formats

| Format | How | Notes |
|---|---|---|
| Text report | default | decision, reasons, grouped findings, risk score, baselined/suppressed sections |
| JSON | `--json` | top-level `schema_version`, `decision`, `reasons`, `error`, `findings` (see `05_API.md`); additive changes bump the minor version |
| SARIF 2.1.0 | `--sarif FILE` | stable rule IDs + `partialFingerprints`; baselined findings emitted with `baselineState: unchanged` and an explicit `suppressions` entry |
| PR comment markdown | `cf ci` | for GitHub pull requests; mirrors the verdict |
| Audit export | `cf audit export --format jsonl\|json\|csv` | includes `prev_hash`/`hash`; CSV cells neutralised against formula injection |

## 4. Messages (style)

* One finding = rule ID + name + `file:line` + message + remediation. Use the rule's catalogue text (`codefence/rules.py`).
* Redact secrets **before** they reach any message, log, JSON, SARIF or LLM prompt (`[REDACTED-BY-CODEFENCE]`).
* Never print API keys, DSN passwords or file contents of blocked paths. Blocked paths are *counted*, not named, in agent-facing output.
* Reasons that are about CodeFence's own limits ("tests ran WITHOUT isolation", "audit NOT recorded") belong in `reasons`, not in logs.

## 5. Policy file design (`.codefence/policy.yaml`)

* YAML, sectioned by concern (`security`, `architecture`, `changes`, `dependencies`, `confidentiality`, `tests`, `network`,
  `llm_reviewer`, `audit`, `ci`, `performance`, `timeouts`, `baseline`, `permissions`, `exceptions`). Generated from
  `codefence/data/default_policy.yaml` with comments explaining every default.
* **Validated at load** (`codefence/policy_schema.py`): wrong type/value → **error, exit 3, names the key** (e.g.
  `security.fail_on_severity: "hgih"`); unknown key → **visible warning** (probably a typo; ignored so a newer policy still loads).
* Booleans must be real booleans (`"false"` is an error, not truthy).
* **Known gap:** the policy has no `version:` field yet; the spec says the schema "must be versioned" (backlog P1, `08`).

## 6. Interaction design for the agent loop

1. Agent (or developer) proposes a change. 2. `cf scan` returns a verdict and **structured feedback** (`findings.structured_findings`,
`rule_findings`). 3. The agent revises. 4. `cf scan` again. `scan --json` is the machine contract; `cf context "<task>"` is the
proactive entry point (minimal permitted context, fenced as untrusted).

## 7. What a future dashboard would need (not built)

Project health, risk trends, policy compliance, remediation progress, shared baselines (spec §17). Build only after the CLI/CI
workflow is dependable and demand is validated.
