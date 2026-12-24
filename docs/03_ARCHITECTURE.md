# 03 · Architecture

## 1. End-to-end flow (spec §4)

```
developer/agent ──► cf scan / check-* / context
                       │
        ┌──────────────┴───────────────────────────────────────────────┐
        │ 1 load policy  (committed at base ref, validated: policy_schema)│
        │ 2 git diff     (git_integration: raw patch + added_line_map)   │
        │ 3 architecture graph (repo_intel + graph_cache, content-hash)  │
        │ 4 engines  ── run_engines() in pipeline.py ───────────────────┐│
        │     change_engine   duplicates, new deps, scope               ││
        │     complexity_engine  functions the change made worse        ││
        │     architecture_guard CF014 layering · CF015 cycles · CF016 drift
        │     security_engine  bandit · secrets · missing-auth · pip-audit
        │     test_engine      repo tests (network-isolated where possible)
        │ 5 findings: stable rule IDs + fingerprints (findings.py)      ││
        │ 6 exceptions (suppression.py) → baseline (baseline.py)        ││
        │ 7 decision_engine: hard gates + weighted risk → verdict        │
        │ 8 llm_reviewer (advisory only, via llm_provider)               │
        │ 9 audit (audit.py / audit_postgres.py, hash-chained) + output  │
        └───────────────────────────────────────────────────────────────┘
agent hooks ──► cf check-read/write/command/network/install ──► Permission Engine (sandbox.py, confidentiality.py, network_control.py)
```

## 2. Components → modules (spec §7)

| Spec component | Module(s) | Notes |
|---|---|---|
| CLI / Integration Layer | `cli.py`, `agent_adapter.py`, `ci_integration.py`, `hooks.py` | one `_CodeFenceGroup` maps every outcome to an exit code |
| Requirements & Project Profiler | `project_profile.py` | detection with confidence + stated assumptions; never invents requirements |
| Engineering Constitution | `config.py`, `data/default_policy.yaml`, `policy_schema.py` | committed-at-base-ref trust; **no `version:` yet** |
| Repository Intelligence / Architecture Graph | `repo_intel.py`, `graph_cache.py` | AST-based; per-file cache keyed by content hash, stored **outside** the repo |
| Context Manager | `context_manager.py` | reads only through `ConfidentialityBoundary.safe_read`; fenced output |
| Permission Engine / Sandbox & Command Control | `sandbox.py`, `agent_adapter.py` | allow-list command model; unknown → REVIEW; `write_scope_decision` |
| Confidentiality & secrets | `confidentiality.py`, `safeio.py` | SECRET/CONFIDENTIAL/INTERNAL/PUBLIC tiers; encoding-aware decoding |
| Network Control | `network_control.py` | allow/block lists, private/loopback/metadata ranges, IP-encoding tricks |
| Change Planner | `change_planner.py` | task → symbols/files |
| Minimal Change Engine | `change_engine.py` | duplication (name-based for classes; name + body-structure for functions), new deps, scope |
| Engineering Assessment (architecture) | `architecture_guard.py`, `complexity_engine.py` | only a **subset** of the 20 spec domains is implemented (`08 §C`) |
| Security & Confidentiality Engine | `security_engine.py`, `dependencies.py` | bandit (`--ignore-nosec`), secrets, CF009, pip-audit |
| Test & Verification Engine | `test_engine.py`, `procutil.py` | timeouts kill the whole process group |
| LLM Reviewer | `llm_reviewer.py`, `llm_provider.py` | advisory; `status` ok/disabled/unconfigured/failed/timeout/malformed |
| Risk & Confidence / Decision Engine | `decision_engine.py`, `calibration.py` | gates decide; the score only ranks |
| Feedback & Revision Loop | `decision_engine.render_feedback`, `pipeline.py` | structured findings returned to the agent |
| Audit & Evidence | `audit.py`, `audit_postgres.py`, `audit_chain.py`, `audit_export.py` | versioned schema, retention, hash chain |
| Findings identity | `rules.py`, `findings.py` | `CFnnn` + 16-hex fingerprint |
| SARIF | `sarif.py` | validated against the official 2.1.0 schema in tests |
| Baseline / Suppression | `baseline.py`, `suppression.py` | separate mechanisms; see §4 |

## 3. Layering of the code itself

`cli.py` (I/O, exit codes) → `pipeline.py` (orchestration) → engines (pure analysis, no I/O policy) → `findings.py` (identity) →
`decision_engine.py`. Policy and orchestration stay independent of analyzers (spec §11): an analyzer returns a report object;
only `findings.py`/`decision_engine.py` know how reports become rules and verdicts. Do not import `cli.py` from engines.

## 4. Three mechanisms that must stay separate (spec v2.2 §4)

| Mechanism | Meaning | File | Can hide hard boundaries? |
|---|---|---|---|
| **Suppression** (exception) | "we accept this risk", with reason (+ optional expiry) | `.codefence/exceptions.yaml` / policy `exceptions:` | **No** (CF001, CF002, CF007, CF012, CF017) |
| **Findings baseline** | "this was already here when we adopted CodeFence" | `.codefence/baseline.json` | **No**; also never change-shaped rules (CF003, CF004) |
| **Architecture snapshot** | approved structural reference for drift (CF016) | `.codefence/architecture.json` | n/a |

All three are applied only when **committed at the base ref** (otherwise reported as *pending*).

## 5. Fail-open / fail-closed per subsystem (spec v2.2 §4: "define behavior per subsystem")

| Subsystem failure | Behaviour |
|---|---|
| Policy invalid / unparsable | **closed**: exit 3, REJECT, names the key |
| `git diff` / base ref problem, not a repo | **closed**: exit 3 |
| bandit missing / crash / timeout / invalid JSON | **closed**: CF013 → REVISE (never "clean") |
| A Python file bandit cannot parse | **closed**: CF013 → REVISE |
| Test suite timeout / runner abort | **closed**: CF017 → REVISE |
| Timeout budget set absurdly high / infinite (`timeouts.*` above its cap: tests 3600 s, bandit 1800 s, pip-audit 600 s, LLM 300 s) | **closed**: policy rejected, exit 3, no approval |
| `security.test_isolation: required` but unavailable | **closed**: suite not run → CF017 → REVISE |
| Test isolation unavailable, policy `auto` | **open, visibly**: tests run, reason line states there was no isolation |
| Changed file unreadable / too large / special | **closed**: CF013 → REVISE |
| Architecture snapshot unreadable | **closed**: REVISE |
| Baseline file invalid | **closed**: no findings baselined (all count) |
| Unknown / unresolvable shell construct | **closed**: REVIEW |
| Audit log unavailable | **open, visibly**: verdict stands; result says "NOT recorded" |
| Keyed audit log, key missing | **closed for the log**: append refused (visible); verify exits 3 |
| pip-audit unavailable / offline | **open, visibly**: skip reason shown (network-bound scanner) |
| LLM reviewer disabled/unconfigured/failed/timeout | **open, visibly**: advisory only; `status` says which |
| Graph cache unreadable | **open**: re-parse (performance only) |

## 6. Trust and threat model (summary; full text in `11_SECURITY.md`)

Actors: the agent, malicious repository text, a PR author in CI, a local user. Boundaries are enforced in code (path/symlink
resolution, command allow-list, network policy, committed-ref trust), **never** by prompt. Repository text is wrapped in
`<untrusted_repo_content>` fences (variants neutralised) and cannot authorise anything.

## 7. Key design decisions (why things are the way they are)

* **Findings follow added lines**, not whole files (`added_line_map`): a one-line edit must not inherit a module's legacy problems.
* **CF011** flags only functions the change made *worse*; test functions excluded by default.
* **CF001 vs CF018:** recognised credential *formats* are hard; *guessed* shapes are suppressible (test fixtures and docs are common).
* **CF007 stays reserved:** a regex detector measured 22% recall and false-positives on security tooling; defence is structural.
* **Context packs deliver CONFIDENTIAL files as outlines** (stricter than "allowed into agent context"): the proactive push is conservative.
* **CF010 runs only if `requirements.txt` changed** and keeps only the pins the change touched.
* **Exit codes:** 1 stays REJECT, 2 stays REVISE; config errors are 3.
* **Risk score never decides the verdict** (`docs/SCORING.md`); secret weight 5 so ordering matches severity.
* **Local-first persistence:** SQLite default; PostgreSQL optional and validated only on a local 16.x server.
* Chronological decision log: `ARCHITECTURE_NOTES.md`.
