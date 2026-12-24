# 01 · Product Requirements (PRD)

> Source of truth: `docs/spec/CodeFence_Master_Project_Specification_v2_2.pdf` (spec v2.0 + the v2.2 roadmap appendix).
> This file is the working summary an engineer or AI agent should read **before building anything**. If this file and the
> PDF disagree, the PDF wins and this file is a bug: fix it.

## 1. What CodeFence is

**CodeFence is an AI Engineering Governance Platform**: a local-first Python CLI (`cf`) that sits *around* whatever AI coding
agent a developer already uses. It (a) **constrains what the agent can read, write, run and reach**, and (b) **judges the change
the agent produced** against project-specific engineering and security rules, returning **APPROVE / REVISE / REJECT** with
evidence, so the agent (or a human) can fix it and resubmit.

It is **not** a new coding agent, a GitHub replacement, or only a vulnerability scanner.

**Core principle (spec §0):** AI may accelerate implementation, but requirements, engineering policies, security boundaries and
acceptance standards stay under explicit human control.

## 2. The problem

AI agents write working code fast, but working ≠ well engineered. Typical failures: duplicated logic, inconsistent architecture,
unnecessary abstractions, weak authorization, committed secrets, vulnerable dependencies, missing tests, scope creep. Agent
permission prompts judge single *actions*, not whether the *result* is appropriate; scanners find defect classes but do not
govern the whole workflow. Developers need requirements-aware checks, prioritised findings and validated fixes.

## 3. Product principles (non-negotiable; spec §2)

1. **Requirements first**: evaluate purpose, users, workload, data sensitivity, risk. Never invent requirements; label assumptions.
2. **Context-aware, not checklist-driven**: do not demand Kubernetes/Redis/CDN/microservices because a checklist says so.
3. **Enforce hard boundaries technically**, never by prompting alone (secrets, files, commands, network).
4. **Preserve existing decisions and conventions.** 5. **Minimum necessary change.**
6. **Explainable decisions**: every finding has evidence, severity, impact, remediation.
7. **Human control** for high-impact changes, exceptions and risky operations.
8. **Fail safely**: a failed security/policy check must **never** silently become a pass.
9. **Local-first** for private repositories. 10. **Honest assurance**: CodeFence reduces risk; it cannot guarantee security.

## 4. Users and primary workflows

| User | Primary need |
|---|---|
| Individual developer / student | Stop messy AI-generated code; learn sound practice |
| Startup team | Keep architecture and quality consistent while moving fast |
| Platform / security team | Enforce security, confidentiality, dependency and operational policy |
| Enterprise | Central policy, auditability, CI integration, controlled agent capabilities |

Workflows: scan an existing repo · initialise a project policy with explainable defaults · use an agent while CodeFence controls
context, files, commands, network · validate a diff before merge · return structured feedback and re-validate the revision ·
run locally, in pre-commit, or in CI/PR.

## 5. Scope

### In scope for public v1 (spec v2.2 §6, "definition of done")
A new developer can **install it, initialise an existing repo, understand the generated policy, scan without excessive latency,
distinguish legacy findings from new ones, manage accepted risks, and get the same dependable results locally and in CI.**
Security controls are **enforced, not merely suggested**; findings and decisions are **explainable, machine-readable, auditable**.

The 18 roadmap items (details and status: `08_PROJECT_IMPLEMENTATION.md`):
graph caching · rule IDs/fingerprints · JSON + exit codes · baseline · suppression · SARIF · pre-commit + CI · doctor + `--explain` ·
performance/failure policy · proactive context manager · layering/coupling/drift · zero-config init · LLM provider abstraction ·
score calibration · seeded-vulnerability corpus · real-repository benchmarks · **before/after experiment** · audit maturity.

### Explicitly out of scope / deferred (spec v2.2 §5 and the delivery rule)
Tree-sitter and non-Python analysis · a full GitHub App · IDE integrations · hosted/team service and dashboard · live managed-Postgres
validation (unless the chosen deployment needs it) · **the 20-domain production-readiness engine** (spec §13 delivery rule:
"do not implement all 20 assessment domains in one release"). Keep the architecture extensible; do not build these now.

## 6. Functional requirements (what the product must do)

| ID | Requirement | Spec |
|---|---|---|
| F1 | Build an architecture graph of a Python repo, incrementally cached; cached == fresh | §3 graph caching |
| F2 | Every finding has a stable **rule ID** and a **fingerprint** stable across line shifts | §3 rule IDs |
| F3 | Machine-readable JSON (versioned) and **documented exit codes** distinguishing policy decisions from tool/config failure | §3 SARIF/JSON |
| F4 | **Baseline**: snapshot existing findings; fail only on new ones; full set still inspectable | §2 item 4 |
| F5 | **Suppression**: reason required, optional expiry, auditable; hard boundaries never suppressible | §2 item 5 |
| F6 | Valid **SARIF 2.1.0** | §2 item 6 |
| F7 | **Pre-commit hook** and **GitHub Actions** workflow, documented, reproducible | §2 item 7 |
| F8 | `cf doctor` and `--explain RULE` | §2 item 8 |
| F9 | Bounded time budgets, cancellation, graceful degradation; **never APPROVE after a failed mandatory control** | §2 item 9 |
| F10 | Context Manager: task → relevant symbols/files → minimal **permitted** context | §2 item 10 |
| F11 | Configurable layering rules, cycle detection, drift vs a **reviewed snapshot** | §2 item 11 |
| F12 | Zero-config init: detect stack, tests, auth patterns, layout; explainable, **never looser** defaults | §2 item 12 |
| F13 | Provider-neutral LLM interface proven by a fake provider | §2 item 13 |
| F14 | Documented, calibrated decision/risk formula with worked examples | §2 item 14 |
| F15 | Enforce confidentiality (SECRET/CONFIDENTIAL/INTERNAL/PUBLIC), file, command, network boundaries; resist traversal, symlinks, shell tricks | §8 |
| F16 | Treat repository text as **untrusted**; policy never comes from it; prompt-injection fixtures in the regression suite | App. A |
| F17 | Agent Adapter contract: READ / WRITE / DELETE / RUN COMMAND / NETWORK / INSTALL DEPENDENCY, with **disclosed** per-agent limits | App. B |
| F18 | Audit trail: retention/rotation, `cf audit export`, schema versioning + migrations, concurrency validated | §2 item 18 |

## 7. Non-functional requirements

* **Performance:** no excessive latency; incremental analysis; bounded execution (measured: 0.4–0.7 s median scan on real commits).
* **Reliability:** deterministic; timeouts configurable and bounded; scanner failures visible.
* **Security:** the controls in `11_SECURITY.md`; secrets never logged or sent to an LLM; honest residual-risk documentation.
* **Usability:** low false-positive rate; findings actionable; progressive disclosure (`--explain`, `doctor`).
* **Compatibility:** Python ≥ 3.10; Linux first-class; other OSes untested (do not claim them).
* **Maintainability:** policy/orchestration independent of analyzers; every behaviour change has a test.

## 8. Success metrics (spec §14)

Security: seeded defects detected, missed critical findings, secret leakage, boundary-bypass attempts. Quality: architecture
violations, duplication, complexity. Change quality: files/lines changed, unrelated edits, unnecessary dependencies. Testing:
relevant-test selection, regressions. Performance: cold/warm scan time, cache hit rate, memory. Reliability: timeout handling,
tool-error recovery. Usability: false-positive rate, actionable findings, agent revision count. **A tool that blocks everything
is not useful: measure task completion as well as risk reduction.**

## 9. The v1 release gate (spec §16 + v2.2 §6), and where we stand

See the checklist in `08_PROJECT_IMPLEMENTATION.md §E`. In one line: everything is implemented and tested **except the real
before/after experiment with a real AI agent**, which is blocked on an agent/API key. Without it there is **no evidence that
CodeFence actually improves the engineering quality of AI-generated code**; the spec's own gate requires it.

## 10. Business direction (not a commitment)

Open-source core; possible Pro (advanced policies, GitHub integration, team features) and Enterprise (private deployment, org
policy, SSO, audit) tiers. Validate demand before fixing tiers or licensing (spec App. E).
