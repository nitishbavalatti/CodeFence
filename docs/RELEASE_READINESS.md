# CodeFence v1 release audit

**Windows Codex CLI 0.180.0 at CodeFence commit `e610858`** passed four live checks.
The hook allowed `git status` and blocked `Get-Content .env` before execution.
It blocked `apply_patch` on `.env` and allowed `apply_patch` creating `notes.txt`.

These results cover only those four actions. The desktop app, other Codex versions, other tools
and other agents remain unverified. CodeFence cannot tell whether your hook is trusted or working.
Check `/hooks` and verify the four actions in a disposable repository with a dummy `.env`.

**Release candidate. Further validation required.** The following results supersede
earlier checkpoints. The real-agent before/after study remains open. No live model
or vendor hook effectiveness is established by local simulation.

## Current checks

Ubuntu WSL2 with CPython 3.12.16. Unit chunks passed 991 + 621 + 945 + 613 =
**3,170**. Integration passed 294 + 227 + 3 = **524**. Two tests skipped,
one Windows-only device and launcher test and one root-only repository ownership
test. GitHub CLI 2.46.0 passed all three local HTTPS tests in an isolated network
namespace. No hosted GitHub request was made. The local hook tests are included.

After adding private-repository actions read permission to the publisher, the
65 focused workflow, documentation and SARIF checks passed again. The revised
template passed actionlint. Hosted verification is pending.

At the preceding platform checkpoint native Windows with CPython 3.12.13 passed all **970** checks in the portable
selection. The three previously failing rule ID tests also passed separately.
These overlap the selection. Windows used process-local Git long path support.
Both Windows and Linux passed the selected Ruff checks, mypy, distribution build
and a clean wheel installation including policy and workflow generation.
On this revision the two new SARIF tests also passed on Windows. The dummy
environment probe stalled during graph preparation with the default cache
and completed with a temporary CODEFENCE_CACHE_DIR.
The repository workflow passed actionlint 1.7.9. Its hosted matrix and native
macOS behavior remain unverified. A Darwin mypy target check passed locally.

```sh
ruff check codefence benchmarks scripts/check_wheel.py tests/test_platform_io.py --select F,E9,B006,B008,B017,B904
mypy codefence --ignore-missing-imports
python -m build
python scripts/check_wheel.py
ls tests/test_*.py | sort > /tmp/unit_files.txt
split -n l/4 -d /tmp/unit_files.txt /tmp/unit_chunk_
ls tests/integration/test_*.py | grep -v test_v1_pr_comment_real_gh | sort > /tmp/int_files.txt
split -n l/2 -d /tmp/int_files.txt /tmp/int_chunk_
for f in /tmp/unit_chunk_0[0-3] /tmp/int_chunk_0[0-1]
do
  python -m pytest $(cat "$f") -n 4 -p no:randomly -q --timeout=200 -rs || exit 1
done
unshare -Urn python -m codefence._isolated_exec -- python -m pytest -q -rs -p no:randomly --timeout=200 tests/integration/test_v1_pr_comment_real_gh.py
```

Ruff passed the selected checks. Mypy reported no issues in 64 source files.
Use a clean directory for temporary lists. For integration coverage install
pre-commit, gh, OpenSSL and Linux Bubblewrap with functional user namespaces. Some tests
also require network access. Reproducing the same counts requires matching
tools, privileges and platform.

## Section 16 acceptance criteria

Verified applies to the tested Linux environment and the specific checks cited.
Partial means that a material part of the criterion lacks evidence.

| Criterion | Status | Evidence and limits |
|---|---|---|
| Fresh environment install | Verified | New uv venv on 3.12.16, `uv pip install -e '.[dev]' pytest-xdist`, `uv pip check`, all seven entry points with --help from outside the source tree. Local editable installation only. |
| Documented CLI behavior | Verified | tests/test_docs.py, tests/integration/test_v1_doctor_explain.py, docs/05_API.md and local init, doctor, policy validate and explain calls. All 73 rule explanations checked in both forms. |
| Enforced boundaries within a documented threat model | Partially verified | tests/integration/test_session.py, test_injection_origins.py and test_external_scanners.py. See [isolation](ISOLATED_SESSIONS.md) and [adapter limits](AGENT_MEDIATION.md). Filesystem isolation requires strict mode. Live hook evidence covers only the four Windows Codex CLI checks above. |
| Explainable constitution defaults | Verified | tests/test_constitution.py, tests/test_stage36_policy_trust.py, tests/test_profile_facts.py, docs/SCORING.md and codefence/data/default_policy.yaml. Evidence and committed defaults drive decisions. Weights are judgment calls without outcome calibration. |
| Stable IDs, fingerprints, baseline and auditable suppressions | Verified | tests/test_stage32_rule_ids.py, tests/test_stage33_suppression.py, tests/integration/test_v1_baseline.py and tests/test_v1_audit_integrity.py. Architecture baselines remain separate. |
| Machine JSON, exit codes and valid SARIF | Verified | tests/integration/test_v1_check_exit_codes.py and tests/test_stage34_sarif.py validate CLI behavior and the SARIF 2.1.0 schema. Local fixture emitted CF044 and CF045 on line 1. Hosted ingestion is separate. |
| Regression-tested core checks | Verified | Four unit and two integration chunks above, including tests/test_readiness_cases.py, tests/integration/test_v1_failsafe.py and tests/test_provider_timeout.py. Coverage remains heuristic. |
| Cached and uncached equivalence | Verified | tests/test_stage31_graph_cache.py compares cold and warm graph results, edits, stale and corrupt caches and policy changes. This verifies tested fixtures only. |
| Reproducible CI and pre-commit | Partially verified | [Repository CI](../.github/workflows/ci.yml) is separate from the starter template. The owner confirmed the earlier GitHub scan and alert display. The revised two-job template and CF008 severity display remain **owner-verified: pending**. See [GitHub setup](GITHUB_SETUP.md). |
| Published performance, false positives and limitations | Partially verified | [Evaluation](EVALUATION.md) includes timings, development denominators per rule, real commits, token counts and scripted task completion. Missing independent labels, broad precision samples and real-agent outcomes. |

## Changes to test fixtures and evidence

The mutation check replaced each CF052-CF073 check with an empty result in memory, observed all 52 positive
cases fail and verified that they passed after restoring the checks. See EVALUATION.md for corpus and repository evidence.
A real coverage.py 7.18.0 fixture measured a 25 point drop from 100% to 75% on a single changed module.

Updated gap assertions now require 5.8 and 5.16 to be assessed and retain a relevant unassessed example
in 5.1. The separate requirements report is not an automatic scan rule. Recovery was the intermediate gap
until CF070. The Bandit fixture retains its exact expected finding lists and now tests return values to avoid CF040.

Scanner availability mocks now target procutil.shutil.which after removal of an
unused import. Missing-tool assertions are unchanged. Policy version tests now
require v2 for new policies, keep legacy v1 handling and reject future v3.
A 12.9 CPU-second similarity regression triggered the existing 10 second limit. A character-count prefilter now skips impossible comparisons while preserving the original budget and threshold. Unicode and threshold ties have a separate equivalence test.
One real Gemini reviewer call succeeded on Windows with `gemini-3.8-flash` and a 90-second
budget after a 30-second timeout. The default is now 90 seconds. Anthropic review remains
unverified against the real API. Automated tests use mocked HTTP for both providers.
The before/after scan now excludes evaluator-owned acceptance tests.

## Remaining limits

* The 55 readiness checks cover selected constructs. See [rule details](PRODUCTION_READINESS_RULES.md).
  Queue defaults, Django routing, accessibility, observability, storage and recovery,
  privacy, startup validation and infrastructure checks have partial coverage.
  Supply-chain output depends on local manifests and supplied metadata. Missing
  evidence cannot establish operational safety. Semgrep uses a limited local rule
  set and detect-secrets is optional. CodeQL was not added.
* **Context selection is partial.** The inspected FastAPI holdout found 13/24
  changed Python paths. All five gains were on releases. Non-release recall
  stayed at 8/19. Future ranking work needs new evaluation commits. The isolated script returns
  a proposed Python patch. It neither applies changes nor executes the proposed tests.
  Direct external clients can bypass hooks. Audit writes can fail, including best-effort
  operation logging. See SECURITY_ASSESSMENT.md for audit chain assumptions.
* The original development corpus was used for tuning. The repeat sample had zero
  readiness hits after a CF040 refinement, which leaves precision undefined.
  Two historical held-out controls triggered findings. No held-out tuning was performed.
  CF007 remains reserved. The human second review and the real-agent paired experiment
  are pending. Simulated provider and hook results cannot establish live compatibility.
* The three original Windows errors were fixed by using binary file opens with
  regular-file checks, the active interpreter for internal pytest runs and Git-style
  graph paths. No full native Windows or macOS run, managed PostgreSQL verification,
  authenticated Anthropic call, broader live agent coverage, hosted workflow or
  independent human review is claimed. WSL2 results count as Linux only.
* License choice, package publishing, the GitHub App and hosted product features
  remain outside this work. The original local audit database is omitted from the
  distribution. The supplied demo .env remains a fixture.
