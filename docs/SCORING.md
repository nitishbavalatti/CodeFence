# How CodeFence decides: verdicts, risk scores, and why

CodeFence returns one of three verdicts. They come from **explicit gates**, not from a score.

| Verdict | Meaning | Exit code |
|---|---|---|
| **APPROVE** | The checks that ran found nothing. Anything deliberately not run is stated in the reasons. | 0 |
| **REVISE** | Something actionable, **or something that could not be checked**. | 2 |
| **REJECT** | A hard boundary or unacceptable risk. | 1 |

(Exit code 3 means CodeFence could not evaluate the change at all, e.g. invalid policy or unknown base ref; 4 is an
internal failure; 130 is an interrupt. None of those is ever an approval. See `README.md`.)

## The gates

* **REJECT**: a probable secret in the change (CF001: a recognised credential format; or CF018: a credential guessed from a line's shape in production code, which unlike CF001 can be suppressed with an audited reason); a HIGH-severity static-analysis finding; the repository's own test suite
  fails. Secrets and failing/unfinished tests are hard boundaries: they cannot be suppressed or baselined.
* **REVISE**: a guessed credential in a test file (CF018); duplicated functionality; a new undeclared or known-vulnerable dependency; a missing authorization check;
  static analysis at or above `security.fail_on_severity`; an over-complex function; a layering violation, import cycle
  or unreviewed architectural dependency; scope warnings; new routes without tests; and **every check that failed to
  finish**: a file that could not be scanned (CF013), an unreadable architecture snapshot, a test run that timed out or
  crashed (CF017). An unfinished check is never a pass.
* **APPROVE**: none of the above.

The optional LLM review is advisory: it is shown next to the verdict and never changes it. A review that failed is
reported as failed (`status`: `failed`, `timeout`, `malformed`, `unconfigured`), never as a clean review.

## The risk score is a prioritisation aid, not the decision

The score is the sum of per-finding weights. It exists so findings can be ranked and trends followed over time. It
**never changes the verdict**: a single secret is REJECT at any score, while five low-severity notes below the policy
threshold are APPROVE at the same score (see "Same score, different verdict" below).

| Finding | Weight |
|---|---|
| Probable secret (a recognised credential format, CF001) | 5 each |
| Guessed credential (CF018): production code / test file | 3 each / 1 each |
| Static analysis | high 4, medium 2, low 1 |
| Known-vulnerable dependency | 2 each |
| Missing authorization check | 2 each |
| Duplicated functionality | 2 each |
| Layering violation / import cycle / architectural drift | 2 each |
| Failing or errored test | 2 each |
| Unfinished test run | 2 |
| Changed file not scanned / new dependency / complexity / scope warning / coverage gap / architecture check could not run | 1 each |

Weights can be tuned per project in the policy (`scoring.weights`, names and defaults in `codefence/scoring.py`):

```yaml
scoring:
  weights:
    duplication: 4      # integer 0-100; omitted names keep their default
    sast_low: 0
```

An unknown name or an out-of-range value is a policy error (exit 3), so a typo cannot silently leave a weight at its default.
Weights only re-rank findings: setting every weight to 0 or to 100 gives the same verdict (tested for every scenario below).
The defaults were tuned once: a leaked secret was 3 (below a single
high-severity finding at 4) and is now 5, so ranking by score no longer ranks a leaked credential under a lint-level
finding. Only ordering was affected, never any verdict.

## Worked examples

Generated from `codefence/calibration.py` (run `python -m codefence.calibration`) and verified by
`tests/test_v1_calibration.py`: if the engine and this table disagree, the test suite fails.

<!-- BEGIN SCENARIOS -->
| Group | Scenario | Verdict | Risk | Why |
|---|---|---|---|---|
| Static analysis (bandit) | 1 low finding, threshold medium | **APPROVE** | 1 | Below `security.fail_on_severity`: reported in the reasons, not blocking. |
| Static analysis (bandit) | 1 medium finding, threshold medium | **REVISE** | 2 | At the policy threshold: the agent must fix or the team must accept the risk. |
| Static analysis (bandit) | 1 medium finding, threshold high | **APPROVE** | 2 | The team chose to block only on high severity; the finding is still listed. |
| Static analysis (bandit) | 1 low finding, threshold low | **REVISE** | 1 | A strict team: even low severity must be addressed. |
| Static analysis (bandit) | 1 high finding, threshold high | **REJECT** | 4 | High severity is never merely 'revise', whatever the threshold. |
| Static analysis (bandit) | 1 high finding, threshold low | **REJECT** | 4 | A stricter threshold cannot turn a REJECT into something milder. |
| Tests | suite passes | **APPROVE** | 0 | Nothing found. |
| Tests | 1 test fails | **REJECT** | 2 | A change that breaks the repository's own tests is not acceptable as is. |
| Tests | suite timed out | **REVISE** | 2 | Unknown is not 'pass': the change was NOT verified (CF017). |
| Tests | runner aborted (exit 4) before reporting | **REVISE** | 2 | Same: an unfinished check never approves (CF017). |
| Tests | tests deliberately not run (--no-tests) | **APPROVE** | 0 | Visible in the reasons; the fast local hook chooses this, CI runs the suite. |
| Tests | new route without a test | **REVISE** | 1 | Actionable, cheap to fix. |
| A check could not run | a changed file could not be scanned | **REVISE** | 1 | Where something would hide: never a silent skip, never an approval (CF013). |
| A check could not run | architecture snapshot unreadable | **REVISE** | 1 | The drift check did not run; saying nothing would look like a pass. |
| Single findings | 1 probable secret | **REJECT** | 5 | A hard boundary: REJECT at any score, and it cannot be suppressed or baselined. |
| Single findings | 1 guessed credential in production code (CF018) | **REJECT** | 3 | Guessed from the line's shape, so unlike CF001 it can be suppressed with an audited reason. |
| Single findings | 1 guessed credential in a test file (CF018) | **REVISE** | 1 | Far more likely a throwaway fixture than a leak: fix or accept explicitly, not a hard stop. |
| Single findings | 1 missing authorization check | **REVISE** | 2 | Actionable. |
| Single findings | 1 known-vulnerable dependency | **REVISE** | 2 | Upgrade or accept the risk. |
| Single findings | 1 new undeclared dependency | **REVISE** | 1 | Needs an explicit decision. |
| Single findings | 1 duplicated class | **REVISE** | 2 | Reuse the existing code. |
| Single findings | 1 function over the complexity threshold | **REVISE** | 1 | Simplify or split. |
| Single findings | 1 layering violation | **REVISE** | 2 | Route the dependency through the allowed layer. |
| Same score, different verdict | five low static-analysis findings (score 5) | **APPROVE** | 5 | All below the threshold: noted, not blocking. |
| Same score, different verdict | five over-complex functions (score 5) | **REVISE** | 5 | Each is actionable. |
| Same score, different verdict | one secret (score 5) | **REJECT** | 5 | A hard gate: not outweighed by anything. |
| Same score, different verdict | a REJECT gate beside a clean everything else | **REJECT** | 2 | 999 passing tests do not buy back one failing one. |
<!-- END SCENARIOS -->

## Properties the tests enforce

* **Monotonic**: adding findings to a change can never make its verdict milder (APPROVE < REVISE < REJECT).
* **Gates are not outweighed**: a REJECT stays a REJECT whatever else is true of the change.
* **Stricter policy never helps**: lowering `security.fail_on_severity` never makes a verdict milder.
* **Failures are not passes**: a crashed or timed-out check yields REVISE or REJECT, never APPROVE.

## Limits of this calibration

These thresholds and weights are engineering judgement, validated on the seeded corpus and the real repositories
described in `docs/EVALUATION.md`: they are not derived from outcome data (for example, which findings later
caused incidents). Treat the score as a way to sort work, and the verdict as the policy's answer to "may this
proceed?". Tune `security.fail_on_severity`, `architecture.complexity_threshold` and the suppression/baseline
mechanisms to your project rather than reading meaning into small score differences.

## Readiness calibration

These examples assume a new finding, a clean baseline, no suppression, successful tools and no other findings.

| Change | Finding level | Verdict | Reason |
|---|---|---|---|
| Public CORS wildcard without credentials | CF019 note | APPROVE | The endpoint can deliberately be public. |
| Same wildcard with credentials | CF019 warning | REVISE | The credential setting raises the individual finding. |
| Disable JWT signature verification | CF022 error | REVISE | This requires correction but remains a reviewable readiness finding. |
| Add a protected secret alongside a note | CF001 hard boundary | REJECT | The independent hard gate wins. |

Readiness uses the existing six risk dimensions. A reported note alone cannot require revision.
A failed check requires revision even when no rule emitted a finding.

## Static readiness report

Run cf readiness with --json for evidence and machine-readable limits. It uses the normal base-ref,
baseline and suppression flow and disables test execution and LLM review. Missing coverage is explicit.
Relevance follows the project profile. An actual finding remains visible even when the declared
profile suggests a domain is irrelevant.

The report scores active evidence only. Each relevant finding deducts 5 (note), 15 (warning) or 30 (error)
from 100 in each of its domains, down to zero. These display weights express review priority.
They do not feed RiskScore or the verdict. No score is assigned when the report has no positive
evidence. Partial means a matching static check ran but there is insufficient evidence to score.
A missing or failed check yields not assessed. Unassessable means the scan has no rule for the domain.
A score does not estimate the probability of a defect.
