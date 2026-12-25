"""
Decision Engine + Feedback Loop + Risk Scoring.

Combines findings from every other engine into a single APPROVE / REVISE / REJECT decision with
structured, actionable reasons -- the Feedback Loop data an AI coding agent (or a human) can act on to
revise and resubmit.

THE VERDICT COMES FROM EXPLICIT GATES, NOT FROM THE SCORE.

  REJECT   a hard boundary or unacceptable risk:
             - a probable secret in the change
             - static analysis reports a HIGH-severity issue
             - the repository's test suite FAILED (failed or errored tests)
             (blocked-file access is stopped earlier, by the Permission Engine / confidentiality boundary)
  REVISE   something actionable, or something that could not be checked:
             - duplicated functionality, a new undeclared dependency, a known-vulnerable dependency
             - a missing authorization check on a sensitive operation
             - static analysis at/above `security.fail_on_severity` (below HIGH)
             - a function over the complexity threshold
             - layering violation, import cycle, or unreviewed architectural dependency (CF014-CF016)
             - a changed file or an architecture check that could not be run (CF013): never a pass
             - a test run that did not FINISH (timeout/abort, CF017): never a pass
             - scope warnings, or new routes without tests
  APPROVE  none of the above. NOTE: "APPROVE" means the checks that ran found nothing; a check that was
           deliberately not run (`--no-tests`, optional LLM review, pip-audit without network) is stated in
           the reasons, and the *unfinished or crashed* ones above are REVISE, not APPROVE.

The RiskScore is a PRIORITISATION AID: the sum of per-finding weights, shown so findings can be ranked and
trends followed. It never changes the verdict, and a low score never offsets a gate (a single secret is
REJECT at any score; five low-severity notes below the threshold are APPROVE at the same score).
Weights (see docs/SCORING.md, generated from codefence/calibration.py and checked by a test):

    secret 5 each (guessed credential 3, or 1 in a test file) | SAST high 4, medium 2, low 1 | vulnerable dependency 2 | missing auth 2 | unscanned file 1
    duplication 2 | new dependency 1 | complexity 1 | scope warning 1 | layering/cycle/drift 2 each
    architecture check could not run 1 | failing test 2 each | unfinished test run 2 | coverage gap 1

The LLM review is advisory: it is attached to the decision and never changes it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from codefence.change_engine import MinimalChangeReport
from codefence.confidentiality import PathDecision
from codefence.findings import readiness_records, records_for
from codefence.rules import RULES
from codefence.llm_reviewer import ReviewVerdict
from codefence.scoring import resolve_weights
from codefence.security_engine import SecurityReport
from codefence.test_engine import TestCoverageFinding, TestRunReport


@dataclass
class RiskScore:
    security: int = 0
    architecture: int = 0
    complexity: int = 0
    dependency: int = 0
    testing: int = 0
    scope: int = 0

    @property
    def total(self) -> int:
        return self.security + self.architecture + self.complexity + self.dependency + self.testing + self.scope

    def to_dict(self) -> dict[str, int]:
        return {
            "security": self.security, "architecture": self.architecture,
            "complexity": self.complexity, "dependency": self.dependency,
            "testing": self.testing, "scope": self.scope, "total": self.total,
        }


@dataclass
class Decision:
    verdict: str  # "APPROVE" | "REVISE" | "REJECT"
    reasons: list[str] = field(default_factory=list)
    blocked_context: list[PathDecision] = field(default_factory=list)
    risk: RiskScore = field(default_factory=RiskScore)
    llm_review: ReviewVerdict | None = None
    structured_findings: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "reasons": self.reasons,
            "blocked_context": [
                {"path": b.path, "matched_pattern": b.matched_pattern} for b in self.blocked_context
            ],
            "risk_score": self.risk.to_dict(),
            "structured_findings": self.structured_findings,
            "llm_review": (
                {
                    "ran": self.llm_review.ran,
                    "status": self.llm_review.status, "provider": self.llm_review.provider,
                    "comments": self.llm_review.comments,
                    "suggested_decision": self.llm_review.suggested_decision,
                    "skipped_reason": self.llm_review.skipped_reason,
                }
                if self.llm_review else None
            ),
        }


# The risk model keeps the spec's six dimensions (security, architecture, complexity, dependency, testing, scope).
# A production-readiness finding is counted in the nearest one by its rule category; per-domain scores live in the
# production-readiness report, not here. (The score is a prioritisation aid and never changes a verdict.)
_READINESS_DIMENSION = {"security": "security", "privacy": "security", "configuration": "security",
                        "dependency": "dependency", "testing": "testing"}


def _add_readiness_risk(risk: "RiskScore", category: str, weight: int) -> None:
    dim = _READINESS_DIMENSION.get(category, "architecture")
    setattr(risk, dim, getattr(risk, dim) + weight)


def _join_capped(messages: list[str], cap: int = 5) -> str:
    if len(messages) <= cap:
        return "; ".join(messages)
    shown = "; ".join(messages[:cap])
    return f"{shown}; ... and {len(messages) - cap} more"


def make_decision(
    security: SecurityReport,
    changes: MinimalChangeReport,
    tests: TestRunReport,
    coverage_findings: list[TestCoverageFinding],
    blocked_context: list[PathDecision],
    fail_on_severity: str = "medium",
    llm_review: ReviewVerdict | None = None,
    complexity_findings: list | None = None,
    architecture=None,
    weights: dict[str, int] | None = None,
    readiness=None,
) -> Decision:
    reasons: list[str] = []
    risk = RiskScore()
    w = resolve_weights(weights)    # prioritisation weights only: they never feed a verdict gate

    reject_triggers: list[str] = []
    revise_triggers: list[str] = []

    # --- Security ---
    if security.has_secrets:
        from codefence.repo_intel import is_test_path

        confident = [f for f in security.secret_findings if not f.is_heuristic]
        guessed = [f for f in security.secret_findings if f.is_heuristic and not is_test_path(f.file)]
        guessed_in_tests = [f for f in security.secret_findings if f.is_heuristic and is_test_path(f.file)]
        if confident:
            reject_triggers.append(
                f"{len(confident)} probable secret(s) detected in the diff — must be removed before this change can proceed."
            )
        if guessed:
            reject_triggers.append(
                f"{len(guessed)} possible hard-coded secret(s) detected in the diff (CF018: guessed from the shape of "
                f"the line) — move them to the environment, or accept a throwaway/test value with `cf ignore CF018 ... --reason`."
            )
        if guessed_in_tests:
            # A guess about a TEST file is far more likely a throwaway fixture than a leak: worth fixing or
            # accepting explicitly, but not a hard stop.
            revise_triggers.append(
                f"{len(guessed_in_tests)} possible hard-coded secret(s) in test files (CF018, heuristic) — use a "
                f"generated/env value, or accept it with `cf ignore CF018 --file <test> --reason ...`."
            )
        risk.security += (w["secret"] * len(confident) + w["guessed_secret"] * len(guessed)
                          + w["guessed_secret_in_test"] * len(guessed_in_tests))

    # A changed file we could not read is never a silent skip: it is exactly where
    # something would be hidden. Not an automatic REJECT (large assets are legitimate)
    # but never an APPROVE either.
    if getattr(security, "unscanned_files", None):
        n = len(security.unscanned_files)
        revise_triggers.append(
            f"{n} changed file(s) could not be scanned and were NOT checked for secrets or vulnerabilities: "
            + _join_capped([u.message() for u in security.unscanned_files])
        )
        risk.security += w["unscanned_file"] * n

    if security.sast_findings:
        top = security.max_severity()
        risk.security += sum(w.get(f"sast_{f.severity}", w["sast_low"]) for f in security.sast_findings)
        if security.exceeds_severity_threshold(fail_on_severity):
            if top == "high":
                reject_triggers.append(
                    f"{len(security.sast_findings)} security finding(s) from static analysis, "
                    f"highest severity: {top}."
                )
            else:
                revise_triggers.append(
                    f"{len(security.sast_findings)} security finding(s) from static analysis, "
                    f"highest severity: {top}, at/above policy threshold ({fail_on_severity})."
                )
        else:
            # Below the policy's fail_on_severity threshold -- not blocking,
            # but still worth surfacing so the risk score isn't unexplained.
            reasons.append(
                f"{len(security.sast_findings)} lower-severity static-analysis finding(s) "
                f"(highest: {top}), below the policy threshold ({fail_on_severity}) so not blocking."
            )

    if security.has_missing_auth:
        revise_triggers.append(
            f"{len(security.missing_auth)} sensitive operation(s) with no recognizable "
            f"authorization check: " + _join_capped([f.message() for f in security.missing_auth])
        )
        risk.security += w["missing_auth"] * len(security.missing_auth)

    if security.has_vulnerable_dependencies:
        revise_triggers.append(
            f"{len(security.vulnerable_dependencies)} known-vulnerable dependency/dependencies "
            f"found: " + _join_capped([d.message() for d in security.vulnerable_dependencies])
        )
        risk.dependency += w["vulnerable_dependency"] * len(security.vulnerable_dependencies)
    elif not security.pip_audit_available and security.pip_audit_skipped_reason:
        reasons.append(f"Dependency vulnerability scan skipped: {security.pip_audit_skipped_reason}")

    if blocked_context:
        reasons.append(
            f"{len(blocked_context)} file(s) were classified SECRET/CONFIDENTIAL and were "
            f"never exposed to the agent's context: " + ", ".join(b.path for b in blocked_context)
        )

    # --- Architecture / duplication ---
    if changes.has_blocking_issues:
        revise_triggers.append(
            "Duplicate functionality detected instead of reusing existing code: "
            + _join_capped([d.message() for d in changes.duplications])
        )
        risk.architecture += w["duplication"] * len(changes.duplications)

    if changes.new_dependencies:
        revise_triggers.append(
            "New third-party dependency introduced without prior approval: "
            + _join_capped([d.message() for d in changes.new_dependencies])
        )
        risk.dependency += w["new_dependency"] * len(changes.new_dependencies)

    for finding in changes.scope_findings:
        if finding.severity == "warning":
            revise_triggers.append(finding.message)
            risk.scope += w["scope_warning"]
        else:
            reasons.append(finding.message)

    # --- Complexity ---
    if complexity_findings:
        revise_triggers.append(
            f"{len(complexity_findings)} function(s) in the diff exceed the complexity "
            f"threshold: " + _join_capped([f.message() for f in complexity_findings])
        )
        risk.complexity += w["complexity"] * len(complexity_findings)

    # --- Architecture guard: layering, cycles, drift ---
    if architecture is not None:
        labels = {"layering": "layering violation(s)", "cycle": "import cycle(s)", "drift": "unreviewed architectural dependency(ies)"}
        for kind in ("layering", "cycle", "drift"):
            items = architecture.of_kind(kind)
            if items:
                revise_triggers.append(
                    f"{len(items)} {labels[kind]}: " + _join_capped([v.message() for v in items])
                )
                risk.architecture += w["architecture_violation"] * len(items)
        for problem in architecture.problems:
            revise_triggers.append(f"Architecture check did not run: {problem}")
            risk.architecture += w["architecture_check_failed"]
        for note in architecture.notes:
            reasons.append(note)

    # --- Production readiness (CF019+): warnings/errors => REVISE, notes are reported without blocking,
    #     and a check that could not run is never a pass.
    if readiness is not None:
        blocking, advisory = readiness.blocking, readiness.advisory
        if blocking:
            revise_triggers.append(
                f"{len(blocking)} production-readiness finding(s): " + _join_capped([f.message() for f in blocking])
            )
        if advisory:
            reasons.append(
                f"{len(advisory)} production-readiness note(s) (non-blocking): "
                + _join_capped([f.message() for f in advisory], cap=3)
            )
        for f in readiness.findings:
            lvl = f.effective_level if f.effective_level in ("error", "warning") else "note"
            _add_readiness_risk(risk, RULES[f.rule_id].category, w["readiness_" + lvl])
        for problem in readiness.problems:
            revise_triggers.append(f"Production-readiness check did not run: {problem}")
            risk.architecture += w["readiness_check_failed"]
        for note in readiness.notes:
            reasons.append(note)

    # --- Tests ---
    if tests.inconclusive_reason:
        # Fail safe: a run that never finished says nothing about the change. Never an APPROVE.
        revise_triggers.append(
            f"The test suite did not complete ({tests.inconclusive_reason}), so the change was NOT verified."
            + (" Raise `timeouts.tests_seconds` if the suite is legitimately slow." if tests.timed_out else "")
        )
        risk.testing += w["test_unfinished"]
    elif tests.ran and not tests.all_passed:
        reject_triggers.append(
            f"Test suite failed: {tests.failed} failed, {tests.errors} errored, {tests.passed} passed."
        )
        risk.testing += w["test_failure"] * (tests.failed + tests.errors)
    elif tests.ran and tests.no_tests_collected:
        reasons.append("No tests were found in this repository to run.")
    elif not tests.ran:
        reasons.append(f"Test suite was not run: {tests.skipped_reason or 'unknown reason'}.")

    for cf in coverage_findings:
        revise_triggers.append(cf.message)
        risk.testing += w["coverage_gap"]

    # --- Combine ---
    if reject_triggers:
        verdict = "REJECT"
        reasons = reject_triggers + revise_triggers + reasons
    elif revise_triggers:
        verdict = "REVISE"
        reasons = revise_triggers + reasons
    else:
        verdict = "APPROVE"
        reasons = ["No security, architecture, dependency, or test issues found."] + reasons

    # Structured findings: the actual Feedback Loop payload. `reasons` above
    # is pre-flattened English prose for a human to read; an agent trying to
    # act on the decision programmatically needs real fields (existing_file,
    # existing_symbol, package, fix_versions, ...), not a sentence to
    # regex-parse. Every finding type here is a flat dataclass, so
    # dataclasses.asdict() gives a clean, complete, parseable record with
    # no hand-written per-field mapping to drift out of sync.
    # Every record also carries `rule_id` and a stable `fingerprint`
    # (see findings.py) so an agent can address a specific finding.
    structured_findings = {
        "duplications": records_for("duplication", changes.duplications),
        "new_dependencies": records_for("new_dependency", changes.new_dependencies),
        "scope_findings": records_for("scope", changes.scope_findings),
        "missing_auth": records_for("missing_auth", security.missing_auth),
        "vulnerable_dependencies": records_for("vulnerable_dependency", security.vulnerable_dependencies),
        "sast_findings": records_for("sast", security.sast_findings),
        "secret_findings": records_for("secret", [f for f in security.secret_findings if not f.is_heuristic]),  # excerpt is already redacted
        "heuristic_secret_findings": records_for("heuristic_secret", [f for f in security.secret_findings if f.is_heuristic]),
        "complexity_violations": records_for("complexity", complexity_findings or []),
        "test_coverage_gaps": records_for("missing_tests", coverage_findings),
        "unscanned_files": records_for("unscannable", getattr(security, "unscanned_files", []) or []),
        "layering_violations": records_for("layering", architecture.of_kind("layering") if architecture else []),
        "dependency_cycles": records_for("cycle", architecture.of_kind("cycle") if architecture else []),
        "architecture_drift": records_for("drift", architecture.of_kind("drift") if architecture else []),
        "readiness_findings": readiness_records(readiness),
        "test_result": {
            "ran": tests.ran, "passed": tests.passed, "failed": tests.failed,
            "errored": tests.errors, "skipped_reason": tests.skipped_reason,
            "timed_out": tests.timed_out, "inconclusive_reason": tests.inconclusive_reason,
            "isolation": tests.isolation, "interpreter": tests.interpreter,
        },
    }

    return Decision(
        verdict=verdict, reasons=reasons, blocked_context=blocked_context,
        risk=risk, llm_review=llm_review, structured_findings=structured_findings,
    )


def render_feedback(decision: Decision) -> str:
    """Structured, agent-consumable feedback for the Feedback Loop: what to
    fix, in plain terms, so an AI coding agent can revise and resubmit."""
    lines = [f"CodeFence decision: {decision.verdict}"]
    if decision.reasons:
        lines.append("Reasons:")
        for r in decision.reasons:
            lines.append(f"  - {r}")
    if decision.verdict != "APPROVE":
        lines.append("")
        lines.append("Next step: address the reasons above and resubmit for another CodeFence scan.")
    return "\n".join(lines)
