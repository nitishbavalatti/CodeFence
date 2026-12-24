"""
Decision/risk calibration scenarios (spec roadmap item 14).

Each scenario is a small, concrete input to the Decision Engine and the verdict and risk score it must
produce. They serve three purposes at once:

  1. documentation: `python -m codefence.calibration` prints the table that is committed as
     docs/SCORING.md (a test fails if the committed file drifts from this module);
  2. regression tests: tests/test_v1_calibration.py asserts every row;
  3. a worked answer to "why does the SAME class of finding sometimes APPROVE, sometimes REVISE, sometimes
     REJECT?" -- see the groups below (static analysis x severity x threshold; tests; scanners).

Add a scenario here, regenerate docs/SCORING.md, and the test suite keeps the documentation honest.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Any, Callable

from codefence.architecture_guard import ArchitectureReport, ArchitectureViolation
from codefence.change_engine import DuplicationFinding, MinimalChangeReport, NewDependencyFinding
from codefence.complexity_engine import ComplexityFinding
from codefence.confidentiality import SecretFinding
from codefence.decision_engine import make_decision
from codefence.safeio import UnscannedFile
from codefence.security_engine import DependencyVulnFinding, MissingAuthFinding, SastFinding, SecurityReport
from codefence.test_engine import TestCoverageFinding, TestRunReport


@dataclass
class Inputs:
    security: SecurityReport = field(default_factory=SecurityReport)
    changes: MinimalChangeReport = field(default_factory=MinimalChangeReport)
    tests: TestRunReport = field(default_factory=lambda: TestRunReport(ran=True, returncode=0, passed=10))
    coverage: list = field(default_factory=list)
    complexity: list = field(default_factory=list)
    architecture: ArchitectureReport | None = None
    fail_on_severity: str = "medium"


@dataclass(frozen=True)
class Scenario:
    group: str
    name: str
    build: Callable[[], Inputs]
    verdict: str
    risk: int
    why: str


def _sast(*sev: str) -> list[SastFinding]:
    return [SastFinding("app/x.py", 10 + i, s, f"{s} issue", "B000") for i, s in enumerate(sev)]


def _inputs(**kw: Any) -> Inputs:
    return Inputs(**kw)


def _sec(**kw: Any) -> SecurityReport:
    return SecurityReport(**kw)


SCENARIOS: list[Scenario] = [
    # --- the same finding class (static analysis) under different severities and thresholds
    Scenario("Static analysis (bandit)", "1 low finding, threshold medium",
             lambda: _inputs(security=_sec(sast_findings=_sast("low"))), "APPROVE", 1,
             "Below `security.fail_on_severity`: reported in the reasons, not blocking."),
    Scenario("Static analysis (bandit)", "1 medium finding, threshold medium",
             lambda: _inputs(security=_sec(sast_findings=_sast("medium"))), "REVISE", 2,
             "At the policy threshold: the agent must fix or the team must accept the risk."),
    Scenario("Static analysis (bandit)", "1 medium finding, threshold high",
             lambda: _inputs(security=_sec(sast_findings=_sast("medium")), fail_on_severity="high"), "APPROVE", 2,
             "The team chose to block only on high severity; the finding is still listed."),
    Scenario("Static analysis (bandit)", "1 low finding, threshold low",
             lambda: _inputs(security=_sec(sast_findings=_sast("low")), fail_on_severity="low"), "REVISE", 1,
             "A strict team: even low severity must be addressed."),
    Scenario("Static analysis (bandit)", "1 high finding, threshold high",
             lambda: _inputs(security=_sec(sast_findings=_sast("high")), fail_on_severity="high"), "REJECT", 4,
             "High severity is never merely 'revise', whatever the threshold."),
    Scenario("Static analysis (bandit)", "1 high finding, threshold low",
             lambda: _inputs(security=_sec(sast_findings=_sast("high")), fail_on_severity="low"), "REJECT", 4,
             "A stricter threshold cannot turn a REJECT into something milder."),
    # --- tests
    Scenario("Tests", "suite passes", lambda: _inputs(), "APPROVE", 0, "Nothing found."),
    Scenario("Tests", "1 test fails",
             lambda: _inputs(tests=TestRunReport(ran=True, returncode=1, passed=9, failed=1)), "REJECT", 2,
             "A change that breaks the repository's own tests is not acceptable as is."),
    Scenario("Tests", "suite timed out",
             lambda: _inputs(tests=TestRunReport(ran=True, returncode=-1, timed_out=True)), "REVISE", 2,
             "Unknown is not 'pass': the change was NOT verified (CF017)."),
    Scenario("Tests", "runner aborted (exit 4) before reporting",
             lambda: _inputs(tests=TestRunReport(ran=True, returncode=4)), "REVISE", 2,
             "Same: an unfinished check never approves (CF017)."),
    Scenario("Tests", "tests deliberately not run (--no-tests)",
             lambda: _inputs(tests=TestRunReport(ran=False, skipped_reason="not run for this analysis (--no-tests)")), "APPROVE", 0,
             "Visible in the reasons; the fast local hook chooses this, CI runs the suite."),
    Scenario("Tests", "new route without a test",
             lambda: _inputs(coverage=[TestCoverageFinding("Route /x has no test")]), "REVISE", 1,
             "Actionable, cheap to fix."),
    # --- checks that could not run
    Scenario("A check could not run", "a changed file could not be scanned",
             lambda: _inputs(security=_sec(unscanned_files=[UnscannedFile("big.bin", "too large")])), "REVISE", 1,
             "Where something would hide: never a silent skip, never an approval (CF013)."),
    Scenario("A check could not run", "architecture snapshot unreadable",
             lambda: _inputs(architecture=ArchitectureReport(problems=["snapshot is not valid JSON"])), "REVISE", 1,
             "The drift check did not run; saying nothing would look like a pass."),
    # --- the other finding classes, one each
    Scenario("Single findings", "1 probable secret",
             lambda: _inputs(security=_sec(secret_findings=[SecretFinding("a.py", "aws-key", 3, "AKIA…REDACTED")])), "REJECT", 5,
             "A hard boundary: REJECT at any score, and it cannot be suppressed or baselined."),
    Scenario("Single findings", "1 guessed credential in production code (CF018)",
             lambda: _inputs(security=_sec(secret_findings=[SecretFinding("app/db.py", "generic_password_assignment", 3, "password = [REDACTED]")])), "REJECT", 3,
             "Guessed from the line's shape, so unlike CF001 it can be suppressed with an audited reason."),
    Scenario("Single findings", "1 guessed credential in a test file (CF018)",
             lambda: _inputs(security=_sec(secret_findings=[SecretFinding("tests/test_auth.py", "generic_password_assignment", 3, "PASSWORD = [REDACTED]")])), "REVISE", 1,
             "Far more likely a throwaway fixture than a leak: fix or accept explicitly, not a hard stop."),
    Scenario("Single findings", "1 missing authorization check",
             lambda: _inputs(security=_sec(missing_auth=[MissingAuthFinding("app/r.py", "delete_user", 4)])), "REVISE", 2, "Actionable."),
    Scenario("Single findings", "1 known-vulnerable dependency",
             lambda: _inputs(security=_sec(vulnerable_dependencies=[DependencyVulnFinding("lib", "1.0", "CVE-X", ["1.1"])])),
             "REVISE", 2, "Upgrade or accept the risk."),
    Scenario("Single findings", "1 new undeclared dependency",
             lambda: _inputs(changes=MinimalChangeReport(new_dependencies=[NewDependencyFinding("leftpad", "a.py")])), "REVISE", 1,
             "Needs an explicit decision."),
    Scenario("Single findings", "1 duplicated class",
             lambda: _inputs(changes=MinimalChangeReport(duplications=[DuplicationFinding("NewAuth", "n.py", "AuthService", "a.py", "class")])),
             "REVISE", 2, "Reuse the existing code."),
    Scenario("Single findings", "1 function over the complexity threshold",
             lambda: _inputs(complexity=[ComplexityFinding("a.py", "f", 3, 14, 10)]), "REVISE", 1, "Simplify or split."),
    Scenario("Single findings", "1 layering violation",
             lambda: _inputs(architecture=ArchitectureReport(violations=[ArchitectureViolation("layering", "app/api/r.py", "app/db/m.py")])),
             "REVISE", 2, "Route the dependency through the allowed layer."),
    # --- the score is not the verdict: the SAME total, three different outcomes
    Scenario("Same score, different verdict", "five low static-analysis findings (score 5)",
             lambda: _inputs(security=_sec(sast_findings=_sast(*["low"] * 5))), "APPROVE", 5,
             "All below the threshold: noted, not blocking."),
    Scenario("Same score, different verdict", "five over-complex functions (score 5)",
             lambda: _inputs(complexity=[ComplexityFinding("a.py", f"f{i}", i, 14, 10) for i in range(5)]), "REVISE", 5,
             "Each is actionable."),
    Scenario("Same score, different verdict", "one secret (score 5)",
             lambda: _inputs(security=_sec(secret_findings=[SecretFinding("a.py", "aws-key", 3, "AKIA…REDACTED")])), "REJECT", 5,
             "A hard gate: not outweighed by anything."),
    Scenario("Same score, different verdict", "a REJECT gate beside a clean everything else",
             lambda: _inputs(tests=TestRunReport(ran=True, returncode=1, passed=999, failed=1)), "REJECT", 2,
             "999 passing tests do not buy back one failing one."),
]


def evaluate(s: Scenario) -> tuple[str, int]:
    i = s.build()
    d = make_decision(
        i.security, i.changes, i.tests, i.coverage, [], fail_on_severity=i.fail_on_severity,
        complexity_findings=i.complexity, architecture=i.architecture,
    )
    return d.verdict, d.risk.total


_TABLE_HEADER = "| Group | Scenario | Verdict | Risk | Why |\n|---|---|---|---|---|\n"


def render_markdown() -> str:
    rows = []
    for s in SCENARIOS:
        rows.append(f"| {s.group} | {s.name} | **{s.verdict}** | {s.risk} | {s.why} |")
    return _TABLE_HEADER + "\n".join(rows) + "\n"


if __name__ == "__main__":  # python -m codefence.calibration
    sys.stdout.write(render_markdown())
