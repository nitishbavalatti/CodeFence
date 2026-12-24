from codefence.change_engine import (
    DuplicationFinding, MinimalChangeReport, NewDependencyFinding, ScopeFinding,
)
from codefence.confidentiality import Classification, PathDecision
from codefence.decision_engine import make_decision, render_feedback
from codefence.security_engine import MissingAuthFinding, SastFinding, SecretFinding, SecurityReport
from codefence.test_engine import TestCoverageFinding, TestRunReport


def _clean_reports():
    security = SecurityReport()
    changes = MinimalChangeReport()
    tests = TestRunReport(ran=True, returncode=0, passed=5, failed=0, errors=0)
    return security, changes, tests


def test_approve_when_everything_clean():
    security, changes, tests = _clean_reports()
    decision = make_decision(security, changes, tests, [], [])
    assert decision.verdict == "APPROVE"
    assert decision.risk.total == 0


def test_reject_on_detected_secret():
    security, changes, tests = _clean_reports()
    security.secret_findings = [
        SecretFinding(file="app/settings.py", pattern_name="generic_api_key", lineno=3, excerpt="API_KEY=[REDACTED-BY-CODEFENCE]")
    ]
    decision = make_decision(security, changes, tests, [], [])
    assert decision.verdict == "REJECT"
    assert any("secret" in r.lower() for r in decision.reasons)
    assert decision.risk.security > 0


def test_reject_on_high_severity_sast_finding():
    security, changes, tests = _clean_reports()
    security.sast_findings = [
        SastFinding(file="app/risky.py", lineno=2, severity="high", issue="use of eval", test_id="B307")
    ]
    decision = make_decision(security, changes, tests, [], [], fail_on_severity="medium")
    assert decision.verdict == "REJECT"


def test_revise_on_medium_severity_sast_finding():
    security, changes, tests = _clean_reports()
    security.sast_findings = [
        SastFinding(file="app/risky.py", lineno=2, severity="medium", issue="weak hash", test_id="B303")
    ]
    decision = make_decision(security, changes, tests, [], [], fail_on_severity="medium")
    assert decision.verdict == "REVISE"


def test_revise_on_duplication_matches_spec_example():
    security, changes, tests = _clean_reports()
    changes.duplications = [
        DuplicationFinding(
            new_symbol="NewAuthService", new_file="app/new_auth_service.py",
            existing_symbol="AuthService", existing_file="app/auth_service.py", kind="class",
        )
    ]
    decision = make_decision(security, changes, tests, [], [])
    assert decision.verdict == "REVISE"
    assert any("AuthService" in r for r in decision.reasons)


def test_revise_on_missing_auth_check():
    security, changes, tests = _clean_reports()
    security.missing_auth = [MissingAuthFinding(file="app/admin_routes.py", function="delete_user", lineno=2)]
    decision = make_decision(security, changes, tests, [], [])
    assert decision.verdict == "REVISE"


def test_revise_on_new_dependency():
    security, changes, tests = _clean_reports()
    changes.new_dependencies = [NewDependencyFinding(package="somebrandnewpackage", file="app/x.py")]
    decision = make_decision(security, changes, tests, [], [])
    assert decision.verdict == "REVISE"


def test_reject_on_failing_tests():
    security, changes, _ = _clean_reports()
    tests = TestRunReport(ran=True, returncode=1, passed=3, failed=2, errors=0)
    decision = make_decision(security, changes, tests, [], [])
    assert decision.verdict == "REJECT"
    assert any("failed" in r.lower() for r in decision.reasons)


def test_revise_on_test_coverage_gap():
    security, changes, tests = _clean_reports()
    coverage_findings = [TestCoverageFinding("Route/endpoint file changed but no test file was added.")]
    decision = make_decision(security, changes, tests, coverage_findings, [])
    assert decision.verdict == "REVISE"


def test_blocked_context_noted_but_not_alone_a_rejection():
    security, changes, tests = _clean_reports()
    blocked = [PathDecision(path=".env", classification=Classification.SECRET, allowed=False, matched_pattern=".env")]
    decision = make_decision(security, changes, tests, [], blocked)
    assert decision.verdict == "APPROVE"
    assert any(".env" in r for r in decision.reasons)


def test_reject_takes_priority_over_revise_signals_simultaneously():
    security, changes, tests = _clean_reports()
    security.secret_findings = [SecretFinding(file="x.py", pattern_name="p", lineno=1, excerpt="x")]
    changes.duplications = [
        DuplicationFinding(new_symbol="A", new_file="a.py", existing_symbol="A2", existing_file="b.py", kind="class")
    ]
    decision = make_decision(security, changes, tests, [], [])
    assert decision.verdict == "REJECT"
    # both reasons should still surface for the feedback loop
    joined = " ".join(decision.reasons)
    assert "secret" in joined.lower()
    assert "duplicate" in joined.lower()


def test_render_feedback_includes_next_step_when_not_approved():
    security, changes, tests = _clean_reports()
    changes.duplications = [
        DuplicationFinding(new_symbol="A", new_file="a.py", existing_symbol="A2", existing_file="b.py", kind="class")
    ]
    decision = make_decision(security, changes, tests, [], [])
    text = render_feedback(decision)
    assert "REVISE" in text
    assert "resubmit" in text.lower()


def test_render_feedback_no_next_step_when_approved():
    security, changes, tests = _clean_reports()
    decision = make_decision(security, changes, tests, [], [])
    text = render_feedback(decision)
    assert "APPROVE" in text
    assert "resubmit" not in text.lower()
