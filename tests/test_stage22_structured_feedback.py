from codefence.change_engine import DuplicationFinding, MinimalChangeReport, NewDependencyFinding
from codefence.complexity_engine import ComplexityFinding
from codefence.decision_engine import make_decision
from codefence.security_engine import MissingAuthFinding, SastFinding, SecretFinding, SecurityReport, DependencyVulnFinding
from codefence.test_engine import TestCoverageFinding, TestRunReport


def _clean():
    return SecurityReport(), MinimalChangeReport(), TestRunReport(ran=True, returncode=0, passed=1, failed=0, errors=0)


def test_structured_findings_present_even_when_clean():
    security, changes, tests = _clean()
    decision = make_decision(security, changes, tests, [], [])
    assert decision.structured_findings["duplications"] == []
    assert decision.structured_findings["test_result"]["passed"] == 1


def test_duplication_finding_is_fully_structured_not_just_prose():
    """The actual gap-closure: an agent must be able to read the exact
    existing file/symbol to reuse without parsing an English sentence."""
    security, changes, tests = _clean()
    changes.duplications = [
        DuplicationFinding(
            new_symbol="DupService", new_file="app/dup_service.py",
            existing_symbol="AuthService", existing_file="app/auth_service.py", kind="class",
        )
    ]
    decision = make_decision(security, changes, tests, [], [])
    dupes = decision.structured_findings["duplications"]
    assert len(dupes) == 1
    # Original fields unchanged; each record also carries its stable rule ID
    # and fingerprint (Priority 1.2) so an agent can address it precisely.
    assert dupes[0] == {
        "new_symbol": "DupService", "new_file": "app/dup_service.py",
        "existing_symbol": "AuthService", "existing_file": "app/auth_service.py", "kind": "class",
        "basis": "name", "similarity": 0.0,   # added with structural detection; additive to the record
        "rule_id": "CF005", "fingerprint": dupes[0]["fingerprint"],
    }
    assert len(dupes[0]["fingerprint"]) == 16


def test_structural_duplication_finding_records_basis_and_similarity():
    security, changes, tests = _clean()
    changes.duplications = [
        DuplicationFinding(
            new_symbol="slugify_text", new_file="app/util.py", existing_symbol="slugify",
            existing_file="app/text.py", kind="function", basis="structure", similarity=0.97,
        )
    ]
    rec = make_decision(security, changes, tests, [], []).structured_findings["duplications"][0]
    assert (rec["basis"], rec["similarity"], rec["rule_id"]) == ("structure", 0.97, "CF005")
    assert "structurally identical" in changes.duplications[0].message()


def test_vulnerable_dependency_finding_includes_fix_versions_structured():
    security, changes, tests = _clean()
    security.vulnerable_dependencies = [
        DependencyVulnFinding(package="requests", version="2.19.0", vuln_id="PYSEC-2018-28", fix_versions=["2.20.0"])
    ]
    decision = make_decision(security, changes, tests, [], [])
    vulns = decision.structured_findings["vulnerable_dependencies"]
    assert vulns[0]["package"] == "requests"
    assert vulns[0]["fix_versions"] == ["2.20.0"]


def test_missing_auth_finding_includes_exact_location():
    security, changes, tests = _clean()
    security.missing_auth = [MissingAuthFinding(file="app/admin_routes.py", function="delete_user", lineno=2)]
    decision = make_decision(security, changes, tests, [], [])
    findings = decision.structured_findings["missing_auth"]
    assert findings[0]["file"] == "app/admin_routes.py"
    assert findings[0]["function"] == "delete_user"
    assert findings[0]["lineno"] == 2


def test_new_dependency_finding_structured():
    security, changes, tests = _clean()
    changes.new_dependencies = [NewDependencyFinding(package="somebrandnewpackage", file="app/x.py")]
    decision = make_decision(security, changes, tests, [], [])
    assert decision.structured_findings["new_dependencies"][0]["package"] == "somebrandnewpackage"


def test_complexity_finding_structured():
    security, changes, tests = _clean()
    findings = [ComplexityFinding(file="app/x.py", function="tangled", lineno=1, complexity=15, threshold=10)]
    decision = make_decision(security, changes, tests, [], [], complexity_findings=findings)
    result = decision.structured_findings["complexity_violations"]
    assert result[0]["function"] == "tangled"
    assert result[0]["complexity"] == 15


def test_test_coverage_gap_structured():
    security, changes, tests = _clean()
    coverage_findings = [TestCoverageFinding("Route/endpoint file changed but no test file was added.")]
    decision = make_decision(security, changes, tests, coverage_findings, [])
    assert decision.structured_findings["test_coverage_gaps"][0]["message"] == coverage_findings[0].message


def test_structured_findings_survive_json_round_trip():
    """The whole point: this must actually serialize cleanly for `cf scan --json`."""
    import json

    security, changes, tests = _clean()
    changes.duplications = [
        DuplicationFinding(new_symbol="A", new_file="a.py", existing_symbol="B", existing_file="b.py", kind="class")
    ]
    decision = make_decision(security, changes, tests, [], [])
    payload = json.dumps(decision.to_dict())
    parsed = json.loads(payload)
    assert parsed["structured_findings"]["duplications"][0]["existing_file"] == "b.py"


def test_secret_findings_structured_but_excerpt_still_redacted():
    """Structured doesn't mean unsafe -- the excerpt field must still be
    the already-redacted one, never the raw secret value."""
    security, changes, tests = _clean()
    security.secret_findings = [
        SecretFinding(file="app/settings.py", pattern_name="aws_access_key", lineno=1, excerpt="KEY=[REDACTED-BY-CODEFENCE]"),
        SecretFinding(file="app/settings.py", pattern_name="generic_api_key", lineno=2, excerpt="API_KEY=[REDACTED-BY-CODEFENCE]"),
    ]
    decision = make_decision(security, changes, tests, [], [])
    # a recognised credential format is CF001; a guess from a line's shape is CF018 (its own section)
    confident = decision.structured_findings["secret_findings"]
    guessed = decision.structured_findings["heuristic_secret_findings"]
    assert [f["rule_id"] for f in confident] == ["CF001"] and [f["rule_id"] for f in guessed] == ["CF018"]
    for finding in confident + guessed:
        assert "[REDACTED-BY-CODEFENCE]" in finding["excerpt"]


def test_pipeline_end_to_end_produces_structured_duplication_matching_spec_example(tmp_path):
    """Full pipeline version of the exact scenario that surfaced this gap
    live: mirrors spec section 6's worked example."""
    import subprocess
    from codefence.config import CodeFenceConfig
    from codefence.pipeline import run_validation

    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "a@a.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "A"], cwd=tmp_path, check=True)
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "auth_service.py").write_text(
        "class AuthService:\n    def logout(self, session_id):\n        return True\n"
    )
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)

    (tmp_path / "app" / "dup_service.py").write_text(
        "class DupService:\n    def logout(self, session_id):\n        return True\n"
    )

    cfg = CodeFenceConfig.load(str(tmp_path))
    result = run_validation(cfg, base_ref="HEAD", run_llm_review=False)

    assert result.decision == "REVISE"
    dupes = result.findings["structured_findings"]["duplications"]
    assert any(d["existing_file"] == "app/auth_service.py" and d["existing_symbol"] == "AuthService" for d in dupes)
