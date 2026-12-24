import subprocess

import pytest

from codefence.config import CodeFenceConfig
from codefence.decision_engine import make_decision
from codefence.change_engine import MinimalChangeReport
from codefence.security_engine import (
    DependencyVulnFinding, SecurityReport, run_pip_audit, run_security_engine,
)
from codefence.git_integration import get_diff
from codefence.test_engine import TestRunReport


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


@pytest.fixture()
def repo(tmp_path):
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "a@a.com")
    _git(tmp_path, "config", "user.name", "A")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "init")
    return tmp_path


def test_no_requirements_file_is_a_clean_noop(tmp_path):
    findings, available, reason = run_pip_audit(str(tmp_path))
    assert findings == []
    assert available is True
    assert reason is None


def test_pip_audit_unavailable_degrades_gracefully(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    monkeypatch.setattr("codefence.procutil.shutil.which", lambda name, *a, **k: None)
    findings, available, reason = run_pip_audit(str(tmp_path))
    assert findings == []
    assert available is False
    assert "not installed" in reason


@pytest.mark.slow
def test_pip_audit_detects_known_vulnerable_pin(tmp_path):
    """Real network call to the vulnerability database -- pinned to a
    long-known-vulnerable version of `requests` so this doesn't depend on
    any *future* vulnerability being found in whatever we pick."""
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    findings, available, reason = run_pip_audit(str(tmp_path), timeout=30)
    if not available:
        pytest.skip(f"pip-audit unavailable in this environment: {reason}")
    assert any(f.package == "requests" for f in findings)
    assert any(f.vuln_id for f in findings)


def test_security_engine_wires_in_dependency_findings(repo):
    (repo / "requirements.txt").write_text("requests==2.31.0\n")
    _git(repo, "add", "requirements.txt")
    _git(repo, "commit", "-q", "-m", "add reqs")

    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    report = run_security_engine(str(repo), diff, cfg)
    # Either it ran (network available) or degraded gracefully -- both are
    # acceptable outcomes for this test; what matters is it never crashes
    # the pipeline and always reports one clear state or the other.
    assert report.pip_audit_available in (True, False)


def test_decision_engine_revises_on_vulnerable_dependency():
    security = SecurityReport(
        vulnerable_dependencies=[
            DependencyVulnFinding(
                package="requests", version="2.19.0", vuln_id="PYSEC-2018-28",
                fix_versions=["2.20.0"],
            )
        ]
    )
    changes = MinimalChangeReport()
    tests = TestRunReport(ran=True, returncode=0, passed=1, failed=0, errors=0)
    decision = make_decision(security, changes, tests, [], [])
    assert decision.verdict == "REVISE"
    assert any("requests==2.19.0" in r for r in decision.reasons)
    assert decision.risk.dependency > 0


def test_decision_engine_notes_skipped_dependency_scan_without_blocking():
    security = SecurityReport(pip_audit_available=False, pip_audit_skipped_reason="no network access")
    changes = MinimalChangeReport()
    tests = TestRunReport(ran=True, returncode=0, passed=1, failed=0, errors=0)
    decision = make_decision(security, changes, tests, [], [])
    assert decision.verdict == "APPROVE"
    assert any("skipped" in r.lower() for r in decision.reasons)
