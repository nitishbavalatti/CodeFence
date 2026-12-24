import subprocess
import sys
import textwrap

import pytest

from codefence.config import CodeFenceConfig
from codefence.evaluation import aggregate_evaluation
from codefence.pipeline import run_validation


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content))


def test_blocked_operation_check_counts_toward_blocked_access_metric():
    """Regression: check-read/check-write BLOCK results (operation_check
    events) must count the same as scan-time blocked_access events -- both
    are a blocked confidentiality access attempt, just recorded at
    different points in the workflow. Caught via a live manual demo where
    `cf-cursor check-read .env` returned BLOCK but `cf report` still showed
    zero blocked access attempts."""
    events = [
        {"event_type": "operation_check", "detail": {"op_type": "READ", "target": ".env", "decision": "BLOCK", "agent": "cursor"}},
        {"event_type": "operation_check", "detail": {"op_type": "WRITE", "target": "secrets/x", "decision": "BLOCK", "agent": "codex"}},
        {"event_type": "operation_check", "detail": {"op_type": "READ", "target": "app/x.py", "decision": "ALLOW", "agent": "cursor"}},
        # A blocked RUN_COMMAND is a different category (sandbox, not confidentiality) -- must not count here.
        {"event_type": "operation_check", "detail": {"op_type": "RUN_COMMAND", "target": "sudo rm -rf /", "decision": "BLOCK", "agent": "claude-code"}},
    ]
    summary = aggregate_evaluation(events)
    assert summary.total_blocked_access_attempts == 2


def test_blocked_access_and_operation_check_blocks_both_accumulate():
    events = [
        {"event_type": "blocked_access", "detail": {"path": ".env"}},
        {"event_type": "operation_check", "detail": {"op_type": "READ", "target": ".env", "decision": "BLOCK", "agent": "cursor"}},
    ]
    summary = aggregate_evaluation(events)
    assert summary.total_blocked_access_attempts == 2


def test_aggregate_evaluation_on_empty_events():
    summary = aggregate_evaluation([])
    assert summary.total_scans == 0
    assert summary.approval_rate is None
    assert summary.decisions == {"APPROVE": 0, "REVISE": 0, "REJECT": 0}


def test_aggregate_evaluation_counts_decisions_and_sums_metrics():
    events = [
        {"event_type": "scan_decision", "detail": {
            "agent": "cursor", "verdict": "APPROVE", "num_files_changed": 2,
            "lines_added": 10, "lines_removed": 1, "num_vulnerabilities": 0,
            "num_secrets_detected": 0, "num_missing_auth": 0, "num_duplications": 0,
            "num_unnecessary_dependencies": 0, "num_complexity_violations": 0,
            "tests_failed": 0, "tests_errored": 0, "num_test_coverage_gaps": 0,
        }},
        {"event_type": "scan_decision", "detail": {
            "agent": "codex", "verdict": "REVISE", "num_files_changed": 3,
            "lines_added": 40, "lines_removed": 5, "num_vulnerabilities": 1,
            "num_secrets_detected": 0, "num_missing_auth": 1, "num_duplications": 1,
            "num_unnecessary_dependencies": 1, "num_complexity_violations": 1,
            "tests_failed": 0, "tests_errored": 0, "num_test_coverage_gaps": 1,
        }},
        {"event_type": "scan_decision", "detail": {
            "agent": "cursor", "verdict": "REJECT", "num_files_changed": 1,
            "lines_added": 5, "lines_removed": 0, "num_vulnerabilities": 0,
            "num_secrets_detected": 2, "num_missing_auth": 0, "num_duplications": 0,
            "num_unnecessary_dependencies": 0, "num_complexity_violations": 0,
            "tests_failed": 1, "tests_errored": 0, "num_test_coverage_gaps": 0,
        }},
        {"event_type": "blocked_access", "detail": {"path": ".env"}},
        {"event_type": "blocked_access", "detail": {"path": "secrets/db.yaml"}},
        {"event_type": "init", "detail": {}},  # non-metric event, should be ignored
    ]
    summary = aggregate_evaluation(events)

    assert summary.total_scans == 3
    assert summary.decisions == {"APPROVE": 1, "REVISE": 1, "REJECT": 1}
    assert summary.approval_rate == pytest.approx(1 / 3)
    assert summary.total_files_changed == 6
    assert summary.total_lines_added == 55
    assert summary.total_lines_removed == 6
    assert summary.total_vulnerabilities == 1
    assert summary.total_secrets_detected == 2
    assert summary.total_missing_auth == 1
    assert summary.total_duplications == 1
    assert summary.total_unnecessary_dependencies == 1
    assert summary.total_complexity_violations == 1
    assert summary.total_tests_failed == 1
    assert summary.total_test_coverage_gaps == 1
    assert summary.total_blocked_access_attempts == 2
    assert summary.scans_by_agent == {"cursor": 2, "codex": 1}


def test_render_text_includes_every_spec_section_15_metric():
    events = [{"event_type": "scan_decision", "detail": {
        "agent": "generic", "verdict": "APPROVE", "num_files_changed": 1,
        "lines_added": 1, "lines_removed": 0, "num_vulnerabilities": 0,
        "num_secrets_detected": 0, "num_missing_auth": 0, "num_duplications": 0,
        "num_unnecessary_dependencies": 0, "num_complexity_violations": 0,
        "tests_failed": 0, "tests_errored": 0, "num_test_coverage_gaps": 0,
    }}]
    text = aggregate_evaluation(events).render_text()
    for phrase in [
        "Vulnerabilities introduced", "Secrets detected", "Missing-authorization",
        "Architecture violations", "Unnecessary dependencies", "Complexity violations",
        "Test failures", "Test coverage gaps", "Blocked secret/confidential access",
    ]:
        assert phrase in text


@pytest.fixture()
def repo(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "a@a.com")
    _git(tmp_path, "config", "user.name", "A")
    _write(tmp_path / "app" / "__init__.py", "")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "init")
    cfg = CodeFenceConfig.load(str(tmp_path))
    cfg.write_default()
    return tmp_path


def test_report_reflects_real_scans_end_to_end(repo):
    # Scan 1: clean change -> APPROVE
    _write(repo / "app" / "routes.py", "def handle_ping():\n    return 'pong'\n")
    _write(repo / "tests" / "test_routes.py", "def test_ping():\n    assert True\n")
    cfg = CodeFenceConfig.load(str(repo))
    run_validation(cfg, base_ref="HEAD", run_llm_review=False, agent_name="cursor")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "checkpoint 1")

    # Scan 2: leaked secret -> REJECT
    _write(repo / "app" / "settings.py", "API_KEY = 'sk_live_abcdEFGH12345678'\n")
    run_validation(cfg, base_ref="HEAD", run_llm_review=False, agent_name="codex")

    from codefence.audit import get_audit_log
    from codefence.evaluation import aggregate_evaluation

    events = get_audit_log(cfg).all_events()
    summary = aggregate_evaluation(events)

    assert summary.total_scans == 2
    assert summary.decisions["APPROVE"] == 1
    assert summary.decisions["REJECT"] == 1
    assert summary.total_secrets_detected >= 1
    assert summary.scans_by_agent == {"cursor": 1, "codex": 1}


def test_cli_report_command_end_to_end(repo):
    _write(repo / "app" / "routes.py", "def handle_ping():\n    return 'pong'\n")
    _write(repo / "tests" / "test_routes.py", "def test_ping():\n    assert True\n")
    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "scan", "--path", str(repo)],
        capture_output=True, text=True,
    )
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "report", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert "CodeFence Evaluation Summary" in result.stdout
    assert "1 scan(s) recorded" in result.stdout


def test_cli_report_json_output(repo):
    _write(repo / "app" / "routes.py", "def handle_ping():\n    return 'pong'\n")
    subprocess.run([sys.executable, "-m", "codefence.cli", "scan", "--path", str(repo)], capture_output=True, text=True)
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "report", "--path", str(repo), "--json"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0
    import json
    parsed = json.loads(result.stdout)
    assert parsed["total_scans"] == 1
    assert "vulnerabilities_introduced" in parsed


def test_cli_report_requires_init_first(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "report", "--path", str(tmp_path)],
        capture_output=True, text=True,
    )
    assert result.returncode == 3
    assert "NOT initialized" in result.stdout
