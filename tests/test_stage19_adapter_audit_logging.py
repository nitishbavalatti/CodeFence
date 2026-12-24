"""
Regression/gap-closure test: previously, AgentAdapter.evaluate() produced
NO audit trail at all when used directly as a library -- only the CLI's
own wrapper around it logged anything. A real agent integration hooking
into AgentAdapter directly (not through `cf check-read` etc) would
therefore leave zero audit trail, which contradicts the spec treating the
Audit System as a foundational guarantee. These tests prove the fix:
evaluate() itself now logs, with no CLI involved at all.
"""

from codefence.agent_adapter import AgentOperation, ClaudeCodeAdapter, GenericCLIAdapter, OperationType
from codefence.audit import AuditLog
from codefence.confidentiality import ConfidentialityBoundary
from codefence.sandbox import PermissionEngine


def test_evaluate_with_no_audit_log_still_works_unaffected(tmp_path):
    """Backward compatibility: audit_log is optional and defaults to None."""
    boundary = ConfidentialityBoundary([".env"])
    engine = PermissionEngine()
    adapter = GenericCLIAdapter(engine, boundary)  # no audit_log passed
    op = adapter.normalize({"type": "read", "target": ".env"})
    result = adapter.evaluate(op)
    assert result.allowed is False  # still works correctly, just doesn't log anywhere


def test_evaluate_logs_directly_with_no_cli_involved_at_all(tmp_path):
    """The actual gap-closure: pure library usage, zero CLI, still audited."""
    boundary = ConfidentialityBoundary([".env"])
    engine = PermissionEngine()
    audit = AuditLog(str(tmp_path / ".codefence" / "audit.sqlite3"))
    adapter = GenericCLIAdapter(engine, boundary, audit_log=audit)

    op = adapter.normalize({"type": "read", "target": ".env"})
    adapter.evaluate(op)

    events = audit.all_events()
    assert len(events) == 1
    assert events[0]["event_type"] == "operation_check"
    assert events[0]["detail"]["target"] == ".env"
    assert events[0]["detail"]["decision"] == "BLOCK"


def test_named_agent_adapter_tags_its_own_name_in_the_audit_event(tmp_path):
    boundary = ConfidentialityBoundary([])
    engine = PermissionEngine()
    audit = AuditLog(str(tmp_path / ".codefence" / "audit.sqlite3"))
    adapter = ClaudeCodeAdapter(engine, boundary, audit_log=audit)

    op = adapter.normalize({"type": "run_command", "target": "sudo rm -rf /", "agent_name": "claude-code"})
    adapter.evaluate(op)

    events = audit.all_events()
    assert events[0]["detail"]["agent"] == "claude-code"
    assert events[0]["detail"]["decision"] == "BLOCK"


def test_every_operation_type_gets_logged(tmp_path):
    boundary = ConfidentialityBoundary([".env"])
    engine = PermissionEngine()
    audit = AuditLog(str(tmp_path / ".codefence" / "audit.sqlite3"))
    adapter = GenericCLIAdapter(engine, boundary, audit_log=audit)

    ops = [
        {"type": "read", "target": "app/x.py"},
        {"type": "write", "target": "app/x.py"},
        {"type": "run_command", "target": "git status"},
        {"type": "network_request", "target": "https://example.com"},
    ]
    for raw in ops:
        adapter.evaluate(adapter.normalize(raw))

    events = audit.all_events()
    assert len(events) == 4
    logged_types = {e["detail"]["op_type"] for e in events}
    assert logged_types == {"READ", "WRITE", "RUN_COMMAND", "NETWORK_REQUEST"}


def test_broken_audit_backend_never_breaks_the_check_itself(tmp_path):
    """Audit logging must be best-effort: a failure to log must not change
    or block the actual permission decision."""

    class ExplodingAuditLog:
        def record_event(self, *a, **kw):
            raise RuntimeError("simulated audit backend failure")

    boundary = ConfidentialityBoundary([".env"])
    engine = PermissionEngine()
    adapter = GenericCLIAdapter(engine, boundary, audit_log=ExplodingAuditLog())

    op = adapter.normalize({"type": "read", "target": ".env"})
    result = adapter.evaluate(op)  # must not raise
    assert result.allowed is False  # decision is unaffected by the logging failure


def test_cli_and_direct_library_usage_produce_identically_shaped_audit_events(tmp_path):
    """The CLI no longer has its own separate logging path -- it just uses
    the same adapter.evaluate(). Confirms there's exactly one code path
    producing these events now, not two that could drift apart."""
    import subprocess
    import sys

    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "a@a.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "A"], cwd=tmp_path, check=True)
    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "init", "--path", str(tmp_path)],
        check=True, capture_output=True, text=True,
    )
    (tmp_path / ".env").write_text("SECRET=x\n")

    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-read", ".env", "--path", str(tmp_path)],
        capture_output=True, text=True,
    )

    from codefence.audit import AuditLog

    events = AuditLog(str(tmp_path / ".codefence" / "audit.sqlite3")).all_events()
    op_events = [e for e in events if e["event_type"] == "operation_check"]
    assert len(op_events) == 1
    assert set(op_events[0]["detail"].keys()) == {"agent", "op_type", "target", "decision", "reason"}
