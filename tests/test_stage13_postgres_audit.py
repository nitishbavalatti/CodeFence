import os
import sys
import types
from unittest.mock import MagicMock

import pytest

from codefence.audit import AuditLog, get_audit_log
from codefence.config import CodeFenceConfig


def _install_fake_psycopg2(monkeypatch):
    """Install an in-memory fake `psycopg2` module so PostgresAuditLog's SQL
    and parameter-binding logic can be exercised without a real server."""
    store: list[dict] = []

    class FakeCursor:
        def __init__(self):
            self.last_result = []

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def execute(self, sql, params=None):
            sql_lower = sql.strip().lower()
            if sql_lower.startswith("create table"):
                return
            if "pg_advisory" in sql_lower or sql_lower.startswith("update codefence_events set hash"):
                return                                           # hash-chain bookkeeping: locking and the hash write-back
            if "from codefence_meta" in sql_lower or sql_lower.startswith("select hash from codefence_events"):
                self.last_result = []                            # no chain mode / floor / previous hash recorded yet
                return
            if sql_lower.startswith("insert into codefence_meta"):
                return
            if sql_lower.startswith("insert into codefence_events"):
                timestamp, repo_id, event_type, detail, _prev_hash = params       # the chain adds prev_hash and returns the id
                store.append(
                    {"timestamp": timestamp, "repo_id": repo_id, "event_type": event_type, "detail": detail}
                )
                self.last_result = [(len(store),)]
                return
            if "to_regclass" in sql_lower:                      # schema-version probe: "the schema table exists"
                self.last_result = [(True,)]
                return
            if "from codefence_schema" in sql_lower:             # ...and it is at the current version
                from codefence.audit_postgres import CURRENT_SCHEMA_VERSION

                self.last_result = [(CURRENT_SCHEMA_VERSION,)]
                return
            if sql_lower.startswith("select"):
                repo_id, limit = params
                matching = [e for e in store if e["repo_id"] == repo_id]
                matching.sort(key=lambda e: store.index(e), reverse=True)
                self.last_result = [
                    (e["timestamp"], e["event_type"], e["detail"]) for e in matching[:limit]
                ]
                return
            raise AssertionError(f"unexpected SQL in fake cursor: {sql}")

        def fetchall(self):
            return self.last_result

    class FakeConnection:
        def cursor(self):
            return FakeCursor()

        def commit(self):
            pass

        def rollback(self):
            pass

        def close(self):
            pass

    fake_module = types.ModuleType("psycopg2")
    fake_module.connect = MagicMock(return_value=FakeConnection())
    fake_module.extras = types.ModuleType("psycopg2.extras")
    monkeypatch.setitem(sys.modules, "psycopg2", fake_module)
    monkeypatch.setitem(sys.modules, "psycopg2.extras", fake_module.extras)
    return fake_module, store


def test_get_audit_log_defaults_to_sqlite(tmp_path):
    cfg = CodeFenceConfig.load(str(tmp_path))
    backend = get_audit_log(cfg)
    assert isinstance(backend, AuditLog)
    assert backend.db_path == cfg.audit_db_path


def test_get_audit_log_raises_clearly_if_postgres_selected_without_dsn(tmp_path):
    codefence_dir = tmp_path / ".codefence"
    codefence_dir.mkdir()
    (codefence_dir / "policy.yaml").write_text("audit:\n  backend: postgres\n")
    cfg = CodeFenceConfig.load(str(tmp_path))
    with pytest.raises(ValueError, match="postgres_dsn"):
        get_audit_log(cfg)


def test_get_audit_log_returns_postgres_backend_when_configured(tmp_path, monkeypatch):
    _install_fake_psycopg2(monkeypatch)
    codefence_dir = tmp_path / ".codefence"
    codefence_dir.mkdir()
    (codefence_dir / "policy.yaml").write_text(
        "audit:\n  backend: postgres\n  postgres_dsn: 'postgresql://fake/db'\n"
    )
    cfg = CodeFenceConfig.load(str(tmp_path))
    from codefence.audit_postgres import PostgresAuditLog

    backend = get_audit_log(cfg)
    assert isinstance(backend, PostgresAuditLog)
    assert backend.dsn == "postgresql://fake/db"


def test_postgres_audit_log_records_and_reads_events_via_fake_driver(tmp_path, monkeypatch):
    _install_fake_psycopg2(monkeypatch)
    from codefence.audit_postgres import PostgresAuditLog

    log = PostgresAuditLog(dsn="postgresql://fake/db", repo_id="/repo/a")
    log.record_event("init", {"repo_root": "/repo/a"})
    log.record_event("scan_decision", {"verdict": "APPROVE"})

    events = log.recent_events(limit=10)
    assert len(events) == 2
    assert events[0]["event_type"] == "scan_decision"  # most recent first
    assert events[1]["event_type"] == "init"


def test_postgres_audit_log_scopes_events_by_repo_id(tmp_path, monkeypatch):
    _install_fake_psycopg2(monkeypatch)
    from codefence.audit_postgres import PostgresAuditLog

    log_a = PostgresAuditLog(dsn="postgresql://fake/db", repo_id="/repo/a")
    log_b = PostgresAuditLog(dsn="postgresql://fake/db", repo_id="/repo/b")

    log_a.record_event("init", {"repo": "a"})
    log_b.record_event("init", {"repo": "b"})
    log_b.record_event("scan_decision", {"verdict": "REJECT"})

    events_a = log_a.recent_events(limit=10)
    events_b = log_b.recent_events(limit=10)

    assert len(events_a) == 1
    assert len(events_b) == 2
    assert all(e["detail"].get("repo") != "a" for e in events_b if "repo" in e["detail"])


def test_postgres_audit_log_raises_clear_error_without_psycopg2_installed(monkeypatch):
    monkeypatch.setitem(sys.modules, "psycopg2", None)  # simulates ImportError on import
    from codefence.audit_postgres import PostgresAuditLog

    log = PostgresAuditLog(dsn="postgresql://fake/db", repo_id="/repo/a")
    with pytest.raises(RuntimeError, match="psycopg2"):
        log.record_event("init", {})


def test_check_postgres_connection_reports_failure_gracefully():
    """No real Postgres server is available in this environment (see
    ARCHITECTURE_NOTES.md) -- confirms the connectivity check degrades to a
    clear (False, message) rather than raising, exactly like every other
    network-dependent check in this codebase (pip-audit, the LLM reviewer)."""
    from codefence.audit_postgres import check_postgres_connection

    ok, message = check_postgres_connection("postgresql://nonexistent-host-for-codefence-tests:5432/db")
    assert ok is False
    assert message  # some error string explaining why


def test_cli_init_and_status_still_work_with_sqlite_default(tmp_path):
    import subprocess

    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "a@a.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "A"], cwd=tmp_path, check=True)

    init_proc = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "init", "--path", str(tmp_path)],
        capture_output=True, text=True,
    )
    assert init_proc.returncode == 0
    status_proc = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "status", "--path", str(tmp_path)],
        capture_output=True, text=True,
    )
    assert status_proc.returncode == 0
    assert "audit.backend" in status_proc.stdout
    assert "sqlite" in status_proc.stdout
