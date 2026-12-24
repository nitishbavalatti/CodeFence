"""
Audit maturity (roadmap item 18): schema versioning + migrations, concurrency, retention, export.

The behavioural tests run against BOTH backends -- SQLite and a real PostgreSQL server (embedded via
the `pgserver` package; skipped if it is not installed) -- so they cannot drift apart.
"""

import json
import os
import sqlite3
import subprocess
import sys
import textwrap
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from codefence import audit as audit_mod
from codefence.audit import AuditLog, AuditSchemaError



# ------------------------------------------------------------------ backend fixtures

@pytest.fixture(scope="session")
def pg_server(tmp_path_factory):
    try:
        import pgserver
        import psycopg2  # noqa: F401
    except ImportError:
        pytest.skip("pgserver/psycopg2 not installed: live PostgreSQL tests skipped")
    server = pgserver.get_server(str(tmp_path_factory.mktemp("pgdata")), cleanup_mode="stop")
    yield server


def _new_pg_dsn(pg_server) -> str:
    import psycopg2

    base = pg_server.get_uri()
    conn = psycopg2.connect(base)
    conn.autocommit = True
    name = "db_" + uuid.uuid4().hex[:12]
    conn.cursor().execute(f"CREATE DATABASE {name}")
    conn.close()
    return base.replace("/postgres?", f"/{name}?")


@pytest.fixture(params=["sqlite", "postgres"])
def make_log(request, tmp_path, pg_server_lazy):
    """-> factory(repo_id) returning an audit log on a fresh database shared by every call in one test."""
    if request.param == "sqlite":
        db = str(tmp_path / ".codefence" / "audit.sqlite3")
        return lambda repo_id="r1": AuditLog(db_path=db)
    from codefence.audit_postgres import PostgresAuditLog

    dsn = _new_pg_dsn(pg_server_lazy())
    return lambda repo_id="r1": PostgresAuditLog(dsn=dsn, repo_id=repo_id)


@pytest.fixture()
def pg_server_lazy(request):
    def get():
        return request.getfixturevalue("pg_server")
    return get


def fill(log, n, event_type="scan_decision"):
    for i in range(n):
        log.record_event(event_type, {"i": i})


# ------------------------------------------------------------------ both backends

def test_schema_is_versioned_after_first_write(make_log):
    log = make_log()
    assert log.schema_version() in (0,)
    log.record_event("init", {"x": 1})
    assert log.schema_version() == (audit_mod.CURRENT_SCHEMA_VERSION)
    info = log.info()
    assert info["events"] == 1 and info["schema_version"] == info["current_schema_version"]


def test_events_roundtrip_in_order_with_ids(make_log):
    log = make_log()
    fill(log, 5)
    ev = list(log.iter_events())
    assert [e["detail"]["i"] for e in ev] == [0, 1, 2, 3, 4]
    assert [e["id"] for e in ev] == sorted(e["id"] for e in ev)
    assert [e["detail"]["i"] for e in log.recent_events(2)] == [4, 3]
    assert len(log.all_events()) == 5


def test_export_filters_by_type_and_time_and_batches(make_log):
    log = make_log()
    fill(log, 7, "scan_decision")
    fill(log, 3, "blocked_access")
    assert len(list(log.iter_events(event_types=["blocked_access"]))) == 3
    assert len(list(log.iter_events(event_types=["blocked_access", "scan_decision"], batch=2))) == 10
    now = datetime.now(timezone.utc)
    assert len(list(log.iter_events(since=now + timedelta(hours=1)))) == 0
    assert len(list(log.iter_events(until=now + timedelta(hours=1)))) == 10
    assert len(list(log.iter_events(since=now - timedelta(hours=1), until=now + timedelta(hours=1), batch=3))) == 10


def test_retention_by_count_keeps_newest_and_records_the_prune(make_log):
    log = make_log()
    fill(log, 10)
    assert log.prune(max_events=4, dry_run=True) == 6
    assert log.info()["events"] == 10                                   # dry run changed nothing
    assert log.prune(max_events=4) == 6
    kept = [e for e in log.iter_events() if e["event_type"] == "scan_decision"]
    assert [e["detail"]["i"] for e in kept] == [6, 7, 8, 9]
    pruned = [e for e in log.iter_events() if e["event_type"] == "audit_pruned"]
    assert len(pruned) == 1 and pruned[0]["detail"]["deleted"] == 6     # the deletion is itself audited


def test_retention_by_age_with_injected_clock(make_log):
    log = make_log()
    fill(log, 3)
    future = datetime.now(timezone.utc) + timedelta(days=40)
    assert log.prune(retention_days=30, now=future - timedelta(days=0)) == 3
    assert log.prune(retention_days=30) == 0                             # nothing is older than 30 days now
    assert log.prune() == 0                                              # no limits configured: never deletes


def test_apply_retention_is_throttled_to_once_a_day(make_log):
    log = make_log()
    fill(log, 6)
    t0 = datetime.now(timezone.utc)
    assert log.apply_retention(None, 3, now=t0) == 3
    fill(log, 5)
    assert log.apply_retention(None, 3, now=t0 + timedelta(hours=1)) == 0           # throttled
    assert log.apply_retention(None, 3, now=t0 + timedelta(days=1, minutes=1)) > 0  # a day later it runs
    assert log.apply_retention(None, None) == 0


def test_prune_of_a_missing_log_is_a_noop(tmp_path):
    assert AuditLog(db_path=str(tmp_path / "nope" / "audit.sqlite3")).prune(max_events=1) == 0
    assert list(AuditLog(db_path=str(tmp_path / "nope" / "audit.sqlite3")).iter_events()) == []


def test_details_survive_unicode_and_nested_values(make_log):
    log = make_log()
    detail = {"task": "añadir límite ✓ 日本語", "nested": {"a": [1, 2, {"b": None}]}, "path": "dir/ünï.py"}
    log.record_event("change_plan", detail)
    assert list(log.iter_events())[0]["detail"] == detail


# ------------------------------------------------------------------ postgres: repo isolation

def test_postgres_repos_sharing_a_database_are_isolated(pg_server):
    from codefence.audit_postgres import PostgresAuditLog

    dsn = _new_pg_dsn(pg_server)
    a, b = PostgresAuditLog(dsn, "repo-a"), PostgresAuditLog(dsn, "repo-b")
    fill(a, 5)
    fill(b, 5)
    assert a.prune(max_events=2) == 3
    assert len([e for e in a.iter_events() if e["event_type"] == "scan_decision"]) == 2
    assert len(list(b.iter_events())) == 5                               # b untouched by a's retention
    assert a.info()["events"] == 3 and b.info()["events"] == 5           # a: 2 kept + the prune event


# ------------------------------------------------------------------ sqlite: migrations

def _legacy_sqlite(path, rows=3):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, "
                 "event_type TEXT NOT NULL, detail TEXT NOT NULL)")
    for i in range(rows):
        conn.execute("INSERT INTO events (timestamp, event_type, detail) VALUES (?,?,?)",
                     (f"2026-01-0{i + 1}T00:00:00+00:00", "scan_decision", json.dumps({"legacy": i})))
    conn.commit()
    conn.close()


def test_legacy_unversioned_sqlite_db_is_migrated_in_place_without_losing_rows(tmp_path):
    db = str(tmp_path / ".codefence" / "audit.sqlite3")
    _legacy_sqlite(db)
    log = AuditLog(db_path=db)
    assert log.schema_version() == 0
    log.record_event("init", {})
    assert log.schema_version() == audit_mod.CURRENT_SCHEMA_VERSION
    ev = list(log.iter_events())
    assert [e["detail"].get("legacy") for e in ev[:3]] == [0, 1, 2] and ev[3]["event_type"] == "init"
    conn = sqlite3.connect(db)
    idx = {r[1] for r in conn.execute("PRAGMA index_list(events)")}
    assert {"idx_events_timestamp", "idx_events_type"} <= idx


def test_a_failing_migration_rolls_back_completely(tmp_path, monkeypatch):
    db = str(tmp_path / ".codefence" / "audit.sqlite3")
    _legacy_sqlite(db)

    def boom(conn):
        conn.execute("CREATE TABLE half_done (x)")
        raise RuntimeError("disk full, say")

    monkeypatch.setitem(audit_mod.MIGRATIONS, 2, boom)
    with pytest.raises(RuntimeError):
        AuditLog(db_path=db).record_event("init", {})
    conn = sqlite3.connect(db)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 3          # data intact
    assert not conn.execute("SELECT name FROM sqlite_master WHERE name='half_done'").fetchall()   # DDL rolled back


def test_a_newer_schema_is_refused_and_left_untouched(tmp_path):
    db = str(tmp_path / ".codefence" / "audit.sqlite3")
    AuditLog(db_path=db).record_event("init", {})
    conn = sqlite3.connect(db)
    conn.execute(f"PRAGMA user_version = {audit_mod.CURRENT_SCHEMA_VERSION + 5}")
    conn.commit()
    conn.close()
    before = open(db, "rb").read()
    log = AuditLog(db_path=db)
    for call in (lambda: log.record_event("x", {}), log.init_schema, log.recent_events, lambda: list(log.iter_events())):
        with pytest.raises(AuditSchemaError, match="newer"):
            call()
    sqlite3.connect(db).close()
    assert sqlite3.connect(db).execute("PRAGMA user_version").fetchone()[0] == audit_mod.CURRENT_SCHEMA_VERSION + 5
    assert open(db, "rb").read()[:100] == before[:100]


def test_sqlite_files_stay_owner_only_including_wal_sidecars(tmp_path):
    db = str(tmp_path / ".codefence" / "audit.sqlite3")
    log = AuditLog(db_path=db)
    fill(log, 3)
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(db + suffix):
            assert (os.stat(db + suffix).st_mode & 0o077) == 0, suffix


# ------------------------------------------------------------------ concurrency (real processes)

_WRITER = textwrap.dedent("""
    import sys
    from codefence.audit import AuditLog
    log = AuditLog(db_path=sys.argv[1])
    for i in range(int(sys.argv[3])):
        log.record_event("scan_decision", {"writer": sys.argv[2], "i": i})
""")

_PG_WRITER = textwrap.dedent("""
    import sys
    from codefence.audit_postgres import PostgresAuditLog
    log = PostgresAuditLog(dsn=sys.argv[1], repo_id="shared")
    for i in range(int(sys.argv[3])):
        log.record_event("scan_decision", {"writer": sys.argv[2], "i": i})
""")


def _run_parallel(script, target, writers, per_writer):
    procs = [subprocess.Popen([sys.executable, "-c", script, target, f"w{w}", str(per_writer)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) for w in range(writers)]
    outs = [p.communicate(timeout=180) for p in procs]
    for p, (_o, e) in zip(procs, outs):
        assert p.returncode == 0, e.decode()[-600:]


def test_sqlite_concurrent_writers_lose_nothing_even_on_a_legacy_db(tmp_path):
    """8 processes start at once against an UNMIGRATED database: all migrate/write, none fail, no event is lost."""
    db = str(tmp_path / ".codefence" / "audit.sqlite3")
    _legacy_sqlite(db, rows=2)
    _run_parallel(_WRITER, db, writers=8, per_writer=25)
    log = AuditLog(db_path=db)
    assert log.schema_version() == audit_mod.CURRENT_SCHEMA_VERSION
    ev = list(log.iter_events())
    assert len(ev) == 2 + 8 * 25
    for w in range(8):
        assert sorted(e["detail"]["i"] for e in ev if e["detail"].get("writer") == f"w{w}") == list(range(25))
    assert len({e["id"] for e in ev}) == len(ev)


def test_postgres_concurrent_writers_and_concurrent_first_time_migration(pg_server):
    from codefence.audit_postgres import PostgresAuditLog

    dsn = _new_pg_dsn(pg_server)                                      # brand new: every process races to migrate
    _run_parallel(_PG_WRITER, dsn, writers=6, per_writer=15)
    log = PostgresAuditLog(dsn, "shared")
    assert log.schema_version() == audit_mod.CURRENT_SCHEMA_VERSION
    ev = list(log.iter_events())
    assert len(ev) == 6 * 15 and len({e["id"] for e in ev}) == len(ev)


def test_postgres_legacy_unversioned_table_is_adopted_not_recreated(pg_server):
    import psycopg2

    from codefence.audit_postgres import PostgresAuditLog

    dsn = _new_pg_dsn(pg_server)
    conn = psycopg2.connect(dsn)
    cur = conn.cursor()
    cur.execute("CREATE TABLE codefence_events (id SERIAL PRIMARY KEY, timestamp TIMESTAMPTZ NOT NULL, "
                "repo_id TEXT NOT NULL, event_type TEXT NOT NULL, detail JSONB NOT NULL)")
    for i in range(3):
        cur.execute("INSERT INTO codefence_events (timestamp, repo_id, event_type, detail) VALUES (now(), 'r', 'legacy', %s)",
                    (json.dumps({"i": i}),))
    conn.commit()
    conn.close()
    log = PostgresAuditLog(dsn, "r")
    assert log.schema_version() == 0
    log.record_event("init", {})
    assert log.schema_version() == audit_mod.CURRENT_SCHEMA_VERSION
    assert [e["event_type"] for e in log.iter_events()] == ["legacy", "legacy", "legacy", "init"]


def test_postgres_newer_schema_is_refused(pg_server):
    import psycopg2

    from codefence.audit_postgres import PostgresAuditLog

    dsn = _new_pg_dsn(pg_server)
    log = PostgresAuditLog(dsn, "r")
    log.record_event("init", {})
    conn = psycopg2.connect(dsn)
    conn.cursor().execute("UPDATE codefence_schema SET version = 99")
    conn.commit()
    conn.close()
    with pytest.raises(Exception, match="newer"):
        PostgresAuditLog(dsn, "r").init_schema()
    conn = psycopg2.connect(dsn)
    cur = conn.cursor()
    cur.execute("SELECT version FROM codefence_schema")
    assert cur.fetchall() == [(99,)]
    conn.close()
