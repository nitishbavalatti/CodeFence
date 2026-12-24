"""Audit tamper-evidence, attacked from the database side. Runs on SQLite and on a real PostgreSQL server.

Each attack is performed with the access an attacker who can write the audit database would have. The tests that show what
the chain does NOT protect against are deliberate: they pin the documented limits."""

import json
import os
import sqlite3
import subprocess
import sys
import textwrap
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from codefence.audit import AuditLog
from codefence.audit_chain import GENESIS, canonical_detail, entry_hash, verify_rows

KEY = b"0123456789abcdef-secret-key"


@pytest.fixture(scope="session")
def pg_server(tmp_path_factory):
    try:
        import pgserver
        import psycopg2  # noqa: F401
    except ImportError:
        pytest.skip("pgserver/psycopg2 not installed")
    return pgserver.get_server(str(tmp_path_factory.mktemp("pgdata_integrity")), cleanup_mode="stop")


class Backend:
    """A log plus the raw-database powers an attacker would have."""

    def __init__(self, kind, tmp_path, pg_server=None):
        self.kind = kind
        if kind == "sqlite":
            self.path = str(tmp_path / ".codefence" / "audit.sqlite3")
            self.dsn = None
        else:
            import psycopg2

            base = pg_server.get_uri()
            conn = psycopg2.connect(base)
            conn.autocommit = True
            name = "db_" + uuid.uuid4().hex[:12]
            conn.cursor().execute(f"CREATE DATABASE {name}")
            conn.close()
            self.dsn = base.replace("/postgres?", f"/{name}?")

    def log(self, key=None):
        if self.kind == "sqlite":
            return AuditLog(db_path=self.path, key=key)
        from codefence.audit_postgres import PostgresAuditLog

        return PostgresAuditLog(dsn=self.dsn, repo_id="r1", key=key)

    def sql(self, statement, params=()):
        if self.kind == "sqlite":
            c = sqlite3.connect(self.path)
            rows = c.execute(statement, params).fetchall()
            c.commit()
            c.close()
            return rows
        import psycopg2

        c = psycopg2.connect(self.dsn)
        cur = c.cursor()
        stmt = statement.replace("?", "%s")
        stmt = stmt.replace("audit_meta", "codefence_meta") if "audit_meta" in stmt else stmt.replace("events", "codefence_events")
        cur.execute(stmt, params)
        rows = cur.fetchall() if cur.description else []
        c.commit()
        c.close()
        return rows

    def meta_set(self, key, value):
        if self.kind == "sqlite":
            self.sql("INSERT OR REPLACE INTO audit_meta(key, value) VALUES (?, ?)", (key, value))
        else:
            self.sql("INSERT INTO audit_meta (repo_id, key, value) VALUES ('r1', ?, ?) ON CONFLICT (repo_id, key) DO UPDATE SET value = EXCLUDED.value", (key, value))

    def rows(self):
        out = []
        for r in self.sql("SELECT id, timestamp, event_type, detail, prev_hash, hash FROM events ORDER BY id"):
            ts = r[1] if isinstance(r[1], str) else r[1].astimezone(timezone.utc).isoformat()
            out.append((r[0], ts, r[2], r[3] if isinstance(r[3], (str, dict)) else json.dumps(r[3]), r[4], r[5]))
        return out


@pytest.fixture(params=["sqlite", "postgres"])
def be(request, tmp_path):
    if request.param == "postgres":
        return Backend("postgres", tmp_path, request.getfixturevalue("pg_server"))
    return Backend("sqlite", tmp_path)


def fill(log, n=6):
    for i in range(n):
        log.record_event("scan_decision", {"i": i, "verdict": "REJECT" if i % 2 else "APPROVE"})


def recompute_unkeyed(be):
    """What an attacker who knows the algorithm (it is open source) can do: rewrite every hash."""
    prev = GENESIS
    for rid, ts, et, detail, _p, _h in be.rows():
        h = entry_hash(prev, rid, ts, et, detail, None)
        be.sql("UPDATE events SET prev_hash = ?, hash = ? WHERE id = ?", (prev, h, rid))
        prev = h


# ------------------------------------------------------------------ what IS detected

def test_an_untouched_log_verifies(be):
    log = be.log()
    fill(log)
    r = log.verify()
    assert r.ok and r.checked == 6 and r.legacy_unchained == 0 and r.head_id == 6 and r.problems == []


def test_editing_an_event_is_detected_and_located(be):
    log = be.log()
    fill(log)
    be.sql("UPDATE events SET detail = ? WHERE id = 3", (json.dumps({"i": 2, "verdict": "APPROVE", "edited": True}),))
    r = log.verify()
    assert not r.ok and any("event 3" in p and "altered" in p for p in r.problems)


def test_deleting_an_event_from_the_middle_is_detected(be):
    log = be.log()
    fill(log)
    be.sql("DELETE FROM events WHERE id = 3")
    r = log.verify()
    assert not r.ok and any("chain break at event 4" in p for p in r.problems)


def test_inserting_a_forged_event_without_a_hash_is_detected(be):
    log = be.log()
    fill(log)
    if be.kind == "sqlite":
        be.sql("INSERT INTO events (id, timestamp, event_type, detail) VALUES (99, '2026-01-01T00:00:00+00:00', 'scan_decision', '{}')")
    else:
        be.sql("INSERT INTO events (id, timestamp, repo_id, event_type, detail) VALUES (99, now(), 'r1', 'scan_decision', '{}')")
    r = log.verify()
    assert not r.ok and any("event 99 has no hash" in p for p in r.problems)


def test_swapping_two_events_is_detected(be):
    log = be.log()
    fill(log)
    a, b = be.sql("SELECT detail FROM events WHERE id = 2")[0][0], be.sql("SELECT detail FROM events WHERE id = 4")[0][0]
    be.sql("UPDATE events SET detail = ? WHERE id = 2", (b if isinstance(b, str) else json.dumps(b),))
    be.sql("UPDATE events SET detail = ? WHERE id = 4", (a if isinstance(a, str) else json.dumps(a),))
    assert not log.verify().ok


def test_deleting_the_oldest_events_outside_prune_is_detected(be):
    log = be.log()
    fill(log)
    first_prev = be.sql("SELECT prev_hash FROM events WHERE id = 3")[0][0]
    be.sql("DELETE FROM events WHERE id <= 2")
    assert not log.verify().ok                                           # the new first event does not follow the genesis
    be.meta_set("chain_floor", first_prev)                               # ... so the attacker also moves the recorded floor
    r = log.verify()
    assert not r.ok and any("start was moved" in p and "audit_pruned" in p for p in r.problems)


# ------------------------------------------------------------------ the documented limits (tested, not hidden)

def test_LIMIT_deleting_the_newest_events_is_invisible_without_an_anchor(be):
    log = be.log()
    fill(log)
    anchor = log.anchor()
    be.sql("DELETE FROM events WHERE id > 4")
    assert log.verify().ok                                               # a shorter chain is still a valid chain
    r = log.verify(anchor)
    assert not r.ok and r.anchor_checked and any("tail was deleted" in p for p in r.problems)


def test_an_anchor_also_catches_a_rewrite_of_the_anchored_history(be):
    log = be.log()
    fill(log)
    anchor = log.anchor()
    be.sql("UPDATE events SET detail = ? WHERE id = 2", (json.dumps({"i": 1, "verdict": "APPROVE"}),))
    recompute_unkeyed(be)                                                # the whole chain re-hashed consistently
    r = log.verify(anchor)
    assert not r.ok and any("different hash" in p for p in r.problems)


def test_LIMIT_unkeyed_an_attacker_who_recomputes_the_chain_is_not_detected(be):
    log = be.log()
    fill(log)
    be.sql("UPDATE events SET detail = ? WHERE id = 2", (json.dumps({"i": 1, "verdict": "APPROVE", "forged": True}),))
    recompute_unkeyed(be)
    assert log.verify().ok                                               # documented: unkeyed is evidence against careless edits only


def test_a_keyed_chain_resists_an_attacker_without_the_key(be):
    log = be.log(key=KEY)
    fill(log)
    be.sql("UPDATE events SET detail = ? WHERE id = 2", (json.dumps({"i": 1, "verdict": "APPROVE", "forged": True}),))
    recompute_unkeyed(be)                                                # the best they can do without the key
    r = be.log(key=KEY).verify()
    assert not r.ok and r.keyed


def test_a_keyed_chain_also_resists_forging_the_event_that_would_authorise_a_prefix_deletion(be):
    log = be.log(key=KEY)
    fill(log)
    last_gone = be.sql("SELECT hash FROM events WHERE id = 3")[0][0]
    be.sql("DELETE FROM events WHERE id <= 3")
    be.meta_set("chain_floor", last_gone)
    nid = be.sql("SELECT MAX(id) FROM events")[0][0] + 1
    prev = be.sql("SELECT hash FROM events WHERE id = ?", (nid - 1,))[0][0]
    detail = {"deleted": 3, "floor": last_gone}
    ts = "2026-11-16T00:00:00+00:00"
    forged = entry_hash(prev, nid, ts, "audit_pruned", detail, None)
    if be.kind == "sqlite":
        be.sql("INSERT INTO events (id, timestamp, event_type, detail, prev_hash, hash) VALUES (?, ?, 'audit_pruned', ?, ?, ?)", (nid, ts, json.dumps(detail), prev, forged))
    else:
        be.sql("INSERT INTO events (id, timestamp, repo_id, event_type, detail, prev_hash, hash) VALUES (?, ?, 'r1', 'audit_pruned', ?, ?, ?)", (nid, ts, json.dumps(detail), prev, forged))
    assert not be.log(key=KEY).verify().ok


def test_a_keyed_log_cannot_be_appended_to_or_verified_without_the_key(be):
    log = be.log(key=KEY)
    fill(log, 3)
    from codefence.audit import AuditError

    with pytest.raises(AuditError, match="secret key"):
        be.log().record_event("x", {})
    r = be.log().verify()
    assert not r.ok and "no key is available" in r.problems[0]
    assert be.log(key=b"a-different-key-entirely!").verify().ok is False


# ------------------------------------------------------------------ legitimate operations keep the chain valid

def test_pruning_keeps_the_chain_verifiable_and_leaves_an_authorising_event(be):
    log = be.log()
    fill(log, 10)
    assert log.prune(max_events=4) == 6
    r = log.verify()
    assert r.ok, r.problems
    events = list(log.iter_events())
    assert events[-1]["event_type"] == "audit_pruned" and events[-1]["detail"]["floor"] and events[-1]["detail"]["deleted"] == 6
    fill(log, 3)
    assert log.prune(max_events=5) > 0
    assert log.verify().ok
    assert log.prune(max_events=100) == 0 and log.verify().ok


def test_prune_by_age_keeps_the_chain_valid(be):
    log = be.log()
    fill(log, 5)
    assert log.prune(retention_days=30, now=datetime.now(timezone.utc) + timedelta(days=60)) == 5
    assert log.verify().ok


def test_export_carries_the_hashes_so_an_exported_log_can_be_verified_elsewhere(be):
    log = be.log(key=KEY)
    fill(log, 5)
    exported = list(log.iter_events())
    rows = ((e["id"], e["timestamp"], e["event_type"], e["detail"], e["prev_hash"], e["hash"]) for e in exported)
    assert verify_rows(rows, None, "hmac", KEY).ok
    tampered = [dict(e) for e in exported]
    tampered[2]["detail"] = {"i": 2, "verdict": "APPROVE", "x": 1}
    assert not verify_rows(((e["id"], e["timestamp"], e["event_type"], e["detail"], e["prev_hash"], e["hash"]) for e in tampered), None, "hmac", KEY).ok


_WRITER = textwrap.dedent("""
    import sys
    from codefence.audit import AuditLog
    from codefence.audit_postgres import PostgresAuditLog
    kind, target, who, n = sys.argv[1:5]
    log = AuditLog(db_path=target) if kind == "sqlite" else PostgresAuditLog(dsn=target, repo_id="r1")
    for i in range(int(n)):
        log.record_event("scan_decision", {"w": who, "i": i})
""")


def test_concurrent_writers_keep_one_unbroken_chain(be):
    target = be.path if be.kind == "sqlite" else be.dsn
    be.log().record_event("init", {})
    procs = [subprocess.Popen([sys.executable, "-c", _WRITER, be.kind, target, f"w{w}", "15"], stderr=subprocess.PIPE) for w in range(6)]
    for p in procs:
        assert p.wait(timeout=180) == 0, p.stderr.read().decode()[-400:]
    r = be.log().verify()
    assert r.ok, r.problems
    assert r.checked == 1 + 6 * 15


def test_a_log_written_before_the_chain_existed_migrates_and_is_reported_honestly(tmp_path):
    db = str(tmp_path / ".codefence" / "audit.sqlite3")
    os.makedirs(os.path.dirname(db))
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, event_type TEXT NOT NULL, detail TEXT NOT NULL)")
    for i in range(3):
        c.execute("INSERT INTO events (timestamp, event_type, detail) VALUES (?, 'old', ?)", (f"2026-01-0{i + 1}T00:00:00+00:00", json.dumps({"i": i})))
    c.execute("PRAGMA user_version = 1")
    c.commit()
    c.close()
    log = AuditLog(db_path=db)
    log.record_event("new", {"x": 1})
    log.record_event("new", {"x": 2})
    r = log.verify()
    assert r.ok and r.legacy_unchained == 3 and r.checked == 2
    c = sqlite3.connect(db)
    c.execute("UPDATE events SET hash = NULL, prev_hash = NULL WHERE id = 4")      # un-chaining a chained event is itself detected
    c.commit()
    c.close()
    assert not log.verify().ok


def test_a_key_file_inside_the_repository_is_refused(tmp_path):
    from codefence.audit_chain import load_key
    from codefence.config import CodeFenceConfig

    keyfile = tmp_path / "repo" / "audit.key"
    keyfile.parent.mkdir()
    keyfile.write_text("x" * 40)
    cfg = CodeFenceConfig(repo_root=str(tmp_path / "repo"), raw={"audit": {"key_file": str(keyfile)}})
    with pytest.raises(ValueError, match="inside the repository"):
        load_key(cfg)
    outside = tmp_path / "audit.key"
    outside.write_text("y" * 40)
    assert load_key(CodeFenceConfig(repo_root=str(tmp_path / "repo"), raw={"audit": {"key_file": str(outside)}})) == b"y" * 40
    short = tmp_path / "short.key"
    short.write_text("abc")
    with pytest.raises(ValueError, match="shorter than 16"):
        load_key(CodeFenceConfig(repo_root=str(tmp_path / "repo"), raw={"audit": {"key_file": str(short)}}))


def test_canonical_detail_is_stable_across_key_order_and_whitespace():
    assert canonical_detail({"b": 1, "a": [1, 2]}) == canonical_detail('{ "a": [1,2],   "b": 1 }')


def test_rotation_starts_a_new_chain_linked_to_the_old_head_and_can_change_the_key_mode(be):
    old = be.log()                                                         # started UNKEYED (as `cf init` does)
    fill(old, 4)
    head = old.anchor()
    exported = list(old.iter_events())
    keyed = be.log(key=KEY)
    info = keyed.rotate()
    assert info["previous_events"] == 4 and info["previous_mode"] == "sha256"
    r = keyed.verify()
    assert r.ok and r.keyed and r.checked == 1, r.problems
    first = list(keyed.iter_events())[0]
    assert first["event_type"] == "audit_rotated" and first["detail"]["previous_head_hash"] == head["hash"]
    fill(keyed, 3)
    assert keyed.verify().ok and keyed.verify().checked == 4
    # the exported OLD log still verifies on its own, offline
    assert verify_rows(((e["id"], e["timestamp"], e["event_type"], e["detail"], e["prev_hash"], e["hash"]) for e in exported), None, "sha256", None).ok
    # and the new chain cannot be appended to without the key
    from codefence.audit import AuditError

    with pytest.raises(AuditError):
        be.log().record_event("x", {})
