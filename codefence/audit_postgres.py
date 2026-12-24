"""
Postgres-backed Audit System.

Same interface as `codefence.audit.AuditLog` (`init_schema`, `record_event`,
`recent_events`, `all_events`, `iter_events`, `prune`, `info`, `schema_version`), backed by Postgres instead of a local
SQLite file -- for the hosted/team version (spec section 12.7), where
multiple developers' scans need to land in one shared, centrally-queryable
audit trail rather than N separate per-repo SQLite files.

Requires `psycopg2` (or `psycopg2-binary`), which is NOT a hard dependency
of the `codefence` package -- most users running the local MVP never need
it. Import it lazily so `pip install codefence` stays lightweight and the
SQLite path (the default) never touches this module at all.

Validation: the SQL and parameter binding are unit-tested against a fake driver
(`tests/test_stage13_postgres_audit.py`) AND against a real PostgreSQL 16 server
(`tests/test_v1_postgres_live.py`, which starts an embedded server via the `pgserver` package and is
skipped when it is not installed). Live validation covered: schema creation, migration of a legacy
(unversioned) table, concurrent writers and concurrent migrators, retention, export, repo_id
isolation. It was NOT validated against a managed/cloud Postgres, connection poolers (PgBouncer in
transaction mode), or non-default `search_path` setups: run `cf doctor` against your own database.

Schema versioning mirrors the SQLite backend: a `codefence_schema` table holds the version;
migrations run in one transaction under a Postgres advisory lock (two processes migrating at once
serialise); a schema NEWER than this CodeFence is refused rather than modified.
"""

from __future__ import annotations

import json
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

_ADVISORY_LOCK_KEY = 0x43464D49        # arbitrary constant: "CFMI"(gration)
_SCHEMA_TABLE_SQL = (
    "CREATE TABLE IF NOT EXISTS codefence_schema "
    "(id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL)"
)
_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS codefence_events (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    repo_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    detail JSONB NOT NULL
)
"""
# version N-1 -> N
_PG_MIGRATIONS: dict[int, list[str]] = {
    1: [_CREATE_TABLE_SQL],
    2: [
        "CREATE INDEX IF NOT EXISTS idx_cf_events_repo_id ON codefence_events (repo_id, id)",
        "CREATE INDEX IF NOT EXISTS idx_cf_events_repo_ts ON codefence_events (repo_id, timestamp)",
        "CREATE TABLE IF NOT EXISTS codefence_meta (repo_id TEXT NOT NULL, key TEXT NOT NULL, "
        "value TEXT NOT NULL, PRIMARY KEY (repo_id, key))",
    ],
    3: [   # tamper-evidence hash chain (audit_chain.py); events written before this keep NULL hashes
        "ALTER TABLE codefence_events ADD COLUMN IF NOT EXISTS prev_hash TEXT",
        "ALTER TABLE codefence_events ADD COLUMN IF NOT EXISTS hash TEXT",
    ],
}
CURRENT_SCHEMA_VERSION = max(_PG_MIGRATIONS)


def _get_psycopg2():
    try:
        import psycopg2  # noqa: F401
        import psycopg2.extras  # noqa: F401
        return psycopg2
    except ImportError as exc:  # pragma: no cover - exercised via tests that mock this out
        raise RuntimeError(
            "PostgresAuditLog requires psycopg2. Install it with "
            "`pip install psycopg2-binary` to use audit.backend: postgres."
        ) from exc


def _iso(value: Any) -> str:
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


@dataclass
class PostgresAuditLog:
    dsn: str
    repo_id: str  # distinguishes rows from different repos sharing one DB
    key: bytes | None = None   # HMAC key for the hash chain (audit_chain.load_key); None = unkeyed SHA-256

    @contextmanager
    def _conn(self) -> Iterator[Any]:
        psycopg2 = _get_psycopg2()
        conn = psycopg2.connect(self.dsn)
        try:
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    # ---- schema
    @staticmethod
    def _stored_version(cur: Any) -> int:
        """0 = no schema table / nothing created yet."""
        cur.execute("SELECT to_regclass('codefence_schema') IS NOT NULL")
        if not cur.fetchall()[0][0]:
            return 0
        cur.execute("SELECT version FROM codefence_schema WHERE id = 1")
        rows = cur.fetchall()
        return int(rows[0][0]) if rows else 0

    def schema_version(self) -> int:
        with self._conn() as conn:
            with conn.cursor() as cur:
                return self._stored_version(cur)

    def init_schema(self) -> None:
        from codefence.audit import AuditSchemaError

        with self._conn() as conn:
            with conn.cursor() as cur:
                if self._stored_version(cur) == CURRENT_SCHEMA_VERSION:
                    return
                cur.execute("SELECT pg_advisory_xact_lock(%s)", (_ADVISORY_LOCK_KEY,))   # serialise migrators
                cur.execute(_SCHEMA_TABLE_SQL)
                cur.execute("SELECT version FROM codefence_schema WHERE id = 1")
                rows = cur.fetchall()                       # re-read: we may have waited for another migrator
                if rows:
                    ver = int(rows[0][0])
                else:
                    # No version row: either brand new, or a table created before versioning existed.
                    cur.execute("SELECT to_regclass('codefence_events') IS NOT NULL")
                    ver = 1 if cur.fetchall()[0][0] else 0
                    cur.execute("INSERT INTO codefence_schema (id, version) VALUES (1, %s)", (ver,))
                if ver > CURRENT_SCHEMA_VERSION:
                    raise AuditSchemaError(
                        f"the audit database has schema version {ver}, newer than this CodeFence understands "
                        f"({CURRENT_SCHEMA_VERSION}). Upgrade CodeFence; the database was not modified."
                    )
                while ver < CURRENT_SCHEMA_VERSION:
                    ver += 1
                    for statement in _PG_MIGRATIONS[ver]:
                        cur.execute(statement)
                    cur.execute("UPDATE codefence_schema SET version = %s WHERE id = 1", (ver,))

    # ---- writing
    def _meta(self, cur: Any, key: str) -> str | None:
        cur.execute("SELECT value FROM codefence_meta WHERE repo_id = %s AND key = %s", (self.repo_id, key))
        rows = cur.fetchall()
        return rows[0][0] if rows else None

    def _append(self, cur: Any, event_type: str, detail: dict[str, Any]) -> None:
        """One chained insert inside the caller's transaction. The per-repo advisory lock serialises concurrent writers so
        every event commits to the previous one."""
        from codefence.audit import AuditError
        from codefence.audit_chain import GENESIS, entry_hash

        cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (self.repo_id,))
        mode = self._meta(cur, "chain_mode")
        if mode == "hmac" and not self.key:
            raise AuditError("this audit log is chained with a secret key but none is available (CODEFENCE_AUDIT_KEY / "
                             "audit.key_file); refusing to append an event that would break the chain")
        use_key = self.key if mode in (None, "hmac") else None
        cur.execute("SELECT hash FROM codefence_events WHERE repo_id = %s AND hash IS NOT NULL ORDER BY id DESC LIMIT 1", (self.repo_id,))
        last = cur.fetchall()
        prev = last[0][0] if last else (self._meta(cur, "chain_floor") or GENESIS)
        now = datetime.now(timezone.utc)
        text = json.dumps(detail, default=str)
        cur.execute(
            "INSERT INTO codefence_events (timestamp, repo_id, event_type, detail, prev_hash) VALUES (%s, %s, %s, %s, %s) RETURNING id",
            (now, self.repo_id, event_type, text, prev),
        )
        event_id = cur.fetchall()[0][0]
        cur.execute("UPDATE codefence_events SET hash = %s WHERE id = %s",
                    (entry_hash(prev, event_id, now.isoformat(), event_type, text, use_key), event_id))
        if mode is None:
            cur.execute("INSERT INTO codefence_meta (repo_id, key, value) VALUES (%s, 'chain_mode', %s) "
                        "ON CONFLICT (repo_id, key) DO NOTHING", (self.repo_id, "hmac" if use_key else "sha256"))

    def record_event(self, event_type: str, detail: dict[str, Any]) -> None:
        self.init_schema()
        with self._conn() as conn:
            with conn.cursor() as cur:
                self._append(cur, event_type, detail)

    # ---- reading
    def recent_events(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._conn() as conn:
            with conn.cursor() as cur:
                if self._stored_version(cur) == 0:
                    return []
                cur.execute(
                    "SELECT timestamp, event_type, detail FROM codefence_events "
                    "WHERE repo_id = %s ORDER BY id DESC LIMIT %s",
                    (self.repo_id, limit),
                )
                rows = cur.fetchall()
        return [
            {
                "timestamp": _iso(row[0]),
                "event_type": row[1],
                "detail": row[2] if isinstance(row[2], dict) else json.loads(row[2]),
            }
            for row in rows
        ]

    def all_events(self) -> list[dict[str, Any]]:
        return self.recent_events(limit=10**9)

    def iter_events(
        self, since: datetime | None = None, until: datetime | None = None,
        event_types: list[str] | None = None, batch: int = 500,
    ) -> Iterator[dict[str, Any]]:
        clauses: list[str] = ["repo_id = %s", "id > %s"]
        params: list[Any] = [self.repo_id]
        if since is not None:
            clauses.append("timestamp >= %s")
            params.append(since)
        if until is not None:
            clauses.append("timestamp < %s")
            params.append(until)
        if event_types:
            clauses.append("event_type = ANY(%s)")
            params.append(list(event_types))
        where = " AND ".join(clauses)
        last_id = 0
        while True:
            with self._conn() as conn:
                with conn.cursor() as cur:
                    if self._stored_version(cur) == 0:
                        return
                    cur.execute(
                        f"SELECT id, timestamp, event_type, detail, prev_hash, hash FROM codefence_events WHERE {where} "
                        f"ORDER BY id ASC LIMIT %s",
                        (params[0], last_id, *params[1:], batch),
                    )
                    rows = cur.fetchall()
            if not rows:
                return
            for r in rows:
                yield {"id": r[0], "timestamp": _iso(r[1]), "event_type": r[2],
                       "detail": r[3] if isinstance(r[3], dict) else json.loads(r[3]), "prev_hash": r[4], "hash": r[5]}
            last_id = rows[-1][0]

    def info(self) -> dict[str, Any]:
        out: dict[str, Any] = {"backend": "postgres", "repo_id": self.repo_id, "schema_version": 0,
                               "current_schema_version": CURRENT_SCHEMA_VERSION, "events": 0,
                               "oldest": None, "newest": None, "compatible": True}
        with self._conn() as conn:
            with conn.cursor() as cur:
                out["schema_version"] = self._stored_version(cur)
                out["compatible"] = out["schema_version"] <= CURRENT_SCHEMA_VERSION
                if out["compatible"] and out["schema_version"] >= 1:
                    cur.execute("SELECT COUNT(*), MIN(timestamp), MAX(timestamp) FROM codefence_events "
                                "WHERE repo_id = %s", (self.repo_id,))
                    n, lo, hi = cur.fetchall()[0]
                    out.update(events=n, oldest=_iso(lo) if lo else None, newest=_iso(hi) if hi else None)
        return out

    # ---- retention (scoped to THIS repo_id: other repos sharing the database are never touched)
    def prune(
        self, retention_days: int | None = None, max_events: int | None = None, now: datetime | None = None,
        dry_run: bool = False,
    ) -> int:
        """Delete the OLDEST events (a prefix, so the hash chain stays verifiable from a recorded floor)."""
        if not retention_days and not max_events:
            return 0
        now = now or datetime.now(timezone.utc)
        self.init_schema()
        deleted = 0
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (self.repo_id,))
                boundary = 0
                if retention_days:
                    cutoff = now - timedelta(days=retention_days)
                    cur.execute("SELECT MIN(id) FROM codefence_events WHERE repo_id = %s AND timestamp >= %s", (self.repo_id, cutoff))
                    first_kept = cur.fetchall()[0][0]
                    if first_kept is None:
                        cur.execute("SELECT COALESCE(MAX(id), 0) FROM codefence_events WHERE repo_id = %s", (self.repo_id,))
                        first_kept = cur.fetchall()[0][0] + 1
                    boundary = max(boundary, first_kept - 1)
                if max_events:
                    cur.execute("SELECT id FROM codefence_events WHERE repo_id = %s ORDER BY id DESC OFFSET %s LIMIT 1", (self.repo_id, max_events))
                    r = cur.fetchall()
                    boundary = max(boundary, r[0][0] if r else 0)
                cur.execute("SELECT COUNT(*) FROM codefence_events WHERE repo_id = %s AND id <= %s", (self.repo_id, boundary))
                deleted = cur.fetchall()[0][0]
                floor = None
                if not dry_run and deleted:
                    cur.execute("SELECT hash FROM codefence_events WHERE repo_id = %s AND id <= %s AND hash IS NOT NULL ORDER BY id DESC LIMIT 1",
                                (self.repo_id, boundary))
                    gone = cur.fetchall()
                    if gone:
                        floor = gone[0][0]
                        cur.execute("INSERT INTO codefence_meta (repo_id, key, value) VALUES (%s, 'chain_floor', %s) "
                                    "ON CONFLICT (repo_id, key) DO UPDATE SET value = EXCLUDED.value", (self.repo_id, floor))
                    cur.execute("DELETE FROM codefence_events WHERE repo_id = %s AND id <= %s", (self.repo_id, boundary))
                if not dry_run:
                    cur.execute("INSERT INTO codefence_meta (repo_id, key, value) VALUES (%s, 'last_prune', %s) "
                                "ON CONFLICT (repo_id, key) DO UPDATE SET value = EXCLUDED.value", (self.repo_id, now.isoformat()))
                    if deleted:
                        self._append(cur, "audit_pruned", {"deleted": deleted, "retention_days": retention_days,
                                                           "max_events": max_events, "floor": floor})
        return deleted

    # ---- integrity
    def verify(self, anchor: dict[str, Any] | None = None) -> Any:
        from codefence.audit_chain import VerifyResult, verify_rows

        with self._conn() as conn:
            with conn.cursor() as cur:
                if self._stored_version(cur) == 0:
                    return VerifyResult(ok=True, keyed=bool(self.key), warnings=["no audit log yet"])
                floor, mode = self._meta(cur, "chain_floor"), self._meta(cur, "chain_mode")
                cur.execute("SELECT id, timestamp, event_type, detail, prev_hash, hash FROM codefence_events "
                            "WHERE repo_id = %s ORDER BY id ASC", (self.repo_id,))
                rows = [(r[0], r[1].astimezone(timezone.utc).isoformat(), r[2], r[3], r[4], r[5]) for r in cur.fetchall()]
        return verify_rows(iter(rows), floor, mode, self.key, anchor)

    def rotate(self) -> dict[str, Any]:
        """Start a NEW chain in the current key mode (see AuditLog.rotate)."""
        self.init_schema()
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (self.repo_id,))
                cur.execute("SELECT id, hash FROM codefence_events WHERE repo_id = %s AND hash IS NOT NULL ORDER BY id DESC LIMIT 1", (self.repo_id,))
                head = cur.fetchall()
                old_mode = self._meta(cur, "chain_mode")
                cur.execute("SELECT COUNT(*) FROM codefence_events WHERE repo_id = %s", (self.repo_id,))
                count = cur.fetchall()[0][0]
                cur.execute("DELETE FROM codefence_events WHERE repo_id = %s", (self.repo_id,))
                cur.execute("DELETE FROM codefence_meta WHERE repo_id = %s AND key IN ('chain_mode', 'chain_floor')", (self.repo_id,))
                self._append(cur, "audit_rotated", {"previous_events": count, "previous_head_id": head[0][0] if head else None,
                                                     "previous_head_hash": head[0][1] if head else None, "previous_mode": old_mode})
        return {"previous_events": count, "previous_mode": old_mode}

    def anchor(self) -> dict[str, Any]:
        self.init_schema()
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, hash FROM codefence_events WHERE repo_id = %s AND hash IS NOT NULL ORDER BY id DESC LIMIT 1", (self.repo_id,))
                row = cur.fetchall()
                return {"id": row[0][0] if row else None, "hash": row[0][1] if row else None,
                        "chain_mode": self._meta(cur, "chain_mode"), "created": datetime.now(timezone.utc).isoformat()}

    def apply_retention(self, retention_days: int | None, max_events: int | None, now: datetime | None = None) -> int:
        if not retention_days and not max_events:
            return 0
        now = now or datetime.now(timezone.utc)
        self.init_schema()
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT value FROM codefence_meta WHERE repo_id = %s AND key = 'last_prune'", (self.repo_id,))
                rows = cur.fetchall()
        if rows:
            try:
                if now - datetime.fromisoformat(rows[0][0]) < timedelta(days=1):
                    return 0
            except ValueError:
                pass
        return self.prune(retention_days, max_events, now=now)


def check_postgres_connection(dsn: str) -> tuple[bool, str | None]:
    """One-shot connectivity check a deployment can run before switching
    `audit.backend` to `postgres` in policy. Returns (ok, error_message)."""
    try:
        psycopg2 = _get_psycopg2()
    except RuntimeError as exc:
        return False, str(exc)
    try:
        conn = psycopg2.connect(dsn, connect_timeout=5)
        conn.close()
        return True, None
    except Exception as exc:  # pragma: no cover - depends on external DB availability
        return False, str(exc)
