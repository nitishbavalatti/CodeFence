"""
Audit System.

Records blocked access attempts, commands, network requests, findings, decisions, exceptions and
revisions. Local-first: a SQLite database inside the repo's `.codefence/` directory by default
(nothing leaves the machine), or Postgres for a shared team trail (audit_postgres.py).

Maturity features (spec roadmap item 18), each covered by tests:

  * **Versioned schema + migrations.** The schema version lives in the database (`PRAGMA
    user_version`). A database written by an older CodeFence is migrated in place, inside one
    transaction (a failed migration leaves it exactly as it was). A database written by a NEWER
    CodeFence is refused (`AuditSchemaError`) instead of being silently "downgraded" or corrupted.
  * **Concurrency.** Many `cf` processes (an agent's hooks, a CI step, a developer) may write at
    once: WAL mode + a busy timeout, and migrations take the write lock and re-check the version
    once they hold it, so two processes migrating at the same moment cannot both apply a step.
  * **Retention.** `audit.retention_days` and/or `audit.max_events`. Applied by `cf audit prune`
    and, throttled to once a day, after scans. A prune is itself recorded as an event.
  * **Export.** `iter_events()` streams events (id order) for `cf audit export`.

Not provided (see README "Known limitations"): tamper-evidence. The log is a local file the same
OS user can edit; treat it as an operational record, not as evidence against a malicious local user.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Callable, Iterator

if TYPE_CHECKING:
    from codefence.config import CodeFenceConfig

CURRENT_SCHEMA_VERSION = 3
BUSY_TIMEOUT_SECONDS = 30
PRUNE_THROTTLE = timedelta(days=1)


class AuditError(Exception):
    """The audit log could not be used (maps to the config-error exit code)."""


class AuditSchemaError(AuditError):
    """The database schema is newer than this CodeFence understands."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ------------------------------------------------------------------ migrations (SQLite)
# Each entry upgrades the schema from version N-1 to N. They run inside one transaction.

def _m1_events_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            detail TEXT NOT NULL
        )
        """
    )


def _m2_indexes_and_meta(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type)")
    conn.execute("CREATE TABLE IF NOT EXISTS audit_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")


def _m3_hash_chain(conn: sqlite3.Connection) -> None:
    """Tamper-evidence (audit_chain.py). Events written before this migration keep NULL hashes ('legacy, unchained')."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(events)")}
    if "prev_hash" not in cols:
        conn.execute("ALTER TABLE events ADD COLUMN prev_hash TEXT")
    if "hash" not in cols:
        conn.execute("ALTER TABLE events ADD COLUMN hash TEXT")


MIGRATIONS: dict[int, Callable[[sqlite3.Connection], None]] = {1: _m1_events_table, 2: _m2_indexes_and_meta, 3: _m3_hash_chain}
assert sorted(MIGRATIONS) == list(range(1, CURRENT_SCHEMA_VERSION + 1))


@dataclass
class AuditLog:
    db_path: str
    key: bytes | None = None          # HMAC key for the hash chain (audit_chain.load_key); None = unkeyed SHA-256

    # ---- connection handling
    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        # isolation_level=None: autocommit, so transactions are explicit (BEGIN IMMEDIATE ... COMMIT).
        conn = sqlite3.connect(self.db_path, timeout=BUSY_TIMEOUT_SECONDS, isolation_level=None)
        try:
            conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_SECONDS * 1000}")
            try:
                conn.execute("PRAGMA journal_mode = WAL")
            except sqlite3.OperationalError:
                pass                                   # e.g. a filesystem without shared memory: rollback journal still works
            yield conn
        finally:
            conn.close()
            self._restrict_permissions()

    @contextmanager
    def _write_tx(self, conn: sqlite3.Connection) -> Iterator[None]:
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        else:
            conn.execute("COMMIT")

    def _restrict_permissions(self) -> None:
        """The audit log records every path and operation an agent touched,
        including blocked attempts: owner-only, whatever the umask. Also tightens
        a database an earlier version created world-readable, and SQLite's
        -wal/-shm/-journal sidecar files."""
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                os.chmod(self.db_path + suffix, 0o600)
            except OSError:
                pass

    # ---- schema
    @staticmethod
    def _version(conn: sqlite3.Connection) -> int:
        return conn.execute("PRAGMA user_version").fetchone()[0]

    def schema_version(self) -> int:
        if not os.path.exists(self.db_path):
            return 0
        with self._conn() as conn:
            return self._version(conn)

    def init_schema(self) -> None:
        with self._conn() as conn:
            self._migrate(conn)

    def _migrate(self, conn: sqlite3.Connection) -> None:
        ver = self._version(conn)
        if ver > CURRENT_SCHEMA_VERSION:
            raise AuditSchemaError(
                f"{self.db_path} has audit schema version {ver}, newer than this CodeFence understands "
                f"({CURRENT_SCHEMA_VERSION}). Upgrade CodeFence; the database was not modified."
            )
        if ver == CURRENT_SCHEMA_VERSION:
            return
        with self._write_tx(conn):
            ver = self._version(conn)                 # re-check now that we hold the write lock
            while ver < CURRENT_SCHEMA_VERSION:
                ver += 1
                MIGRATIONS[ver](conn)
                conn.execute(f"PRAGMA user_version = {int(ver)}")

    # ---- writing
    def record_event(self, event_type: str, detail: dict[str, Any]) -> None:
        with self._conn() as conn:
            self._migrate(conn)
            with self._write_tx(conn):
                self._append(conn, event_type, detail)

    def _meta(self, conn: sqlite3.Connection, key: str) -> str | None:
        row = conn.execute("SELECT value FROM audit_meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def _append(self, conn: sqlite3.Connection, event_type: str, detail: dict[str, Any]) -> None:
        """Insert one chained event. Runs inside the caller's write transaction, so concurrent writers serialise and
        every event commits to the previous one (see audit_chain.py)."""
        from codefence.audit_chain import GENESIS, entry_hash

        mode = self._meta(conn, "chain_mode")
        if mode == "hmac" and not self.key:
            raise AuditError("this audit log is chained with a secret key but none is available (CODEFENCE_AUDIT_KEY / "
                             "audit.key_file); refusing to append an event that would break the chain")
        use_key = self.key if mode in (None, "hmac") else None          # a log started unkeyed stays unkeyed
        last = conn.execute("SELECT hash FROM events WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
        prev = last[0] if last else (self._meta(conn, "chain_floor") or GENESIS)
        ts = _utcnow().isoformat()
        text = json.dumps(detail, default=str)
        cur = conn.execute("INSERT INTO events (timestamp, event_type, detail, prev_hash) VALUES (?, ?, ?, ?)",
                           (ts, event_type, text, prev))
        event_id = cur.lastrowid
        if event_id is None:   # cannot happen after a successful INSERT; never chain a hash over a missing id
            raise RuntimeError("audit INSERT returned no row id")
        h = entry_hash(prev, event_id, ts, event_type, text, use_key)
        conn.execute("UPDATE events SET hash = ? WHERE id = ?", (h, event_id))
        if mode is None:
            conn.execute("INSERT OR REPLACE INTO audit_meta(key, value) VALUES ('chain_mode', ?)", ("hmac" if use_key else "sha256",))

    # ---- reading
    def recent_events(self, limit: int = 20) -> list[dict[str, Any]]:
        if not os.path.exists(self.db_path):
            return []
        with self._conn() as conn:
            self._migrate(conn)
            rows = conn.execute(
                "SELECT timestamp, event_type, detail FROM events ORDER BY id DESC LIMIT ?", (limit,),
            ).fetchall()
        return [{"timestamp": r[0], "event_type": r[1], "detail": json.loads(r[2])} for r in rows]

    def all_events(self) -> list[dict[str, Any]]:
        return self.recent_events(limit=10**9)

    def iter_events(
        self, since: datetime | None = None, until: datetime | None = None,
        event_types: list[str] | None = None, batch: int = 500,
    ) -> Iterator[dict[str, Any]]:
        """Stream events oldest-first with their ids, without loading the log into memory."""
        if not os.path.exists(self.db_path):
            return
        clauses, params = ["id > ?"], []
        if since is not None:
            clauses.append("timestamp >= ?")
            params.append(since.astimezone(timezone.utc).isoformat())
        if until is not None:
            clauses.append("timestamp < ?")
            params.append(until.astimezone(timezone.utc).isoformat())
        if event_types:
            clauses.append("event_type IN (%s)" % ",".join("?" * len(event_types)))
            params += list(event_types)
        where = " AND ".join(clauses)
        last_id = 0
        with self._conn() as conn:
            self._migrate(conn)
            while True:
                rows = conn.execute(
                    f"SELECT id, timestamp, event_type, detail, prev_hash, hash FROM events WHERE {where} ORDER BY id ASC LIMIT ?",
                    (last_id, *params, batch),
                ).fetchall()
                if not rows:
                    return
                for r in rows:
                    yield {"id": r[0], "timestamp": r[1], "event_type": r[2], "detail": json.loads(r[3]),
                           "prev_hash": r[4], "hash": r[5]}
                last_id = rows[-1][0]

    def info(self) -> dict[str, Any]:
        out: dict[str, Any] = {"backend": "sqlite", "path": self.db_path, "exists": os.path.exists(self.db_path),
                               "schema_version": 0, "current_schema_version": CURRENT_SCHEMA_VERSION,
                               "events": 0, "oldest": None, "newest": None, "bytes": 0, "compatible": True}
        if not out["exists"]:
            return out
        out["bytes"] = os.path.getsize(self.db_path)
        with self._conn() as conn:
            out["schema_version"] = self._version(conn)
            # A schema newer than we understand is reported, not queried (we do not know its shape).
            out["compatible"] = out["schema_version"] <= CURRENT_SCHEMA_VERSION
            if out["compatible"] and out["schema_version"] >= 1:
                n, lo, hi = conn.execute("SELECT COUNT(*), MIN(timestamp), MAX(timestamp) FROM events").fetchone()
                out.update(events=n, oldest=lo, newest=hi)
            if out["compatible"] and out["schema_version"] >= 3:
                chained = conn.execute("SELECT COUNT(*) FROM events WHERE hash IS NOT NULL").fetchone()[0]
                out["chain"] = {"mode": self._meta(conn, "chain_mode"), "chained_events": chained, "unchained_events": out["events"] - chained,
                                "configured_keyed": bool(self.key)}
                if out["chain"]["mode"] == "sha256" and self.key:
                    out["chain"]["warning"] = ("a key is configured but this log's chain started WITHOUT one, so new events are still "
                                               "unkeyed: run `cf audit rotate --export FILE` to start a keyed chain")
        return out

    # ---- retention
    def prune(
        self, retention_days: int | None = None, max_events: int | None = None, now: datetime | None = None,
        dry_run: bool = False,
    ) -> int:
        """Delete the OLDEST events: those older than `retention_days` and/or beyond the newest `max_events`. Always a
        prefix of the log (so the hash chain stays verifiable from a recorded floor). Returns how many were (or, with
        dry_run, would be) deleted. Recorded as a chained `audit_pruned` event that carries the new floor."""
        if not retention_days and not max_events:
            return 0
        now = now or _utcnow()
        if not os.path.exists(self.db_path):
            return 0
        deleted = 0
        floor = None
        with self._conn() as conn:
            self._migrate(conn)
            with self._write_tx(conn):
                boundary = 0
                if retention_days:
                    cutoff = (now - timedelta(days=retention_days)).isoformat()
                    first_kept = conn.execute("SELECT MIN(id) FROM events WHERE timestamp >= ?", (cutoff,)).fetchone()[0]
                    boundary = max(boundary, (first_kept - 1) if first_kept is not None else
                                   (conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]))
                if max_events:
                    row = conn.execute("SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?", (max_events,)).fetchone()
                    boundary = max(boundary, row[0] if row else 0)
                deleted = conn.execute("SELECT COUNT(*) FROM events WHERE id <= ?", (boundary,)).fetchone()[0]
                if not dry_run and deleted:
                    last_gone = conn.execute("SELECT hash FROM events WHERE id <= ? AND hash IS NOT NULL ORDER BY id DESC LIMIT 1",
                                             (boundary,)).fetchone()
                    if last_gone:
                        floor = last_gone[0]
                        conn.execute("INSERT OR REPLACE INTO audit_meta(key, value) VALUES ('chain_floor', ?)", (floor,))
                    conn.execute("DELETE FROM events WHERE id <= ?", (boundary,))
                if not dry_run:
                    conn.execute("INSERT OR REPLACE INTO audit_meta(key, value) VALUES ('last_prune', ?)", (now.isoformat(),))
                    if deleted:
                        self._append(conn, "audit_pruned", {"deleted": deleted, "retention_days": retention_days,
                                                            "max_events": max_events, "floor": floor})
        return deleted

    # ---- integrity
    def verify(self, anchor: dict[str, Any] | None = None) -> Any:
        """Check the hash chain (audit_chain.py). Streams the log; safe on a large database."""
        from codefence.audit_chain import VerifyResult, verify_rows

        if not os.path.exists(self.db_path):
            return VerifyResult(ok=True, keyed=bool(self.key), warnings=["no audit database yet"])
        with self._conn() as conn:
            self._migrate(conn)
            floor, mode = self._meta(conn, "chain_floor"), self._meta(conn, "chain_mode")
            cur = conn.execute("SELECT id, timestamp, event_type, detail, prev_hash, hash FROM events ORDER BY id ASC")

            def rows():
                while True:
                    batch = cur.fetchmany(1000)
                    if not batch:
                        return
                    yield from batch

            return verify_rows(rows(), floor, mode, self.key, anchor)

    def rotate(self) -> dict[str, Any]:
        """Start a NEW chain (in the current key mode) after the caller has exported the old one. A chain's mode cannot be
        changed in place without opening a downgrade attack, so adopting a key means rotating: the old head's id and hash
        are recorded inside the new chain's first event (`audit_rotated`), linking the two."""
        with self._conn() as conn:
            self._migrate(conn)
            with self._write_tx(conn):
                head = conn.execute("SELECT id, hash FROM events WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
                old_mode = self._meta(conn, "chain_mode")
                count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                conn.execute("DELETE FROM events")
                conn.execute("DELETE FROM audit_meta WHERE key IN ('chain_mode', 'chain_floor')")
                self._append(conn, "audit_rotated", {"previous_events": count, "previous_head_id": head[0] if head else None,
                                                      "previous_head_hash": head[1] if head else None, "previous_mode": old_mode})
        return {"previous_events": count, "previous_mode": old_mode}

    def anchor(self) -> dict[str, Any]:
        """The chain's head (id and hash). Keep it somewhere the audited party cannot edit: it is what detects deletion
        of the most recent events."""
        with self._conn() as conn:
            self._migrate(conn)
            row = conn.execute("SELECT id, hash FROM events WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
            return {"id": row[0] if row else None, "hash": row[1] if row else None, "chain_mode": self._meta(conn, "chain_mode"),
                    "created": _utcnow().isoformat()}

    def apply_retention(self, retention_days: int | None, max_events: int | None, now: datetime | None = None) -> int:
        """Throttled prune (at most once per day) for automatic use after scans."""
        if (not retention_days and not max_events) or not os.path.exists(self.db_path):
            return 0
        now = now or _utcnow()
        with self._conn() as conn:
            self._migrate(conn)
            row = conn.execute("SELECT value FROM audit_meta WHERE key = 'last_prune'").fetchone()
        if row:
            try:
                if now - datetime.fromisoformat(row[0]) < PRUNE_THROTTLE:
                    return 0
            except ValueError:
                pass
        return self.prune(retention_days, max_events, now=now)


def get_audit_log(cfg: "CodeFenceConfig") -> Any:
    """Factory: returns the configured audit backend for this repo.

    Defaults to the local SQLite log (`audit.backend: sqlite`, the MVP
    default). Set `audit.backend: postgres` and `audit.postgres_dsn` in
    `.codefence/policy.yaml` to centralize audit events for the hosted/team
    version instead -- every scan across every repo pointed at the same
    DSN lands in one queryable table, keyed by repo_id.
    """
    backend = cfg.get("audit.backend", "sqlite")
    if backend == "postgres":
        from codefence.audit_postgres import PostgresAuditLog

        dsn = cfg.get("audit.postgres_dsn")
        if not dsn:
            raise ValueError(
                "audit.backend is 'postgres' but audit.postgres_dsn is not set in policy.yaml"
            )
        from codefence.audit_chain import load_key

        try:
            key = load_key(cfg)
        except (ValueError, OSError) as exc:
            raise AuditError(f"audit key problem: {exc}") from exc
        return PostgresAuditLog(dsn=dsn, repo_id=cfg.repo_root, key=key)
    from codefence.audit_chain import load_key

    try:
        key = load_key(cfg)
    except (ValueError, OSError) as exc:
        raise AuditError(f"audit key problem: {exc}") from exc
    return AuditLog(db_path=cfg.audit_db_path, key=key)
