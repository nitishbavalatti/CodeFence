"""
Audit tamper-evidence: a hash chain over the event log (shared by the SQLite and Postgres backends).

Every event stores `prev_hash` (the previous event's hash) and `hash` = H(prev_hash | id | timestamp | type | detail).
Editing an event, deleting one from the middle, inserting one, or reordering them breaks the chain at that point, and
`cf audit verify` reports where.

H is SHA-256, or HMAC-SHA-256 when a secret key is configured (`CODEFENCE_AUDIT_KEY`, or `audit.key_file` in the
policy). What each mode protects against, honestly:

  * UNKEYED (the default): detects accidental corruption and edits that do not recompute the chain (an `UPDATE` or
    `DELETE` in a SQLite shell, a script that forgets). It does NOT stop anyone who can write the database and knows the
    algorithm: they can recompute every later hash. It is tamper-EVIDENCE against careless or partial tampering, not
    proof against a determined one.
  * KEYED: the same edits are detected, and recomputing the chain additionally needs the key. If the key is held where
    the party being audited cannot read it (a CI secret, another account, a hardware token), an attacker with full write
    access to the database can still DELETE the log, but cannot forge a consistent one.
  * NEITHER detects deletion of the most recent events (truncating the tail leaves a valid, shorter chain). For that,
    record an ANCHOR (`cf audit anchor`: the head's id and hash) somewhere the audited party cannot edit (a CI artifact, a
    ticket, another machine) and pass it to `cf audit verify --anchor`.
  * None of it protects the key, the anchor, or the CodeFence code itself, or helps against a user with full control of
    the machine where verification runs.

Pruning (retention) deletes the oldest events by design. The new "floor" (the hash of the last deleted event) is kept in the
log's metadata and an `audit_pruned` event recording it is appended. Verification requires both, so an attacker who
deletes a prefix and edits the metadata must also forge a chained `audit_pruned` event, which needs the key.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from typing import Any, Iterable

GENESIS = "0" * 64


def canonical_detail(detail: Any) -> str:
    """One stable text for an event's detail, whatever backend stored it (SQLite keeps the text, Postgres normalises
    JSONB), so the hash can be recomputed from what is read back."""
    if isinstance(detail, str):
        detail = json.loads(detail)
    return json.dumps(detail, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def entry_hash(prev_hash: str, event_id: int, timestamp: str, event_type: str, detail: Any, key: bytes | None) -> str:
    payload = "\x1f".join([prev_hash, str(event_id), timestamp, event_type, canonical_detail(detail)]).encode("utf-8")
    if key:
        return hmac.new(key, payload, hashlib.sha256).hexdigest()
    return hashlib.sha256(payload).hexdigest()


def load_key(cfg: Any | None = None) -> bytes | None:
    """The chain key: `CODEFENCE_AUDIT_KEY` (preferred: it need not exist on disk), else the file named by
    `audit.key_file`. A key file inside the repository is refused: the party being audited can read it."""
    env = os.environ.get("CODEFENCE_AUDIT_KEY")
    if env:
        return env.encode("utf-8")
    path = cfg.get("audit.key_file") if cfg is not None else None
    if not path:
        return None
    path = os.path.expanduser(str(path))
    repo = os.path.realpath(getattr(cfg, "repo_root", "") or "")
    real = os.path.realpath(path)
    if repo and (real == repo or real.startswith(repo + os.sep)):
        raise ValueError(f"audit.key_file {path} is inside the repository, where the party being audited can read it; keep it elsewhere")
    with open(real, "rb") as fh:
        key = fh.read().strip()
    if len(key) < 16:
        raise ValueError(f"audit.key_file {path} holds a key shorter than 16 bytes")
    return key


@dataclass
class VerifyResult:
    ok: bool
    keyed: bool
    checked: int = 0                 # chained events verified
    legacy_unchained: int = 0        # events written before the chain existed (not covered)
    head_id: int | None = None
    head_hash: str | None = None
    problems: list[str] = field(default_factory=list)
    anchor_checked: bool = False
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "keyed": self.keyed, "checked": self.checked, "legacy_unchained": self.legacy_unchained,
                "head": {"id": self.head_id, "hash": self.head_hash}, "anchor_checked": self.anchor_checked,
                "problems": list(self.problems), "warnings": list(self.warnings)}


def verify_rows(
    rows: Iterable[tuple[int, str, str, Any, str | None, str | None]],
    floor: str | None, chain_mode: str | None, key: bytes | None, anchor: dict[str, Any] | None = None,
) -> VerifyResult:
    """One streaming pass. `rows`: (id, timestamp, event_type, detail, prev_hash, hash) ordered by id. `floor`: the stored
    start-of-log hash after pruning (None if never pruned)."""
    res = VerifyResult(ok=True, keyed=bool(key))
    if chain_mode == "hmac" and not key:
        res.ok = False
        res.problems.append("this log was chained with a secret key (HMAC) but no key is available to verify it: set "
                            "CODEFENCE_AUDIT_KEY or audit.key_file")
        return res
    if chain_mode == "sha256" and key:
        res.warnings.append("this log was chained WITHOUT a key but a key is configured now; verifying without it")
        key, res.keyed = None, False
    expected_prev = floor or GENESIS
    seen_chained = False
    pruned_floors: set[str] = set()
    anchor_hash_at_id: str | None = None
    for row_id, ts, etype, detail, prev, h in rows:
        if anchor is not None and row_id == anchor.get("id"):
            anchor_hash_at_id = h
        if h is None:
            if seen_chained:
                res.ok = False
                res.problems.append(f"event {row_id} has no hash but follows chained events: it was inserted or its hash removed")
            else:
                res.legacy_unchained += 1
            continue
        seen_chained = True
        if prev != expected_prev:
            res.ok = False
            res.problems.append(f"chain break at event {row_id}: it does not follow the event before it in the log "
                                f"(an earlier event was deleted, inserted or reordered)")
        if entry_hash(prev or "", row_id, ts, etype, detail, key) != h:
            res.ok = False
            res.problems.append(f"event {row_id} ({etype}) was altered, or was hashed with a different key")
        if etype == "audit_pruned":
            try:
                pf = (detail if isinstance(detail, dict) else json.loads(detail)).get("floor")
            except (ValueError, AttributeError):
                pf = None
            if pf:
                pruned_floors.add(pf)
        expected_prev = h
        res.checked += 1
        res.head_id, res.head_hash = row_id, h
    if floor and floor != GENESIS and floor not in pruned_floors:
        res.ok = False
        res.problems.append("the log's start was moved (older events are gone) but no chained `audit_pruned` event "
                            "authorises it: events were deleted outside `cf audit prune`")
    if anchor is not None:
        res.anchor_checked = True
        a_id = anchor.get("id")
        if res.head_id is None or a_id is None or res.head_id < a_id:
            res.ok = False
            res.problems.append(f"the anchor expects events up to id {a_id} but the log ends at {res.head_id}: the tail was deleted")
        elif anchor_hash_at_id != anchor.get("hash"):
            res.ok = False
            res.problems.append(f"anchored event {a_id} is missing or has a different hash: the log was rewritten")
    return res
