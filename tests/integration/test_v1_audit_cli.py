"""`cf audit info|prune|export` and the visible-audit-failure behaviour, through the real CLI."""

from codefence.exitcodes import JSON_SCHEMA_VERSION
import csv
import io
import json
import os
import sqlite3

from .harness import SECRET_LINE
from .test_v1_failsafe import set_policy


def scan(h, repo, *extra):
    (repo / "app" / "touch.py").write_text(f"X = {os.urandom(4).hex()!r}\n")
    return h.cf("scan", "--json", "--no-tests", "--no-llm", "--path", str(repo), *extra)


def test_info_reports_backend_schema_and_counts(h, repo):
    scan(h, repo)
    scan(h, repo)
    info = h.cf("audit", "info", "--json", "--path", str(repo)).json()
    assert info["backend"] == "sqlite" and info["schema_version"] == info["current_schema_version"] == 3
    assert info["events"] >= 2 and info["oldest"] and info["retention_days"] is None


def test_export_jsonl_json_and_csv_are_parseable_and_complete(h, repo):
    for _ in range(3):
        scan(h, repo)
    total = h.cf("audit", "info", "--json", "--path", str(repo)).json()["events"]

    jl = h.cf("audit", "export", "--path", str(repo))
    rows = [json.loads(line) for line in jl.stdout.splitlines()]
    assert len(rows) == total and all(r["schema_version"] == JSON_SCHEMA_VERSION and "detail" in r for r in rows)
    assert [r["id"] for r in rows] == sorted(r["id"] for r in rows)

    js = json.loads(h.cf("audit", "export", "--format", "json", "--path", str(repo)).stdout)
    assert js["schema_version"] == JSON_SCHEMA_VERSION and len(js["events"]) == total

    rd = list(csv.reader(io.StringIO(h.cf("audit", "export", "--format", "csv", "--path", str(repo)).stdout)))
    assert rd[0] == ["id", "timestamp", "event_type", "detail_json"] and len(rd) == total + 1


def test_export_filters_and_bad_dates(h, repo):
    scan(h, repo)
    only = h.cf("audit", "export", "--type", "scan_decision", "--path", str(repo)).stdout.splitlines()
    assert only and all(json.loads(l)["event_type"] == "scan_decision" for l in only)
    assert h.cf("audit", "export", "--since", "2999-01-01", "--path", str(repo)).stdout == ""
    bad = h.cf("audit", "export", "--since", "last tuesday", "--path", str(repo))
    assert bad.code == 3 and "not an ISO" in bad.stderr


def test_export_to_file_is_atomic_and_owner_only(h, repo, tmp_path):
    scan(h, repo)
    out = tmp_path / "exports" / "audit.jsonl"
    r = h.cf("audit", "export", "-o", str(out), "--path", str(repo))
    assert r.code == 0 and out.exists() and not (tmp_path / "exports" / "audit.jsonl.tmp").exists()
    assert (out.stat().st_mode & 0o077) == 0
    assert all(json.loads(l) for l in out.read_text().splitlines())


def test_csv_export_neutralises_formula_injection(h, repo):
    from codefence.audit import AuditLog

    db = repo / ".codefence" / "audit.sqlite3"
    AuditLog(str(db)).record_event("=HYPERLINK(\"http://evil\")", {"task": "=cmd|' /C calc'!A0", "path": "@SUM(1+1)"})
    rd = list(csv.reader(io.StringIO(h.cf("audit", "export", "--format", "csv", "--path", str(repo)).stdout)))
    row = [r for r in rd if "HYPERLINK" in r[2]][0]
    assert row[2].startswith("'=") and row[3].startswith("{")           # detail is a JSON object: starts with {
    from codefence.audit_export import _csv_cell

    for evil in ["=1+1", "+1", "-1", "@x", "\tx", "\rx"]:
        assert _csv_cell(evil).startswith("'")
    assert _csv_cell("ordinary") == "ordinary"


def test_prune_requires_retention_and_honours_overrides_and_dry_run(h, repo):
    for _ in range(6):
        scan(h, repo)
    none = h.cf("audit", "prune", "--path", str(repo))
    assert none.code == 3 and "No retention is configured" in none.stderr
    before = h.cf("audit", "info", "--json", "--path", str(repo)).json()["events"]
    dry = h.cf("audit", "prune", "--keep-last", "3", "--dry-run", "--path", str(repo))
    assert dry.code == 0 and f"Would delete {before - 3}" in dry.stdout
    assert h.cf("audit", "info", "--json", "--path", str(repo)).json()["events"] == before
    real = h.cf("audit", "prune", "--keep-last", "3", "--path", str(repo))
    assert real.code == 0 and f"Deleted {before - 3}" in real.stdout
    ev = [json.loads(l) for l in h.cf("audit", "export", "--path", str(repo)).stdout.splitlines()]
    assert [e["event_type"] for e in ev].count("audit_pruned") == 1 and len(ev) == 4


def test_scans_apply_configured_retention_at_most_once_a_day(h, repo):
    set_policy(h, repo, {"audit": {"max_events": 5}})
    for _ in range(5):
        scan(h, repo)
    # first scan pruned (nothing to delete) and stamped the throttle: later scans did not prune again
    assert h.cf("audit", "info", "--json", "--path", str(repo)).json()["events"] > 5
    h.cf("audit", "prune", "--path", str(repo))
    assert h.cf("audit", "info", "--json", "--path", str(repo)).json()["events"] <= 6        # 5 kept + prune event


def test_newer_schema_is_a_clean_error_not_a_traceback(h, repo):
    scan(h, repo)
    conn = sqlite3.connect(repo / ".codefence" / "audit.sqlite3")
    conn.execute("PRAGMA user_version = 99")
    conn.commit()
    conn.close()
    r = h.cf("audit", "info", "--path", str(repo))
    assert r.code == 3 and "newer" in r.stderr and "Traceback" not in r.out


def test_an_unusable_audit_log_is_reported_in_the_scan_but_never_changes_the_verdict(h, repo):
    audit = repo / ".codefence" / "audit.sqlite3"
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(str(audit) + suffix):
            os.remove(str(audit) + suffix)
    audit.mkdir()                                              # a directory where the database should be
    (repo / "app" / "ok.py").write_text("def fine():\n    return 1\n")
    p = h.cf("scan", "--json", "--no-tests", "--no-llm", "--path", str(repo))
    body = p.json()
    assert body["decision"] == "APPROVE" and p.code == 0
    assert body["findings"]["audit"]["recorded"] is False
    assert any("NOT recorded" in r for r in body["reasons"])


def test_blocked_decisions_are_still_recorded(h, repo):
    (repo / "app" / "leak.py").write_text(SECRET_LINE)
    assert h.cf("scan", "--json", "--no-llm", "--path", str(repo)).code == 1
    ev = [json.loads(l) for l in h.cf("audit", "export", "--type", "scan_decision", "--path", str(repo)).stdout.splitlines()]
    assert ev and ev[-1]["detail"]["verdict"] == "REJECT"


# ------------------------------------------------------------------ tamper-evidence through the CLI

def _tamper(repo):
    c = sqlite3.connect(repo / ".codefence" / "audit.sqlite3")
    c.execute("UPDATE events SET detail = replace(detail, 'APPROVE', 'REJECT') WHERE event_type = 'scan_decision'")
    c.commit()
    c.close()


def test_verify_passes_on_an_intact_log_and_fails_with_exit_1_on_an_edited_one(h, repo):
    for _ in range(3):
        scan(h, repo)
    ok = h.cf("audit", "verify", "--json", "--path", str(repo))
    assert ok.code == 0 and ok.json()["ok"] and ok.json()["checked"] >= 3 and ok.json()["keyed"] is False
    _tamper(repo)
    bad = h.cf("audit", "verify", "--path", str(repo))
    assert bad.code == 1 and "PROBLEM" in bad.stdout and "altered" in bad.stdout


def test_an_anchor_kept_elsewhere_catches_deleted_recent_events(h, repo, tmp_path):
    for _ in range(3):
        scan(h, repo)
    anchor = tmp_path / "elsewhere" / "anchor.json"
    anchor.parent.mkdir()
    assert h.cf("audit", "anchor", "-o", str(anchor), "--path", str(repo)).code == 0
    assert h.cf("audit", "verify", "--anchor", str(anchor), "--path", str(repo)).code == 0
    scan(h, repo)                                                                      # new events after the anchor are fine
    assert h.cf("audit", "verify", "--anchor", str(anchor), "--path", str(repo)).code == 0
    c = sqlite3.connect(repo / ".codefence" / "audit.sqlite3")
    c.execute("DELETE FROM events WHERE id > (SELECT MAX(id) - 3 FROM events)")      # a bigger cut than the anchor allows
    c.commit()
    c.close()
    assert h.cf("audit", "verify", "--path", str(repo)).code == 0                       # without the anchor this is invisible
    cut = h.cf("audit", "verify", "--anchor", str(anchor), "--path", str(repo))
    assert cut.code == 1 and "tail was deleted" in cut.stdout


def test_a_bad_anchor_file_is_a_config_error(h, repo, tmp_path):
    scan(h, repo)
    bad = tmp_path / "anchor.json"
    bad.write_text("not json")
    assert h.cf("audit", "verify", "--anchor", str(bad), "--path", str(repo)).code == 3
    assert h.cf("audit", "verify", "--anchor", str(tmp_path / "missing.json"), "--path", str(repo)).code == 3


def test_a_key_set_after_the_log_started_is_not_silently_ignored(h, repo, tmp_path):
    """`cf init` writes the first event unkeyed, so setting a key later must be LOUD, and rotation is the way to adopt it."""
    key = {"CODEFENCE_AUDIT_KEY": "an-audit-key-held-outside-the-repo"}
    h.cf("scan", "--json", "--no-tests", "--no-llm", "--path", str(repo), env=key)
    v = h.cf("audit", "verify", "--json", "--path", str(repo), env=key)
    assert v.json()["keyed"] is False and any("WITHOUT a key" in w for w in v.json()["warnings"])
    info = h.cf("audit", "info", "--json", "--path", str(repo), env=key).json()
    assert "rotate" in info["chain"]["warning"]
    chk = {c["id"]: c for c in h.cf("doctor", "--json", "--path", str(repo), env=key).json()["checks"]}
    assert chk["audit-integrity"]["status"] == "warn"

    export = tmp_path / "old-log.jsonl"
    rot = h.cf("audit", "rotate", "--export", str(export), "--path", str(repo), env=key)
    assert rot.code == 0 and export.exists() and "keyed (HMAC)" in rot.stdout
    assert h.cf("audit", "rotate", "--export", str(export), "--path", str(repo), env=key).code == 3       # never overwrites an export
    old = [json.loads(line) for line in export.read_text().splitlines()]
    assert old and all(e["hash"] for e in old)


def test_a_keyed_log_needs_the_key_to_verify_and_to_append(h, repo, tmp_path):
    key = {"CODEFENCE_AUDIT_KEY": "an-audit-key-held-outside-the-repo"}
    assert h.cf("audit", "rotate", "--export", str(tmp_path / "old.jsonl"), "--path", str(repo), env=key).code == 0
    first = h.cf("audit", "export", "--path", str(repo), env=key).stdout.splitlines()
    rotated = json.loads(first[0])
    assert rotated["event_type"] == "audit_rotated" and rotated["detail"]["previous_head_hash"]    # linked to the old chain
    h.cf("scan", "--json", "--no-tests", "--no-llm", "--path", str(repo), env=key)
    assert h.cf("audit", "verify", "--json", "--path", str(repo), env=key).json()["keyed"] is True
    nokey = h.cf("audit", "verify", "--path", str(repo))
    assert nokey.code == 3 and "no key is available" in nokey.stdout
    (repo / "app" / "t.py").write_text("X = 1\n")
    p = h.cf("scan", "--json", "--no-tests", "--no-llm", "--path", str(repo))              # no key: the append is refused, visibly
    assert p.json()["findings"]["audit"]["recorded"] is False and any("NOT recorded" in r for r in p.json()["reasons"])
    assert h.cf("audit", "verify", "--path", str(repo), env=key).code == 0                  # and the chain was not damaged


def test_doctor_reports_the_chain_state(h, repo):
    scan(h, repo)
    chk = {c["id"]: c for c in h.cf("doctor", "--json", "--path", str(repo)).json()["checks"]}
    assert chk["audit-integrity"]["status"] == "info" and "UNKEYED" in chk["audit-integrity"]["title"]
    _tamper(repo)
    p = h.cf("doctor", "--json", "--path", str(repo))
    chk = {c["id"]: c for c in p.json()["checks"]}
    assert p.code == 3 and chk["audit-integrity"]["status"] == "fail"


def test_agents_cannot_write_the_audit_database_through_the_gates(h, repo):
    assert h.cf("check-write", ".codefence/audit.sqlite3", "--path", str(repo)).code == 1
    assert h.cf("check-command", "sqlite3 .codefence/audit.sqlite3 'delete from events'", "--path", str(repo)).code in (1, 2)
    assert h.cf("check-read", ".codefence/audit.sqlite3", "--path", str(repo)).code == 1
