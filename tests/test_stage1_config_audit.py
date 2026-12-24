import os
import subprocess
import sys

from codefence.audit import AuditLog
from codefence.config import CodeFenceConfig


def test_config_loads_builtin_defaults(tmp_path):
    cfg = CodeFenceConfig.load(str(tmp_path))
    assert cfg.get("security.block_secrets") is True
    assert cfg.get("dependencies.require_approval") is True
    assert not cfg.is_initialized()


def test_write_default_creates_policy_and_is_idempotent(tmp_path):
    cfg = CodeFenceConfig.load(str(tmp_path))
    path1 = cfg.write_default()
    assert os.path.exists(path1)
    assert cfg.is_initialized()

    # Mutate the file, then confirm write_default doesn't clobber it.
    with open(path1, "a", encoding="utf-8") as fh:
        fh.write("\ncustom_field: true\n")
    path2 = cfg.write_default()
    assert path1 == path2
    with open(path2, encoding="utf-8") as fh:
        assert "custom_field: true" in fh.read()


def test_user_policy_overrides_merge_over_defaults(tmp_path):
    codefence_dir = tmp_path / ".codefence"
    codefence_dir.mkdir()
    (codefence_dir / "policy.yaml").write_text(
        "security:\n  block_secrets: false\n"
    )
    cfg = CodeFenceConfig.load(str(tmp_path))
    # overridden value
    assert cfg.get("security.block_secrets") is False
    # untouched default value still present after merge
    assert cfg.get("dependencies.require_approval") is True


def test_confidential_patterns_nonempty(tmp_path):
    cfg = CodeFenceConfig.load(str(tmp_path))
    patterns = cfg.confidential_patterns
    assert ".env" in patterns
    assert any("secrets" in p for p in patterns)


def test_audit_log_records_and_reads_events(tmp_path):
    db_path = str(tmp_path / ".codefence" / "audit.sqlite3")
    audit = AuditLog(db_path)
    audit.init_schema()
    audit.record_event("init", {"repo_root": str(tmp_path)})
    audit.record_event("decision", {"decision": "APPROVE"})

    events = audit.recent_events(limit=10)
    assert len(events) == 2
    assert events[0]["event_type"] == "decision"  # most recent first
    assert events[1]["event_type"] == "init"


def test_cli_init_and_status_end_to_end(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "a@a.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "A"], cwd=repo, check=True)

    init_proc = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "init", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert init_proc.returncode == 0
    assert "initialized" in init_proc.stdout.lower()
    assert (repo / ".codefence" / "policy.yaml").exists()

    status_proc = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "status", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert status_proc.returncode == 0
    assert "security.block_secrets" in status_proc.stdout
