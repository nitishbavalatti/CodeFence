"""
Regression test for a real, practical leak: `cf init` never protected its
own audit database from accidental version control. Confirmed live:
`cf plan`'s task description is stored verbatim in the audit DB (e.g. "add
a rate limiter before we announce the confidential Acme acquisition"),
and a completely ordinary `git add -A && git commit && git push` -- no
CodeFence-specific awareness required from the developer -- staged and
would have permanently committed that file, onto a public repo if that's
where the project lives.
"""

import subprocess
import sys

import pytest

from codefence.cli import _ensure_gitignore_excludes_audit_db
from codefence.config import CodeFenceConfig


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


@pytest.fixture()
def repo(tmp_path):
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "a@a.com")
    _git(tmp_path, "config", "user.name", "A")
    (tmp_path / "app.py").write_text("print('hello')\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "init")
    return tmp_path


def test_creates_gitignore_when_none_exists(repo):
    cfg = CodeFenceConfig.load(str(repo))
    status = _ensure_gitignore_excludes_audit_db(str(repo), cfg)
    assert status is not None
    gitignore = (repo / ".gitignore").read_text()
    assert ".codefence/audit.sqlite3" in gitignore


def test_appends_to_existing_gitignore_without_clobbering_it(repo):
    (repo / ".gitignore").write_text("node_modules/\n*.pyc\n")
    cfg = CodeFenceConfig.load(str(repo))
    _ensure_gitignore_excludes_audit_db(str(repo), cfg)
    gitignore = (repo / ".gitignore").read_text()
    assert "node_modules/" in gitignore  # pre-existing content preserved
    assert "*.pyc" in gitignore
    assert ".codefence/audit.sqlite3" in gitignore


def test_does_not_duplicate_entry_if_already_present(repo):
    (repo / ".gitignore").write_text(".codefence/audit.sqlite3\n")
    cfg = CodeFenceConfig.load(str(repo))
    status = _ensure_gitignore_excludes_audit_db(str(repo), cfg)
    assert status is None  # nothing to do, already protected
    gitignore = (repo / ".gitignore").read_text()
    assert gitignore.count(".codefence/audit.sqlite3") == 1


def test_does_not_duplicate_if_whole_dir_already_ignored(repo):
    (repo / ".gitignore").write_text(".codefence/\n")
    cfg = CodeFenceConfig.load(str(repo))
    status = _ensure_gitignore_excludes_audit_db(str(repo), cfg)
    assert status is None


def test_does_not_exclude_policy_yaml(repo):
    """policy.yaml is the shared team 'Project Engineering Constitution'
    and must remain committable -- only the runtime audit state is excluded."""
    cfg = CodeFenceConfig.load(str(repo))
    _ensure_gitignore_excludes_audit_db(str(repo), cfg)
    gitignore = (repo / ".gitignore").read_text()
    assert "policy.yaml" not in gitignore


def test_noop_for_postgres_backend(repo):
    codefence_dir = repo / ".codefence"
    codefence_dir.mkdir()
    (codefence_dir / "policy.yaml").write_text(
        "audit:\n  backend: postgres\n  postgres_dsn: 'postgresql://fake/db'\n"
    )
    cfg = CodeFenceConfig.load(str(repo))
    status = _ensure_gitignore_excludes_audit_db(str(repo), cfg)
    assert status is None
    assert not (repo / ".gitignore").exists()  # no local file to protect, nothing created


def test_wal_and_journal_sidecar_files_also_covered(repo):
    cfg = CodeFenceConfig.load(str(repo))
    _ensure_gitignore_excludes_audit_db(str(repo), cfg)
    gitignore = (repo / ".gitignore").read_text()
    for suffix in ("-journal", "-wal", "-shm"):
        assert f".codefence/audit.sqlite3{suffix}" in gitignore


# --- CLI-level end-to-end, the exact scenario found live ---

def test_cli_init_protects_audit_db_from_accidental_commit(repo):
    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "init", "--path", str(repo)],
        check=True, capture_output=True, text=True,
    )
    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "plan", "confidential acquisition rate limiter", "--path", str(repo)],
        capture_output=True, text=True,
    )
    _git(repo, "add", "-A")
    result = subprocess.run(["git", "-C", str(repo), "diff", "--cached", "--name-only"], capture_output=True, text=True)
    staged_files = result.stdout.splitlines()

    assert ".codefence/audit.sqlite3" not in staged_files
    assert ".codefence/policy.yaml" in staged_files  # intentionally still committable


def test_cli_init_message_mentions_gitignore_update(repo):
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "init", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert ".gitignore" in result.stdout


def test_cli_init_retroactively_protects_repos_initialized_before_this_fix(repo):
    """Re-running `cf init` on an already-initialized repo (e.g. one set
    up before this protection existed) must still add the gitignore entry,
    not skip it just because the repo was already initialized."""
    codefence_dir = repo / ".codefence"
    codefence_dir.mkdir()
    (codefence_dir / "policy.yaml").write_text("security:\n  block_secrets: true\n")
    assert not (repo / ".gitignore").exists()

    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "init", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert "already initialized" in result.stdout.lower()
    assert (repo / ".gitignore").exists()
    assert ".codefence/audit.sqlite3" in (repo / ".gitignore").read_text()
