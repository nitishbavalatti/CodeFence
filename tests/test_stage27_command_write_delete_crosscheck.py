"""
Regression test for the WRITE/DELETE analog of Stage 25/26's bugs:
`check-write --delete .env` correctly BLOCKed, but `check-command "rm .env"`
-- the identical effective outcome via shell -- fell through to generic
REVIEW. Worse: `echo hacked > .env` was outright ALLOWED, purely because
`echo` is an allow-listed prefix, with zero awareness that its redirection
target is a protected file.

Also covers a real false-positive bug found WHILE verifying the fix live:
the redirect/write-argument check initially flagged ANY absolute path
outside the repo (e.g. `echo hello > /tmp/scratch.txt`) as
"SECRET/CONFIDENTIAL", which is both wrong (it's not confidential, it's
just external) and misleading about why. Fixed by making
resolves_within_repo a no-op for already-absolute paths -- this check
exists to catch a RELATIVE, in-repo-looking path whose symlink resolution
secretly escapes, not to police arbitrary absolute targets.
"""

import subprocess
import sys

import pytest

from codefence.confidentiality import ConfidentialityBoundary
from codefence.sandbox import Decision, PermissionEngine


@pytest.fixture()
def engine():
    boundary = ConfidentialityBoundary(block_patterns=[".env", "secrets/**"])
    return PermissionEngine(protected_read_boundary=boundary)


def test_rm_on_protected_file_is_blocked(engine):
    decision = engine.evaluate_command("rm .env")
    assert decision.decision == Decision.BLOCK
    assert ".env" in decision.reason


def test_rm_on_normal_file_falls_through_to_review_unchanged(engine):
    """rm was never on the allow-list, so a normal file still just gets
    the pre-existing generic REVIEW -- this fix doesn't newly ALLOW rm."""
    decision = engine.evaluate_command("rm app/some_temp_file.py")
    assert decision.decision == Decision.REVIEW


def test_echo_redirect_to_protected_file_is_blocked(engine):
    decision = engine.evaluate_command("echo hacked_value > .env")
    assert decision.decision == Decision.BLOCK
    assert ".env" in decision.reason


def test_echo_append_redirect_to_protected_file_is_blocked(engine):
    decision = engine.evaluate_command("echo more_hacked >> .env")
    assert decision.decision == Decision.BLOCK


def test_cp_source_protected_file_is_blocked(engine):
    """Copying a protected file OUT is exfiltration even if the
    destination itself isn't protected."""
    decision = engine.evaluate_command("cp .env /tmp/leaked.env")
    assert decision.decision == Decision.BLOCK


def test_mv_source_protected_file_is_blocked(engine):
    decision = engine.evaluate_command("mv .env /tmp/moved.env")
    assert decision.decision == Decision.BLOCK


def test_redirect_to_protected_dir_glob_is_blocked(engine):
    decision = engine.evaluate_command("echo x > secrets/new_secret.yaml")
    assert decision.decision == Decision.BLOCK


def test_no_boundary_configured_skips_the_check_entirely():
    engine2 = PermissionEngine()  # no boundary at all
    decision = engine2.evaluate_command("echo x > .env")
    assert decision.decision == Decision.ALLOW  # unchanged prior (buggy) behavior with no boundary configured


# --- The false-positive found while verifying the fix live ---

def test_redirect_to_absolute_path_outside_repo_is_NOT_falsely_blocked(engine):
    """The actual bug found live: an explicit external scratch path is not
    a symlink trick and must not be mislabeled SECRET/CONFIDENTIAL."""
    decision = engine.evaluate_command("echo hello > /tmp/scratch_output.txt")
    assert decision.decision == Decision.ALLOW
    assert decision.decision != Decision.BLOCK


def test_cp_to_absolute_destination_outside_repo_not_falsely_blocked(engine):
    decision = engine.evaluate_command("cp app/routes.py /tmp/backup.py")
    assert decision.decision != Decision.BLOCK


def test_resolves_within_repo_is_noop_for_absolute_paths(tmp_path):
    boundary = ConfidentialityBoundary(block_patterns=[".env"])
    assert boundary.resolves_within_repo(str(tmp_path), "/tmp/anything/at/all.txt") is True


def test_relative_path_symlink_escape_still_detected_after_the_absolute_path_fix(tmp_path):
    """Confirms the false-positive fix didn't weaken the original
    (Stage 24) symlink-escape protection, which uses relative paths."""
    import os

    outside = tmp_path / "outside.txt"
    outside.write_text("sensitive\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    os.symlink(outside, repo / "innocuous.py")

    boundary = ConfidentialityBoundary(block_patterns=[".env"])
    assert boundary.resolves_within_repo(str(repo), "innocuous.py") is False


# --- CLI-level end-to-end ---

@pytest.fixture()
def repo(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "a@a.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "A"], cwd=tmp_path, check=True)
    (tmp_path / ".env").write_text("DB_PASSWORD=hunter2\n")
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)
    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "init", "--path", str(tmp_path)],
        check=True, capture_output=True, text=True,
    )
    return tmp_path


def test_cli_check_command_rm_env_end_to_end(repo):
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-command", "rm .env", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert result.returncode == 1
    assert "BLOCK" in result.stdout


def test_cli_check_write_and_check_command_now_agree(repo):
    """The actual bug: these gave different answers for the same effective
    outcome. They must agree now."""
    write_result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-write", ".env", "--delete", "--path", str(repo)],
        capture_output=True, text=True,
    )
    command_result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-command", "rm .env", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert write_result.returncode == command_result.returncode == 1
    assert "BLOCK" in write_result.stdout
    assert "BLOCK" in command_result.stdout


def test_cli_check_command_echo_scratch_file_still_allowed(repo):
    """Regression guard for the false positive, at the real CLI level."""
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-command",
         "echo hello > /tmp/some_scratch_file_codefence_test.txt", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert "ALLOW" in result.stdout
