"""
Regression test for a real inconsistency: `check-read .env` correctly
BLOCKed, but `check-command "cat .env"` -- which achieves the exact same
effective outcome, an agent reading .env's content -- was ALLOWED with
zero cross-reference to the Confidentiality Boundary. Any agent
integration faithfully calling check-command before every shell command
would still be able to read .env by running `cat .env`, undermining the
symlink-escape fix from the previous session and the Confidentiality
Boundary generally.

Explicitly scoped as a heuristic, not a comprehensive parser: these tests
also confirm what it does NOT catch, so the limitation is documented in
code, not just assumed.
"""

import subprocess
import sys

import pytest

from codefence.confidentiality import ConfidentialityBoundary
from codefence.sandbox import Decision, PermissionEngine


@pytest.fixture()
def boundary():
    return ConfidentialityBoundary(block_patterns=[".env", "secrets/**"])


def test_cat_on_protected_file_is_blocked(boundary):
    engine = PermissionEngine(protected_read_boundary=boundary)
    decision = engine.evaluate_command("cat .env")
    assert decision.decision == Decision.BLOCK
    assert ".env" in decision.reason


def test_cat_on_normal_file_still_allowed(boundary):
    engine = PermissionEngine(protected_read_boundary=boundary)
    decision = engine.evaluate_command("cat app/routes.py")
    assert decision.decision == Decision.ALLOW


def test_grep_on_protected_file_is_blocked(boundary):
    engine = PermissionEngine(protected_read_boundary=boundary)
    decision = engine.evaluate_command("grep PASSWORD .env")
    assert decision.decision == Decision.BLOCK


def test_head_and_tail_on_protected_file_blocked(boundary):
    engine = PermissionEngine(protected_read_boundary=boundary)
    assert engine.evaluate_command("head .env").decision == Decision.BLOCK
    assert engine.evaluate_command("tail -n 5 .env").decision == Decision.BLOCK


def test_git_show_ref_style_path_is_blocked(boundary):
    engine = PermissionEngine(protected_read_boundary=boundary)
    decision = engine.evaluate_command("git show HEAD:.env")
    assert decision.decision == Decision.BLOCK


def test_git_show_normal_file_still_allowed(boundary):
    engine = PermissionEngine(protected_read_boundary=boundary)
    decision = engine.evaluate_command("git show HEAD:app/routes.py")
    assert decision.decision == Decision.ALLOW


def test_protected_dir_glob_blocked_via_cat(boundary):
    engine = PermissionEngine(protected_read_boundary=boundary)
    decision = engine.evaluate_command("cat secrets/db.yaml")
    assert decision.decision == Decision.BLOCK


def test_unrelated_command_not_affected_by_confidentiality_check(boundary):
    """Commands not in the file-reading set (e.g. pytest, git status) must
    not be affected by this check at all, even if ".env" appears as a
    substring somewhere unrelated."""
    engine = PermissionEngine(protected_read_boundary=boundary)
    decision = engine.evaluate_command("pytest -q")
    assert decision.decision == Decision.ALLOW


def test_no_boundary_configured_skips_the_check_entirely():
    """Backward compatibility: an engine with no protected_read_boundary
    behaves exactly as before this fix."""
    engine = PermissionEngine()  # no boundary at all
    decision = engine.evaluate_command("cat .env")
    assert decision.decision == Decision.ALLOW  # unchanged prior behavior


def test_symlink_escape_via_cat_also_caught_when_repo_root_set(boundary, tmp_path):
    """Combines with the previous session's symlink-escape fix: cat'ing a
    symlink that resolves outside the repo must also be blocked, not just
    named-pattern matches."""
    import os

    outside = tmp_path / "outside.txt"
    outside.write_text("sensitive\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    os.symlink(outside, repo / "innocuous.py")

    engine = PermissionEngine(protected_read_boundary=boundary, repo_root=str(repo))
    decision = engine.evaluate_command("cat innocuous.py")
    assert decision.decision == Decision.BLOCK


# --- Explicitly documenting what this heuristic does NOT catch ---

def test_KNOWN_LIMITATION_shell_pipe_can_still_bypass(boundary):
    """Documents a real, known limitation rather than hiding it: this is a
    heuristic on shlex-tokenized simple commands, not a shell parser. A
    pipe to another interpreter is not currently recognized. This test
    exists so the gap is visible and intentional, not accidentally
    'fixed' by a future change without anyone noticing the tradeoff."""
    engine = PermissionEngine(protected_read_boundary=boundary)
    decision = engine.evaluate_command("python3 -c \"print(open('.env').read())\"")
    # Not blocked by this heuristic -- falls through to REVIEW (not on the
    # allow-list either), so a human still has to approve it, but it is
    # NOT automatically caught as a confidentiality violation the way a
    # plain `cat .env` now is.
    assert decision.decision == Decision.REVIEW


# --- CLI-level end-to-end ---

@pytest.fixture()
def repo(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "a@a.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "A"], cwd=tmp_path, check=True)
    (tmp_path / ".env").write_text("DB_PASSWORD=hunter2\n")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "routes.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)
    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "init", "--path", str(tmp_path)],
        check=True, capture_output=True, text=True,
    )
    return tmp_path


def test_cli_check_command_cat_env_end_to_end(repo):
    """Full subprocess-level CLI invocation -- the exact scenario found live."""
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-command", "cat .env", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert result.returncode == 1
    assert "BLOCK" in result.stdout
    assert ".env" in result.stdout


def test_cli_check_read_and_check_command_now_agree(repo):
    """The actual bug: these two used to give different answers for the
    same effective operation. They must agree now."""
    read_result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-read", ".env", "--path", str(repo)],
        capture_output=True, text=True,
    )
    command_result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-command", "cat .env", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert read_result.returncode == command_result.returncode == 1
    assert "BLOCK" in read_result.stdout
    assert "BLOCK" in command_result.stdout


def test_cli_check_command_normal_file_unaffected(repo):
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-command", "cat app/routes.py", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert "ALLOW" in result.stdout
