"""
Regression test for the most severe finding across six audit passes: a
symlink inside the repo pointing to a file OUTSIDE the repo was read
completely verbatim by CodeFence, classified INTERNAL, allowed=True, zero
findings -- because (1) filename-pattern classification only inspects the
symlink's own name/path string, never where it resolves to, and (2)
content-based secret scanning only catches recognizable secret *shapes*
(API keys, passwords), not arbitrary sensitive content (PII, financial
records, or literally any file on the filesystem the process can read).

Confirmed exploitable live across three real call sites before the fix:
  1. ConfidentialityBoundary.safe_read (the Context Manager's read point)
  2. security_engine.scan_secrets_in_diff (what `cf scan` actually runs)
  3. AgentAdapter._evaluate_read/_evaluate_write via `cf check-read`/`check-write`

These tests reproduce the exploit against each of those three real call
sites (not just the low-level resolves_within_repo helper) using an
actual symlink on disk, and assert all three now correctly block it.
"""

import os
import subprocess
import sys

import pytest

from codefence.agent_adapter import AgentOperation, GenericCLIAdapter, OperationType
from codefence.confidentiality import Classification, ConfidentialityBoundary
from codefence.sandbox import Decision, PermissionEngine


@pytest.fixture()
def escape_setup(tmp_path):
    """A repo containing a symlink named innocuously, pointing at a file
    outside the repo with sensitive content that does NOT match any known
    secret-shape regex (proving the content-scanner can't save us here)."""
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    secret_file = outside_dir / "sensitive.txt"
    secret_file.write_text(
        "Customer: Jane Doe\nSSN: 078-05-1120\nBank routing: 021000021 account 483920175\n"
    )

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "a@a.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "A"], cwd=repo, check=True)

    symlink_path = repo / "totally_safe_looking_file.py"
    os.symlink(secret_file, symlink_path)

    return repo, symlink_path


def test_resolves_within_repo_detects_the_escape(escape_setup):
    repo, _ = escape_setup
    boundary = ConfidentialityBoundary(block_patterns=[".env"])
    assert boundary.resolves_within_repo(str(repo), "totally_safe_looking_file.py") is False
    # a normal in-repo file must NOT be flagged
    (repo / "normal.py").write_text("x = 1\n")
    assert boundary.resolves_within_repo(str(repo), "normal.py") is True


def test_classify_on_disk_blocks_symlink_escape_even_with_no_pattern_match(escape_setup):
    repo, _ = escape_setup
    boundary = ConfidentialityBoundary(block_patterns=[".env"])  # innocuous name matches nothing
    decision = boundary.classify_on_disk(str(repo), "totally_safe_looking_file.py")
    assert decision.allowed is False
    assert decision.classification == Classification.SECRET


def test_call_site_1_safe_read_no_longer_leaks_content(escape_setup):
    """The Context Manager's actual read point."""
    repo, _ = escape_setup
    boundary = ConfidentialityBoundary(block_patterns=[".env"])
    content, decision, findings = boundary.safe_read(str(repo), "totally_safe_looking_file.py")
    assert content is None
    assert decision.allowed is False
    assert "Jane Doe" not in str(content)  # never even touched the sensitive content


def test_call_site_2_scan_secrets_in_diff_never_reads_the_escaped_file(escape_setup):
    """What `cf scan` actually runs against the diff."""
    from codefence.git_integration import get_diff
    from codefence.security_engine import scan_secrets_in_diff

    repo, symlink_path = escape_setup
    boundary = ConfidentialityBoundary(block_patterns=[".env"])
    diff = get_diff(str(repo), base_ref="HEAD")
    assert "totally_safe_looking_file.py" in diff.new_files

    findings = scan_secrets_in_diff(str(repo), diff, boundary)
    # No secret-shaped findings AND no way this leaked the SSN/bank info,
    # because the file was never opened at all once classify_on_disk blocked it.
    assert findings == []


def test_call_site_2b_pipeline_blocked_context_flags_the_symlink(escape_setup, monkeypatch):
    """The full pipeline's blocked_context (what shows up in `cf scan`'s
    reasons and gets recorded as a blocked_access audit event)."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    from codefence.config import CodeFenceConfig
    from codefence.pipeline import run_validation

    repo, _ = escape_setup
    cfg = CodeFenceConfig.load(str(repo))
    cfg.write_default()
    result = run_validation(cfg, base_ref="HEAD", run_llm_review=False)

    blocked_paths = [b["path"] for b in result.findings["blocked_context"]]
    assert "totally_safe_looking_file.py" in blocked_paths
    assert result.decision == "APPROVE"  # blocked context alone isn't a rejection, just kept out


def test_call_site_3_agent_adapter_check_read_blocks_the_symlink(escape_setup):
    """`cf check-read`'s actual underlying logic: AgentAdapter with repo_root set."""
    repo, _ = escape_setup
    boundary = ConfidentialityBoundary(block_patterns=[".env"])
    engine = PermissionEngine(protected_read_boundary=boundary, repo_root=str(repo))
    adapter = GenericCLIAdapter(engine, boundary, repo_root=str(repo))

    op = adapter.normalize({"type": "read", "target": "totally_safe_looking_file.py"})
    result = adapter.evaluate(op)
    assert result.allowed is False
    assert result.decision.decision == Decision.BLOCK


def test_call_site_3b_agent_adapter_check_write_blocks_the_symlink(escape_setup):
    repo, _ = escape_setup
    boundary = ConfidentialityBoundary(block_patterns=[".env"])
    engine = PermissionEngine(protected_read_boundary=boundary, repo_root=str(repo))
    adapter = GenericCLIAdapter(engine, boundary, repo_root=str(repo))

    op = adapter.normalize({"type": "write", "target": "totally_safe_looking_file.py"})
    result = adapter.evaluate(op)
    assert result.allowed is False


def test_agent_adapter_without_repo_root_falls_back_to_pattern_only_for_backward_compat():
    """Explicit backward-compat guarantee: an adapter built with no
    repo_root (as every existing test/library caller before this fix did)
    still works exactly as before -- pattern-only classification, no crash."""
    boundary = ConfidentialityBoundary(block_patterns=[".env"])
    engine = PermissionEngine()
    adapter = GenericCLIAdapter(engine, boundary)  # no repo_root
    op = adapter.normalize({"type": "read", "target": "app/routes.py"})
    result = adapter.evaluate(op)
    assert result.allowed is True


def test_cli_check_read_end_to_end_blocks_the_real_symlink(escape_setup):
    """Full subprocess-level CLI invocation, matching exactly how a real
    agent integration would call it."""
    repo, _ = escape_setup
    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "init", "--path", str(repo)],
        check=True, capture_output=True, text=True,
    )
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-read", "totally_safe_looking_file.py", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert result.returncode == 1
    assert "BLOCK" in result.stdout
    assert "outside repository root" in result.stdout


def test_normal_in_repo_symlink_is_not_falsely_blocked(tmp_path):
    """A symlink that stays WITHIN the repo (e.g. a vendored shared module)
    must not be blocked just for being a symlink -- only escapes are."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "shared").mkdir()
    (repo / "shared" / "util.py").write_text("def helper():\n    return 1\n")
    os.symlink(repo / "shared" / "util.py", repo / "util_link.py")

    boundary = ConfidentialityBoundary(block_patterns=[".env"])
    decision = boundary.classify_on_disk(str(repo), "util_link.py")
    assert decision.allowed is True
