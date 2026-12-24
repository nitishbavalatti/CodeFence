import subprocess
import textwrap

import pytest

from codefence.confidentiality import Classification, ConfidentialityBoundary
from codefence.config import CodeFenceConfig
from codefence.pipeline import run_validation


def test_public_tier_matches_readme_and_license():
    boundary = ConfidentialityBoundary(block_patterns=[])
    assert boundary.classify_path("README.md").classification == Classification.PUBLIC
    assert boundary.classify_path("LICENSE").classification == Classification.PUBLIC
    assert boundary.classify_path("CONTRIBUTING.md").classification == Classification.PUBLIC


def test_public_tier_does_not_swallow_arbitrary_markdown():
    """A narrow deliberate choice: *.md is NOT globally public, only the
    well-known root doc filenames are -- an internal design doc can be
    markdown too."""
    boundary = ConfidentialityBoundary(block_patterns=[])
    decision = boundary.classify_path("docs/internal-design-notes.md")
    assert decision.classification == Classification.INTERNAL


def test_confidential_tier_is_allowed_but_distinct_from_internal():
    boundary = ConfidentialityBoundary(block_patterns=[".env"], sensitive_patterns=["docs/internal/**"])
    decision = boundary.classify_path("docs/internal/roadmap.md")
    assert decision.classification == Classification.CONFIDENTIAL
    assert decision.allowed is True  # still readable -- just flagged, not blocked
    assert boundary.is_confidential("docs/internal/roadmap.md") is True
    assert boundary.is_confidential("app/routes.py") is False


def test_secret_tier_still_takes_precedence_over_sensitive_and_public():
    """If a path somehow matches both a block pattern and a sensitive/public
    pattern, SECRET (blocked) must win -- confidentiality is a strict
    hierarchy, not a coin flip."""
    boundary = ConfidentialityBoundary(
        block_patterns=["README_SECRET.md"],
        sensitive_patterns=["README_SECRET.md"],
        public_patterns=["README_SECRET.md"],
    )
    decision = boundary.classify_path("README_SECRET.md")
    assert decision.classification == Classification.SECRET
    assert decision.allowed is False


def test_ordinary_internal_file_unaffected_by_new_tiers():
    boundary = ConfidentialityBoundary(block_patterns=[".env"])
    decision = boundary.classify_path("app/routes.py")
    assert decision.classification == Classification.INTERNAL
    assert decision.allowed is True


def test_config_sensitive_patterns_wired_through(tmp_path):
    codefence_dir = tmp_path / ".codefence"
    codefence_dir.mkdir()
    (codefence_dir / "policy.yaml").write_text(
        "confidentiality:\n  sensitive_patterns:\n    - 'docs/internal/**'\n"
    )
    cfg = CodeFenceConfig.load(str(tmp_path))
    boundary = cfg.build_confidentiality_boundary()
    assert boundary.is_confidential("docs/internal/plan.md")


def test_public_patterns_override_via_config(tmp_path):
    codefence_dir = tmp_path / ".codefence"
    codefence_dir.mkdir()
    (codefence_dir / "policy.yaml").write_text(
        "confidentiality:\n  public_patterns:\n    - 'PUBLIC_DOCS/**'\n"
    )
    cfg = CodeFenceConfig.load(str(tmp_path))
    boundary = cfg.build_confidentiality_boundary()
    # explicit override replaces the built-in defaults entirely
    assert boundary.classify_path("PUBLIC_DOCS/x.txt").classification == Classification.PUBLIC
    assert boundary.classify_path("README.md").classification == Classification.INTERNAL


# --- Audit: blocked access gets its own dedicated event type ---

def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content))


@pytest.fixture()
def repo(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "a@a.com")
    _git(tmp_path, "config", "user.name", "A")
    _write(tmp_path / "app" / "__init__.py", "")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "init")
    cfg = CodeFenceConfig.load(str(tmp_path))
    cfg.write_default()
    return tmp_path


def test_scan_emits_dedicated_blocked_access_audit_event(repo):
    _write(repo / ".env", "DB_PASSWORD=hunter2verysecret\n")
    cfg = CodeFenceConfig.load(str(repo))
    run_validation(cfg, base_ref="HEAD", run_llm_review=False)

    from codefence.audit import get_audit_log

    events = get_audit_log(cfg).all_events()
    blocked_events = [e for e in events if e["event_type"] == "blocked_access"]
    assert len(blocked_events) == 1
    assert blocked_events[0]["detail"]["path"] == ".env"


def test_scan_decision_audit_event_includes_blocked_paths_field(repo):
    _write(repo / ".env", "DB_PASSWORD=hunter2verysecret\n")
    cfg = CodeFenceConfig.load(str(repo))
    run_validation(cfg, base_ref="HEAD", run_llm_review=False)

    from codefence.audit import get_audit_log

    events = get_audit_log(cfg).all_events()
    scan_events = [e for e in events if e["event_type"] == "scan_decision"]
    assert len(scan_events) == 1
    assert ".env" in scan_events[0]["detail"]["blocked_paths"]


def test_confidential_touch_surfaces_as_informational_reason(repo):
    codefence_dir = repo / ".codefence"
    (codefence_dir / "policy.yaml").write_text(
        "confidentiality:\n  sensitive_patterns:\n    - 'docs/internal/**'\n"
    )
    _write(repo / "docs" / "internal" / "roadmap.md", "some internal plan\n")
    _write(repo / "tests" / "test_x.py", "def test_x():\n    assert True\n")
    cfg = CodeFenceConfig.load(str(repo))
    result = run_validation(cfg, base_ref="HEAD", run_llm_review=False)

    assert any("CONFIDENTIAL" in r for r in result.reasons)
    # a confidential touch alone should not block the change
    assert result.decision == "APPROVE"
