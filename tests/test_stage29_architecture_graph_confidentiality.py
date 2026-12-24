"""
Regression test for the most far-reaching finding across ten audit
rounds: build_architecture_graph() had zero awareness of the
Confidentiality Boundary. A file correctly classified BLOCKED
(secrets/vault.py, matching the secrets/** pattern) was parsed anyway,
and its class name leaked into to_summary_dict() with no filtering at
all.

The blast radius mattered more than the mechanism here, because this one
function backs FOUR separate consumers, all affected simultaneously:
  1. cf plan (Change Planner) -- would surface the secret symbol/file
     in its "reusable_symbols" / "likely_files" output.
  2. The LLM Reviewer's architecture_summary -- confirmed live, this
     would have been TRANSMITTED to Anthropic's actual API. Wrapping it
     in <untrusted_repo_content> tags (a prior session's fix) only stops
     the model treating it as an instruction; it does nothing to stop
     the data being sent to a third party in the first place.
  3. change_engine.py's duplication detection -- would surface the
     secret file's path/symbol name in decision reasons, which can be
     posted as a public GitHub PR comment via `cf ci`.
  4. security_engine.py's missing-auth-check scan -- would parse the
     blocked file's content just to check its functions for decorators.

Fixed at the single shared source (build_architecture_graph gained an
optional confidentiality_boundary parameter that skips blocked files
entirely, never opening or parsing them) rather than patching each of
the four consumers independently -- one fix protects all of them and
can't drift out of sync the way independently-duplicated logic could.
"""

import subprocess
import sys
import textwrap

import pytest

from codefence.config import CodeFenceConfig
from codefence.repo_intel import build_architecture_graph


def _write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content))


@pytest.fixture()
def repo_with_secret_class(tmp_path):
    _write(
        tmp_path / "secrets" / "vault.py",
        """
        class MasterEncryptionKeyRotator:
            \"\"\"Rotates the production master encryption key. NEVER expose.\"\"\"
            def rotate_master_key(self, vault_token):
                return "sk_live_super_secret_master_key_abc123"
        """,
    )
    _write(tmp_path / "app" / "__init__.py", "")
    _write(tmp_path / "app" / "routes.py", "def handle_ping():\n    return 'pong'\n")
    return tmp_path


def test_confidentiality_boundary_none_preserves_old_behavior(repo_with_secret_class):
    """Backward compatibility: calling without a boundary (as many
    existing tests/callers do) behaves exactly as before -- the filtering
    is opt-in via the parameter, not a silent behavior change for callers
    that don't pass one."""
    graph = build_architecture_graph(str(repo_with_secret_class))
    assert "MasterEncryptionKeyRotator" in graph.to_summary_dict()["classes"]


def test_confidentiality_boundary_excludes_blocked_file_entirely(repo_with_secret_class):
    cfg = CodeFenceConfig.load(str(repo_with_secret_class))
    boundary = cfg.build_confidentiality_boundary()
    graph = build_architecture_graph(str(repo_with_secret_class), confidentiality_boundary=boundary)

    summary = graph.to_summary_dict()
    assert "MasterEncryptionKeyRotator" not in summary["classes"]
    assert "secrets/vault.py" not in graph.files
    # the normal, non-secret file is still present and unaffected
    assert any("handle_ping" in r for r in summary["routes"]) or summary["num_functions"] >= 1


def test_llm_reviewer_prompt_never_contains_the_secret_symbol_when_filtered(repo_with_secret_class):
    """The actual live-confirmed leak: the class name would have been
    sent to the real LLM API. This proves it after the fix."""
    from codefence.llm_reviewer import build_review_prompt

    cfg = CodeFenceConfig.load(str(repo_with_secret_class))
    boundary = cfg.build_confidentiality_boundary()

    unfiltered = build_architecture_graph(str(repo_with_secret_class))
    filtered = build_architecture_graph(str(repo_with_secret_class), confidentiality_boundary=boundary)

    unfiltered_prompt = build_review_prompt("task", unfiltered.to_summary_dict(), "", "none")
    filtered_prompt = build_review_prompt("task", filtered.to_summary_dict(), "", "none")

    assert "MasterEncryptionKeyRotator" in unfiltered_prompt  # confirms the vulnerability was real
    assert "MasterEncryptionKeyRotator" not in filtered_prompt  # confirms the fix


# --- Every real pipeline consumer, end to end ---

@pytest.fixture()
def initialized_repo(tmp_path):
    _write(tmp_path / "app" / "__init__.py", "")
    _write(tmp_path / "app" / "routes.py", "def handle_ping():\n    return 'pong'\n")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "a@a.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "A"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)
    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "init", "--path", str(tmp_path)],
        check=True, capture_output=True, text=True,
    )
    # The secret file is added AFTER the commit, so it shows up as an
    # untracked/new file in the diff -- otherwise blocked_context (which
    # only tracks CHANGED files) would be empty regardless of whether the
    # confidentiality fix works, since there'd be nothing to diff at all.
    _write(
        tmp_path / "secrets" / "vault.py",
        """
        class MasterEncryptionKeyRotator:
            \"\"\"Rotates the production master encryption key. NEVER expose.\"\"\"
            def rotate_master_key(self, vault_token):
                return "sk_live_super_secret_master_key_abc123"
        """,
    )
    return tmp_path


def test_cf_plan_never_surfaces_the_secret_symbol(initialized_repo):
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "plan", "add a key rotation feature", "--path", str(initialized_repo)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert "MasterEncryptionKeyRotator" not in result.stdout
    assert "vault.py" not in result.stdout


def test_pipeline_baseline_graph_excludes_the_secret_file(initialized_repo, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    from codefence.pipeline import run_validation

    cfg = CodeFenceConfig.load(str(initialized_repo))
    result = run_validation(cfg, base_ref="HEAD", run_llm_review=False)

    # the file is correctly reported as blocked_context...
    blocked_paths = [b["path"] for b in result.findings["blocked_context"]]
    assert "secrets/vault.py" in blocked_paths
    # ...but its SYMBOL NAME must never appear anywhere in the output
    result_text = str(result.to_dict())
    assert "MasterEncryptionKeyRotator" not in result_text


def test_duplication_detection_never_references_the_secret_symbol(initialized_repo):
    """If an agent later adds a class that happens to resemble the secret
    one by name, the duplication finding must never expose the secret
    file/symbol as the 'existing' match -- because it was never in the
    baseline graph to match against in the first place."""
    _write(
        initialized_repo / "app" / "new_rotator.py",
        "class MasterEncryptionKeyRotator:\n    def rotate_master_key(self, x):\n        return True\n",
    )
    from codefence.change_engine import run_minimal_change_engine
    from codefence.git_integration import get_diff

    cfg = CodeFenceConfig.load(str(initialized_repo))
    diff = get_diff(str(initialized_repo), base_ref="HEAD")
    report = run_minimal_change_engine(str(initialized_repo), diff, cfg)

    # No duplication finding should reference secrets/vault.py, since it
    # was never in the baseline graph to be matched against.
    assert not any(d.existing_file == "secrets/vault.py" for d in report.duplications)


def test_cli_ci_pr_comment_never_leaks_the_secret_symbol(initialized_repo, monkeypatch):
    """The most publicly visible channel: a `cf ci` PR comment must never
    contain the secret file's symbol name."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "ci", "--path", str(initialized_repo)],
        capture_output=True, text=True,
    )
    assert "MasterEncryptionKeyRotator" not in result.stdout
