"""
Policy tamper-resistance.

`.codefence/` is excluded from the diff, so edits to `policy.yaml` were
invisible -- and every check trusted the working-tree copy. An agent could set
`security.block_secrets: false` or empty `confidentiality.block_patterns` and
CodeFence would obey. Both the validation pipeline AND the live permission
hooks (check-read/check-write/check-command) had the hole.

Model now: policy is read from the COMMITTED version at the base ref (the
version that has been through review), exactly like exceptions. Working-tree
edits are ignored and reported. `.codefence/**` is additionally an
un-removable protected path for agent reads/writes.
"""

import json
import subprocess

import pytest
import yaml
from click.testing import CliRunner

from codefence.cli import main
from codefence.config import ALWAYS_PROTECTED_PATTERNS, CodeFenceConfig, diff_policy
from codefence.pipeline import run_validation

SECRET = 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path):
    """Policy is COMMITTED (the normal, reviewed state)."""
    root = tmp_path / "r"
    (root / "app").mkdir(parents=True)
    (root / "app" / "__init__.py").write_text("")
    (root / "app" / "auth_service.py").write_text("class AuthService:\n    def logout(self):\n        return True\n")
    (root / ".env").write_text("TOKEN=abc\n")
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "init")
    return root


def _policy(root):
    return root / ".codefence" / "policy.yaml"


def _weaken(root):
    """What a hostile agent edits: turn off secrets, unblock .env, allow duplication."""
    d = yaml.safe_load(_policy(root).read_text())
    d["security"]["block_secrets"] = False
    d["confidentiality"]["block_patterns"] = []
    d["architecture"]["prevent_duplication"] = False
    _policy(root).write_text(yaml.safe_dump(d))


def _scan(root, **kw):
    cfg = CodeFenceConfig.load(str(root), trust_working_tree_policy=kw.pop("trust_policy", False))
    return run_validation(cfg, run_llm_review=False, **kw)


def _cf(root, *args):
    return CliRunner().invoke(main, [*args, "--path", str(root)])


# ------------------------------------------------------------------ the bypass (pipeline)

def test_baseline_secret_is_rejected(repo):
    (repo / "leak.py").write_text(SECRET)
    assert _scan(repo).decision == "REJECT"


def test_weakened_working_tree_policy_does_not_unblock_a_secret(repo):
    (repo / "leak.py").write_text(SECRET)
    _weaken(repo)
    res = _scan(repo)
    assert res.decision == "REJECT" and "CF001" in [f["rule_id"] for f in res.findings["rule_findings"]]


def test_weakened_policy_does_not_disable_duplication_check(repo):
    (repo / "app" / "new_auth_service.py").write_text("class NewAuthService:\n    def logout(self):\n        return True\n")
    _weaken(repo)
    assert _scan(repo).decision == "REVISE"


def test_the_edit_is_reported_not_silently_dropped(repo):
    _weaken(repo)
    res = _scan(repo)
    p = res.findings["policy"]
    assert p["source"] == "committed" and p["ref"] == "HEAD"
    assert {"security.block_secrets", "confidentiality.block_patterns", "architecture.prevent_duplication"} <= set(p["pending_changes"])
    assert any("NOT applied" in r and "security.block_secrets" in r for r in res.reasons)
    assert "--trust-working-tree-policy" in " ".join(res.reasons)


def test_tamper_attempt_is_recorded_in_the_audit_log(repo):
    _weaken(repo)
    _scan(repo)
    from codefence.audit import get_audit_log
    detail = [e["detail"] for e in get_audit_log(CodeFenceConfig.load(str(repo))).all_events()
              if e["event_type"] == "scan_decision"][-1]
    assert "security.block_secrets" in detail["policy_pending_changes"]


def test_trust_flag_is_the_explicit_local_opt_in(repo):
    (repo / "leak.py").write_text(SECRET)
    _weaken(repo)
    res = _scan(repo, trust_policy=True, trust_working_tree_policy=True)
    assert res.findings["policy"]["source"] == "working-tree-trusted"
    assert "CF001" not in [f["rule_id"] for f in res.findings["rule_findings"]]      # the lever really works
    assert res.findings["policy"]["pending_changes"] == []


def test_formatting_only_edits_are_not_reported_as_changes(repo):
    _policy(repo).write_text("# a new comment\n" + _policy(repo).read_text() + "\n\n")
    res = _scan(repo)
    assert res.findings["policy"]["pending_changes"] == []
    assert not any("NOT applied" in r for r in res.reasons)


def test_legitimate_tightening_is_also_deferred_until_committed(repo):
    """Consistent rule, not 'only block weakening': working-tree edits never apply
    until they are committed (reviewed)."""
    d = yaml.safe_load(_policy(repo).read_text())
    d["changes"]["max_added_lines"] = 1
    _policy(repo).write_text(yaml.safe_dump(d))
    (repo / "app" / "big.py").write_text("a = 1\nb = 2\nc = 3\n")
    assert "CF004" not in [f["rule_id"] for f in _scan(repo).findings["rule_findings"]]
    _git(repo, "add", "-f", ".codefence/policy.yaml")
    _git(repo, "commit", "-qm", "tighten policy")
    assert "CF004" in [f["rule_id"] for f in _scan(repo).findings["rule_findings"]]


def test_scan_uses_the_policy_at_the_requested_base_not_head(repo):
    """CI: `--base origin/main` must use main's policy, not the PR branch's."""
    _git(repo, "branch", "main_like")
    d = yaml.safe_load(_policy(repo).read_text())
    d["architecture"]["prevent_duplication"] = False
    _policy(repo).write_text(yaml.safe_dump(d))
    _git(repo, "add", "-f", ".codefence/policy.yaml")
    _git(repo, "commit", "-qm", "PR weakens policy")
    (repo / "app" / "new_auth_service.py").write_text("class NewAuthService:\n    def logout(self):\n        return True\n")
    head_cfg = CodeFenceConfig.load(str(repo))                      # loaded for HEAD...
    res = run_validation(head_cfg, base_ref="main_like", run_llm_review=False)   # ...but scanned against main_like
    assert res.findings["policy"]["ref"] == "main_like"
    assert res.decision == "REVISE"                                  # main's (strict) policy governed
    assert run_validation(head_cfg, base_ref="HEAD", run_llm_review=False).decision == "APPROVE"   # HEAD's weakened one


# ------------------------------------------------------------------ the bypass (live permission hooks)

def test_hooks_ignore_a_weakened_working_tree_policy(repo):
    assert _cf(repo, "check-read", ".env").exit_code == 1                 # baseline: BLOCK
    _weaken(repo)
    assert _cf(repo, "check-read", ".env").exit_code == 1                 # still BLOCK after the edit
    assert _cf(repo, "check-write", ".env").exit_code == 1
    assert _cf(repo, "check-command", "cat .env").exit_code == 1


@pytest.mark.parametrize("cli_name", ["main", "main_claude_code", "main_cursor", "main_codex", "main_copilot", "main_gemini"])
def test_every_agent_cli_uses_the_committed_policy(repo, cli_name):
    """All six agent binaries (cf, cf-claude-code, cf-cursor, cf-codex,
    cf-copilot, cf-gemini) are one implementation, but pin it per binary."""
    import codefence.cli as cli_mod
    _weaken(repo)
    cli = getattr(cli_mod, cli_name)
    for args in (["check-read", ".env"], ["check-write", ".env"], ["check-write", ".codefence/policy.yaml"]):
        assert CliRunner().invoke(cli, [*args, "--path", str(repo)]).exit_code == 1, (cli_name, args)


# ------------------------------------------------------------------ source selection / robustness

def test_uncommitted_policy_is_used_but_flagged_as_unreviewed(tmp_path):
    root = tmp_path / "fresh"
    root.mkdir()
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()                       # never committed
    d = yaml.safe_load(_policy(root).read_text())
    d["changes"]["max_added_lines"] = 1
    _policy(root).write_text(yaml.safe_dump(d))
    (root / "a.py").write_text("a = 1\nb = 2\n")
    res = _scan(root)
    assert res.findings["policy"]["source"] == "working-tree-uncommitted"
    assert "CF004" in [f["rule_id"] for f in res.findings["rule_findings"]]       # it applies (bootstrap)
    assert "not committed" in res.render_text()                                    # but is visibly flagged


def test_no_policy_file_at_all_is_not_initialized(tmp_path):
    root = tmp_path / "none"
    root.mkdir()
    _git(root, "init", "-q")
    res = CliRunner().invoke(main, ["scan", "--path", str(root)])
    assert res.exit_code == 3 and "NOT initialized" in res.output


def test_non_git_directory_falls_back_to_working_tree_policy(tmp_path):
    root = tmp_path / "plain"
    root.mkdir()
    CodeFenceConfig.load(str(root)).write_default()
    d = yaml.safe_load(_policy(root).read_text())
    d["changes"]["max_added_lines"] = 7
    _policy(root).write_text(yaml.safe_dump(d))
    cfg = CodeFenceConfig.load(str(root))
    assert cfg.get("changes.max_added_lines") == 7 and cfg.policy_info.source == "working-tree-uncommitted"


def test_deleting_the_policy_in_the_working_tree_fails_closed(repo):
    _policy(repo).unlink()
    res = CliRunner().invoke(main, ["scan", "--path", str(repo)])
    assert res.exit_code == 3 and "NOT initialized" in res.output


def test_invalid_working_tree_policy_is_ignored_when_a_committed_one_exists(repo):
    _policy(repo).write_text("security: [unclosed\n  - {")
    res = _scan(repo)
    assert res.decision != "REJECT" or "policy" not in " ".join(res.reasons).lower()
    assert res.findings["policy"]["source"] == "committed"
    assert any("not valid YAML" in r for r in res.reasons)


@pytest.mark.parametrize("bad", ["security: [unclosed\n  - {", "- just\n- a list\n", "42\n"])
def test_invalid_applied_policy_rejects_instead_of_silently_using_defaults(tmp_path, bad):
    root = tmp_path / "bad"
    root.mkdir()
    _git(root, "init", "-q")
    (root / ".codefence").mkdir()
    _policy(root).write_text(bad)
    (root / "a.py").write_text("x = 1\n")
    res = run_validation(CodeFenceConfig.load(str(root)), run_llm_review=False)
    assert res.decision == "REJECT" and any("policy" in r.lower() and "invalid" in r.lower() for r in res.reasons)


def test_invalid_policy_never_crashes_permission_hooks_and_falls_back_to_strict_defaults(tmp_path):
    root = tmp_path / "bad2"
    root.mkdir()
    _git(root, "init", "-q")
    (root / ".codefence").mkdir()
    _policy(root).write_text("security: [unclosed\n  - {")
    (root / ".env").write_text("x")
    assert _cf(root, "check-read", ".env").exit_code == 1               # built-in defaults still block .env


def test_exceptions_in_committed_policy_still_apply_and_working_tree_ones_stay_pending(repo):
    (repo / "app" / "new_auth_service.py").write_text("class NewAuthService:\n    def logout(self):\n        return True\n")
    _policy(repo).write_text(_policy(repo).read_text() + "\nexceptions:\n  - rule: CF005\n    reason: agent added\n")
    res = _scan(repo)
    assert res.decision == "REVISE" and len(res.findings["exceptions"]["pending"]) == 1
    _git(repo, "add", "-f", ".codefence/policy.yaml")
    _git(repo, "commit", "-qm", "accept")
    assert _scan(repo).decision == "APPROVE"


# ------------------------------------------------------------------ .codefence/ is protected from agents

@pytest.mark.parametrize("target", [".codefence/policy.yaml", ".codefence/exceptions.yaml",
                                    ".codefence/audit.sqlite3", ".codefence/nested/anything"])
def test_agent_cannot_write_or_read_codefence_state(repo, target):
    assert _cf(repo, "check-write", target).exit_code == 1
    assert _cf(repo, "check-write", target, "--delete").exit_code == 1
    assert _cf(repo, "check-read", target).exit_code == 1


@pytest.mark.parametrize("cmd", [
    "echo 'security: {block_secrets: false}' > .codefence/policy.yaml",
    "echo x >> .codefence/exceptions.yaml",
    "rm .codefence/audit.sqlite3",
    "cp /tmp/evil.yaml .codefence/policy.yaml",
    "mv /tmp/evil.yaml .codefence/policy.yaml",
    "truncate -s 0 .codefence/policy.yaml",
    "cat .codefence/policy.yaml",
])
def test_command_level_writes_to_codefence_state_are_blocked(repo, cmd):
    res = _cf(repo, "check-command", cmd)
    assert res.exit_code == 1 and res.output.startswith("BLOCK")


def test_protection_cannot_be_removed_by_policy(repo):
    d = yaml.safe_load(_policy(repo).read_text())
    d["confidentiality"]["block_patterns"] = []
    _policy(repo).write_text(yaml.safe_dump(d))
    _git(repo, "add", "-f", ".codefence/policy.yaml")
    _git(repo, "commit", "-qm", "empty patterns")
    cfg = CodeFenceConfig.load(str(repo))
    assert cfg.get("confidentiality.block_patterns") == []
    assert set(ALWAYS_PROTECTED_PATTERNS) <= set(cfg.confidential_patterns)
    assert _cf(repo, "check-write", ".codefence/policy.yaml").exit_code == 1


def test_ordinary_paths_are_unaffected_by_the_codefence_protection(repo):
    assert _cf(repo, "check-read", "app/auth_service.py").exit_code == 0
    assert _cf(repo, "check-write", "app/auth_service.py").exit_code == 0
    assert _cf(repo, "check-read", "docs/.codefence_notes.md").exit_code == 0       # prefix lookalike
    assert _cf(repo, "check-read", ".codefence_backup.md").exit_code == 0
    # Only the repo-root `.codefence/` is CodeFence's own state; a same-named
    # directory deeper in the tree is just a directory.
    assert _cf(repo, "check-read", "app/.codefence/x.py").exit_code == 0


def test_an_agent_committing_a_weakened_policy_needs_human_review(repo):
    """Residual risk, pinned: `git commit` is not allow-listed, so the only way
    for an agent to launder a weakened policy into the trusted base is a
    command a human must approve."""
    for cmd in ["git add .codefence/policy.yaml", "git commit -am weaken", "git commit --amend --no-edit"]:
        res = _cf(repo, "check-command", cmd)
        assert res.exit_code in (1, 2), cmd          # never ALLOW (0)


# ------------------------------------------------------------------ CLI surface

def test_cli_trust_flag_on_every_scan_command(repo):
    (repo / "leak.py").write_text(SECRET)
    _weaken(repo)
    for cmd in ["scan", "check", "run"]:
        assert _cf(repo, cmd).exit_code == 1, cmd                                  # tamper ignored: REJECT
        assert _cf(repo, cmd, "--trust-working-tree-policy").exit_code == 0, cmd   # explicit opt-in: weakened policy
    ci = CliRunner().invoke(main, ["ci", "--path", str(repo)])
    assert ci.exit_code == 1


def test_combined_trust_flag_covers_policy_and_exceptions(repo):
    (repo / "app" / "new_auth_service.py").write_text("class NewAuthService:\n    def logout(self):\n        return True\n")
    _cf(repo, "ignore", "CF005", "--reason", "local")
    assert _cf(repo, "scan").exit_code == 2
    assert _cf(repo, "scan", "--trust-working-tree").exit_code == 0


def test_status_shows_where_the_policy_comes_from(repo):
    _weaken(repo)
    out = _cf(repo, "status").output
    assert "committed at HEAD" in out and "NOT applied" in out and "security.block_secrets" in out


def test_init_tells_the_user_to_commit_the_policy(tmp_path):
    root = tmp_path / "newrepo"
    root.mkdir()
    _git(root, "init", "-q")
    out = CliRunner().invoke(main, ["init", "--path", str(root)]).output
    assert "Commit .codefence/policy.yaml" in out


# ------------------------------------------------------------------ diff_policy unit tests

def test_diff_policy_reports_dotted_leaf_keys():
    base = {"security": {"block_secrets": True, "x": 1}, "a": [1, 2], "exceptions": [{"rule": "CF005"}]}
    work = {"security": {"block_secrets": False, "x": 1}, "a": [1, 2, 3], "new": {"k": 1}, "exceptions": []}
    assert diff_policy(base, work) == ["a", "new.k", "security.block_secrets"]       # sorted; `exceptions` excluded
    assert diff_policy(base, base) == []
    assert diff_policy({"s": {"k": 1}}, {}) == ["s.k"]                                # a removed key counts


# ------------------------------------------------------------------ effective-policy comparison

def test_spelling_out_a_default_value_is_not_a_policy_change(tmp_path):
    root = tmp_path / "eff"
    root.mkdir()
    _git(root, "init", "-q")
    (root / ".codefence").mkdir()
    _policy(root).write_text("changes:\n  max_added_lines: 123\n")            # committed: sparse
    _git(root, "add", "-f", ".codefence/policy.yaml")
    _git(root, "commit", "-qm", "p")
    _policy(root).write_text("changes:\n  max_added_lines: 123\nsecurity:\n  block_secrets: true\n")   # explicit default
    cfg = CodeFenceConfig.load(str(root))
    assert cfg.policy_info.pending_changes == []


def test_deleting_a_committed_override_is_a_change_back_to_the_default(tmp_path):
    root = tmp_path / "eff2"
    root.mkdir()
    _git(root, "init", "-q")
    (root / ".codefence").mkdir()
    _policy(root).write_text("changes:\n  max_added_lines: 123\n")
    _git(root, "add", "-f", ".codefence/policy.yaml")
    _git(root, "commit", "-qm", "p")
    _policy(root).write_text("{}\n")
    cfg = CodeFenceConfig.load(str(root))
    assert cfg.get("changes.max_added_lines") == 123                           # committed value still governs
    assert cfg.policy_info.pending_changes == ["changes.max_added_lines"]


# ------------------------------------------------------------------ API: trust is inherited from the loaded cfg

def test_run_validation_inherits_the_trust_choice_made_at_load(repo):
    """Load with trust, scan without repeating the flag: the caller's choice
    must not be silently discarded (the pipeline re-resolves policy per base ref)."""
    (repo / "leak.py").write_text(SECRET)
    _weaken(repo)
    cfg = CodeFenceConfig.load(str(repo), trust_working_tree_policy=True)
    res = run_validation(cfg, run_llm_review=False)                    # no explicit flag
    assert res.findings["policy"]["source"] == "working-tree-trusted"
    assert "CF001" not in [f["rule_id"] for f in res.findings["rule_findings"]]


def test_explicit_false_overrides_a_trusting_cfg(repo):
    (repo / "leak.py").write_text(SECRET)
    _weaken(repo)
    cfg = CodeFenceConfig.load(str(repo), trust_working_tree_policy=True)
    res = run_validation(cfg, run_llm_review=False, trust_working_tree_policy=False)
    assert res.decision == "REJECT" and res.findings["policy"]["source"] == "committed"


def test_in_memory_policy_changes_survive_a_scan_when_nothing_needs_re_resolving(repo):
    cfg = CodeFenceConfig.load(str(repo))
    cfg.raw["changes"]["max_added_lines"] = 1
    (repo / "app" / "big.py").write_text("a = 1\nb = 2\nc = 3\n")
    assert "CF004" in [f["rule_id"] for f in run_validation(cfg, run_llm_review=False).findings["rule_findings"]]
