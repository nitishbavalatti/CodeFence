"""
Priority 1.3 -- suppression / accepted risk.

Two halves:
  * functional: exceptions by rule / path / fingerprint, expiry, --ignore,
    `cf ignore`, never silent.
  * the security properties that stop suppression becoming the loophole an
    AI agent uses to waive CodeFence's own standards.
"""

import datetime as dt
import json
import subprocess
import textwrap

import pytest
import yaml
from click.testing import CliRunner

from codefence.cli import main
from codefence.config import CodeFenceConfig
from codefence.pipeline import run_validation
from codefence import suppression as sup
from codefence.suppression import parse_exceptions

TODAY = dt.date(2026, 10, 12)


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path):
    """Committed baseline with AuthService; working tree adds a duplicate
    class (CF005 x2: class + method) and a 2nd, unrelated finding source."""
    root = tmp_path / "r"
    (root / "app").mkdir(parents=True)
    (root / "app" / "__init__.py").write_text("")
    (root / "app" / "auth_service.py").write_text("class AuthService:\n    def logout(self):\n        return True\n")
    _git(root, "init", "-q")
    cfg = CodeFenceConfig.load(str(root))
    cfg.write_default()
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "init")
    (root / "app" / "new_auth_service.py").write_text("class NewAuthService:\n    def logout(self):\n        return True\n")
    return root


def _scan(root, **kw):
    kw.setdefault("run_llm_review", False)
    kw.setdefault("today", TODAY)
    return run_validation(CodeFenceConfig.load(str(root)), **kw)


def _commit_exceptions(root, entries):
    """Commit an exceptions.yaml (the reviewed state) then re-create the agent's working change."""
    path = root / ".codefence" / "exceptions.yaml"
    path.write_text(yaml.safe_dump({"exceptions": entries}, sort_keys=False))
    _git(root, "add", "-f", ".codefence/exceptions.yaml")
    _git(root, "commit", "-qm", "add exceptions")


def _rules(result, key="rule_findings"):
    return sorted(f["rule_id"] for f in result.findings[key])


# ------------------------------------------------------------------ baseline sanity

def test_without_exceptions_duplication_causes_revise(repo):
    r = _scan(repo)
    assert r.decision == "REVISE" and _rules(r) == ["CF005", "CF005"]
    assert r.findings["suppressed_findings"] == []


# ------------------------------------------------------------------ matching

def test_committed_rule_wide_exception_suppresses_and_flips_verdict(repo):
    _commit_exceptions(repo, [{"rule": "CF005", "reason": "intentional parallel service"}])
    r = _scan(repo)
    assert r.decision == "APPROVE"
    assert _rules(r) == [] and _rules(r, "suppressed_findings") == ["CF005", "CF005"]
    assert r.findings["risk_score"]["architecture"] == 0          # verdict AND risk score reflect it
    assert any("suppressed by accepted-risk exceptions (CF005×2)" in x for x in r.reasons)   # never silent


def test_suppressed_findings_still_listed_with_reason_in_text_output(repo):
    _commit_exceptions(repo, [{"rule": "CF005", "reason": "intentional parallel service"}])
    text = _scan(repo).render_text()
    assert "Suppressed (accepted risk" in text and "intentional parallel service" in text


def test_path_glob_scopes_the_exception(repo):
    _commit_exceptions(repo, [{"rule": "CF005", "path": "app/other/*.py", "reason": "different dir"}])
    assert _scan(repo).decision == "REVISE"                                       # path doesn't match
    _commit_exceptions(repo, [{"rule": "CF005", "path": "app/new_*.py", "reason": "glob"}])
    assert _scan(repo).decision == "APPROVE"
    _commit_exceptions(repo, [{"rule": "CF005", "path": "app/", "reason": "directory prefix"}])
    assert _scan(repo).decision == "APPROVE"
    _commit_exceptions(repo, [{"rule": "CF005", "path": "./app\\new_auth_service.py", "reason": "odd spelling"}])
    assert _scan(repo).decision == "APPROVE"


def test_fingerprint_suppresses_exactly_one_finding(repo):
    first = _scan(repo).findings["rule_findings"]
    assert len(first) == 2
    target, other = first[0], first[1]
    _commit_exceptions(repo, [{"rule": "CF005", "fingerprint": target["fingerprint"], "reason": "just this one"}])
    r = _scan(repo)
    assert [f["fingerprint"] for f in r.findings["rule_findings"]] == [other["fingerprint"]]
    assert [f["fingerprint"] for f in r.findings["suppressed_findings"]] == [target["fingerprint"]]
    assert r.decision == "REVISE"                         # the unsuppressed one still gates


def test_exception_for_a_different_rule_does_not_apply(repo):
    _commit_exceptions(repo, [{"rule": "CF004", "reason": "wrong rule"}])
    assert _scan(repo).decision == "REVISE"


def test_exception_survives_line_shifts_because_fingerprint_ignores_lines(repo):
    fp = _scan(repo).findings["rule_findings"][0]["fingerprint"]
    _commit_exceptions(repo, [{"rule": "CF005", "fingerprint": fp, "reason": "x"}])
    p = repo / "app" / "new_auth_service.py"
    p.write_text("import os\n\n\n\n" + p.read_text())
    assert fp in [f["fingerprint"] for f in _scan(repo).findings["suppressed_findings"]]


def test_fingerprint_of_surviving_twin_is_stable_when_other_twin_suppressed(repo, tmp_path):
    """Two textually identical findings: suppress the first by fingerprint;
    the survivor must keep the fingerprint it had before (stamping)."""
    from codefence.findings import build_findings, fingerprints_for
    from codefence.security_engine import SastFinding, SecurityReport
    from codefence.change_engine import MinimalChangeReport
    from codefence.test_engine import TestRunReport

    a = SastFinding("a.py", 10, "medium", "Possible SQL injection", "B608")
    b = SastFinding("a.py", 40, "medium", "Possible SQL injection", "B608")
    sec = SecurityReport(sast_findings=[a, b])
    found = build_findings(sec, MinimalChangeReport(), TestRunReport(ran=True, returncode=0, passed=1), [], [], [])
    fp_a, fp_b = [f.fingerprint for f in found]
    assert fp_a != fp_b
    active, suppressed = sup.apply_exceptions(found, [sup.ExceptionEntry("CF008", "r", fingerprint=fp_a)], TODAY)
    sup.remove_suppressed_from_reports(suppressed, sec, MinimalChangeReport(), [], [])
    assert sec.sast_findings == [b]
    assert fingerprints_for("sast", sec.sast_findings) == [fp_b]       # NOT renumbered to fp_a


# ------------------------------------------------------------------ expiry

def test_expired_exception_stops_applying_and_says_so(repo):
    _commit_exceptions(repo, [{"rule": "CF005", "reason": "temporary", "expires": "2026-10-11"}])
    r = _scan(repo)
    assert r.decision == "REVISE"
    assert any("expired" in x and "CF005" in x for x in r.reasons)
    assert r.findings["exceptions"]["expired"][0]["expires"] == "2026-10-11"


def test_exception_is_valid_through_its_expiry_date_inclusive(repo):
    _commit_exceptions(repo, [{"rule": "CF005", "reason": "temporary", "expires": "2026-10-12"}])
    assert _scan(repo).decision == "APPROVE"


# ------------------------------------------------------------------ SECURITY: hard boundaries & validation

HARD = ["CF001", "CF002", "CF007", "CF012"]


@pytest.mark.parametrize("rule", HARD)
def test_hard_boundary_rules_are_rejected_at_parse_time(rule):
    entries, problems = parse_exceptions([{"rule": rule, "reason": "please"}], "t")
    assert entries == [] and len(problems) == 1 and "hard boundary" in problems[0]


def test_committed_exception_for_a_hard_rule_is_ignored_and_reported(repo):
    (repo / "app" / "leak.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    _commit_exceptions(repo, [{"rule": "CF001", "reason": "it's fine, trust me"},
                              {"rule": "CF005", "reason": "ok"}])
    r = _scan(repo)
    assert r.decision == "REJECT" and "CF001" in _rules(r)              # secret still blocks
    assert any("hard boundary" in p for p in r.findings["exceptions"]["problems"])
    assert any("Invalid exception ignored" in x for x in r.reasons)


def test_failing_tests_cannot_be_suppressed(repo):
    (repo / "test_bad.py").write_text("def test_x():\n    assert False\n")
    _commit_exceptions(repo, [{"rule": "CF012", "reason": "flaky"}])
    r = _scan(repo)
    assert r.decision == "REJECT" and "CF012" in _rules(r)


def test_ignore_flag_cannot_waive_hard_boundaries(repo):
    (repo / "app" / "leak.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    r = _scan(repo, ignore_rules=["CF001"])
    assert r.decision == "REJECT" and "CF001" in _rules(r)
    assert any("--ignore CF001" in p and "still enforced" in p for p in r.findings["exceptions"]["problems"])


@pytest.mark.parametrize("raw,fragment", [
    ({"rule": "CF005"}, "'reason' is required"),
    ({"rule": "CF005", "reason": "   "}, "'reason' is required"),
    ({"reason": "x"}, "'rule' is required"),
    ({"rule": "CF999", "reason": "x"}, "unknown rule"),
    ({"rule": "CF005", "reason": "x", "fingerprnt": "abcdefabcdefabcd"}, "unknown key"),
    ({"rule": "CF005", "reason": "x", "fingerprint": "NOTHEX"}, "fingerprint"),
    ({"rule": "CF005", "reason": "x", "expires": "next tuesday"}, "expires"),
    ({"rule": "CF005", "reason": "x", "path": ""}, "path"),
    ("just a string", "must be a mapping"),
])
def test_invalid_entries_are_never_applied(raw, fragment):
    entries, problems = parse_exceptions([raw], "t")
    assert entries == []
    assert any(fragment in p for p in problems)


def test_typo_in_key_cannot_silently_widen_an_exception(repo):
    """`fingerprnt` (typo) would, if tolerated, become a rule-wide CF005
    exception that hides everything. It must be rejected instead."""
    _commit_exceptions(repo, [{"rule": "CF005", "fingerprnt": "0123456789abcdef", "reason": "x"}])
    r = _scan(repo)
    assert r.decision == "REVISE" and _rules(r) == ["CF005", "CF005"]
    assert any("unknown key" in p for p in r.findings["exceptions"]["problems"])


def test_malformed_exceptions_file_never_crashes_a_scan(repo):
    p = repo / ".codefence" / "exceptions.yaml"
    p.write_text("exceptions: [unclosed\n  - {")
    _git(repo, "add", "-f", ".codefence/exceptions.yaml")
    _git(repo, "commit", "-qm", "bad")
    r = _scan(repo)
    assert r.decision == "REVISE"
    assert any("could not parse YAML" in x for x in r.findings["exceptions"]["problems"])


@pytest.mark.parametrize("body", ["exceptions: 5", "exceptions: {a: 1}", "- just\n- a list", "42"])
def test_wrongly_shaped_exceptions_files_degrade_safely(repo, body):
    (repo / ".codefence" / "exceptions.yaml").write_text(body)
    _git(repo, "add", "-f", ".codefence/exceptions.yaml")
    _git(repo, "commit", "-qm", "odd")
    assert _scan(repo).decision == "REVISE"


# ------------------------------------------------------------------ SECURITY: agents can't self-grant

def test_exception_that_exists_only_in_working_tree_is_pending_not_applied(repo):
    """THE agent-bypass test. `.codefence/` is excluded from the diff, so an
    agent can edit it invisibly. An uncommitted exception must not apply."""
    (repo / ".codefence" / "exceptions.yaml").write_text(
        yaml.safe_dump({"exceptions": [{"rule": "CF005", "reason": "agent says so"}]}))
    r = _scan(repo)
    assert r.decision == "REVISE" and _rules(r) == ["CF005", "CF005"]
    assert len(r.findings["exceptions"]["pending"]) == 1
    assert any("NOT applied" in x and "cannot grant itself" in x for x in r.reasons)


def test_pending_in_policy_yaml_is_also_not_applied(repo):
    pol = repo / ".codefence" / "policy.yaml"
    pol.write_text(pol.read_text() + "\nexceptions:\n  - rule: CF005\n    reason: agent edited policy\n")
    r = _scan(repo)
    assert r.decision == "REVISE" and len(r.findings["exceptions"]["pending"]) == 1


def test_editing_a_committed_exception_in_working_tree_does_not_take_effect(repo):
    """Extending an expiry or widening a path in the working tree is a change
    to the exception, so the committed (reviewed) version governs."""
    _commit_exceptions(repo, [{"rule": "CF005", "path": "app/other.py", "reason": "narrow", "expires": "2026-10-11"}])
    (repo / ".codefence" / "exceptions.yaml").write_text(yaml.safe_dump(
        {"exceptions": [{"rule": "CF005", "reason": "narrow", "expires": "2099-01-01"}]}))   # widened + extended
    r = _scan(repo)
    assert r.decision == "REVISE"
    assert len(r.findings["exceptions"]["pending"]) == 1


def test_trust_working_tree_flag_applies_uncommitted_exceptions(repo):
    (repo / ".codefence" / "exceptions.yaml").write_text(
        yaml.safe_dump({"exceptions": [{"rule": "CF005", "reason": "local dev"}]}))
    r = _scan(repo, trust_working_tree_exceptions=True)
    assert r.decision == "APPROVE" and r.findings["exceptions"]["pending"] == []


def test_exception_committed_in_base_but_deleted_in_working_tree_still_applies(repo):
    """Deleting the file locally doesn't un-grant a reviewed exception."""
    _commit_exceptions(repo, [{"rule": "CF005", "reason": "reviewed"}])
    (repo / ".codefence" / "exceptions.yaml").unlink()
    assert _scan(repo).decision == "APPROVE"


def test_exceptions_at_a_custom_base_ref_are_the_ones_trusted(repo):
    _git(repo, "branch", "before")
    _commit_exceptions(repo, [{"rule": "CF005", "reason": "added after 'before'"}])
    assert _scan(repo, base_ref="HEAD").decision == "APPROVE"
    assert _scan(repo, base_ref="before").decision == "REVISE"          # not yet in that base


# ------------------------------------------------------------------ --ignore

def test_ignore_flag_suppresses_a_suppressible_rule_visibly(repo):
    r = _scan(repo, ignore_rules=["cf005"])                             # case-insensitive
    assert r.decision == "APPROVE"
    assert _rules(r, "suppressed_findings") == ["CF005", "CF005"]
    assert r.findings["suppressed_findings"][0]["suppression"]["source"] == "cli"


def test_ignore_unknown_rule_is_reported_and_enforces_everything(repo):
    r = _scan(repo, ignore_rules=["CF404"])
    assert r.decision == "REVISE"
    assert any("unknown rule" in p for p in r.findings["exceptions"]["problems"])


# ------------------------------------------------------------------ audit

def test_suppression_is_recorded_in_the_audit_log(repo):
    _commit_exceptions(repo, [{"rule": "CF005", "reason": "x"}])
    _scan(repo)
    cfg = CodeFenceConfig.load(str(repo))
    from codefence.audit import get_audit_log
    detail = [e["detail"] for e in get_audit_log(cfg).all_events() if e["event_type"] == "scan_decision"][-1]
    assert detail["num_suppressed_findings"] == 2 and detail["suppressed_rules"] == ["CF005"]


# ------------------------------------------------------------------ cf ignore / cf rules CLI

@pytest.fixture()
def cli_repo(repo):
    return repo


def _cf(repo, *args):
    return CliRunner().invoke(main, [*args, "--path", str(repo)] if args[0] != "rules" else list(args))


def test_cf_ignore_writes_a_valid_commented_file_and_audits(cli_repo):
    res = _cf(cli_repo, "ignore", "CF005", "--file", "app/new_auth_service.py", "--reason", "intentional",
              "--expires", "2099-01-01")
    assert res.exit_code == 0, res.output
    assert "Commit this file" in res.output
    raw = (cli_repo / ".codefence" / "exceptions.yaml").read_text()
    assert raw.startswith("# CodeFence accepted-risk exceptions")
    entries, problems = parse_exceptions(yaml.safe_load(raw)["exceptions"], "t")
    assert problems == [] and entries[0].rule == "CF005" and entries[0].path == "app/new_auth_service.py"
    from codefence.audit import get_audit_log
    events = [e for e in get_audit_log(CodeFenceConfig.load(str(cli_repo))).all_events() if e["event_type"] == "exception_added"]
    assert events and events[0]["detail"]["agent"] == "generic"


@pytest.mark.parametrize("args,fragment", [
    (["ignore", "CF001", "--reason", "x"], "hard boundary"),
    (["ignore", "CF005"], "--reason is required"),
    (["ignore", "CF005", "--reason", "  "], "--reason is required"),
    (["ignore", "CF999", "--reason", "x"], "unknown rule"),
    (["ignore", "CF005", "--reason", "x", "--expires", "2001-01-01"], "already in the past"),
    (["ignore", "CF005", "--reason", "x", "--fingerprint", "zzz"], "fingerprint"),
    (["ignore"], "Give a RULE"),
])
def test_cf_ignore_refuses_bad_input_and_writes_nothing(cli_repo, args, fragment):
    res = _cf(cli_repo, *args)
    assert res.exit_code == 3 and fragment in res.output
    assert not (cli_repo / ".codefence" / "exceptions.yaml").exists()


def test_cf_ignore_list_and_remove(cli_repo):
    _cf(cli_repo, "ignore", "CF005", "--reason", "one")
    _cf(cli_repo, "ignore", "CF004", "--file", "legacy/", "--reason", "two")
    listing = _cf(cli_repo, "ignore", "--list").output
    assert "1. CF005" in listing and "2. CF004 @ legacy/" in listing and "reason: two" in listing
    assert _cf(cli_repo, "ignore", "--remove", "1").exit_code == 0
    listing = _cf(cli_repo, "ignore", "--list").output
    assert "CF005" not in listing and "1. CF004" in listing
    assert _cf(cli_repo, "ignore", "--remove", "9").exit_code == 3


def test_cf_ignore_preserves_hand_written_exceptions_and_marks_invalid_ones(cli_repo):
    (cli_repo / ".codefence" / "exceptions.yaml").write_text(
        "exceptions:\n  - {rule: CF005, reason: handwritten}\n  - {rule: CF001, reason: bad}\n")
    _cf(cli_repo, "ignore", "CF004", "--reason", "added")
    listing = _cf(cli_repo, "ignore", "--list").output
    assert "1. CF005" in listing and "2. INVALID" in listing and "3. CF004" in listing


def test_end_to_end_cli_flow_ignore_commit_scan(cli_repo):
    base = ["scan", "--path", str(cli_repo)]
    assert CliRunner().invoke(main, base).exit_code == 2                         # REVISE
    _cf(cli_repo, "ignore", "CF005", "--reason", "intentional")
    pending = CliRunner().invoke(main, base)
    assert pending.exit_code == 2 and "NOT applied" in pending.output           # uncommitted: pending
    local = CliRunner().invoke(main, base + ["--trust-working-tree-exceptions"])
    assert local.exit_code == 0                                                  # explicit local opt-in
    _git(cli_repo, "add", "-f", ".codefence/exceptions.yaml")
    _git(cli_repo, "commit", "-qm", "accept")
    assert CliRunner().invoke(main, base).exit_code == 0                         # committed: applies


def test_scan_ignore_flag_via_cli_and_hard_rule_warning(cli_repo):
    ok = CliRunner().invoke(main, ["scan", "--path", str(cli_repo), "--ignore", "CF005"])
    assert ok.exit_code == 0 and "suppressed" in ok.output.lower()
    (cli_repo / "app" / "leak.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    bad = CliRunner().invoke(main, ["scan", "--path", str(cli_repo), "--ignore", "CF001"])
    assert bad.exit_code == 1 and "still enforced" in bad.output


def test_cf_rules_lists_and_explains(cli_repo):
    listing = CliRunner().invoke(main, ["rules"]).output
    assert "CF005" in listing and "CF001" in listing and "(cannot be suppressed)" in listing
    one = CliRunner().invoke(main, ["rules", "CF005"]).output
    assert "duplicate-functionality" in one and "cf ignore CF005" in one      # explains how to accept the risk
    hard = CliRunner().invoke(main, ["rules", "cf001"]).output
    assert "HARD BOUNDARY" in hard and "cannot be ignored" in hard
    assert CliRunner().invoke(main, ["rules", "CF000"]).exit_code == 3


def test_an_agent_running_cf_ignore_needs_human_review(cli_repo):
    """Defence in depth: `cf ignore` isn't on the command allow-list, so the
    Permission Engine must ask a human (exit 2 = REVIEW) rather than allow it."""
    for cli_name in ["generic", "claude-code"]:
        res = CliRunner().invoke(main, ["check-command", "cf ignore CF005 --reason because", "--path", str(cli_repo)])
        assert res.exit_code == 2 and res.output.startswith("REVIEW")


def test_pr_comment_lists_rule_ids_and_suppressions(repo):
    from codefence.ci_integration import render_pr_comment_markdown
    _commit_exceptions(repo, [{"rule": "CF005", "fingerprint": _scan(repo).findings["rule_findings"][0]["fingerprint"],
                               "reason": "known duplicate"}])
    body = render_pr_comment_markdown(_scan(repo))
    assert "**By rule:**" in body and "`CF005`" in body
    assert "Suppressed by accepted-risk exceptions (1)" in body and "known duplicate" in body
