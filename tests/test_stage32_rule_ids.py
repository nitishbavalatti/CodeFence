"""
Priority 1.2 -- stable rule IDs and finding fingerprints.

  * every finding kind maps to a registered rule; IDs are well-formed/unique
  * hard-boundary rules are flagged non-suppressible
  * fingerprints identify WHAT a finding is, not where it currently sits
    (stable across line shifts and changing counts; sensitive to identity)
  * the flat `rule_findings` list and the structured Feedback Loop records
    agree on IDs and fingerprints
"""

import json
import os
import re
import subprocess
import textwrap

import pytest

from codefence.change_engine import DuplicationFinding, MinimalChangeReport, NewDependencyFinding, ScopeFinding
from codefence.complexity_engine import ComplexityFinding
from codefence.confidentiality import Classification, PathDecision, SecretFinding
from codefence.config import CodeFenceConfig
from codefence.decision_engine import make_decision
from codefence.findings import (
    KINDS, STRUCTURED_KEY_TO_KIND, build_findings, fingerprints_for, normalize_path, records_for,
)
from codefence.pipeline import run_validation
from codefence.rules import RULES, all_rules, get_rule, is_suppressible
from codefence.security_engine import (
    DependencyVulnFinding, MissingAuthFinding, SastFinding, SecurityReport,
)
from codefence.test_engine import TestCoverageFinding, TestRunReport


# ------------------------------------------------------------------ registry

def test_rule_ids_are_well_formed_unique_and_complete():
    ids = [r.id for r in all_rules()]
    assert ids == sorted(set(ids))
    assert all(re.fullmatch(r"CF\d{3}", i) for i in ids)
    assert ids == [f"CF{n:03d}" for n in range(1, len(ids) + 1)]  # no gaps, none missing
    assert len(ids) >= 18
    for r in all_rules():
        assert r.level in {"error", "warning", "note"}
        assert r.summary and r.remediation and r.name == r.name.lower()


def test_ids_that_are_documented_to_users_never_move():
    """These numbers are public surface (CI flags, exceptions, SARIF). A
    failing assertion here means someone renumbered a published rule."""
    assert {r.id: r.name for r in all_rules() if r.engine == "core"} == {
        "CF001": "secret-detected", "CF002": "protected-file-touched", "CF003": "missing-tests",
        "CF004": "excessive-scope", "CF005": "duplicate-functionality", "CF006": "new-dependency",
        "CF007": "prompt-injection", "CF008": "static-analysis-finding", "CF009": "missing-authorization",
        "CF010": "vulnerable-dependency", "CF011": "high-complexity", "CF012": "tests-failed", "CF013": "unscannable-file",
        "CF014": "layering-violation", "CF015": "circular-dependency", "CF016": "architecture-drift",
        "CF017": "check-incomplete", "CF018": "possible-secret",
    }


def test_every_finding_kind_maps_to_a_registered_rule_and_every_rule_is_emitted_or_reserved():
    emitted = {spec.rule_id for spec in KINDS.values()}
    assert emitted <= set(RULES)
    assert set(RULES) - emitted == {"CF007"}      # the one explicitly-reserved, not-yet-emitted rule
    assert "Reserved" in RULES["CF007"].summary
    assert set(STRUCTURED_KEY_TO_KIND.values()) <= set(KINDS)


@pytest.mark.parametrize("rule_id,expected", [
    ("CF001", False), ("CF002", False), ("CF007", False), ("CF012", False),
    ("CF003", True), ("CF004", True), ("CF005", True), ("CF006", True),
    ("CF008", True), ("CF009", True), ("CF010", True), ("CF011", True),
])
def test_hard_boundaries_are_not_suppressible(rule_id, expected):
    assert is_suppressible(rule_id) is expected


def test_get_rule_is_case_and_whitespace_tolerant_and_unknown_is_none():
    assert get_rule(" cf005 ").id == "CF005"
    assert get_rule("CF999") is None and not is_suppressible("CF999")


# ------------------------------------------------------------------ fingerprints

def _dup(**kw):
    base = dict(new_symbol="NewAuth", new_file="app/new_auth.py",
                existing_symbol="AuthService", existing_file="app/auth_service.py", kind="class")
    base.update(kw)
    return DuplicationFinding(**base)


def _fp(kind, obj):
    return fingerprints_for(kind, [obj])[0]


def test_fingerprint_is_deterministic_and_16_hex():
    a, b = _fp("duplication", _dup()), _fp("duplication", _dup())
    assert a == b and re.fullmatch(r"[0-9a-f]{16}", a)


def test_fingerprint_changes_when_identity_changes():
    base = _fp("duplication", _dup())
    assert _fp("duplication", _dup(new_symbol="Other")) != base
    assert _fp("duplication", _dup(new_file="app/elsewhere.py")) != base
    assert _fp("duplication", _dup(existing_symbol="Different")) != base


def test_fingerprint_ignores_line_numbers():
    """Adding an import above a finding must not make it a 'new' finding."""
    a = MissingAuthFinding(file="app/routes.py", function="delete_user", lineno=10)
    b = MissingAuthFinding(file="app/routes.py", function="delete_user", lineno=57)
    assert _fp("missing_auth", a) == _fp("missing_auth", b)
    s1 = SastFinding("a.py", 3, "high", "Use of exec", "B102")
    s2 = SastFinding("a.py", 300, "high", "Use of exec", "B102")
    assert _fp("sast", s1) == _fp("sast", s2)
    c1 = ComplexityFinding("a.py", "big", 5, 14, 10)
    c2 = ComplexityFinding("a.py", "big", 99, 22, 10)       # moved AND got worse: same finding
    assert _fp("complexity", c1) == _fp("complexity", c2)


def test_fingerprint_ignores_counts_in_scope_messages_but_not_which_cap():
    f5 = ScopeFinding("5 new files introduced", "warning", kind="max_new_files")
    f6 = ScopeFinding("6 new files introduced", "warning", kind="max_new_files")
    lines = ScopeFinding("900 lines added", "warning", kind="max_added_lines")
    assert _fp("scope", f5) == _fp("scope", f6)
    assert _fp("scope", f5) != _fp("scope", lines)


def test_fingerprint_differs_across_rules_even_for_same_path_and_name():
    same = ("app/x.py", "thing")
    a = _fp("missing_auth", MissingAuthFinding(file=same[0], function=same[1], lineno=1))
    c = _fp("complexity", ComplexityFinding(same[0], same[1], 1, 20, 10))
    assert a != c


def test_path_normalization_makes_equivalent_spellings_identical():
    assert normalize_path("./app/x.py") == "app/x.py"
    assert normalize_path("(modified file diff)") is None and normalize_path("") is None and normalize_path(None) is None
    a = MissingAuthFinding("./app/x.py", "f", 1)
    b = MissingAuthFinding("app/x.py", "f", 1)
    assert _fp("missing_auth", a) == _fp("missing_auth", b)


def test_posix_backslash_is_a_real_filename_char_not_a_separator():
    """`back\\slash.py` and `back/slash.py` are different files on POSIX; folding
    them together would misreport locations and let one match the other's exception."""
    if os.sep == "/":
        assert normalize_path("back\\slash.py") == "back\\slash.py"
        assert _fp("missing_auth", MissingAuthFinding("back\\slash.py", "f", 1)) != \
               _fp("missing_auth", MissingAuthFinding("back/slash.py", "f", 1))


def test_a_real_file_whose_name_starts_with_a_paren_is_not_mistaken_for_the_placeholder():
    assert normalize_path("(copy).py") == "(copy).py"
    assert normalize_path("(modified file diff)") is None


def test_policy_patterns_always_accept_backslashes_as_separators():
    from codefence.findings import normalize_pattern
    assert normalize_pattern("./app\\legacy\\*.py") == "app/legacy/*.py" and normalize_pattern("") is None


def test_identical_findings_get_distinct_fingerprints_and_first_stays_stable():
    one = SastFinding("a.py", 10, "medium", "Possible SQL injection", "B608")
    twin = SastFinding("a.py", 40, "medium", "Possible SQL injection", "B608")
    alone = fingerprints_for("sast", [one])
    pair = fingerprints_for("sast", [one, twin])
    assert pair[0] == alone[0]                 # a later-added twin can't disturb the original
    assert pair[0] != pair[1]
    # ...and regardless of the order the engine happened to emit them in
    assert fingerprints_for("sast", [twin, one]) == [pair[1], pair[0]]


def test_dependency_fingerprints_ignore_version_and_wording():
    a = DependencyVulnFinding("Flask", "1.0", "PYSEC-1", ["2.0"], "old text")
    b = DependencyVulnFinding("flask", "1.1", "PYSEC-1", ["2.0"], "new text")
    assert _fp("vulnerable_dependency", a) == _fp("vulnerable_dependency", b)
    assert _fp("vulnerable_dependency", a) != _fp(
        "vulnerable_dependency", DependencyVulnFinding("flask", "1.0", "PYSEC-2", [], ""))
    assert _fp("new_dependency", NewDependencyFinding("Requests", "x.py")) == _fp(
        "new_dependency", NewDependencyFinding("requests", "(modified file diff)"))


def test_secret_fingerprint_uses_only_the_redacted_excerpt():
    secret = "sk_live_" + "A1b2C3d4E5f6G7h8"
    finding = SecretFinding(file="a.py", pattern_name="stripe_key", lineno=3, excerpt='KEY = "sk_l…REDACTED"')
    fp = _fp("secret", finding)
    assert secret not in fp and secret not in str(records_for("secret", [finding]))
    moved = SecretFinding(file="a.py", pattern_name="stripe_key", lineno=99, excerpt='KEY = "sk_l…REDACTED"')
    assert _fp("secret", moved) == fp


# ------------------------------------------------------------------ build_findings / records

def _reports():
    sec = SecurityReport(
        sast_findings=[SastFinding("a.py", 3, "high", "exec used", "B102"),
                       SastFinding("a.py", 9, "low", "assert used", "B101"),
                       SastFinding("b.py", 1, "medium", "weak hash", "B303")],
        secret_findings=[SecretFinding("c.py", "aws_key", 2, "AKIA…REDACTED")],
        missing_auth=[MissingAuthFinding("routes.py", "delete_user", 12)],
        vulnerable_dependencies=[DependencyVulnFinding("flask", "1.0", "PYSEC-1", ["2.0"])],
    )
    chg = MinimalChangeReport(
        duplications=[_dup()], new_dependencies=[NewDependencyFinding("requests", "(modified file diff)")],
        scope_findings=[ScopeFinding("5 new files", "warning", kind="max_new_files"),
                        ScopeFinding("fyi", "info", kind="")],
    )
    tests = TestRunReport(ran=True, returncode=1, passed=3, failed=2, errors=0)
    cov = [TestCoverageFinding("Route file changed but no test")]
    blocked = [PathDecision(path=".env", classification=Classification.SECRET, allowed=False, matched_pattern=".env")]
    cx = [ComplexityFinding("big.py", "monster", 4, 25, 10)]
    return sec, chg, tests, cov, blocked, cx


def test_every_engine_report_becomes_a_rule_addressed_finding():
    sec, chg, tests, cov, blocked, cx = _reports()
    found = build_findings(sec, chg, tests, cov, blocked, cx)
    by_rule = {}
    for f in found:
        by_rule.setdefault(f.rule_id, []).append(f)
    assert {k: len(v) for k, v in by_rule.items()} == {
        "CF001": 1, "CF002": 1, "CF003": 1, "CF004": 2, "CF005": 1, "CF006": 1,
        "CF008": 3, "CF009": 1, "CF010": 1, "CF011": 1, "CF012": 1,
    }
    assert len({f.fingerprint for f in found}) == len(found)       # all distinct within a scan
    assert [f.rule_id for f in found] == sorted(f.rule_id for f in found)   # deterministic order


def test_sast_level_follows_bandit_severity_and_others_use_rule_default():
    sec, chg, tests, cov, blocked, cx = _reports()
    found = build_findings(sec, chg, tests, cov, blocked, cx)
    sast = {f.line: f.level for f in found if f.rule_id == "CF008"}
    assert sast == {3: "error", 9: "note", 1: "warning"}
    assert next(f for f in found if f.rule_id == "CF001").level == "error"
    assert next(f for f in found if f.rule_id == "CF002").level == "note"


def test_unrealistic_inputs_are_handled():
    clean = TestRunReport(ran=True, returncode=0, passed=2)
    assert build_findings(SecurityReport(), MinimalChangeReport(), clean, [], [], []) == []
    not_run = TestRunReport(ran=False, skipped_reason="x")
    assert build_findings(SecurityReport(), MinimalChangeReport(), not_run, [], [], None) == []


def test_structured_records_and_flat_findings_agree():
    sec, chg, tests, cov, blocked, cx = _reports()
    flat = build_findings(sec, chg, tests, cov, blocked, cx)
    decision = make_decision(sec, chg, tests, cov, blocked, complexity_findings=cx)
    flat_pairs = {(f.rule_id, f.fingerprint) for f in flat}
    structured_pairs = {
        (rec["rule_id"], rec["fingerprint"])
        for records in decision.structured_findings.values() if isinstance(records, list)
        for rec in records
    }
    # every structured record is one of the flat findings (flat additionally has CF002 and CF012)
    assert structured_pairs <= flat_pairs
    assert {r for r, _ in flat_pairs} - {r for r, _ in structured_pairs} == {"CF002", "CF012"}


# ------------------------------------------------------------------ end-to-end through the real pipeline

def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True,
                   capture_output=True)


@pytest.fixture()
def dup_repo(tmp_path):
    root = tmp_path / "r"
    (root / "app").mkdir(parents=True)
    (root / "app" / "auth_service.py").write_text("class AuthService:\n    def logout(self):\n        return True\n")
    (root / "app" / "__init__.py").write_text("")
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "init")
    (root / "app" / "new_auth_service.py").write_text(
        "class NewAuthService:\n    def logout(self):\n        return True\n")
    cfg = CodeFenceConfig.load(str(root))
    cfg.write_default()
    return root, cfg


def test_pipeline_output_carries_rule_ids_and_fingerprints(dup_repo):
    root, cfg = dup_repo
    result = run_validation(cfg, run_llm_review=False)
    findings = result.findings["rule_findings"]
    dup = [f for f in findings if f["rule_id"] == "CF005"]
    # NewAuthService duplicates AuthService (class) AND its logout() duplicates logout() (function)
    assert len(dup) == 2 and {f["file"] for f in dup} == {"app/new_auth_service.py"}
    assert all(re.fullmatch(r"[0-9a-f]{16}", f["fingerprint"]) for f in dup)
    assert len({f["fingerprint"] for f in dup}) == 2
    # the same fingerprints appear in the structured Feedback Loop payload
    structured = result.findings["structured_findings"]["duplications"]
    assert {r["fingerprint"] for r in structured} == {f["fingerprint"] for f in dup}
    # and survives a JSON round trip (this is what --json emits)
    assert json.loads(json.dumps(result.to_dict()))["findings"]["rule_findings"][0]["rule_id"] in RULES


def test_fingerprint_is_stable_when_unrelated_code_shifts_lines(dup_repo):
    root, cfg = dup_repo
    before = run_validation(cfg, run_llm_review=False).findings["rule_findings"]
    p = root / "app" / "new_auth_service.py"
    p.write_text("import os\nimport sys\n\n\n" + p.read_text())     # every line moves down
    after = run_validation(cfg, run_llm_review=False).findings["rule_findings"]
    assert {f["fingerprint"] for f in before if f["rule_id"] == "CF005"} == \
           {f["fingerprint"] for f in after if f["rule_id"] == "CF005"}


def test_text_report_lists_rule_ids_with_fingerprints(dup_repo):
    root, cfg = dup_repo
    text = run_validation(cfg, run_llm_review=False).render_text()
    assert "Findings:" in text
    assert re.search(r"CF005 \[warning\] app/new_auth_service\.py — .*\(fp [0-9a-f]{16}\)", text)


# The production-readiness rules (CF019+) are public surface from the moment they ship, exactly like CF001-CF018:
# extend this table when a rule is ADDED; a failing assertion means a published rule was renamed or renumbered.
READINESS_PINNED = {
    "CF019": "permissive-cors", "CF020": "csrf-protection-disabled", "CF021": "insecure-cookie",
    "CF022": "jwt-verification-disabled", "CF023": "mass-assignment", "CF024": "unthrottled-auth-endpoint",
    "CF025": "missing-security-headers", "CF026": "n-plus-one-query", "CF027": "unindexed-foreign-key",
    "CF028": "unsafe-migration", "CF029": "connection-per-request", "CF030": "non-atomic-multi-write",
    "CF031": "network-call-without-timeout", "CF032": "unbounded-retry", "CF033": "retry-non-idempotent",
    "CF034": "blocking-call-in-async", "CF035": "unbounded-query-result", "CF036": "unbounded-cache-growth",
    "CF037": "unpinned-requirement", "CF038": "missing-lockfile", "CF039": "insecure-package-source",
    "CF040": "test-without-assertion", "CF041": "flaky-test-pattern", "CF042": "sensitive-data-in-logs",
    "CF043": "sensitive-field-unprotected", "CF044": "container-runs-as-root", "CF045": "unpinned-base-image",
    "CF046": "remote-script-execution", "CF047": "workflow-script-injection", "CF048": "workflow-mutable-action-ref",
    "CF049": "workflow-dangerous-permissions", "CF050": "insecure-config-setting", "CF051": "missing-health-endpoint",
    "CF052": "task-enqueued-before-commit",
    "CF053": "consumer-retry-policy",
    "CF054": "paid-api-call-in-loop",
    "CF055": "missing-output-token-limit",
    "CF056": "inaccessible-markup",
    "CF057": "pod-security-settings",
    "CF058": "pod-resource-and-health",
    "CF059": "compose-exposure",
    "CF060": "compose-dependency-health",
    "CF061": "workflow-release-gates",
    "CF062": "terraform-resource-risk",
    "CF063": "environment-contract",
    "CF064": "unchecked-request-data",
    "CF065": "unsafe-html-trust",
    "CF066": "unhandled-outbound-failure",
    "CF067": "service-observability",
    "CF068": "personal-data-lifecycle",
    "CF069": "resource-growth",
    "CF070": "recovery-evidence",
    "CF071": "documentation-drift",
    "CF072": "incident-alert-quality",
    "CF073": "dependency-integrity",
}


def test_readiness_rule_ids_never_move():
    assert {r.id: r.name for r in all_rules() if r.engine == "readiness"} == READINESS_PINNED
