"""
Priority 1.4 -- SARIF 2.1.0 output.

The log is validated against the OFFICIAL SARIF 2.1.0 JSON schema
(vendored at tests/data/), not just against our own idea of the format.
"""

import json
import os
import re
import subprocess

import pytest
import yaml
from click.testing import CliRunner

from codefence.cli import main
from codefence.config import CodeFenceConfig
from codefence.pipeline import ValidationResult, run_validation
from codefence.rules import RULES
from codefence.sarif import FINGERPRINT_KEY, build_sarif, write_sarif

jsonschema = pytest.importorskip("jsonschema")

SCHEMA = json.load(open(os.path.join(os.path.dirname(__file__), "data", "sarif-schema-2.1.0.json")))


def _validate(doc):
    jsonschema.Draft7Validator(SCHEMA).validate(doc)


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "r"
    (root / "app").mkdir(parents=True)
    (root / "app" / "__init__.py").write_text("")
    (root / "app" / "auth_service.py").write_text("class AuthService:\n    def logout(self):\n        return True\n")
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "init")
    (root / "app" / "new_auth_service.py").write_text("class NewAuthService:\n    def logout(self):\n        return True\n")
    return root


def _scan(root, **kw):
    return run_validation(CodeFenceConfig.load(str(root)), run_llm_review=False, **kw)


def test_sarif_for_a_real_scan_validates_against_the_official_schema(repo):
    doc = build_sarif(_scan(repo))
    _validate(doc)
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "CodeFence"
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == sorted(RULES)       # whole registry, indexed by position


def test_results_carry_rule_ids_levels_locations_and_fingerprints(repo):
    result = _scan(repo)
    doc = build_sarif(result)
    results = doc["runs"][0]["results"]
    assert len(results) == len(result.findings["rule_findings"]) >= 2
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    for sr, f in zip(results, result.findings["rule_findings"]):
        assert sr["ruleId"] == f["rule_id"] and rules[sr["ruleIndex"]]["id"] == f["rule_id"]
        assert sr["level"] == f["level"]
        assert re.fullmatch(r"[0-9a-f]{16}", sr["partialFingerprints"][FINGERPRINT_KEY])
        loc = sr["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "app/new_auth_service.py"
        assert loc["region"]["startLine"] >= 1
        assert "\\" not in loc["artifactLocation"]["uri"]


def test_fingerprint_in_sarif_equals_fingerprint_in_json_report(repo):
    result = _scan(repo)
    sarif_fps = {r["partialFingerprints"][FINGERPRINT_KEY] for r in build_sarif(result)["runs"][0]["results"]}
    json_fps = {f["fingerprint"] for f in result.findings["rule_findings"]}
    assert sarif_fps == json_fps


def test_real_bandit_high_and_low_get_distinct_github_scores(repo):
    (repo / "app/jobs.py").write_text(
        "import subprocess\ndef launch(cmd):\n    return subprocess.call(cmd, shell=True)\n")
    result = _scan(repo, run_test_suite=False)
    doc = build_sarif(result)
    _validate(doc)
    run = doc["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert len({d["id"] for d in rules}) == len(rules)
    for test_id, level, rid, score in [("B602", "error", "CF008-high", "8.0"),
                                       ("B404", "note", "CF008-low", "2.0")]:
        original, = [f for f in result.findings["rule_findings"] if test_id in f["message"]]
        assert original["rule_id"] == "CF008" and original["level"] == level
        exported, = [r for r in run["results"] if test_id in r["message"]["text"]]
        descriptor = rules[exported["ruleIndex"]]
        assert exported["ruleId"] == descriptor["id"] == rid
        assert exported["level"] == descriptor["defaultConfiguration"]["level"] == level
        assert descriptor["properties"]["security-severity"] == score
        assert descriptor["properties"]["codefenceRuleId"] == "CF008"
        assert exported["partialFingerprints"][FINGERPRINT_KEY] == original["fingerprint"]


def test_repo_level_findings_get_a_marked_fallback_location(repo):
    """GitHub code scanning needs a location on every result. Findings with no
    file of their own (e.g. excessive scope) are anchored to a changed file and
    flagged, so SARIF never claims a precision CodeFence doesn't have."""
    cfg = CodeFenceConfig.load(str(repo))
    cfg.raw["changes"]["max_added_lines"] = 1
    result = run_validation(cfg, run_llm_review=False)
    doc = build_sarif(result)
    _validate(doc)
    scope = [r for r in doc["runs"][0]["results"] if r["ruleId"] == "CF004"]
    assert scope and scope[0]["properties"]["locationIsFallback"] is True
    assert scope[0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    dup = [r for r in doc["runs"][0]["results"] if r["ruleId"] == "CF005"]
    assert "properties" not in dup[0]                         # real location: not a fallback


def test_suppressed_findings_are_present_with_justification(repo):
    fp = _scan(repo).findings["rule_findings"][0]["fingerprint"]
    (repo / ".codefence" / "exceptions.yaml").write_text(yaml.safe_dump(
        {"exceptions": [{"rule": "CF005", "fingerprint": fp, "reason": "known and accepted", "expires": "2099-12-31"}]}))
    doc = build_sarif(_scan(repo, trust_working_tree_exceptions=True))
    _validate(doc)
    results = doc["runs"][0]["results"]
    suppressed = [r for r in results if r.get("suppressions")]
    assert len(suppressed) == 1 and len(results) == 2        # active one + suppressed one: nothing hidden
    s = suppressed[0]["suppressions"][0]
    assert s["kind"] == "external" and s["status"] == "accepted" and s["justification"] == "known and accepted"
    assert s["properties"]["expires"] == "2099-12-31"
    assert suppressed[0]["partialFingerprints"][FINGERPRINT_KEY] == fp


def test_secret_in_sarif_is_only_the_redacted_excerpt(repo):
    secret = "AKIAIOSFODNN7EXAMPLE"
    (repo / "app" / "leak.py").write_text(f'AWS_KEY = "{secret}"\n')
    doc = build_sarif(_scan(repo))
    _validate(doc)
    text = json.dumps(doc)
    assert secret not in text
    cf001 = [r for r in doc["runs"][0]["results"] if r["ruleId"] == "CF001"]
    assert cf001 and cf001[0]["level"] == "error"
    rule = next(r for r in doc["runs"][0]["tool"]["driver"]["rules"] if r["id"] == "CF001")
    assert rule["properties"]["security-severity"] == "9.0" and "security" in rule["properties"]["tags"]
    assert rule["properties"]["suppressible"] is False


def test_clean_scan_produces_valid_empty_results(repo):
    (repo / "app" / "new_auth_service.py").unlink()
    doc = build_sarif(_scan(repo))
    _validate(doc)
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["invocations"][0] == {"executionSuccessful": True, "properties": {"decision": "APPROVE"}}


def test_pipeline_refusal_is_reported_as_failed_execution_not_as_clean(tmp_path):
    """Not a git repo => the pipeline REJECTs without scanning. SARIF must say
    the tool did not run successfully, never look like 'no findings'."""
    plain = tmp_path / "plain"
    plain.mkdir()
    result = run_validation(CodeFenceConfig.load(str(plain)), run_llm_review=False)
    doc = build_sarif(result)
    _validate(doc)
    inv = doc["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False
    assert "git repository" in inv["toolExecutionNotifications"][0]["message"]["text"]


def test_sarif_with_no_changed_files_and_no_locatable_finding_still_validates():
    r = ValidationResult(decision="REJECT", reasons=["x"], findings={
        "rule_findings": [{"rule_id": "CF012", "level": "error", "message": "Test suite failed",
                           "file": None, "line": None, "fingerprint": "0123456789abcdef"}],
        "suppressed_findings": [], "changed_files": []})
    doc = build_sarif(r)
    _validate(doc)
    assert "locations" not in doc["runs"][0]["results"][0]


def test_write_sarif_is_atomic_and_creates_directories(repo, tmp_path):
    out = tmp_path / "deep" / "dir" / "out.sarif"
    write_sarif(str(out), _scan(repo))
    _validate(json.loads(out.read_text()))
    assert not (tmp_path / "deep" / "dir" / "out.sarif.tmp").exists()


# ------------------------------------------------------------------ CLI

@pytest.mark.parametrize("cmd", ["scan", "check", "run", "ci"])
def test_every_scan_command_can_write_sarif_and_keeps_its_exit_code(repo, tmp_path, cmd):
    out = tmp_path / f"{cmd}.sarif"
    res = CliRunner().invoke(main, [cmd, "--path", str(repo), "--sarif", str(out)])
    expected = 0 if cmd == "ci" else 2          # ci: REVISE doesn't fail the build; scan-like: REVISE == 2
    assert res.exit_code == expected, res.output
    doc = json.loads(out.read_text())
    _validate(doc)
    assert doc["runs"][0]["invocations"][0]["properties"]["decision"] == "REVISE"


def test_sarif_flag_works_alongside_json_output(repo, tmp_path):
    out = tmp_path / "x.sarif"
    res = CliRunner().invoke(main, ["scan", "--path", str(repo), "--json", "--sarif", str(out)])
    assert res.exit_code == 2
    payload = res.output.split("\nSARIF written")[0]
    json.loads(payload[payload.index("{"):])                  # stdout JSON stays parseable
    assert out.exists()


def test_unwritable_sarif_path_reports_but_does_not_change_the_exit_code(repo, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    res = CliRunner().invoke(main, ["scan", "--path", str(repo), "--sarif", str(blocker / "nested" / "o.sarif")])
    assert res.exit_code == 2 and "Could not write SARIF" in res.output


def test_scan_without_sarif_flag_writes_nothing(repo, tmp_path):
    CliRunner().invoke(main, ["scan", "--path", str(repo)])
    assert not list(tmp_path.rglob("*.sarif"))


# ------------------------------------------------------------------ re-verification: odd filenames

@pytest.mark.parametrize("name", ["my file é#1.py", "100%.py", "a?b.py", "日本語 x.py"])
def test_sarif_uris_are_percent_encoded_and_round_trip_to_the_real_path(repo, name):
    from urllib.parse import unquote

    (repo / "app" / name).write_text("class AuthServic:\n    pass\n")            # near-duplicate of AuthService
    result = _scan(repo)
    assert any(f["file"] == f"app/{name}" for f in result.findings["rule_findings"]), "file was not scanned at all"
    doc = build_sarif(result)
    _validate(doc)
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in doc["runs"][0]["results"]]
    encoded = [u for u in uris if u.startswith("app/") and unquote(u) == f"app/{name}"]
    assert encoded, uris
    for u in encoded:
        assert " " not in u and "#" not in u and "?" not in u and u.isascii()
