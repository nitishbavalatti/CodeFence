"""
SARIF vs GitHub code scanning's documented ingestion limits.

GitHub REJECTS (does not trim) a file with more than 25,000 results per run or over 10 MB gzipped, so an export that
ignores the limits makes `upload-sarif` fail for exactly the repositories with the most findings (a legacy repo with a
big baseline; a PR that vendors a library). CodeFence therefore drops the lowest-priority results itself, never
silently, and never in a way that changes its own decision.
"""
import json
import os
import random
import string
from types import SimpleNamespace as NS

import pytest

from codefence import sarif
from codefence.rules import RULES, all_rules
from codefence.sarif import GITHUB_MAX_RESULTS_PER_RUN, MAX_MESSAGE_CHARS, build_sarif, write_sarif

jsonschema = pytest.importorskip("jsonschema")
SCHEMA = json.load(open(os.path.join(os.path.dirname(__file__), "data", "sarif-schema-2.1.0.json")))


def _finding(i, rule="CF008", level="warning", msg=None, **kw):
    return dict(rule_id=rule, level=level, message=msg or f"finding number {i}", fingerprint=f"{i:016x}",
                file=f"pkg/m{i % 50}.py", line=(i % 500) + 1, **kw)


def _scan(active=(), baselined=(), suppressed=()):
    return NS(findings={"rule_findings": list(active), "baselined_findings": list(baselined),
                        "suppressed_findings": list(suppressed), "changed_files": ["a.py"],
                        "baseline": {"status": "committed"}}, decision="REVISE", reasons=[])


def _results(doc):
    return doc["runs"][0]["results"]


def _notes(doc):
    return doc["runs"][0]["invocations"][0].get("toolExecutionNotifications", [])


def test_sast_scores_include_suppressed_and_baselined_results():
    doc = build_sarif(_scan(active=[_finding(1)], suppressed=[
        _finding(2, level="note", suppression={"reason": "reviewed"})],
        baselined=[_finding(3, level="error")]))
    jsonschema.Draft7Validator(SCHEMA).validate(doc)
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    medium, low, high = _results(doc)
    assert medium["ruleId"] == "CF008"
    assert [rules[r["ruleIndex"]]["properties"]["security-severity"]
            for r in (medium, low, high)] == ["5.0", "2.0", "8.0"]
    assert low["suppressions"][0]["justification"] == "reviewed"
    assert high["baselineState"] == "unchanged" and high["suppressions"]


def test_a_normal_scan_is_not_truncated_and_says_nothing_about_it():
    doc = build_sarif(_scan(active=[_finding(i) for i in range(50)]))
    assert len(_results(doc)) == 50
    assert "truncated" not in doc["runs"][0]["invocations"][0]["properties"] and not _notes(doc)


def test_exactly_the_github_maximum_is_kept_whole():
    doc = build_sarif(_scan(active=[_finding(i) for i in range(GITHUB_MAX_RESULTS_PER_RUN)]))
    assert len(_results(doc)) == GITHUB_MAX_RESULTS_PER_RUN and not _notes(doc)


def test_more_than_the_maximum_is_cut_to_the_maximum_and_announced():
    doc = build_sarif(_scan(active=[_finding(i) for i in range(GITHUB_MAX_RESULTS_PER_RUN + 1500)]))
    assert len(_results(doc)) == GITHUB_MAX_RESULTS_PER_RUN
    t = doc["runs"][0]["invocations"][0]["properties"]["truncated"]
    assert t["total_findings"] == GITHUB_MAX_RESULTS_PER_RUN + 1500 and t["exported"] == GITHUB_MAX_RESULTS_PER_RUN
    assert any(n["level"] == "warning" and "truncated" in n["message"]["text"] for n in _notes(doc))
    jsonschema.Draft7Validator(SCHEMA).validate(doc)                    # still a valid SARIF log


def test_active_findings_survive_before_baselined_ones():
    active = [_finding(i) for i in range(6000)]
    baselined = [_finding(10_000_000 + i) for i in range(30_000)]
    doc = build_sarif(_scan(active=active, baselined=baselined))
    kinds = [r.get("baselineState") for r in _results(doc)]
    assert len(kinds) == GITHUB_MAX_RESULTS_PER_RUN
    assert kinds.count("new") == 6000                                   # every NEW finding is exported
    assert kinds.count("unchanged") == GITHUB_MAX_RESULTS_PER_RUN - 6000


def test_suppressed_findings_rank_above_baselined_ones():
    sup = [dict(_finding(20_000_000 + i), suppression={"reason": "r"}) for i in range(10)]
    doc = build_sarif(_scan(active=[_finding(i) for i in range(GITHUB_MAX_RESULTS_PER_RUN)], suppressed=sup,
                            baselined=[_finding(30_000_000)]))
    assert len(_results(doc)) == GITHUB_MAX_RESULTS_PER_RUN              # active fill it; the tail was dropped, in order
    assert not any(r.get("baselineState") == "unchanged" for r in _results(doc))


def test_a_hard_boundary_finding_is_never_the_one_dropped_for_being_low_severity():
    hard = next(r for r in all_rules() if not r.suppressible)
    flood = [_finding(i, level="error") for i in range(GITHUB_MAX_RESULTS_PER_RUN + 5000)]
    last = _finding(999_999_999, rule=hard.id, level="note")             # last in scan order AND the lowest level
    doc = build_sarif(_scan(active=flood + [last]))
    assert any(r["ruleId"] == hard.id for r in _results(doc)), "a hard-boundary finding must outrank ordinary errors"


def test_higher_severity_active_findings_are_kept_over_lower_ones():
    notes = [_finding(i, level="note") for i in range(GITHUB_MAX_RESULTS_PER_RUN)]
    errors = [_finding(50_000_000 + i, level="error") for i in range(100)]
    doc = build_sarif(_scan(active=notes + errors))                      # the errors come LAST in scan order
    assert sum(1 for r in _results(doc) if r["level"] == "error") == 100


def test_gzip_size_is_bounded_even_for_incompressible_findings(monkeypatch):
    monkeypatch.setattr(sarif, "GZIP_TARGET_BYTES", 200_000)
    rnd = random.Random(7)
    noise = lambda n: "".join(rnd.choices(string.ascii_letters + string.digits, k=n))
    findings = [_finding(i, msg=noise(3000)) for i in range(400)]        # ~1.2 MB of incompressible text
    doc = build_sarif(_scan(active=findings))
    import gzip
    assert len(gzip.compress(json.dumps(doc).encode())) < 200_000 + 60_000     # target + the rest of the document
    assert 0 < len(_results(doc)) < 400
    assert "10 MB" in doc["runs"][0]["invocations"][0]["properties"]["truncated"]["reason"]


def test_an_enormous_message_is_clamped_not_exported_whole():
    doc = build_sarif(_scan(active=[_finding(1, msg="y" * 500_000)]))
    text = _results(doc)[0]["message"]["text"]
    assert len(text) <= MAX_MESSAGE_CHARS + 50 and "truncated" in text


def test_write_sarif_reports_truncation_and_the_decision_is_untouched(tmp_path):
    big = _scan(active=[_finding(i) for i in range(GITHUB_MAX_RESULTS_PER_RUN + 10)])
    info = write_sarif(str(tmp_path / "o.sarif"), big)
    assert info and info["exported"] == GITHUB_MAX_RESULTS_PER_RUN
    assert big.decision == "REVISE"                                      # export concern only
    assert write_sarif(str(tmp_path / "s.sarif"), _scan(active=[_finding(1)])) is None


def test_the_real_rule_registry_meets_githubs_text_limits():
    doc = build_sarif(_scan(active=[_finding(1)]))
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert len(rules) == len(RULES) <= 25_000
    for r in rules:
        assert 0 < len(r["name"]) <= 255, r["id"]
        assert 0 < len(r["shortDescription"]["text"]) <= 1024, r["id"]
        assert 0 < len(r["fullDescription"]["text"]) <= 1024, r["id"]
        assert len(r["properties"]["tags"]) <= 20, r["id"]


def test_every_result_has_a_location_and_a_message():
    doc = build_sarif(_scan(active=[_finding(i) for i in range(20)]))
    assert all(r["locations"] and r["message"]["text"].strip() for r in _results(doc))
