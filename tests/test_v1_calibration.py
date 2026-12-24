"""Scoring calibration: every documented scenario holds, the docs cannot drift, and the verdict has the
properties the spec requires (monotonic; a good score never offsets a gate)."""

import os
import re

from hypothesis import given, settings
from hypothesis import strategies as st

from codefence.calibration import SCENARIOS, Inputs, evaluate, render_markdown
from codefence.decision_engine import make_decision
from codefence.security_engine import SecurityReport
from codefence.change_engine import MinimalChangeReport

RANK = {"APPROVE": 0, "REVISE": 1, "REJECT": 2}
DOC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "SCORING.md")


def test_every_documented_scenario_produces_its_documented_verdict_and_score():
    wrong = [(s.group, s.name, evaluate(s), (s.verdict, s.risk)) for s in SCENARIOS if evaluate(s) != (s.verdict, s.risk)]
    assert wrong == []


def test_the_committed_scoring_doc_matches_the_scenarios_exactly():
    text = open(DOC, encoding="utf-8").read()
    m = re.search(r"<!-- BEGIN SCENARIOS -->\n(.*?)<!-- END SCENARIOS -->", text, re.S)
    assert m, "docs/SCORING.md lost its generated block"
    assert m.group(1) == render_markdown(), "docs/SCORING.md is stale: run `python -m codefence.calibration` and paste the table"


def test_the_doc_states_the_weights_the_engine_really_uses():
    text = open(DOC, encoding="utf-8").read()
    assert "| Probable secret (a recognised credential format, CF001) | 5 each |" in text and "high 4, medium 2, low 1" in text
    assert "| Guessed credential (CF018): production code / test file | 3 each / 1 each |" in text
    one_secret = next(s for s in SCENARIOS if s.name == "1 probable secret")
    assert evaluate(one_secret) == ("REJECT", 5)


def test_same_score_different_verdict_is_real():
    group = [s for s in SCENARIOS if s.group == "Same score, different verdict" and s.risk == 5]
    assert {evaluate(s)[0] for s in group} == {"APPROVE", "REVISE", "REJECT"}


def merge(a: Inputs, b: Inputs, threshold: str) -> Inputs:
    sec = SecurityReport(
        sast_findings=a.security.sast_findings + b.security.sast_findings,
        secret_findings=a.security.secret_findings + b.security.secret_findings,
        missing_auth=a.security.missing_auth + b.security.missing_auth,
        vulnerable_dependencies=a.security.vulnerable_dependencies + b.security.vulnerable_dependencies,
        unscanned_files=a.security.unscanned_files + b.security.unscanned_files,
    )
    ch = MinimalChangeReport(
        duplications=a.changes.duplications + b.changes.duplications,
        new_dependencies=a.changes.new_dependencies + b.changes.new_dependencies,
        scope_findings=a.changes.scope_findings + b.changes.scope_findings,
    )
    worst = max((a.tests, b.tests), key=lambda t: (t.failed > 0, t.timed_out or t.returncode in (3, 4), not t.ran))
    arch = a.architecture or b.architecture
    if a.architecture and b.architecture:
        from codefence.architecture_guard import ArchitectureReport
        arch = ArchitectureReport(violations=a.architecture.violations + b.architecture.violations,
                                  problems=a.architecture.problems + b.architecture.problems)
    return Inputs(security=sec, changes=ch, tests=worst, coverage=a.coverage + b.coverage,
                  complexity=a.complexity + b.complexity, architecture=arch, fail_on_severity=threshold)


def verdict_of(i: Inputs) -> str:
    return make_decision(i.security, i.changes, i.tests, i.coverage, [], fail_on_severity=i.fail_on_severity,
                         complexity_findings=i.complexity, architecture=i.architecture).verdict


@settings(max_examples=300, deadline=None)
@given(st.sampled_from(SCENARIOS), st.sampled_from(SCENARIOS), st.sampled_from(["low", "medium", "high"]))
def test_adding_findings_never_makes_a_verdict_milder(sa, sb, threshold):
    a, b = sa.build(), sb.build()
    merged = verdict_of(merge(a, b, threshold))
    a.fail_on_severity = b.fail_on_severity = threshold
    assert RANK[merged] >= max(RANK[verdict_of(a)], RANK[verdict_of(b)])


@settings(max_examples=200, deadline=None)
@given(st.sampled_from([s for s in SCENARIOS if s.verdict == "REJECT"]), st.sampled_from(SCENARIOS), st.sampled_from(["low", "medium", "high"]))
def test_a_reject_gate_is_never_outweighed(reject_s, other_s, threshold):
    assert verdict_of(merge(reject_s.build(), other_s.build(), threshold)) == "REJECT"


@settings(max_examples=100, deadline=None)
@given(st.sampled_from(SCENARIOS))
def test_a_stricter_threshold_never_helps(s):
    verdicts = []
    for threshold in ("high", "medium", "low"):          # progressively stricter
        i = s.build()
        i.fail_on_severity = threshold
        verdicts.append(RANK[verdict_of(i)])
    assert verdicts == sorted(verdicts)


def test_unfinished_or_crashed_checks_are_never_an_approval():
    from codefence.test_engine import TestRunReport

    for tests in (TestRunReport(ran=True, returncode=-1, timed_out=True), TestRunReport(ran=True, returncode=3),
                  TestRunReport(ran=True, returncode=4), TestRunReport(ran=True, returncode=2)):
        assert verdict_of(Inputs(tests=tests)) != "APPROVE", tests
