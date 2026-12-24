"""
Regression guard for exactly the kind of bug that just happened: a new
RiskScore dimension (complexity) was added to the Decision Engine, but the
two places that render a risk score for a human (pipeline.render_text and
ci_integration's PR-comment markdown) were not updated, so the field
silently never showed up anywhere a person would actually see it -- caught
only by manually running a live demo and reading the output.

This test makes that class of bug impossible to reintroduce silently: it
asserts every key in RiskScore.to_dict() (besides 'total', which is
derived) appears in both renderers' output whenever that dimension is
non-zero.
"""

from codefence.decision_engine import RiskScore
from codefence.pipeline import ValidationResult
from codefence.ci_integration import render_pr_comment_markdown


def _all_dimension_names() -> list[str]:
    risk = RiskScore(security=1, architecture=2, complexity=3, dependency=4, testing=5, scope=6)
    return [k for k in risk.to_dict() if k != "total"]


def test_every_risk_dimension_is_named_in_pipeline_render_text():
    risk = RiskScore(security=1, architecture=2, complexity=3, dependency=4, testing=5, scope=6)
    result = ValidationResult(
        decision="REVISE", reasons=["something"],
        findings={"risk_score": risk.to_dict(), "blocked_context": [], "llm_review": None},
    )
    text = result.render_text()
    for dimension in _all_dimension_names():
        assert dimension in text, f"RiskScore dimension '{dimension}' is missing from render_text() output"


def test_every_risk_dimension_is_named_in_ci_markdown():
    risk = RiskScore(security=1, architecture=2, complexity=3, dependency=4, testing=5, scope=6)
    result = ValidationResult(
        decision="REVISE", reasons=["something"],
        findings={"risk_score": risk.to_dict(), "blocked_context": [], "llm_review": None},
    )
    body = render_pr_comment_markdown(result)
    for dimension in _all_dimension_names():
        assert dimension in body, f"RiskScore dimension '{dimension}' is missing from the PR comment markdown"


def test_risk_score_dimensions_are_exactly_what_the_spec_names():
    """Spec section 5: Risk Scoring 'scores security, architecture,
    complexity, dependency, testing, and scope risk.' If this test needs to
    change, that's a deliberate decision about the risk model, not a typo."""
    risk = RiskScore()
    assert set(risk.to_dict().keys()) == {
        "security", "architecture", "complexity", "dependency", "testing", "scope", "total",
    }
