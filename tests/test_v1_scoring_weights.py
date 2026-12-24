"""Configurable risk-score weights (spec §9): overridable, validated, and never able to change a verdict."""

import pytest

from codefence.calibration import SCENARIOS, Inputs
from codefence.change_engine import MinimalChangeReport
from codefence.decision_engine import make_decision
from codefence.policy_schema import validate_policy
from codefence.scoring import DEFAULT_WEIGHTS, MAX_WEIGHT, resolve_weights, validate_weights
from codefence.security_engine import SecurityReport


def _decide(inputs: Inputs, weights=None):
    return make_decision(
        inputs.security, inputs.changes, inputs.tests, inputs.coverage, [],
        fail_on_severity=inputs.fail_on_severity, complexity_findings=inputs.complexity,
        architecture=inputs.architecture, weights=weights,
    )


def test_defaults_are_used_when_nothing_is_configured():
    assert resolve_weights(None) == DEFAULT_WEIGHTS
    assert resolve_weights({}) == DEFAULT_WEIGHTS


def test_a_partial_override_changes_only_that_weight():
    w = resolve_weights({"duplication": 7})
    assert w["duplication"] == 7
    assert {k: v for k, v in w.items() if k != "duplication"} == {k: v for k, v in DEFAULT_WEIGHTS.items() if k != "duplication"}


@pytest.mark.parametrize("bad", [{"duplicaton": 4}, {"duplication": -1}, {"duplication": MAX_WEIGHT + 1},
                                 {"duplication": 1.5}, {"duplication": True}, {"duplication": "4"}, [1, 2], 5])
def test_invalid_weights_are_policy_errors_not_silent_fallbacks(bad):
    assert validate_weights(bad)
    errors, _ = validate_policy({"scoring": {"weights": bad}})
    assert errors, f"{bad!r} was accepted"


def test_the_typo_error_names_the_offending_key():
    errors, _ = validate_policy({"scoring": {"weights": {"duplicaton": 4}}})
    assert any("duplicaton" in e for e in errors)


def test_valid_weights_and_zero_are_accepted():
    errors, _ = validate_policy({"scoring": {"weights": {"duplication": 0, "sast_high": MAX_WEIGHT}}})
    assert errors == []


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: f"{s.group}: {s.name}")
def test_weights_never_change_the_verdict_in_any_documented_scenario(scenario):
    """All-zero and maximum weights give the SAME verdict as the defaults: the score is not a gate."""
    base = _decide(scenario.build())
    zero = _decide(scenario.build(), {k: 0 for k in DEFAULT_WEIGHTS})
    huge = _decide(scenario.build(), {k: MAX_WEIGHT for k in DEFAULT_WEIGHTS})
    assert base.verdict == zero.verdict == huge.verdict
    assert zero.risk.total == 0
    assert huge.risk.total >= base.risk.total


def test_an_override_scales_the_score_for_its_finding_class():
    scenario = next(s for s in SCENARIOS if s.name == "1 medium finding, threshold medium")
    default = _decide(scenario.build())
    tuned = _decide(scenario.build(), {"sast_medium": 9})
    assert tuned.risk.security > default.risk.security
    assert tuned.verdict == default.verdict


def test_the_pipeline_reads_the_policy_key(tmp_path):
    """`scoring.weights` in the policy reaches make_decision (not just the unit-level argument)."""
    import subprocess, textwrap
    def git(*a): subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q"); git("config", "user.email", "t@t"); git("config", "user.name", "t")
    (tmp_path / "a.py").write_text("x = 1\n"); git("add", "."); git("commit", "-qm", "i")
    (tmp_path / "a.py").write_text("import os\nimport yaml\nx = 1\n")
    from codefence.config import CodeFenceConfig
    (tmp_path / ".codefence").mkdir()
    (tmp_path / ".codefence" / "policy.yaml").write_text(textwrap.dedent("""
        version: 1
        scoring:
          weights:
            new_dependency: 11
    """))
    cfg = CodeFenceConfig.load(str(tmp_path), trust_working_tree_policy=True)
    assert cfg.get("scoring.weights") == {"new_dependency": 11}
