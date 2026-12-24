"""
Risk-score weights (spec §9: "weights are configurable").

The risk score is a PRIORITISATION AID. It is the sum of per-finding weights and it NEVER changes the verdict: the
verdict comes from the explicit gates in `decision_engine.make_decision`. That is why it is safe to let a team tune the
weights: setting every weight to 0 cannot turn a REJECT into an APPROVE, and a huge weight cannot turn an APPROVE
into a REJECT. (Both are pinned by tests.)

Defaults are the ones documented in docs/SCORING.md. A policy may override any of them:

    scoring:
      weights:
        duplication: 4
        sast_low: 0

An unknown weight name or a value that is not an integer in 0..MAX_WEIGHT is a policy ERROR (exit 3), not a silent
fallback: a typo such as `duplicaton: 4` must not leave the team believing duplication now weighs 4.
"""

from __future__ import annotations

from typing import Any

MAX_WEIGHT = 100

DEFAULT_WEIGHTS: dict[str, int] = {
    "secret": 5,                    # CF001: a recognised credential format
    "guessed_secret": 3,            # CF018 in production code
    "guessed_secret_in_test": 1,    # CF018 in a test file
    "unscanned_file": 1,            # CF013: a changed file that could not be scanned
    "sast_low": 1,
    "sast_medium": 2,
    "sast_high": 4,
    "vulnerable_dependency": 2,
    "missing_auth": 2,
    "duplication": 2,
    "new_dependency": 1,
    "scope_warning": 1,
    "complexity": 1,
    "architecture_violation": 2,    # each layering violation, import cycle or unreviewed dependency (CF014-CF016)
    "architecture_check_failed": 1,
    "test_failure": 2,              # each failed or errored test
    "test_unfinished": 2,
    "coverage_gap": 1,
    "readiness_error": 3,           # each production-readiness finding at level error (CF019+; e.g. JWT verification off)
    "readiness_warning": 2,         # ... at level warning
    "readiness_note": 1,            # ... at level note (non-blocking)
    "readiness_check_failed": 1,    # a readiness check that could not run (unparsable file, crashed check)
}


def validate_weights(value: Any) -> list[str]:
    """-> human-readable problems with a `scoring.weights` value (empty when it is valid)."""
    if value is None:
        return []
    if not isinstance(value, dict):
        return [f"'scoring.weights' must be a mapping of weight name to integer, got {type(value).__name__}"]
    problems: list[str] = []
    for name, weight in value.items():
        if name not in DEFAULT_WEIGHTS:
            problems.append(f"'scoring.weights.{name}' is not a known weight (known: {', '.join(sorted(DEFAULT_WEIGHTS))})")
        elif not isinstance(weight, int) or isinstance(weight, bool) or not 0 <= weight <= MAX_WEIGHT:
            problems.append(f"'scoring.weights.{name}' is {weight!r}; expected an integer from 0 to {MAX_WEIGHT}")
    return problems


def resolve_weights(overrides: Any = None) -> dict[str, int]:
    """Defaults overlaid with VALID overrides. Invalid entries are ignored here: the policy validator has already
    rejected such a policy, so this only protects hand-built configs from raising inside the decision engine."""
    weights = dict(DEFAULT_WEIGHTS)
    if isinstance(overrides, dict):
        for name, weight in overrides.items():
            if name in weights and isinstance(weight, int) and not isinstance(weight, bool) and 0 <= weight <= MAX_WEIGHT:
                weights[name] = weight
    return weights
