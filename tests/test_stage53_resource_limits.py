"""
Resource limits: untrusted input must not be able to make a CodeFence check slow.

Found by the sixth re-audit's adversarial-timing probe:
  * `parse_requirement_spec` was quadratic in the length of an environment marker
    (a 1 MB marker took ~9 s): the tokenising loop re-sliced the remaining text each step;
  * `evaluate_command` had no size bound (100k chained commands: 12 s; 100k arguments: 3 s)
    although the permission hooks sit on the agent's critical path.
Over-limit input is never "analysed slowly": it fails to REVIEW (a human) or is rejected.

(Parameters are built by named factories with explicit ids so a failure can never print a
megabyte-sized argument into the report.)
"""

import time

import pytest

from codefence.dependencies import parse_requirement_spec
from codefence.sandbox import Decision, PermissionEngine

BUDGET = 2.0
M = 1_000_000


def _fast(fn, *args):
    t = time.perf_counter()
    result = fn(*args)
    elapsed = time.perf_counter() - t
    assert elapsed < BUDGET, f"took {elapsed:.2f}s"
    return result


SPECS = {
    "marker-and-chain": lambda: "a;" + "python_version>'1' and " * 50_000,
    "long-name": lambda: "a" * M,
    "many-specifiers": lambda: "a" + ">=1," * 100_000,
    "extras": lambda: "a[" + "x," * 500_000,
    "open-parens": lambda: "a;" + "(" * 500_000,
    "marker-spaces": lambda: "a;" + " " * M,
    "marker-quotes": lambda: "a;" + "'" * M,
    "or-chain": lambda: "a;" + "os_name == 'x' or " * 100_000 + "z",
}


@pytest.mark.parametrize("name", list(SPECS), ids=list(SPECS))
def test_pathological_requirement_specs_are_rejected_quickly(name):
    spec = SPECS[name]()
    r = _fast(parse_requirement_spec, spec)
    if name == "marker-spaces":
        return                      # plain trailing spaces are forgiven, leaving the harmless `a;`: only speed matters
    assert r.name is None and r.error


def test_the_length_limit_is_stated_in_the_reason():
    assert "too long" in parse_requirement_spec("a" * 5_000).error.lower()


@pytest.mark.parametrize("spec", [
    "requests", "requests[security]>=2.0,<3 ; python_version >= '3.8' and sys_platform == 'linux'", "a" * 200,
    "flask-cors~=4.0", "x" + ">=1.0," * 20 + "<2",
], ids=["plain", "full-pep508", "long-name-200", "hyphenated", "many-specifiers-20"])
def test_ordinary_specs_are_unaffected(spec):
    assert parse_requirement_spec(spec).error is None


def test_a_long_but_valid_marker_is_linear():
    marker = " or ".join(f"python_version == '3.{i % 20}'" for i in range(30))
    r = _fast(parse_requirement_spec, f"requests; {marker}")
    assert r.error is None or "too long" in r.error


ENGINE = PermissionEngine()

COMMANDS = {
    "100k-chained-semicolons": lambda: "ls " + ";ls " * 100_000,
    "100k-quoted-args": lambda: "echo " + "'a b' " * 100_000,
    "500k-args": lambda: "echo " + "a " * 500_000,
    "50k-and-chain": lambda: "ls " + "&& ls " * 50_000,
    "5k-nested-substitution": lambda: "echo " + "$(echo " * 5_000 + ")" * 5_000,
    "5MB-single-word": lambda: "echo " + "x" * 5_000_000,
    "1000-segments": lambda: "cat app/a.py; " * 1000,
}


@pytest.mark.parametrize("name", list(COMMANDS), ids=list(COMMANDS))
def test_oversized_commands_fail_to_review_quickly(name):
    d = _fast(ENGINE.evaluate_command, COMMANDS[name]())
    assert d.decision in (Decision.REVIEW, Decision.BLOCK), d.decision
    if d.decision == Decision.REVIEW:
        assert "too" in d.reason.lower()


def test_deny_patterns_still_apply_to_oversized_input():
    d = _fast(ENGINE.evaluate_command, "rm -rf / " + "x" * 200_000)
    assert d.decision == Decision.BLOCK


def test_realistic_long_commands_are_still_analysed():
    long_but_real = "grep -rn pattern " + " ".join(f"src/module_{i}.py" for i in range(300))
    assert ENGINE.evaluate_command(long_but_real).decision == Decision.ALLOW
    chain = "; ".join(f"echo {i}" for i in range(50))
    assert ENGINE.evaluate_command(chain).decision == Decision.ALLOW


def test_a_protected_path_inside_a_big_but_in_limit_command_is_still_blocked(tmp_path):
    from codefence.confidentiality import ConfidentialityBoundary
    (tmp_path / ".env").write_text("x")
    eng = PermissionEngine(protected_read_boundary=ConfidentialityBoundary(block_patterns=[".env"]), repo_root=str(tmp_path))
    cmd = "; ".join(f"echo {i}" for i in range(100)) + "; cat .env"
    assert eng.evaluate_command(cmd).decision == Decision.BLOCK
