"""Edges that the mypy clean-up touched: each must fail closed / stay quiet, not crash obscurely."""

import io
import sys

import pytest

from codefence import dependencies
from codefence.agent_adapter import AgentAdapter
from codefence.sandbox import Decision, PermissionEngine


def test_classifying_a_command_argument_without_a_boundary_fails_loudly_not_with_attributeerror():
    with pytest.raises(RuntimeError, match="protected_read_boundary"):
        PermissionEngine()._classify_command_argument(".env")


def test_a_requirement_the_parser_gave_no_name_for_goes_to_a_human_not_to_the_dependency_checker(monkeypatch):
    monkeypatch.setattr(dependencies, "parse_requirement_spec", lambda s: dependencies.RequirementSpec(name=None, error=None))
    adapter = object.__new__(AgentAdapter)           # the guard must act before any adapter state is touched
    decision = adapter._evaluate_install_dependency("weird thing")
    assert decision.decision == Decision.REVIEW and "no package name" in decision.reason


def test_hardening_output_streams_survives_streams_without_reconfigure(monkeypatch):
    from codefence.cli import _harden_output_streams

    monkeypatch.setattr(sys, "stdout", io.StringIO())            # StringIO has no .reconfigure
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    _harden_output_streams()                                      # must not raise


def test_hardening_output_streams_still_switches_a_real_stream_to_backslashreplace(monkeypatch):
    from codefence.cli import _harden_output_streams

    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="latin-1", errors="strict")
    monkeypatch.setattr(sys, "stdout", stream)
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    _harden_output_streams()
    print("em dash \u2014 ok", file=stream, flush=True)           # unencodable in latin-1: used to crash the verdict
    assert b"\\u2014" in raw.getvalue()


def test_a_reconfigure_that_raises_valueerror_is_tolerated(monkeypatch):
    from codefence.cli import _harden_output_streams

    class Odd(io.StringIO):
        def reconfigure(self, **kw):
            raise ValueError("cannot reconfigure now")

    monkeypatch.setattr(sys, "stdout", Odd())
    monkeypatch.setattr(sys, "stderr", Odd())
    _harden_output_streams()
