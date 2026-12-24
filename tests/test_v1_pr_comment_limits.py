"""
`cf ci --pr` on a big PR. The comment listed every finding (a PR vendoring a library: 5 MB, 36,000 lines) and was handed to
`gh` as an ARGUMENT, so the post died with "Argument list too long" -- the whole run ended as an internal error with no
decision. GitHub would have refused the body anyway (65,536 characters). Now: bounded lists (most severe first), a hard length
guard, the body on stdin, and any gh problem reported without touching the verdict.
"""
import os
import stat

import pytest

from codefence import ci_integration as ci
from codefence.pipeline import ValidationResult

posix = pytest.mark.skipif(os.name != "posix", reason="shell shim")


def _f(i, rule="CF008", level="warning", msg=None):
    return dict(rule_id=rule, level=level, message=msg or f"problem {i}", fingerprint=f"{i:016x}", file=f"pkg/m{i}.py", line=i % 90 + 1)


def _result(n, **kw):
    return ValidationResult("REJECT", reasons=["2 security finding(s)"], findings={"rule_findings": [_f(i, **kw) for i in range(n)], "risk_score": {"total": 9}})


def test_a_small_scan_is_rendered_exactly_as_before():
    body = ci.render_pr_comment_markdown(_result(3))
    assert "**By rule:**" in body and "more" not in body and body.count("- `CF008`") == 3


def test_the_rule_list_is_capped_and_says_how_many_were_left_out():
    body = ci.render_pr_comment_markdown(_result(36_000))
    assert body.count("- `CF008`") == ci.MAX_RULE_LINES
    assert f"…and {36_000 - ci.MAX_RULE_LINES} more" in body and "36000" in body
    assert len(body) < ci.COMMENT_MAX_CHARS and body.startswith("### ")
    assert "Posted by CodeFence" in body and "**Risk score:**" in body


def test_the_most_severe_findings_are_the_ones_shown():
    low = [_f(i, level="note") for i in range(500)]
    high = [_f(10_000 + i, level="error", msg="the serious one") for i in range(3)]       # last in scan order
    body = ci.render_pr_comment_markdown(ValidationResult("REJECT", findings={"rule_findings": low + high}))
    assert body.count("the serious one") == 3


def test_a_hard_boundary_finding_is_shown_even_when_it_is_low_severity_and_last():
    from codefence.rules import all_rules

    hard = next(r for r in all_rules() if not r.suppressible)
    flood = [_f(i, level="error") for i in range(500)]
    body = ci.render_pr_comment_markdown(ValidationResult("REJECT", findings={"rule_findings": flood + [_f(9999, rule=hard.id, level="note", msg="hard boundary hit")]}))
    assert "hard boundary hit" in body


def test_a_hard_length_guard_keeps_the_verdict_and_footer(monkeypatch):
    monkeypatch.setattr(ci, "COMMENT_MAX_CHARS", 3000)
    r = ValidationResult("REJECT", reasons=["r" * 390 for _ in range(200)], findings={})
    body = ci.render_pr_comment_markdown(r)
    assert len(body) <= 3000 and body.startswith("### ") and body.endswith("a governance layer for AI-generated code.</sub>")
    assert "truncated" in body


def _gh_shim(tmp_path, exit_code=0, stderr=""):
    d = tmp_path / "bin"
    d.mkdir()
    gh = d / "gh"
    gh.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{tmp_path}/args"\ncat > "{tmp_path}/stdin"\n[ -n "{stderr}" ] && echo "{stderr}" >&2\nexit {exit_code}\n')
    gh.chmod(gh.stat().st_mode | stat.S_IEXEC)
    return d


@posix
def test_the_body_goes_on_stdin_so_a_huge_comment_cannot_hit_the_argument_limit(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", f"{_gh_shim(tmp_path)}{os.pathsep}{os.environ['PATH']}")
    body = "x" * 500_000                                     # far over the ~128 KB single-argument limit
    ok, msg = ci.post_pr_comment_via_gh(str(tmp_path), "7", body)
    assert ok, msg
    assert (tmp_path / "args").read_text().split() == ["pr", "comment", "7", "--body-file", "-"]
    assert (tmp_path / "stdin").read_text() == body


@posix
def test_a_failing_gh_is_reported_not_raised_and_non_ascii_survives(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", f"{_gh_shim(tmp_path, exit_code=1, stderr='HTTP 403: Resource not accessible')}{os.pathsep}{os.environ['PATH']}")
    ok, msg = ci.post_pr_comment_via_gh(str(tmp_path), "7", "héllo — ✓")
    assert not ok and "403" in msg
    assert (tmp_path / "stdin").read_bytes().decode("utf-8") == "héllo — ✓"


@posix
@pytest.mark.parametrize("bad", ["--repo=evil/x", "-R", "", "  "])
def test_a_pr_value_that_could_be_read_as_a_gh_option_is_refused(tmp_path, monkeypatch, bad):
    monkeypatch.setenv("PATH", f"{_gh_shim(tmp_path)}{os.pathsep}{os.environ['PATH']}")
    ok, msg = ci.post_pr_comment_via_gh(str(tmp_path), bad, "body")
    assert not ok and "invalid PR number" in msg and not (tmp_path / "args").exists()


def test_a_gh_that_cannot_be_started_never_raises(tmp_path, monkeypatch):
    from codefence import procutil

    monkeypatch.setattr(ci, "gh_cli_available", lambda: True)
    monkeypatch.setattr(procutil, "run_group", lambda *a, **k: (_ for _ in ()).throw(OSError(7, "Argument list too long")))
    ok, msg = ci.post_pr_comment_via_gh(str(tmp_path), "7", "b")
    assert not ok and "could not be started" in msg
