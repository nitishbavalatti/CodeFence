"""
Cancellation and timeouts beyond bandit/LLM (found by hanging each external tool on purpose):

* pip-audit timed out via subprocess.run -> only pip-audit died, its children were orphaned.
* SIGTERM (CI cancel, `timeout`, `kill`) killed cf instantly with no cleanup -> scanner/test children orphaned (they run in their
  own sessions, so a terminal Ctrl-C never reaches them either). Now: exit 143, "no decision was made", nothing left running.
* git had no timeout at all, gh pr comment neither: a wedged one hung the scan / the CI job forever.
"""
from __future__ import annotations

import os
import signal
import stat
import subprocess
import time

import pytest

from codefence import security_engine as se
from codefence.procutil import run_group

from .test_phase2_gaps import _alive, _spawn_cf, _wait_for

posix = pytest.mark.skipif(os.name != "posix", reason="process groups / signals are POSIX")


def _hanging_tool(path, pidfile, childfile, passthrough_version=None):
    pre = f'case "$*" in *--version*) exec {passthrough_version} "$@";; esac\n' if passthrough_version else ""
    path.write_text(f'#!/bin/sh\n{pre}echo $$ > "{pidfile}"\nsleep 300 &\necho $! > "{childfile}"\nwait\n')
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _assert_nothing_left(pidfile, childfile):
    time.sleep(0.5)
    assert not _alive(int(pidfile.read_text())), "the tool was left running"
    assert not _alive(int(childfile.read_text())), "a child of the tool was left running"


@posix
def test_run_group_kills_the_whole_group_on_timeout_and_still_raises(tmp_path):
    pidfile, childfile = tmp_path / "p", tmp_path / "c"
    tool = tmp_path / "tool"
    _hanging_tool(tool, pidfile, childfile)
    with pytest.raises(subprocess.TimeoutExpired):
        run_group([str(tool)], timeout=1.5)
    _assert_nothing_left(pidfile, childfile)


def test_run_group_returns_output_and_passes_stdin():
    r = run_group(["cat"], timeout=10, input=b"hello")
    assert r.returncode == 0 and r.stdout == b"hello"
    r = run_group(["sh", "-c", "echo out; echo err >&2; exit 3"], timeout=10, text=True)
    assert (r.returncode, r.stdout.strip(), r.stderr.strip()) == (3, "out", "err")


@posix
def test_pip_audit_timeout_leaves_no_orphans(tmp_path, monkeypatch):
    pidfile, childfile = tmp_path / "p", tmp_path / "c"
    tool = tmp_path / "pip-audit"
    _hanging_tool(tool, pidfile, childfile)
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    monkeypatch.setattr(se, "find_tool", lambda name: str(tool))
    findings, available, problem = se.run_pip_audit(str(tmp_path), timeout=2)
    assert findings == [] and not available and "timed out" in problem
    _assert_nothing_left(pidfile, childfile)


@posix
def test_sigterm_during_a_scan_exits_143_with_no_decision_and_no_orphans(h, repo, tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    pidfile, childfile = tmp_path / "b.pid", tmp_path / "b-child.pid"
    _hanging_tool(bindir / "bandit", pidfile, childfile)
    (repo / "app" / "feature.py").write_text("def feature():\n    return 1\n")
    proc = _spawn_cf(h, ["scan", "--no-tests", "--no-llm", "--path", str(repo)], repo,
                     {"PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}", "CODEFENCE_TOOLS_FROM_PATH_ONLY": "1"})
    try:
        assert _wait_for(pidfile) and _wait_for(childfile), "the fake bandit never started"
        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert proc.returncode == 143, (proc.returncode, out, err)
    assert "no decision was made" in err.lower() and "APPROVE" not in out
    _assert_nothing_left(pidfile, childfile)


@posix
def test_a_hung_git_is_an_error_not_a_hang_and_not_an_approval(h, repo, tmp_path):
    import shutil

    bindir = tmp_path / "bin"
    bindir.mkdir()
    pidfile, childfile = tmp_path / "g.pid", tmp_path / "g-child.pid"
    _hanging_tool(bindir / "git", pidfile, childfile, passthrough_version=shutil.which("git"))
    (repo / "app" / "feature.py").write_text("def feature():\n    return 1\n")
    t0 = time.time()
    p = h.cf("scan", "--no-tests", "--no-llm", "--path", str(repo),
             env={"PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}", "CODEFENCE_GIT_TIMEOUT": "2"}, timeout=60)
    assert time.time() - t0 < 40
    assert p.code not in (0, 1, 2), p.out                      # neither APPROVE, REJECT nor REVISE: CodeFence could not run
    assert "timed out" in p.out and "APPROVE" not in p.stdout
    _assert_nothing_left(pidfile, childfile)


@posix
def test_a_hung_gh_does_not_hang_ci_and_does_not_change_the_decision(h, repo, tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    pidfile, childfile = tmp_path / "gh.pid", tmp_path / "gh-child.pid"
    _hanging_tool(bindir / "gh", pidfile, childfile)
    (repo / "app" / "feature.py").write_text("def feature():\n    return 1\n")
    env = {"PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}", "CODEFENCE_GH_TIMEOUT": "2"}
    base = h.cf("ci", "--base", "HEAD", "--no-tests", "--no-llm", "--path", str(repo))
    p = h.cf("ci", "--base", "HEAD", "--pr", "7", "--no-tests", "--no-llm", "--path", str(repo), env=env, timeout=90)
    assert "timed out" in p.out and p.code == base.code, (p.code, base.code, p.out)
    _assert_nothing_left(pidfile, childfile)


@posix
def test_running_cf_in_process_does_not_leave_a_sigterm_handler_behind():
    """main() installs a SIGTERM handler so a CI cancel cleans up child processes. Run IN-PROCESS (CliRunner, embedding) it must restore the
    previous handler: it used to leak, so a later SIGTERM to the host process (a harness `timeout`) became an exception inside a random
    test, which then exited 143 without writing its output (seen as a stray failure in a chunked CI run)."""
    from click.testing import CliRunner

    from codefence.cli import main

    before = signal.getsignal(signal.SIGTERM)
    marker = lambda *a: None
    signal.signal(signal.SIGTERM, marker)
    try:
        CliRunner().invoke(main, ["--help"])
        CliRunner().invoke(main, ["rules"])
        assert signal.getsignal(signal.SIGTERM) is marker
    finally:
        signal.signal(signal.SIGTERM, before)
