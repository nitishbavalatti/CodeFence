"""
A change of many Python files must not lose its bandit findings.

For roughly 100+ files bandit prints a "Working... 100%" progress bar to STDOUT before its JSON. CodeFence parsed
stdout as JSON, so every change of 150+ files (its chunk size) was reported as "bandit produced output that is not
valid JSON" (CF013) and the REAL findings -- e.g. 1,500 HIGH shell=True calls -- were never shown; the verdict was
REVISE where the same code in a smaller change was REJECT. Found by a large-scan SARIF experiment.
"""
import shutil

import pytest

from codefence import security_engine as se

needs_bandit = pytest.mark.skipif(shutil.which("bandit") is None and se.find_tool("bandit") is None, reason="bandit not installed")


def _repo(tmp_path, n):
    (tmp_path / "gen").mkdir()
    for i in range(n):
        (tmp_path / "gen" / f"m{i}.py").write_text(f"import subprocess\n\ndef run_{i}(c):\n    return subprocess.call('x ' + c, shell=True)\n")
    return [f"gen/m{i}.py" for i in range(n)]


@needs_bandit
@pytest.mark.parametrize("n", [10, 160, 320])
def test_real_findings_survive_a_change_larger_than_one_chunk(tmp_path, n):
    files = _repo(tmp_path, n)
    findings, available, problem = se.run_bandit(str(tmp_path), files, timeout=240)
    assert problem is None, problem
    assert available
    high = [f for f in findings if "B602" in str(f)]
    assert len(high) == n, f"expected one HIGH shell=True finding per file, got {len(high)} of {n}"


def test_json_start_skips_a_progress_bar_but_not_real_content():
    bar = "Working... ━━━━━━━━━━━━━━━━━━━━ 100% 0:00:00\n"
    assert se._json_start(bar + '{\n  "results": []\n}') == '{\n  "results": []\n}'
    assert se._json_start('{"results": []}') == '{"results": []}'
    assert se._json_start("  \n{\"results\": []}").lstrip().startswith("{")


def test_output_that_is_not_bandits_json_still_fails_closed(tmp_path, monkeypatch):
    from codefence import procutil

    (tmp_path / "a.py").write_text("x = 1\n")
    for stdout in ("Working... 100%\nthis is not json", "", '{"no_results_key": 1}', '[1, 2, 3]'):
        monkeypatch.setattr(procutil, "run_bounded", lambda argv, **kw: procutil.BoundedResult(returncode=0, stdout=stdout, stderr=""))
        monkeypatch.setattr(se, "find_tool", lambda name: "/fake/bandit")
        findings, available, problem = se.run_bandit(str(tmp_path), ["a.py"])
        assert findings == [] and problem and "not valid JSON" in problem, (stdout, problem)


def test_bandit_is_invoked_quietly(tmp_path, monkeypatch):
    from codefence import procutil

    seen = {}

    def fake(argv, **kw):
        seen["argv"] = argv
        return procutil.BoundedResult(returncode=0, stdout='{"results": [], "errors": []}', stderr="")

    (tmp_path / "a.py").write_text("x = 1\n")
    monkeypatch.setattr(procutil, "run_bounded", fake)
    monkeypatch.setattr(se, "find_tool", lambda name: "/fake/bandit")
    se.run_bandit(str(tmp_path), ["a.py"])
    assert "--quiet" in seen["argv"] and "--ignore-nosec" in seen["argv"]
