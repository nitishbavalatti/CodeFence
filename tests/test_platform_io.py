"""File and execution invariants for native and POSIX test runners."""
import os
import sys

import pytest

from codefence import procutil, safeio, sandbox
from codefence.repo_intel import build_architecture_graph
from codefence.test_engine import TestRunReport, run_tests


def test_binary_input_and_bounds(tmp_path):
    file = tmp_path / "input"
    contents = b"prefix\r\n\x1aafter"
    file.write_bytes(contents)
    assert safeio.read_regular_file(str(file), len(contents)).data == contents
    assert safeio.read_regular_file(str(file), len(contents) - 1).data is None
    assert safeio.inspect_file(str(tmp_path)) == "is a directory"
    assert safeio.inspect_file(str(file.with_suffix(".missing"))) == "file not found"


def test_graph_keys_follow_git(tmp_path):
    package = tmp_path / "sub"
    package.mkdir()
    (package / "module.py").write_text("def sample(): pass\n")
    for _ in range(2):
        graph = build_architecture_graph(str(tmp_path), cache_path=str(tmp_path / "cache.json"))
        assert list(graph.files) == ["sub/module.py"]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows device namespace and launcher")
def test_windows_devices_and_test_interpreter(tmp_path, monkeypatch):
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    for name in ("NUL", r"\\.\pipe\codefence-test"):
        assert safeio.read_regular_file(name).problem == "not a regular file"
    calls = []

    def record(argv, **kwargs):
        calls.append(argv)
        return procutil.BoundedResult(0)

    monkeypatch.setattr(procutil, "run_bounded", record)
    sandbox.run_in_sandbox("python3 -m pytest -q", os.fspath(tmp_path), sandbox.PermissionEngine(), force=True)
    assert calls == [[sys.executable, "-m", "pytest", "-q"]]


def test_test_launcher_does_not_bypass_denials(tmp_path, monkeypatch):
    engine = sandbox.PermissionEngine(deny_patterns=[r"^python3 -m pytest"])
    monkeypatch.setattr(procutil, "run_bounded", lambda *a, **kw: pytest.fail("blocked command ran"))
    for mode in ("off", "strict"):
        report = run_tests(str(tmp_path), engine=engine, isolation=mode)
        assert not report.ran and not report.all_passed and report.inconclusive_reason


def test_missing_launcher_and_unexplained_exit_are_incomplete(tmp_path, monkeypatch):
    monkeypatch.setenv("VIRTUAL_ENV", str(tmp_path / "missing venv"))
    report = run_tests(str(tmp_path), isolation="off")
    assert not report.ran and not report.all_passed
    assert "Could not start pytest" in report.inconclusive_reason
    aborted = TestRunReport(ran=True, returncode=1)
    assert aborted.inconclusive_reason and not aborted.all_passed


def test_strict_does_not_mount_a_different_venv(tmp_path, monkeypatch):
    monkeypatch.setenv("VIRTUAL_ENV", str(tmp_path / "another venv"))
    report = run_tests(str(tmp_path), isolation="strict")
    assert not report.ran and "selected test interpreter" in report.isolation_blocked
