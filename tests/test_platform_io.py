"""File and execution invariants for native and POSIX test runners."""
import os
import sys

import pytest

from codefence import procutil, safeio, sandbox
from codefence.repo_intel import build_architecture_graph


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
    for name in ("NUL", r"\\.\pipe\codefence-test"):
        assert safeio.read_regular_file(name).problem == "not a regular file"
    calls = []

    def record(argv, **kwargs):
        calls.append(argv)
        return procutil.BoundedResult(0)

    monkeypatch.setattr(procutil, "run_bounded", record)
    sandbox.run_in_sandbox("python3 -m pytest -q", os.fspath(tmp_path), sandbox.PermissionEngine(), force=True)
    assert calls == [[sys.executable, "-m", "pytest", "-q"]]
