"""find_tool falls back to the directories this interpreter installs scripts into, not just its own directory.
Found by running the integration tests on a system-wide install: python=/usr/bin/python, scripts=/usr/local/bin."""

import os
import stat
import sys

import pytest

from codefence import procutil


def _exe(path):
    path.write_text("#!/bin/sh\nexit 0\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


@pytest.fixture()
def layout(tmp_path, monkeypatch):
    interp_dir, scripts_dir, empty = tmp_path / "usr_bin", tmp_path / "usr_local_bin", tmp_path / "empty"
    for d in (interp_dir, scripts_dir, empty):
        d.mkdir()
    monkeypatch.setattr(sys, "executable", str(interp_dir / "python"))
    monkeypatch.setattr(procutil.sysconfig, "get_path", lambda name, scheme=None: str(scripts_dir))
    monkeypatch.setenv("PATH", str(empty))
    monkeypatch.delenv("CODEFENCE_TOOLS_FROM_PATH_ONLY", raising=False)
    return interp_dir, scripts_dir


def test_a_tool_in_the_scripts_directory_is_found_when_it_is_not_on_path_or_beside_python(layout):
    _, scripts_dir = layout
    tool = _exe(scripts_dir / "bandit")
    assert procutil.find_tool("bandit") == tool


def test_a_tool_beside_the_interpreter_is_still_found(layout):
    interp_dir, _ = layout
    tool = _exe(interp_dir / "bandit")
    assert procutil.find_tool("bandit") == tool


def test_path_still_wins_over_the_fallback(layout, monkeypatch, tmp_path):
    _, scripts_dir = layout
    _exe(scripts_dir / "bandit")
    pinned = tmp_path / "pinned"; pinned.mkdir()
    chosen = _exe(pinned / "bandit")
    monkeypatch.setenv("PATH", str(pinned))
    assert procutil.find_tool("bandit") == chosen


def test_path_only_mode_disables_the_fallback(layout, monkeypatch):
    _, scripts_dir = layout
    _exe(scripts_dir / "bandit")
    monkeypatch.setenv("CODEFENCE_TOOLS_FROM_PATH_ONLY", "1")
    assert procutil.find_tool("bandit") is None


def test_a_missing_tool_is_none_not_an_error(layout):
    assert procutil.find_tool("no-such-scanner") is None


def test_the_repository_being_scanned_is_never_searched(layout, tmp_path, monkeypatch):
    repo = tmp_path / "repo"; repo.mkdir()
    _exe(repo / "bandit")
    monkeypatch.chdir(repo)
    assert procutil.find_tool("bandit") is None
