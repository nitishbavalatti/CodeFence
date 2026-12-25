"""
Bounded subprocess execution.

`subprocess.run(..., timeout=N)` kills only the direct child. A test runner or scanner
that has spawned its own children (pytest plugins, xdist workers, shell wrappers) would
leave them running after the "timeout", still holding CPU and file handles. Here the
child runs in its own session so the whole process group can be killed.

A timeout is reported as `timed_out=True` -- never as a clean exit code -- so callers
can treat "did not finish" as distinct from "finished and found nothing".
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import sysconfig
from dataclasses import dataclass
from typing import Mapping, Sequence


def project_python() -> str:
    """Use the activated environment, otherwise the interpreter running CodeFence.

    Keep venv symlinks intact. Never search a checkout or PATH for a Python launcher.
    """
    env = os.environ.get("VIRTUAL_ENV")
    if env and os.path.isabs(env):
        if os.path.normcase(os.path.normpath(env)) == os.path.normcase(sys.prefix):
            return sys.executable
        return os.path.join(env, "Scripts", "python.exe") if os.name == "nt" else os.path.join(env, "bin", "python")
    return sys.executable


def find_tool(name: str) -> str | None:
    """Locate an external scanner (bandit, pip-audit) and return an absolute path, or None.

    PATH is searched first, so a scanner the user deliberately put there (a pinned, system-wide one) still wins.
    If PATH has none, the directories this interpreter installs scripts into are searched (see `_own_install_dirs`).

    CodeFence declares bandit and pip-audit as dependencies, so they are installed in the SAME environment as
    CodeFence itself. Looking only on PATH loses them whenever that environment is not activated: pipx, `uv tool`,
    a bare `/path/to/venv/bin/cf`, a git hook or a CI step all run `cf` without the venv's `bin` on PATH, and every
    scan then reported CF013 ("bandit not installed") and could never APPROVE.

    Set CODEFENCE_TOOLS_FROM_PATH_ONLY=1 to disable the fallback and use PATH alone.
    """
    found = shutil.which(name)
    if found or os.environ.get("CODEFENCE_TOOLS_FROM_PATH_ONLY", "").strip() not in ("", "0"):
        return found
    for directory in _own_install_dirs():
        hit = shutil.which(name, path=directory)
        if hit:
            return hit
    return None


def _own_install_dirs() -> list[str]:
    """Where THIS interpreter's pip puts console scripts: its own directory (a venv's bin), the `scripts` directory of
    its install scheme (a system-wide `pip install` on Debian/Ubuntu puts `cf` and `bandit` in /usr/local/bin while
    the interpreter is /usr/bin/python3), and the per-user one (`pip install --user`). None of these is controlled by
    the repository being scanned."""
    dirs: list[str] = []
    if sys.executable:
        dirs.append(os.path.dirname(sys.executable))
    for scheme in (None, sysconfig.get_preferred_scheme("user")):
        try:
            dirs.append(sysconfig.get_path("scripts", scheme) if scheme else sysconfig.get_path("scripts"))
        except (KeyError, ValueError):
            continue
    return list(dict.fromkeys(d for d in dirs if d))


@dataclass
class BoundedResult:
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        if sys.platform != "win32" and os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:  # pragma: no cover - Windows: no process groups via killpg
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass


def run_group(argv: Sequence[str], timeout: float, input: bytes | None = None, text: bool = False,
              cwd: str | None = None, encoding: str | None = None, errors: str | None = None) -> "subprocess.CompletedProcess":
    """subprocess.run(capture_output=True, check=False, timeout=...) whose child lives in its OWN process group, and the
    WHOLE group is killed on timeout, Ctrl-C or SIGTERM. Raises subprocess.TimeoutExpired like subprocess.run does."""
    kwargs: dict = {"start_new_session": True} if os.name == "posix" else {}
    proc = subprocess.Popen(
        list(argv), cwd=cwd, stdin=subprocess.PIPE if input is not None else None,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=text, encoding=encoding, errors=errors, **kwargs,
    )
    try:
        out, err = proc.communicate(input=input, timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:  # pragma: no cover
            pass
        raise
    except BaseException:
        _kill_group(proc)
        proc.wait()
        raise
    return subprocess.CompletedProcess(list(argv), proc.returncode, out, err)


def run_bounded(
    argv: Sequence[str], cwd: str, timeout: float, env: Mapping[str, str] | None = None,
) -> BoundedResult:
    """Run `argv`; on timeout kill its whole process group and report timed_out.
    Raises FileNotFoundError / OSError if the program cannot be started."""
    kwargs: dict = {"start_new_session": True} if os.name == "posix" else {}
    proc = subprocess.Popen(
        list(argv), cwd=cwd, stdin=subprocess.DEVNULL, env=dict(env) if env is not None else None,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
        **kwargs,
    )
    try:
        out, err = proc.communicate(timeout=timeout)
        return BoundedResult(proc.returncode, out, err, False)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        try:
            out, err = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:  # pragma: no cover - SIGKILL'd but pipes held open
            out, err = "", ""
        return BoundedResult(None, out or "", err or "", True)
    except BaseException:
        # KeyboardInterrupt / cancellation: never leave the child running.
        _kill_group(proc)
        proc.wait()
        raise
