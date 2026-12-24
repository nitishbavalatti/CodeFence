"""
Black-box harness for the integration tests.

Every command runs as a SUBPROCESS of the real entry points (the functions the `cf`,
`cf-claude-code`, `cf-cursor`, `cf-codex`, `cf-copilot` and `cf-gemini` console scripts call), against real git
repositories (and a real bare remote), so these tests cover what unit tests cannot: process exit
codes, stdout/stderr separation, working-directory and path handling, git's own behaviour,
concurrency, and the environment.
"""

from __future__ import annotations

import json
import os
import stat
import pytest
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ENTRY = {
    "cf": "main",
    "cf-claude-code": "main_claude_code",
    "cf-cursor": "main_cursor",
    "cf-codex": "main_codex",
    "cf-copilot": "main_copilot",
    "cf-gemini": "main_gemini",
}

DUP_CLASS = "class NewAuthService:\n    def logout(self):\n        return True\n"
BASE_AUTH = "class AuthService:\n    def logout(self):\n        return True\n"
SECRET_LINE = "KEY = 'AKIAIOSFODNN7EXAMPLE'\n"
SECRET_VALUE = "AKIAIOSFODNN7EXAMPLE"

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
}


@dataclass
class Proc:
    code: int
    stdout: str
    stderr: str

    @property
    def out(self) -> str:
        return self.stdout + self.stderr

    def json(self):
        return json.loads(self.stdout)


class Harness:
    def __init__(self, cache_dir: Path):
        self.cache_dir = cache_dir

    def env(self, extra: dict | None = None) -> dict:
        env = {**os.environ, **GIT_ENV, "CODEFENCE_CACHE_DIR": str(self.cache_dir)}
        env.pop("GIT_DIR", None)
        env.pop("GIT_INDEX_FILE", None)
        env.update(extra or {})
        return {k: v for k, v in env.items() if v is not None}             # a value of None UNSETS the variable

    def run(self, binary: str, *args: str, cwd=None, env: dict | None = None, timeout: int = 180) -> Proc:
        code = f"from codefence.cli import {ENTRY[binary]} as m; m()"
        r = subprocess.run([sys.executable, "-c", code, *args], cwd=cwd, env=self.env(env), capture_output=True, timeout=timeout)
        return Proc(r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"))

    def cf(self, *args, **kw) -> Proc:
        return self.run("cf", *args, **kw)

    def git(self, cwd, *args, check=True) -> Proc:
        r = subprocess.run(["git", *args], cwd=cwd, env=self.env(), capture_output=True)
        p = Proc(r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"))
        if check and p.code != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {p.out}")
        return p

    def make_repo(self, root: Path, files: dict[str, str] | None = None, branch: str = "main") -> Path:
        """An initialised repository with CodeFence set up and its policy COMMITTED."""
        root.mkdir(parents=True, exist_ok=True)
        for rel, content in (files or {"app/__init__.py": "", "app/auth_service.py": BASE_AUTH}).items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
        self.git(root, "init", "-q", "-b", branch)
        init = self.cf("init", "--path", str(root))
        assert init.code == 0, init.out
        self.git(root, "add", "-A")
        self.git(root, "add", "-f", ".codefence/policy.yaml")
        self.git(root, "commit", "-qm", "base")
        return root

    def commit_all(self, root: Path, message: str = "change") -> None:
        self.git(root, "add", "-A")
        self.git(root, "add", "-f", "--ignore-errors", ".codefence/policy.yaml", ".codefence/exceptions.yaml", check=False)
        self.git(root, "commit", "-qm", message)

    def make_origin_and_clone(self, base: Path) -> tuple[Path, Path]:
        """A bare `origin` plus a working clone, both on `main`, policy committed and pushed."""
        seed = self.make_repo(base / "seed")
        origin = base / "origin.git"
        subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(origin)], check=True, capture_output=True, env=self.env())
        work = base / "work"
        subprocess.run(["git", "clone", "-q", str(origin), str(work)], check=True, capture_output=True, env=self.env())
        self.cf("init", "--path", str(work))                      # idempotent; the policy is already committed
        return origin, work


def skip_unless_git_runs_hooks(h, tmp_path):
    """Some locked-down environments (e.g. a sandboxed git that refuses to run a repository's programs) never run
    hooks, so a hook test would fail for reasons unrelated to CodeFence. Probe with a harmless hook in a throwaway
    repository and skip, with the reason, only when git provably does not run it. Where hooks do run, nothing is skipped."""
    probe = tmp_path / "hook-probe"
    probe.mkdir()
    h.git(probe, "init", "-q")
    marker = probe / "ran"
    hook = probe / ".git" / "hooks" / "pre-commit"
    hook.write_text(f'#!/bin/sh\ntouch "{marker}"\nexit 0\n')
    hook.chmod(hook.stat().st_mode | stat.S_IEXEC)
    (probe / "f").write_text("x")
    h.git(probe, "add", "f")
    h.git(probe, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "probe", check=False)
    if not marker.exists():
        pytest.skip("this environment's git does not run repository hooks; hook behaviour cannot be tested here")
