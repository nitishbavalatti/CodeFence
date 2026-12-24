"""
Git pre-commit hook management (`cf install-hook` / `cf uninstall-hook`).

Design rules (each has a test):

  * Never destroy someone else's hook. An existing hook that CodeFence did not write is refused
    unless `--force`, which moves it aside (never deletes it) and chains to it: the original runs
    first, and CodeFence runs after it.
  * Uninstall is exact: it removes only a hook carrying CodeFence's marker, and restores the hook it
    moved aside, if any.
  * It respects `core.hooksPath` and git worktrees by asking git where hooks live.
  * It fails CLOSED: if the `cf` program the hook was installed for has disappeared, the commit is
    blocked with an explanation (`git commit --no-verify` is git's own, deliberate escape hatch).
  * REVISE only warns by default (the report is printed and the commit proceeds); REJECT, a
    configuration error, an internal error or an interruption block it. `--strict` blocks REVISE too.
  * The hook skips the test suite and the LLM review (`--no-tests --no-llm`) so a commit stays fast;
    both are reported as not run, and CI runs everything.
"""

from __future__ import annotations

import os
import shlex
import stat
import subprocess
import sys
from dataclasses import dataclass

MARKER_BEGIN = "# >>> codefence pre-commit hook (managed by `cf install-hook`) >>>"
MARKER_END = "# <<< codefence pre-commit hook <<<"
BACKUP_SUFFIX = ".pre-codefence"


class HookError(Exception):
    """A problem the user must resolve (maps to the config-error exit code)."""


def hooks_dir(repo_root: str) -> str:
    r = subprocess.run(["git", "-C", repo_root, "rev-parse", "--git-path", "hooks"],
                       capture_output=True, text=True, check=False)
    if r.returncode != 0 or not r.stdout.strip():
        raise HookError(f"{repo_root} is not a git repository")
    path = r.stdout.strip()
    return path if os.path.isabs(path) else os.path.normpath(os.path.join(repo_root, path))


def hook_path(repo_root: str) -> str:
    return os.path.join(hooks_dir(repo_root), "pre-commit")


def _read(path: str) -> str | None:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except FileNotFoundError:
        return None


def is_ours(text: str | None) -> bool:
    return text is not None and MARKER_BEGIN in text and MARKER_END in text


def render_hook(python: str, strict: bool, chained_backup: str | None) -> str:
    py = shlex.quote(python)
    ok_codes = "0" if strict else "0|2"
    chain = ""
    if chained_backup:
        chain = (
            f'if [ -x {shlex.quote(chained_backup)} ]; then\n'
            f'  {shlex.quote(chained_backup)} "$@" || exit $?\n'
            f"fi\n"
        )
    return f"""#!/bin/sh
{MARKER_BEGIN}
{chain}ROOT="$(git rev-parse --show-toplevel)" || exit 1
if ! {py} -c "import codefence" >/dev/null 2>&1; then
  echo "CodeFence: the Python environment this hook was installed for no longer provides 'codefence'." >&2
  echo "           Re-run 'cf install-hook', or 'cf uninstall-hook'. (Blocking the commit: git commit --no-verify skips this hook.)" >&2
  exit 1
fi
{py} -m codefence.cli scan --path "$ROOT" --no-tests --no-llm
rc=$?
case $rc in
  {ok_codes}) exit 0 ;;
  *)
    echo "CodeFence blocked this commit (exit code $rc). Fix the findings above, or use 'git commit --no-verify' to skip the check deliberately." >&2
    exit 1 ;;
esac
{MARKER_END}
"""


@dataclass
class HookResult:
    path: str
    action: str            # installed | reinstalled | chained | removed | restored | absent | not-ours
    detail: str = ""


def install(repo_root: str, strict: bool = False, force: bool = False, python: str | None = None) -> HookResult:
    path = hook_path(repo_root)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    existing = _read(path)
    python = python or sys.executable
    backup = path + BACKUP_SUFFIX
    chained = None
    action = "installed"

    if existing is not None and is_ours(existing):
        # Re-install: keep whatever it was chaining to.
        chained = backup if os.path.exists(backup) else None
        action = "reinstalled"
    elif existing is not None:
        if not force:
            raise HookError(
                f"{path} already exists and was not written by CodeFence. Not touching it. "
                f"Use `cf install-hook --force` to move it aside (to {os.path.basename(backup)}) and chain to it, "
                f"or add CodeFence to it yourself (see README: pre-commit)."
            )
        if os.path.exists(backup):
            raise HookError(f"{backup} already exists; refusing to overwrite it. Resolve it manually.")
        os.replace(path, backup)
        chained, action = backup, "chained"

    tmp = path + ".cf-tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(render_hook(python, strict, chained))
    os.chmod(tmp, os.stat(tmp).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    os.replace(tmp, path)
    return HookResult(path, action, f"chained to {chained}" if chained else "")


def uninstall(repo_root: str) -> HookResult:
    path = hook_path(repo_root)
    existing = _read(path)
    backup = path + BACKUP_SUFFIX
    if existing is None:
        return HookResult(path, "absent")
    if not is_ours(existing):
        return HookResult(path, "not-ours", "the pre-commit hook was not installed by CodeFence; left untouched")
    os.remove(path)
    if os.path.exists(backup):
        os.replace(backup, path)
        return HookResult(path, "restored", f"restored the original hook from {os.path.basename(backup)}")
    return HookResult(path, "removed")


def status(repo_root: str) -> str:
    """installed | foreign | none"""
    text = _read(hook_path(repo_root))
    if text is None:
        return "none"
    return "installed" if is_ours(text) else "foreign"
