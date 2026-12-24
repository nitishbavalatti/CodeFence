"""Linux-only offline sandbox. No inherited home, host project mount or network."""
from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tempfile

from codefence.procutil import run_bounded
from codefence.safeio import read_regular_file


def safe_relative(name: str) -> bool:
    p = PurePosixPath(name)
    return bool(p.parts) and not p.is_absolute() and str(p) == name and not (
        set(p.parts) & {".git", ".codefence", ".."} or "\\" in name or ":" in name or
        any(ord(c) < 32 for c in name))


def copy_permitted(cfg, dest: Path) -> None:
    """Copy only regular, permitted tracked and nonignored source files into an empty tree."""
    from codefence.git_integration import _run_git_capped

    root = Path(cfg.repo_root)
    boundary = cfg.build_confidentiality_boundary()
    listing, truncated = _run_git_capped(str(root), ["ls-files", "-z", "-co", "--exclude-standard"], 2_000_000)
    if truncated or listing.count("\0") > 10000:
        raise ValueError("snapshot file limit")
    total = 0
    for name in sorted(set(listing.split("\0"))):
        if not name or name.startswith(".codefence/"):
            continue
        if not safe_relative(name):
            raise ValueError("unsafe snapshot name")
        if not boundary.classify_on_disk(str(root), name).allowed:
            continue
        src = root / name
        if src.is_symlink() or not src.exists():
            continue
        if src.resolve() != src.absolute():
            raise ValueError("aliased path")
        data = read_regular_file(str(src)).data
        if data is None:
            raise ValueError("unreadable file")
        total += len(data)
        if total > 80_000_000:
            raise ValueError("snapshot byte limit")
        target = dest / name
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_bytes(data)


def isolated_python(folder: Path, arguments: list[str], timeout: float, *, tests: bool):
    """Expose only runtime files and an ephemeral workspace. No insecure fallback."""
    exe = shutil.which("bwrap")
    if not exe or not sys.platform.startswith("linux"):
        raise OSError("Linux Bubblewrap unavailable")
    args = [exe, "--unshare-all", "--new-session", "--die-with-parent", "--cap-drop", "ALL",
            "--clearenv", "--setenv", "HOME", "/tmp", "--setenv", "PATH", "/usr/bin:/bin",
            "--setenv", "PYTHONUTF8", "1", "--proc", "/proc", "--dev", "/dev",
            "--tmpfs", "/tmp", "--ro-bind", "/usr", "/usr"]
    for path in ("/bin", "/lib", "/lib64"):
        if os.path.lexists(path):
            args.extend(["--ro-bind", path, path])
    python = "/usr/bin/python3"
    if tests:
        # Mount a trusted, external virtual environment and its interpreter read-only.
        for root in sorted({sys.prefix, sys.base_prefix}):
            if root in ("/", "/home", "/tmp"):
                raise OSError("unusable Python runtime root")
            if not Path(root).is_relative_to("/usr"):
                args.extend(["--ro-bind", root, root])
        import sysconfig
        python = str(Path(sys.executable).resolve())
        args.extend(["--setenv", "PYTHONPATH", sysconfig.get_path("purelib")])
    args.extend(["--bind" if tests else "--ro-bind", str(folder), "/work", "--chdir", "/work",
                 "--", python, "-B", *arguments])
    return run_bounded(args, cwd=str(folder), timeout=timeout, env={"PATH": "/usr/bin:/bin"})


def isolated_tests(cfg, timeout: float):
    with tempfile.TemporaryDirectory(prefix="cf-test-") as directory:
        path = Path(directory)
        copy_permitted(cfg, path)
        return isolated_python(path, ["-m", "pytest", "-q"], timeout, tests=True)


def git(root: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "user.email=local@example.invalid",
                           "-c", "user.name=CodeFence", *args], cwd=root, timeout=30, capture_output=True,
                          check=True, env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null",
                                           "GIT_CONFIG_NOSYSTEM": "1"})
    return proc.stdout.decode("utf8")
