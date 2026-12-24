"""CodeFence inside real git: hooks, working directories, odd paths, clones, worktrees, ownership, hostile files."""

import os
import shutil
import stat
import subprocess
import time

import pytest

from .harness import BASE_AUTH, DUP_CLASS, SECRET_LINE, SECRET_VALUE, skip_unless_git_runs_hooks


# ------------------------------------------------------------------ a real pre-commit hook

HOOK = '#!/bin/sh\nexec "{python}" -c "from codefence.cli import main; main()" scan --path "$(git rev-parse --show-toplevel)" >{log} 2>&1\n'


@pytest.fixture()
def hooked(h, repo, tmp_path):
    import sys
    log = tmp_path / "hook.log"
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.write_text(HOOK.format(python=sys.executable, log=log))
    hook.chmod(hook.stat().st_mode | stat.S_IEXEC)
    skip_unless_git_runs_hooks(h, tmp_path)
    return repo, log


def test_the_hook_blocks_a_commit_that_adds_a_secret(h, hooked):
    repo, log = hooked
    (repo / "app" / "leak.py").write_text(SECRET_LINE)
    h.git(repo, "add", "app/leak.py")
    c = h.git(repo, "commit", "-qm", "leak", check=False)
    assert c.code != 0
    assert "CF001" in log.read_text() and SECRET_VALUE not in log.read_text()
    assert h.git(repo, "log", "--oneline").out.count("\n") == 1                       # the leaking commit does not exist


def test_the_hook_allows_a_clean_commit(h, hooked):
    repo, log = hooked
    (repo / "app" / "fine.py").write_text("def fine():\n    return 1\n")
    h.git(repo, "add", "app/fine.py")
    assert h.git(repo, "commit", "-qm", "fine", check=False).code == 0, log.read_text()[-400:]


def test_the_hook_also_blocks_commit_only_which_uses_a_temporary_index(h, hooked):
    repo, log = hooked
    (repo / "app" / "leak.py").write_text(SECRET_LINE)
    h.git(repo, "add", "app/leak.py")
    assert h.git(repo, "commit", "-qm", "leak", "--only", "app/leak.py", check=False).code != 0
    assert "CF001" in log.read_text()


# ------------------------------------------------------------------ working directory and path handling

def test_scanning_from_a_subdirectory_finds_the_repository(h, repo):
    (repo / "app" / "n.py").write_text(DUP_CLASS)
    r = h.cf("scan", cwd=repo / "app")
    assert r.code == 2 and "CF005" in r.stdout


def test_path_may_point_at_a_subdirectory(h, repo):
    (repo / "app" / "n.py").write_text(DUP_CLASS)
    assert h.cf("scan", "--path", str(repo / "app")).code == 2


@pytest.mark.parametrize("name", ["my repo dir", "répö 日本", "it's \"quoted\"", "semi;colon & amp", "dollar$(x)", "-leading-dash"])
def test_repository_paths_with_awkward_characters(h, tmp_path, name):
    root = h.make_repo(tmp_path / name)
    (root / "app" / "n.py").write_text(DUP_CLASS)
    r = h.cf("scan", "--path", str(root))
    assert r.code == 2 and "Traceback" not in r.out, r.out[-300:]


def test_a_repository_reached_through_a_symlink(h, repo, tmp_path):
    link = tmp_path / "link"
    os.symlink(repo, link)
    (repo / "app" / "n.py").write_text(DUP_CLASS)
    assert h.cf("scan", "--path", str(link)).code == 2


def test_outside_any_repository_is_a_clean_refusal(h, tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    for args in (["scan"], ["scan", "--json"], ["status"], ["init"]):
        r = h.cf(*args, cwd=empty)
        assert "Traceback" not in r.out, (args, r.out[-300:])
    assert h.cf("scan", cwd=empty).code != 0


def test_a_git_worktree_is_scanned_like_any_checkout(h, repo, tmp_path):
    wt = tmp_path / "wt"
    h.git(repo, "worktree", "add", "-q", "-b", "feature", str(wt))
    (wt / "app" / "n.py").write_text(DUP_CLASS)
    r = h.cf("scan", cwd=wt)
    assert r.code == 2 and "CF005" in r.stdout and "Traceback" not in r.out, r.out[-300:]


def test_detached_head_is_scanned(h, repo):
    h.git(repo, "checkout", "-q", "--detach")
    (repo / "app" / "n.py").write_text(DUP_CLASS)
    assert h.cf("scan", cwd=repo).code == 2


# ------------------------------------------------------------------ clones and refs

def test_a_shallow_clone_scans_and_a_missing_base_is_refused_clearly(h, repo, tmp_path):
    clone = tmp_path / "shallow"
    h.git(tmp_path, "clone", "-q", "--depth", "1", f"file://{repo}", str(clone))
    (clone / "app" / "n.py").write_text(DUP_CLASS)
    assert h.cf("scan", cwd=clone).code == 2
    r = h.cf("scan", "--base", "origin/does-not-exist", cwd=clone)
    assert r.code == 3 and "Traceback" not in r.out and "does-not-exist" in r.out
    assert "REJECT" in h.cf("scan", "--json", "--base", "nope", cwd=clone).stdout


def test_a_repository_with_no_commits_yet(h, tmp_path):
    root = tmp_path / "fresh"
    root.mkdir()
    h.git(root, "init", "-q", "-b", "main")
    assert h.cf("init", "--path", str(root)).code == 0
    (root / "a.py").write_text("x = 1\n")
    r = h.cf("scan", cwd=root)
    assert r.code in (0, 2) and "Traceback" not in r.out, r.out[-300:]


# ------------------------------------------------------------------ ownership / hostile files / odd states

@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to give the repository to another user")
def test_a_repository_git_refuses_to_open_never_yields_an_approval(h, repo):
    (repo / "app" / "leak.py").write_text(SECRET_LINE)
    subprocess.run(["chown", "-R", "1234:1234", str(repo)], check=True)
    try:
        r = h.cf("scan", cwd=repo)
        assert r.code in (1, 2, 3) and "APPROVE" not in r.stdout and "Traceback" not in r.out, r.out[-300:]
        assert h.cf("check-read", ".env", cwd=repo).code == 1                          # the hooks still enforce
    finally:
        subprocess.run(["chown", "-R", "0:0", str(repo)])


def test_hostile_special_files_cannot_hang_the_cli(h, repo):
    os.mkfifo(repo / "app" / "pipe.py")
    os.mkfifo(repo / "app" / "realpipe")
    os.symlink("realpipe", repo / "app" / "link.py")
    os.symlink("/dev/zero", repo / "app" / "zero.py")
    (repo / "app" / "huge.txt").write_bytes(b"\0" * 6_000_000)
    t = time.perf_counter()
    r = h.cf("scan", "--json", cwd=repo, timeout=120)
    assert time.perf_counter() - t < 60 and "Traceback" not in r.stderr, r.stderr[-300:]
    assert r.code == 2
    assert {f["rule_id"] for f in r.json()["findings"]["rule_findings"]} >= {"CF013", "CF002"}


def test_a_merge_conflict_state_is_handled(h, repo):
    h.git(repo, "checkout", "-qb", "a")
    (repo / "app" / "auth_service.py").write_text(BASE_AUTH + "    def a(self):\n        return 1\n")
    h.git(repo, "commit", "-qam", "a")
    h.git(repo, "checkout", "-q", "main")
    (repo / "app" / "auth_service.py").write_text(BASE_AUTH + "    def b(self):\n        return 2\n")
    h.git(repo, "commit", "-qam", "b")
    h.git(repo, "merge", "a", check=False)                                              # conflicts
    r = h.cf("scan", cwd=repo)
    assert r.code in (0, 1, 2) and "Traceback" not in r.out, r.out[-300:]


def test_a_gitignored_secret_file_is_not_scanned_but_a_forced_one_is(h, repo):
    (repo / ".gitignore").write_text("local_settings.py\n")
    (repo / "local_settings.py").write_text(SECRET_LINE)
    assert "CF001" not in h.cf("scan", cwd=repo).stdout                                 # ignored by git: not part of the change
    h.git(repo, "add", "-f", "local_settings.py")
    assert h.cf("scan", cwd=repo).code == 1


def test_renamed_and_deleted_files(h, repo):
    h.git(repo, "mv", "app/auth_service.py", "app/accounts.py")
    r = h.cf("scan", cwd=repo)
    assert r.code in (0, 2) and "Traceback" not in r.out
    (repo / "app" / "accounts.py").unlink()
    assert "Traceback" not in h.cf("scan", cwd=repo).out
