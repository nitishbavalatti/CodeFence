"""Pre-commit hook: exercised through real `git commit`, plus --no-tests / --no-llm."""

import os
import shlex
import stat
import subprocess
import sys

from codefence import hooks

import pytest

from .harness import DUP_CLASS, SECRET_LINE, skip_unless_git_runs_hooks


@pytest.fixture(autouse=True)
def _needs_git_hooks(h, tmp_path):
    skip_unless_git_runs_hooks(h, tmp_path)


def hook_file(repo):
    return repo / ".git" / "hooks" / "pre-commit"


def commit(h, repo, msg="c"):
    h.git(repo, "add", "-A")
    return h.git(repo, "commit", "-m", msg, check=False)


def test_install_makes_an_executable_hook_that_lets_a_clean_commit_through(h, repo):
    r = h.cf("install-hook", "--path", str(repo))
    assert r.code == 0 and "installed" in r.out, r.out
    f = hook_file(repo)
    assert f.exists() and f.stat().st_mode & stat.S_IXUSR
    assert hooks.status(str(repo)) == "installed"
    (repo / "app" / "ok.py").write_text("def fine():\n    return 1\n")
    c = commit(h, repo)
    assert c.code == 0, c.out


def test_hook_blocks_a_commit_that_contains_a_secret(h, repo):
    h.cf("install-hook", "--path", str(repo))
    (repo / "app" / "leak.py").write_text(SECRET_LINE)
    c = commit(h, repo)
    assert c.code != 0 and "CodeFence blocked this commit" in c.out and "CF001" in c.out
    log = h.git(repo, "log", "--oneline").stdout.strip().splitlines()
    assert len(log) == 1                                  # no new commit was made


def test_revise_warns_by_default_and_blocks_with_strict(h, repo):
    h.cf("install-hook", "--path", str(repo))
    (repo / "app" / "dup.py").write_text(DUP_CLASS)
    c = commit(h, repo)
    assert c.code == 0 and "REVISE" in c.out, c.out        # printed, not blocking

    h.cf("install-hook", "--strict", "--path", str(repo))   # re-install is idempotent and switches mode
    (repo / "app" / "dup2.py").write_text(DUP_CLASS.replace("NewAuthService", "NewAuthServiceB"))
    c = commit(h, repo)
    assert c.code != 0 and "CodeFence blocked this commit" in c.out


def test_no_verify_is_the_deliberate_escape_hatch(h, repo):
    h.cf("install-hook", "--path", str(repo))
    (repo / "app" / "leak.py").write_text(SECRET_LINE)
    h.git(repo, "add", "-A")
    assert h.git(repo, "commit", "--no-verify", "-m", "skip", check=False).code == 0


def test_a_foreign_hook_is_never_overwritten(h, repo):
    f = hook_file(repo)
    f.write_text("#!/bin/sh\necho mine\n")
    f.chmod(0o755)
    r = h.cf("install-hook", "--path", str(repo))
    assert r.code == 3 and "not written by CodeFence" in r.stderr
    assert f.read_text() == "#!/bin/sh\necho mine\n"


def test_force_chains_to_the_original_and_uninstall_restores_it_byte_for_byte(h, repo):
    f = hook_file(repo)
    original = f"#!/bin/sh\ntouch {shlex.quote(str(repo / 'original-ran'))}\n"
    f.write_text(original)
    f.chmod(0o755)
    r = h.cf("install-hook", "--force", "--path", str(repo))
    assert r.code == 0 and "chained" in r.out
    (repo / "app" / "ok.py").write_text("def fine():\n    return 1\n")
    assert commit(h, repo).code == 0
    assert (repo / "original-ran").exists()                # the original hook ran first

    # the original blocking must block the commit before CodeFence even runs
    f2 = repo / ".git" / "hooks" / "pre-commit.pre-codefence"
    f2.write_text("#!/bin/sh\nexit 7\n")
    (repo / "app" / "ok2.py").write_text("def fine2():\n    return 1\n")
    assert commit(h, repo).code != 0

    f2.write_text(original)
    u = h.cf("uninstall-hook", "--path", str(repo))
    assert u.code == 0 and "restored" in u.out
    assert f.read_text() == original and not f2.exists()


def test_uninstall_removes_only_our_hook_and_leaves_foreign_ones(h, repo):
    assert "absent" in h.cf("uninstall-hook", "--path", str(repo)).out
    f = hook_file(repo)
    f.write_text("#!/bin/sh\necho mine\n")
    out = h.cf("uninstall-hook", "--path", str(repo)).out
    assert "not-ours" in out and f.read_text() == "#!/bin/sh\necho mine\n"
    f.unlink()
    h.cf("install-hook", "--path", str(repo))
    assert "removed" in h.cf("uninstall-hook", "--path", str(repo)).out and not f.exists()


def test_install_respects_core_hooks_path(h, repo, tmp_path):
    custom = tmp_path / "shared-hooks"
    h.git(repo, "config", "core.hooksPath", str(custom))
    assert h.cf("install-hook", "--path", str(repo)).code == 0
    assert (custom / "pre-commit").exists() and not hook_file(repo).exists()
    (repo / "app" / "leak.py").write_text(SECRET_LINE)
    assert commit(h, repo).code != 0


def test_install_requires_initialisation(h, tmp_path):
    bare = tmp_path / "plain"
    bare.mkdir()
    h.git(bare, "init", "-q")
    r = h.cf("install-hook", "--path", str(bare))
    assert r.code == 3 and "NOT initialized" in r.out


def test_hook_fails_closed_when_codefence_has_disappeared(h, repo, tmp_path):
    venv = tmp_path / "bare-venv"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], check=True)
    py = str(venv / "bin" / "python")
    hooks.install(str(repo), python=py)
    (repo / "app" / "ok.py").write_text("def fine():\n    return 1\n")
    c = commit(h, repo)
    assert c.code != 0 and "no longer provides 'codefence'" in c.out and "--no-verify" in c.out


def test_rendered_hook_is_valid_sh_even_with_awkward_interpreter_paths(tmp_path):
    for python in ["/usr/bin/python3", "/opt/my python/bin/python", "/tmp/it's/py\"thon", "/tmp/$(touch pwned)/py"]:
        script = tmp_path / "hook.sh"
        script.write_text(hooks.render_hook(python, strict=False, chained_backup=str(tmp_path / "back up")))
        assert subprocess.run(["sh", "-n", str(script)], capture_output=True).returncode == 0, python
    assert not (tmp_path / "pwned").exists()


# ------------------------------------------------------------------ --no-tests / --no-llm

def test_no_tests_skips_the_suite_and_says_so(h, repo):
    (repo / "tests").mkdir()
    (repo / "tests" / "test_fail.py").write_text("def test_f():\n    assert False\n")
    (repo / "app" / "ok.py").write_text("def fine():\n    return 1\n")
    assert h.cf("scan", "--json", "--path", str(repo)).json()["decision"] == "REJECT"          # the suite fails
    p = h.cf("scan", "--json", "--no-tests", "--path", str(repo))
    assert p.json()["decision"] != "REJECT"
    assert any("not run" in r and "--no-tests" in r for r in p.json()["reasons"])
    assert p.json()["findings"]["structured_findings"]["test_result"]["ran"] is False


def test_no_llm_reports_nothing_sent(h, repo, monkeypatch):
    (repo / "app" / "ok.py").write_text("def fine():\n    return 1\n")
    p = h.cf("scan", "--json", "--no-llm", "--path", str(repo), env={"ANTHROPIC_API_KEY": "sk-ant-should-not-be-used"})
    assert p.json()["findings"]["llm_review"] is None

