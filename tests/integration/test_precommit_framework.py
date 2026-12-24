"""
The pre-commit.com integration (`.pre-commit-hooks.yaml`), driven by the REAL `pre-commit` tool via `try-repo`.
`try-repo` runs the hook directly, so unlike the git-hook tests it does not depend on git executing hooks.

Skipped (with the reason) when `pre-commit` is not installed or cannot build the hook environment (it pip-installs
CodeFence and its dependencies, so it needs a package index).
"""

import shutil
import subprocess
import pytest

from .harness import SECRET_LINE

pytestmark = [pytest.mark.slow]
ROOT = __import__("pathlib").Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def hook_source(tmp_path_factory):
    if shutil.which("pre-commit") is None:
        pytest.skip("pre-commit is not installed")
    src = tmp_path_factory.mktemp("hooksrc")
    shutil.copytree(ROOT / "codefence", src / "codefence", ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("pyproject.toml", "README.md", ".pre-commit-hooks.yaml"):
        shutil.copy(ROOT / name, src / name)
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    import os
    env = {**os.environ, **env}
    for args in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-qm", "src"]):
        subprocess.run(["git", *args], cwd=src, env=env, check=True, capture_output=True)
    return src


def _run(h, hook_source, repo):
    r = subprocess.run(["pre-commit", "try-repo", str(hook_source), "codefence"], cwd=repo, env=h.env(),
                       capture_output=True, text=True, timeout=240)
    out = r.stdout + r.stderr
    if "CodeFence" not in out.split("Installing environment")[-1] or ("Passed" not in out and "Failed" not in out):
        pytest.skip(f"pre-commit could not run the hook here:\n{out[-600:]}")
    return r.returncode, out


def test_clean_change_passes(h, repo, hook_source):
    (repo / "app" / "ok.py").write_text("def ok():\n    return 1\n")
    h.git(repo, "add", "app/ok.py")
    code, out = _run(h, hook_source, repo)
    assert code == 0 and "Passed" in out, out


def test_secret_blocks_the_commit(h, repo, hook_source):
    (repo / "app" / "leak.py").write_text(SECRET_LINE)
    h.git(repo, "add", "app/leak.py")
    code, out = _run(h, hook_source, repo)
    assert code != 0 and "Failed" in out and "REJECT" in out, out


def test_unscannable_file_is_not_a_pass(h, repo, hook_source):
    (repo / "app" / "broken.py").write_text("def broken(:\n")
    h.git(repo, "add", "app/broken.py")
    code, out = _run(h, hook_source, repo)
    assert code != 0 and "CF013" in out, out          # fails closed; REVISE blocks under pre-commit.com (see manifest note)
