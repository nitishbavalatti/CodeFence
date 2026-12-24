"""
A symlink that stays INSIDE the repo but points at a protected file.

The existing symlink defence (`resolves_within_repo`) only caught links that
escape the repository. `app/alias.txt -> ../secrets/prod.txt` has a harmless
NAME and resolves inside the repo, so it was ALLOWED by check-read / `cat`:
an agent could read any protected file through an innocently-named alias.
`classify_on_disk` now also classifies the RESOLVED target.
"""

import os
import subprocess

import pytest
from click.testing import CliRunner

from codefence.cli import main
from codefence.config import CodeFenceConfig
from codefence.confidentiality import ConfidentialityBoundary
from codefence.pipeline import run_validation

SECRET = "hunter2_PROD_PASSWORD"
PLAIN = "CUSTOMER_RECORD_ALICE_SMITH_ACCOUNT_77"


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "r"
    (root / "app").mkdir(parents=True)
    (root / "secrets").mkdir()
    (root / "docs").mkdir()
    (root / "secrets" / "prod.txt").write_text(f"DB_PASSWORD={SECRET}\n")
    # Deliberately NOT secret-shaped, so a leak cannot be masked by pattern redaction:
    (root / "secrets" / "customers.txt").write_text(f"{PLAIN}\n")
    (root / ".env").write_text("TOKEN=abc\n")
    (root / "docs" / "readme.md").write_text("hello\n")
    (root / "app" / "a.py").write_text("x = 1\n")
    outside = tmp_path / "outside.txt"
    outside.write_text("OUTSIDE\n")
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


def _cf(root, *args):
    return CliRunner().invoke(main, [*args, "--path", str(root)])


def _boundary():
    return ConfidentialityBoundary(block_patterns=[".env", "secrets/**"])


@pytest.mark.parametrize("link,target", [
    ("app/alias.txt", "../secrets/prod.txt"),          # relative, one hop
    ("alias_env", ".env"),                             # alias of a root-level protected file
    ("app/deep/er/x.txt", "../../../secrets/prod.txt"),
])
def test_alias_of_a_protected_file_is_blocked_for_read_and_write(repo, link, target):
    os.makedirs(os.path.dirname(repo / link), exist_ok=True)
    os.symlink(target, repo / link)
    assert _cf(repo, "check-read", link).exit_code == 1
    assert _cf(repo, "check-write", link).exit_code == 1
    assert _cf(repo, "check-command", f"cat {link}").exit_code == 1


def test_alias_via_a_symlinked_directory_is_blocked(repo):
    os.symlink("../secrets", repo / "app" / "linkdir")
    assert _cf(repo, "check-read", "app/linkdir/prod.txt").exit_code == 1


def test_chained_aliases_are_followed_to_the_protected_target(repo):
    os.symlink("../secrets/prod.txt", repo / "app" / "hop1.txt")
    os.symlink("hop1.txt", repo / "app" / "hop2.txt")
    assert _cf(repo, "check-read", "app/hop2.txt").exit_code == 1


def test_absolute_path_alias_is_blocked(repo):
    os.symlink(str(repo / "secrets" / "prod.txt"), repo / "app" / "abs.txt")
    assert _cf(repo, "check-read", "app/abs.txt").exit_code == 1


def test_outside_repo_links_are_still_blocked(repo, tmp_path):
    os.symlink(str(tmp_path / "outside.txt"), repo / "app" / "out.txt")
    assert _cf(repo, "check-read", "app/out.txt").exit_code == 1


def test_harmless_aliases_and_ordinary_files_are_unaffected(repo):
    os.symlink("../docs/readme.md", repo / "app" / "ok_link.md")
    assert _cf(repo, "check-read", "app/ok_link.md").exit_code == 0
    assert _cf(repo, "check-read", "app/a.py").exit_code == 0
    assert _cf(repo, "check-write", "app/a.py").exit_code == 0


def test_dangling_and_looping_links_do_not_crash(repo):
    os.symlink("nowhere.txt", repo / "app" / "dangling.txt")
    os.symlink("loop_b", repo / "app" / "loop_a")
    os.symlink("loop_a", repo / "app" / "loop_b")
    for p in ("app/dangling.txt", "app/loop_a"):
        res = _cf(repo, "check-read", p)
        assert res.exit_code in (0, 1) and not (res.exception and not isinstance(res.exception, SystemExit))


def test_the_decision_names_the_protected_target(repo):
    os.symlink("../secrets/prod.txt", repo / "app" / "alias.txt")
    d = _boundary().classify_on_disk(str(repo), "app/alias.txt")
    assert not d.allowed and "secrets/prod.txt" in d.matched_pattern


def test_changed_alias_is_reported_as_a_protected_touch_not_scanned(repo):
    os.symlink("../secrets/prod.txt", repo / "app" / "alias.txt")
    res = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False)
    assert "CF002" in [f["rule_id"] for f in res.findings["rule_findings"]]
    assert SECRET not in str(res.to_dict())


def test_untracked_symlinks_do_not_leak_through_the_llm_review(repo, tmp_path, monkeypatch):
    """The synthetic 'new file' view opens the file, so it follows links: both
    an outside-the-repo link and an in-repo alias must be refused."""
    import json
    from unittest import mock

    (tmp_path / "outside2.txt").write_text("OUTSIDE_SECRET_CONTENT_42\n")
    os.symlink(str(tmp_path / "outside2.txt"), repo / "app" / "out_link.txt")
    os.symlink("../secrets/customers.txt", repo / "app" / "alias.txt")
    captured = {}

    class R:
        status_code = 200
        def raise_for_status(self): pass
        def json(self): return {"content": [{"type": "text", "text": "ok"}]}

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    with mock.patch("codefence.llm_reviewer.requests.post",
                    lambda url, headers=None, json=None, timeout=None, **k: captured.setdefault("b", json) and R() or R()):
        run_validation(CodeFenceConfig.load(str(repo)))
    body = json.dumps(captured.get("b", {}))
    assert body != "{}", "reviewer should have been called"
    assert "OUTSIDE_SECRET_CONTENT_42" not in body and PLAIN not in body and SECRET not in body
