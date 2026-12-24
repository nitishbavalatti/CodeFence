"""
Regression tests for problems found when re-verifying Priority 1 with
adversarial probes (none were caught by the original unit tests):

  A. get_diff dropped files whose names git quotes (non-ASCII, tabs, quotes),
     so a leaked secret in `café.py` was APPROVED while the same secret in
     `cafe.py` was REJECTED -- a complete scan bypass.
  B. build_architecture_graph followed a symlinked .py out of the repo and
     parsed it -- leaking an outside file's symbol names into the graph,
     the LLM reviewer's summary, and (new with the cache) the cache file.
  C. A mistyped --base ref silently produced an empty tracked diff
     (fail-open: tracked edits unscanned, possible APPROVE).
  D. `cf ignore` crashed with a raw YAML traceback on a corrupt exceptions file.
"""

import os
import subprocess

import pytest
from click.testing import CliRunner

from codefence.cli import main
from codefence.config import CodeFenceConfig
from codefence.confidentiality import ConfidentialityBoundary
from codefence.git_integration import get_diff
from codefence.pipeline import run_validation
from codefence.repo_intel import build_architecture_graph

SECRET = 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


def _mkrepo(tmp_path, name="r"):
    root = tmp_path / name
    (root / "app").mkdir(parents=True)
    (root / "app" / "__init__.py").write_text("")
    (root / "app" / "auth_service.py").write_text("class AuthService:\n    def logout(self):\n        return True\n")
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "init")
    return root


def _scan(root, **kw):
    return run_validation(CodeFenceConfig.load(str(root)), run_llm_review=False, **kw)


# ---------------------------------------------------------------- A. odd filenames

ODD_NAMES = [
    "café_leak.py",                 # non-ASCII (git octal-escapes + quotes it)
    "日本語.py",                      # CJK
    "emoji_🙂.py",
    "has space.py",
    'has"quote.py',
    "has\ttab.py",
    "back\\slash.py",
]


@pytest.mark.parametrize("name", ODD_NAMES)
def test_secret_in_oddly_named_untracked_file_is_still_rejected(tmp_path, name):
    root = _mkrepo(tmp_path)
    (root / name).write_text(SECRET)
    res = _scan(root)
    assert res.decision == "REJECT", f"secret in {name!r} escaped the scan"
    assert "CF001" in [f["rule_id"] for f in res.findings["rule_findings"]]
    assert [f["file"] for f in res.findings["rule_findings"] if f["rule_id"] == "CF001"] == [name]


@pytest.mark.parametrize("name", ODD_NAMES)
def test_diff_reports_real_unquoted_paths_for_untracked_and_modified(tmp_path, name):
    root = _mkrepo(tmp_path)
    (root / name).write_text("x = 1\n")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "add odd")
    (root / name).write_text("x = 1\ny = 2\n")                       # tracked + modified
    (root / ("new_" + name)).write_text("z = 3\n")                    # untracked
    d = get_diff(str(root))
    by_path = {f.path: f for f in d.files}
    assert name in by_path and by_path[name].change_type == "modified" and by_path[name].added_lines == 1
    assert ("new_" + name) in by_path and by_path["new_" + name].change_type == "untracked"
    assert by_path["new_" + name].added_lines == 1                      # line count read from the REAL file
    assert not any(p.startswith('"') for p in by_path)


def test_renames_report_the_new_path_and_remember_the_old_one(tmp_path):
    root = _mkrepo(tmp_path)
    _git(root, "mv", "app/auth_service.py", "app/café_service.py")
    d = get_diff(str(root))
    renamed = [f for f in d.files if f.change_type == "renamed"]
    assert len(renamed) == 1
    assert renamed[0].path == "app/café_service.py" and renamed[0].old_path == "app/auth_service.py"


def test_deleted_odd_file_is_reported(tmp_path):
    root = _mkrepo(tmp_path)
    (root / "gone é.py").write_text("x=1\n")
    _git(root, "add", "-A"); _git(root, "commit", "-qm", "x")
    (root / "gone é.py").unlink()
    d = get_diff(str(root))
    assert [(f.path, f.change_type) for f in d.files] == [("gone é.py", "deleted")]


def test_codefence_internal_files_still_excluded_with_z_parsing(tmp_path):
    root = _mkrepo(tmp_path)
    (root / ".codefence").mkdir(exist_ok=True)
    (root / ".codefence" / "audit.sqlite3").write_text("x")
    (root / "app" / "__pycache__").mkdir()
    (root / "app" / "__pycache__" / "a.pyc").write_text("x")
    assert get_diff(str(root)).files == []


# ---------------------------------------------------------------- B. symlink escape in graph

@pytest.mark.parametrize("use_cache", [False, True])
def test_symlinked_py_outside_repo_never_enters_graph_or_cache(tmp_path, use_cache):
    root = _mkrepo(tmp_path)
    outside = tmp_path / "outside_secret.py"
    outside.write_text("class OutsideSecretClass:\n    pass\n")
    os.symlink(outside, root / "app" / "linked.py")
    cache = tmp_path / "c.json"
    g = build_architecture_graph(
        str(root), confidentiality_boundary=ConfidentialityBoundary(block_patterns=[]),
        cache_path=str(cache) if use_cache else None,
    )
    assert "app/linked.py" not in g.files
    assert "OutsideSecretClass" not in g.to_summary_dict()["classes"]
    if use_cache:
        assert "OutsideSecretClass" not in cache.read_text()


def test_symlink_escape_blocked_even_when_no_boundary_is_supplied(tmp_path):
    root = _mkrepo(tmp_path)
    outside = tmp_path / "o.py"
    outside.write_text("class Hidden:\n    pass\n")
    os.symlink(outside, root / "app" / "l.py")
    assert "app/l.py" not in build_architecture_graph(str(root)).files


def test_in_repo_symlink_aliasing_a_blocked_file_is_not_parsed(tmp_path):
    """`app/innocent.py -> secrets/vault.py`: the NAME is fine, the target is
    protected. The graph must judge the resolved location."""
    root = _mkrepo(tmp_path)
    (root / "secrets").mkdir()
    (root / "secrets" / "vault.py").write_text("class VaultInternalsClass:\n    pass\n")
    os.symlink(root / "secrets" / "vault.py", root / "app" / "innocent.py")
    boundary = ConfidentialityBoundary(block_patterns=["secrets/**"])
    cache = tmp_path / "c.json"
    g = build_architecture_graph(str(root), confidentiality_boundary=boundary, cache_path=str(cache))
    assert "app/innocent.py" not in g.files and "secrets/vault.py" not in g.files
    assert "VaultInternalsClass" not in g.to_summary_dict()["classes"]
    assert "VaultInternalsClass" not in cache.read_text()


def test_symlink_to_a_file_inside_the_repo_is_still_parsed(tmp_path):
    root = _mkrepo(tmp_path)
    os.symlink(root / "app" / "auth_service.py", root / "app" / "alias.py")
    assert "app/alias.py" in build_architecture_graph(str(root)).files


def test_dangling_symlink_does_not_crash_the_build(tmp_path):
    root = _mkrepo(tmp_path)
    os.symlink(tmp_path / "does_not_exist.py", root / "app" / "dangling.py")
    build_architecture_graph(str(root))
    build_architecture_graph(str(root), cache_path=str(tmp_path / "c.json"))


# ---------------------------------------------------------------- C. bad --base is fail-closed

def test_nonexistent_base_ref_is_rejected_not_silently_empty(tmp_path):
    root = _mkrepo(tmp_path)
    (root / "app" / "auth_service.py").write_text("class AuthService:\n    SECRET = 'x'\n" + SECRET)   # tracked edit
    res = _scan(root, base_ref="origin/mian")                    # typo'd ref
    assert res.decision == "REJECT"
    assert any("origin/mian" in r and "not" in r.lower() for r in res.reasons)


def test_valid_refs_still_work(tmp_path):
    root = _mkrepo(tmp_path)
    (root / "app" / "auth_service.py").write_text("class AuthService:\n    SECRET = 'x'\n" + SECRET)
    _git(root, "branch", "release")
    _git(root, "tag", "v1")
    for ref in ["HEAD", "HEAD~0", "release", "v1"]:
        res = _scan(root, base_ref=ref)
        assert res.decision == "REJECT" and "CF001" in [f["rule_id"] for f in res.findings["rule_findings"]], ref


def test_repo_with_no_commits_still_scans_untracked_files(tmp_path):
    root = tmp_path / "fresh"
    root.mkdir()
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    (root / "a.py").write_text(SECRET)
    res = _scan(root)
    assert res.decision == "REJECT" and "CF001" in [f["rule_id"] for f in res.findings["rule_findings"]]


def test_repo_with_no_commits_sees_staged_files_too(tmp_path):
    """No HEAD to diff against: a staged-but-uncommitted file is neither
    'tracked in a diff' nor 'untracked' -- it must not fall in the gap."""
    root = tmp_path / "fresh2"
    root.mkdir()
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    (root / "staged.py").write_text(SECRET)
    _git(root, "add", "staged.py")
    res = _scan(root)
    assert res.decision == "REJECT" and "CF001" in [f["rule_id"] for f in res.findings["rule_findings"]]


def test_cli_exit_code_is_reject_for_bad_base(tmp_path):
    root = _mkrepo(tmp_path)
    res = CliRunner().invoke(main, ["scan", "--path", str(root), "--base", "nope"])
    assert res.exit_code == 3 and "nope" in res.output


# ---------------------------------------------------------------- D. cf ignore on corrupt file

@pytest.mark.parametrize("args", [["ignore", "CF005", "--reason", "x"], ["ignore", "--list"], ["ignore", "--remove", "1"]])
def test_cf_ignore_with_corrupt_exceptions_file_fails_cleanly(tmp_path, args):
    root = _mkrepo(tmp_path)
    (root / ".codefence" / "exceptions.yaml").write_text("exceptions: [unclosed\n  - {")
    res = CliRunner().invoke(main, [*args, "--path", str(root)])
    assert res.exit_code == 3
    assert "Traceback" not in res.output and not (res.exception and not isinstance(res.exception, SystemExit))
    assert "not valid YAML" in res.output
    assert (root / ".codefence" / "exceptions.yaml").read_text().startswith("exceptions: [unclosed")   # untouched
