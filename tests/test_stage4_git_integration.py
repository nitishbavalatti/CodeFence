import subprocess

import pytest

from codefence.git_integration import get_diff, is_git_repo


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


@pytest.fixture()
def repo(tmp_path):
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "a@a.com")
    _git(tmp_path, "config", "user.name", "A")
    (tmp_path / "existing.py").write_text("def existing():\n    return 1\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "init")
    return tmp_path


def test_is_git_repo_true_and_false(repo, tmp_path_factory):
    assert is_git_repo(str(repo)) is True
    non_repo = tmp_path_factory.mktemp("not_a_repo")
    assert is_git_repo(str(non_repo)) is False


def test_detects_untracked_new_file(repo):
    (repo / "new_module.py").write_text("def brand_new():\n    return 42\n")
    diff = get_diff(str(repo), base_ref="HEAD")
    assert "new_module.py" in diff.new_files
    fc = next(f for f in diff.files if f.path == "new_module.py")
    assert fc.change_type == "untracked"
    assert fc.added_lines == 2


def test_detects_modified_file_with_line_counts(repo):
    (repo / "existing.py").write_text("def existing():\n    return 2\n\ndef extra():\n    return 3\n")
    diff = get_diff(str(repo), base_ref="HEAD")
    fc = next(f for f in diff.files if f.path == "existing.py")
    assert fc.change_type == "modified"
    assert fc.added_lines >= 1
    assert diff.total_added_lines >= fc.added_lines


def test_detects_staged_new_file_as_added(repo):
    (repo / "staged_new.py").write_text("x = 1\n")
    _git(repo, "add", "staged_new.py")
    diff = get_diff(str(repo), base_ref="HEAD")
    fc = next(f for f in diff.files if f.path == "staged_new.py")
    assert fc.change_type == "added"


def test_codefence_internal_dir_never_appears_in_diff(repo):
    """.codefence/ is CodeFence's own bookkeeping (policy + audit db), never
    part of the change under review -- it must be excluded even though it's
    an untracked directory sitting in the working tree."""
    codefence_dir = repo / ".codefence"
    codefence_dir.mkdir()
    (codefence_dir / "policy.yaml").write_text("security:\n  block_secrets: true\n")
    (codefence_dir / "audit.sqlite3").write_bytes(b"\x00fake-sqlite-bytes")

    diff = get_diff(str(repo), base_ref="HEAD")
    assert all(not f.path.startswith(".codefence/") for f in diff.files)
    assert ".codefence/policy.yaml" not in diff.raw_patch
    assert ".codefence" not in " ".join(diff.new_files)


def test_pycache_and_build_artifacts_never_appear_in_diff(repo):
    """Running the Test Engine creates __pycache__/*.pyc as a side effect --
    those must never show up as 'new files' on the next scan."""
    pycache_dir = repo / "__pycache__"
    pycache_dir.mkdir()
    (pycache_dir / "existing.cpython-312.pyc").write_bytes(b"\x00fake-bytes")
    nested_pycache = repo / "tests" / "__pycache__"
    nested_pycache.mkdir(parents=True)
    (nested_pycache / "test_foo.cpython-312-pytest.pyc").write_bytes(b"\x00fake-bytes")

    diff = get_diff(str(repo), base_ref="HEAD")
    assert all("__pycache__" not in f.path for f in diff.files)
    assert all(not f.path.endswith(".pyc") for f in diff.files)


def test_raw_patch_contains_diff_markers(repo):
    (repo / "existing.py").write_text("def existing():\n    return 999\n")
    diff = get_diff(str(repo), base_ref="HEAD")
    assert "existing.py" in diff.raw_patch
    assert "@@" in diff.raw_patch or diff.raw_patch == ""
