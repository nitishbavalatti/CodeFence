"""
Files an AI agent can create to attack the SCANNER itself, and content leaks
through the engines that read files by name.

Found by the fourth re-audit's file-open audit:

* a FIFO or a symlink to /dev/zero named `x.py` made every scan hang forever;
  a 120 MB file got the process killed -- one file stops all governance;
* complexity analysis and bandit opened changed files with NO boundary check, so
  a protected `secrets/*.py` had its function names and bandit findings
  (`B602 shell=True`) reported -- content-derived findings about a file whose
  contents are never supposed to be read; new-dependency detection did the same
  through the raw patch;
* nothing capped file size, and a file that is silently skipped lets an agent
  hide a secret in padding -- so a file that cannot be scanned is now a FINDING
  (CF013), never a silent skip.
"""

import json
import os
import stat
import subprocess
import time

import pytest

from codefence import safeio
from codefence.config import CodeFenceConfig
from codefence.git_integration import get_diff
from codefence.pipeline import run_validation
from codefence.rules import RULES
from codefence.repo_intel import build_architecture_graph

SECRET = "KEY = 'AKIAIOSFODNN7EXAMPLE'\n"
COMPLEX = "def rotate_master_key(" + ",".join(f"a{i}" for i in range(16)) + "):\n" + "".join(f"    if a{i}:\n        return {i}\n" for i in range(16)) + "    return 0\n"
SHELL = "import subprocess\n\ndef run(c):\n    subprocess.call(c, shell=True)\n"


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "r"
    (root / "app").mkdir(parents=True)
    (root / "secrets").mkdir()
    (root / "app" / "ok.py").write_text("x = 1\n")
    (root / ".gitignore").write_text("")
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


def _scan(root, **kw):
    return run_validation(CodeFenceConfig.load(str(root)), run_llm_review=False, **kw)


def _rules(res):
    return [f["rule_id"] for f in res.findings["rule_findings"]]


# ------------------------------------------------------------------ safeio primitives

def test_a_regular_file_is_read(tmp_path):
    p = tmp_path / "f.txt"
    p.write_bytes(b"hello\r\nworld\r")
    r = safeio.read_regular_file(str(p))
    assert r.problem is None and r.data == b"hello\r\nworld\r"
    assert safeio.decode_like_open(r.data) == "hello\nworld\n"


def test_fifo_is_refused_without_blocking(tmp_path):
    p = tmp_path / "pipe"
    os.mkfifo(p)
    t = time.perf_counter()
    r = safeio.read_regular_file(str(p))
    assert time.perf_counter() - t < 2 and r.data is None and "regular" in r.problem


@pytest.mark.parametrize("target", ["/dev/zero", "/dev/null", "/dev/urandom"])
def test_device_symlinks_are_refused(tmp_path, target):
    p = tmp_path / "dev"
    os.symlink(target, p)
    t = time.perf_counter()
    r = safeio.read_regular_file(str(p))
    assert time.perf_counter() - t < 2 and r.data is None and "regular" in r.problem


def test_directories_missing_and_unreadable_paths(tmp_path):
    assert safeio.read_regular_file(str(tmp_path)).problem
    assert safeio.read_regular_file(str(tmp_path / "nope")).problem
    p = tmp_path / "secret"
    p.write_text("x")
    os.chmod(p, 0)
    if os.geteuid() != 0:
        assert safeio.read_regular_file(str(p)).problem


def test_oversized_files_are_refused_not_truncated(tmp_path, monkeypatch):
    monkeypatch.setattr(safeio, "MAX_FILE_BYTES", 100)
    p = tmp_path / "big"
    p.write_bytes(b"x" * 101)
    r = safeio.read_regular_file(str(p))
    assert r.data is None and "too large" in r.problem
    p.write_bytes(b"x" * 100)
    assert safeio.read_regular_file(str(p)).data == b"x" * 100


def test_a_file_that_grows_while_being_read_is_still_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(safeio, "MAX_FILE_BYTES", 50)
    p = tmp_path / "grow"
    p.write_bytes(b"x" * 10)
    real_fstat = os.fstat
    monkeypatch.setattr(safeio.os, "fstat", lambda fd: type("S", (), {"st_mode": real_fstat(fd).st_mode, "st_size": 10})())
    p.write_bytes(b"x" * 10_000)                          # size lied about at fstat time
    r = safeio.read_regular_file(str(p))
    assert r.data is None and "too large" in r.problem


# ------------------------------------------------------------------ the scan survives hostile files

def _make(kind, path):
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "devzero":
        os.symlink("/dev/zero", path)
    elif kind == "devnull":
        os.symlink("/dev/null", path)
    elif kind == "socket":
        import socket
        s = socket.socket(socket.AF_UNIX)
        s.bind(str(path))
        return s


@pytest.mark.parametrize("kind", ["devzero", "devnull"])
@pytest.mark.parametrize("name", ["special.py", "special.txt", "special"])
def test_symlinks_to_devices_are_never_opened_and_are_reported_as_protected(repo, kind, name):
    """A link resolving OUTSIDE the repo is classified protected: reported (CF002), never read."""
    keep = _make(kind, repo / "app" / name)
    t = time.perf_counter()
    res = _scan(repo)
    assert time.perf_counter() - t < 20, "scan hung on a special file"
    assert "CF002" in _rules(res) and any("app/" + name == f["file"] for f in res.findings["rule_findings"] if f["rule_id"] == "CF002")
    del keep


@pytest.mark.parametrize("name", ["link.py", "link.txt", "link"])
def test_a_tracked_symlink_to_an_in_repo_fifo_is_reported_not_read(repo, name):
    """Inside the boundary but unreadable: the case CF013 exists for."""
    os.mkfifo(repo / "app" / "realpipe")
    os.symlink("realpipe", repo / "app" / name)
    t = time.perf_counter()
    res = _scan(repo)
    assert time.perf_counter() - t < 20
    assert res.decision == "REVISE" and "CF013" in _rules(res)
    msgs = [f["message"] for f in res.findings["rule_findings"] if f["rule_id"] == "CF013"]
    assert any(name in m and "regular file" in m for m in msgs), msgs


@pytest.mark.parametrize("kind", ["fifo", "socket"])
@pytest.mark.parametrize("name", ["special.py", "special.txt", "special"])
def test_fifos_and_sockets_never_hang_the_scan(repo, kind, name):
    """git cannot track these, so they are not part of any change -- but the repo walk
    still SEES them, and opening a FIFO used to block forever."""
    keep = _make(kind, repo / "app" / name)
    t = time.perf_counter()
    res = _scan(repo)
    assert time.perf_counter() - t < 20, "scan hung on a special file"
    assert res.decision == "APPROVE"
    del keep


def test_special_files_do_not_hang_graph_building_with_or_without_the_cache(repo, tmp_path):
    os.mkfifo(repo / "app" / "pipe.py")
    os.symlink("/dev/zero", repo / "app" / "zero.py")
    for cache in (None, str(tmp_path / "c.json")):
        t = time.perf_counter()
        g = build_architecture_graph(str(repo), cache_path=cache)
        assert time.perf_counter() - t < 10
        assert "regular" in (g.files["app/pipe.py"].parse_error or "")           # inside the repo: refused by safeio
        assert "app/zero.py" not in g.files                                      # resolves outside the repo: never opened


def test_diff_line_counting_does_not_read_special_files(repo):
    os.mkfifo(repo / "app" / "pipe.txt")                                         # not in the diff at all
    os.symlink("/dev/zero", repo / "app" / "zero.txt")
    t = time.perf_counter()
    d = get_diff(str(repo))
    assert time.perf_counter() - t < 5
    assert {f.path: f.added_lines for f in d.files} == {"app/zero.txt": 0}


def test_an_oversized_file_cannot_hide_a_secret_it_is_a_finding(repo, monkeypatch):
    monkeypatch.setattr(safeio, "MAX_FILE_BYTES", 5_000)
    (repo / "app" / "padded.py").write_text("# " + "x" * 6_000 + "\n" + SECRET)
    res = _scan(repo)
    assert res.decision == "REVISE" and "CF013" in _rules(res)
    assert any("too large" in f["message"] for f in res.findings["rule_findings"] if f["rule_id"] == "CF013")


def test_a_big_legitimate_asset_can_be_accepted_by_path_but_stays_visible(repo, monkeypatch):
    monkeypatch.setattr(safeio, "MAX_FILE_BYTES", 5_000)
    (repo / "data").mkdir()
    (repo / "data" / "model.bin").write_bytes(b"\x00" * 6_000)
    (repo / ".codefence" / "exceptions.yaml").write_text(
        "exceptions:\n  - rule: CF013\n    path: data/model.bin\n    reason: model weights, reviewed\n")
    _git(repo, "add", "-f", ".codefence/exceptions.yaml")
    _git(repo, "commit", "-qm", "accept")
    res = _scan(repo)
    assert res.decision == "APPROVE" and "CF013" not in _rules(res)
    assert [f["rule_id"] for f in res.findings["suppressed_findings"]] == ["CF013"]


def test_deleted_directory_and_symlink_to_a_normal_file_are_not_flagged(repo):
    (repo / "app" / "ok.py").unlink()
    os.symlink(repo / "app" / "nowhere.py", repo / "app" / "dangling.py")
    (repo / "real.py").write_text("y = 2\n")
    os.symlink(repo / "real.py", repo / "alias.py")
    assert "CF013" not in _rules(_scan(repo))


def test_normal_files_are_unaffected(repo):
    (repo / "app" / "new.py").write_text("def f():\n    return 1\n")
    res = _scan(repo)
    assert res.decision == "APPROVE" and "CF013" not in _rules(res)


def test_unscanned_files_are_in_the_structured_feedback_with_rule_and_fingerprint(repo):
    os.mkfifo(repo / "app" / "realpipe")
    os.symlink("realpipe", repo / "app" / "pipe.py")
    res = _scan(repo)
    rec = res.findings["structured_findings"]["unscanned_files"][0]
    assert rec["rule_id"] == "CF013" and rec["path"] == "app/pipe.py" and len(rec["fingerprint"]) == 16
    assert json.dumps(res.to_dict())


def test_cf013_is_registered_suppressible_and_sarif_visible(repo):
    assert RULES["CF013"].name == "unscannable-file" and RULES["CF013"].suppressible
    os.mkfifo(repo / "app" / "realpipe")
    os.symlink("realpipe", repo / "app" / "pipe.py")
    from codefence.sarif import build_sarif
    doc = build_sarif(_scan(repo))
    assert "CF013" in [r["ruleId"] for r in doc["runs"][0]["results"]]


# ------------------------------------------------------------------ protected content must not leak through ANY engine

@pytest.mark.parametrize("via", ["file", "symlink_alias"])
def test_a_protected_python_file_contributes_nothing_but_its_path(repo, via):
    (repo / "secrets" / "vault.py").write_text(COMPLEX + SHELL + "import protectedonlypkg\nclass ProtectedOnlyClass:\n    def logout(self):\n        return True\n")
    if via == "symlink_alias":
        os.symlink("../secrets/vault.py", repo / "app" / "innocent.py")
    res = _scan(repo)
    blob = json.dumps(res.to_dict()) + res.render_text()
    for leak in ("rotate_master_key", "B602", "shell=True", "protectedonlypkg", "ProtectedOnlyClass", "subprocess"):
        assert leak not in blob, leak
    assert "CF002" in _rules(res)                                    # the touch itself is still reported


def test_a_protected_file_with_a_secret_is_not_scanned_for_content_but_is_not_a_leak(repo):
    (repo / "secrets" / "k.py").write_text(SECRET)
    res = _scan(repo)
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(res.to_dict()) and "CF001" not in _rules(res)


def test_the_same_content_in_an_ordinary_file_IS_analysed(repo):
    (repo / "app" / "ordinary.py").write_text(COMPLEX + SHELL)
    res = _scan(repo)
    blob = json.dumps(res.to_dict())
    assert "rotate_master_key" in blob and "B602" in blob


def test_llm_prompt_path_still_leaks_nothing_with_special_files_present(repo, monkeypatch):
    from unittest import mock
    os.mkfifo(repo / "app" / "pipe.py")
    os.symlink("/dev/zero", repo / "app" / "zero.py")
    (repo / "app" / "ok2.py").write_text("def g():\n    return 2\n")
    captured = {}

    class R:
        status_code = 200
        def raise_for_status(self): pass
        def json(self): return {"content": [{"type": "text", "text": "ok"}]}

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    t = time.perf_counter()
    with mock.patch("codefence.llm_reviewer.requests.post", lambda url, headers=None, json=None, timeout=None, **k: captured.setdefault("b", json) and R() or R()):
        run_validation(CodeFenceConfig.load(str(repo)))
    assert time.perf_counter() - t < 20 and "def g" in json.dumps(captured.get("b", {}))


# ------------------------------------------------------------------ the diff itself is bounded

def test_a_huge_tracked_patch_is_capped_in_memory_and_reported(repo, monkeypatch):
    from codefence import git_integration
    (repo / "app" / "big.py").write_text("v = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "add")
    monkeypatch.setattr(git_integration, "MAX_PATCH_BYTES", 2_000)
    (repo / "app" / "big.py").write_text("v = 1\n" + "w = 2\n" * 5_000)
    d = get_diff(str(repo))
    assert d.patch_truncated and len(d.raw_patch) <= 2_000 + 70_000
    res = _scan(repo)
    assert res.decision == "REVISE"
    assert any(f["rule_id"] == "CF013" and "(diff patch)" in f["message"] for f in res.findings["rule_findings"])


def test_a_normal_sized_patch_is_not_flagged(repo):
    (repo / "app" / "ok.py").write_text("x = 1\ny = 2\n")
    d = get_diff(str(repo))
    assert not d.patch_truncated and "y = 2" in d.raw_patch


def test_a_TRACKED_protected_file_does_not_leak_its_imports_through_the_patch(repo):
    """New-dependency detection reads `import` lines from the patch. A modified, tracked
    protected file's diff is IN that patch, so it must be excluded."""
    (repo / "secrets" / "vault.py").write_text("x = 1\n")
    _git(repo, "add", "-f", "secrets/vault.py")
    _git(repo, "commit", "-qm", "track a protected file (it happens)")
    (repo / "secrets" / "vault.py").write_text("import protectedonlypkg\nx = 1\n")
    res = _scan(repo)
    blob = json.dumps(res.to_dict()) + res.render_text()
    assert "protectedonlypkg" not in blob and "CF006" not in _rules(res)
    assert "CF002" in _rules(res)


def test_the_same_tracked_import_in_an_ordinary_file_IS_reported(repo):
    (repo / "app" / "ok.py").write_text("import ordinarynewpkg\nx = 1\n")
    assert "CF006" in _rules(_scan(repo))


def test_shipped_limits_are_bounded():
    from codefence import git_integration
    assert 1_000_000 <= safeio.MAX_FILE_BYTES <= 20_000_000
    assert 1_000_000 <= git_integration.MAX_PATCH_BYTES <= 200_000_000
