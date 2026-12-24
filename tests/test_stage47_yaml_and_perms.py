"""
Two hardening items from the third re-audit.

1. The audit database (every path and operation an agent touched, blocked
   attempts, commands) was created world-readable (0644).
2. Policy and exception files live in `.codefence/`, which an agent can write.
   YAML alias "bombs" (a few hundred bytes that expand to billions of nodes)
   cost nothing to load but exponential time to traverse or re-serialise --
   `cf ignore` rewrites the exceptions file with `safe_dump`, which expands every
   alias. Policy YAML now goes through a bounded loader.
"""

import os
import stat
import subprocess
import time

import pytest
import yaml
from click.testing import CliRunner

from codefence.cli import main
from codefence.config import CodeFenceConfig
from codefence.pipeline import run_validation
from codefence.yamlutil import YamlTooComplex, safe_load_limited


def _bomb(levels=10, fan=9):
    lines = ["a0: &a0 [x,x,x,x,x,x,x,x,x]"]
    for i in range(1, levels):
        lines.append(f"a{i}: &a{i} [" + ",".join(f"*a{i-1}" for _ in range(fan)) + "]")
    return "\n".join(lines) + "\n"


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "r"
    (root / "app").mkdir(parents=True)
    (root / "app" / "a.py").write_text("x = 1\n")
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


# ------------------------------------------------------------------ audit DB permissions

def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.mark.parametrize("umask", [0o022, 0o002, 0o000])
def test_audit_db_is_owner_only_whatever_the_umask(repo, umask):
    old = os.umask(umask)
    try:
        CliRunner().invoke(main, ["check-command", "ls", "--path", str(repo)])
    finally:
        os.umask(old)
    db = repo / ".codefence" / "audit.sqlite3"
    assert db.exists() and _mode(db) == 0o600, oct(_mode(db))


def test_an_existing_world_readable_audit_db_is_tightened_on_next_use(repo):
    CliRunner().invoke(main, ["check-command", "ls", "--path", str(repo)])
    db = repo / ".codefence" / "audit.sqlite3"
    os.chmod(db, 0o644)
    CliRunner().invoke(main, ["check-command", "ls", "--path", str(repo)])
    assert _mode(db) == 0o600


def test_sqlite_sidecar_files_are_owner_only_too(repo):
    for i in range(5):
        CliRunner().invoke(main, ["check-command", f"echo {i}", "--path", str(repo)])
    for name in os.listdir(repo / ".codefence"):
        if name.startswith("audit.sqlite3"):
            assert _mode(repo / ".codefence" / name) & 0o077 == 0, name


# ------------------------------------------------------------------ bounded YAML loading

def test_ordinary_yaml_loads_normally():
    assert safe_load_limited("a: 1\nb: [1, 2]\nc: {d: e}\n") == {"a": 1, "b": [1, 2], "c": {"d": "e"}}
    assert safe_load_limited("") is None


def test_a_few_anchors_and_aliases_are_fine():
    text = "base: &b {x: 1}\nuse1: *b\nuse2: *b\n"
    assert safe_load_limited(text)["use2"] == {"x": 1}


def test_alias_bombs_are_rejected_quickly_without_expanding():
    t = time.perf_counter()
    with pytest.raises(YamlTooComplex):
        safe_load_limited(_bomb(12, 9))
    assert time.perf_counter() - t < 1.0


@pytest.mark.parametrize("text", ["a: " + "x" * 300_000, "\n".join(f"k{i}: v" for i in range(60_000))])
def test_oversized_documents_are_rejected(text):
    with pytest.raises(YamlTooComplex):
        safe_load_limited(text)


def test_deep_nesting_is_rejected():
    with pytest.raises(YamlTooComplex):
        safe_load_limited("[" * 400 + "]" * 400)


def test_invalid_yaml_still_raises_the_normal_yaml_error():
    with pytest.raises(yaml.YAMLError):
        safe_load_limited("a: [unclosed")


# ------------------------------------------------------------------ wired into every policy reader

def test_a_bomb_in_the_working_tree_policy_is_ignored_when_a_committed_policy_exists(repo):
    (repo / ".codefence" / "policy.yaml").write_text(_bomb())
    t = time.perf_counter()
    res = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False)
    assert time.perf_counter() - t < 15
    assert res.findings["policy"]["source"] == "committed"
    assert any("too" in r.lower() and ("complex" in r.lower() or "large" in r.lower()) for r in res.reasons), res.reasons


def test_a_bomb_as_the_applied_policy_rejects_instead_of_hanging(tmp_path):
    root = tmp_path / "b"
    root.mkdir()
    _git(root, "init", "-q")
    (root / ".codefence").mkdir()
    (root / ".codefence" / "policy.yaml").write_text(_bomb())
    (root / "a.py").write_text("x = 1\n")
    t = time.perf_counter()
    res = run_validation(CodeFenceConfig.load(str(root)), run_llm_review=False)
    assert time.perf_counter() - t < 15 and res.decision == "REJECT"


def test_a_bomb_in_exceptions_yaml_is_reported_not_expanded(repo):
    (repo / ".codefence" / "exceptions.yaml").write_text(_bomb())
    t = time.perf_counter()
    res = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False)
    assert time.perf_counter() - t < 15
    assert any("too" in p.lower() for p in res.findings["exceptions"]["problems"]), res.findings["exceptions"]


@pytest.mark.parametrize("args", [["ignore", "CF005", "--reason", "x"], ["ignore", "--list"], ["ignore", "--remove", "1"]])
def test_cf_ignore_refuses_a_bomb_file_cleanly_and_leaves_it_untouched(repo, args):
    path = repo / ".codefence" / "exceptions.yaml"
    path.write_text(_bomb())
    before = path.read_text()
    t = time.perf_counter()
    res = CliRunner().invoke(main, [*args, "--path", str(repo)])
    assert time.perf_counter() - t < 15
    assert res.exit_code == 3 and "too" in res.output.lower() and path.read_text() == before
    assert res.exception is None or isinstance(res.exception, SystemExit)


def test_normal_policy_and_exceptions_flow_is_unchanged(repo):
    assert CliRunner().invoke(main, ["ignore", "CF005", "--reason", "fine", "--path", str(repo)]).exit_code == 0
    assert "CF005" in CliRunner().invoke(main, ["ignore", "--list", "--path", str(repo)]).output
    assert CodeFenceConfig.load(str(repo)).get("changes.max_added_lines") is not None
