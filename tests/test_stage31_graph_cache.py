"""
Priority 1.1 -- incremental architecture-graph cache.

The contract being tested:
  * a cached build is IDENTICAL to a cold build (cache = pure optimisation)
  * unchanged files are not re-parsed; changed/new files are
  * the cache can never serve stale results (same-size edits, deletes)
  * the cache can never widen the confidentiality boundary
  * a damaged/foreign/unwritable cache degrades to a cold build, never an error
"""

import json
import os
import subprocess
import textwrap
import threading

import pytest
from click.testing import CliRunner

from codefence import graph_cache, repo_intel
from codefence.cli import main
from codefence.config import CodeFenceConfig
from codefence.repo_intel import build_architecture_graph


def _write(root, rel, content):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content))
    return path


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "repo"
    _write(root, "app/auth_service.py", """
        class AuthService:
            def logout(self, user):
                return True
    """)
    _write(root, "app/routes.py", """
        from app.auth_service import AuthService

        @app.route("/logout")
        def logout():
            return AuthService().logout(None)
    """)
    _write(root, "app/util.py", "def helper():\n    return 1\n")
    return root


@pytest.fixture()
def cache_file(tmp_path):
    return str(tmp_path / "cachedir" / "graph.json")


def _build(repo, cache_file, **kw):
    return build_architecture_graph(str(repo), cache_path=cache_file, **kw)


def test_cold_build_populates_cache_and_reports_all_misses(repo, cache_file):
    g = _build(repo, cache_file)
    assert g.cache_stats.enabled
    assert g.cache_stats.hits == 0
    assert g.cache_stats.misses == 3
    assert os.path.exists(cache_file)


def test_warm_build_is_all_hits_and_identical_to_cold(repo, cache_file):
    _build(repo, cache_file)
    warm = _build(repo, cache_file)
    cold = build_architecture_graph(str(repo))  # no cache at all
    assert warm.cache_stats.hits == 3 and warm.cache_stats.misses == 0
    assert warm == cold                       # dataclass equality: same files, same symbols
    assert warm.to_summary_dict() == cold.to_summary_dict()


def test_warm_build_does_not_call_the_parser(repo, cache_file, monkeypatch):
    _build(repo, cache_file)
    calls = []
    real = repo_intel._parse_source
    monkeypatch.setattr(graph_cache, "_parse_source", lambda *a, **k: calls.append(a[0]) or real(*a, **k))
    _build(repo, cache_file)
    assert calls == []


def test_only_changed_file_is_reparsed(repo, cache_file):
    _build(repo, cache_file)
    _write(repo, "app/util.py", "def helper():\n    return 1\n\ndef another():\n    return 2\n")
    g = _build(repo, cache_file)
    assert (g.cache_stats.hits, g.cache_stats.misses) == (2, 1)
    assert {f.name for f in g.files["app/util.py"].functions} == {"helper", "another"}
    assert g == build_architecture_graph(str(repo))


def test_same_size_same_mtime_edit_is_not_served_stale(repo, cache_file):
    """There is deliberately no mtime/size shortcut. Swap one identifier
    for another of equal length and restore the old mtime: a stat-based
    cache would return the old graph; a content-hash cache must not."""
    path = repo / "app" / "util.py"
    _build(repo, cache_file)
    st = path.stat()
    path.write_text("def hxlper():\n    return 1\n")   # same length as 'helper'
    assert path.stat().st_size == st.st_size
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    g = _build(repo, cache_file)
    assert [f.name for f in g.files["app/util.py"].functions] == ["hxlper"]
    assert g.cache_stats.misses == 1


def test_deleted_file_disappears_and_is_pruned(repo, cache_file):
    _build(repo, cache_file)
    (repo / "app" / "util.py").unlink()
    g = _build(repo, cache_file)
    assert "app/util.py" not in g.files
    assert g.cache_stats.pruned == 1
    assert "app/util.py" not in json.load(open(cache_file))["files"]


def test_new_file_is_picked_up(repo, cache_file):
    _build(repo, cache_file)
    _write(repo, "app/new_mod.py", "class Brand:\n    pass\n")
    g = _build(repo, cache_file)
    assert "Brand" in [c.name for c in g.all_classes()]
    assert (g.cache_stats.hits, g.cache_stats.misses) == (3, 1)


def test_syntax_error_file_cached_identically(repo, cache_file):
    _write(repo, "app/broken.py", "def oops(:\n    pass\n")
    cold = build_architecture_graph(str(repo))
    _build(repo, cache_file)
    warm = _build(repo, cache_file)
    assert warm.cache_stats.misses == 0
    assert warm.files["app/broken.py"].parse_error == cold.files["app/broken.py"].parse_error
    assert warm.files["app/broken.py"].parse_error.startswith("SyntaxError")


def test_crlf_and_bom_files_match_cold_parse(repo, cache_file):
    (repo / "app" / "crlf.py").write_bytes(
        b'class Crlf:\r\n    """doc\r\n    more"""\r\n    def m(self):\r\n        pass\r\n'
    )
    (repo / "app" / "bom.py").write_bytes(b"\xef\xbb\xbfdef bomfn():\n    pass\n")
    cold = build_architecture_graph(str(repo))
    _build(repo, cache_file)
    warm = _build(repo, cache_file)
    assert warm == cold
    # and the first (cache-populating) build also matches cold
    fresh_cache = cache_file + ".2"
    assert _build(repo, fresh_cache) == cold


# ---------------------------------------------------------------- confidentiality

BLOCK = ["secrets/**"]


def _boundary(patterns=BLOCK):
    from codefence.confidentiality import ConfidentialityBoundary

    return ConfidentialityBoundary(block_patterns=list(patterns))


def test_blocked_file_never_enters_cache_file(repo, cache_file):
    _write(repo, "secrets/vault.py", "class SuperSecretVaultClass:\n    pass\n")
    g = _build(repo, cache_file, confidentiality_boundary=_boundary())
    assert "secrets/vault.py" not in g.files
    raw = open(cache_file).read()
    assert "SuperSecretVaultClass" not in raw
    assert "secrets/vault.py" not in raw


def test_blocked_file_is_never_opened_when_cache_enabled(repo, cache_file, monkeypatch):
    _write(repo, "secrets/vault.py", "class Hidden:\n    pass\n")
    opened = []
    real_open = open

    def spy(path, *a, **k):
        opened.append(str(path))
        return real_open(path, *a, **k)

    monkeypatch.setattr("builtins.open", spy)
    _build(repo, cache_file, confidentiality_boundary=_boundary())
    assert not any("vault.py" in p for p in opened)


def test_file_cached_while_allowed_is_dropped_when_policy_later_blocks_it(repo, cache_file):
    _write(repo, "internal/ledger.py", "class LedgerSecretName:\n    pass\n")
    g1 = _build(repo, cache_file, confidentiality_boundary=_boundary(["nothing/**"]))
    assert "internal/ledger.py" in g1.files
    assert "LedgerSecretName" in open(cache_file).read()

    # Policy tightens: the previously cached file is now protected.
    g2 = _build(repo, cache_file, confidentiality_boundary=_boundary(["internal/**"]))
    assert "internal/ledger.py" not in g2.files
    assert "LedgerSecretName" not in g2.to_summary_dict()["classes"]
    assert "LedgerSecretName" not in open(cache_file).read()   # pruned from disk too
    assert g2.cache_stats.pruned >= 1


# ---------------------------------------------------------------- robustness

def test_corrupt_cache_falls_back_to_cold_build(repo, cache_file):
    os.makedirs(os.path.dirname(cache_file), exist_ok=True)
    open(cache_file, "w").write("{ this is not json")
    g = _build(repo, cache_file)
    assert g == build_architecture_graph(str(repo))
    assert g.cache_stats.note and "corrupt" in g.cache_stats.note
    json.load(open(cache_file))   # and it has been healed


@pytest.mark.parametrize("payload", ["[]", "null", '{"files": []}', '{"files": 5}', ""])
def test_wrongly_shaped_cache_is_ignored(repo, cache_file, payload):
    os.makedirs(os.path.dirname(cache_file), exist_ok=True)
    open(cache_file, "w").write(payload)
    assert _build(repo, cache_file) == build_architecture_graph(str(repo))


def _mutate(cache_file, fn):
    data = json.load(open(cache_file))
    fn(data)
    json.dump(data, open(cache_file, "w"))


def test_entry_with_wrong_hash_is_a_miss(repo, cache_file):
    _build(repo, cache_file)
    _mutate(cache_file, lambda d: d["files"]["app/util.py"].__setitem__("sha256", "0" * 64))
    g = _build(repo, cache_file)
    assert g.cache_stats.misses == 1
    assert g == build_architecture_graph(str(repo))


def test_malformed_entry_info_is_a_miss_not_a_crash(repo, cache_file):
    _build(repo, cache_file)
    _mutate(cache_file, lambda d: d["files"]["app/util.py"].__setitem__("info", {"path": "app/util.py", "oops": 1}))
    g = _build(repo, cache_file)
    assert g.cache_stats.misses == 1
    assert g == build_architecture_graph(str(repo))


@pytest.mark.parametrize("where", ["info_path", "symbol_file"])
def test_entry_whose_embedded_path_disagrees_is_a_miss(repo, cache_file, where):
    """An entry copied/renamed under another path must not be trusted: its
    symbols would claim to live in a file they are not in, which would send
    duplication/missing-auth findings to the wrong place."""
    _build(repo, cache_file)

    def swap(d):
        entry = d["files"]["app/util.py"]["info"]
        if where == "info_path":
            entry["path"] = "app/other.py"
        else:
            entry["functions"][0]["file"] = "app/other.py"
    _mutate(cache_file, swap)
    g = _build(repo, cache_file)
    assert g.cache_stats.misses == 1
    assert g.files["app/util.py"].functions[0].file == "app/util.py"
    assert g == build_architecture_graph(str(repo))


def test_renamed_file_content_is_reparsed_under_new_path(repo, cache_file):
    _build(repo, cache_file)
    os.rename(repo / "app" / "util.py", repo / "app" / "util2.py")
    g = _build(repo, cache_file)
    assert "app/util2.py" in g.files and "app/util.py" not in g.files
    assert g.files["app/util2.py"].functions[0].file == "app/util2.py"


@pytest.mark.parametrize("key,value", [("python", "0.0"), ("parser", "deadbeef"), ("format", 999)])
def test_header_mismatch_invalidates_whole_cache(repo, cache_file, key, value):
    _build(repo, cache_file)
    _mutate(cache_file, lambda d: d.__setitem__(key, value))
    g = _build(repo, cache_file)
    assert g.cache_stats.hits == 0 and g.cache_stats.misses == 3
    assert g.cache_stats.note and "invalidated" in g.cache_stats.note


def test_parser_source_change_invalidates_cache(repo, cache_file, monkeypatch):
    _build(repo, cache_file)
    graph_cache._parser_fingerprint.cache_clear()
    monkeypatch.setattr(repo_intel, "__file__", __file__)   # pretend the parser's source changed
    try:
        g = _build(repo, cache_file)
        assert g.cache_stats.hits == 0
    finally:
        graph_cache._parser_fingerprint.cache_clear()


def test_unwritable_cache_location_never_fails_the_build(repo, tmp_path):
    blocker = tmp_path / "iamafile"
    blocker.write_text("x")
    g = _build(repo, str(blocker / "sub" / "graph.json"))     # parent is a file -> makedirs fails
    assert g == build_architecture_graph(str(repo))
    assert "not writable" in (g.cache_stats.note or "")


def test_unchanged_repo_does_not_rewrite_cache_file(repo, cache_file):
    _build(repo, cache_file)
    before = os.stat(cache_file).st_mtime_ns
    _build(repo, cache_file)
    assert os.stat(cache_file).st_mtime_ns == before


def test_no_temp_files_left_behind(repo, cache_file):
    _build(repo, cache_file)
    _write(repo, "app/x.py", "y = 1\n")
    _build(repo, cache_file)
    assert [n for n in os.listdir(os.path.dirname(cache_file)) if n.endswith(".tmp")] == []


def test_concurrent_builds_leave_a_valid_cache(repo, cache_file):
    for i in range(30):
        _write(repo, f"app/m{i}.py", f"def f{i}():\n    return {i}\n")
    errors = []

    def work():
        try:
            for _ in range(5):
                _build(repo, cache_file)
        except Exception as exc:   # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=work) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == []
    final = _build(repo, cache_file)
    assert final.cache_stats.misses == 0
    assert final == build_architecture_graph(str(repo))


def test_cache_and_cold_agree_on_a_larger_generated_repo(tmp_path, cache_file):
    root = tmp_path / "big"
    for i in range(120):
        _write(root, f"pkg{i % 6}/mod{i}.py", f"""
            import os
            class C{i}:
                def m(self, x):
                    return os.path.join(x, "{i}")
            @router.get("/r{i}")
            def route_{i}():
                return C{i}().m("a")
        """)
    cold = build_architecture_graph(str(root))
    assert _build(root, cache_file) == cold
    warm = _build(root, cache_file)
    assert warm == cold and warm.cache_stats.hits == 120 and warm.cache_stats.misses == 0


# ---------------------------------------------------------------- config / pipeline / CLI

def test_cache_path_is_outside_the_repo_and_policy_can_disable_it(repo, tmp_path):
    cfg = CodeFenceConfig.load(str(repo))
    path = cfg.graph_cache_path
    assert path and not path.startswith(str(repo))
    cfg.raw["performance"]["graph_cache"] = False
    assert cfg.graph_cache_path is None
    g = cfg.build_graph()
    assert g.cache_stats is None


def test_different_repos_get_different_cache_files(tmp_path):
    assert graph_cache.graph_cache_path_for(str(tmp_path / "a")) != graph_cache.graph_cache_path_for(str(tmp_path / "b"))


def _git_repo(root):
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "add", "-A"], cwd=root, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "init"], cwd=root, check=True)


def test_pipeline_reports_cache_use_and_second_scan_hits(repo):
    from codefence.pipeline import run_validation

    _git_repo(repo)
    cfg = CodeFenceConfig.load(str(repo))
    cfg.write_default()
    first = run_validation(cfg, run_llm_review=False)
    second = run_validation(cfg, run_llm_review=False)
    p1, p2 = first.findings["performance"], second.findings["performance"]
    assert p1["graph_cache_enabled"] and p1["graph_cache_misses"] == p1["graph_files"] > 0
    assert p2["graph_cache_hits"] == p2["graph_files"] and p2["graph_cache_misses"] == 0
    assert first.decision == second.decision


def test_pipeline_builds_the_graph_once_per_scan(repo, monkeypatch):
    """Previously the pipeline built the graph, then the security engine
    built it again. With the graph passed through, it is one walk per scan."""
    from codefence import config as config_mod
    from codefence.pipeline import run_validation

    _git_repo(repo)
    (repo / "app" / "routes.py").write_text((repo / "app" / "routes.py").read_text() + "\n# touched\n")
    cfg = CodeFenceConfig.load(str(repo))
    cfg.write_default()
    calls = []
    real = repo_intel.build_architecture_graph

    def counting(*a, **k):
        calls.append(1)
        return real(*a, **k)

    monkeypatch.setattr(repo_intel, "build_architecture_graph", counting)
    run_validation(cfg, run_llm_review=False)
    assert len(calls) == 1


def test_cli_cache_info_and_clear(repo):
    _git_repo(repo)
    runner = CliRunner()
    assert runner.invoke(main, ["init", "--path", str(repo)]).exit_code == 0
    runner.invoke(main, ["scan", "--path", str(repo)])
    info = runner.invoke(main, ["cache", "info", "--path", str(repo)])
    assert info.exit_code == 0 and "Exists:     True" in info.output
    cleared = runner.invoke(main, ["cache", "clear", "--path", str(repo)])
    assert "cleared" in cleared.output
    assert "No graph cache" in runner.invoke(main, ["cache", "clear", "--path", str(repo)]).output
