"""
Duplicate detection must scale.

The sixth re-audit's profile of a 2,000-file repo with 500 new functions showed
`find_*_by_name_similarity` running difflib against EVERY existing symbol for EVERY new one
(a million comparisons): O(new x existing). An agent adding thousands of functions to a large
repo made the scan effectively hang. The fix computes the SAME results with difflib's own upper
bounds, a length window and de-duplicated names, and a hard comparison budget -- and when the
budget is exhausted that is REPORTED (CF013), never a silent loss of coverage.
"""

import random
import string
import time

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from codefence import repo_intel
from codefence.repo_intel import ArchitectureGraph, ClassInfo, FileInfo, FunctionInfo, _normalize_name, _similarity

NAME = st.text(alphabet=string.ascii_letters + string.digits + "_", min_size=1, max_size=24)


def _graph(fn_names, class_names=()):
    g = ArchitectureGraph(repo_root="/x")
    g.files["m.py"] = FileInfo(
        path="m.py",
        functions=[FunctionInfo(name=n, qualname=n, file="m.py", lineno=i + 1) for i, n in enumerate(fn_names)],
        classes=[ClassInfo(name=n, qualname=n, file="m.py", lineno=i + 1) for i, n in enumerate(class_names)],
    )
    return g


def _reference_functions(graph, name, threshold):
    target = _normalize_name(name)
    return [f for f in graph.all_functions()
            if _normalize_name(f.name) == target or _similarity(_normalize_name(f.name), target) >= threshold]


def _reference_classes(graph, name, threshold):
    target = _normalize_name(name)
    return [c for c in graph.all_classes()
            if _normalize_name(c.name) == target or _similarity(_normalize_name(c.name), target) >= threshold]


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(NAME, max_size=60), NAME, st.sampled_from([0.6, 0.75, 0.85, 0.9, 1.0]))
def test_optimised_search_returns_exactly_what_the_naive_search_returns(existing, target, threshold):
    g = _graph(existing, existing)
    assert g.find_functions_by_name_similarity(target, threshold) == _reference_functions(g, target, threshold)
    assert g.find_classes_by_name_similarity(target, threshold) == _reference_classes(g, target, threshold)


def test_results_keep_the_original_order_and_duplicates():
    g = _graph(["get_user", "GetUser", "get_users", "other", "get_user", "fetch_user"])
    names = [f.name for f in g.find_functions_by_name_similarity("getuser", 0.85)]
    assert names == ["get_user", "GetUser", "get_users", "get_user"]


def test_default_threshold_is_unchanged():
    g = _graph(["authenticate_user", "authenticate_users", "totally_different"])
    assert [f.name for f in g.find_functions_by_name_similarity("authenticate_user")] == ["authenticate_user", "authenticate_users"]


def _random_names(n, seed):
    rnd = random.Random(seed)
    words = ["get", "set", "user", "order", "item", "load", "save", "parse", "build", "check", "handle", "update", "render", "fetch", "create"]
    return [f"{rnd.choice(words)}_{rnd.choice(words)}_{rnd.randrange(10_000)}" for _ in range(n)]


def test_a_large_change_against_a_large_repo_finishes_quickly():
    existing, new = _random_names(3000, 1), _random_names(1500, 2)
    g = _graph(existing)
    # CPU time, not wall clock: this guards against an algorithmic blow-up, and wall clock also counts time spent waiting for
    # the CPU, so the test failed spuriously (29s vs 10s) when run in parallel (pytest -n 8) on a single core.
    t = time.process_time()
    for name in new:
        g.find_functions_by_name_similarity(name, 0.85)
    elapsed = time.process_time() - t
    assert elapsed < 10, f"{elapsed:.1f}s CPU for 1500 lookups against 3000 symbols (the naive search needs ~4.5M comparisons)"


def test_budget_exhaustion_is_flagged_and_exact_duplicates_are_still_found(monkeypatch):
    monkeypatch.setattr(repo_intel, "MAX_SIMILARITY_COMPARISONS", 50)
    g = _graph(_random_names(500, 3) + ["process_payment"])
    for name in _random_names(200, 4):
        g.find_functions_by_name_similarity(name, 0.85)
    assert g.similarity_truncated is True
    # an exact (normalised) duplicate needs no similarity search and is never lost
    assert [f.name for f in g.find_functions_by_name_similarity("ProcessPayment", 0.85)] == ["process_payment"]


def test_no_truncation_flag_in_normal_use():
    g = _graph(_random_names(50, 5))
    for name in _random_names(20, 6):
        g.find_functions_by_name_similarity(name, 0.85)
    assert g.similarity_truncated is False


def test_the_pipeline_reports_a_truncated_duplicate_search(tmp_path, monkeypatch):
    import subprocess
    from codefence.config import CodeFenceConfig
    from codefence.pipeline import run_validation

    def git(*a):
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=tmp_path, check=True, capture_output=True)

    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "base.py").write_text("".join(f"def {n}():\n    return 1\n" for n in _random_names(80, 7)))
    git("init", "-q")
    CodeFenceConfig.load(str(tmp_path)).write_default()
    git("add", "-A"); git("add", "-f", ".codefence/policy.yaml"); git("commit", "-qm", "base")
    monkeypatch.setattr(repo_intel, "MAX_SIMILARITY_COMPARISONS", 20)
    (tmp_path / "app" / "new.py").write_text("".join(f"def {n}():\n    return 2\n" for n in _random_names(40, 8)))
    res = run_validation(CodeFenceConfig.load(str(tmp_path)), run_llm_review=False)
    msgs = [f["message"] for f in res.findings["rule_findings"] if f["rule_id"] == "CF013"]
    assert res.decision == "REVISE" and any("duplicate" in m.lower() for m in msgs), (res.decision, msgs)


def test_shipped_budget_is_bounded_but_generous():
    assert 500_000 <= repo_intel.MAX_SIMILARITY_COMPARISONS <= 50_000_000


def test_an_incomplete_search_is_never_cached_as_if_it_were_complete(monkeypatch):
    names = _random_names(400, 9)
    g = _graph(names)
    target = names[7].replace("_", "-").replace("-", "_") + "x"          # near a real name, not identical
    monkeypatch.setattr(repo_intel, "MAX_SIMILARITY_COMPARISONS", 3)
    partial = g.find_functions_by_name_similarity(target, 0.7)
    assert g.similarity_truncated is True
    monkeypatch.setattr(repo_intel, "MAX_SIMILARITY_COMPARISONS", 10**9)
    g.__dict__["_similarity_used"] = 0                                     # a fresh budget
    full = g.find_functions_by_name_similarity(target, 0.7)
    assert full == _reference_functions(g, target, 0.7)
    assert len(full) >= len(partial)


def test_character_prefilter_preserves_unicode_repetition_and_threshold_ties():
    names = ["a" * 30, "a" * 29 + "b", "caf\u00e9", "cafe", "\u03b1" * 14, "ab", "ac", "_"]
    graph = _graph(names)
    for name in names:
        for threshold in [0.0, 0.5, 0.75, 29 / 30, 1.0]:
            assert graph.find_functions_by_name_similarity(name, threshold) == _reference_functions(graph, name, threshold)
