"""The preregistered analysis must be honest: no verdict from stand-in data, no 'conclusive' on tiny n."""

from benchmarks.analyze_before_after import analyse, bootstrap_ci, pairs, render


def rows(n, with_findings, without_findings, scripted=False):
    out = []
    for i in range(n):
        for cond, f in (("without", without_findings), ("with", with_findings)):
            out.append({"task": f"t{i % 5}", "repeat": i // 5, "condition": cond, "task_success": True, "n_findings": f,
                        "security_findings": 0, "lines_added": 10, "files_changed": 1, "agent_invocations": 1, "wall_seconds": 1.0})
    return {"rows": out, "harness_validation_only": scripted}


def test_pairing_is_by_task_and_repeat_and_ignores_unpaired_rows():
    d = rows(3, 1, 2)["rows"] + [{"task": "x", "repeat": 0, "condition": "with", "n_findings": 9}]
    assert pairs(d, "n_findings") == [-1.0, -1.0, -1.0]


def test_bootstrap_interval_is_deterministic_and_contains_the_mean():
    lo, hi = bootstrap_ci([-1.0, -1.0, 0.0, -2.0, -1.0])
    assert (lo, hi) == bootstrap_ci([-1.0, -1.0, 0.0, -2.0, -1.0]) and lo <= -1.0 <= hi


def test_scripted_agent_output_is_never_presented_as_evidence():
    res = analyse(rows(25, 0, 3, scripted=True))
    assert res["conclusive"] is False and "NOT EVIDENCE" in render(res)


def test_small_n_is_labelled_not_conclusive_even_when_the_interval_excludes_zero():
    res = analyse(rows(10, 0, 3))
    assert res["metrics"]["n_findings"]["detectable"] is True and res["conclusive"] is False
    assert "NOT CONCLUSIVE" in render(res)


def test_enough_real_pairs_are_conclusive_and_no_difference_is_not_called_an_effect():
    res = analyse(rows(25, 1, 1))
    assert res["conclusive"] is True
    m = res["metrics"]["n_findings"]
    assert m["detectable"] is False and (m["improved"], m["worsened"]) == (0, 0)
