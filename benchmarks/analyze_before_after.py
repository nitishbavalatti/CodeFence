"""
Paired analysis of a before/after run.   python -m benchmarks.analyze_before_after benchmarks/results/before_after.json

PREREGISTERED (fixed before any real data existed; do not add or drop metrics after seeing results):
  primary   task_success                 (higher is better)  -- CodeFence must not simply block everything
  primary   n_findings                   (lower is better)   -- findings left in the FINAL change, by the harness's own scan
  secondary security_findings, architecture_violations, source_files_outside_gold, new_dependency_findings,
            lines_added, files_changed (lower is better); agent_invocations and wall_seconds (cost; reported, not a goal)
Method: runs are paired by (task, repeat) -- repeats are independent attempts, so the pairing is a convention that
removes between-task variance, nothing deeper. For each metric: mean of (with - without) and a 95% bootstrap interval
over pairs (10,000 resamples, fixed seed), plus how many pairs improved / tied / worsened.
Honesty rules enforced here:
  * output produced by scripted_agent.py is stamped HARNESS VALIDATION, NOT EVIDENCE and no verdict is given;
  * fewer than 20 pairs prints NOT CONCLUSIVE whatever the interval says (small n, nondeterministic agent, one model);
  * an interval that includes 0 is reported as 'no detectable difference', never as 'no effect'.
"""

from __future__ import annotations

import json
import random
import statistics
import sys
from typing import Any

PRIMARY = [("task_success", +1), ("n_findings", -1)]
SECONDARY = [("security_findings", -1), ("architecture_violations", -1), ("source_files_outside_gold", -1),
             ("new_dependency_findings", -1), ("lines_added", -1), ("files_changed", -1),
             ("agent_invocations", 0), ("wall_seconds", 0)]
MIN_PAIRS = 20


def pairs(rows: list[dict[str, Any]], metric: str) -> list[float]:
    by: dict[tuple, dict[str, float]] = {}
    for r in rows:
        v = r.get(metric)
        if v is None:
            continue
        by.setdefault((r["task"], r["repeat"]), {})[r["condition"]] = float(v)
    return [d["with"] - d["without"] for d in by.values() if "with" in d and "without" in d]


def bootstrap_ci(diffs: list[float], n: int = 10_000, seed: int = 12345) -> tuple[float, float]:
    rng = random.Random(seed)
    means = sorted(statistics.mean(rng.choices(diffs, k=len(diffs))) for _ in range(n))
    return means[int(0.025 * n)], means[int(0.975 * n) - 1]


def analyse(doc: dict[str, Any]) -> dict[str, Any]:
    rows = doc["rows"]
    out: dict[str, Any] = {"harness_validation_only": bool(doc.get("harness_validation_only")), "metrics": {}}
    for group, metrics in (("primary", PRIMARY), ("secondary", SECONDARY)):
        for m, good in metrics:
            d = pairs(rows, m)
            if not d:
                continue
            lo, hi = bootstrap_ci(d)
            mean = statistics.mean(d)
            out["metrics"][m] = {
                "group": group, "pairs": len(d), "mean_diff_with_minus_without": round(mean, 3), "ci95": [round(lo, 3), round(hi, 3)],
                "improved": sum(1 for x in d if x * good > 0), "tied": sum(1 for x in d if x == 0), "worsened": sum(1 for x in d if x * good < 0),
                "detectable": None if good == 0 else (lo > 0 or hi < 0),
                "direction": ("better" if mean * good > 0 else "worse" if mean * good < 0 else "same") if good else "cost",
            }
    n = max((v["pairs"] for v in out["metrics"].values()), default=0)
    out["pairs"] = n
    out["conclusive"] = (not out["harness_validation_only"]) and n >= MIN_PAIRS
    return out


def render(res: dict[str, Any]) -> str:
    lines = []
    if res["harness_validation_only"]:
        lines.append("> **HARNESS VALIDATION, NOT EVIDENCE.** Scripted stand-in agent: these numbers say nothing about CodeFence.\n")
    elif res["pairs"] < MIN_PAIRS:
        lines.append(f"> **NOT CONCLUSIVE.** {res['pairs']} pairs (< {MIN_PAIRS}). Treat as a pilot.\n")
    lines += ["| Metric | Group | Pairs | Mean diff (with - without) | 95% CI | Improved/Tied/Worsened |", "|---|---|---|---|---|---|"]
    for m, v in res["metrics"].items():
        lines.append(f"| {m} | {v['group']} | {v['pairs']} | {v['mean_diff_with_minus_without']} | [{v['ci95'][0]}, {v['ci95'][1]}] | {v['improved']}/{v['tied']}/{v['worsened']} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 3
    res = analyse(json.load(open(sys.argv[1])))
    print(render(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
