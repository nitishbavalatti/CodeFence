"""
Prove the before/after tasks are fair BEFORE any agent touches them.

    python -m benchmarks.validate_tasks [--only ID,ID] [--json OUT]

For every task, in a fresh repository (all real: real git, real pytest, real `cf`):
  1. the starting repository's own tests PASS;
  2. the hidden acceptance tests FAIL on the starting repository (otherwise the task measures nothing);
  3. with the gold patch applied, the acceptance tests and the repo's tests PASS (the task is solvable);
  4. CodeFence's verdict on the gold patch is RECORDED. A correct change that CodeFence blocks is a false positive that
     would bias the experiment against CodeFence, so it is reported, not hidden; use it to tune or to drop the task.
Exit code 1 if (1)-(3) fail for any task. (4) never changes the exit code, because it is a finding about CodeFence.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

import yaml

from benchmarks.before_after import HERE, _env, build_task_repo, cf


def _pytest(repo: str, cache: str, cmd: str, allow_no_tests: bool = False) -> bool:
    code = subprocess.run(cmd, shell=True, cwd=repo, capture_output=True, text=True, timeout=300, env=_env(cache)).returncode
    return code == 0 or (allow_no_tests and code == 5)          # 5 = pytest collected nothing: a starting repo may have no tests yet


def _write(repo: str, files: dict[str, str]) -> None:
    for rel, body in files.items():
        os.makedirs(os.path.dirname(os.path.join(repo, rel)) or repo, exist_ok=True)
        open(os.path.join(repo, rel), "w").write(body)


def validate(task: dict, gold: dict[str, str] | None) -> dict:
    root = tempfile.mkdtemp(prefix=f"cfval-{task['id']}-")
    out: dict = {"task": task["id"], "category": task.get("category")}
    try:
        cache = os.path.join(root, "cache")
        repo = build_task_repo(root, cache, task)
        out["start_tests_pass"] = _pytest(repo, cache, "python3 -m pytest -q", allow_no_tests=True)
        _write(repo, task["acceptance"])
        out["acceptance_fails_on_start"] = not _pytest(repo, cache, task["acceptance_cmd"])
        for rel in task["acceptance"]:
            os.remove(os.path.join(repo, rel))
        if gold is None:
            out["has_gold"] = False
            return out
        out["has_gold"] = True
        _write(repo, gold)
        out["repo_tests_pass_with_gold"] = _pytest(repo, cache, "python3 -m pytest -q tests")
        scan = cf(["scan", "--json", "--no-llm", "--no-baseline", "--path", repo], repo, cache)
        try:
            body = json.loads(scan.stdout)
            out["codefence_on_gold"] = {"decision": body["decision"], "rules": [f["rule_id"] for f in body["findings"]["rule_findings"]],
                                        "messages": [f["message"][:160] for f in body["findings"]["rule_findings"]]}
        except ValueError:
            out["codefence_on_gold"] = {"decision": "ERROR", "stderr": scan.stderr[-300:]}
        _write(repo, task["acceptance"])
        out["acceptance_passes_with_gold"] = _pytest(repo, cache, task["acceptance_cmd"])
        return out
    finally:
        shutil.rmtree(root, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--json", default="")
    a = ap.parse_args()
    tasks = yaml.safe_load(open(os.path.join(HERE, "before_after_tasks.yaml")))["tasks"]
    gold = yaml.safe_load(open(os.path.join(HERE, "before_after_gold.yaml")))["gold"]
    if a.only:
        tasks = [t for t in tasks if t["id"] in a.only.split(",")]
    results, bad = [], 0
    for t in tasks:
        r = validate(t, gold.get(t["id"]))
        results.append(r)
        ok = r.get("start_tests_pass") and r.get("acceptance_fails_on_start") and r.get("has_gold") and r.get("repo_tests_pass_with_gold") and r.get("acceptance_passes_with_gold")
        bad += not ok
        cg = r.get("codefence_on_gold", {})
        print(f"{t['id']:<20} start_ok={r.get('start_tests_pass')!s:<5} acc_fails_on_start={r.get('acceptance_fails_on_start')!s:<5} "
              f"gold_passes={r.get('acceptance_passes_with_gold')!s:<5} CodeFence_on_gold={cg.get('decision')} {cg.get('rules', '')}", flush=True)
    if a.json:
        os.makedirs(os.path.dirname(a.json) or ".", exist_ok=True)
        json.dump({"results": results}, open(a.json, "w"), indent=2)
    print(f"\n{len(tasks) - bad}/{len(tasks)} tasks valid (solvable, and failing before the fix).")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
