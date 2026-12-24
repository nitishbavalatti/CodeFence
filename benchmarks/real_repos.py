"""
Real-repository benchmark: scan time, cache effectiveness, findings on real commits, planner accuracy.

    python -m benchmarks.real_repos [--repos org/name,...] [--commits N] [--workdir DIR] [--stage clone|scan|cache|plan|all]

For each repository (shallow-cloned at a pinned commit) it measures:

  * COLD vs WARM vs INCREMENTAL scan time and graph-cache hit rate, and peak memory of the cold scan;
  * what CodeFence reports on N real historical commits (the parent is checked out, the commit's diff is
    applied as an uncommitted change, `cf scan` runs). These are real changes by maintainers of mature projects,
    so any REVISE/REJECT is a *candidate* false positive: every distinct finding is listed so it can be triaged
    by reading it (docs/EVALUATION.md records which were judged true/false and by whom: a human reading, not a
    classifier);
  * PLANNER ACCURACY: for each commit the task is its subject line, the ground truth is the .py files it really
    changed, and `cf context` picks files from the PARENT checkout. Reported against a random-selection baseline.

Never runs the repositories' tests or any of their code (`--no-tests`): only static analysis.
Needs network access to github.com for the clone stage; later stages work from the cloned directory.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import statistics
import subprocess
import sys
import time
from typing import Any

PY = sys.executable
DEFAULT_REPOS = ["pallets/click", "psf/requests", "pallets/flask", "tiangolo/fastapi"]
GIT_ENV = {"GIT_AUTHOR_NAME": "bench", "GIT_AUTHOR_EMAIL": "b@b", "GIT_COMMITTER_NAME": "bench", "GIT_COMMITTER_EMAIL": "b@b",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}


def env(cache: str) -> dict[str, str]:
    e = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY" and not k.startswith("CODEFENCE_")}
    e.update(GIT_ENV, CODEFENCE_CACHE_DIR=cache)
    return e


def git(repo: str, *args: str, check: bool = True, text: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", repo, *args], env={**os.environ, **GIT_ENV}, capture_output=True, text=text, check=check)


_WRAP = ("import resource,subprocess,sys,time;t=time.time();"
         "p=subprocess.run(sys.argv[1:],capture_output=True,text=True);"
         "sys.stderr.write('\\n@@%d %.3f\\n'%(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,time.time()-t));"
         "sys.stdout.write(p.stdout);sys.stderr.write(p.stderr);sys.exit(p.returncode)")


def cf(args: list[str], repo: str, cache: str, timeout: int = 900) -> dict[str, Any]:
    """Run `cf` measuring wall time and peak RSS (KB) of the child. Returns stdout, rc, seconds, rss_kb."""
    t0 = time.time()
    r = subprocess.run([PY, "-c", _WRAP, PY, "-m", "codefence.cli", *args], cwd=repo, env=env(cache),
                       capture_output=True, text=True, timeout=timeout)
    m = re.search(r"@@(\d+) ([\d.]+)", r.stderr)
    return {"rc": r.returncode, "out": r.stdout, "err": r.stderr, "seconds": time.time() - t0,
            "rss_kb": int(m.group(1)) if m else None}


# ------------------------------------------------------------------ stages

def clone(repo_name: str, workdir: str, depth: int) -> str:
    dest = os.path.join(workdir, repo_name.replace("/", "__"))
    if not os.path.isdir(os.path.join(dest, ".git")):
        subprocess.run(["git", "clone", "-q", "--depth", str(depth), f"https://github.com/{repo_name}.git", dest],
                       check=True, env={**os.environ, **GIT_ENV}, timeout=600)
    return dest


def pin_head(dest: str) -> str:
    """The commit this benchmark measures, fixed on first use (in a sidecar file) and checked out every time.
    Without it a re-run would start from the 'benchmark: policy' commit the previous run left behind."""
    side = dest.rstrip("/") + ".pinned-head"
    if os.path.exists(side):
        sha = open(side).read().strip()
    else:
        sha = git(dest, "rev-parse", "refs/remotes/origin/HEAD").stdout.strip()
        open(side, "w").write(sha)
    git(dest, "checkout", "-q", "-f", sha)
    git(dest, "clean", "-fdxq")
    return sha


def repo_facts(dest: str) -> dict[str, Any]:
    head = pin_head(dest)
    date = git(dest, "log", "-1", "--format=%cI").stdout.strip()
    files = git(dest, "ls-files").stdout.splitlines()
    py = [f for f in files if f.endswith(".py")]
    loc = 0
    for f in py:
        try:
            with open(os.path.join(dest, f), "rb") as fh:
                loc += fh.read().count(b"\n")
        except OSError:
            pass
    return {"head": head, "head_date": date, "tracked_files": len(files), "python_files": len(py), "python_loc": loc}


def _fresh(dest: str, rev: str) -> None:
    git(dest, "checkout", "-q", "-f", rev)
    git(dest, "clean", "-fdxq")


def _init_and_commit_policy(dest: str, cache: str) -> bool:
    r = cf(["init", "--path", dest], dest, cache)
    if r["rc"] != 0:
        return False
    git(dest, "add", "-f", ".codefence/policy.yaml")
    git(dest, "-c", "user.email=b@b", "-c", "user.name=b", "commit", "-qm", "benchmark: policy", check=False)
    return True


def stage_cache(dest: str, cachedir: str) -> dict[str, Any]:
    """Cold / warm / incremental scan of a repository at its HEAD."""
    pin_head(dest)
    shutil.rmtree(cachedir, ignore_errors=True)
    if not _init_and_commit_policy(dest, cachedir):
        return {"error": "init failed"}
    shutil.rmtree(cachedir, ignore_errors=True)       # `cf init` profiles the project and warms the cache: start the cold run truly cold
    pyfiles = [f for f in git(dest, "ls-files", "*.py").stdout.splitlines()]
    target = next((f for f in pyfiles if "/" in f and not f.startswith(("tests", "docs", "docs_src"))), pyfiles[0])
    with open(os.path.join(dest, target), "a", encoding="utf-8") as fh:
        fh.write("\n# benchmark touch\n")
    args = ["scan", "--json", "--no-llm", "--no-tests", "--no-baseline", "--path", dest]
    runs = {}
    for name in ("cold", "warm"):
        r = cf(args, dest, cachedir)
        perf = json.loads(r["out"])["findings"]["performance"]
        runs[name] = {"seconds": round(r["seconds"], 2), "rss_mb": round((r["rss_kb"] or 0) / 1024, 1), **{k: perf[k] for k in ("graph_files", "graph_cache_hits", "graph_cache_misses")}}
    # incremental: change a second file's CONTENT, keep everything else
    other = next(f for f in pyfiles if f != target and "/" in f and not f.startswith(("tests", "docs", "docs_src")))
    with open(os.path.join(dest, other), "a", encoding="utf-8") as fh:
        fh.write("\n# benchmark touch 2\n")
    r = cf(args, dest, cachedir)
    perf = json.loads(r["out"])["findings"]["performance"]
    runs["incremental_one_file_changed"] = {"seconds": round(r["seconds"], 2), **{k: perf[k] for k in ("graph_files", "graph_cache_hits", "graph_cache_misses")}}
    c, w = runs["cold"], runs["warm"]
    runs["warm_hit_rate_pct"] = round(100 * w["graph_cache_hits"] / max(1, w["graph_files"]), 1)
    runs["speedup_cold_to_warm"] = round(c["seconds"] / max(0.01, w["seconds"]), 2)
    return runs


def sample_commits(dest: str, n: int, seed: int = 7) -> list[dict[str, Any]]:
    """Real, non-merge commits that change 1-8 Python files with a modest diff, spread across the history."""
    out = git(dest, "log", "--no-merges", "-n", "400", "--format=%H%x00%s", pin_head(dest)).stdout.splitlines()
    cands = []
    for line in out:
        sha, _, subject = line.partition("\0")
        if git(dest, "rev-parse", "-q", "--verify", f"{sha}^", check=False).returncode != 0:
            continue
        stat = git(dest, "diff", "--numstat", f"{sha}^", sha).stdout.splitlines()
        py = [s.split("\t")[2] for s in stat if s.split("\t")[2].endswith(".py")]
        added = sum(int(s.split("\t")[0]) for s in stat if s.split("\t")[0].isdigit())
        if 1 <= len(py) <= 8 and added <= 400 and len(subject) > 8:
            cands.append({"sha": sha, "subject": subject, "py_files": py, "added": added})
    random.Random(seed).shuffle(cands)
    return cands[:n]


_NOISE = re.compile(r"\(#\d+\)|#\d+|\[[^\]]*\]|^\w+(\([^)]*\))?!?:\s*")


def task_from_subject(subject: str) -> str:
    return _NOISE.sub(" ", subject).strip()


def stage_commits(dest: str, cachedir: str, commits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    results = []
    for c in commits:
        sha, parent = c["sha"], f"{c['sha']}^"
        rec: dict[str, Any] = {"sha": sha[:10], "subject": c["subject"], "py_files": c["py_files"], "added": c["added"]}
        try:
            _fresh(dest, parent)
            shutil.rmtree(cachedir, ignore_errors=True)
            if not _init_and_commit_policy(dest, cachedir):
                rec["error"] = "init failed"
                results.append(rec)
                continue
            # planner accuracy, from the PARENT tree (what the agent would have seen)
            task = task_from_subject(c["subject"])
            ctx = cf(["context", task, "--json", "--max-files", "8", "--path", dest], dest, cachedir)
            if ctx["rc"] == 0:
                pack = json.loads(ctx["out"])
                picked = [i["path"] for i in pack["items"]]
                truth = set(c["py_files"])
                hit = truth & set(picked)
                rec["planner"] = {"task": task, "selected": picked, "hit": sorted(hit), "recall": round(len(hit) / len(truth), 3),
                                  "precision": round(len(hit) / len(picked), 3) if picked else None, "empty": not picked,
                                  "reduction_pct": pack["metrics"]["reduction_pct"], "repo_files": pack["metrics"]["repo_files"]}
            # apply the commit as an uncommitted change and scan it
            patch = git(dest, "diff", parent, sha, text=False).stdout
            ap = subprocess.run(["git", "-C", dest, "apply", "--whitespace=nowarn"], input=patch, capture_output=True, env={**os.environ, **GIT_ENV})
            if ap.returncode != 0:
                rec["error"] = "patch did not apply: " + ap.stderr.decode("utf-8", "replace")[:120]
                results.append(rec)
                continue
            r = cf(["scan", "--json", "--no-llm", "--no-tests", "--no-baseline", "--path", dest], dest, cachedir)
            if r["rc"] not in (0, 1, 2):
                rec["error"] = f"scan exit {r['rc']}: {r['err'][-200:]}"
            else:
                body = json.loads(r["out"])
                rec.update(decision=body["decision"], seconds=round(r["seconds"], 2),
                           findings=[{"rule": f["rule_id"], "file": f.get("file"), "message": f["message"][:230]} for f in body["findings"]["rule_findings"]],
                           graph_files=body["findings"]["performance"]["graph_files"])
        except Exception as exc:  # noqa: BLE001 - recorded, never silently dropped
            rec["error"] = f"{type(exc).__name__}: {exc}"
        results.append(rec)
    return results


def summarise(per_repo: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, data in per_repo.items():
        commits = data.get("commits", [])
        ok = [c for c in commits if "decision" in c]
        rules: dict[str, int] = {}
        for c in ok:
            for f in c["findings"]:
                rules[f["rule"]] = rules.get(f["rule"], 0) + 1
        pl = [c["planner"] for c in commits if "planner" in c]
        nonempty = [p for p in pl if not p["empty"]]
        n_py = data.get("facts", {}).get("python_files", 0)
        k = 8
        baseline = [min(1.0, k / max(1, n_py))] * len(pl) if n_py else []
        out[name] = {
            "facts": data.get("facts"), "cache": data.get("cache"),
            "commits_scanned": len(ok), "commit_errors": [c.get("error") for c in commits if "error" in c],
            "decisions": {d: sum(1 for c in ok if c["decision"] == d) for d in ("APPROVE", "REVISE", "REJECT")},
            "commits_with_any_finding": sum(1 for c in ok if c["findings"]),
            "findings_by_rule": rules,
            "scan_seconds_median": round(statistics.median([c["seconds"] for c in ok]), 2) if ok else None,
            "planner": {"n": len(pl), "no_selection": len(pl) - len(nonempty),
                        "hit_any_rate": round(sum(1 for p in pl if p["hit"]) / len(pl), 3) if pl else None,
                        "mean_recall": round(statistics.mean(p["recall"] for p in pl), 3) if pl else None,
                        "mean_precision_when_selected": round(statistics.mean(p["precision"] for p in nonempty), 3) if nonempty else None,
                        "random_baseline_expected_recall": round(statistics.mean(baseline), 4) if baseline else None,
                        "mean_reduction_pct": round(statistics.mean(p["reduction_pct"] for p in pl), 1) if pl else None},
        }
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos", default=",".join(DEFAULT_REPOS))
    ap.add_argument("--commits", type=int, default=12)
    ap.add_argument("--depth", type=int, default=400)
    ap.add_argument("--workdir", default="/tmp/cf-real-repos")
    ap.add_argument("--stage", default="all", choices=["clone", "cache", "commits", "all"])
    ap.add_argument("--out", default="benchmarks/results/real_repos.json")
    a = ap.parse_args()
    os.makedirs(a.workdir, exist_ok=True)
    results: dict[str, Any] = json.load(open(a.out)) if os.path.exists(a.out) else {}
    for name in [r for r in a.repos.split(",") if r]:
        data = results.setdefault(name, {})
        dest = clone(name, a.workdir, a.depth)
        data["facts"] = repo_facts(dest)
        cachedir = os.path.join(a.workdir, "cache-" + name.replace("/", "__"))
        if a.stage in ("cache", "all"):
            print(f"[{name}] cache stage ...", flush=True)
            data["cache"] = stage_cache(dest, cachedir)
            print("   ", json.dumps(data["cache"]), flush=True)
        if a.stage in ("commits", "all"):
            print(f"[{name}] {a.commits} real commits ...", flush=True)
            data["commits"] = stage_commits(dest, cachedir, sample_commits(dest, a.commits))
        os.makedirs(os.path.dirname(a.out), exist_ok=True)
        json.dump(results, open(a.out, "w"), indent=2)
    summary = summarise(results)
    json.dump({**results, "_summary": summary}, open(a.out, "w"), indent=2)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
