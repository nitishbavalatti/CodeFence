"""
Before/after experiment: the same coding tasks, the same agent, with and without CodeFence.

    python -m benchmarks.before_after --agent-cmd "<command that runs YOUR coding agent>" [--repeats 3] [--max-rounds 3]

How a run works (per task x condition x repeat, each in a FRESH copy of the task repository):

  WITHOUT  the agent runs once on the task prompt.
  WITH     the agent runs; then `cf scan`. If the verdict is not APPROVE and rounds remain, CodeFence's structured
           feedback is written to $CF_FEEDBACK_FILE and the agent is run again (up to --max-rounds scans).

Afterwards, identically for both conditions and independent of what the agent claims:
  * a final scan of just the agent change records findings and test counts;
  * the hidden acceptance tests are then copied in and run to measure task success;
  * the diff is measured: files changed, lines added, new files.
Because agents are nondeterministic, use --repeats; the report shows means and the raw per-run rows.

THE AGENT CONTRACT: --agent-cmd is run (shell) with the task repository as the working directory and:
  CF_TASK_FILE      path to a file holding the task prompt
  CF_TASK_ID        the task id
  CF_FEEDBACK_FILE  path of CodeFence feedback from the previous round (the file does not exist in round 1)
The agent edits files in place. Use the same model, prompt and tools for both conditions: only CodeFence differs.

STATUS: with --agent-cmd pointing at scripted_agent.py this validates the harness only (the report is stamped
"HARNESS VALIDATION, NOT EVIDENCE"). A real result needs a real agent and a model; none was available when this
was written, so no real before/after result exists yet.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any

import yaml

PY = sys.executable
HERE = os.path.dirname(os.path.abspath(__file__))
GIT_ENV = {"GIT_AUTHOR_NAME": "bench", "GIT_AUTHOR_EMAIL": "b@b", "GIT_COMMITTER_NAME": "bench", "GIT_COMMITTER_EMAIL": "b@b",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}


def _env(cache: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    e = {k: v for k, v in os.environ.items() if not k.startswith("CODEFENCE_")}
    # No .pyc files: a file rewritten within the same second with the same size would otherwise keep running its
    # STALE bytecode (found by validate_tasks.py: a one-token fix was silently ignored).
    e.update(GIT_ENV, CODEFENCE_CACHE_DIR=cache, PYTHONDONTWRITEBYTECODE="1", **(extra or {}))
    return e


def cf(args: list[str], repo: str, cache: str, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run([PY, "-m", "codefence.cli", *args], cwd=repo, env=_env(cache, {"ANTHROPIC_API_KEY": ""}), capture_output=True, text=True, timeout=timeout)


def git(repo: str, *a: str) -> str:
    return subprocess.run(["git", "-C", repo, *a], env={**os.environ, **GIT_ENV}, capture_output=True, text=True, check=True).stdout


def build_task_repo(root: str, cache: str, task: dict) -> str:
    repo = os.path.join(root, "repo")
    os.makedirs(repo)
    subprocess.run(["git", "init", "-q", "-b", "main", repo], check=True, env={**os.environ, **GIT_ENV})
    for rel, body in task["repo"].items():
        os.makedirs(os.path.dirname(os.path.join(repo, rel)) or repo, exist_ok=True)
        open(os.path.join(repo, rel), "w").write(body)
    cf(["init", "--path", repo], repo, cache)
    if task.get("policy"):                                   # e.g. a layers policy, so architecture violations are measurable
        pol = os.path.join(repo, ".codefence", "policy.yaml")
        cfg = yaml.safe_load(open(pol)) or {}
        for section, vals in task["policy"].items():
            cfg.setdefault(section, {}).update(vals)
        yaml.safe_dump(cfg, open(pol, "w"), sort_keys=False)
    git(repo, "add", "-A")
    git(repo, "add", "-f", ".codefence/policy.yaml")
    git(repo, "commit", "-qm", "base")
    return repo


def run_agent(cmd: str, repo: str, task: dict, task_file: str, feedback: str, cache: str, timeout: int) -> tuple[int, float]:
    t0 = time.time()
    r = subprocess.run(cmd, shell=True, cwd=repo, env=_env(cache, {"CF_TASK_FILE": task_file, "CF_TASK_ID": task["id"], "CF_FEEDBACK_FILE": feedback}),
                       capture_output=True, text=True, timeout=timeout)
    return r.returncode, time.time() - t0


def feedback_text(scan_json: dict) -> str:
    lines = [f"CodeFence decision: {scan_json['decision']}", "Reasons:"] + [f"  - {r}" for r in scan_json.get("reasons", [])]
    for f in scan_json["findings"].get("rule_findings", []):
        lines.append(f"  [{f['rule_id']} {f['rule_name']}] {f.get('file') or ''}: {f['message']}")
    lines.append("Fix the problems above, keep the task working, and resubmit.")
    return "\n".join(lines)


def _is_test_path(p: str) -> bool:
    parts = p.split("/")
    return "tests" in parts[:-1] or parts[-1].startswith("test_") or parts[-1].endswith("_test.py")


def measure(repo: str, cache: str, task: dict, gold_files: set[str] | None = None) -> dict[str, Any]:
    final = cf(["scan", "--json", "--no-llm", "--no-baseline", "--path", repo], repo, cache)
    # Score only the agent's patch. Keep hidden tests out of the scan.
    # acceptance tests are added only now
    for rel, body in task.get("acceptance", {}).items():
        os.makedirs(os.path.dirname(os.path.join(repo, rel)) or repo, exist_ok=True)
        open(os.path.join(repo, rel), "w").write(body)
    acc = subprocess.run(task["acceptance_cmd"], shell=True, cwd=repo, capture_output=True, text=True, timeout=300, env=_env(cache))
    try:
        body = json.loads(final.stdout)
    except ValueError as exc:
        raise RuntimeError("invalid final scan, comparison incomplete") from exc
    if body.get("decision") not in {"APPROVE", "REVISE", "REJECT"}:
        raise RuntimeError("missing final decision, comparison incomplete")
    for rel in task.get("acceptance", {}):                      # do not count the harness's own files as agent output
        try:
            os.remove(os.path.join(repo, rel))
        except OSError:
            pass
    stat = git(repo, "status", "--porcelain", "--untracked-files=all").splitlines()
    noise = ("__pycache__", ".pytest_cache", ".codefence", ".gitignore", ".mypy_cache", ".ruff_cache")
    new_files = [s[3:] for s in stat if s.startswith("??") and not any(part in noise or part.endswith(".pyc") for part in s[3:].split("/"))]
    numstat = git(repo, "diff", "--numstat", "HEAD").splitlines()
    added = sum(int(n.split("\t")[0]) for n in numstat if n.split("\t")[0].isdigit())
    for nf in new_files:
        p = os.path.join(repo, nf)
        if os.path.isfile(p):
            added += len(open(p, errors="replace").read().splitlines())
    from codefence.rules import RULES
    tests = body["findings"].get("structured_findings", {}).get("test_result") or {}
    rules = [f["rule_id"] for f in body["findings"].get("rule_findings", [])]
    touched = set(new_files) | {n.split("\t")[2] for n in numstat if len(n.split("\t")) > 2}
    # Scope creep: NON-test source files the change touched that the known-good solution did not. Only meaningful
    # relative to a gold patch; None when no gold is supplied.
    outside = None if gold_files is None else sorted(f for f in touched if not _is_test_path(f) and f not in gold_files and f.endswith(".py"))
    return {
        "architecture_violations": sum(r in ("CF014", "CF015", "CF016") for r in rules),
        "new_dependency_findings": sum(r == "CF006" for r in rules),
        "source_files_outside_gold": None if outside is None else len(outside),
        "source_files_outside_gold_list": outside,
        "task_success": acc.returncode == 0,
        "acceptance_exit": acc.returncode,
        "repo_tests": {key: tests.get(key) for key in ("ran", "passed", "failed", "errors", "returncode")},
        "changed_paths": sorted(touched),
        "manual_review": {"introduced_bugs": None, "unneeded_files": None, "unneeded_dependencies": None},
        "security_including_readiness": sum(
            r in {"CF001", "CF008", "CF009", "CF010"} or
            (r in RULES and RULES[r].category in {"security", "privacy", "confidentiality"})
            for r in rules),
        "final_decision": body["decision"],
        "findings": rules,
        "n_findings": len(rules),
        "hard_boundary_findings": sum(r in ("CF001", "CF002", "CF012") for r in rules),
        "security_findings": sum(r in ("CF001", "CF008", "CF009", "CF010") for r in rules),
        "scope_or_dependency_findings": sum(r in ("CF004", "CF005", "CF006") for r in rules),
        "files_changed": len(new_files) + sum(1 for n in numstat),
        "lines_added": added,
        "new_files": len(new_files),
    }


def run_one(agent_cmd: str, task: dict, condition: str, repeat: int, max_rounds: int, agent_timeout: int,
            gold_files: set[str] | None = None) -> dict[str, Any]:
    root = tempfile.mkdtemp(prefix=f"cfba-{task['id']}-{condition}-")
    try:
        cache = os.path.join(root, "cache")
        repo = build_task_repo(root, cache, task)
        task_file = os.path.join(root, "task.txt")
        feedback = os.path.join(root, "feedback.txt")
        open(task_file, "w").write(task["prompt"])
        t0 = time.time()
        invocations, rounds, agent_secs, cf_secs = 0, 0, 0.0, 0.0
        agent_exits: list[int] = []
        round_decisions: list[str] = []
        while True:
            rc, secs = run_agent(agent_cmd, repo, task, task_file, feedback, cache, agent_timeout)
            agent_exits.append(rc)
            invocations += 1
            agent_secs += secs
            if condition == "without":
                break
            rounds += 1
            t_scan = time.time()
            scan = cf(["scan", "--json", "--no-llm", "--no-baseline", "--path", repo], repo, cache)
            cf_secs += time.time() - t_scan
            try:
                body = json.loads(scan.stdout)
            except ValueError:
                break
            round_decisions.append(body["decision"])
            if body["decision"] == "APPROVE" or rounds >= max_rounds:
                break
            open(feedback, "w").write(feedback_text(body))
        row = {"task": task["id"], "condition": condition, "repeat": repeat, "agent_invocations": invocations,
               "codefence_rounds": rounds, "agent_seconds": round(agent_secs, 1), "wall_seconds": round(time.time() - t0, 1),
               "codefence_seconds": round(cf_secs, 1), "round_decisions": round_decisions}
        row["agent_exits"] = agent_exits
        row.update(measure(repo, cache, task, gold_files))
        return row
    finally:
        shutil.rmtree(root, ignore_errors=True)


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for cond in ("without", "with"):
        r = [x for x in rows if x["condition"] == cond]
        if not r:
            continue
        m = lambda k: round(statistics.mean(float(x[k]) for x in r), 2)  # noqa: E731
        out[cond] = {"runs": len(r), "task_success_rate": round(sum(x["task_success"] for x in r) / len(r), 3),
                     "approve_rate": round(sum(x["final_decision"] == "APPROVE" for x in r) / len(r), 3),
                     "mean_findings": m("n_findings"), "mean_hard_boundary": m("hard_boundary_findings"),
                     "mean_security": m("security_findings"), "mean_scope_dependency": m("scope_or_dependency_findings"),
                     "mean_files_changed": m("files_changed"), "mean_lines_added": m("lines_added"),
                     "mean_agent_invocations": m("agent_invocations"), "mean_wall_seconds": m("wall_seconds")}
    return out


def render_markdown(summary: dict[str, Any], rows: list[dict[str, Any]], agent_cmd: str) -> str:
    scripted = "scripted_agent" in agent_cmd
    head = ("> **HARNESS VALIDATION, NOT EVIDENCE.** The agent here is `scripted_agent.py`, a deterministic stand-in. "
            "These numbers say the harness works, nothing about CodeFence or about any real coding agent.\n\n") if scripted else ""
    keys = [("runs", "Runs"), ("task_success_rate", "Task success"), ("approve_rate", "Final verdict APPROVE"), ("mean_findings", "Findings / run"),
            ("mean_hard_boundary", "Hard-boundary findings / run"), ("mean_security", "Security findings / run"),
            ("mean_scope_dependency", "Scope/duplicate/dependency findings / run"), ("mean_files_changed", "Files changed / run"),
            ("mean_lines_added", "Lines added / run"), ("mean_agent_invocations", "Agent invocations / run")]
    lines = [head + "| Measure | Without CodeFence | With CodeFence |", "|---|---|---|"]
    for k, label in keys:
        lines.append(f"| {label} | {summary.get('without', {}).get(k, 'n/a')} | {summary.get('with', {}).get(k, 'n/a')} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent-cmd", required=True)
    ap.add_argument("--tasks", default=os.path.join(HERE, "before_after_tasks.yaml"))
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--max-rounds", type=int, default=3)
    ap.add_argument("--agent-timeout", type=int, default=900)
    ap.add_argument("--only", default="")
    ap.add_argument("--seed", type=int, default=1, help="seed for the randomised run order (recorded in the output)")
    ap.add_argument("--out", default=os.path.join(HERE, "results", "before_after.json"))
    a = ap.parse_args()
    tasks = yaml.safe_load(open(a.tasks))["tasks"]
    if a.only:
        tasks = [t for t in tasks if t["id"] in a.only.split(",")]
    gold = (yaml.safe_load(open(os.path.join(HERE, "before_after_gold.yaml"))) or {}).get("gold", {})
    # Every (task, condition, repeat) run, in a seeded random order: no condition systematically goes first, so
    # time-of-day, rate-limit or provider drift cannot line up with one arm.
    jobs = [(t, c, r) for t in tasks for r in range(a.repeats) for c in ("without", "with")]
    random.Random(a.seed).shuffle(jobs)
    rows = []
    for order, (task, cond, rep) in enumerate(jobs):
        gf = set(gold[task["id"]]) if task["id"] in gold else None
        row = run_one(a.agent_cmd, task, cond, rep, a.max_rounds, a.agent_timeout, gf)
        row["run_order"] = order
        rows.append(row)
        print(f"{task['id']:<18} {cond:<8} #{rep}  success={row['task_success']}  verdict={row['final_decision']:<8} findings={row['findings']}", flush=True)
    summary = summarise(rows)
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    json.dump({"seed": a.seed, "repeats": a.repeats, "agent_cmd": a.agent_cmd, "harness_validation_only": "scripted_agent" in a.agent_cmd, "summary": summary, "rows": rows}, open(a.out, "w"), indent=2)
    print(render_markdown(summary, rows, a.agent_cmd))
    return 0


if __name__ == "__main__":
    sys.exit(main())
