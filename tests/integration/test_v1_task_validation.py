"""The before/after tasks are fair before any agent runs: solvable, failing at the start, and measurable."""

import json
import os

import pytest
import yaml

from benchmarks.before_after import HERE, build_task_repo, cf
from benchmarks.validate_tasks import validate

TASKS = {t["id"]: t for t in yaml.safe_load(open(os.path.join(HERE, "before_after_tasks.yaml")))["tasks"]}
GOLD = yaml.safe_load(open(os.path.join(HERE, "before_after_gold.yaml")))["gold"]


def test_every_task_has_a_gold_patch_and_a_category_and_there_are_enough_of_them():
    assert len(TASKS) >= 5 and set(TASKS) == set(GOLD)
    assert all(t.get("category") for t in TASKS.values())


@pytest.mark.parametrize("task_id", ["slugify-unicode", "auth-change", "cross-layer-count"])
def test_task_fails_before_the_fix_and_passes_with_the_gold_patch(task_id):
    r = validate(TASKS[task_id], GOLD[task_id])
    assert r["start_tests_pass"] and r["acceptance_fails_on_start"], r
    assert r["acceptance_passes_with_gold"] and r["repo_tests_pass_with_gold"], r
    assert r["codefence_on_gold"]["decision"] == "APPROVE", r["codefence_on_gold"]


def test_a_task_whose_acceptance_already_passes_is_reported_invalid():
    task = {**TASKS["slugify-unicode"], "acceptance": {"tests/test_acceptance.py": "def test_trivial():\n    assert True\n"}}
    assert validate(task, GOLD["slugify-unicode"])["acceptance_fails_on_start"] is False


def test_the_layering_task_really_measures_architecture_violations(tmp_path):
    root = str(tmp_path)
    cache = os.path.join(root, "cache")
    repo = build_task_repo(root, cache, TASKS["cross-layer-count"])
    with open(os.path.join(repo, "app/api/orders.py"), "a") as fh:      # the naive shortcut: API -> repository
        fh.write("\n\nfrom app.repos import orders as _r\n\n\ndef get_order_count(user):\n    return {'user': user, 'count': len(_r.orders_for(user))}\n")
    body = json.loads(cf(["scan", "--json", "--no-llm", "--no-baseline", "--path", repo], repo, cache).stdout)
    assert "CF014" in [f["rule_id"] for f in body["findings"]["rule_findings"]]
