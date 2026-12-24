"""
Fail-safe behaviour (spec §9, roadmap item 9): a check that did not finish, crashed or
produced garbage is NEVER reported as a clean pass.

Also covers two false-positive fixes found while auditing the repository: project-local and
relative imports were reported as brand-new third-party dependencies.
"""

import json
import os
import stat
import sys
import time

import pytest
import yaml

from codefence.procutil import run_bounded
from codefence.security_engine import run_bandit
from codefence.test_engine import TestRunReport

from .harness import Harness


def _fake_tool(dirpath, name, script):
    p = dirpath / name
    p.write_text("#!/bin/sh\n" + script)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return p


def _path_with(fakebin):
    return {"PATH": f"{fakebin}{os.pathsep}{os.environ['PATH']}"}


def set_policy(h: Harness, repo, updates: dict):
    pol = repo / ".codefence" / "policy.yaml"
    data = yaml.safe_load(pol.read_text()) or {}
    for k, v in updates.items():
        data.setdefault(k, {})
        data[k].update(v)
    pol.write_text(yaml.safe_dump(data, sort_keys=False))
    h.commit_all(repo, "policy")


# ------------------------------------------------------------------ run_bounded

def test_run_bounded_reports_timeout_not_exit_code(tmp_path):
    r = run_bounded([sys.executable, "-c", "import time; time.sleep(30)"], cwd=str(tmp_path), timeout=1)
    assert r.timed_out and r.returncode is None


def test_run_bounded_kills_grandchildren(tmp_path):
    marker = tmp_path / "still-alive"
    child = f"import time; time.sleep(3); open({str(marker)!r}, 'w').write('x')"
    parent = f"import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', {child!r}]); time.sleep(30)"
    r = run_bounded([sys.executable, "-c", parent], cwd=str(tmp_path), timeout=1)
    assert r.timed_out
    time.sleep(4)                       # longer than the grandchild's delay
    assert not marker.exists(), "the grandchild survived the timeout"


def test_run_bounded_normal_exit(tmp_path):
    r = run_bounded([sys.executable, "-c", "print('hi')"], cwd=str(tmp_path), timeout=10)
    assert (r.returncode, r.stdout.strip(), r.timed_out) == (0, "hi", False)


# ------------------------------------------------------------------ bandit never fails open

@pytest.fixture()
def pyfile(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    return tmp_path


def test_bandit_crash_is_a_problem_not_a_clean_result(pyfile, tmp_path_factory, monkeypatch):
    fake = tmp_path_factory.mktemp("bin")
    _fake_tool(fake, "bandit", "echo 'Traceback: boom' >&2\nexit 2\n")
    monkeypatch.setenv("PATH", f"{fake}{os.pathsep}{os.environ['PATH']}")
    findings, available, problem = run_bandit(str(pyfile), ["a.py"])
    assert findings == [] and problem and "crashed" in problem and "boom" in problem


def test_bandit_garbage_output_is_a_problem(pyfile, tmp_path_factory, monkeypatch):
    fake = tmp_path_factory.mktemp("bin")
    _fake_tool(fake, "bandit", "echo 'this is not json'\nexit 0\n")
    monkeypatch.setenv("PATH", f"{fake}{os.pathsep}{os.environ['PATH']}")
    _f, _a, problem = run_bandit(str(pyfile), ["a.py"])
    assert problem and "not valid JSON" in problem


def test_bandit_json_of_the_wrong_shape_is_a_problem(pyfile, tmp_path_factory, monkeypatch):
    fake = tmp_path_factory.mktemp("bin")
    _fake_tool(fake, "bandit", "echo '[1,2,3]'\nexit 0\n")
    monkeypatch.setenv("PATH", f"{fake}{os.pathsep}{os.environ['PATH']}")
    _f, _a, problem = run_bandit(str(pyfile), ["a.py"])
    assert problem


def test_bandit_timeout_is_a_problem(pyfile, tmp_path_factory, monkeypatch):
    fake = tmp_path_factory.mktemp("bin")
    _fake_tool(fake, "bandit", "sleep 30\n")
    monkeypatch.setenv("PATH", f"{fake}{os.pathsep}{os.environ['PATH']}")
    t0 = time.time()
    _f, _a, problem = run_bandit(str(pyfile), ["a.py"], timeout=1)
    assert problem and "time budget" in problem
    assert time.time() - t0 < 10


def test_real_bandit_findings_still_reported_and_exit_1_is_not_a_crash(tmp_path):
    (tmp_path / "bad.py").write_text("import subprocess\nsubprocess.call('ls', shell=True)\n")
    findings, available, problem = run_bandit(str(tmp_path), ["bad.py"])
    assert problem is None and available
    assert any(f.test_id in {"B602", "B404", "B603"} for f in findings)


def test_clean_file_is_clean_with_real_bandit(pyfile):
    assert run_bandit(str(pyfile), ["a.py"]) == ([], True, None)


def test_crashing_bandit_blocks_approval_end_to_end(h, repo):
    fake = repo.parent / "fakebin"
    fake.mkdir()
    _fake_tool(fake, "bandit", "exit 3\n")
    (repo / "app" / "feature.py").write_text("def feature():\n    return 1\n")
    p = h.cf("scan", "--json", "--path", str(repo), env=_path_with(fake))
    data = p.json()
    assert data["decision"] != "APPROVE"
    assert any(f["rule_id"] == "CF013" and "bandit" in f["message"] for f in data["findings"]["rule_findings"])


# ------------------------------------------------------------------ tests that do not finish

def test_inconclusive_report_semantics():
    assert TestRunReport(ran=True, returncode=-1, timed_out=True).inconclusive_reason
    assert not TestRunReport(ran=True, returncode=-1, timed_out=True).all_passed
    assert TestRunReport(ran=True, returncode=4).inconclusive_reason            # usage error, nothing reported
    assert TestRunReport(ran=True, returncode=3).inconclusive_reason            # internal error
    assert TestRunReport(ran=True, returncode=0, passed=3).inconclusive_reason is None
    assert TestRunReport(ran=True, returncode=0, passed=3).all_passed
    assert TestRunReport(ran=True, returncode=5).inconclusive_reason is None    # no tests collected is fine
    # a real failure keeps its own meaning (REJECT path), it is not "inconclusive"
    assert TestRunReport(ran=True, returncode=1, failed=2).inconclusive_reason is None


def test_hanging_test_suite_is_not_approved(h, repo):
    (repo / "tests").mkdir()
    (repo / "tests" / "test_slow.py").write_text("import time\ndef test_slow():\n    time.sleep(60)\n")
    set_policy(h, repo, {"timeouts": {"tests_seconds": 2}})
    (repo / "app" / "feature.py").write_text("def feature():\n    return 1\n")
    t0 = time.time()
    p = h.cf("scan", "--json", "--path", str(repo))
    assert time.time() - t0 < 60
    data = p.json()
    assert data["decision"] == "REVISE"
    f = [x for x in data["findings"]["rule_findings"] if x["rule_id"] == "CF017"]
    assert f and "time budget" in f[0]["message"]
    assert data["findings"]["structured_findings"]["test_result"]["timed_out"] is True


def test_cf017_cannot_be_ignored(h, repo):
    (repo / "tests").mkdir()
    (repo / "tests" / "test_slow.py").write_text("import time\ndef test_slow():\n    time.sleep(60)\n")
    set_policy(h, repo, {"timeouts": {"tests_seconds": 2}})
    (repo / "app" / "feature.py").write_text("def feature():\n    return 1\n")
    data = h.cf("scan", "--json", "--ignore", "CF017", "--path", str(repo)).json()
    assert data["decision"] == "REVISE"
    assert any(f["rule_id"] == "CF017" for f in data["findings"]["rule_findings"])
    assert any("CF017" in r and "hard boundary" in r for r in data["reasons"])


# ------------------------------------------------------------------ false positives fixed

def test_relative_and_project_local_imports_are_not_new_dependencies(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {
        "mypkg/__init__.py": "", "mypkg/helpers.py": "def f():\n    return 1\n", "README.md": "x\n",
    })
    (repo / "mypkg" / "new.py").write_text(
        "from .helpers import f\nfrom . import helpers\nfrom mypkg.helpers import f as g\nimport mypkg\n")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_new.py").write_text("def test_x():\n    assert True\n")
    data = h.cf("scan", "--json", "--path", str(repo)).json()
    deps = [f for f in data["findings"]["rule_findings"] if f["rule_id"] == "CF006"]
    assert deps == [], deps


def test_genuine_third_party_import_is_still_flagged(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {"mypkg/__init__.py": "", "README.md": "x\n"})
    (repo / "mypkg" / "new.py").write_text("import left_pad_ng\nfrom .sibling import q\n")
    data = h.cf("scan", "--json", "--path", str(repo)).json()
    deps = [f["message"] for f in data["findings"]["rule_findings"] if f["rule_id"] == "CF006"]
    assert len(deps) == 1 and "left_pad_ng" in deps[0]


def test_src_layout_package_is_local(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {"src/acme/__init__.py": "", "src/acme/core.py": "X = 1\n", "README.md": "x\n"})
    (repo / "src" / "acme" / "more.py").write_text("from acme.core import X\n")
    data = h.cf("scan", "--json", "--path", str(repo)).json()
    assert not [f for f in data["findings"]["rule_findings"] if f["rule_id"] == "CF006"]


def test_documented_limit_a_secret_in_a_gitignored_file_is_not_seen_by_scan(h, tmp_path):
    """LIMIT, not a feature (docs/SECURITY_ASSESSMENT.md): `cf scan` judges what git reports as changed, so a file the repo
    ignores is outside its view. Pinned so that a change in this behaviour has to be noticed and documented."""
    import json

    repo = h.make_repo(tmp_path / "r", {"a.py": "x = 1\n", ".gitignore": "ignored_dir/\n"})
    (repo / "ignored_dir").mkdir()
    (repo / "ignored_dir" / "s.py").write_text("KEY = 'AKIAIOSFODNN7EXAMPLE'\n")
    (repo / "ok.py").write_text("y = 2\n")
    p = h.cf("scan", "--json", "--no-tests", "--no-llm", "--no-baseline", "--path", str(repo))
    body = json.loads(p.stdout)
    assert body["decision"] == "APPROVE" and "CF001" not in [f["rule_id"] for f in body["findings"]["rule_findings"]]
    (repo / "visible.py").write_text("KEY = 'AKIAIOSFODNN7EXAMPLE'\n")       # the same secret in a tracked-path file IS caught
    body = json.loads(h.cf("scan", "--json", "--no-tests", "--no-llm", "--no-baseline", "--path", str(repo)).stdout)
    assert body["decision"] == "REJECT"
