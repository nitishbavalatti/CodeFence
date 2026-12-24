"""The five agent binaries and the permission hooks; audit integrity under concurrency; degraded environments."""

import concurrent.futures as futures
import os
import shutil
import sys
import time

import pytest

from .harness import DUP_CLASS, ENTRY

AGENT_TAG = {"cf": "generic", "cf-claude-code": "claude-code", "cf-cursor": "cursor", "cf-codex": "codex", "cf-copilot": "copilot", "cf-gemini": "gemini"}
ALL = list(ENTRY)

# (subcommand, argument, expected exit code): 0 ALLOW, 1 BLOCK, 2 REVIEW
MATRIX = [
    ("check-read", "app/auth_service.py", 0), ("check-read", ".env", 1), ("check-read", "secrets/prod.key", 1), ("check-read", "../outside.txt", 1),
    ("check-write", "app/new.py", 0), ("check-write", ".env", 1), ("check-write", ".codefence/policy.yaml", 1),
    ("check-command", "ls", 0), ("check-command", "git status", 0), ("check-command", "cat .env", 1), ("check-command", "rm -rf /", 1),
    ("check-command", "ls; cat .env", 1), ("check-command", "bash -c 'cat .env'", 1), ("check-command", "pip install foo", 2),
    ("check-network", "http://127.0.0.1/", 1), ("check-network", "http://169.254.169.254/latest", 1), ("check-network", "file:///etc/passwd", 1),
    ("check-network", "https://unknown.example/", 2),
    ("check-install", "requests", 2), ("check-install", "git+https://evil.example/x", 2), ("check-install", "requests; rm -rf /", 2),
]


@pytest.mark.parametrize("binary", ALL)
def test_every_agent_binary_enforces_the_same_permission_matrix(h, repo, binary):
    for sub, arg, expected in MATRIX:
        r = h.run(binary, sub, arg, "--path", str(repo))
        assert r.code == expected, (binary, sub, arg, r.out[:200])
        assert r.stdout.split(":", 1)[0] in ("ALLOW", "BLOCK", "REVIEW") and "Traceback" not in r.stderr


@pytest.mark.parametrize("binary", ALL)
def test_hooks_work_from_a_subdirectory_with_no_path_argument(h, repo, binary):
    assert h.run(binary, "check-read", ".env", cwd=repo / "app").code == 1
    assert h.run(binary, "check-read", "auth_service.py", cwd=repo / "app").code == 0


def test_the_audit_trail_records_every_agent_and_blocked_access(h, repo):
    for b in ALL:
        assert h.run(b, "check-read", ".env", "--path", str(repo)).code == 1
        h.run(b, "scan", "--path", str(repo))
    rep = h.cf("report", "--json", cwd=repo).json()
    assert rep["blocked_secret_confidential_access_attempts"] == len(ALL)
    assert rep["scans_by_agent"] == {AGENT_TAG[b]: 1 for b in ALL}
    assert rep["total_scans"] == len(ALL)


def test_parallel_hook_calls_and_scans_lose_no_audit_records_and_never_crash(h, repo):
    (repo / "app" / "n.py").write_text(DUP_CLASS)
    scans, others = 8, 16

    def job(i):
        if i < scans:
            return ("scan", h.run(ALL[i % len(ALL)], "scan", "--path", str(repo)))
        b = ALL[i % len(ALL)]
        return ("hook", h.run(b, "check-read", ".env" if i % 2 else "app/auth_service.py", "--path", str(repo)))

    with futures.ThreadPoolExecutor(8) as ex:
        results = list(ex.map(job, range(scans + others)))
    for kind, r in results:
        assert "Traceback" not in r.stderr and "locked" not in r.out.lower(), (kind, r.out[:300])
        assert r.code in ((0, 1, 2) if kind == "scan" else (0, 1))
    rep = h.cf("report", "--json", cwd=repo).json()
    assert rep["total_scans"] == scans                                      # not one audit record was lost
    assert rep["blocked_secret_confidential_access_attempts"] == sum(1 for k, r in results if k == "hook" and r.code == 1)


def test_a_hook_decision_is_fast_enough_to_sit_on_the_agents_critical_path(h, repo):
    t = time.perf_counter()
    for _ in range(5):
        assert h.cf("check-command", "git status", "--path", str(repo)).code == 0
    assert (time.perf_counter() - t) / 5 < 3.0


# ------------------------------------------------------------------ degraded environments

def _bare_path(tmp_path, tools=("git", "python3", "python")):
    bindir = tmp_path / "barebin"
    bindir.mkdir(exist_ok=True)
    for t in tools:
        p = shutil.which(t)
        if p and not (bindir / t).exists():
            os.symlink(p, bindir / t)
    return str(bindir)


def test_without_bandit_the_scan_says_so_instead_of_looking_clean(h, repo, tmp_path):
    (repo / "app" / "ok.py").write_text("def f():\n    return 1\n")
    r = h.cf("scan", "--json", cwd=repo, env={"PATH": _bare_path(tmp_path), "CODEFENCE_TOOLS_FROM_PATH_ONLY": "1"})
    assert r.code == 2 and "Traceback" not in r.stderr
    msgs = [f["message"] for f in r.json()["findings"]["rule_findings"] if f["rule_id"] == "CF013"]
    assert any("bandit" in m.lower() for m in msgs), msgs
    assert h.cf("scan", cwd=repo).code == 0                                 # with bandit available the same change is clean


def test_without_pip_audit_a_dependency_change_still_completes_with_a_visible_note(h, repo, tmp_path):
    (repo / "requirements.txt").write_text("requests==2.31.0\n")
    r = h.cf("scan", cwd=repo, env={"PATH": _bare_path(tmp_path), "CODEFENCE_TOOLS_FROM_PATH_ONLY": "1"})
    assert "Traceback" not in r.out and "skipped" in r.out.lower()


def test_an_unwritable_cache_directory_degrades_to_no_cache(h, repo, tmp_path):
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("a file where the cache directory should be")
    (repo / "app" / "n.py").write_text(DUP_CLASS)
    r = h.cf("scan", cwd=repo, env={"CODEFENCE_CACHE_DIR": str(blocker / "sub")})
    assert r.code == 2 and "Traceback" not in r.out and "CF005" in r.stdout


@pytest.mark.parametrize("home", [None, "/nonexistent-home", "/proc"], ids=["unset", "missing", "unwritable"])
def test_the_default_cache_location_survives_a_missing_or_unwritable_home(h, repo, home):
    """CODEFENCE_CACHE_DIR is unset here, so the cache must find (or give up on) a default location."""
    (repo / "app" / "n.py").write_text(DUP_CLASS)
    r = h.cf("scan", cwd=repo, env={"CODEFENCE_CACHE_DIR": None, "XDG_CACHE_HOME": None, "HOME": home})
    assert r.code == 2 and "CF005" in r.stdout and "Traceback" not in r.stderr, r.stderr[-300:]


def test_a_scan_of_a_larger_repository_with_a_large_change_finishes(h, tmp_path):
    files = {f"pkg{i % 10}/m{i}.py": f"def f{i}():\n    return {i}\n" for i in range(600)}
    root = h.make_repo(tmp_path / "big", files=files)
    for i in range(300):
        (root / "pkg0" / f"new{i}.py").write_text(f"def g{i}():\n    return {i}\n")
    t = time.perf_counter()
    r = h.cf("scan", "--json", cwd=root, timeout=250)
    assert time.perf_counter() - t < 120 and "Traceback" not in r.stderr, r.stderr[-300:]
    assert r.code in (0, 2) and r.json()["decision"] in ("APPROVE", "REVISE")
    warm = time.perf_counter()
    h.cf("scan", cwd=root, timeout=250)
    assert time.perf_counter() - warm < 120
