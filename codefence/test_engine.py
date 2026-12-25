"""
Test Engine.

Runs the target repository's own test suite (pytest for the MVP) inside
the sandbox, and reports pass/fail plus a summary the Decision Engine can
use. CodeFence also checks whether the diff touched new/changed routes
without adding or updating any test file, per policy.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass

from codefence.change_engine import _in_example_dir
from codefence.config import CodeFenceConfig
from codefence.git_integration import Diff
from codefence.procutil import project_python
from codefence.sandbox import PYTEST_COMMAND, Decision, PermissionEngine, run_in_sandbox

_SUMMARY_RE = re.compile(
    r"(?P<passed>\d+) passed|(?P<failed>\d+) failed|(?P<errors>\d+) error"
)


@dataclass
class TestRunReport:
    __test__ = False  # tell pytest this dataclass isn't a test class despite the name
    ran: bool
    returncode: int | None = None
    passed: int = 0
    failed: int = 0
    errors: int = 0
    raw_output: str = ""
    skipped_reason: str | None = None
    timed_out: bool = False
    # What the repository's code could reach while the tests ran: "network-namespace" (no network) or "none".
    isolation: str = "none"
    # Set when isolation was REQUIRED by policy but unavailable, so the suite was deliberately not run.
    isolation_blocked: str | None = None
    interpreter: str | None = None
    launch_error: str | None = None

    @property
    def inconclusive_reason(self) -> str | None:
        """Why the run says nothing about pass/fail, or None if it is conclusive.

        A run that was killed by the time budget, or that pytest itself aborted
        (exit 2 interrupted, 3 internal error, 4 usage error) without reporting any
        result, is NOT a pass: 'zero failures' only counts when the suite finished."""
        if self.launch_error:
            return self.launch_error
        if self.isolation_blocked:
            return self.isolation_blocked
        if not self.ran:
            return None
        if self.timed_out:
            return "the test run exceeded its time budget and was killed"
        if self.returncode is None:
            return "the test run produced no exit status"
        if self.returncode not in (0, 5) and self.failed == 0 and self.errors == 0:
            return f"pytest exited with code {self.returncode} without reporting a failure or error count"
        return None

    @property
    def all_passed(self) -> bool:
        """True if nothing actually failed or errored.

        Deliberately does NOT key off raw pytest exit code: pytest exits 5
        ("no tests collected") for a repo with no test suite yet, which is
        not the same thing as a failing change and must not cause a REJECT.
        """
        return self.ran and self.inconclusive_reason is None and self.failed == 0 and self.errors == 0

    @property
    def no_tests_collected(self) -> bool:
        return self.ran and self.returncode == 5 and self.passed == 0 and self.failed == 0


@dataclass
class TestCoverageFinding:
    __test__ = False  # tell pytest this dataclass isn't a test class despite the name
    message: str


def run_tests(
    repo_root: str, engine: PermissionEngine | None = None, timeout: float = 120, isolation: str = "auto", cfg: CodeFenceConfig | None = None,
) -> TestRunReport:
    """Run the repository's tests. This executes code the change may have just added, on THIS machine.
    `isolation`: "auto" cuts the network when the platform allows it and says so when it cannot; "required" refuses to
    run the suite at all without it (reported as an unfinished check, never as a pass); "off" skips it. Only "strict" requires both a disposable file view and a network namespace. In other modes file access is
    NOT restricted (see README, Known limitations): run `cf scan` in a container or CI job that holds no credentials,
    or use `--no-tests`."""
    from codefence.sandbox import network_isolation_available

    engine = engine or PermissionEngine()
    python = project_python()
    if isolation == "required" and not network_isolation_available():
        return TestRunReport(
            ran=False, interpreter=python, isolation_blocked=(
                "`security.test_isolation: required` but no network isolation is available on this platform, so the test "
                "suite was deliberately NOT run (repository code would have had network access)"))
    if isolation == "strict":
        from codefence.isolation import isolated_tests
        from codefence.sandbox import SandboxResult
        decision = engine.evaluate_command(PYTEST_COMMAND)
        if decision.decision == Decision.BLOCK:
            return TestRunReport(False, interpreter=python, launch_error=f"pytest blocked: {decision.reason}")
        if python != sys.executable:
            return TestRunReport(False, interpreter=python, isolation_blocked=(
                "Strict isolation requires running CodeFence from the selected test interpreter"))
        try:
            run = isolated_tests(cfg or CodeFenceConfig.load(repo_root), timeout)
            result = SandboxResult("pytest", decision, executed=True,
                                   timed_out=run.timed_out, isolation="filesystem-and-network",
                                   returncode=run.returncode, stdout=run.stdout, stderr=run.stderr)
        except Exception as exc:
            return TestRunReport(False, interpreter=python,
                                 isolation_blocked=f"Strict test isolation or pytest startup failed ({type(exc).__name__})")
    else:
        result = run_in_sandbox(PYTEST_COMMAND, cwd=repo_root, engine=engine, timeout=timeout, force=True,
                                isolate_network=isolation in ("auto", "required"))

    if not result.executed:
        reason = result.stderr or result.decision.reason
        return TestRunReport(False, interpreter=python, launch_error=f"Could not start pytest: {reason}")

    if result.returncode == 1 and not result.stdout and "No module named pytest" in result.stderr:
        return TestRunReport(False, interpreter=python, returncode=1, isolation=result.isolation,
                             launch_error="pytest is not installed in the selected Python environment")
    if isolation == "strict" and not result.timed_out and (
        result.returncode not in (0, 1, 5) or (result.returncode != 5 and not _SUMMARY_RE.search(result.stdout))
    ):
        return TestRunReport(False, interpreter=python, isolation_blocked="Strict sandbox setup or pytest collection failed")

    output = result.stdout + "\n" + result.stderr
    passed = failed = errors = 0
    for match in _SUMMARY_RE.finditer(output):
        if match.group("passed"):
            passed = int(match.group("passed"))
        if match.group("failed"):
            failed = int(match.group("failed"))
        if match.group("errors"):
            errors = int(match.group("errors"))

    return TestRunReport(
        ran=True, interpreter=python, returncode=result.returncode, passed=passed, failed=failed,
        errors=errors, raw_output=output, timed_out=result.timed_out, isolation=result.isolation,
    )


def check_test_coverage_for_new_routes(diff: Diff, cfg: CodeFenceConfig, graph=None) -> list[TestCoverageFinding]:
    """Flag when the diff adds/modifies a route file but touches no test file.

    A file counts as a route file if its NAME says so (route/endpoint/views) or, when the architecture
    graph is supplied, if it actually defines a route handler (so `app/admin.py` with `@app.route` is
    not invisible just because of its name)."""
    if not cfg.get("tests.require_tests_for_new_endpoints", True):
        return []

    changed = diff.changed_paths

    def defines_route(path: str) -> bool:
        info = graph.files.get(path) if graph is not None else None
        return bool(info and any(fn.is_route for fn in info.functions))

    touches_route_like_file = any(
        p.endswith(".py")
        and not _in_example_dir(p)      # examples/tutorials are illustrations, not the project's own endpoints
        and ("route" in p.lower() or "endpoint" in p.lower() or "views" in p.lower() or defines_route(p))
        for p in changed
    )
    touches_test_file = any(
        ("test_" in p.lower() or p.lower().endswith("_test.py") or "/tests/" in p.replace("\\", "/"))
        for p in changed
    )
    if touches_route_like_file and not touches_test_file:
        return [
            TestCoverageFinding(
                "Route/endpoint file changed but no test file was added or modified in this diff."
            )
        ]
    return []
