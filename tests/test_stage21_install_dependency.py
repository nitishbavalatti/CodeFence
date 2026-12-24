import subprocess
import sys

import pytest

from codefence.agent_adapter import AgentOperation, GenericCLIAdapter, OperationType
from codefence.confidentiality import ConfidentialityBoundary
from codefence.sandbox import Decision, PermissionEngine


def test_install_dependency_no_checker_defaults_to_review():
    """With no dependency_checker wired up, every package looks undeclared."""
    adapter = GenericCLIAdapter(PermissionEngine(), ConfidentialityBoundary([]))
    op = adapter.normalize({"type": "install_dependency", "target": "somepackage"})
    result = adapter.evaluate(op)
    assert result.decision.decision == Decision.REVIEW


def test_install_dependency_already_declared_is_allowed():
    adapter = GenericCLIAdapter(
        PermissionEngine(), ConfidentialityBoundary([]),
        dependency_checker=lambda pkg: pkg == "requests",
    )
    op = AgentOperation(op_type=OperationType.INSTALL_DEPENDENCY, target="requests")
    result = adapter.evaluate(op)
    assert result.decision.decision == Decision.ALLOW
    assert "already a declared dependency" in result.decision.reason


def test_install_dependency_undeclared_requires_review():
    adapter = GenericCLIAdapter(
        PermissionEngine(), ConfidentialityBoundary([]),
        dependency_checker=lambda pkg: pkg == "requests",
    )
    op = AgentOperation(op_type=OperationType.INSTALL_DEPENDENCY, target="some-new-package")
    result = adapter.evaluate(op)
    assert result.decision.decision == Decision.REVIEW
    assert "new/undeclared dependency" in result.decision.reason


def test_install_dependency_approval_not_required_by_policy_allows_undeclared():
    adapter = GenericCLIAdapter(
        PermissionEngine(), ConfidentialityBoundary([]),
        dependency_checker=lambda pkg: False,
        require_dependency_approval=False,
    )
    op = AgentOperation(op_type=OperationType.INSTALL_DEPENDENCY, target="anything")
    result = adapter.evaluate(op)
    assert result.decision.decision == Decision.ALLOW


def test_install_dependency_is_evaluated_differently_from_run_command():
    """Regression: INSTALL_DEPENDENCY used to be silently aliased to
    RUN_COMMAND's generic command-pattern matcher. A package name like
    'requests' isn't a shell command and shouldn't be matched against
    command allow/deny patterns at all -- it must go through the
    dependency-specific check."""
    adapter = GenericCLIAdapter(
        PermissionEngine(), ConfidentialityBoundary([]),
        dependency_checker=lambda pkg: False,
    )
    install_op = AgentOperation(op_type=OperationType.INSTALL_DEPENDENCY, target="requests")
    command_op = AgentOperation(op_type=OperationType.RUN_COMMAND, target="requests")

    install_result = adapter.evaluate(install_op)
    command_result = adapter.evaluate(command_op)

    # Same target string, different operation type -> different reasoning path.
    assert "dependency" in install_result.decision.reason
    assert "dependency" not in command_result.decision.reason


def test_normalize_recognizes_install_dependency_type():
    adapter = GenericCLIAdapter(PermissionEngine(), ConfidentialityBoundary([]))
    op = adapter.normalize({"type": "install_dependency", "target": "flask"})
    assert op.op_type == OperationType.INSTALL_DEPENDENCY


# --- CLI-level: `check-install` ---

def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


@pytest.fixture()
def repo(tmp_path):
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "a@a.com")
    _git(tmp_path, "config", "user.name", "A")
    (tmp_path / "requirements.txt").write_text("flask==3.1.3\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "init")
    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "init", "--path", str(tmp_path)],
        check=True, capture_output=True, text=True,
    )
    return tmp_path


def test_cli_check_install_allows_already_declared_package(repo):
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-install", "flask", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert "ALLOW" in result.stdout


def test_cli_check_install_reviews_undeclared_package(repo):
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-install", "some-brand-new-package", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert result.returncode == 2
    assert "REVIEW" in result.stdout


def test_cli_check_install_respects_policy_disabling_approval(repo):
    (repo / ".codefence" / "policy.yaml").write_text("dependencies:\n  require_approval: false\n")
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-install", "some-brand-new-package", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert "ALLOW" in result.stdout


def test_cli_check_install_logs_to_audit_trail(repo):
    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-install", "some-brand-new-package", "--path", str(repo)],
        capture_output=True, text=True,
    )
    status = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "status", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert "INSTALL_DEPENDENCY" in status.stdout


def test_check_install_agrees_with_scan_time_dependency_detection(repo):
    """The pre-action check-install and the post-hoc scan-time Minimal
    Change Engine must agree on what's 'already declared', since they now
    share the exact same has_dependency_declared lookup."""
    import textwrap

    (repo / "app").mkdir()
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "new_feature.py").write_text(
        textwrap.dedent("import some_brand_new_package\n")
    )
    from codefence.config import CodeFenceConfig
    from codefence.git_integration import get_diff
    from codefence.change_engine import run_minimal_change_engine

    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    scan_report = run_minimal_change_engine(str(repo), diff, cfg)
    scan_flagged = any(d.package == "some_brand_new_package" for d in scan_report.new_dependencies)

    check_result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-install", "some_brand_new_package", "--path", str(repo)],
        capture_output=True, text=True,
    )

    assert scan_flagged is True
    assert "REVIEW" in check_result.stdout  # pre-action check agrees: undeclared, needs approval
