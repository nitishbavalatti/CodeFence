import subprocess
import textwrap

import pytest

from codefence.complexity_engine import analyze_complexity, _function_complexity
from codefence.config import CodeFenceConfig
from codefence.decision_engine import make_decision
from codefence.change_engine import MinimalChangeReport
from codefence.git_integration import get_diff
from codefence.pipeline import run_validation
from codefence.security_engine import SecurityReport
from codefence.test_engine import TestRunReport


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content))


@pytest.fixture()
def repo(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "a@a.com")
    _git(tmp_path, "config", "user.name", "A")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "init")
    return tmp_path


def test_simple_function_has_low_complexity(repo):
    _write(
        repo / "app" / "simple.py",
        """
        def add(a, b):
            return a + b
        """,
    )
    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    findings = analyze_complexity(str(repo), diff, threshold=10)
    assert findings == []


def test_deeply_branching_function_is_flagged(repo):
    branch_lines = "\n".join(f"    if x == {i}:\n        return {i}" for i in range(15))
    source = f"def tangled(x):\n{branch_lines}\n    return -1\n"
    path = repo / "app" / "tangled.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source)  # written directly -- no textwrap.dedent here, since the
    # branch_lines block already has its own absolute indentation and running it
    # through dedent (as _write() does) would recompute the common prefix across
    # differently-indented interpolated content and corrupt it (confirmed by hand:
    # dedent's common-prefix scan is line-based across the WHOLE final string, not
    # scoped to the template's own literal lines, so a multi-line variable spliced
    # into an indented f-string can desynchronize the two independently-indented
    # blocks). See ARCHITECTURE_NOTES.md for the full trace of this one.

    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    findings = analyze_complexity(str(repo), diff, threshold=10)
    assert len(findings) == 1
    assert findings[0].function == "tangled"
    assert findings[0].complexity > 10


def test_only_scans_changed_files_not_whole_repo(repo):
    _write(repo / "app" / "already_tangled.py", "\n".join(f"if True: pass" for _ in range(1)))
    branches = "\n".join(f"    if x == {i}:\n        return {i}" for i in range(20))
    _write(repo / "app" / "preexisting_complex.py", f"def old_tangled(x):\n{branches}\n    return -1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "preexisting complexity, not part of any new diff")

    # No new changes at all -> the diff is empty -> nothing should be flagged,
    # even though preexisting_complex.py is very complex.
    cfg = CodeFenceConfig.load(str(repo))
    diff = get_diff(str(repo), base_ref="HEAD")
    findings = analyze_complexity(str(repo), diff, threshold=10)
    assert findings == []


def test_boolean_operators_add_branches():
    import ast
    tree = ast.parse("def f(a,b,c):\n    if a and b and c:\n        return 1\n    return 0\n")
    fn = tree.body[0]
    # base(1) + if(1) + boolop with 3 operands (+2 extra branches) = 4
    assert _function_complexity(fn) == 4


def test_decision_engine_revises_on_complexity_finding():
    from codefence.complexity_engine import ComplexityFinding

    security = SecurityReport()
    changes = MinimalChangeReport()
    tests = TestRunReport(ran=True, returncode=0, passed=1, failed=0, errors=0)
    findings = [ComplexityFinding(file="app/x.py", function="tangled", lineno=1, complexity=15, threshold=10)]
    decision = make_decision(security, changes, tests, [], [], complexity_findings=findings)
    assert decision.verdict == "REVISE"
    assert decision.risk.complexity > 0
    assert any("complexity" in r.lower() for r in decision.reasons)


def test_risk_score_to_dict_includes_complexity_key():
    from codefence.decision_engine import RiskScore

    risk = RiskScore(complexity=3)
    d = risk.to_dict()
    assert d["complexity"] == 3
    assert d["total"] == 3


def test_pipeline_end_to_end_flags_complex_new_function(repo):
    branches = "\n".join(f"    if x == {i}:\n        return {i}" for i in range(15))
    _write(repo / "app" / "tangled.py", f"def tangled(x):\n{branches}\n    return -1\n")
    _write(repo / "tests" / "test_tangled.py", "def test_tangled():\n    assert True\n")
    cfg = CodeFenceConfig.load(str(repo))
    result = run_validation(cfg, base_ref="HEAD", run_llm_review=False)
    assert result.decision == "REVISE"
    assert any("complexity" in r.lower() for r in result.reasons)
    assert result.findings["risk_score"]["complexity"] > 0


def test_complexity_check_can_be_disabled_via_policy(repo):
    codefence_dir = repo / ".codefence"
    codefence_dir.mkdir()
    (codefence_dir / "policy.yaml").write_text("architecture:\n  check_complexity: false\n")
    branches = "\n".join(f"    if x == {i}:\n        return {i}" for i in range(15))
    _write(repo / "app" / "tangled.py", f"def tangled(x):\n{branches}\n    return -1\n")
    _write(repo / "tests" / "test_tangled.py", "def test_tangled():\n    assert True\n")
    cfg = CodeFenceConfig.load(str(repo))
    result = run_validation(cfg, base_ref="HEAD", run_llm_review=False)
    assert result.findings["risk_score"]["complexity"] == 0
