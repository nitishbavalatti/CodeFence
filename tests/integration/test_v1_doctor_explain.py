"""`cf doctor` and `cf --explain`."""

from codefence.exitcodes import JSON_SCHEMA_VERSION
import os
import sqlite3
import subprocess
import venv
from pathlib import Path

import pytest
import yaml

from codefence.rules import all_rules

from .test_v1_failsafe import set_policy


def checks(proc):
    return {c["id"]: c for c in proc.json()["checks"]}


def test_project_venv_with_spaces(h, repo, tmp_path):
    root = tmp_path / "project venv with spaces"
    venv.EnvBuilder(with_pip=False).create(root)
    python = root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    env = {"VIRTUAL_ENV": str(root), "PYTHONPATH": None}
    (repo / "test_runtime.py").write_text(
        "import sys\nfrom pathlib import Path\n\ndef test_runtime():\n"
        "    Path('ran.txt').write_text(sys.executable, encoding='utf-8')\n")

    # The new environment lacks pytest, even though CodeFence's own Python has it.
    doctor = h.cf("doctor", "--json", cwd=repo, env=env)
    check = checks(doctor)["pytest"]
    assert doctor.code == 3 and check["status"] == "fail" and str(python) in check["detail"]
    scan = h.cf("scan", "--json", "--no-llm", cwd=repo, env=env)
    findings = scan.json()["findings"]
    result = findings["structured_findings"]["test_result"]
    assert scan.code == 2 and result["interpreter"] == str(python) and not result["ran"]
    assert "pytest is not installed" in result["inconclusive_reason"]
    assert any(f["rule_id"] == "CF017" for f in findings["rule_findings"])

    # Reuse the test runner's installed packages offline, keeping the new interpreter.
    site = subprocess.check_output([python, "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"], text=True)
    (Path(site.strip()) / "test-deps.pth").write_text(str(Path(pytest.__file__).parents[1]) + "\n")
    check = checks(h.cf("doctor", "--json", cwd=repo, env=env))["pytest"]
    assert check["status"] == "ok" and str(python) in check["detail"]
    scan = h.cf("scan", "--no-llm", cwd=repo, env=env)
    assert scan.code == 0 and f"Test interpreter: {python}" in scan.stdout, scan.out
    assert (repo / "ran.txt").read_text(encoding="utf-8") == str(python)


def test_a_healthy_repository_passes(h, repo):
    p = h.cf("doctor", "--json", "--path", str(repo))
    body = p.json()
    assert p.code == 0 and body["ok"] is True and body["schema_version"] == JSON_SCHEMA_VERSION
    c = checks(p)
    assert c["policy"]["status"] == "ok" and c["bandit"]["status"] == "ok" and c["pytest"]["status"] == "ok"
    assert not [x for x in body["checks"] if x["status"] == "fail"]


def test_text_output_is_readable_and_summarises(h, repo):
    p = h.cf("doctor", "--path", str(repo))
    assert p.code == 0 and "✓ policy is valid and committed" in p.stdout and "0 problem(s)" in p.stdout


def test_uninitialised_repository_fails_with_the_fix(h, tmp_path):
    bare = tmp_path / "plain"
    bare.mkdir()
    h.git(bare, "init", "-q")
    p = h.cf("doctor", "--json", "--path", str(bare))
    assert p.code == 3 and checks(p)["init"]["status"] == "fail" and "cf init" in checks(p)["init"]["fix"]


def test_not_a_git_repository_fails(h, tmp_path):
    d = tmp_path / "nogit"
    d.mkdir()
    p = h.cf("doctor", "--json", "--path", str(d), env={"GIT_CEILING_DIRECTORIES": str(tmp_path)})
    assert p.code == 3 and checks(p)["repo"]["status"] == "fail"


def test_invalid_policy_is_a_failure_that_names_the_key(h, repo):
    pol = repo / ".codefence" / "policy.yaml"
    data = yaml.safe_load(pol.read_text())
    data["ci"]["fail_on"] = "sometimes"
    pol.write_text(yaml.safe_dump(data))
    h.commit_all(repo, "bad")
    p = h.cf("doctor", "--json", "--path", str(repo))
    assert p.code == 3 and "ci.fail_on" in checks(p)["policy"]["detail"]


def test_unknown_policy_key_and_uncommitted_policy_are_warnings(h, repo):
    pol = repo / ".codefence" / "policy.yaml"
    data = yaml.safe_load(pol.read_text())
    data["security"]["fail_on_severty"] = "high"
    pol.write_text(yaml.safe_dump(data))
    h.commit_all(repo, "typo")
    p = h.cf("doctor", "--json", "--path", str(repo))
    assert p.code == 0 and checks(p)["policy-key"]["status"] == "warn"

    data["security"]["fail_on_severity"] = "high"
    pol.write_text(yaml.safe_dump(data))                                   # uncommitted edit
    p = h.cf("doctor", "--json", "--path", str(repo))
    assert checks(p)["policy-pending"]["status"] == "warn"


def test_missing_bandit_is_a_failure_that_explains_the_consequence(h, repo, tmp_path):
    bindir = tmp_path / "minimal-bin"
    bindir.mkdir()
    for tool in ("git", "python3"):
        (bindir / tool).symlink_to(__import__("shutil").which(tool))
    p = h.cf("doctor", "--json", "--path", str(repo), env={"PATH": str(bindir), "CODEFENCE_TOOLS_FROM_PATH_ONLY": "1"})
    c = checks(p)
    assert p.code == 3 and c["bandit"]["status"] == "fail" and "CF013" in c["bandit"]["detail"]
    assert c["pip-audit"]["status"] == "warn"                              # network-bound scanner: warn, not fail


def test_newer_audit_schema_is_a_failure(h, repo):
    h.cf("scan", "--no-tests", "--no-llm", "--path", str(repo))
    conn = sqlite3.connect(repo / ".codefence" / "audit.sqlite3")
    conn.execute("PRAGMA user_version = 99")
    conn.commit()
    conn.close()
    p = h.cf("doctor", "--json", "--path", str(repo))
    assert p.code == 3 and checks(p)["audit"]["status"] == "fail" and "newer" in checks(p)["audit"]["title"]


def test_unreachable_postgres_is_a_failure_and_the_password_never_appears(h, repo):
    set_policy(h, repo, {"audit": {"backend": "postgres", "postgres_dsn": "postgresql://cf:hunter2-PASSWORD@127.0.0.1:1/db"}})
    p = h.cf("doctor", "--path", str(repo))
    assert p.code == 3 and "hunter2-PASSWORD" not in p.out


def test_api_key_is_reported_as_set_and_never_printed(h, repo):
    p = h.cf("doctor", "--path", str(repo), env={"ANTHROPIC_API_KEY": "sk-ant-api03-SUPERSECRETVALUE"})
    assert "API key set" in p.stdout and "SUPERSECRETVALUE" not in p.out
    assert "API key not set" in h.cf("doctor", "--path", str(repo), env={"ANTHROPIC_API_KEY": None}).stdout


def test_hook_and_ci_template_state_is_reported(h, repo):
    assert checks(h.cf("doctor", "--json", "--path", str(repo)))["hook"]["status"] == "info"
    h.cf("install-hook", "--path", str(repo))
    assert checks(h.cf("doctor", "--json", "--path", str(repo)))["hook"]["status"] == "ok"
    h.cf("init", "--with-ci", "--path", str(repo))
    assert checks(h.cf("doctor", "--json", "--path", str(repo)))["ci"]["status"] == "warn"      # install spec still empty


def test_unignored_audit_log_is_flagged(h, repo):
    (repo / ".gitignore").write_text("")
    p = h.cf("doctor", "--json", "--path", str(repo))
    assert checks(p)["gitignore"]["status"] == "warn"


# ------------------------------------------------------------------ --explain

@pytest.mark.parametrize("rule", [r.id for r in all_rules()])
def test_every_rule_can_be_explained_with_the_right_next_step(h, rule):
    p = h.cf("--explain", rule)
    scan_help = h.cf("scan", "--explain", rule)
    assert scan_help.code == 0 and scan_help.stdout == p.stdout
    spec = next(r for r in all_rules() if r.id == rule)
    assert p.code == 0 and rule in p.stdout and spec.remediation.split(".")[0][:30] in p.stdout
    if spec.suppressible:
        assert f"cf ignore {rule}" in p.stdout
        assert ("cf baseline create" in p.stdout) == spec.baselinable
    else:
        assert "HARD BOUNDARY" in p.stdout and "cf ignore" not in p.stdout


def test_explain_is_case_insensitive_and_unknown_is_an_input_error(h):
    assert h.cf("--explain", "cf005").code == 0
    bad = h.cf("--explain", "CF999")
    assert bad.code == 3 and "Unknown rule" in bad.stderr


def test_rules_subcommand_matches_explain(h):
    assert h.cf("rules", "CF005").stdout == h.cf("--explain", "CF005").stdout


def test_scanners_installed_beside_cf_are_found_without_the_venv_on_path(h, repo, tmp_path):
    """pipx / `uv tool` / a bare `/venv/bin/cf` / a git hook run cf WITHOUT its environment's bin on PATH. bandit and
    pip-audit are CodeFence's own dependencies in that environment, so they must still be found; before, every such
    install reported bandit missing, CF013 on every scan, and could never APPROVE."""
    bindir = tmp_path / "minimal-bin"
    bindir.mkdir()
    for tool in ("git", "python3"):
        (bindir / tool).symlink_to(__import__("shutil").which(tool))
    p = h.cf("doctor", "--json", "--path", str(repo), env={"PATH": str(bindir)})
    c = checks(p)
    assert c["bandit"]["status"] == "ok", p.out
    assert c["pip-audit"]["status"] == "ok", p.out


def test_a_vulnerable_change_is_rejected_not_merely_unscanned_when_the_venv_is_not_on_path(h, repo, tmp_path):
    bindir = tmp_path / "minimal-bin"
    bindir.mkdir()
    for tool in ("git", "python3"):
        (bindir / tool).symlink_to(__import__("shutil").which(tool))
    (repo / "app" / "runner.py").write_text("import subprocess\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n")
    p = h.cf("scan", "--no-tests", "--no-llm", "--path", str(repo), env={"PATH": str(bindir)})
    assert "CF013" not in p.out and "CF008" in p.out, p.out
    q = h.cf("scan", "--no-tests", "--no-llm", "--path", str(repo), env={"PATH": str(bindir), "CODEFENCE_TOOLS_FROM_PATH_ONLY": "1"})
    assert "CF013" in q.out and q.code != 0, q.out       # genuinely absent: still fails closed
