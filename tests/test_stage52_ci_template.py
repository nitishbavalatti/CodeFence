"""
The GitHub Actions workflow that `cf init --with-ci` writes.

Found by the re-audits: it ran `pip install codefence` (the name is NOT on PyPI, so it failed
-- and would run someone else's code if anyone registered it); pasted `${{ github.base_ref }}`
straight into a shell command (script injection); had no `permissions:` block; pinned actions
to mutable tags; and uploaded no SARIF. These tests check the properties statically AND run
the install-guard script for real, with a stub `python`.
"""

import os
import re
import stat
import subprocess
import textwrap

import pytest
import yaml
from click.testing import CliRunner

from codefence.cli import main

TEMPLATE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "codefence", "data", "github_workflow.yml")


@pytest.fixture(scope="module")
def doc():
    with open(TEMPLATE, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


@pytest.fixture(scope="module")
def raw():
    with open(TEMPLATE, encoding="utf-8") as fh:
        return fh.read()


def _job(doc):
    return doc["jobs"]["codefence-scan"]


def _steps(doc):
    return [step for job in doc["jobs"].values() for step in job["steps"]]


def _step(doc, needle):
    return next(s for s in _steps(doc) if needle in (s.get("name", "") + s.get("uses", "") + s.get("run", "")))


def test_it_is_valid_yaml_with_the_required_shape(doc):
    triggers = doc.get("on") or doc.get(True)                  # PyYAML reads the key `on` as boolean True
    assert "pull_request" in triggers and "pull_request_target" not in triggers
    for s in _steps(doc):
        assert ("uses" in s) ^ ("run" in s), s


def test_it_never_installs_the_unowned_pypi_name(raw, doc):
    # Judged in COMMAND position inside step scripts: comments and error messages legitimately say
    # "not `pip install codefence`".
    for s in _steps(doc):
        assert not re.search(r"(?m)^\s*(python\s+-m\s+)?pip\s+install\s+[\"']?codefence\b", s.get("run", "")), s["run"]
    assert "python -m pip install \"$spec\"" in _step(doc, "Install CodeFence")["run"]
    assert not any(re.search(r"(?m)^\s*cf\s+init\b", st.get("run", "")) for st in _steps(doc))   # CI must not (re)generate policy
    assert "CODEFENCE_INSTALL_SPEC" in _job(doc)["env"]


def test_least_privilege_permissions_are_declared(doc):
    assert doc["permissions"] == {"contents": "read"}
    assert set(doc["jobs"]) == {"codefence-scan", "codefence-publish"}
    assert "permissions" not in _job(doc)
    publisher = doc["jobs"]["codefence-publish"]
    assert publisher["permissions"] == {"contents": "read", "actions": "read", "security-events": "write"}
    assert [s["uses"].split("@")[0] for s in publisher["steps"]] == [
        "actions/download-artifact", "github/codeql-action/upload-sarif"]
    assert all("run" not in s for s in publisher["steps"])
    for forbidden in ("GH_TOKEN", "GITHUB_TOKEN", "github.token", "secrets.", "pull-requests"):
        assert forbidden not in str(doc)


def test_every_action_is_pinned_to_a_full_commit_sha(doc):
    uses = [s["uses"] for s in _steps(doc) if "uses" in s]
    assert uses and all(re.fullmatch(r"[\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40}", u) for u in uses), uses


def test_no_github_expression_is_interpolated_into_a_shell_script(doc):
    for s in _steps(doc):
        assert "${{" not in s.get("run", ""), s["run"]          # untrusted values go through `env:` only


def test_untrusted_context_reaches_the_shell_only_via_quoted_env_vars(doc):
    env = _job(doc)["env"]
    assert env["BASE_REF"] == "${{ github.base_ref }}" and "PR_NUMBER" not in env
    run = _step(doc, "cf ci")["run"]
    assert '"origin/${BASE_REF}"' in run and "--pr" not in run and "--sarif" in run
    assert "--no-tests" in run and "--no-llm" in run
    assert '"$RUNNER_TEMP/codefence.sarif"' in run


def test_checkout_gets_full_history_and_does_not_persist_the_token(doc):
    co = next(s for s in _steps(doc) if s.get("uses", "").startswith("actions/checkout"))
    assert co["with"]["fetch-depth"] == 0 and co["with"]["persist-credentials"] is False


def test_the_job_is_bounded_and_deduplicated(doc):
    assert all(job["timeout-minutes"] <= 30 for job in doc["jobs"].values())
    assert doc["concurrency"]["cancel-in-progress"] is True


def test_sarif_is_uploaded_even_when_the_scan_fails_but_cannot_mask_its_result(doc):
    up = next(s for s in _steps(doc) if "codeql-action/upload-sarif" in s.get("uses", ""))
    publish = doc["jobs"]["codefence-publish"]
    assert publish["needs"] == "codefence-scan"
    assert "always()" in publish["if"] and "needs.codefence-scan.outputs.report != ''" in publish["if"]
    transfer = _step(doc, "actions/upload-artifact")
    assert "always()" in transfer["if"] and "steps.scan.outcome == 'failure'" in transfer["if"]
    assert _job(doc)["steps"].index(transfer) > _job(doc)["steps"].index(_step(doc, "cf ci"))
    assert transfer["with"]["path"] == "${{ runner.temp }}/codefence.sarif"
    assert transfer["with"]["if-no-files-found"] == "error"
    assert _job(doc)["outputs"]["report"] == "${{ steps.transfer.outputs.artifact-id }}"
    download = publish["steps"][0]["with"]
    assert download["name"] == transfer["with"]["name"]
    assert up["continue-on-error"] is True and up["with"]["sarif_file"] == download["path"] + "/codefence.sarif"
    assert "continue-on-error" not in _step(doc, "cf ci")        # the verdict is the job's result


def test_template_scan_skips_pr_tests_and_preserves_rejection(doc, tmp_path):
    import json
    import sys
    repo = tmp_path / "repo"
    repo.mkdir()
    def git(*args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=repo, check=True)
    git("init", "-q")
    subprocess.run([sys.executable, "-m", "codefence.cli", "init"], cwd=repo, check=True)
    git("add", "-f", ".codefence/policy.yaml")
    git("commit", "-qm", "base")
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    (repo / "test_repo.py").write_text("from pathlib import Path\nPath('collected').touch()\n")
    (repo / "app.py").write_text("import subprocess\ndef launch(cmd):\n    return subprocess.call(cmd, shell=True)\n")
    (repo / "codefence.sarif").write_text("stale")
    env = {**os.environ, "BASE_REF": "main", "RUNNER_TEMP": str(tmp_path)}
    result = subprocess.run(["bash", "-eo", "pipefail", "-c", _step(doc, "cf ci")["run"]], cwd=repo, env=env)
    assert result.returncode == 1 and not (repo / "collected").exists()
    assert (repo / "codefence.sarif").read_text() == "stale"
    report = json.loads((tmp_path / "codefence.sarif").read_text())
    assert {"CF008-high", "CF008-low"} <= {r["ruleId"] for r in report["runs"][0]["results"]}


# ------------------------------------------------------------------ run the install guard for real

def _run_step(script, env, cwd, tmp_path):
    """Run a workflow step's script with a stub `python` that records its arguments."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    stub = bindir / "python"
    stub.write_text(f"#!/bin/sh\necho \"$@\" >> {tmp_path}/python_calls\n")
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    e = {"PATH": f"{bindir}:{os.environ['PATH']}", **env}
    return subprocess.run(["bash", "-eo", "pipefail", "-c", script], cwd=cwd, env=e, capture_output=True, text=True)


@pytest.mark.parametrize("spec", ["", "   ", "codefence", "codefence==0.1.0", "codefence>=0", "CodeFence", "codefence[extra]"])
def test_the_install_step_refuses_an_empty_or_bare_pypi_spec_with_a_clear_message(doc, tmp_path, spec):
    r = _run_step(_step(doc, "Install CodeFence")["run"], {"CODEFENCE_INSTALL_SPEC": spec}, tmp_path, tmp_path)
    assert r.returncode != 0
    assert "CODEFENCE_INSTALL_SPEC" in (r.stdout + r.stderr) and "::error::" in (r.stdout + r.stderr)
    assert not (tmp_path / "python_calls").exists()                   # pip was never invoked


@pytest.mark.parametrize("spec", [
    "git+https://github.com/example/codefence@0123456789abcdef0123456789abcdef01234567",
    "https://example.com/codefence-0.1.0-py3-none-any.whl", "./vendor/codefence",
    "codefence @ git+https://github.com/example/codefence@0123456789abcdef0123456789abcdef01234567",   # PEP 508 "name @ url" form
    "codefence @ https://example.com/codefence-0.1.0-py3-none-any.whl",
])
def test_the_install_step_passes_a_real_source_to_pip_unchanged_and_unexpanded(doc, tmp_path, spec):
    r = _run_step(_step(doc, "Install CodeFence")["run"], {"CODEFENCE_INSTALL_SPEC": spec}, tmp_path, tmp_path)
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "python_calls").read_text().strip() == f"-m pip install {spec}"


def test_a_malicious_spec_cannot_inject_shell(doc, tmp_path):
    marker = tmp_path / "pwned"
    spec = f"./x; touch {marker}; echo $(touch {marker})"
    _run_step(_step(doc, "Install CodeFence")["run"], {"CODEFENCE_INSTALL_SPEC": spec}, tmp_path, tmp_path)
    assert not marker.exists()


def test_the_policy_precheck_explains_a_missing_policy(doc, tmp_path):
    step = _step(doc, "policy")
    r = _run_step(step["run"], {}, tmp_path, tmp_path)
    assert r.returncode != 0 and ".codefence/policy.yaml" in (r.stdout + r.stderr) and "::error::" in (r.stdout + r.stderr)
    (tmp_path / ".codefence").mkdir()
    (tmp_path / ".codefence" / "policy.yaml").write_text("{}\n")
    assert _run_step(step["run"], {}, tmp_path, tmp_path).returncode == 0


# ------------------------------------------------------------------ cf init --with-ci

def test_init_with_ci_writes_the_template_verbatim_and_never_overwrites(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    CliRunner().invoke(main, ["init", "--with-ci", "--path", str(tmp_path)])
    dest = tmp_path / ".github" / "workflows" / "codefence.yml"
    assert dest.read_text() == open(TEMPLATE, encoding="utf-8").read()
    dest.write_text("# customised\n")
    out = CliRunner().invoke(main, ["init", "--with-ci", "--path", str(tmp_path)]).output
    assert dest.read_text() == "# customised\n" and "left untouched" in out


def test_init_tells_the_user_the_install_source_must_be_set(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    out = CliRunner().invoke(main, ["init", "--with-ci", "--path", str(tmp_path)]).output
    assert "CODEFENCE_INSTALL_SPEC" in out
