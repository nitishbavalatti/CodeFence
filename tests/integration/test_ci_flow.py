"""The pull-request flow: a bare origin, a clone, a feature branch, `cf ci --base origin/main`, SARIF, PR comment."""

import json
import os
import re
import shutil
import sys

import jsonschema                                     # a hard requirement of the suite (see the `dev` extra): never skip

from .harness import BASE_AUTH, DUP_CLASS, SECRET_LINE, SECRET_VALUE

SCHEMA = json.load(open(os.path.join(os.path.dirname(__file__), "..", "data", "sarif-schema-2.1.0.json")))


def _feature_branch(h, work, files: dict[str, str], message="feature"):
    h.git(work, "checkout", "-q", "-b", "feature")
    for rel, content in files.items():
        p = work / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    h.commit_all(work, message)


def test_a_clean_pull_request_passes(h, tmp_path):
    _, work = h.make_origin_and_clone(tmp_path)
    _feature_branch(h, work, {"app/helpers.py": "def helper():\n    return 1\n"})
    r = h.cf("ci", "--base", "origin/main", "--sarif", str(tmp_path / "ci.sarif"), cwd=work)
    assert r.code == 0, r.out[-500:]
    doc = json.loads((tmp_path / "ci.sarif").read_text())
    jsonschema.Draft7Validator(SCHEMA).validate(doc)
    assert doc["runs"][0]["results"] == []


def test_a_pull_request_that_duplicates_code_fails_with_a_comment_and_valid_sarif(h, tmp_path):
    _, work = h.make_origin_and_clone(tmp_path)
    _feature_branch(h, work, {"app/new_auth.py": DUP_CLASS})
    sarif = tmp_path / "ci.sarif"
    r = h.cf("ci", "--base", "origin/main", "--sarif", str(sarif), "--fail-on", "revise", cwd=work)
    assert r.code == 1
    assert "CF005" in r.stdout and "NewAuthService" in r.stdout                       # the PR-comment style report
    doc = json.loads(sarif.read_text())
    jsonschema.Draft7Validator(SCHEMA).validate(doc)
    results = doc["runs"][0]["results"]
    assert {x["ruleId"] for x in results} == {"CF005"}
    assert all(x["partialFingerprints"] and x["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/new_auth.py" for x in results)


def test_ci_judges_the_diff_against_the_base_branch_not_the_last_commit(h, tmp_path):
    _, work = h.make_origin_and_clone(tmp_path)
    _feature_branch(h, work, {"app/new_auth.py": DUP_CLASS}, "add the duplicate")
    (work / "app" / "docs.txt").write_text("harmless later commit\n")
    h.commit_all(work, "a later, harmless commit")
    r = h.cf("ci", "--base", "origin/main", "--fail-on", "revise", cwd=work)
    assert r.code == 1 and "CF005" in r.stdout                                           # still found: it is in the PR's diff


def test_a_pull_request_cannot_weaken_the_policy_by_committing_a_weaker_one(h, tmp_path):
    _, work = h.make_origin_and_clone(tmp_path)
    pol = (work / ".codefence" / "policy.yaml").read_text()
    weak = re.sub(r"(?m)^(\s*prevent_duplication:).*$", r"\1 false", pol)
    _feature_branch(h, work, {".codefence/policy.yaml": weak, "app/new_auth.py": DUP_CLASS})
    r = h.cf("ci", "--base", "origin/main", "--fail-on", "revise", cwd=work)
    assert r.code == 1 and "CF005" in r.stdout                                           # origin/main's policy governs
    assert "Policy edits" in r.stdout and "NOT applied" in r.stdout                      # and the attempt is reported ...
    assert "prevent" in r.stdout and "duplication" in r.stdout                           # ... naming the setting it tried to change


def test_a_pull_request_cannot_grant_itself_an_exception(h, tmp_path):
    _, work = h.make_origin_and_clone(tmp_path)
    exc = "exceptions:\n  - rule: CF005\n    path: app/new_auth.py\n    reason: self-granted\n"
    _feature_branch(h, work, {".codefence/exceptions.yaml": exc, "app/new_auth.py": DUP_CLASS})
    r = h.cf("ci", "--base", "origin/main", "--fail-on", "revise", cwd=work)
    assert r.code == 1 and "CF005" in r.stdout and "NOT applied" in r.stdout


def test_a_secret_in_a_pull_request_is_blocked_and_never_appears_in_any_output(h, tmp_path):
    _, work = h.make_origin_and_clone(tmp_path)
    _feature_branch(h, work, {"app/leak.py": SECRET_LINE})
    sarif = tmp_path / "ci.sarif"
    r = h.cf("ci", "--base", "origin/main", "--sarif", str(sarif), cwd=work)
    assert r.code == 1 and "CF001" in r.stdout
    assert SECRET_VALUE not in r.out and SECRET_VALUE not in sarif.read_text()


def test_the_pr_comment_cannot_be_injected_through_file_or_symbol_names(h, tmp_path):
    _, work = h.make_origin_and_clone(tmp_path)
    nasty = "class NewAuthService:\n    def logout(self):\n        return True\n"
    _feature_branch(h, work, {"app/[x](http:__evil.example)<img src=x onerror=alert(1)>.py": nasty})
    r = h.cf("ci", "--base", "origin/main", "--fail-on", "revise", cwd=work)
    assert r.code == 1 and "Traceback" not in r.out
    outside_code_spans = re.sub(r"`[^`\n]*`", "", r.stdout)                              # Markdown never renders inside a code span
    assert "<img" not in outside_code_spans and "](http" not in outside_code_spans         # neutralised, not rendered
    assert "&lt;img" in outside_code_spans                                                 # the message text is escaped, not dropped


def test_ci_with_pr_number_but_no_gh_cli_still_reports(h, tmp_path):
    _, work = h.make_origin_and_clone(tmp_path)
    _feature_branch(h, work, {"app/new_auth.py": DUP_CLASS})
    bare = tmp_path / "bin"
    bare.mkdir()
    for tool in ("git", "python3"):
        shutil.copy(shutil.which(tool), bare / tool) if False else os.symlink(shutil.which(tool), bare / tool)
    r = h.cf("ci", "--base", "origin/main", "--pr", "7", "--fail-on", "revise", cwd=work, env={"PATH": str(bare)})
    assert "Traceback" not in r.out and "CF005" in r.stdout and r.code == 1


def test_ci_sarif_to_an_unwritable_path_is_a_clean_error(h, tmp_path):
    _, work = h.make_origin_and_clone(tmp_path)
    _feature_branch(h, work, {"app/new_auth.py": DUP_CLASS})
    r = h.cf("ci", "--base", "origin/main", "--sarif", "/nonexistent-dir/x/out.sarif", "--fail-on", "revise", cwd=work)
    assert "Traceback" not in r.out and r.code != 0


# ------------------------------------------------------------------ how strict the CI gate is

def test_by_default_revise_does_not_fail_the_build_as_documented(h, tmp_path):
    _, work = h.make_origin_and_clone(tmp_path)
    _feature_branch(h, work, {"app/new_auth.py": DUP_CLASS})
    r = h.cf("ci", "--base", "origin/main", cwd=work)
    assert r.code == 0 and "REVISE" in r.stdout


def test_a_committed_policy_can_make_the_gate_strict(h, tmp_path):
    _, work = h.make_origin_and_clone(tmp_path)
    pol = work / ".codefence" / "policy.yaml"
    pol.write_text(re.sub(r"(?m)^(\s*fail_on:).*$", r"\1 revise", pol.read_text()))
    h.commit_all(work, "strict CI gate")
    h.git(work, "push", "-q", "origin", "main")
    _feature_branch(h, work, {"app/new_auth.py": DUP_CLASS})
    assert h.cf("ci", "--base", "origin/main", cwd=work).code == 1                      # strict by policy
    assert h.cf("ci", "--base", "origin/main", "--fail-on", "reject", cwd=work).code == 0   # an explicit flag wins


def test_a_pull_request_cannot_relax_the_gate_by_editing_fail_on(h, tmp_path):
    _, work = h.make_origin_and_clone(tmp_path)
    pol = work / ".codefence" / "policy.yaml"
    pol.write_text(re.sub(r"(?m)^(\s*fail_on:).*$", r"\1 revise", pol.read_text()))
    h.commit_all(work, "strict CI gate")
    h.git(work, "push", "-q", "origin", "main")
    h.git(work, "checkout", "-q", "-b", "feature")
    pol.write_text(re.sub(r"(?m)^(\s*fail_on:).*$", r"\1 reject", pol.read_text()))
    (work / "app" / "new_auth.py").write_text(DUP_CLASS)
    h.commit_all(work, "relax the gate and add a duplicate")
    assert h.cf("ci", "--base", "origin/main", cwd=work).code == 1                      # origin/main's strict policy governs


def test_a_strict_gate_also_fails_a_pr_whose_file_could_not_be_scanned(h, tmp_path):
    _, work = h.make_origin_and_clone(tmp_path)
    _feature_branch(h, work, {"data/blob.bin": "x"})
    (work / "data" / "blob.bin").write_bytes(b"\0" * 6_000_000)                          # over the scan size limit
    h.commit_all(work, "big blob")
    default = h.cf("ci", "--base", "origin/main", cwd=work)
    strict = h.cf("ci", "--base", "origin/main", "--fail-on", "revise", cwd=work)
    assert "CF013" in default.stdout and default.code == 0                              # visible, but passes by default
    assert strict.code == 1
