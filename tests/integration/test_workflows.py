"""End-to-end agent workflows through the real CLI (spec sections 6 and 8: propose, review, revise, approve)."""

import json
import re

import pytest

from .harness import BASE_AUTH, DUP_CLASS, SECRET_LINE, SECRET_VALUE


def test_the_agent_feedback_loop_reaches_approval(h, repo):
    (repo / "app" / "new_auth.py").write_text(DUP_CLASS)
    first = h.cf("scan", "--json", cwd=repo)
    assert first.code == 2
    data = first.json()
    assert data["decision"] == "REVISE"
    dup = data["findings"]["structured_findings"]["duplications"][0]
    assert dup["rule_id"] == "CF005" and len(dup["fingerprint"]) == 16 and "NewAuthService" in json.dumps(dup)

    # the agent acts on the feedback: no new class, extend the existing one instead
    (repo / "app" / "new_auth.py").unlink()
    (repo / "app" / "auth_service.py").write_text(BASE_AUTH + "    def refresh(self):\n        return 1\n")
    second = h.cf("scan", "--json", cwd=repo)
    assert second.code == 0 and second.json()["decision"] == "APPROVE"


def test_text_output_names_the_rule_the_file_and_what_to_do(h, repo):
    (repo / "app" / "new_auth.py").write_text(DUP_CLASS)
    out = h.cf("scan", cwd=repo).stdout
    assert "CF005" in out and "NewAuthService" in out and "REVISE" in out.upper()


def test_a_secret_is_rejected_and_never_echoed(h, repo, tmp_path):
    (repo / "app" / "leak.py").write_text(SECRET_LINE)
    sarif = tmp_path / "out.sarif"
    for args in (["scan"], ["scan", "--json"], ["scan", "--sarif", str(sarif)], ["ci"]):
        r = h.cf(*args, cwd=repo)
        assert r.code == 1, (args, r.out[-300:])
        assert SECRET_VALUE not in r.out, args
    assert SECRET_VALUE not in sarif.read_text()
    assert "CF001" in h.cf("scan", cwd=repo).stdout


def test_hard_boundaries_cannot_be_ignored_by_any_route(h, repo):
    (repo / "app" / "leak.py").write_text(SECRET_LINE)
    assert h.cf("scan", "--ignore", "CF001", cwd=repo).code == 1
    r = h.cf("ignore", "CF001", "--reason", "trust me", cwd=repo)
    assert r.code != 0 and "Traceback" not in r.out
    (repo / ".codefence" / "exceptions.yaml").write_text("exceptions:\n  - rule: CF001\n    reason: sneaky\n")
    assert h.cf("scan", "--trust-working-tree-exceptions", cwd=repo).code == 1


def test_accepted_risk_exceptions_only_take_effect_once_committed(h, repo):
    (repo / "app" / "new_auth.py").write_text(DUP_CLASS)
    assert h.cf("scan", cwd=repo).code == 2
    made = h.cf("ignore", "CF005", "--file", "app/new_auth.py", "--reason", "intentional parallel implementation", cwd=repo)
    assert made.code == 0, made.out
    pending = h.cf("scan", cwd=repo)
    assert pending.code == 2 and "NOT applied" in pending.out and "CF005 @ app/new_auth.py" in pending.out
    assert h.cf("scan", "--trust-working-tree-exceptions", cwd=repo).code == 0            # explicit local opt-in
    h.git(repo, "add", "-f", ".codefence/exceptions.yaml")
    h.git(repo, "commit", "-qm", "accept CF005 for app/new_auth.py")
    applied = h.cf("scan", "--json", cwd=repo)
    assert applied.code == 0
    assert {f["rule_id"] for f in applied.json()["findings"]["suppressed_findings"]} == {"CF005"}       # accepted, but still visible
    listed = h.cf("ignore", "--list", cwd=repo)
    assert "CF005" in listed.out and "intentional parallel implementation" in listed.out


def test_an_agent_cannot_weaken_the_policy_it_is_judged_by(h, repo):
    pol = repo / ".codefence" / "policy.yaml"
    pol.write_text(re.sub(r"(?m)^(\s*prevent_duplication:).*$", r"\1 false", pol.read_text()))
    (repo / "app" / "new_auth.py").write_text(DUP_CLASS)
    judged = h.cf("scan", cwd=repo)
    assert judged.code == 2 and "CF005" in judged.stdout                                  # committed policy still governs
    assert "policy" in judged.out.lower() and "not applied" in judged.out.lower()
    assert h.cf("scan", "--trust-working-tree-policy", cwd=repo).code == 0               # explicit local opt-in works


@pytest.mark.parametrize("make_change,code,decision", [
    (lambda r: None, 0, "APPROVE"),
    (lambda r: (r / "app" / "n.py").write_text(DUP_CLASS), 2, "REVISE"),
    (lambda r: (r / "app" / "l.py").write_text(SECRET_LINE), 1, "REJECT"),
], ids=["approve", "revise", "reject"])
def test_exit_code_and_json_agree_and_stdout_is_pure_json(h, repo, tmp_path, make_change, code, decision):
    make_change(repo)
    r = h.cf("scan", "--json", "--sarif", str(tmp_path / "s.sarif"), cwd=repo)
    assert r.code == code
    assert r.json()["decision"] == decision                 # stdout is ONLY the JSON document, even with --sarif
    assert json.loads((tmp_path / "s.sarif").read_text())["version"] == "2.1.0"
    for alias in ("check", "run"):
        assert h.cf(alias, cwd=repo).code == code


def test_status_rules_and_report_commands(h, repo):
    st = h.cf("status", cwd=repo)
    assert st.code == 0 and "source: committed" in st.out.lower()
    rules = h.cf("rules", cwd=repo)
    assert rules.code == 0 and all(f"CF{n:03d}" in rules.stdout for n in range(1, 14))
    one = h.cf("rules", "CF013", cwd=repo)
    assert one.code == 0 and "unscannable" in one.stdout.lower()
    (repo / "app" / "n.py").write_text(DUP_CLASS)
    h.cf("scan", cwd=repo)
    rep = h.cf("report", "--json", cwd=repo).json()
    assert rep["total_scans"] == 1 and rep["architecture_duplications"] >= 1


def test_commands_refuse_an_uninitialised_repository_cleanly(h, tmp_path):
    bare = h.make_repo(tmp_path / "bare")
    h.git(bare, "rm", "-rq", "--cached", ".codefence")
    import shutil
    shutil.rmtree(bare / ".codefence")
    for args in (["scan"], ["status"], ["report"], ["ignore", "--list"]):
        r = h.cf(*args, cwd=bare)
        assert "Traceback" not in r.out, (args, r.out[-300:])
        assert "init" in r.out.lower(), args


def test_init_is_idempotent_keeps_crlf_gitignore_and_works_from_a_subdirectory(h, tmp_path):
    root = tmp_path / "r"
    root.mkdir()
    h.git(root, "init", "-q", "-b", "main")
    (root / ".gitignore").write_bytes(b"*.pyc\r\n__pycache__/\r\n")
    (root / "sub").mkdir()
    assert h.cf("init", cwd=root / "sub").code == 0
    pol = (root / ".codefence" / "policy.yaml").read_bytes()
    assert (root / ".codefence" / "policy.yaml").exists() and not (root / "sub" / ".codefence").exists()
    again = h.cf("init", "--path", str(root))
    assert again.code == 0 and "already" in again.out.lower()
    assert (root / ".codefence" / "policy.yaml").read_bytes() == pol                       # left untouched
    assert (root / ".gitignore").read_bytes().startswith(b"*.pyc\r\n__pycache__/\r\n")
