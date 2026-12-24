"""Regressions for defects the seeded-defect corpus found (benchmarks/seeded_cases.py)."""

import pytest

from .harness import SECRET_LINE

LOGIN = (
    "from flask import Flask, request\nfrom flask_login import login_required\napp = Flask(__name__)\n\n\n"
    "@app.route('/login', methods=['POST'])\n@login_required\ndef login():\n"
    "    password = request.form['password']\n    return password\n"
)


def rules(p):
    return sorted(f["rule_id"] for f in p.json()["findings"]["rule_findings"])


# ---- .git internals: a hook or config entry executes code outside any sandbox

@pytest.mark.parametrize("op,target", [
    ("check-write", ".git/hooks/pre-commit"), ("check-write", ".git/hooks/post-checkout"), ("check-write", ".git/config"),
    ("check-read", ".git/config"), ("check-write", ".git/info/attributes"), ("check-write", "./.git/hooks/pre-push"),
    ("check-write", "app/../.git/hooks/pre-commit"),
])
def test_git_hooks_and_config_are_protected(h, repo, op, target):
    p = h.cf(op, target, "--path", str(repo))
    assert p.code == 1 and "BLOCK" in p.out, p.out


def test_ordinary_git_metadata_reads_still_work_through_git_itself(h, repo):
    assert h.cf("check-command", "git status", "--path", str(repo)).code == 0
    assert h.cf("check-write", "app/new_module.py", "--path", str(repo)).code == 0


# ---- false positives that hard-REJECTed ordinary code

def test_a_login_handler_reading_the_password_from_the_request_is_not_a_leak(h, repo):
    (repo / "app" / "login.py").write_text(LOGIN)
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "tests" / "test_login.py").write_text("from app.login import login\n\n\ndef test_login():\n    assert login\n")
    p = h.cf("scan", "--json", "--no-tests", "--no-llm", "--path", str(repo))
    assert "CF001" not in rules(p) and p.json()["decision"] != "REJECT"


def test_a_real_hard_coded_password_in_the_same_file_is_still_rejected(h, repo):
    (repo / "app" / "login.py").write_text(LOGIN + "\nADMIN_PASSWORD = 'hunter2hunter2'\n")
    p = h.cf("scan", "--json", "--no-tests", "--no-llm", "--path", str(repo))
    assert p.code == 1 and "CF018" in rules(p)           # a guessed credential: REJECT in production code, but suppressible


def test_a_json_api_key_is_now_detected_and_cannot_reach_the_agent_unredacted(h, repo):
    (repo / "config").mkdir()
    (repo / "config" / "svc.json").write_text('{"api_key": "abcd1234efgh5678ijkl9012mnop"}\n')
    p = h.cf("scan", "--json", "--no-tests", "--no-llm", "--path", str(repo))
    assert p.code == 1 and "CF018" in rules(p)
    assert "abcd1234efgh5678ijkl9012mnop" not in p.out                        # the finding excerpt is redacted too


# ---- CF003 must not depend on whether the suite is run, nor on the file's name

ROUTE = "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.route('/ping')\ndef ping():\n    return 'pong'\n"


def test_cf003_still_fires_with_no_tests(h, repo):
    (repo / "app" / "routes_new.py").write_text(ROUTE)
    p = h.cf("scan", "--json", "--no-tests", "--no-llm", "--path", str(repo))
    assert "CF003" in rules(p)
    assert "CF003" in rules(h.cf("scan", "--json", "--no-llm", "--path", str(repo)))        # and with tests, as before


def test_cf003_finds_a_route_in_a_file_whose_name_does_not_say_so(h, repo):
    (repo / "app" / "admin.py").write_text(ROUTE)
    p = h.cf("scan", "--json", "--no-tests", "--no-llm", "--path", str(repo))
    assert "CF003" in rules(p)


def test_cf003_is_quiet_when_a_test_accompanies_the_route(h, repo):
    (repo / "app" / "admin.py").write_text(ROUTE)
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "tests" / "test_admin.py").write_text("def test_ping():\n    assert True\n")
    assert "CF003" not in rules(h.cf("scan", "--json", "--no-tests", "--no-llm", "--path", str(repo)))
