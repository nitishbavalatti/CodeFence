"""Findings are scoped to what the change ADDED; heuristic secrets are CF018; prose is not an import.
(Motivated by running CodeFence over real commits of click, requests, flask and fastapi.)"""

import json

from .harness import SECRET_LINE

LEGACY = (
    "import subprocess\n\n\n"
    "def legacy_complex(x):\n" + "".join(f"    if x == {i}:\n        return {i}\n" for i in range(14)) + "    return -1\n\n\n"
    "def legacy_shell(cmd):\n    subprocess.call(cmd, shell=True)\n\n\n"
    "def delete_everything():\n    return 'gone'\n\n\n"
    "def tidy():\n    return 1\n"
)


def rules(p, key="rule_findings"):
    return sorted(f["rule_id"] for f in p.json()["findings"][key])


def scan(h, repo, *extra):
    return h.cf("scan", "--json", "--no-tests", "--no-llm", "--no-baseline", "--path", str(repo), *extra)


def legacy_repo(h, tmp_path):
    return h.make_repo(tmp_path / "r", {"app/__init__.py": "", "app/legacy.py": LEGACY, "README.md": "x\n"})


def test_touching_one_line_does_not_blame_the_change_for_legacy_problems(h, tmp_path):
    repo = legacy_repo(h, tmp_path)
    (repo / "app" / "legacy.py").write_text(LEGACY.replace("def tidy():\n    return 1\n", "def tidy():\n    return 2\n"))
    p = scan(h, repo)
    assert rules(p) == [], p.out                      # legacy complexity, shell=True and delete_* all pre-date this change
    assert p.json()["decision"] == "APPROVE"


def test_editing_a_complex_function_without_making_it_worse_is_not_flagged(h, tmp_path):
    repo = legacy_repo(h, tmp_path)
    (repo / "app" / "legacy.py").write_text(LEGACY.replace("    return -1\n", "    return -2\n"))     # touched, same complexity
    assert "CF011" not in rules(scan(h, repo))


def test_making_an_already_complex_function_worse_is_flagged_with_the_before_value(h, tmp_path):
    repo = legacy_repo(h, tmp_path)
    (repo / "app" / "legacy.py").write_text(LEGACY.replace("    return -1\n", "    if x == 99:\n        return 99\n    return -1\n"))
    p = scan(h, repo)
    msg = [f["message"] for f in p.json()["findings"]["rule_findings"] if f["rule_id"] == "CF011"]
    assert msg and "it was 15 before this change" in msg[0] and "(16," in msg[0]


def test_the_same_problems_are_reported_when_the_change_touches_them(h, tmp_path):
    repo = legacy_repo(h, tmp_path)
    (repo / "app" / "legacy.py").write_text(
        LEGACY.replace("    return -1\n", "    if x == 99:\n        return 99\n    return -1\n").replace("shell=True)", "shell=True, check=False)")
        .replace("return 'gone'", "return 'still gone'"))
    got = rules(scan(h, repo))
    assert {"CF011", "CF008", "CF009"} <= set(got), got


def test_a_new_problem_in_a_touched_file_is_reported(h, tmp_path):
    repo = legacy_repo(h, tmp_path)
    (repo / "app" / "legacy.py").write_text(LEGACY + "\n\ndef fresh(c):\n    import os\n    os.system(c)\n")
    got = scan(h, repo)
    assert rules(got) == ["CF008"]
    assert any("os.system" in f["message"] or "B605" in f["message"] or "B607" in f["message"] for f in got.json()["findings"]["rule_findings"])


def test_a_pre_existing_confident_secret_is_not_re_reported_but_a_new_one_is(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {"app/__init__.py": "", "app/cfg.py": "OLD = 'AKIAIOSFODNN7EXAMPLE'\nX = 1\n"})
    (repo / "app" / "cfg.py").write_text("OLD = 'AKIAIOSFODNN7EXAMPLE'\nX = 2\n")
    assert rules(scan(h, repo)) == []                                 # not added by this change
    (repo / "app" / "cfg.py").write_text("OLD = 'AKIAIOSFODNN7EXAMPLE'\nNEW = 'AKIAJSIE27KKMHXI3BJQ'\n")
    p = scan(h, repo)
    assert rules(p) == ["CF001"] and p.code == 1
    assert p.json()["findings"]["rule_findings"][0]["line"] == 2


def test_an_untracked_new_file_is_scanned_in_full(h, tmp_path):
    repo = legacy_repo(h, tmp_path)
    (repo / "app" / "brand_new.py").write_text("X = 1\nKEY = 'AKIAIOSFODNN7EXAMPLE'\n")
    assert rules(scan(h, repo)) == ["CF001"]


def test_a_pure_rename_adds_nothing(h, tmp_path):
    repo = legacy_repo(h, tmp_path)
    h.git(repo, "mv", "app/legacy.py", "app/legacy_renamed.py")
    assert rules(scan(h, repo)) == []


# ---- CF018: guessed credentials

def test_a_guessed_credential_is_cf018_and_can_be_accepted_with_a_reason(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {"app/__init__.py": ""})
    (repo / "app" / "db.py").write_text("DB_PASSWORD = 'hunter2hunter2'\n")
    p = scan(h, repo)
    assert "CF018" in rules(p) and p.code == 1 and p.json()["decision"] == "REJECT"       # (bandit's B105 may add a low CF008)
    fp = next(f["fingerprint"] for f in p.json()["findings"]["rule_findings"] if f["rule_id"] == "CF018")
    assert h.cf("ignore", "CF018", "--fingerprint", fp, "--reason", "local dev default, rotated on deploy", "--path", str(repo)).code == 0
    after = h.cf("scan", "--json", "--no-tests", "--no-llm", "--trust-working-tree-exceptions", "--path", str(repo))
    assert "CF018" not in rules(after) and after.json()["decision"] == "APPROVE"
    assert [f["rule_id"] for f in after.json()["findings"]["suppressed_findings"]] == ["CF018"]


def test_confident_secrets_stay_cf001_and_cannot_be_ignored(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {"app/__init__.py": ""})
    (repo / "app" / "k.py").write_text("KEY = 'AKIAIOSFODNN7EXAMPLE'\n")
    p = scan(h, repo)
    assert rules(p) == ["CF001"]
    ig = h.cf("ignore", "CF001", "--reason", "nope", "--path", str(repo))
    assert ig.code == 3


def test_a_guessed_credential_in_a_test_file_is_revise_not_reject(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {"app/__init__.py": "", "tests/__init__.py": ""})
    (repo / "tests" / "test_auth.py").write_text("PASSWORD = 'test-password-123'\n\n\ndef test_x():\n    assert PASSWORD\n")
    p = scan(h, repo)
    assert rules(p) == ["CF018"] and p.json()["decision"] == "REVISE" and p.code == 2


def test_cf018_is_baselinable_but_cf001_is_not(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {"app/__init__.py": "", "app/db.py": "DB_PASSWORD = 'hunter2hunter2'\nA = 1\n"})
    h.cf("baseline", "create", "--path", str(repo))
    data = json.loads((repo / ".codefence" / "baseline.json").read_text())
    assert "CF018" in [e["rule"] for e in data["entries"]] and "CF001" not in [e["rule"] for e in data["entries"]]


# ---- CF006 must not read prose as imports

def test_prose_and_non_python_files_are_not_dependency_imports(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {"app/__init__.py": "", "README.md": "# demo\n", "docs/usage.rst": "usage\n"})
    (repo / "README.md").write_text("# demo\n\nimport shout\nfrom the command line, run it.\n")
    (repo / "docs" / "usage.rst").write_text("usage\n\n.. code-block:: python\n\n    import leftpad_ng\n")
    assert "CF006" not in rules(scan(h, repo))


# ---- CF015 must not treat a package re-exporting its submodules as a cycle

def test_a_package_importing_itself_through_init_is_not_a_cycle(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {
        "pkg/__init__.py": "from pkg import a\nfrom pkg import b\n", "pkg/a.py": "X = 1\n", "pkg/b.py": "Y = 1\n"})
    (repo / "pkg" / "a.py").write_text("from pkg import b\nX = 2\n")
    (repo / "pkg" / "b.py").write_text("from pkg import a\nY = 2\n")        # a real a <-> b cycle
    assert rules(scan(h, repo)).count("CF015") == 2
    (repo / "pkg" / "b.py").write_text("Y = 3\n")                           # only `pkg/__init__` re-export remains
    (repo / "pkg" / "a.py").write_text("import pkg\nX = 3\n")
    assert "CF015" not in rules(scan(h, repo))


# ---- bandit in test files

def test_fixture_style_bandit_noise_in_tests_is_skipped_but_real_issues_are_not(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {"app/__init__.py": "", "tests/__init__.py": ""})
    (repo / "tests" / "test_a.py").write_text("import subprocess\nimport tempfile\n\n\ndef test_x():\n    open('/tmp/x', 'w').close()\n    result = subprocess.run(['ls'])\n    assert result.returncode == 0\n")
    assert rules(scan(h, repo)) == []
    (repo / "tests" / "test_b.py").write_text("import os\n\n\ndef test_y(c):\n    result = os.system(c)\n    assert result == 0\n")
    assert rules(scan(h, repo)) == ["CF008"]


def test_complexity_in_test_files_is_not_checked_unless_asked(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {"app/__init__.py": "", "tests/__init__.py": ""})
    branchy = "def test_many():\n" + "".join(f"    if {i} > 100:\n        assert False\n" for i in range(14)) + "    assert True\n"
    (repo / "tests" / "test_many.py").write_text(branchy)
    assert "CF011" not in rules(scan(h, repo))
    import yaml
    pol = repo / ".codefence" / "policy.yaml"
    data = yaml.safe_load(pol.read_text())
    data["architecture"]["complexity_include_tests"] = True
    pol.write_text(yaml.safe_dump(data))
    h.commit_all(repo, "include tests")
    (repo / "tests" / "test_many.py").write_text(branchy + "\n# touched\n")
    (repo / "tests" / "test_many2.py").write_text(branchy)
    assert "CF011" in rules(scan(h, repo))
