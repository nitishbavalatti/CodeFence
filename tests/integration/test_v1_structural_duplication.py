"""CF005 also compares function BODIES: a renamed copy is caught, in a new file or added to an existing one.
(The name-only detector missed `slugify_text` vs `slugify`; and never looked at functions added to existing files.)"""

import textwrap

ORIGINAL = textwrap.dedent('''
    import re


    def slugify(title):
        """Make a url slug."""
        text = title.strip().lower()
        text = re.sub(r"[^a-z0-9]+", "-", text)
        return text.strip("-")
''')
RENAMED = ORIGINAL.replace("def slugify(title)", "def slugify_text(value)").replace("title", "value")

BIG_BODY = "".join(
    f"    out_{i} = helper_{i % 3}(data, 'k{i}')\n    if out_{i} is None:\n        out_{i} = default_{i}\n    results.append(out_{i})\n"
    for i in range(8)
)
BIG = "def build_report(data, results):\n" + BIG_BODY + "    return results\n"
BIG_RENAMED = BIG.replace("build_report", "make_report").replace("data", "payload").replace("results", "acc")


def dup_findings(p):
    return [f for f in p.json()["findings"]["rule_findings"] if f["rule_id"] == "CF005"]


def scan(h, repo):
    return h.cf("scan", "--json", "--no-tests", "--no-llm", "--no-baseline", "--path", str(repo))


def base(h, tmp_path, extra=None):
    files = {"app/__init__.py": "", "app/text.py": ORIGINAL, "app/other.py": "X = 1\n", "README.md": "x\n"}
    files.update(extra or {})
    return h.make_repo(tmp_path / "r", files)


def test_renamed_function_in_new_file_is_flagged(h, tmp_path):
    repo = base(h, tmp_path)
    (repo / "app" / "util.py").write_text(RENAMED)
    found = dup_findings(scan(h, repo))
    assert found and "slugify" in found[0]["message"]


def test_renamed_function_added_to_a_different_existing_file_is_flagged(h, tmp_path):
    repo = base(h, tmp_path)
    (repo / "app" / "other.py").write_text("X = 1\n\n" + RENAMED)
    found = dup_findings(scan(h, repo))
    assert found and "slugify_text" in found[0]["message"], found


def test_copy_in_the_same_file_is_not_flagged(h, tmp_path):
    repo = base(h, tmp_path)
    (repo / "app" / "text.py").write_text(ORIGINAL + "\n" + RENAMED.replace("import re\n", ""))
    assert dup_findings(scan(h, repo)) == []


def test_large_renamed_copy_with_different_locals_is_flagged(h, tmp_path):
    repo = base(h, tmp_path, {"app/report.py": BIG})
    (repo / "app" / "other.py").write_text("X = 1\n\n" + BIG_RENAMED)
    found = dup_findings(scan(h, repo))
    assert found and "make_report" in found[0]["message"], found


def test_same_skeleton_with_different_callees_and_literals_is_not_flagged(h, tmp_path):
    repo = base(h, tmp_path)
    other = ORIGINAL.replace("slugify", "normalize_slug").replace('"-"', '"_"').replace("re.sub", "re.subn").replace("lower", "upper")
    (repo / "app" / "util.py").write_text(other)
    assert dup_findings(scan(h, repo)) == []


def test_unrelated_small_functions_and_trivial_bodies_are_not_flagged(h, tmp_path):
    repo = base(h, tmp_path, {"app/models.py": "def get_name(u):\n    return u.name\n\n\ndef get_id(u):\n    return u.id\n"})
    (repo / "app" / "util.py").write_text("def get_email(u):\n    return u.email\n\n\ndef get_age(u):\n    return u.age\n")
    assert dup_findings(scan(h, repo)) == []


def test_test_functions_are_never_flagged(h, tmp_path):
    repo = base(h, tmp_path)
    (repo / "tests").mkdir()
    (repo / "tests" / "test_text.py").write_text(RENAMED.replace("slugify_text", "test_slugify_text"))
    assert dup_findings(scan(h, repo)) == []


def test_common_idiom_present_in_many_functions_is_not_flagged(h, tmp_path):
    idiom = "def load_{n}_config(path):\n    with open(path) as fh:\n        raw = fh.read()\n    data = json.loads(raw)\n    return data.get('{n}')\n"
    files = {f"app/m{i}.py": "import json\n\n" + idiom.format(n=f"a{i}") for i in range(5)}
    repo = base(h, tmp_path, files)
    (repo / "app" / "new_cfg.py").write_text("import json\n\n" + idiom.format(n="zz"))
    assert dup_findings(scan(h, repo)) == []


def test_policy_key_turns_structural_detection_off(h, tmp_path):
    repo = base(h, tmp_path)
    pol = repo / ".codefence" / "policy.yaml"
    pol.parent.mkdir(exist_ok=True)
    pol.write_text("architecture:\n  structural_duplication: false\n")
    h.git(repo, "add", "-f", ".codefence/policy.yaml")
    h.commit_all(repo, "policy")
    (repo / "app" / "util.py").write_text(RENAMED)
    assert dup_findings(scan(h, repo)) == []


def test_tutorial_and_example_directories_are_not_compared(h, tmp_path):
    repo = base(h, tmp_path, {"docs_src/t1.py": ORIGINAL})
    (repo / "docs_src" / "t2.py").write_text(RENAMED)
    (repo / "examples").mkdir()
    (repo / "examples" / "demo.py").write_text(RENAMED.replace("slugify_text", "make_slug").replace("value", "text_in"))
    assert dup_findings(scan(h, repo)) == []


def test_name_based_duplicates_are_also_ignored_in_tutorial_and_example_directories(h, tmp_path):
    """FastAPI's docs_src once produced 132 CF005 findings in ONE commit (`read_item` in dozens of parallel tutorials)."""
    tut = "def read_item(item_id):\n    return {'item_id': item_id}\n\n\nclass ItemModel:\n    pass\n"
    repo = base(h, tmp_path, {"docs_src/tutorial001.py": tut})
    (repo / "docs_src" / "tutorial002.py").write_text(tut)
    (repo / "examples").mkdir()
    (repo / "examples" / "demo.py").write_text(tut)
    assert dup_findings(scan(h, repo)) == []


def test_control_name_based_duplicates_in_real_code_are_still_flagged(h, tmp_path):
    svc = "class AuthService:\n    def login(self):\n        return True\n"
    repo = base(h, tmp_path, {"app/auth_service.py": svc})
    (repo / "app" / "new_auth.py").write_text(svc.replace("AuthService", "NewAuthService"))
    assert dup_findings(scan(h, repo)), "a real duplicate class must still be reported"
