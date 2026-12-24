"""Findings must be about THIS change. Four false positives found by hand-labelling real-repo REVISE verdicts
(click, httpx; see docs/EVALUATION.md), each with a control that proves the rule still fires when it should."""

import json

from codefence.security_engine import DependencyVulnFinding, filter_to_added_requirements


def rule_ids(p):
    return [f["rule_id"] for f in json.loads(p.stdout)["findings"]["rule_findings"]]


def scan(h, repo):
    return h.cf("scan", "--json", "--no-tests", "--no-llm", "--no-baseline", "--path", str(repo))


def base(h, tmp_path, extra=None):
    files = {"app/__init__.py": "", "app/a.py": "def a():\n    return 1\n", "README.md": "x\n"}
    files.update(extra or {})
    return h.make_repo(tmp_path / "r", files)


# ---------------------------------------------------------------- CF006: a "new dependency" must be new and real

def test_import_only_under_type_checking_is_not_a_new_dependency(h, tmp_path):
    repo = base(h, tmp_path)
    (repo / "app" / "a.py").write_text("import typing as t\n\nif t.TYPE_CHECKING:\n    from fancylib import Thing\n\n\ndef a(x: 'Thing'):\n    return 1\n")
    assert "CF006" not in rule_ids(scan(h, repo))


def test_control_runtime_import_of_an_undeclared_package_is_still_a_new_dependency(h, tmp_path):
    repo = base(h, tmp_path)
    (repo / "app" / "a.py").write_text("import fancylib\n\n\ndef a():\n    return fancylib.go()\n")
    assert "CF006" in rule_ids(scan(h, repo))


def test_control_function_local_import_is_still_a_runtime_dependency(h, tmp_path):
    repo = base(h, tmp_path)
    (repo / "app" / "a.py").write_text("def a():\n    import fancylib\n    return fancylib.go()\n")
    assert "CF006" in rule_ids(scan(h, repo))


def test_name_imported_both_under_type_checking_and_at_runtime_counts_as_runtime(h, tmp_path):
    repo = base(h, tmp_path)
    (repo / "app" / "a.py").write_text("import typing as t\nimport fancylib\n\nif t.TYPE_CHECKING:\n    import fancylib\n\n\ndef a():\n    return 1\n")
    assert "CF006" in rule_ids(scan(h, repo))


def test_package_already_used_elsewhere_in_the_project_is_not_new(h, tmp_path):
    repo = base(h, tmp_path, {"app/old.py": "import fancylib\n\n\ndef old():\n    return fancylib.go()\n"})
    (repo / "app" / "a.py").write_text("import fancylib\n\n\ndef a():\n    return fancylib.go()\n")
    assert "CF006" not in rule_ids(scan(h, repo))


def test_control_two_files_added_by_the_same_change_do_not_vouch_for_each_other(h, tmp_path):
    repo = base(h, tmp_path)
    (repo / "app" / "n1.py").write_text("import fancylib\n")
    (repo / "app" / "n2.py").write_text("import fancylib\n")
    assert rule_ids(scan(h, repo)).count("CF006") == 1


# ---------------------------------------------------------------- CF015: only cycles the change introduced

CYCLE_A = "from app import b\n\n\ndef a():\n    return b.b\n"
CYCLE_B = "from app import a\n\nb = 1\n"


def test_a_cycle_that_already_existed_is_not_blamed_on_an_unrelated_change(h, tmp_path):
    repo = base(h, tmp_path, {"app/a.py": CYCLE_A, "app/b.py": CYCLE_B})
    (repo / "app" / "a.py").write_text(CYCLE_A + "\n\ndef unrelated():\n    return 2\n")
    p = scan(h, repo)
    assert "CF015" not in rule_ids(p)
    notes = json.dumps(json.loads(p.stdout))
    assert "already existed" in notes, "the skipped cycle must stay visible, not silently vanish"


def test_control_a_change_that_creates_a_cycle_is_reported(h, tmp_path):
    repo = base(h, tmp_path, {"app/c.py": "def c():\n    return 1\n", "app/d.py": "from app import c\n"})
    (repo / "app" / "c.py").write_text("from app import d\n\n\ndef c():\n    return 1\n")
    assert "CF015" in rule_ids(scan(h, repo))


def test_control_a_change_that_enlarges_an_existing_cycle_is_reported(h, tmp_path):
    repo = base(h, tmp_path, {"app/a.py": CYCLE_A, "app/b.py": CYCLE_B})
    (repo / "app" / "a.py").write_text("from app import e\n" + CYCLE_A)
    (repo / "app" / "e.py").write_text("from app import b\n")
    assert "CF015" in rule_ids(scan(h, repo))


# ---------------------------------------------------------------- CF010: transitive packages are not the change's

def _vuln(name):
    return DependencyVulnFinding(name, "1.0", f"PYSEC-{name}", ["2.0"])


def test_only_pins_the_change_touched_are_reported_and_transitive_packages_are_not(tmp_path):
    (tmp_path / "requirements.txt").write_text("mypy==1.8.0\npytest==8.1.1\nPyYAML==5.0\n")
    vulns = [_vuln("mypy"), _vuln("pytest"), _vuln("pyyaml"), _vuln("pymdown-extensions"), _vuln("h11")]
    kept = [v.package for v in filter_to_added_requirements(str(tmp_path), vulns, {1, 3})]
    assert kept == ["mypy", "pyyaml"]          # touched pins only; untouched pytest and transitive packages dropped


def test_control_touching_an_include_line_attributes_unplaceable_packages_to_the_change(tmp_path):
    (tmp_path / "requirements.txt").write_text("-r base.txt\nmypy==1.8.0\n")
    vulns = [_vuln("mypy"), _vuln("h11")]
    assert [v.package for v in filter_to_added_requirements(str(tmp_path), vulns, {2})] == ["mypy"]
    assert [v.package for v in filter_to_added_requirements(str(tmp_path), vulns, {1})] == ["h11"]


def test_control_a_new_manifest_reports_everything_and_an_unreadable_one_never_hides_anything(tmp_path):
    vulns = [_vuln("mypy"), _vuln("h11")]
    assert filter_to_added_requirements(str(tmp_path), vulns, None) == vulns       # `added is None`: manifest is new
    assert filter_to_added_requirements(str(tmp_path), vulns, {1}) == vulns        # no manifest on disk: cannot map, report all


# ---------------------------------------------------------------- the cache must carry the new field

def test_type_only_imports_survive_the_graph_cache(tmp_path):
    from codefence.repo_intel import build_architecture_graph

    root = tmp_path / "r"
    (root / "app").mkdir(parents=True)
    (root / "app" / "__init__.py").write_text("")
    (root / "app" / "m.py").write_text("import typing as t\nimport os\n\nif t.TYPE_CHECKING:\n    import fancylib\n")
    cache = str(tmp_path / "cache.json")
    cold = build_architecture_graph(str(root), cache_path=cache)
    warm = build_architecture_graph(str(root), cache_path=cache)
    assert cold.cache_stats.misses >= 2 and warm.cache_stats.hits >= 2 and warm.cache_stats.misses == 0   # really served from cache
    assert cold.files["app/m.py"].type_only_imports == ["fancylib"]
    assert warm.files == cold.files
