"""Project profiler and zero-config init: detection, conservatism, resource safety."""

import os
import subprocess
import sys
import time

import pytest
import yaml

from codefence.config import CodeFenceConfig, load_builtin_defaults, read_packaged_data
from codefence.policy_schema import validate_policy
from codefence.project_profile import ProjectProfile, apply_profile, build_profile

FLASK = {
    "requirements.txt": "flask>=2.0  # web\npytest\nsqlalchemy[asyncio]==2.0\n-r other.txt\ngit+https://example.com/x.git\n",
    "app/__init__.py": "",
    "app/api/__init__.py": "",
    "app/api/routes.py": ("from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n"
                          "@app.route('/me')\n@login_required\ndef me():\n    return 'x'\n@app.route('/ping')\ndef ping():\n    return 'p'\n"),
    "app/services/__init__.py": "", "app/services/users.py": "def f():\n    pass\n",
    "app/db/__init__.py": "", "app/db/models.py": "class U:\n    pass\n",
}


def mk(tmp_path, files):
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    return CodeFenceConfig.load(str(tmp_path))


def profile(tmp_path, files):
    cfg = mk(tmp_path, files)
    return build_profile(str(tmp_path), cfg)


# ------------------------------------------------------------------ detection

def test_flask_project_is_detected_with_evidence(tmp_path):
    p = profile(tmp_path, FLASK)
    assert p.primary_language.value == "Python"
    assert {f.value for f in p.frameworks} == {"Flask", "SQLAlchemy"}
    assert all("requirements.txt" in f.evidence[0] for f in p.frameworks)
    assert p.app_type.value == "web application / API" and p.app_type.confidence == "high"
    assert p.routes == 2 and p.test_runner.value == "pytest"
    assert {"login_required", "flask_login"} <= set(p.auth.value) and p.auth.confidence == "high"
    assert [l["name"] for l in p.suggested_layers] == ["api", "service", "data"]
    assert p.suggested_layers[0]["may_import"] == ["service"] and p.suggested_layers[2]["may_import"] == []


def test_pyproject_dependencies_are_read_including_optional_groups(tmp_path):
    p = profile(tmp_path, {
        "pyproject.toml": '[project]\nname="x"\ndependencies=["fastapi>=0.100", "uvicorn"]\n[project.optional-dependencies]\ndev=["pytest>=7"]\n',
        "main.py": "x = 1\n"})
    assert {"FastAPI"} <= {f.value for f in p.frameworks} and p.test_runner.value == "pytest"


def test_poetry_style_dependencies(tmp_path):
    p = profile(tmp_path, {"pyproject.toml": '[tool.poetry.dependencies]\npython="^3.10"\ndjango="^4"\n', "a.py": "x=1\n"})
    assert "Django" in {f.value for f in p.frameworks}


def test_cli_tool_and_library_classification(tmp_path):
    cli = profile(tmp_path / "c", {"requirements.txt": "click\n", "tool.py": "x = 1\n"})
    assert cli.app_type.value == "command-line tool"
    lib = profile(tmp_path / "l", {"pkg/__init__.py": "", "pkg/a.py": "x = 1\n"})
    assert lib.app_type.confidence == "low" and "not determined" in lib.app_type.value


def test_unknown_things_are_assumptions_not_inventions(tmp_path):
    p = profile(tmp_path, {"pkg/a.py": "x = 1\n"})
    assert p.test_runner is None and any("No tests were found" in a for a in p.assumptions)
    assert any("cannot be read from code" in a for a in p.assumptions)
    assert p.auth is None and p.routes == 0


def test_tests_without_a_declared_runner_are_a_low_confidence_assumption(tmp_path):
    p = profile(tmp_path, {"a.py": "x = 1\n", "tests/test_a.py": "def test_a():\n    pass\n"})
    assert p.test_runner.confidence == "low" and any("pytest is assumed" in a for a in p.assumptions)


def test_non_python_project_is_reported_honestly(tmp_path):
    p = profile(tmp_path, {"index.js": "console.log(1)\n", "util.js": "x\n", "package.json": "{}"})
    assert p.primary_language.value == "JavaScript"
    assert any("Python-only" in n for n in p.notes)
    assert p.routes == 0


def test_routes_without_auth_produce_a_note_that_the_check_stays_on(tmp_path):
    p = profile(tmp_path, {"requirements.txt": "flask\n", "app.py": "from flask import Flask\napp = Flask(__name__)\n@app.route('/')\ndef i():\n    return 'x'\n"})
    assert p.routes == 1 and p.auth is None and any("require_auth_check" in n for n in p.notes)


def test_empty_repository_does_not_crash(tmp_path):
    p = profile(tmp_path, {"README.md": "hi\n"})
    assert p.primary_language is None and p.files_scanned == 1


# ------------------------------------------------------------------ extra protected patterns

def test_only_existing_unblocked_secret_shapes_are_added(tmp_path):
    p = profile(tmp_path, {"a.py": "x=1\n", "infra/prod.tfstate": "{}", ".env": "A=1\n", "deploy/key.pem": "x"})
    assert p.extra_block_patterns == ["*.tfstate"]            # .env / *.pem are already blocked by default: not repeated
    assert profile(tmp_path / "other", {"a.py": "x=1\n"}).extra_block_patterns == []


# ------------------------------------------------------------------ the policy is only ever tightened

def test_generated_policy_equals_the_default_except_for_extra_protection(tmp_path):
    default_text = read_packaged_data("default_policy.yaml")
    p = ProjectProfile(extra_block_patterns=["*.tfstate", "*.kdbx"],
                       suggested_layers=[{"name": "api", "paths": ["app/api/**"], "may_import": []}])
    out = apply_profile(default_text, p)
    before, after = yaml.safe_load(default_text), yaml.safe_load(out)
    assert after["confidentiality"]["block_patterns"] == before["confidentiality"]["block_patterns"] + ["*.tfstate", "*.kdbx"]
    for k in before:
        if k != "confidentiality":
            assert after[k] == before[k], k
    assert after["confidentiality"]["sensitive_patterns"] == before["confidentiality"]["sensitive_patterns"]
    assert after["architecture"]["layers"] == [] and out.startswith("# Generated by `cf init`")
    assert "# architecture:" in out and validate_policy(after) == ([], [])


def test_apply_profile_refuses_to_emit_a_broken_policy(tmp_path):
    broken_anchor = "confidentiality:\n  block_patterns:\n    - \".env\"\n"
    p = ProjectProfile(extra_block_patterns=["*.tfstate"])
    out = apply_profile(broken_anchor, p)
    assert yaml.safe_load(out) == yaml.safe_load(broken_anchor)               # no anchor: nothing was inserted, still valid
    # a layer suggestion made from hostile directory names cannot inject policy keys
    evil = ProjectProfile(suggested_layers=[{"name": "api", "paths": ['x"]}\nsecurity: {block_secrets: false}\n#'], "may_import": []}])
    out = apply_profile(read_packaged_data("default_policy.yaml"), evil)
    assert yaml.safe_load(out)["security"]["block_secrets"] is True


# ------------------------------------------------------------------ resource safety

@pytest.mark.skipif(not os.path.exists("/dev/zero"), reason="needs /dev/zero")
def test_a_manifest_that_is_a_special_file_cannot_hang_the_profiler(tmp_path):
    cfg = mk(tmp_path, {"a.py": "x=1\n"})
    os.symlink("/dev/zero", tmp_path / "requirements.txt")
    t0 = time.time()
    p = build_profile(str(tmp_path), cfg)
    assert time.time() - t0 < 10 and p.frameworks == []


def test_malformed_manifests_are_ignored(tmp_path):
    p = profile(tmp_path, {"pyproject.toml": "[[[ not toml", "requirements.txt": "\x00\x01 flask ==\n\n#\n", "a.py": "x=1\n"})
    assert p.primary_language.value == "Python"


def test_huge_manifest_is_skipped_not_loaded(tmp_path):
    p = profile(tmp_path, {"requirements.txt": "flask\n" + "# pad\n" * 60000, "a.py": "x=1\n"})
    assert p.frameworks == []                                   # over the read cap: not evidence


def test_manifest_parsing_without_tomllib_uses_tomli(tmp_path, monkeypatch):
    """Python 3.10 has no `tomllib`. The profiler must fall back to the declared `tomli` dependency, not to a regex
    that cannot see Poetry's unquoted `name = "version"` keys (a real 3.10-only failure found by running the suite there)."""
    import builtins

    pytest.importorskip("tomli")
    real_import = builtins.__import__

    def no_tomllib(name, *a, **kw):
        if name == "tomllib":
            raise ModuleNotFoundError("No module named 'tomllib'")
        return real_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", no_tomllib)
    p = profile(tmp_path, {"pyproject.toml": '[tool.poetry.dependencies]\npython="^3.10"\ndjango="^4"\n', "a.py": "x=1\n"})
    assert "Django" in {f.value for f in p.frameworks}
