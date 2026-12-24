"""Zero-config `cf init` / `cf profile` through the real CLI."""

from codefence.exitcodes import JSON_SCHEMA_VERSION
from codefence.config import CodeFenceConfig, load_builtin_defaults

FLASK = {
    "requirements.txt": "flask>=2.0\npytest\nsqlalchemy\n",
    "app/__init__.py": "", "app/api/__init__.py": "",
    "app/api/routes.py": ("from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n"
                          "@app.route('/me')\n@login_required\ndef me():\n    return 'x'\n@app.route('/ping')\ndef ping():\n    return 'p'\n"),
    "app/services/__init__.py": "", "app/services/users.py": "def f():\n    pass\n",
    "app/db/__init__.py": "", "app/db/models.py": "class U:\n    pass\n",
}


def _bare_repo(h, tmp_path, files):
    repo = tmp_path / "r"
    for rel, content in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(content)
    h.git(repo, "init", "-q")
    return repo


def test_init_dry_run_writes_nothing(h, tmp_path):
    repo = _bare_repo(h, tmp_path, FLASK)
    d = h.cf("init", "--dry-run", "--path", str(repo))
    assert d.code == 0 and "Detected (dry run" in d.stdout and "Flask" in d.stdout
    assert not (repo / ".codefence").exists() and not (repo / ".gitignore").exists()


def test_init_writes_a_valid_conservative_policy_and_is_idempotent(h, tmp_path):
    repo = _bare_repo(h, tmp_path, {**FLASK, "state/prod.tfstate": "{}"})
    first = h.cf("init", "--path", str(repo))
    assert first.code == 0 and "Flask" in first.stdout and "'*.tfstate'" in first.stdout
    policy = repo / ".codefence" / "policy.yaml"
    text = policy.read_text()
    cfg = CodeFenceConfig.load(str(repo), trust_working_tree_policy=True)
    assert cfg.policy_info.error is None and cfg.policy_info.warnings == []
    defaults = load_builtin_defaults()
    assert cfg.get("security") == defaults["security"] and cfg.get("changes") == defaults["changes"]
    assert "*.tfstate" in cfg.get("confidentiality.block_patterns")
    second = h.cf("init", "--path", str(repo))
    assert "already initialized" in second.stdout and policy.read_text() == text
    prof = h.cf("profile", "--json", "--path", str(repo)).json()
    assert prof["schema_version"] == JSON_SCHEMA_VERSION and prof["routes"] == 2 and prof["assumptions"]
    assert "Assumptions" in h.cf("profile", "--path", str(repo)).stdout


def test_the_generated_policy_works_end_to_end(h, tmp_path):
    repo = _bare_repo(h, tmp_path, FLASK)
    h.cf("init", "--path", str(repo))
    h.git(repo, "add", "-A")
    h.git(repo, "add", "-f", ".codefence/policy.yaml")
    h.git(repo, "config", "user.email", "t@t")
    h.git(repo, "config", "user.name", "t")
    h.git(repo, "commit", "-qm", "init")
    (repo / "app" / "extra.py").write_text("def ok():\n    return 1\n")
    p = h.cf("scan", "--json", "--no-tests", "--no-llm", "--path", str(repo))
    assert p.code == 0 and p.json()["findings"]["policy"]["source"] == "committed"
