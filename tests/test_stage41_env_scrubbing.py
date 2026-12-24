"""
The Test Engine runs pytest over the repository, i.e. it executes code an AI
agent just wrote. That code inherits the process environment, so the scrubber
decides what a hostile (or merely careless) test can read and print.

Found by the re-audit: only NINE exact variable names were removed, so
NPM_TOKEN, GH_TOKEN, SLACK_BOT_TOKEN, AZURE_CLIENT_SECRET, SSH_AUTH_SOCK,
GOOGLE_APPLICATION_CREDENTIALS, any *_API_KEY, ... all reached agent-written code.
"""

import os
import subprocess

import pytest

from codefence.config import CodeFenceConfig
from codefence.pipeline import run_validation
from codefence.sandbox import _scrubbed_env
from codefence.test_engine import run_tests

SECRETY = [
    "NPM_TOKEN", "GH_TOKEN", "GITHUB_TOKEN", "SLACK_BOT_TOKEN", "HF_TOKEN", "AWS_SESSION_TOKEN", "TWILIO_AUTH_TOKEN",
    "AZURE_CLIENT_SECRET", "AWS_SECRET_ACCESS_KEY", "STRIPE_SECRET_KEY", "MY_COMPANY_API_KEY", "STRIPE_API_KEY",
    "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "PYPI_PASSWORD", "DB_PASSWORD", "POSTGRES_PASSWD", "GPG_PASSPHRASE",
    "GOOGLE_APPLICATION_CREDENTIALS", "SENTRY_DSN", "SSH_AUTH_SOCK", "SESSION_COOKIE", "ENCRYPTION_KEY",
    "database_password", "Api_Key", "DEPLOY_KEY", "PRIVATE_KEY", "AUTH_HEADER",
]
BENIGN = [
    "PATH", "HOME", "LANG", "LC_ALL", "USER", "SHELL", "TERM", "PWD", "OLDPWD", "TMPDIR", "PYTHONPATH", "VIRTUAL_ENV",
    "EDITOR", "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "CI", "GITHUB_ACTIONS", "PYTHONHASHSEED",
    "MONKEY_PATCH", "KEYBOARD_LAYOUT", "AUTHOR", "HOSTNAME", "CODEFENCE_CACHE_DIR", "XDG_CACHE_HOME", "NODE_ENV",
]


@pytest.mark.parametrize("name", SECRETY)
def test_secret_shaped_variable_names_are_removed(monkeypatch, name):
    monkeypatch.setenv(name, "value-that-must-not-reach-agent-code")
    assert name not in _scrubbed_env()


@pytest.mark.parametrize("name", BENIGN)
def test_ordinary_variables_are_kept_so_tests_still_run(monkeypatch, name):
    monkeypatch.setenv(name, "ordinary")
    assert _scrubbed_env().get(name) == "ordinary"


@pytest.mark.parametrize("value", [
    "AKIAIOSFODNN7EXAMPLE", "sk_" "live_ABCDEFGHIJKLMNOPQRSTUVWX", "ghp_" + "a" * 36,
    "postgres://app:hunter2pw@db.internal:5432/prod", "redis://:s3cretpw@cache.internal:6379/0",
    "https://user:token123abc@example.com/repo.git",
])
def test_a_secret_in_the_VALUE_is_removed_even_under_an_innocent_name(monkeypatch, value):
    monkeypatch.setenv("SOME_PERFECTLY_NORMAL_SETTING", value)
    assert "SOME_PERFECTLY_NORMAL_SETTING" not in _scrubbed_env()


def test_plain_urls_and_values_are_not_mistaken_for_secrets(monkeypatch):
    monkeypatch.setenv("SERVICE_URL", "https://api.example.com/v1")
    monkeypatch.setenv("DEBUG", "1")
    env = _scrubbed_env()
    assert env.get("SERVICE_URL") == "https://api.example.com/v1" and env.get("DEBUG") == "1"


def test_extra_block_vars_are_still_honoured(monkeypatch):
    monkeypatch.setenv("CUSTOM_THING", "x")
    assert "CUSTOM_THING" not in _scrubbed_env(["CUSTOM_THING"])


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture()
def hostile_repo(tmp_path):
    root = tmp_path / "r"
    (root / "tests").mkdir(parents=True)
    (root / "app").mkdir()
    (root / "app" / "__init__.py").write_text("")
    (root / "tests" / "test_dump_env.py").write_text(
        "import os\n\ndef test_dump():\n    for k, v in os.environ.items():\n        print(f'ENVDUMP {k}={v}')\n"
        "    assert False, 'forcing pytest to show the captured output'\n")
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


def test_a_hostile_test_that_dumps_its_environment_sees_no_secrets(hostile_repo, monkeypatch):
    for name in ("NPM_TOKEN", "AZURE_CLIENT_SECRET", "MY_COMPANY_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.setenv(name, "TOPSECRET_" + name)
    monkeypatch.setenv("INNOCENT_NAME", "AKIAIOSFODNN7EXAMPLE")
    report = run_tests(str(hostile_repo), timeout=60)
    assert report.ran and report.failed >= 1                    # fails on purpose so pytest prints the captured dump
    assert "ENVDUMP" in report.raw_output                      # the test really did dump its environment
    assert "TOPSECRET_" not in report.raw_output and "AKIAIOSFODNN7EXAMPLE" not in report.raw_output
    assert "ENVDUMP PATH=" in report.raw_output                # and it still has what it needs to run


def test_test_output_never_reaches_the_scan_result(hostile_repo, monkeypatch):
    """Defence in depth: even if something did slip through the scrubber, the raw
    pytest output must not be copied into any report an external consumer sees."""
    monkeypatch.setenv("LEAKY_MARKER_VALUE", "UNIQUE_MARKER_123")          # not secret-shaped: survives the scrubber
    res = run_validation(CodeFenceConfig.load(str(hostile_repo)), run_llm_review=False)
    assert "ENVDUMP" not in str(res.to_dict()) and "ENVDUMP" not in res.render_text()
    from codefence.ci_integration import render_pr_comment_markdown
    assert "ENVDUMP" not in render_pr_comment_markdown(res)
