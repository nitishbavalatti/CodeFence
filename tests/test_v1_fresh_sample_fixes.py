"""Two false positives found by the 2026-12-20 fresh-sample run (packaging, werkzeug, attrs). Each fix is paired with a
counter-test proving the check still fires where it should."""

import subprocess
import textwrap

import pytest

from codefence.change_engine import run_minimal_change_engine
from codefence.config import CodeFenceConfig
from codefence.git_integration import get_diff
from codefence.security_engine import find_missing_auth_checks


def _git(repo, *a):
    subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True)


def _write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content))


@pytest.fixture()
def repo(tmp_path):
    _git(tmp_path, "init", "-q"); _git(tmp_path, "config", "user.email", "a@a"); _git(tmp_path, "config", "user.name", "a")
    _write(tmp_path / "pkg" / "core.py", "def setup():\n    return 1\n\n\ndef time_constructor():\n    return [i * 2 for i in range(10)]\n")
    _write(tmp_path / "benchmarks" / "a.py", "def setup():\n    return 1\n\n\ndef time_constructor():\n    return [i * 2 for i in range(10)]\n")
    _git(tmp_path, "add", "."); _git(tmp_path, "commit", "-qm", "init")
    return tmp_path


def _dups(repo):
    cfg = CodeFenceConfig.load(str(repo))
    return run_minimal_change_engine(str(repo), get_diff(str(repo), base_ref="HEAD"), cfg).duplications


@pytest.mark.parametrize("d", ["benchmarks", "asv_bench", "bench"])
def test_a_new_benchmark_suite_is_not_a_duplicate_of_the_others(repo, d):
    _write(repo / d / "b.py", "def setup():\n    return 1\n\n\ndef time_constructor():\n    return [i * 2 for i in range(10)]\n")
    assert _dups(repo) == []


def test_the_same_functions_outside_a_benchmark_directory_are_still_duplicates(repo):
    _write(repo / "pkg" / "other.py", "def setup():\n    return 1\n\n\ndef time_constructor():\n    return [i * 2 for i in range(10)]\n")
    assert _dups(repo), "duplicate detection was blinded outside benchmark directories"


def _auth(repo, src, path="pkg/http.py"):
    _write(repo / path, src)
    _git(repo, "add", "-N", ".")
    diff = get_diff(str(repo), base_ref="HEAD")
    return [f.function for f in find_missing_auth_checks(str(repo), diff)]


def test_a_private_undecorated_helper_is_not_an_endpoint(repo):
    assert _auth(repo, "def _remove_entity_headers(headers):\n    headers.clear()\n") == []


def test_a_public_destructive_function_is_still_flagged(repo):
    assert _auth(repo, "def remove_entity_headers(headers):\n    headers.clear()\n") == ["remove_entity_headers"]


def test_a_private_function_registered_as_a_route_is_still_flagged(repo):
    src = "@app.route('/x', methods=['POST'])\ndef _delete_user(uid):\n    pass\n"
    assert _auth(repo, src) == ["_delete_user"]
