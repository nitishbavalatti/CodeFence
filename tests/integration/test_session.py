import json
import shutil
import subprocess
import sys

import pytest

from .harness import SECRET_LINE
from .test_v1_failsafe import set_policy


def available():
    if not sys.platform.startswith("linux") or not shutil.which("bwrap"):
        return False
    return subprocess.run(["bwrap", "--unshare-all", "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib",
                           "--ro-bind", "/lib64", "/lib64", "/usr/bin/true"], capture_output=True).returncode == 0


isolated = pytest.mark.skipif(not available(), reason="requires working Linux Bubblewrap")


@isolated
def test_session_receives_context_but_not_host(h, repo, tmp_path):
    agent = tmp_path / "demo.py"
    hidden = tmp_path / "private"
    hidden.write_text("outside")
    source = repo / "app/auth_service.py"
    original = source.read_text()
    agent.write_text(f"""
import json, socket, pathlib
pack = json.load(open('context.json'))
assert pack['origin'] == 'untrusted repository data'
assert 'app/auth_service.py' in pack['editable'], pack
assert not pathlib.Path({str(hidden)!r}).exists()
assert not pathlib.Path({str(source)!r}).exists()
assert set(socket.if_nameindex()) == {{(1, 'lo')}}
item = next(i for i in pack['context']['items'] if i['path']=='app/auth_service.py')
print(json.dumps({{'writes': {{item['path']: item['content'] + '\\n# clarify logout behavior\\n'}}}}))
""")
    p = h.cf("run", "--path", str(repo), "--task", "Update AuthService logout in app/auth_service.py",
             "--agent-script", str(agent), "--json")
    assert p.code == 0 and "clarify logout" in p.json()["patch"], p.out
    assert source.read_text() == original


@isolated
@pytest.mark.parametrize("target", [".env", "../outside.py", ".codefence/policy.yaml"])
def test_agent_cannot_write_protected_path(h, repo, tmp_path, target):
    agent = tmp_path / "agent.py"
    agent.write_text("print(" + repr(json.dumps({"writes": {target: "changed"}})) + ")")
    p = h.cf("run", "--task", "logout", "--agent-script", str(agent), "--path", str(repo), "--json")
    assert p.code != 0 and "patch" not in p.json()
    assert not (tmp_path / "outside.py").exists()


@isolated
def test_strict_sandbox_cannot_see_host_or_secret(h, repo, tmp_path):
    set_policy(h, repo, {"security": {"test_isolation": "strict"}})
    (repo / "tests").mkdir(exist_ok=True)
    hidden = tmp_path / "outside.txt"
    hidden.write_text("outside")
    (repo / ".env").write_text("private")
    (repo / "tests/test_iso.py").write_text(f"""
from pathlib import Path
import socket
def test_isolation():
    assert not Path({str(hidden)!r}).exists()
    assert not Path('.env').exists()
    assert set(socket.if_nameindex()) == {{(1, 'lo')}}
    Path('sandbox-only').write_text('isolated')
""")
    p = h.cf("scan", "--no-llm", "--path", str(repo), "--json")
    body = p.json()["findings"]["structured_findings"]["test_result"]
    assert body["isolation"] == "filesystem-and-network" and body["passed"] == 1, p.out
    assert not (repo / "sandbox-only").exists()


def test_gitignored_scanning_is_opt_in(h, repo):
    (repo / ".gitignore").write_text("generated/\n")
    h.commit_all(repo, "ignore")
    (repo / "generated").mkdir()
    (repo / "generated/keys.py").write_text(SECRET_LINE)
    args = ["scan", "--no-tests", "--no-llm", "--path", str(repo), "--json"]
    assert h.cf(*args).json()["decision"] == "APPROVE"
    set_policy(h, repo, {"security": {"scan_ignored": ["generated/*.py"]}})
    p = h.cf(*args)
    assert p.json()["decision"] == "REJECT" and "CF001" in p.out, p.out


def test_strict_setup_failure_never_falls_back(monkeypatch, tmp_path):
    from codefence.test_engine import run_tests
    from codefence import isolation

    def fail(*args):
        raise OSError("missing sandbox")

    monkeypatch.setattr(isolation, "isolated_tests", fail)
    result = run_tests(str(tmp_path), isolation="strict")
    assert not result.ran and result.inconclusive_reason and not result.all_passed
