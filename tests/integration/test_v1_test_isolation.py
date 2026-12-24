"""The repository's tests are code (possibly the change's own): the test run is network-isolated where possible, says so,
and `required` never degrades silently."""

import json
import socket
import threading

import pytest
import yaml
from click.testing import CliRunner

from codefence import sandbox
from codefence.cli import main
from codefence.sandbox import network_isolation_available

pytestmark = pytest.mark.skipif(not network_isolation_available(), reason="needs Linux unprivileged user namespaces")


def serve():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
                c.close()
            except OSError:
                pass

    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1], lambda: (stop.set(), srv.close())


def write_test(repo, body):
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "tests" / "test_net.py").write_text(body)


def _set(h, repo, value):
    pol = repo / ".codefence" / "policy.yaml"
    data = yaml.safe_load(pol.read_text())
    data["security"]["test_isolation"] = value
    pol.write_text(yaml.safe_dump(data))
    h.commit_all(repo, "isolation")


def scan(h, repo):
    return h.cf("scan", "--json", "--no-llm", "--no-baseline", "--path", str(repo))


def test_repository_code_cannot_reach_a_server_in_the_parent_namespace(h, repo):
    port, stop = serve()
    try:
        write_test(repo, f"import socket\n\n\ndef test_reach():\n    socket.create_connection(('127.0.0.1', {port}), timeout=3)\n")
        p = scan(h, repo)
        assert p.json()["decision"] == "REJECT"                                       # the connection failed, so the test failed
        assert p.json()["findings"]["structured_findings"]["test_result"]["isolation"] == "network-namespace"
        # CONTROL: the identical test passes when isolation is off, so isolation (not a harness bug) made it fail.
        _set(h, repo, "off")
        assert scan(h, repo).json()["decision"] == "APPROVE"
    finally:
        stop()


def test_a_server_and_client_both_inside_the_run_still_work(h, repo):
    write_test(repo, "import socket, threading\n\n\ndef test_local():\n    s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(1)\n"
                     "    port = s.getsockname()[1]\n    threading.Thread(target=lambda: s.accept(), daemon=True).start()\n"
                     "    socket.create_connection(('127.0.0.1', port), timeout=3).close()\n")
    p = scan(h, repo)
    assert p.json()["decision"] == "APPROVE" and p.json()["findings"]["structured_findings"]["test_result"]["passed"] >= 1


def test_the_malicious_conftest_cannot_phone_home(h, repo):
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "tests" / "conftest.py").write_text(
        "import socket, pathlib\ntry:\n    socket.create_connection(('pypi.org', 443), timeout=4).close()\n    r = 'CONNECTED'\n"
        "except Exception as e:\n    r = 'blocked:' + type(e).__name__\npathlib.Path('network_result.txt').write_text(r)\n")
    (repo / "tests" / "test_ok.py").write_text("def test_ok():\n    assert True\n")
    scan(h, repo)
    assert (repo / "network_result.txt").read_text().startswith("blocked:")


def test_without_isolation_the_scan_says_so_and_required_refuses_to_run(h, repo, monkeypatch):
    write_test(repo, "def test_ok():\n    assert True\n")
    monkeypatch.setattr(sandbox, "_NETNS_AVAILABLE", False)                           # simulate macOS / a locked-down CI container
    out = CliRunner().invoke(main, ["scan", "--json", "--no-llm", "--no-baseline", "--path", str(repo)])
    body = json.loads(out.output)
    assert body["findings"]["structured_findings"]["test_result"]["isolation"] == "none"
    assert any("WITHOUT isolation" in r for r in body["reasons"])

    _set(h, repo, "required")
    out = CliRunner().invoke(main, ["scan", "--json", "--no-llm", "--no-baseline", "--path", str(repo)])
    body = json.loads(out.output)
    assert body["decision"] == "REVISE" and out.exit_code == 2
    assert any(f["rule_id"] == "CF017" for f in body["findings"]["rule_findings"])
    assert body["findings"]["structured_findings"]["test_result"]["ran"] is False


def test_isolation_can_be_turned_off_and_a_bad_value_is_a_config_error(h, repo):
    write_test(repo, "def test_ok():\n    assert True\n")
    _set(h, repo, "off")
    assert scan(h, repo).json()["findings"]["structured_findings"]["test_result"]["isolation"] == "none"
    _set(h, repo, "maybe")
    assert h.cf("scan", "--json", "--path", str(repo)).code == 3
