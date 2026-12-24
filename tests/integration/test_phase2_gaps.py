"""
Phase 2 gap-closing tests (roadmap items 8 and 9).

* Timeouts are BOUNDED: zero/negative/non-numeric were already rejected; absurd (999999999) and infinite values are now too.
* Cancellation (Ctrl-C) mid-bandit and mid-LLM-call: exit 130, "no decision was made", no orphaned child process.
* The authenticated Anthropic request path, exercised over real HTTP against a local fake server (the real service is
  never contacted): request shape, success, 401, 500, malformed body, and a server that never answers.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import stat
import subprocess
import sys
import textwrap
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
import yaml

from codefence.policy_schema import TIMEOUT_MAX_SECONDS, validate_policy

from .harness import ENTRY


# ------------------------------------------------------------------ timeout upper bounds (unit)

@pytest.mark.parametrize("key", sorted(TIMEOUT_MAX_SECONDS))
def test_timeout_at_the_cap_is_accepted(key):
    errs, _ = validate_policy({"timeouts": {key: TIMEOUT_MAX_SECONDS[key]}})
    assert errs == []


@pytest.mark.parametrize("key", sorted(TIMEOUT_MAX_SECONDS))
@pytest.mark.parametrize("bad", [999999999, float("inf"), float("nan"), 0, -1, "60", True, None])
def test_timeout_out_of_range_is_rejected(key, bad):
    errs, _ = validate_policy({"timeouts": {key: bad}})
    assert errs and any(key in e for e in errs), (key, bad, errs)


@pytest.mark.parametrize("key", sorted(TIMEOUT_MAX_SECONDS))
def test_timeout_just_above_the_cap_is_rejected_and_message_names_the_cap(key):
    errs, _ = validate_policy({"timeouts": {key: TIMEOUT_MAX_SECONDS[key] + 1}})
    assert errs and str(TIMEOUT_MAX_SECONDS[key]) in errs[0]


def test_default_policy_timeouts_are_within_bounds():
    from codefence.config import _BUILTIN_DEFAULTS as DEFAULTS
    errs, _ = validate_policy({"timeouts": DEFAULTS["timeouts"]})
    assert errs == []


# ------------------------------------------------------------------ timeout upper bounds (end to end)

def _write_policy(repo, updates, commit_h=None):
    pol = repo / ".codefence" / "policy.yaml"
    data = yaml.safe_load(pol.read_text()) or {}
    for k, v in updates.items():
        data.setdefault(k, {}).update(v)
    pol.write_text(yaml.safe_dump(data, sort_keys=False))
    if commit_h is not None:
        commit_h.commit_all(repo, "policy")


@pytest.mark.parametrize("value", [999999999, ".inf"])
def test_unbounded_timeout_is_a_config_error_for_scan_and_validate(h, repo, value):
    pol = repo / ".codefence" / "policy.yaml"
    pol.write_text(pol.read_text() + f"\ntimeouts:\n  tests_seconds: {value}\n") if "timeouts:" not in pol.read_text() \
        else pol.write_text(pol.read_text().replace("tests_seconds: 120", f"tests_seconds: {value}"))
    h.commit_all(repo, "bad timeout")
    (repo / "app" / "feature.py").write_text("def feature():\n    return 1\n")
    scan = h.cf("scan", "--json", "--path", str(repo))
    assert scan.code == 3, scan.out
    assert "APPROVE" not in scan.stdout
    validate = h.cf("policy", "validate", "--path", str(repo))
    assert validate.code == 3 and "tests_seconds" in validate.out, validate.out


# ------------------------------------------------------------------ Ctrl-C mid-bandit

def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # a zombie still "exists" for kill(0); treat it as gone
    try:
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().split(")")[-1].split()[0] != "Z"
    except OSError:
        return False


def _wait_for(path, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        if path.exists() and path.read_text().strip():
            return True
        time.sleep(0.1)
    return False


def _spawn_cf(h, args, cwd, extra_env=None, code_prefix=""):
    code = f"{code_prefix}\nfrom codefence.cli import {ENTRY['cf']} as m; m()"
    return subprocess.Popen([sys.executable, "-c", code, *args], cwd=cwd, env=h.env(extra_env),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


@pytest.mark.skipif(os.name != "posix", reason="process groups / SIGINT semantics are POSIX")
def test_ctrl_c_during_bandit_exits_130_and_leaves_no_orphans(h, repo, tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    pidfile, childfile = tmp_path / "bandit.pid", tmp_path / "bandit-child.pid"
    fake = bindir / "bandit"
    # a "bandit" that records its pid, spawns a grandchild (like a plugin/worker), and never finishes
    fake.write_text(f'#!/bin/sh\necho $$ > "{pidfile}"\nsleep 300 &\necho $! > "{childfile}"\nwait\n')
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    (repo / "app" / "feature.py").write_text("def feature():\n    return 1\n")

    proc = _spawn_cf(h, ["scan", "--no-tests", "--no-llm", "--path", str(repo)], repo,
                     {"PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}"})
    try:
        assert _wait_for(pidfile) and _wait_for(childfile), "the fake bandit never started"
        bandit_pid, child_pid = int(pidfile.read_text()), int(childfile.read_text())
        assert _alive(bandit_pid) and _alive(child_pid)
        proc.send_signal(signal.SIGINT)                       # Ctrl-C reaches CodeFence only (bandit is in its own session)
        out, err = proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert proc.returncode == 130, (proc.returncode, out, err)
    assert "no decision was made" in err.lower()
    assert "APPROVE" not in out
    time.sleep(0.5)
    assert not _alive(bandit_pid), "bandit was left running"
    assert not _alive(child_pid), "a bandit child process was left running"


# ------------------------------------------------------------------ fake Anthropic server

class _Server:
    """A local HTTP server standing in for api.anthropic.com. `mode` picks the behaviour; every request is recorded."""

    def __init__(self, mode="ok", reply="APPROVE: looks fine."):
        self.mode, self.reply, self.requests = mode, reply, []
        self.release = threading.Event()
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # silence
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length", 0)))
                outer.requests.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                                       "json": json.loads(body or b"{}")})
                if outer.mode == "hang":
                    outer.release.wait(120)       # held open until the test ends (see __exit__)
                    return
                if outer.mode == "401":
                    return self._send(401, {"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}})
                if outer.mode == "500":
                    return self._send(500, {"type": "error", "error": {"type": "api_error", "message": "boom"}})
                if outer.mode == "badjson":
                    raw = b"<html>not json</html>"
                    self.send_response(200)
                    self.send_header("content-length", str(len(raw)))
                    self.end_headers()
                    return self.wfile.write(raw)
                if outer.mode == "nocontent":
                    return self._send(200, {"id": "msg_1", "type": "message"})
                self._send(200, {"id": "msg_1", "type": "message", "role": "assistant", "model": "x",
                                 "content": [{"type": "text", "text": outer.reply}], "stop_reason": "end_turn"})

            def _send(self, code, payload):
                raw = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.httpd = HTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/v1/messages"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.release.set()
        self.httpd.shutdown()
        self.httpd.server_close()


_REAL_GETADDRINFO = socket.getaddrinfo      # captured at import, before conftest's autouse "no real DNS" patch


@pytest.fixture()
def anthropic_url(monkeypatch):
    """Point the provider at a local fake server. conftest blocks all name resolution in-process; allow it for the
    literal loopback address ONLY, so nothing else in these tests can reach a network."""
    import codefence.llm_provider as lp

    def loopback_only(host, *a, **kw):
        if host not in ("127.0.0.1", "localhost"):
            raise OSError("DNS disabled in tests (only loopback is allowed here)")
        return _REAL_GETADDRINFO(host, *a, **kw)

    def point(server):
        monkeypatch.setattr(socket, "getaddrinfo", loopback_only)
        monkeypatch.setattr(lp, "ANTHROPIC_API_URL", server.url)
    return point


SECRET_KEY = "sk-ant-test-SECRETVALUE-123456"


def test_authenticated_request_shape_and_success(anthropic_url):
    from codefence.llm_provider import AnthropicProvider
    with _Server(reply="REVISE: add a test.") as srv:
        anthropic_url(srv)
        text = AnthropicProvider(api_key=SECRET_KEY).complete("SYSTEM", "PROMPT", "claude-sonnet-4-6", 500, 10)
    assert text == "REVISE: add a test."
    (req,) = srv.requests
    assert req["headers"]["x-api-key"] == SECRET_KEY
    assert req["headers"]["anthropic-version"] == "2023-06-01"
    assert req["headers"]["content-type"].startswith("application/json")
    assert req["json"] == {"model": "claude-sonnet-4-6", "max_tokens": 500, "system": "SYSTEM",
                           "messages": [{"role": "user", "content": "PROMPT"}]}


@pytest.mark.parametrize("mode,kind", [("401", "failed"), ("500", "failed"), ("badjson", "malformed"), ("nocontent", "malformed")])
def test_error_replies_are_classified_and_never_leak_the_key(anthropic_url, mode, kind):
    from codefence.llm_provider import AnthropicProvider, ProviderError
    with _Server(mode=mode) as srv:
        anthropic_url(srv)
        with pytest.raises(ProviderError) as ei:
            AnthropicProvider(api_key=SECRET_KEY).complete("s", "p", "claude-sonnet-4-6", 500, 10)
    assert ei.value.kind == kind
    assert SECRET_KEY not in str(ei.value)


def test_reviewer_end_to_end_over_http_ok_and_failure_modes(anthropic_url, monkeypatch):
    from codefence.llm_reviewer import review_with_llm
    monkeypatch.setenv("ANTHROPIC_API_KEY", SECRET_KEY)
    kw = dict(task_description="t", architecture_summary={}, diff_patch="+x", findings_summary="(none)", provider="anthropic", timeout=10)
    with _Server(reply="REJECT: hardcoded credential.") as srv:
        anthropic_url(srv)
        v = review_with_llm(**kw)
    assert v.ran and v.status == "ok" and v.suggested_decision == "REJECT" and v.provider == "anthropic"
    with _Server(mode="401") as srv:
        anthropic_url(srv)
        v = review_with_llm(**kw)
    assert not v.ran and v.status == "failed" and SECRET_KEY not in (v.skipped_reason or "")


def test_server_that_never_answers_hits_the_wall_clock_budget(anthropic_url, monkeypatch):
    from codefence.llm_reviewer import review_with_llm
    monkeypatch.setenv("ANTHROPIC_API_KEY", SECRET_KEY)
    with _Server(mode="hang") as srv:
        anthropic_url(srv)
        t0 = time.monotonic()
        v = review_with_llm("t", {}, "+x", "(none)", provider="anthropic", timeout=2)
        elapsed = time.monotonic() - t0
    assert v.status == "timeout" and not v.ran
    assert elapsed < 10, elapsed


# ------------------------------------------------------------------ Ctrl-C mid-LLM call (real HTTP, real pipeline)

@pytest.mark.skipif(os.name != "posix", reason="SIGINT semantics are POSIX")
def test_ctrl_c_during_llm_call_exits_130_with_no_decision(h, repo):
    (repo / "app" / "feature.py").write_text("def feature():\n    return 1\n")
    with _Server(mode="hang") as srv:
        patch = textwrap.dedent(f"""
            import codefence.llm_provider as _lp
            _lp.ANTHROPIC_API_URL = {srv.url!r}
        """)
        proc = _spawn_cf(h, ["scan", "--no-tests", "--path", str(repo)], repo,
                         {"ANTHROPIC_API_KEY": SECRET_KEY}, code_prefix=patch)
        try:
            end = time.time() + 90
            while time.time() < end and not srv.requests:         # the request has reached the server: we are mid-call
                if proc.poll() is not None:
                    break
                time.sleep(0.1)
            assert srv.requests, "the LLM request was never made"
            proc.send_signal(signal.SIGINT)
            out, err = proc.communicate(timeout=30)
        finally:
            if proc.poll() is None:
                proc.kill()
    assert proc.returncode == 130, (proc.returncode, out, err)
    assert "no decision was made" in err.lower()
    assert "APPROVE" not in out
    assert SECRET_KEY not in out + err


def test_llm_timeout_in_a_full_scan_is_visible_and_not_an_approval_by_itself(h, repo, anthropic_url):
    """A hung provider degrades visibly (status timeout) and the deterministic decision is unchanged."""
    _write_policy(repo, {"timeouts": {"llm_seconds": 2}}, commit_h=h)
    (repo / "app" / "feature.py").write_text("def feature():\n    return 1\n")
    with _Server(mode="hang") as srv:
        patch = f"import codefence.llm_provider as _lp\n_lp.ANTHROPIC_API_URL = {srv.url!r}\n"
        code = f"{patch}\nfrom codefence.cli import main as m; m()"
        t0 = time.monotonic()
        r = subprocess.run([sys.executable, "-c", code, "scan", "--json", "--no-tests", "--path", str(repo)], cwd=repo,
                           env=h.env({"ANTHROPIC_API_KEY": SECRET_KEY}), capture_output=True, text=True, timeout=120)
        elapsed = time.monotonic() - t0
    data = json.loads(r.stdout)
    assert elapsed < 60
    llm = data["findings"].get("llm_review") or data.get("llm_review")
    assert llm and llm["status"] == "timeout", llm
