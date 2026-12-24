"""
`cf ci --pr` with the REAL `gh` client against a local HTTPS stand-in for GitHub's GraphQL API (the same technique as the fake
Anthropic server). Skipped where gh, openssl or the ability to bind port 443 is missing (gh will not match a host with a port).
"""
import os
import shutil
import subprocess

import pytest

from .fake_github import FakeGitHub

pytestmark = [pytest.mark.skipif(os.name != "posix" or shutil.which("gh") is None or shutil.which("openssl") is None,
                                 reason="needs posix, gh and openssl")]


@pytest.fixture()
def github(tmp_path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp_path / "key.pem"), "-out", str(tmp_path / "cert.pem"),
                    "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"], check=True, capture_output=True)
    try:
        srv = FakeGitHub(str(tmp_path))
    except PermissionError:
        pytest.skip("cannot bind port 443")
    yield srv, tmp_path
    srv.stop()


def _env(h, tmp_path):
    return {"GH_HOST": "localhost", "GH_ENTERPRISE_TOKEN": "tok", "SSL_CERT_FILE": str(tmp_path / "cert.pem"), "HOME": str(tmp_path),
            "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1"}


def _bad_change(repo, n):
    (repo / "app").mkdir(exist_ok=True)
    for i in range(n):
        (repo / "app" / f"m{i}.py").write_text(f"import subprocess\n\ndef run_{i}(c):\n    return subprocess.call('x ' + c, shell=True)\n")


def test_the_comment_reaches_github_through_the_real_gh_client(h, repo, github):
    srv, tmp_path = github
    h.git(repo, "remote", "add", "origin", "https://localhost/o/r.git")
    (repo / "app" / "feature.py").write_text("def feature():\n    return 1\n")
    p = h.cf("ci", "--base", "HEAD", "--pr", "7", "--no-tests", "--no-llm", "--path", str(repo), env=_env(h, tmp_path), timeout=120)
    assert "Comment posted." in p.out, p.out
    assert len(srv.comments) == 1 and "CodeFence" in srv.comments[0]
    assert all(r["auth"] == "token tok" for r in srv.requests)


def test_a_huge_pr_still_gets_its_verdict_and_a_postable_comment(h, repo, github):
    srv, tmp_path = github
    h.git(repo, "remote", "add", "origin", "https://localhost/o/r.git")
    _bad_change(repo, 120)                                   # ~240 bandit findings, far more than the comment lists
    p = h.cf("ci", "--base", "HEAD", "--pr", "7", "--no-tests", "--no-llm", "--path", str(repo), env=_env(h, tmp_path), timeout=180)
    assert p.code == 1, p.out                                # REJECT survives; it used to end as an internal error (exit 4)
    assert "internal error" not in p.out.lower() and "Argument list too long" not in p.out
    assert len(srv.comments) == 1 and len(srv.comments[0]) <= 65_536
    assert "more" in srv.comments[0]


def test_github_refusing_the_comment_does_not_change_the_decision(h, repo, github):
    srv, tmp_path = github
    srv.fail = "Resource not accessible by integration"
    h.git(repo, "remote", "add", "origin", "https://localhost/o/r.git")
    (repo / "app" / "feature.py").write_text("def feature():\n    return 1\n")
    base = h.cf("ci", "--base", "HEAD", "--no-tests", "--no-llm", "--path", str(repo))
    p = h.cf("ci", "--base", "HEAD", "--pr", "7", "--no-tests", "--no-llm", "--path", str(repo), env=_env(h, tmp_path), timeout=120)
    assert "gh pr comment failed" in p.out and p.code == base.code
