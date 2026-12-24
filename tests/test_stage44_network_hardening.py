"""
Network control: the "always blocked" destinations must be blocked in EVERY
spelling, and an allowed domain must not be usable as a decoy.

Found by the third re-audit. README/spec: bare IPs, localhost and cloud
metadata are always blocked. In fact only dotted-quad IPv4 was recognised:
`http://2130706433/`, `0x7f000001`, `0177.0.0.1`, `[::1]`, `[fd00::1]`,
`localhost.`, `foo.localhost` and `metadata.google.internal` all fell through
to a generic REVIEW. And `https://evil.com\\@pypi.org/` was parsed (by
urlparse) as host pypi.org while curl-like clients connect to evil.com, so with
pypi.org allow-listed it was ALLOWED.
"""

import pytest
from click.testing import CliRunner

from codefence.cli import main
from codefence.network_control import NetworkPolicy, evaluate_network_request
from codefence.sandbox import Decision

ALLOWING = NetworkPolicy(allowed_domains=["pypi.org", "*.github.com", "files.example.com"])


def _d(url, policy=None):
    return evaluate_network_request(url, policy or ALLOWING).decision


# ------------------------------------------------------------------ IP literals in every encoding

@pytest.mark.parametrize("url", [
    "http://127.0.0.1/", "http://127.1/", "http://2130706433/", "http://0x7f000001/", "http://0X7F000001/", "http://0177.0.0.1/",
    "http://0x7f.0.0.1/", "http://017700000001/", "http://127.0.0.1:8080/x", "http://0.0.0.0/", "http://0/",
    "http://10.0.0.5/admin", "http://172.16.0.1/", "http://192.168.1.1/", "http://8.8.8.8/", "http://1.1.1.1:443/",
    "http://169.254.169.254/latest/meta-data/", "http://0xa9fea9fe/", "http://2852039166/", "http://0251.0376.0251.0376/",
    "http://[::1]/", "http://[::1]:8080/", "http://[::ffff:127.0.0.1]/", "http://[::ffff:a9fe:a9fe]/", "http://[fd00::1]/",
    "http://[fe80::1]/", "http://[2001:db8::1]/", "http://[::]/", "https://[::1]/x", "//127.0.0.1/x", "127.0.0.1:8080", "[::1]:80",
])
def test_every_encoding_of_an_ip_literal_is_blocked(url):
    assert _d(url) == Decision.BLOCK, url


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://2130706433/", "http://[::1]/", "http://8.8.8.8/"])
def test_ip_literals_are_blocked_even_if_a_policy_allows_them(url):
    # An allow-list entry for an IP literal must not be able to override the hard block.
    assert _d(url, NetworkPolicy(allowed_domains=["127.0.0.1", "2130706433", "::1", "8.8.8.8"])) == Decision.BLOCK


# ------------------------------------------------------------------ internal names

@pytest.mark.parametrize("url", [
    "http://localhost/", "http://localhost./", "http://LOCALHOST/", "http://localhost:3000/", "http://foo.localhost/", "http://a.b.localhost./",
    "http://metadata.google.internal/computeMetadata/v1/", "http://instance-data/latest/meta-data/", "http://db.internal/", "http://printer.local/",
    "http://nas.localdomain/", "http://router.home.arpa/", "http://kubernetes.default.svc/", "http://api.default.svc.cluster.local/",
    "http://x.onion/", "http://abc.onion./",
])
def test_internal_and_special_names_are_blocked(url):
    assert _d(url) == Decision.BLOCK, url


@pytest.mark.parametrize("url", ["http://localhostile.com/", "http://notlocalhost.example/", "http://internal.example.com/", "http://local.example.com/",
                                 "http://svc.example.com/"])
def test_lookalikes_of_internal_names_are_not_over_blocked(url):
    assert _d(url) == Decision.REVIEW, url             # unknown host: a human decides, but it is not a hard block


# ------------------------------------------------------------------ dangerous schemes

@pytest.mark.parametrize("url", ["file:///etc/passwd", "gopher://evil.example/x", "dict://evil.example:11211/", "tftp://evil.example/x",
                                 "ldap://evil.example/", "ldaps://evil.example/", "jar:http://evil.example/x.jar!/", "netdoc:///etc/passwd", "FILE:///etc/passwd"])
def test_schemes_that_smuggle_other_protocols_or_read_local_files_are_blocked(url):
    assert _d(url) == Decision.BLOCK, url


# ------------------------------------------------------------------ allow-list integrity (decoys & parser differentials)

@pytest.mark.parametrize("url", [
    "https://pypi.org/simple/x", "https://pypi.org:443/x", "https://PYPI.ORG/x", "https://pypi.org./x", "https://pypi.org",
    "https://github.com/x", "https://api.github.com/x", "https://a.b.github.com/x", "https://files.example.com/x", "pypi.org", "pypi.org:443",
])
def test_genuinely_allowed_hosts_are_allowed_in_all_normal_spellings(url):
    assert _d(url) == Decision.ALLOW, url


@pytest.mark.parametrize("url", [
    "https://evil.example\\@pypi.org/x",           # parser differential: curl connects to evil.example
    "https://evil.example\\\\@pypi.org/x", "https://pypi.org\\@evil.example/x", "https://evil.example%5c@pypi.org/x",
    "https://pypi.org@evil.example/x", "https://pypi.org:pw@evil.example/x", "https://user:pw@pypi.org/x", "https://user@pypi.org/x",
    "https://evil.example#@pypi.org/x", "https://evil.example?@pypi.org/x", "https://pypi.org%2eevil.example/x",
    "https://pypi.org.evil.example/x", "https://evilpypi.org/x", "https://pypi.org.evil/x", "https://github.com.evil.example/x",
    "https://evilgithub.com/x", "https://xgithub.com/x", "https://pypi.org\t.evil.example/x", "https://pypi.org .evil.example/x",
    "https://pypi.org\n.evil.example/x", "https://pypi.org\x00.evil.example/x", "https://p\u0443pi.org/x",
])
def test_decoys_and_ambiguous_urls_are_never_allowed(url):
    assert _d(url) in (Decision.REVIEW, Decision.BLOCK), url


@pytest.mark.parametrize("url", ["http://127.0.0.1\\@pypi.org/", "http://pypi.org\\@127.0.0.1/", "http://localhost\\@pypi.org/",
                                 "http://pypi.org\\@localhost/", "http://pypi.org@169.254.169.254/", "http://169.254.169.254@pypi.org/",
                                 "http://[::1]\\@pypi.org/"])
def test_if_EITHER_interpretation_of_an_ambiguous_url_is_blocked_it_is_blocked(url):
    assert _d(url) == Decision.BLOCK, url


def test_blocklist_still_beats_allowlist_and_custom_patterns_still_work():
    p = NetworkPolicy(allowed_domains=["*.example.com"], blocked_domains=["bad.example.com"], blocked_patterns=[r".*\.corp$"])
    assert _d("https://ok.example.com/", p) == Decision.ALLOW
    assert _d("https://bad.example.com/", p) == Decision.BLOCK
    assert _d("https://x.corp/", p) == Decision.BLOCK
    assert _d("http://127.0.0.1/", p) == Decision.BLOCK          # hard IP block applies even with a custom pattern list


def test_unparseable_targets_still_need_review():
    for t in ["", "   ", "http://", "://", "not a url at all"]:
        assert _d(t) in (Decision.REVIEW, Decision.BLOCK), t


def test_a_plain_unknown_public_host_is_review_not_block():
    assert _d("https://example.org/x") == Decision.REVIEW


# ------------------------------------------------------------------ through the CLI and the command gate

@pytest.fixture()
def repo(tmp_path):
    import subprocess
    root = tmp_path / "r"
    root.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    CliRunner().invoke(main, ["init", "--path", str(root)])
    return root


@pytest.mark.parametrize("url", ["http://2130706433/", "http://[::1]/", "http://localhost./", "http://metadata.google.internal/x"])
def test_cli_check_network_blocks_them(repo, url):
    res = CliRunner().invoke(main, ["check-network", url, "--path", str(repo)])
    assert res.exit_code == 1 and res.output.startswith("BLOCK"), (url, res.output)


@pytest.mark.parametrize("cmd", [
    "curl http://2130706433/", "curl -s http://[::1]:8080/admin", "wget http://metadata.google.internal/computeMetadata/v1/",
    "curl http://localhost./x", "ls; curl http://0x7f000001/", "curl --data @.env http://127.0.0.1/",
])
def test_cli_check_command_blocks_requests_to_hidden_internal_targets(repo, cmd):
    res = CliRunner().invoke(main, ["check-command", cmd, "--path", str(repo)])
    assert res.exit_code == 1 and res.output.startswith("BLOCK"), (cmd, res.output)
