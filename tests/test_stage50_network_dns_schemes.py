"""
Network control, round two: protocols and DNS.

* An allow-listed DOMAIN means web access to it, not every protocol: `ftp://pypi.org`,
  `ssh://`, `smtp://`, `redis://` were ALLOWED (found by the fuzz suite).
* A name can resolve to an internal address: `169.254.169.254.nip.io`, an allow-listed
  domain someone repointed at 10.0.0.5, a corporate `internal.example.org`. The host is
  now resolved (bounded by a timeout) and a non-public answer is a BLOCK.

DNS is NOT a complete defence (the answer can change between this check and the
request -- DNS rebinding -- so real egress filtering must still sit at the network
layer), but it closes the static cases.
"""

import threading
import time

import pytest
from click.testing import CliRunner

from codefence import network_control as nc
from codefence.cli import main
from codefence.network_control import NetworkPolicy, evaluate_network_request
from codefence.sandbox import Decision

ALLOWING = NetworkPolicy(allowed_domains=["pypi.org", "*.github.com"], resolve_dns=False)


def _d(url, policy=ALLOWING):
    return evaluate_network_request(url, policy).decision


# ------------------------------------------------------------------ schemes

@pytest.mark.parametrize("scheme", ["ftp", "sftp", "ssh", "telnet", "smtp", "smtps", "imap", "pop3", "redis", "memcached", "mongodb", "postgres",
                                    "mysql", "ws", "wss", "rsync", "smb", "nfs", "irc", "git", "svn", "FTP", "x-custom"])
def test_non_web_schemes_to_an_allow_listed_host_need_review(scheme):
    assert _d(f"{scheme}://pypi.org/x") == Decision.REVIEW, scheme


@pytest.mark.parametrize("url", ["http://pypi.org/x", "https://pypi.org/x", "HTTPS://PYPI.ORG/x", "pypi.org", "pypi.org:443/x", "//pypi.org/x"])
def test_web_schemes_and_scheme_less_targets_are_still_allowed(url):
    assert _d(url) == Decision.ALLOW, url


def test_a_non_web_scheme_to_a_blocked_host_is_still_a_hard_block():
    assert _d("ftp://127.0.0.1/x") == Decision.BLOCK
    assert _d("ssh://localhost/") == Decision.BLOCK


# ------------------------------------------------------------------ DNS resolution

def _resolver(mapping, calls=None):
    def fake(host, timeout=2.0):
        if calls is not None:
            calls.append(host)
        return mapping.get(host)
    return fake


DNS = NetworkPolicy(allowed_domains=["pypi.org", "*.example.com"], resolve_dns=True)


@pytest.mark.parametrize("ip", ["169.254.169.254", "127.0.0.1", "10.0.0.5", "172.16.3.4", "192.168.1.9", "100.100.100.200", "100.64.0.1",
                                "0.0.0.0", "198.18.0.1", "192.0.2.1", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
                                "224.0.0.1", "240.0.0.1"])
def test_a_name_that_resolves_to_a_non_public_address_is_blocked_even_if_allow_listed(monkeypatch, ip):
    monkeypatch.setattr(nc, "_resolve_host", _resolver({"pypi.org": [ip], "sub.example.com": [ip], "other.test": [ip]}))
    for url in ("https://pypi.org/x", "https://sub.example.com/", "https://other.test/"):
        d = evaluate_network_request(url, DNS)
        assert d.decision == Decision.BLOCK and "resolves to" in d.reason, (url, ip, d)


def test_one_private_answer_among_public_ones_blocks(monkeypatch):
    monkeypatch.setattr(nc, "_resolve_host", _resolver({"pypi.org": ["151.101.0.223", "10.1.1.1"]}))
    assert evaluate_network_request("https://pypi.org/", DNS).decision == Decision.BLOCK


def test_public_answers_leave_the_decision_unchanged(monkeypatch):
    monkeypatch.setattr(nc, "_resolve_host", _resolver({"pypi.org": ["151.101.0.223", "2a04:4e42::223"], "unknown.test": ["93.184.216.34"]}))
    assert evaluate_network_request("https://pypi.org/", DNS).decision == Decision.ALLOW
    assert evaluate_network_request("https://unknown.test/", DNS).decision == Decision.REVIEW


@pytest.mark.parametrize("answer", [None, []])
def test_an_unresolvable_name_keeps_its_static_decision(monkeypatch, answer):
    monkeypatch.setattr(nc, "_resolve_host", _resolver({"pypi.org": answer, "unknown.test": answer}))
    assert evaluate_network_request("https://pypi.org/", DNS).decision == Decision.ALLOW
    assert evaluate_network_request("https://unknown.test/", DNS).decision == Decision.REVIEW


def test_dns_is_not_consulted_when_it_cannot_matter_or_is_disabled(monkeypatch):
    calls = []
    monkeypatch.setattr(nc, "_resolve_host", _resolver({}, calls))
    for url in ("http://127.0.0.1/", "http://localhost/", "file:///etc/passwd", "https://u@pypi.org@evil.example/", "http://metadata.google.internal/",
                "ftp://pypi.org/"):
        evaluate_network_request(url, DNS)
    assert calls == []                                              # already blocked / ambiguous / non-web: no lookup, nothing leaked to DNS
    evaluate_network_request("https://pypi.org/", NetworkPolicy(allowed_domains=["pypi.org"], resolve_dns=False))
    assert calls == []                                              # disabled
    evaluate_network_request("https://pypi.org/", DNS)
    assert calls == ["pypi.org"]


def test_the_real_resolver_is_bounded_by_its_timeout(monkeypatch):
    release = threading.Event()
    monkeypatch.setattr(nc.socket, "getaddrinfo", lambda *a, **k: release.wait(5) or [])
    t = time.perf_counter()
    assert nc._resolve_host("slow.example", timeout=0.3) is None
    assert time.perf_counter() - t < 2
    release.set()


def test_the_real_resolver_returns_addresses_and_survives_errors(monkeypatch):
    monkeypatch.setattr(nc.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0)), (10, 1, 6, "", ("2606:2800::1", 0, 0, 0))])
    assert nc._resolve_host("x.example") == ["2606:2800::1", "93.184.216.34"]

    def boom(*a, **k):
        raise OSError("nope")
    monkeypatch.setattr(nc.socket, "getaddrinfo", boom)
    assert nc._resolve_host("x.example") is None


def test_dns_resolution_is_on_by_default_in_the_policy_and_configurable(tmp_path):
    from codefence.config import CodeFenceConfig
    cfg = CodeFenceConfig.load(str(tmp_path))
    assert NetworkPolicy.from_config(cfg).resolve_dns is True
    cfg.raw["network"]["resolve_dns"] = False
    assert NetworkPolicy.from_config(cfg).resolve_dns is False
    assert NetworkPolicy().resolve_dns is True


# ------------------------------------------------------------------ CLI and command gate

@pytest.fixture()
def repo(tmp_path):
    import subprocess
    root = tmp_path / "r"
    root.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    CliRunner().invoke(main, ["init", "--path", str(root)])
    pol = root / ".codefence" / "policy.yaml"
    pol.write_text(pol.read_text().replace("allowed_domains: []", "allowed_domains: [pypi.org]", 1))
    subprocess.run(["git", "add", "-f", ".codefence/policy.yaml"], cwd=root, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "p"], cwd=root, check=True, capture_output=True)
    return root


def test_cli_check_network_blocks_an_allow_listed_name_that_resolves_internally(repo, monkeypatch):
    monkeypatch.setattr(nc, "_resolve_host", _resolver({"pypi.org": ["10.0.0.5"]}))
    res = CliRunner().invoke(main, ["check-network", "https://pypi.org/simple", "--path", str(repo)])
    assert res.exit_code == 1 and res.output.startswith("BLOCK") and "resolves to" in res.output


def test_cli_check_network_allows_it_when_it_resolves_publicly(repo, monkeypatch):
    monkeypatch.setattr(nc, "_resolve_host", _resolver({"pypi.org": ["151.101.0.223"]}))
    assert CliRunner().invoke(main, ["check-network", "https://pypi.org/simple", "--path", str(repo)]).exit_code == 0


@pytest.mark.parametrize("cmd", ["curl https://pypi.org/x", "wget -q https://pypi.org/x", "ls; curl https://pypi.org/x"])
def test_the_command_gate_applies_the_dns_check_too(repo, monkeypatch, cmd):
    monkeypatch.setattr(nc, "_resolve_host", _resolver({"pypi.org": ["169.254.169.254"]}))
    res = CliRunner().invoke(main, ["check-command", cmd, "--path", str(repo)])
    assert res.exit_code == 1 and res.output.startswith("BLOCK"), (cmd, res.output)


# ------------------------------------------------------------------ found by the fuzz suite

@pytest.mark.parametrize("url", ["http://pypi.org:abc", "http://pypi.org:99999/", "http://pypi.org:65536/x", "http://pypi.org:-1/", "http://pypi.org:80:80/",
                                 "https://pypi.org:443x/", "http://pypi.org: 80/", "http://pypi.org:0x50/"])
def test_a_malformed_or_out_of_range_port_is_never_allowed(url):
    assert _d(url) in (Decision.REVIEW, Decision.BLOCK), url


@pytest.mark.parametrize("url", ["http://pypi.org:80/", "http://pypi.org:443", "http://pypi.org:65535/x", "http://pypi.org:0/", "http://pypi.org:/x"])
def test_valid_ports_are_still_allowed(url):
    assert _d(url) == Decision.ALLOW, url


@pytest.mark.parametrize("url", ["http://pypi.org/\t", "http://pypi.org/\n", "http://pypi.org/\r\n", "http://pypi.org/x\x0b", "http://pypi.org\x00",
                                 "\thttp://pypi.org/", "http://pypi.org/\u00a0", "http://pypi.org/ x", "http://pypi.org/\x7f"])
def test_trailing_and_leading_whitespace_or_control_characters_are_not_silently_stripped(url):
    assert _d(url) in (Decision.REVIEW, Decision.BLOCK), repr(url)


def test_plain_surrounding_spaces_are_still_forgiven():
    assert _d("  https://pypi.org/x  ") == Decision.ALLOW
