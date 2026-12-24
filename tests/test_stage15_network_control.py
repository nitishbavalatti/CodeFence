import subprocess
import sys

import pytest

from codefence.network_control import NetworkPolicy, evaluate_network_request, extract_host
from codefence.sandbox import Decision


def test_extract_host_from_full_url():
    assert extract_host("https://example.com/upload") == "example.com"


def test_extract_host_from_bare_host():
    assert extract_host("example.com") == "example.com"
    assert extract_host("example.com:8080") == "example.com"


def test_always_blocks_cloud_metadata_endpoint():
    decision = evaluate_network_request("http://169.254.169.254/latest/meta-data/")
    assert decision.decision == Decision.BLOCK
    assert "169.254.169.254" in decision.reason


def test_always_blocks_bare_ip_literal():
    decision = evaluate_network_request("http://8.8.8.8/exfil")
    assert decision.decision == Decision.BLOCK


def test_always_blocks_onion_and_localhost():
    assert evaluate_network_request("http://something.onion").decision == Decision.BLOCK
    assert evaluate_network_request("http://localhost:9000").decision == Decision.BLOCK


def test_unknown_host_defaults_to_review():
    decision = evaluate_network_request("https://some-saas-api.example.com/webhook")
    assert decision.decision == Decision.REVIEW


def test_policy_allowlist_permits_matching_domain():
    policy = NetworkPolicy(allowed_domains=["*.internal.company.com"])
    decision = evaluate_network_request("https://api.internal.company.com/v1", policy)
    assert decision.decision == Decision.ALLOW


def test_policy_blocklist_overrides_would_be_allow():
    policy = NetworkPolicy(allowed_domains=["*.example.com"], blocked_domains=["evil.example.com"])
    decision = evaluate_network_request("https://evil.example.com/x", policy)
    assert decision.decision == Decision.BLOCK


def test_unparseable_target_is_review_not_block_or_allow():
    decision = evaluate_network_request("::::not a url::::")
    assert decision.decision == Decision.REVIEW


def test_network_policy_from_config(tmp_path):
    from codefence.config import CodeFenceConfig

    codefence_dir = tmp_path / ".codefence"
    codefence_dir.mkdir()
    (codefence_dir / "policy.yaml").write_text(
        "network:\n  allowed_domains: ['*.trusted.io']\n  blocked_domains: ['bad.io']\n"
    )
    cfg = CodeFenceConfig.load(str(tmp_path))
    policy = NetworkPolicy.from_config(cfg)
    assert policy.allowed_domains == ["*.trusted.io"]
    assert policy.blocked_domains == ["bad.io"]


# --- CLI-level: `check-network` ---

def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


@pytest.fixture()
def repo(tmp_path):
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "a@a.com")
    _git(tmp_path, "config", "user.name", "A")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "init")
    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "init", "--path", str(tmp_path)],
        check=True, capture_output=True, text=True,
    )
    return tmp_path


def test_cli_check_network_blocks_metadata_endpoint(repo):
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-network", "http://169.254.169.254/", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert result.returncode == 1
    assert "BLOCK" in result.stdout


def test_cli_check_network_review_for_unknown_host(repo):
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-network", "https://random-saas.example.com", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert result.returncode == 2
    assert "REVIEW" in result.stdout


def test_cli_check_network_allows_configured_domain(repo):
    (repo / ".codefence" / "policy.yaml").write_text(
        "network:\n  allowed_domains: ['*.trusted.io']\n"
    )
    result = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-network", "https://api.trusted.io/x", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert "ALLOW" in result.stdout


def test_cli_check_network_logs_to_audit_trail(repo):
    subprocess.run(
        [sys.executable, "-m", "codefence.cli", "check-network", "http://169.254.169.254/", "--path", str(repo)],
        capture_output=True, text=True,
    )
    status = subprocess.run(
        [sys.executable, "-m", "codefence.cli", "status", "--path", str(repo)],
        capture_output=True, text=True,
    )
    assert "NETWORK_REQUEST" in status.stdout
    assert "BLOCK" in status.stdout
