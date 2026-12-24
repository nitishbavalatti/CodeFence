import os

from codefence.confidentiality import ConfidentialityBoundary, Classification

DEFAULT_PATTERNS = [
    ".env", ".env.*", "*.pem", "*.key", "secrets/**", "**/secrets/**", "*credentials*",
]


def test_blocks_env_file_by_path():
    boundary = ConfidentialityBoundary(DEFAULT_PATTERNS)
    decision = boundary.classify_path(".env")
    assert decision.classification == Classification.SECRET
    assert decision.allowed is False


def test_allows_normal_source_file():
    boundary = ConfidentialityBoundary(DEFAULT_PATTERNS)
    decision = boundary.classify_path("app/routes.py")
    assert decision.allowed is True
    assert decision.classification == Classification.INTERNAL


def test_blocks_nested_secrets_dir():
    boundary = ConfidentialityBoundary(DEFAULT_PATTERNS)
    assert boundary.is_blocked("infra/secrets/prod.yaml")
    assert boundary.is_blocked("secrets/db.txt")


def test_filter_paths_splits_allowed_and_blocked():
    boundary = ConfidentialityBoundary(DEFAULT_PATTERNS)
    allowed, blocked = boundary.filter_paths(
        ["app/routes.py", ".env", "app/models.py", "aws_credentials.json"]
    )
    assert allowed == ["app/routes.py", "app/models.py"]
    assert {b.path for b in blocked} == {".env", "aws_credentials.json"}


def test_content_secret_detection_finds_api_key_and_password():
    boundary = ConfidentialityBoundary(DEFAULT_PATTERNS)
    content = (
        "API_KEY = 'sk_live_abcdEFGH12345678'\n"
        "password: mySuperSecretPass1\n"
        "x = 1\n"
    )
    findings = boundary.scan_content_for_secrets("config.yaml", content)   # YAML-style content: a config file
    names = {f.pattern_name for f in findings}
    assert "stripe_key" in names or "generic_api_key" in names
    assert "generic_password_assignment" in names
    # Excerpts must not leak the raw secret value
    for f in findings:
        assert "[REDACTED-BY-CODEFENCE]" in f.excerpt


def test_redact_content_strips_private_key_block():
    boundary = ConfidentialityBoundary(DEFAULT_PATTERNS)
    content = "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJ...\n-----END RSA PRIVATE KEY-----\n"
    redacted, count = boundary.redact_content(content)
    assert count >= 1
    assert "BEGIN RSA PRIVATE KEY" not in redacted


def test_safe_read_returns_none_for_blocked_file(tmp_path):
    boundary = ConfidentialityBoundary(DEFAULT_PATTERNS)
    env_path = tmp_path / ".env"
    env_path.write_text("DB_PASSWORD=hunter2\n")

    content, decision, findings = boundary.safe_read(str(tmp_path), ".env")
    assert content is None
    assert decision.allowed is False
    assert findings == []


def test_safe_read_redacts_inline_secret_in_allowed_file(tmp_path):
    boundary = ConfidentialityBoundary(DEFAULT_PATTERNS)
    cfg_path = tmp_path / "settings.py"
    cfg_path.write_text("API_KEY = 'sk_live_abcdEFGH12345678'\nDEBUG = True\n")

    content, decision, findings = boundary.safe_read(str(tmp_path), "settings.py")
    assert decision.allowed is True
    assert content is not None
    assert "sk_live_abcdEFGH12345678" not in content
    assert len(findings) >= 1
