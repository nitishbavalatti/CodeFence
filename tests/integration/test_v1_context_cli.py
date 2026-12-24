"""`cf context` through the real CLI."""

from codefence.exitcodes import JSON_SCHEMA_VERSION


def test_cf_context_cli_json_audit_has_counts_only_and_errors_are_codes(h, repo):
    import json as _json

    (repo / "app" / "auth_service.py").write_text("class AuthService:\n    def logout(self):\n        return True\n")
    p = h.cf("context", "add password reset to the auth service", "--json", "--path", str(repo))
    body = p.json()
    assert p.code == 0 and body["schema_version"] == JSON_SCHEMA_VERSION and body["items"][0]["path"] == "app/auth_service.py"
    assert body["metrics"]["files_selected"] >= 1

    ev = [_json.loads(l) for l in h.cf("audit", "export", "--type", "context_pack", "--path", str(repo)).stdout.splitlines()]
    assert ev and "password reset" not in _json.dumps(ev) and "AuthService" not in _json.dumps(ev)
    assert ev[-1]["detail"]["files_selected"] >= 1

    assert h.cf("context", "x", "--budget-chars", "5", "--path", str(repo)).code == 3        # outside the allowed range
    text = h.cf("context", "auth service", "--path", str(repo)).stdout
    assert text.startswith("CodeFence context pack") and "untrusted_repo_content" in text
