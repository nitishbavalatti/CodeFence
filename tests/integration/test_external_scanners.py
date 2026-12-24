"""Run scanners through the real CLI. Diagnostics must not echo scanner output."""
import json

import pytest
from .test_v1_failsafe import set_policy, _fake_tool, _path_with


@pytest.mark.parametrize("tool", ["semgrep", "detect-secrets"])
@pytest.mark.parametrize("mode", ["missing", "nonzero", "malformed", "timeout", "schema", "finding", "clean"])
def test_external_scanner(h, repo, tmp_path, tool, mode):
    set_policy(h, repo, {"security": {tool.replace("-", "_"): True},
                         "timeouts": {"external_seconds": 0.2 if mode == "timeout" else 5}})
    (repo / "app" / "__init__.py").write_text("value = 12\n")
    env = _path_with(tmp_path)
    if mode == "missing":
        env["PATH"] = str(tmp_path)
        env["CODEFENCE_TOOLS_FROM_PATH_ONLY"] = "1"
        import shutil
        for command in ("git", "bandit", "python3", "python"):
            exe = shutil.which(command)
            if exe:
                (tmp_path / command).symlink_to(exe)
    else:
        present = mode == "finding"
        if tool == "semgrep":
            row = {"path": "source0.py", "check_id": "dynamic-python", "start": {"line": 1}, "end": {"line": 1}}
            data = {"errors": [], "paths": {"scanned": ["source0.py"]}, "results": [row] if present else []}
        else:
            row = {"filename": "source0.py", "line_number": 1, "type": "test"}
            data = {"version": "1", "plugins_used": [{"name": "test"}],
                    "results": {"source0.py": [row]} if present else {}}
        script = {"nonzero": "echo PRIVATE_OUTPUT >&2; exit 2", "malformed": "echo PRIVATE_OUTPUT",
                  "schema": "echo '{}'", "timeout": "sleep 4"}.get(mode, "echo '" + json.dumps(data) + "'")
        _fake_tool(tmp_path, tool, script)
    p = h.cf("scan", "--path", str(repo), "--no-tests", "--no-llm", "--json", env=env)
    assert "PRIVATE_OUTPUT" not in p.out
    body = p.json()
    findings = body["findings"]["rule_findings"]
    ids = [f["rule_id"] for f in findings]
    if mode == "clean":
        assert body["decision"] == "APPROVE", p.out
    elif mode == "finding":
        assert ("CF008" if tool == "semgrep" else "CF018") in ids
        assert body["decision"] != "APPROVE"
    else:
        assert body["decision"] == "REVISE" and "CF013" in ids, p.out
        assert any(tool in f["message"] for f in findings)
