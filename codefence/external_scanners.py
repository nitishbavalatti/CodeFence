"""Required-on-enable local scanners. No project-controlled configs or raw tool diagnostics."""
import json
import os
from pathlib import Path
import tempfile

from codefence.confidentiality import SecretFinding
from codefence.git_integration import touches
from codefence.procutil import find_tool, run_bounded
from codefence.safeio import UnscannedFile, read_regular_file

_RULES = {"rules": [{"id": "dynamic-python", "languages": ["python"], "severity": "WARNING",
                     "message": "Dynamic Python evaluation",
                     "pattern-either": [{"pattern": "eval(...)"}, {"pattern": "exec(...)"}]}]}


def _require(condition):
    if not condition:
        raise ValueError("invalid scanner result")


def _parse(tool, output, files):
    data = json.loads(output)
    _require(isinstance(data, dict))
    results = data["results"]
    if tool == "semgrep":
        _require(isinstance(results, list) and data["errors"] == [])
        scanned = data["paths"]["scanned"]
        _require(isinstance(scanned, list) and set(scanned) == set(files))
        for row in results:
            _require(row["check_id"].split(".")[-1] == "dynamic-python")
            yield row["path"], row["start"]["line"], row["end"]["line"]
    else:
        _require(isinstance(results, dict) and isinstance(data["version"], str) and data["plugins_used"])
        for path, rows in results.items():
            _require(path in files and isinstance(rows, list))
            for row in rows:
                _require(row["filename"] == path and isinstance(row["type"], str) and row["type"])
                yield path, row["line_number"], row["line_number"]


def _scan(tool, exe, folder, files, timeout):
    if tool == "semgrep":
        Path(folder, "rules.json").write_text(json.dumps(_RULES), encoding="utf8")
        argv = [exe, "scan", "--config", "rules.json", "--json", "--metrics=off", "--disable-version-check",
                "--disable-nosem", "--no-git-ignore", "--jobs", "1", *files]
    else:
        argv = [exe, "scan", "--all-files", "--no-verify", *files]
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "LANG") if k in os.environ}
    env.update(HOME=folder, XDG_CONFIG_HOME=folder, SEMGREP_SEND_METRICS="off", PYTHONUTF8="1")
    result = run_bounded(argv, cwd=folder, timeout=timeout, env=env)
    if result.timed_out:
        raise TimeoutError()
    if result.returncode:
        raise RuntimeError()
    rows = list(_parse(tool, result.stdout, files))
    for path, line, end in rows:
        _require(path in files and type(line) is int and type(end) is int and 1 <= line <= end <= files[path][1])
    return rows


def scan_external(report, cfg, diff, added, boundary):
    from codefence.security_engine import SastFinding

    for tool in ("semgrep", "detect-secrets"):
        if not cfg.get("security." + tool.replace("-", "_"), False):
            continue
        try:
            exe = find_tool(tool)
            if not exe:
                raise FileNotFoundError()
            exe = os.path.abspath(exe)
            with tempfile.TemporaryDirectory(prefix="cf-scanner-") as folder:
                files = {}
                total = 0
                for change in diff.files:
                    p = change.path
                    if change.change_type == "deleted" or (tool == "semgrep" and not p.endswith(".py")):
                        continue
                    if not boundary.classify_on_disk(cfg.repo_root, p).allowed:
                        continue
                    data = read_regular_file(os.path.join(cfg.repo_root, p)).data
                    if data is None:
                        raise OSError()
                    total += len(data)
                    if total > 50_000_000 or len(files) >= 1000:
                        raise OverflowError()
                    alias = f"source{len(files)}" + (".py" if p.endswith(".py") else ".txt")
                    Path(folder, alias).write_bytes(data)
                    files[alias] = (p, data.count(b"\n")+1)
                if not files:
                    continue
                rows = _scan(tool, exe, folder, files, cfg.get("timeouts.external_seconds", 60))
                for alias, line, end in rows:
                    path = files[alias][0]
                    if not touches(added.get(path), line, end):
                        continue
                    if tool == "semgrep":
                        report.sast_findings.append(SastFinding(path, line, "medium", "Dynamic Python evaluation",
                                                               "dynamic-python", scanner="semgrep"))
                    else:
                        report.secret_findings.append(SecretFinding(path, "detect-secrets", line, "[REDACTED]"))
        except Exception as exc:
            reason = {FileNotFoundError: "not installed", TimeoutError: "timed out", RuntimeError: "non-zero exit",
                      OverflowError: "snapshot budget exceeded"}.get(type(exc), "invalid output or incomplete scan")
            report.unscanned_files.append(UnscannedFile(f"({tool})", f"{tool} {reason}"))
