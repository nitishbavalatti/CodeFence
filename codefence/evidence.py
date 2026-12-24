"""Local evidence reports. No dependency installation or registry lookups."""
import fnmatch
import json
from pathlib import Path, PurePosixPath
import re

from codefence.git_integration import get_diff, show_file_at_ref
from codefence.safeio import read_text
from codefence.yamlutil import safe_load_limited


def _safe(path):
    return (isinstance(path, str) and bool(path) and not PurePosixPath(path).is_absolute()
            and ".." not in PurePosixPath(path).parts and "\\" not in path and ":" not in path)


def _read(cfg, path):
    if not _safe(path) or not cfg.build_confidentiality_boundary().classify_on_disk(cfg.repo_root, path).allowed:
        return None
    return read_text(str(Path(cfg.repo_root, path)))[0]


def requirements(cfg, base):
    raw = show_file_at_ref(cfg.repo_root, base, ".codefence/requirements.yaml")
    if raw is None:
        return {"status": "not assessed", "reason": "No committed requirements at the base ref",
                "assumptions": [{"label": "ASSUMPTION", "confidence": "unknown", "value": None}]}
    document = safe_load_limited(raw)
    items = document.get("requirements") if isinstance(document, dict) else document
    if not isinstance(items, list) or not items:
        raise ValueError("Expected a nonempty requirements list")
    seen, patterns, rows = set(), [], []
    for item in items:
        if not isinstance(item, dict) or not all(isinstance(item.get(k), str) and item[k].strip()
                                                 for k in ("id", "text", "type")):
            raise ValueError("Each requirement needs id, text and type")
        if item["id"] in seen or item["type"] not in ("functional", "non-functional"):
            raise ValueError("Duplicate requirement ID or unknown type")
        seen.add(item["id"])
        tests, paths = item.get("tests", []), item.get("paths", [])
        if not all(isinstance(v, list) and all(_safe(x) for x in v) for v in (tests, paths)):
            raise ValueError("Use repository-relative paths for tests and paths")
        patterns.extend(paths + tests)
        rows.append({"id": item["id"], "type": item["type"], "no_linked_test": not tests,
                     "missing_or_inaccessible_tests": [t for t in tests if _read(cfg, t) is None]})
    changed = get_diff(cfg.repo_root, base).changed_paths
    return {"status": "assessed", "criteria": rows, "unmapped_changes": sorted(
        p for p in changed if not any(fnmatch.fnmatchcase(p, pat) for pat in patterns))}


def _packages(cfg):
    pins = _read(cfg, "requirements.txt")
    if pins:
        for line in pins.splitlines():
            m = re.fullmatch(r"\s*([a-zA-Z0-9_.-]+)(?:\[[^]]+\])?\s*(?:==([\w.+!-]+)|[<>=~!].*)?\s*", line.partition("#")[0])
            if m:
                yield "pypi", re.sub(r"[-_.]+", "-", m[1]).lower(), m[2], None
    lock = _read(cfg, "package-lock.json")
    if lock:
        for path, dep in json.loads(lock).get("packages", {}).items():
            if path and "node_modules/" in path:
                yield "npm", path.rsplit("node_modules/", 1)[1], dep.get("version"), dep.get("license")
    else:
        package = _read(cfg, "package.json")
        if package:
            for name, spec in json.loads(package).get("dependencies", {}).items():
                yield "npm", name, spec if re.fullmatch(r"\d+\.\d+\.\d+", spec) else None, None


def sbom(cfg, base):
    """CycloneDX 1.5 inventory with explicit gaps in metadata properties."""
    deny = set(cfg.get("readiness.deny_licenses", []))
    raw = show_file_at_ref(cfg.repo_root, base, ".codefence/resolved.json")
    metadata = json.loads(raw) if raw else {}
    if not isinstance(metadata, dict):
        raise ValueError("Expected a resolved package metadata mapping")
    components, seen, violations = [], set(), []
    for ecosystem, name, version, license_id in _packages(cfg):
        if not re.fullmatch(r"[@A-Za-z0-9_./-]+", name) or (version and not re.fullmatch(r"[\w.+!-]+", version)):
            raise ValueError("Invalid package name or version")
        identifier = f"{ecosystem}:{name}@{version or '?'}"
        if identifier in seen:
            continue
        seen.add(identifier)
        entry = metadata.get(identifier, {}) if version else {}
        license_id = entry.get("license", license_id) if version else None
        latest = entry.get("latest")
        component = {"type": "library", "name": name, "bom-ref": identifier}
        if version:
            component["version"] = version
        status = "not assessed"
        if isinstance(license_id, str) and re.fullmatch(r"[\w.+-]+", license_id) and license_id not in ("UNKNOWN", "NOASSERTION"):
            component["licenses"] = [{"license": {"name": license_id}}]
            if deny:
                status = "denied" if license_id in deny else "allowed"
        if status == "denied":
            violations.append(identifier)
        freshness = "not assessed"
        if version and isinstance(latest, str) and latest:
            freshness = "matches snapshot" if latest == version else "differs from snapshot"
        component["properties"] = [{"name": "codefence:license-policy", "value": status},
                                   {"name": "codefence:freshness", "value": freshness}]
        components.append(component)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "components": components, "metadata": {"properties": [
                {"name": "codefence:inventory", "value": "partial" if components else "not assessed"},
                {"name": "codefence:denied-count", "value": str(len(violations))}]}}


def coverage_change(cfg, base):
    """Opt-in execution in two disposable source trees, subject to the existing test boundary."""
    import subprocess
    import tempfile
    from codefence.sandbox import PermissionEngine, network_isolation_available, run_in_sandbox

    def missing(why):
        return {"status": "not assessed", "reason": why}

    isolation = cfg.get("security.test_isolation", "auto")
    if isolation == "required" and not network_isolation_available():
        return missing("required isolation unavailable")
    changed = [p for p in get_diff(cfg.repo_root, base).modified_files if p.endswith(".py")]
    if not changed:
        return missing("no modified Python files with a base version")
    boundary = cfg.build_confidentiality_boundary()
    engine = PermissionEngine(protected_read_boundary=boundary, repo_root=cfg.repo_root)
    results = []
    for original in (True, False):
        with tempfile.TemporaryDirectory(prefix="cf-coverage-") as folder:
            args = ["ls-tree", "-rz", "--name-only", base] if original else [
                "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
            listing = subprocess.run(["git", "-C", cfg.repo_root, *args], capture_output=True, timeout=20)
            if listing.returncode or listing.stdout.count(b"\0") > 10000:
                return missing("source listing failed or too large")
            size = 0
            for name in listing.stdout.decode().split("\0"):
                if not _safe(name) or name.startswith((".git/", ".codefence/", ".coverage")):
                    continue
                if not boundary.classify_on_disk(cfg.repo_root, name).allowed:
                    continue
                if original:
                    proc = subprocess.run(["git", "-C", cfg.repo_root, "cat-file", "blob", f"{base}:{name}"],
                                          capture_output=True, timeout=10)
                    if proc.returncode:
                        return missing("base snapshot failed")
                    data = proc.stdout
                else:
                    from codefence.safeio import read_regular_file
                    source = Path(cfg.repo_root, name)
                    if not source.exists():
                        continue
                    data = read_regular_file(str(source)).data
                if data is None or len(data) > 5_000_000:
                    return missing("unreadable or oversized snapshot")
                size += len(data)
                if size > 80_000_000:
                    return missing("snapshot too large")
                target = Path(folder, name)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            for action in ("run -m pytest -q", "json -o -"):
                if isolation == "strict":
                    from codefence.isolation import isolated_python
                    strict = isolated_python(Path(folder), ["-m", "coverage", *action.split()], 90, tests=True)
                    if strict.returncode or strict.timed_out:
                        return missing("isolated coverage failed")
                    output = strict.stdout
                else:
                    result = run_in_sandbox("python3 -m coverage " + action, cwd=folder, engine=engine,
                                            timeout=90, force=True, isolate_network=isolation != "off")
                    if not result.executed or result.returncode or result.timed_out:
                        return missing("coverage.py unavailable or execution failed")
                    output = result.stdout
            results.append(json.loads(output)["files"])
    rows = []
    for name in changed:
        pair = [r.get(name, {}).get("summary", {}).get("percent_covered") for r in results]
        if all(isinstance(v, (int, float)) and 0 <= v <= 100 for v in pair):
            rows.append({"file": name, "base": pair[0], "current": pair[1], "drop_points": round(pair[0]-pair[1], 2)})
        else:
            rows.append({"file": name, "status": "not assessed"})
    return {"status": "assessed" if all("drop_points" in r for r in rows) else "not assessed", "files": rows}
