"""CF010 is scoped to requirement lines the change added or modified; the audit does not run when the manifest is untouched."""

import json
import os
import stat

from codefence.security_engine import filter_to_added_requirements
from codefence.security_engine import DependencyVulnFinding

REQS = "flask>=2.0\ncryptography==41.0.7\npytest==7.4.4\n"
AUDIT = {"dependencies": [
    {"name": "cryptography", "version": "41.0.7", "vulns": [{"id": "PYSEC-1", "fix_versions": ["42"], "description": "x"}]},
    {"name": "pytest", "version": "7.4.4", "vulns": [{"id": "PYSEC-2", "fix_versions": ["8"], "description": "y"}]},
]}


def fake_audit(tmp_path, audit=AUDIT):
    bindir = tmp_path / "fakebin"
    bindir.mkdir()
    marker = tmp_path / "audit-ran"
    script = bindir / "pip-audit"
    script.write_text(f"#!/bin/sh\ntouch {marker}\ncat <<'EOF'\n{json.dumps(audit)}\nEOF\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return {"PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}"}, marker


def rules(p):
    return sorted((f["rule_id"], f["message"].split(" ")[0]) for f in p.json()["findings"]["rule_findings"] if f["rule_id"] == "CF010")


def scan(h, repo, env):
    return h.cf("scan", "--json", "--no-tests", "--no-llm", "--no-baseline", "--path", str(repo), env=env)


def test_an_untouched_manifest_means_no_audit_and_no_findings(h, tmp_path):
    env, marker = fake_audit(tmp_path)
    repo = h.make_repo(tmp_path / "r", {"requirements.txt": REQS, "app/__init__.py": "", "app/a.py": "X = 1\n"})
    (repo / "app" / "a.py").write_text("X = 2\n")
    p = scan(h, repo, env)
    assert rules(p) == [] and not marker.exists(), "pip-audit must not even run when requirements.txt is unchanged"
    assert p.json()["decision"] == "APPROVE"


def test_only_the_pins_the_change_touched_are_reported(h, tmp_path):
    env, marker = fake_audit(tmp_path)
    repo = h.make_repo(tmp_path / "r", {"requirements.txt": REQS, "app/__init__.py": ""})
    (repo / "requirements.txt").write_text(REQS.replace("pytest==7.4.4", "pytest==7.4.3"))        # touch ONE pin
    p = scan(h, repo, env)
    assert marker.exists()
    msgs = [f["message"] for f in p.json()["findings"]["rule_findings"] if f["rule_id"] == "CF010"]
    assert len(msgs) == 1 and msgs[0].startswith("pytest")


def test_adding_a_new_vulnerable_pin_is_reported(h, tmp_path):
    env, _ = fake_audit(tmp_path)
    base = "flask>=2.0\npytest==7.4.4\n"                      # pytest is vulnerable too, but already there
    repo = h.make_repo(tmp_path / "r", {"requirements.txt": base, "app/__init__.py": ""})
    (repo / "requirements.txt").write_text(base + "cryptography==41.0.7\n")
    msgs = [f["message"] for f in scan(h, repo, env).json()["findings"]["rule_findings"] if f["rule_id"] == "CF010"]
    assert len(msgs) == 1 and msgs[0].startswith("cryptography")


def test_filter_unit_semantics():
    vulns = [DependencyVulnFinding("cryptography", "41.0.7", "A", ["42"], ""), DependencyVulnFinding("Pytest", "7.4.4", "B", ["8"], ""),
             DependencyVulnFinding("not-in-file", "1", "C", [], "")]
    import tempfile

    d = tempfile.mkdtemp()
    open(os.path.join(d, "requirements.txt"), "w").write("# tools\n-e .\nflask>=2.0\ncryptography==41.0.7\npytest==7.4.4\n")
    kept = lambda lines: sorted(v.vuln_id for v in filter_to_added_requirements(d, vulns, lines))  # noqa: E731
    assert kept(None) == ["A", "B", "C"]                      # whole file new: everything
    # CHANGED SEMANTICS (was: a package we cannot place is always kept). Hand-labelling real commits showed such packages
    # are transitive/editable-source packages that pip-audit resolved against today's index, so blaming the change for
    # them was wrong (6 of 18 findings in the labelled set). They are now attributed only to a change that touched a
    # line bringing packages in (`-e .` is line 2 here).
    assert kept(set()) == []                                  # nothing touched: nothing to report
    assert kept({5}) == ["B"]                                 # only the pytest line (name matching is case/underscore-insensitive)
    assert kept({4, 5}) == ["A", "B"]
    assert kept({2}) == ["C"]                                 # the change edited `-e .`: unplaceable packages are now its doing
    assert kept({2, 4}) == ["A", "C"]


def test_a_transitive_vulnerability_is_not_blamed_on_a_pin_edit(h, tmp_path):
    audit = {"dependencies": AUDIT["dependencies"] + [{"name": "h11", "version": "0.12.0", "vulns": [{"id": "PYSEC-9", "fix_versions": ["0.16"], "description": "z"}]}]}
    env, _ = fake_audit(tmp_path, audit)
    repo = h.make_repo(tmp_path / "r", {"requirements.txt": "-e .\n" + REQS, "app/__init__.py": ""})
    (repo / "requirements.txt").write_text(("-e .\n" + REQS).replace("pytest==7.4.4", "pytest==7.4.3"))
    assert [name.split("==")[0] for _, name in rules(scan(h, repo, env))] == ["pytest"]


def test_control_adding_a_requirements_include_makes_unplaceable_packages_the_changes_doing(h, tmp_path):
    audit = {"dependencies": [{"name": "h11", "version": "0.12.0", "vulns": [{"id": "PYSEC-9", "fix_versions": ["0.16"], "description": "z"}]}]}
    env, _ = fake_audit(tmp_path, audit)
    repo = h.make_repo(tmp_path / "r", {"requirements.txt": REQS, "app/__init__.py": ""})
    (repo / "requirements.txt").write_text(REQS + "-r extra.txt\n")
    assert [name.split("==")[0] for _, name in rules(scan(h, repo, env))] == ["h11"]
