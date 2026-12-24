"""Black-box checks of evidence availability and base-ref trust."""
import json

from .test_v1_failsafe import set_policy


def commit(h, repo, name, data):
    (repo / name).write_text(data)
    h.git(repo, "add", "-f", name)
    h.git(repo, "commit", "-qm", "add evidence")


def test_requirement_links_are_reviewed(h, repo):
    assert h.cf("requirements", "--path", str(repo)).json()["status"] == "not assessed"
    commit(h, repo, ".codefence/requirements.yaml", """
requirements:
  - id: R1
    type: functional
    text: Add a value
    tests: [tests/test_missing.py]
    paths: [app/math.py]
  - id: R2
    type: non-functional
    text: Low latency
""")
    (repo / ".codefence/requirements.yaml").write_text("requirements: []")
    (repo / "app/other.py").write_text("other = 2")
    body = h.cf("requirements", "--path", str(repo)).json()
    assert body["criteria"][0]["missing_or_inaccessible_tests"] == ["tests/test_missing.py"]
    assert body["criteria"][1]["no_linked_test"]
    assert "app/other.py" in body["unmapped_changes"]


def test_inventory_requires_exact_version(h, repo):
    set_policy(h, repo, {"readiness": {"deny_licenses": ["Test-License"]}})
    commit(h, repo, ".codefence/resolved.json", json.dumps(
        {"pypi:example@1.0": {"license": "Test-License", "latest": "1.1"}}))
    (repo / "requirements.txt").write_text("example==1.0\n")
    p = h.cf("sbom", "--path", str(repo))
    assert p.code == 2 and p.json()["bomFormat"] == "CycloneDX"
    assert p.json()["components"][0]["properties"][0]["value"] == "denied"
    (repo / "requirements.txt").write_text("example==1.2\n")
    body = h.cf("sbom", "--path", str(repo)).json()
    assert all(p["value"] == "not assessed" for p in body["components"][0]["properties"])


def test_no_coverage_without_comparable_sources(h, repo):
    p = h.cf("coverage-change", "--path", str(repo))
    assert p.code == 3 and p.json()["status"] == "not assessed"


def test_portfolio_and_commerce_reports(h, repo):
    set_policy(h, repo, {"project": {"type": "static-site", "criticality": "personal"}})
    (repo / "index.html").write_text("<img src='logo.png'>")
    body = h.cf("readiness", "--json", "--path", str(repo)).json()
    rows = {r["domain"]: r for r in body["domains"]}
    assert len(rows) == 20 and rows["5.1"]["status"] == "unassessable"
    assert rows["5.19"]["relevance"] == "high" and rows["5.19"]["score"] == 95
    assert rows["5.19"]["evidence"][0]["rule_id"] == "CF056"
    assert rows["5.6"]["status"] == "not applicable"
    set_policy(h, repo, {"project": {"type": "web-app", "workload": "high", "criticality": "customer-facing"}})
    body = h.cf("readiness", "--json", "--path", str(repo)).json()
    rows = {r["domain"]: r for r in body["domains"]}
    assert rows["5.5"]["relevance"] == "high"
    assert rows["5.13"]["score"] is None
    assert "Static change analysis" in h.cf("readiness", "--path", str(repo)).stdout


def test_readiness_failure_cannot_score(h, repo):
    (repo / "app/broken.py").write_text("def broken(")
    proc = h.cf("readiness", "--json", "--path", str(repo))
    assert proc.code != 0 and proc.json()["problems"]
    assert all(r["score"] is None for r in proc.json()["domains"])
