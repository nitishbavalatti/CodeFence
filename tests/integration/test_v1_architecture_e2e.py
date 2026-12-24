"""Architecture guard and policy validation through the real CLI against real git repositories."""

from codefence.exitcodes import JSON_SCHEMA_VERSION
import json

import yaml

from .harness import Harness
from .test_v1_failsafe import set_policy

LAYERS = [
    {"name": "api", "paths": ["app/api/**"], "may_import": ["service"]},
    {"name": "service", "paths": ["app/service/**"], "may_import": []},
    {"name": "db", "paths": ["app/db/**"], "may_import": []},
]
FILES = {
    "app/__init__.py": "", "app/api/__init__.py": "", "app/api/routes.py": "from app.service import users\n",
    "app/service/__init__.py": "", "app/service/users.py": "X = 1\n", "app/db/__init__.py": "", "app/db/models.py": "Y = 1\n",
    "tests/test_x.py": "def test_x():\n    assert True\n",
}


def findings(proc, rule):
    return [f for f in proc.json()["findings"]["rule_findings"] if f["rule_id"] == rule]


def test_layering_violation_revises_and_is_suppressible_with_reason(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    set_policy(h, repo, {"architecture": {"layers": LAYERS}})
    (repo / "app/api/routes.py").write_text("from app.service import users\nfrom app.db import models\n")
    (repo / "tests/test_x.py").write_text("def test_x():\n    assert 1\n")
    p = h.cf("scan", "--json", "--path", str(repo))
    assert p.code == 2 and p.json()["decision"] == "REVISE"
    f = findings(p, "CF014")
    assert len(f) == 1 and f[0]["file"] == "app/api/routes.py" and "app/db/models.py" in f[0]["message"]
    fp = f[0]["fingerprint"]

    # fingerprint is stable when unrelated lines are added above the import
    (repo / "app/api/routes.py").write_text("# comment\n\nZ = 1\nfrom app.service import users\nfrom app.db import models\n")
    assert findings(h.cf("scan", "--json", "--path", str(repo)), "CF014")[0]["fingerprint"] == fp

    ig = h.cf("ignore", "CF014", "--fingerprint", fp, "--reason", "legacy route, tracked in #12", "--path", str(repo))
    assert ig.code == 0, ig.out
    after = h.cf("scan", "--json", "--trust-working-tree-exceptions", "--path", str(repo))
    assert findings(after, "CF014") == []
    assert after.json()["findings"]["suppressed_findings"][0]["suppression"]["reason"].startswith("legacy")


def test_cycle_is_reported_and_lazy_import_fixes_it(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {"pkg/__init__.py": "", "pkg/a.py": "X = 1\n", "pkg/b.py": "Y = 1\n", "README.md": "x\n"})
    (repo / "pkg/a.py").write_text("from pkg import b\n")
    (repo / "pkg/b.py").write_text("from pkg import a\n")
    p = h.cf("scan", "--json", "--path", str(repo))
    assert len(findings(p, "CF015")) == 2 and p.code == 2
    (repo / "pkg/b.py").write_text("def f():\n    from pkg import a\n    return a\n")
    assert findings(h.cf("scan", "--json", "--path", str(repo)), "CF015") == []


def test_drift_checked_only_against_a_committed_snapshot(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    loosened = [
        {"name": "api", "paths": ["app/api/**"], "may_import": ["service", "db"]},
        {"name": "service", "paths": ["app/service/**"], "may_import": ["db"]},      # so the new edge is not CF014
        {"name": "db", "paths": ["app/db/**"], "may_import": []},
    ]
    set_policy(h, repo, {"architecture": {"layers": loosened}})
    snap = h.cf("architecture", "snapshot", "--path", str(repo))                   # NOT committed yet
    assert snap.code == 0, snap.out
    (repo / "app/service/users.py").write_text("from app.db import models\n")     # the new dependency edge

    # snapshot only in the working tree: NOT trusted, and the report says so
    p = h.cf("scan", "--json", "--path", str(repo))
    assert findings(p, "CF016") == []
    assert any("exists only in the working tree" in r for r in p.json()["reasons"])

    # a human reviews and commits the snapshot (taken BEFORE the new edge existed), edit still uncommitted
    h.git(repo, "add", "-f", ".codefence/architecture.json")
    h.git(repo, "commit", "-qm", "approve snapshot")
    p = h.cf("scan", "--json", "--path", str(repo))
    f = findings(p, "CF016")
    assert len(f) == 1 and "layer:service → layer:db" in f[0]["message"], p.out
    assert p.code == 2

    # an EXISTING edge (api -> service) is not drift
    (repo / "app/service/users.py").write_text("X = 1\n")
    (repo / "app/api/routes.py").write_text("from app.service import users\n# touched\n")
    assert findings(h.cf("scan", "--json", "--path", str(repo)), "CF016") == []


def test_agent_cannot_approve_its_own_drift_by_editing_the_snapshot(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    h.cf("architecture", "snapshot", "--path", str(repo))
    h.git(repo, "add", "-f", ".codefence/architecture.json")
    h.git(repo, "commit", "-qm", "snapshot")
    (repo / "app/service/users.py").write_text("from app.db import models\n")
    assert len(findings(h.cf("scan", "--json", "--path", str(repo)), "CF016")) == 1
    # the "agent" now regenerates the snapshot in the working tree to include its new edge
    h.cf("architecture", "snapshot", "--path", str(repo))
    assert len(findings(h.cf("scan", "--json", "--path", str(repo)), "CF016")) == 1      # still flagged
    # an explicit local choice by whoever runs the CLI is honoured
    assert findings(h.cf("scan", "--json", "--trust-working-tree-exceptions", "--path", str(repo)), "CF016") == []


def test_corrupt_committed_snapshot_is_a_revise_not_a_silent_pass(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    (repo / ".codefence" / "architecture.json").write_text("{ this is not json")
    h.git(repo, "add", "-f", ".codefence/architecture.json")
    h.git(repo, "commit", "-qm", "bad snapshot")
    (repo / "app/service/users.py").write_text("X = 2\n")
    p = h.cf("scan", "--json", "--path", str(repo))
    assert p.json()["decision"] == "REVISE"
    assert any("Architecture check did not run" in r for r in p.json()["reasons"])


def test_invalid_policy_value_fails_closed_with_exit_3_and_names_the_key(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    pol = repo / ".codefence" / "policy.yaml"
    data = yaml.safe_load(pol.read_text())
    data["security"]["fail_on_severity"] = "hgih"
    pol.write_text(yaml.safe_dump(data))
    h.commit_all(repo, "typo")
    p = h.cf("scan", "--json", "--path", str(repo))
    assert p.code == 3
    body = p.json()
    assert body["decision"] == "REJECT" and body["error"]["kind"] == "config"
    assert "security.fail_on_severity" in body["error"]["message"] and "hgih" in body["error"]["message"]
    assert body["schema_version"] == JSON_SCHEMA_VERSION


def test_unknown_policy_key_is_a_visible_warning_not_an_error(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    pol = repo / ".codefence" / "policy.yaml"
    data = yaml.safe_load(pol.read_text())
    data["security"]["fail_on_severty"] = "high"
    pol.write_text(yaml.safe_dump(data))
    h.commit_all(repo, "typo")
    (repo / "app/service/users.py").write_text("X = 3\n")
    p = h.cf("scan", "--json", "--path", str(repo))
    assert p.code in (0, 2)
    assert any("Policy warning" in r and "fail_on_severty" in r for r in p.json()["reasons"])


def test_malformed_layers_in_policy_is_rejected_not_ignored(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    set_policy(h, repo, {"architecture": {"layers": [{"name": "api", "paths": ["app/api/**"], "may_import": ["nope"]}]}})
    p = h.cf("scan", "--json", "--path", str(repo))
    assert p.code == 3 and "unknown layer 'nope'" in json.dumps(p.json())
