"""Findings baseline: adopt on a legacy repo, fail only on NEW findings -- and never let it become a loophole."""

import json

from codefence.baseline import BaselineEntry, parse_baseline, serialise

from .harness import SECRET_LINE

COMPLEX = "def legacy(x):\n" + "".join(f"    if x == {i}:\n        return {i}\n" for i in range(14)) + "    return -1\n"
# Equally complex, but deliberately NOT a renamed copy of COMPLEX (a renamed copy is a CF005 duplicate now).
COMPLEX_2 = "def other_legacy(y):\n" + "".join(f"    if y < {i * 3}:\n        return 'v{i}'\n" for i in range(14)) + "    return None\n"
FILES = {"app/__init__.py": "", "app/legacy.py": COMPLEX, "README.md": "x\n"}


def rules(proc, key="rule_findings"):
    return sorted(f["rule_id"] for f in proc.json()["findings"][key])


def grow(text):
    """One more branch in the legacy function: it was already over the limit, and this makes it worse."""
    return text.replace("    return -1\n", "    if x == 99:\n        return 99\n    return -1\n")


def touch(repo, rel="app/legacy.py", extra=None):
    """Edit the lines a legacy finding lives on (findings are scoped to what a change ADDED, so merely appending a
    comment to a file would no longer re-report its old problems)."""
    p = repo / rel
    text = p.read_text()
    if rel == "app/legacy.py":
        p.write_text(grow(text))                                                # makes the complex function MORE complex
    else:
        head, _, rest = text.partition("=")
        p.write_text(head + "2 =" + rest)                                      # rewrites the secret-bearing line itself


def commit_baseline(h, repo):
    h.git(repo, "add", "-f", ".codefence/baseline.json")
    h.git(repo, "commit", "-qm", "adopt baseline")


def test_legacy_findings_stop_blocking_but_new_ones_still_do(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    touch(repo)
    before = h.cf("scan", "--json", "--path", str(repo))
    assert before.code == 2 and rules(before) == ["CF011"]

    created = h.cf("baseline", "create", "--path", str(repo))
    assert created.code == 0 and "Baselined 1 existing finding" in created.out, created.out
    commit_baseline(h, repo)

    after = h.cf("scan", "--json", "--path", str(repo))
    assert after.code == 0 and after.json()["decision"] == "APPROVE"
    assert rules(after) == [] and rules(after, "baselined_findings") == ["CF011"]
    assert after.json()["findings"]["baseline"] == {"status": "committed", "entries": 1, "matched": 1, "problems": []}
    assert any("pre-existing finding" in r for r in after.json()["reasons"])

    # a NEW complex function in a new file is not in the baseline
    (repo / "app" / "fresh.py").write_text(COMPLEX_2)
    new = h.cf("scan", "--json", "--path", str(repo))
    assert new.code == 2 and rules(new) == ["CF011"] and rules(new, "baselined_findings") == ["CF011"]


def test_no_baseline_flag_counts_everything_again(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    h.cf("baseline", "create", "--path", str(repo))
    commit_baseline(h, repo)
    touch(repo)
    assert h.cf("scan", "--json", "--path", str(repo)).code == 0
    full = h.cf("scan", "--json", "--no-baseline", "--path", str(repo))
    assert full.code == 2 and rules(full) == ["CF011"]


def test_baselined_fingerprint_survives_line_shifts(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    h.cf("baseline", "create", "--path", str(repo))
    commit_baseline(h, repo)
    (repo / "app/legacy.py").write_text("import os\n\n\nVALUE = 1\n\n" + grow(COMPLEX))
    p = h.cf("scan", "--json", "--path", str(repo))
    assert p.code == 0 and rules(p, "baselined_findings") == ["CF011"]


def test_uncommitted_baseline_is_not_applied(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    h.cf("baseline", "create", "--path", str(repo))        # created but NOT committed
    touch(repo)
    p = h.cf("scan", "--json", "--path", str(repo))
    assert p.code == 2 and rules(p) == ["CF011"]
    assert p.json()["findings"]["baseline"]["status"] in ("pending",)
    assert any("exists only in the working tree" in r for r in p.json()["reasons"])
    # a deliberate local choice is honoured
    assert h.cf("scan", "--json", "--trust-working-tree-exceptions", "--path", str(repo)).code == 0


def test_agent_cannot_hide_its_new_finding_by_regenerating_the_baseline(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    h.cf("baseline", "create", "--path", str(repo))
    commit_baseline(h, repo)                               # reviewed baseline: just the legacy finding
    (repo / "app" / "fresh.py").write_text(COMPLEX_2)      # the "agent" adds a new problem...
    h.cf("baseline", "create", "--force", "--path", str(repo))   # ...and re-baselines the working tree
    p = h.cf("scan", "--json", "--path", str(repo))
    assert p.code == 2 and rules(p) == ["CF011"], p.out


def test_hard_boundaries_are_never_baselined(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {**FILES, "app/leak.py": SECRET_LINE})
    created = h.cf("baseline", "create", "--path", str(repo))
    assert created.code == 0
    assert "can NEVER be baselined" in created.stderr and "CF001" in created.stderr
    data = json.loads((repo / ".codefence" / "baseline.json").read_text())
    assert all(e["rule"] != "CF001" for e in data["entries"])
    commit_baseline(h, repo)
    touch(repo, "app/leak.py")
    p = h.cf("scan", "--json", "--path", str(repo))
    assert p.code == 1 and p.json()["decision"] == "REJECT" and "CF001" in rules(p)


def test_a_hand_written_baseline_entry_for_a_hard_boundary_is_rejected(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {**FILES, "app/leak.py": SECRET_LINE})
    touch(repo, "app/leak.py")
    first = h.cf("scan", "--json", "--path", str(repo)).json()
    fp = [f for f in first["findings"]["rule_findings"] if f["rule_id"] == "CF001"][0]["fingerprint"]
    (repo / ".codefence" / "baseline.json").write_text(
        json.dumps({"format": 1, "entries": [{"rule": "CF001", "fingerprint": fp}]}))
    commit_baseline(h, repo)
    p = h.cf("scan", "--json", "--path", str(repo))
    assert p.code == 1 and "CF001" in rules(p)
    assert any("can never be baselined" in r for r in p.json()["reasons"])


def test_update_prunes_resolved_entries_but_does_not_add_without_flag(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", {**FILES, "app/legacy2.py": COMPLEX_2})
    h.cf("baseline", "create", "--path", str(repo))
    commit_baseline(h, repo)
    entries = lambda: json.loads((repo / ".codefence" / "baseline.json").read_text())["entries"]
    assert len(entries()) == 2

    (repo / "app/legacy2.py").write_text("def other_legacy(x):\n    return x\n")        # fixed
    (repo / "app" / "fresh.py").write_text(COMPLEX.replace("legacy", "brand_new"))        # new
    up = h.cf("baseline", "update", "--path", str(repo))
    assert up.code == 0 and "1 resolved" in up.out and "NOT in the baseline" in up.out, up.out
    assert [e["file"] for e in entries()] == ["app/legacy.py"]

    up = h.cf("baseline", "update", "--add-new", "--path", str(repo))
    assert up.code == 0 and "1 added" in up.out
    assert sorted(e["file"] for e in entries()) == ["app/fresh.py", "app/legacy.py"]


def test_create_refuses_to_overwrite_without_force(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    assert h.cf("baseline", "create", "--path", str(repo)).code == 0
    again = h.cf("baseline", "create", "--path", str(repo))
    assert again.code == 3 and "already exists" in again.stderr
    assert h.cf("baseline", "create", "--force", "--path", str(repo)).code == 0


def test_baseline_diff_reports_new_and_resolved_with_exit_codes(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    h.cf("baseline", "create", "--path", str(repo))
    commit_baseline(h, repo)
    clean = h.cf("baseline", "diff", "--json", "--path", str(repo))
    assert clean.code == 0 and clean.json()["unchanged"] == 1 and clean.json()["new"] == []
    (repo / "app" / "fresh.py").write_text(COMPLEX_2)
    (repo / "app" / "legacy.py").write_text("def legacy(x):\n    return x\n")
    d = h.cf("baseline", "diff", "--json", "--path", str(repo))
    assert d.code == 2 and len(d.json()["new"]) == 1 and len(d.json()["resolved"]) == 1


def test_corrupt_committed_baseline_baselines_nothing_and_says_so(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    (repo / ".codefence" / "baseline.json").write_text("{ nope")
    commit_baseline(h, repo)
    touch(repo)
    p = h.cf("scan", "--json", "--path", str(repo))
    assert p.code == 2 and rules(p) == ["CF011"]
    assert p.json()["findings"]["baseline"]["status"] == "invalid"
    assert any("baseline" in r and "unusable" in r for r in p.json()["reasons"])


def test_change_shaped_rules_are_not_baselinable(h, tmp_path):
    repo = h.make_repo(tmp_path / "r", FILES)
    for i in range(5):
        (repo / f"n{i}.py").write_text(f"V{i} = 1\n")
    scan = h.cf("scan", "--json", "--path", str(repo))
    assert "CF004" in rules(scan)
    h.cf("baseline", "create", "--path", str(repo))
    data = json.loads((repo / ".codefence" / "baseline.json").read_text())
    assert all(e["rule"] not in ("CF003", "CF004") for e in data["entries"])


# ------------------------------------------------------------------ parsing (unit level)

def test_parse_accepts_roundtrip_and_drops_bad_entries_individually():
    good = BaselineEntry("CF011", "0123456789abcdef", "a.py", "msg")
    entries, problems = parse_baseline(serialise([good]))
    assert entries == [good] and problems == []

    doc = {"format": 1, "entries": [
        {"rule": "CF011", "fingerprint": "0123456789abcdef"},
        {"rule": "CF999", "fingerprint": "0123456789abcdef"},          # unknown rule
        {"rule": "CF001", "fingerprint": "0123456789abcdef"},          # hard boundary
        {"rule": "CF004", "fingerprint": "0123456789abcdef"},          # change-shaped
        {"rule": "CF011", "fingerprint": "XYZ"},                       # bad fingerprint
        {"rule": "CF011", "fingerprint": "0123456789ABCDEF"},          # upper-case: not what we emit
        {"rule": "CF011", "fingerprint": "0123456789abcdef", "glob": "*"},   # unknown key (no wildcards!)
        "garbage", 7,
    ]}
    entries, problems = parse_baseline(json.dumps(doc))
    assert [e.rule for e in entries] == ["CF011"] and len(problems) == 8


def test_parse_rejects_wrong_container_shapes():
    for bad in ["", "nope", "[]", '{"format": 2, "entries": []}', '{"format": 1}', '{"format": 1, "entries": {}}']:
        assert parse_baseline(bad)[0] is None, bad


def test_serialise_is_deterministic_and_deduplicated():
    a = BaselineEntry("CF011", "aaaaaaaaaaaaaaaa", "z.py")
    b = BaselineEntry("CF005", "bbbbbbbbbbbbbbbb", "a.py")
    assert serialise([a, b, a]) == serialise([b, a])


# ------------------------------------------------------------------ SARIF

def test_sarif_marks_baselined_findings_unchanged_and_new_ones_new_and_validates(h, tmp_path):
    import os

    import pytest

    jsonschema = pytest.importorskip("jsonschema")
    schema = json.load(open(os.path.join(os.path.dirname(__file__), "..", "data", "sarif-schema-2.1.0.json")))

    repo = h.make_repo(tmp_path / "r", FILES)
    h.cf("baseline", "create", "--path", str(repo))
    commit_baseline(h, repo)
    touch(repo)
    (repo / "app" / "fresh.py").write_text(COMPLEX_2)
    out = tmp_path / "out.sarif"
    h.cf("scan", "--sarif", str(out), "--path", str(repo))
    doc = json.loads(out.read_text())
    jsonschema.Draft7Validator(schema).validate(doc)
    results = doc["runs"][0]["results"]
    by_state = {r["baselineState"]: r for r in results}
    assert set(by_state) == {"new", "unchanged"}
    assert "app/fresh.py" in by_state["new"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert "suppressions" not in by_state["new"]
    assert by_state["unchanged"]["suppressions"][0]["properties"]["source"] == "baseline"
    fps = [r["partialFingerprints"]["codefence/v1"] for r in results]
    assert len(set(fps)) == len(fps)
