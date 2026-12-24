"""docs/AGENT_MEDIATION.md states that no adapter parses its agent's payload. Keep that statement true or force a doc update."""

import pathlib

from codefence import agent_adapter as aa

DOC = (pathlib.Path(__file__).resolve().parent.parent / "docs" / "AGENT_MEDIATION.md").read_text(encoding="utf-8")
NAMED = [aa.ClaudeCodeAdapter, aa.CursorAdapter, aa.CodexAdapter, aa.CopilotAdapter]


def test_named_adapters_still_have_no_agent_specific_translation():
    for cls in NAMED:
        own = set(vars(cls)) - {"__module__", "__doc__", "agent_name", "__qualname__"}
        assert not own, f"{cls.__name__} now defines {sorted(own)}: update docs/AGENT_MEDIATION.md section 4 (payload parsing)"
        assert cls.normalize is aa.GenericCLIAdapter.normalize


def test_the_doc_covers_every_operation_and_every_agent():
    ops = {o.name for o in aa.OperationType}
    assert ops == {"READ", "WRITE", "DELETE", "RUN_COMMAND", "NETWORK_REQUEST", "INSTALL_DEPENDENCY"}
    for op in ("READ", "WRITE", "DELETE", "RUN COMMAND", "NETWORK REQUEST", "INSTALL DEPENDENCY"):
        assert op in DOC
    for agent in ("Claude Code", "Cursor", "Codex", "Copilot", "Custom"):
        assert agent in DOC


def test_the_doc_carries_the_exit_code_warning_and_a_date():
    assert "exit-code trap" in DOC.lower() and "fail-open" in DOC and "Do not call `cf check-*` directly" in DOC
    assert "2026-12-11" in DOC


def test_readme_links_to_the_disclosure():
    readme = (pathlib.Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    assert "docs/AGENT_MEDIATION.md" in readme


def test_the_doc_does_not_claim_real_agent_verification_the_project_has_not_done():
    """The bridge is tested with simulated payloads only. Flip this deliberately, with evidence, when that changes."""
    assert "not verified against any real agent" in DOC
    assert "simulated" in DOC
    rows = [ln for ln in DOC.splitlines() if ln.startswith("| Claude Code |") or ln.startswith("| Cursor |")
            or ln.startswith("| Codex CLI |") or ln.startswith("| GitHub Copilot |")
            or ln.startswith("| Gemini CLI |")]
    assert len(rows) == 5 and all(r.rstrip().endswith("**no** |") for r in rows)


def test_doctor_disclosure_matches_every_bridge_and_operation():
    from codefence import doctor, hook_bridge
    matrix = doctor.mediation()
    assert set(matrix) == {*hook_bridge.AGENTS, "cf"}
    assert doctor.mediation_table() in DOC
    for agent, row in matrix.items():
        assert set(row["operations"]) == {op.name.replace("_", " ") for op in aa.OperationType}
        if agent != "cf":
            assert "mediated" not in row["operations"].values()
            assert row["operations"]["INSTALL DEPENDENCY"] == "not mediated"
