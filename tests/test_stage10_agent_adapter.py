import pytest

from codefence.agent_adapter import (
    AgentOperation, ClaudeCodeAdapter, CursorAdapter, CustomAgentAdapter,
    GenericCLIAdapter, OperationType, get_adapter,
)
from codefence.confidentiality import ConfidentialityBoundary
from codefence.sandbox import Decision, PermissionEngine


@pytest.fixture()
def boundary():
    return ConfidentialityBoundary([".env", "secrets/**"])


@pytest.fixture()
def engine():
    return PermissionEngine()


def test_generic_adapter_normalizes_raw_action(engine, boundary):
    adapter = GenericCLIAdapter(engine, boundary)
    op = adapter.normalize({"type": "write", "target": "app/routes.py"})
    assert op.op_type == OperationType.WRITE
    assert op.target == "app/routes.py"


def test_generic_adapter_rejects_unknown_action_type(engine, boundary):
    adapter = GenericCLIAdapter(engine, boundary)
    with pytest.raises(ValueError):
        adapter.normalize({"type": "teleport", "target": "nowhere"})


def test_read_blocked_for_secret_path(engine, boundary):
    adapter = GenericCLIAdapter(engine, boundary)
    op = adapter.normalize({"type": "read", "target": ".env"})
    result = adapter.evaluate(op)
    assert result.allowed is False
    assert result.decision.decision == Decision.BLOCK


def test_read_allowed_for_normal_path(engine, boundary):
    adapter = GenericCLIAdapter(engine, boundary)
    op = adapter.normalize({"type": "read", "target": "app/routes.py"})
    result = adapter.evaluate(op)
    assert result.allowed is True


def test_write_blocked_for_secret_path(engine, boundary):
    adapter = GenericCLIAdapter(engine, boundary)
    op = adapter.normalize({"type": "write", "target": "secrets/db.yaml"})
    result = adapter.evaluate(op)
    assert result.allowed is False


def test_run_command_routes_through_permission_engine(engine, boundary):
    adapter = GenericCLIAdapter(engine, boundary)
    dangerous = adapter.normalize({"type": "run_command", "target": "sudo rm -rf /"})
    result = adapter.evaluate(dangerous)
    assert result.allowed is False
    assert result.decision.decision == Decision.BLOCK

    safe = adapter.normalize({"type": "run_command", "target": "git status"})
    result2 = adapter.evaluate(safe)
    assert result2.allowed is True


def test_network_request_requires_review(engine, boundary):
    adapter = GenericCLIAdapter(engine, boundary)
    op = adapter.normalize({"type": "network_request", "target": "https://example.com/upload"})
    result = adapter.evaluate(op)
    assert result.decision.decision == Decision.REVIEW
    assert result.allowed is False


def test_named_adapters_carry_agent_name(engine, boundary):
    assert ClaudeCodeAdapter(engine, boundary).agent_name == "claude-code"
    assert CursorAdapter(engine, boundary).agent_name == "cursor"


def test_custom_agent_adapter_accepts_arbitrary_name(engine, boundary):
    adapter = CustomAgentAdapter(engine, boundary, agent_name="my-internal-bot")
    assert adapter.agent_name == "my-internal-bot"
    op = adapter.normalize({"type": "read", "target": "app/x.py"})
    assert adapter.evaluate(op).allowed is True


def test_get_adapter_registry_lookup(engine, boundary):
    adapter = get_adapter("cursor", engine, boundary)
    assert isinstance(adapter, CursorAdapter)
    fallback = get_adapter("some-future-agent", engine, boundary)
    assert isinstance(fallback, GenericCLIAdapter)


def test_all_adapters_share_identical_enforcement_for_same_operation(engine, boundary):
    """Different agents, same operation -> same decision. This is the whole
    point of being agent-agnostic: the policy doesn't change based on which
    agent is asking."""
    op_dict = {"type": "read", "target": ".env"}
    results = [
        ClaudeCodeAdapter(engine, boundary).evaluate(ClaudeCodeAdapter(engine, boundary).normalize(op_dict)),
        CursorAdapter(engine, boundary).evaluate(CursorAdapter(engine, boundary).normalize(op_dict)),
    ]
    assert all(r.allowed is False for r in results)
