"""
Agent Adapter interface (spec section 12.1: Agent-Agnostic).

Maps operations from different AI coding agents (Claude Code, Cursor,
Codex, Copilot, or a custom agent) into a common CodeFence operation format
so the Permission Engine and Confidentiality Boundary can enforce the same
rules regardless of which agent is doing the work.

This does not talk to any real agent's API/protocol yet — the spec's own
MVP scope (section 10) doesn't call for that. What's here is the seam a
real integration plugs into: a common `AgentOperation` shape, a base
`AgentAdapter` that routes every operation through the Permission Engine
and Confidentiality Boundary, and one concrete adapter (`GenericCLIAdapter`)
that works for any agent that just shells out commands and reads/writes
files -- which covers most current coding agents at the transport level.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable

from codefence.confidentiality import ConfidentialityBoundary, redact_for_audit
from codefence.network_control import NetworkPolicy, evaluate_network_request
from codefence.sandbox import CommandDecision, Decision, PermissionEngine


class OperationType(str, Enum):
    READ = "READ"
    WRITE = "WRITE"
    DELETE = "DELETE"
    RUN_COMMAND = "RUN_COMMAND"
    NETWORK_REQUEST = "NETWORK_REQUEST"
    INSTALL_DEPENDENCY = "INSTALL_DEPENDENCY"


@dataclass
class AgentOperation:
    op_type: OperationType
    target: str  # file path, command string, URL, or package name depending on op_type
    agent_name: str = "unknown"
    metadata: dict[str, Any] | None = None


@dataclass
class OperationResult:
    operation: AgentOperation
    decision: CommandDecision
    allowed: bool


class AgentAdapter:
    """Base class every agent-specific adapter subclasses. Subclasses only
    need to implement `normalize`, turning whatever shape their agent's own
    tool-call/action format uses into an `AgentOperation` -- everything
    else (permission evaluation, audit-worthy decisions) is shared here."""

    agent_name = "generic"

    def __init__(
        self,
        permission_engine: PermissionEngine,
        confidentiality: ConfidentialityBoundary,
        network_policy: NetworkPolicy | None = None,
        audit_log: Any = None,
        dependency_checker: "Callable[[str], bool] | None" = None,
        require_dependency_approval: bool = True,
        repo_root: str | None = None,
    ):
        self.permission_engine = permission_engine
        self.confidentiality = confidentiality
        self.network_policy = network_policy or NetworkPolicy()
        # Optional AuditLog-shaped object (anything with .record_event(event_type, detail)).
        # When provided, EVERY call to evaluate() is audited automatically --
        # this is the fix for a real gap: audit logging previously only
        # happened in the CLI's own wrapper around evaluate(), so a real
        # agent integration calling AgentAdapter directly as a library
        # (bypassing the CLI entirely) produced zero audit trail. The spec
        # treats the Audit System as foundational, not a CLI convenience,
        # so logging now lives at this layer instead.
        self.audit_log = audit_log
        # Optional callable: dependency_checker(package_name) -> True if
        # already declared in the repo's dependency manifest(s). When
        # unset, every package is treated as new/undeclared.
        self.dependency_checker = dependency_checker
        self.require_dependency_approval = require_dependency_approval
        # Optional repo root. When set, READ/WRITE/DELETE checks use
        # confidentiality.classify_on_disk (which also catches a symlink
        # resolving outside repo_root) instead of pure filename-pattern
        # classify_path/is_blocked. Without a repo_root, a symlink named
        # something innocuous that points outside the repository entirely
        # would pass a pattern check that has no way to know the path even
        # exists on disk, let alone where it actually points.
        self.repo_root = repo_root

    def normalize(self, raw_action: dict[str, Any]) -> AgentOperation:
        raise NotImplementedError

    def evaluate(self, operation: AgentOperation) -> OperationResult:
        if operation.op_type in (OperationType.READ,):
            decision = self._evaluate_read(operation.target)
        elif operation.op_type in (OperationType.WRITE, OperationType.DELETE):
            decision = self._evaluate_write(operation.target)
        elif operation.op_type == OperationType.RUN_COMMAND:
            decision = self.permission_engine.evaluate_command(operation.target)
        elif operation.op_type == OperationType.INSTALL_DEPENDENCY:
            decision = self._evaluate_install_dependency(operation.target)
        elif operation.op_type == OperationType.NETWORK_REQUEST:
            decision = self._evaluate_network(operation.target)
        else:  # pragma: no cover - exhaustive enum guard
            decision = CommandDecision(operation.target, Decision.REVIEW, "unrecognized operation type")

        result = OperationResult(operation=operation, decision=decision, allowed=decision.decision == Decision.ALLOW)

        if self.audit_log is not None:
            try:
                self.audit_log.record_event(
                    event_type="operation_check",
                    detail={
                        "agent": operation.agent_name,
                        "op_type": operation.op_type.value,
                        # Targets and reasons are persisted: strip secrets first.
                        "target": redact_for_audit(operation.target, self.confidentiality),
                        "decision": decision.decision.value,
                        "reason": redact_for_audit(decision.reason, self.confidentiality),
                    },
                )
            except Exception:
                pass  # audit logging is always best-effort; never blocks the check itself

        return result

    def _evaluate_read(self, rel_path: str) -> CommandDecision:
        if self.repo_root is not None:
            decision = self.confidentiality.classify_on_disk(self.repo_root, rel_path)
        else:
            decision = self.confidentiality.classify_path(rel_path)
        if not decision.allowed:
            return CommandDecision(f"read:{rel_path}", Decision.BLOCK, f"path classified {decision.classification.value}: {decision.matched_pattern}")
        return CommandDecision(f"read:{rel_path}", Decision.ALLOW, "path allowed by confidentiality policy")

    def _evaluate_write(self, rel_path: str) -> CommandDecision:
        # Deliberately uses this adapter's own confidentiality boundary
        # (the one actually passed to it) rather than
        # self.permission_engine.protected_read_boundary, which may be
        # configured differently or left unset -- every adapter must
        # enforce the same boundary regardless of how its PermissionEngine
        # happens to have been constructed.
        if self.repo_root is not None:
            decision = self.confidentiality.classify_on_disk(self.repo_root, rel_path)
        else:
            decision = self.confidentiality.classify_path(rel_path)
        if not decision.allowed:
            return CommandDecision(f"write:{rel_path}", Decision.BLOCK, f"path classified {decision.classification.value}: {decision.matched_pattern}")
        # Allowed by confidentiality: now WHERE (outside the repo needs a human) and WHAT (files that execute in CI, at
        # commit time or at the next test run need a human). See sandbox.write_scope_decision.
        from codefence.sandbox import write_scope_decision

        scope = write_scope_decision(rel_path, self.repo_root, self.permission_engine.review_write_patterns)
        if scope.decision != Decision.ALLOW:
            return scope
        return CommandDecision(f"write:{rel_path}", Decision.ALLOW, "path allowed by confidentiality policy")

    def _evaluate_network(self, url: str) -> CommandDecision:
        return evaluate_network_request(url, self.network_policy)

    def _evaluate_install_dependency(self, package_name: str) -> CommandDecision:
        """Distinct from RUN_COMMAND: this checks the *package* against the
        Minimal Change Engine's own notion of "already declared" (the same
        dependency-manifest lookup used at scan time), not against the
        generic command allow/deny patterns -- installing a package is a
        dependency-governance question, not a shell-safety question.

        The spec is validated FIRST. Only a plain requirement (name, extras,
        version specifiers) is judged by name; a URL, VCS source, local path,
        custom index, pip option or shell syntax is a different thing from the
        declared package of the same name, so it always needs a human -- even
        when approval is not otherwise required."""
        from codefence.dependencies import parse_requirement_spec

        req = parse_requirement_spec(package_name)
        if req.error or not req.name:
            return CommandDecision(
                f"install:{package_name}", Decision.REVIEW,
                f"'{package_name}' is not a plain package requirement ({req.error or 'no package name'}) — requires human review",
            )
        name = req.name
        already_declared = self.dependency_checker is not None and self.dependency_checker(name)
        if already_declared:
            return CommandDecision(
                f"install:{package_name}", Decision.ALLOW,
                f"'{name}' is already a declared dependency",
            )
        if not self.require_dependency_approval:
            return CommandDecision(
                f"install:{package_name}", Decision.ALLOW,
                "dependency approval not required by policy",
            )
        return CommandDecision(
            f"install:{package_name}", Decision.REVIEW,
            f"'{name}' is a new/undeclared dependency and requires approval per policy",
        )


class GenericCLIAdapter(AgentAdapter):
    """Works for any agent whose actions already look like
    {"type": "read"|"write"|"delete"|"run_command"|"network_request"|"install_dependency",
     "target": "..."}. This is the adapter Claude Code, Cursor, Codex, and
    Copilot can all be mapped onto via a thin translation layer, since they
    all bottom out in the same primitive operations at the OS level."""

    agent_name = "generic-cli"

    _TYPE_MAP = {
        "read": OperationType.READ,
        "write": OperationType.WRITE,
        "delete": OperationType.DELETE,
        "run_command": OperationType.RUN_COMMAND,
        "network_request": OperationType.NETWORK_REQUEST,
        "install_dependency": OperationType.INSTALL_DEPENDENCY,
    }

    def normalize(self, raw_action: dict[str, Any]) -> AgentOperation:
        raw_type = str(raw_action.get("type", "")).lower()
        if raw_type not in self._TYPE_MAP:
            raise ValueError(f"Unrecognized operation type: {raw_action.get('type')!r}")
        return AgentOperation(
            op_type=self._TYPE_MAP[raw_type],
            target=raw_action.get("target", ""),
            agent_name=raw_action.get("agent_name", self.agent_name),
            metadata=raw_action.get("metadata"),
        )


# --- Named per-agent adapters (spec 12.1). For the MVP these are thin,
# identical subclasses of GenericCLIAdapter: today's coding agents all
# bottom out in the same read/write/run-command/network primitives at the
# OS boundary, so no agent-specific translation logic exists yet. Splitting
# them out now (rather than one shared class) gives each agent its own seam
# to grow real protocol-specific normalization later without touching the
# others or the shared enforcement logic in AgentAdapter. ---

class ClaudeCodeAdapter(GenericCLIAdapter):
    agent_name = "claude-code"


class CursorAdapter(GenericCLIAdapter):
    agent_name = "cursor"


class CodexAdapter(GenericCLIAdapter):
    agent_name = "codex"


class CopilotAdapter(GenericCLIAdapter):
    agent_name = "copilot"


class GeminiCliAdapter(GenericCLIAdapter):
    agent_name = "gemini"


class CustomAgentAdapter(GenericCLIAdapter):
    """For any agent not covered above; agent_name is set per instance."""

    def __init__(
        self, permission_engine, confidentiality, agent_name: str = "custom",
        network_policy=None, audit_log=None, dependency_checker=None, require_dependency_approval=True,
        repo_root=None,
    ):
        super().__init__(
            permission_engine, confidentiality, network_policy=network_policy, audit_log=audit_log,
            dependency_checker=dependency_checker, require_dependency_approval=require_dependency_approval,
            repo_root=repo_root,
        )
        self.agent_name = agent_name


ADAPTER_REGISTRY: dict[str, type[GenericCLIAdapter]] = {
    "claude-code": ClaudeCodeAdapter,
    "cursor": CursorAdapter,
    "codex": CodexAdapter,
    "copilot": CopilotAdapter,
    "gemini": GeminiCliAdapter,
    "generic": GenericCLIAdapter,
}


def get_adapter(
    agent_name: str,
    permission_engine: PermissionEngine,
    confidentiality: ConfidentialityBoundary,
    network_policy: NetworkPolicy | None = None,
    audit_log: Any = None,
    dependency_checker: "Callable[[str], bool] | None" = None,
    require_dependency_approval: bool = True,
    repo_root: str | None = None,
) -> GenericCLIAdapter:
    adapter_cls = ADAPTER_REGISTRY.get(agent_name.lower(), GenericCLIAdapter)
    return adapter_cls(
        permission_engine, confidentiality, network_policy=network_policy, audit_log=audit_log,
        dependency_checker=dependency_checker, require_dependency_approval=require_dependency_approval,
        repo_root=repo_root,
    )
