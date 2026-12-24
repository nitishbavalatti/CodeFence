"""
Evaluation (spec section 15).

Spec section 15 lists metrics to track and says to "run the same coding
tasks with and without CodeFence and compare the results." This module
builds the first half -- aggregating the metrics CodeFence itself
observes across every scan it has run for a repo, using the audit trail
`pipeline.py` already writes (see the granular fields added to the
`scan_decision` event). It deliberately does NOT attempt the second half
automatically: CodeFence cannot run itself and simultaneously not run
itself on the same task to produce a true with/without comparison. What
it provides is the metrics half of that comparison -- run the same task
in two clones (one gated by CodeFence, one not) and compare their
`cf report` output, or a before/after policy change on the same repo.

Honest limitation on "number of agent iterations": CodeFence has no
concept of a "task" or "session" grouping scans together (there's no
task-tracking anywhere else in this codebase either), so this reports
total scan count as a rough proxy, explicitly labeled as such, rather
than pretending to know how many times a single task was revised.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class EvaluationSummary:
    total_scans: int = 0
    decisions: dict[str, int] = field(default_factory=lambda: {"APPROVE": 0, "REVISE": 0, "REJECT": 0})
    total_files_changed: int = 0
    total_lines_added: int = 0
    total_lines_removed: int = 0
    total_vulnerabilities: int = 0
    total_secrets_detected: int = 0
    total_missing_auth: int = 0
    total_duplications: int = 0
    total_unnecessary_dependencies: int = 0
    total_complexity_violations: int = 0
    total_tests_failed: int = 0
    total_tests_errored: int = 0
    total_test_coverage_gaps: int = 0
    total_blocked_access_attempts: int = 0
    scans_by_agent: dict[str, int] = field(default_factory=dict)

    @property
    def approval_rate(self) -> float | None:
        if self.total_scans == 0:
            return None
        return self.decisions.get("APPROVE", 0) / self.total_scans

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_scans": self.total_scans,
            "decisions": dict(self.decisions),
            "approval_rate": self.approval_rate,
            "files_changed": self.total_files_changed,
            "lines_added": self.total_lines_added,
            "lines_removed": self.total_lines_removed,
            "vulnerabilities_introduced": self.total_vulnerabilities,
            "secrets_detected": self.total_secrets_detected,
            "missing_auth_findings": self.total_missing_auth,
            "architecture_duplications": self.total_duplications,
            "unnecessary_dependencies": self.total_unnecessary_dependencies,
            "complexity_violations": self.total_complexity_violations,
            "tests_failed": self.total_tests_failed,
            "tests_errored": self.total_tests_errored,
            "test_coverage_gaps": self.total_test_coverage_gaps,
            "blocked_secret_confidential_access_attempts": self.total_blocked_access_attempts,
            "scans_by_agent": dict(self.scans_by_agent),
        }

    def render_text(self) -> str:
        lines = [
            f"CodeFence Evaluation Summary ({self.total_scans} scan(s) recorded)",
            "",
            "Decisions:",
            f"  APPROVE: {self.decisions.get('APPROVE', 0)}   "
            f"REVISE: {self.decisions.get('REVISE', 0)}   "
            f"REJECT: {self.decisions.get('REJECT', 0)}",
        ]
        if self.approval_rate is not None:
            lines.append(f"  Approval rate: {self.approval_rate:.0%}")
        lines += [
            "",
            "Change volume:",
            f"  Files changed (cumulative): {self.total_files_changed}",
            f"  Lines added: {self.total_lines_added}   Lines removed: {self.total_lines_removed}",
            "",
            "Findings (spec section 15 metrics):",
            f"  Vulnerabilities introduced:        {self.total_vulnerabilities}",
            f"  Secrets detected:                  {self.total_secrets_detected}",
            f"  Missing-authorization findings:    {self.total_missing_auth}",
            f"  Architecture violations (dupes):   {self.total_duplications}",
            f"  Unnecessary dependencies:           {self.total_unnecessary_dependencies}",
            f"  Complexity violations:              {self.total_complexity_violations}",
            f"  Test failures / errors:             {self.total_tests_failed} / {self.total_tests_errored}",
            f"  Test coverage gaps flagged:          {self.total_test_coverage_gaps}",
            f"  Blocked secret/confidential access:  {self.total_blocked_access_attempts}",
        ]
        if self.scans_by_agent:
            lines.append("")
            lines.append("Scans by agent:")
            for agent, count in sorted(self.scans_by_agent.items(), key=lambda kv: -kv[1]):
                lines.append(f"  {agent}: {count}")
        lines += [
            "",
            "Note: 'total_scans' is a rough proxy for agent iterations -- CodeFence",
            "does not group scans into tasks/sessions, so this counts every scan run,",
            "not how many times any single task specifically was revised and resubmitted.",
        ]
        return "\n".join(lines)


def aggregate_evaluation(events: list[dict[str, Any]]) -> EvaluationSummary:
    """Build an EvaluationSummary from a repo's full audit event history
    (as returned by AuditLog.all_events() / PostgresAuditLog.all_events())."""
    summary = EvaluationSummary()

    for event in events:
        detail = event.get("detail", {})
        if event.get("event_type") == "scan_decision":
            summary.total_scans += 1
            verdict = detail.get("verdict")
            if verdict in summary.decisions:
                summary.decisions[verdict] += 1
            summary.total_files_changed += detail.get("num_files_changed", 0)
            summary.total_lines_added += detail.get("lines_added", 0)
            summary.total_lines_removed += detail.get("lines_removed", 0)
            summary.total_vulnerabilities += detail.get("num_vulnerabilities", 0)
            summary.total_secrets_detected += detail.get("num_secrets_detected", 0)
            summary.total_missing_auth += detail.get("num_missing_auth", 0)
            summary.total_duplications += detail.get("num_duplications", 0)
            summary.total_unnecessary_dependencies += detail.get("num_unnecessary_dependencies", 0)
            summary.total_complexity_violations += detail.get("num_complexity_violations", 0)
            summary.total_tests_failed += detail.get("tests_failed", 0)
            summary.total_tests_errored += detail.get("tests_errored", 0)
            summary.total_test_coverage_gaps += detail.get("num_test_coverage_gaps", 0)
            agent = detail.get("agent", "unknown")
            summary.scans_by_agent[agent] = summary.scans_by_agent.get(agent, 0) + 1
        elif event.get("event_type") == "blocked_access":
            summary.total_blocked_access_attempts += 1
        elif event.get("event_type") == "operation_check" and detail.get("decision") == "BLOCK" and detail.get("op_type") in ("READ", "WRITE", "DELETE"):
            # A blocked pre-action confidentiality check (check-read/
            # check-write) is the same underlying event as a blocked_access
            # event from cf scan -- an agent tried to touch something
            # confidential and CodeFence stopped it -- just recorded at a
            # different point in the workflow. Both count toward the
            # spec's "blocked secret/confidential access attempts" metric.
            # RUN_COMMAND/NETWORK_REQUEST blocks are a different category
            # (sandbox/network control, not confidentiality) and are not
            # counted here.
            summary.total_blocked_access_attempts += 1

    return summary
