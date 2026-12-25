"""
The full validation pipeline — the Decision Engine's entrypoint, and what
`cf scan` / `cf check` / `cf run` actually call.

Developer -> AI Coding Agent -> Proposed Changes -> CodeFence
  -> Context/Confidentiality check
  -> Repository Intelligence (Architecture Graph)
  -> Minimal Change Engine (duplication, new deps, scope)
  -> Security Engine (SAST, secrets, missing auth)
  -> Test Engine (run tests, check coverage)
  -> LLM Reviewer (optional, advisory)
  -> Decision Engine -> APPROVE / REVISE / REJECT
  -> Audit System (every run is logged)
"""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field
from typing import Any, Iterable

from codefence.audit import get_audit_log
from codefence.baseline import BASELINE_REL, apply_baseline, load_baseline
from codefence.change_engine import run_minimal_change_engine
from codefence.confidentiality import ConfidentialityBoundary
from codefence.config import DEFAULT_LLM_SECONDS, CodeFenceConfig
from codefence.decision_engine import Decision, make_decision, render_feedback  # noqa: F401  (re-exported)
from codefence.findings import build_findings
from codefence.git_integration import build_llm_safe_patch, get_diff, has_commits, is_git_repo, ref_exists
from codefence.llm_reviewer import ReviewVerdict, review_with_llm
from codefence.security_engine import run_security_engine
from codefence.suppression import (
    apply_exceptions, load_exception_set, remove_suppressed_from_reports, summarize_suppressed,
)
from codefence.test_engine import TestRunReport, check_test_coverage_for_new_routes, run_tests


def printable(text: object) -> str:
    """Make text safe to print to a terminal: control characters (ESC sequences
    that clear the screen or forge output), C1 controls, and bidi overrides are
    shown as visible `\\xNN` / `\\uNNNN` escapes instead of being interpreted.
    A file name can legally contain all of them on Linux. Newline and tab stay."""
    out = []
    for ch in str(text):
        if ch in "\n\t" or ch.isprintable():
            out.append(ch)
        else:
            out.append(f"\\x{ord(ch):02x}" if ord(ch) < 256 else f"\\u{ord(ch):04x}")
    return "".join(out)


def format_finding_line(f: dict[str, Any]) -> str:
    """One finding as `CF005 [warning] path:line — message (fp ...)`."""
    where = ""
    if f.get("file"):
        where = f" {f['file']}" + (f":{f['line']}" if f.get("line") else "")
    return f"{f['rule_id']} [{f['level']}]{where} — {f['message']} (fp {f['fingerprint']})"


@dataclass
class ValidationResult:
    decision: str
    reasons: list[str] = field(default_factory=list)
    findings: dict[str, Any] = field(default_factory=dict)
    # Set when the REJECT is "CodeFence could not evaluate this" (bad input/config) rather than
    # "the change was evaluated and blocked". Fail-closed either way; the CLI maps it to exit 3.
    error_kind: str | None = None

    def to_dict(self) -> dict[str, Any]:
        from codefence.exitcodes import JSON_SCHEMA_VERSION

        return {
            "schema_version": JSON_SCHEMA_VERSION,
            "decision": self.decision,
            "reasons": self.reasons,
            "error": {"kind": self.error_kind, "message": self.reasons[0] if self.reasons else ""}
                     if self.error_kind else None,
            "findings": self.findings,
        }

    @property
    def exit_code(self) -> int:
        from codefence import exitcodes

        if self.error_kind:
            return exitcodes.CONFIG_ERROR
        return exitcodes.DECISION_EXIT.get(self.decision, exitcodes.REJECT)

    def render_text(self) -> str:
        llm = self.findings.get("llm_review") or {}
        status = llm.get("status")
        if llm.get("ran"):
            suggestion = llm.get("suggested_decision") or "none"
            review = f"ran ({llm.get('provider') or 'unknown provider'}, suggested decision: {suggestion})"
        elif not llm or status in ("disabled", "unconfigured"):
            review = "skipped"
            if llm.get("skipped_reason"):
                review += f" ({llm['skipped_reason']})"
        else:
            reason = llm.get("skipped_reason") or "no reason provided"
            kind = f" ({status})" if status and status != "failed" else ""
            review = f"failed{kind}: {reason}"
        lines = [f"CodeFence decision: {self.decision}", f"AI review (advisory): {review}", ""]
        tests = self.findings.get("structured_findings", {}).get("test_result", {})
        if tests.get("interpreter"):
            lines.append(f"Test interpreter: {tests['interpreter']}")
        if self.reasons:
            lines.append("Reasons:")
            for r in self.reasons:
                lines.append(f"  - {r}")
        policy = self.findings.get("policy") or {}
        if policy.get("source") == "working-tree-uncommitted" and policy.get("note"):
            lines.append("")
            lines.append(f"Policy: {policy['note']}")
        elif policy.get("source") == "working-tree-trusted":
            lines.append("")
            lines.append("Policy: using the WORKING-TREE policy because --trust-working-tree-policy was passed "
                         "(not the reviewed, committed one).")
        rule_findings = self.findings.get("rule_findings", [])
        if rule_findings:
            lines.append("")
            lines.append("Findings:")
            for f in rule_findings:
                lines.append("  " + format_finding_line(f))
        suppressed = self.findings.get("suppressed_findings", [])
        if suppressed:
            lines.append("")
            lines.append("Suppressed (accepted risk — still listed, never hidden):")
            for f in suppressed:
                lines.append("  " + format_finding_line(f) + f"\n      reason: {f['suppression']['reason']}"
                             + (f" (expires {f['suppression']['expires']})" if f["suppression"].get("expires") else ""))
        baselined = self.findings.get("baselined_findings", [])
        if baselined:
            lines.append("")
            lines.append(f"Baselined ({len(baselined)} pre-existing finding(s), not counted — use --no-baseline to count them):")
            for f in baselined[:10]:
                lines.append("  " + format_finding_line(f))
            if len(baselined) > 10:
                lines.append(f"  … and {len(baselined) - 10} more (see --json)")
        risk = self.findings.get("risk_score", {})
        if risk:
            lines.append("")
            lines.append(f"Risk score: {risk.get('total', 0)} "
                          f"(security={risk.get('security',0)}, architecture={risk.get('architecture',0)}, "
                          f"complexity={risk.get('complexity',0)}, dependency={risk.get('dependency',0)}, "
                          f"testing={risk.get('testing',0)}, scope={risk.get('scope',0)})")
        blocked = self.findings.get("blocked_context", [])
        if blocked:
            lines.append("")
            lines.append("Blocked from agent context (never read):")
            for b in blocked:
                lines.append(f"  - {b['path']}")
        if llm.get("ran") and llm.get("comments"):
            lines.append("")
            lines.append("LLM Reviewer (advisory):")
            lines.append(f"  {llm.get('comments', '')}")
        if self.decision != "APPROVE":
            lines.append("")
            lines.append("Next step: address the reasons above and resubmit for another CodeFence scan.")
        return printable("\n".join(lines))


@dataclass
class EngineResults:
    changes: Any
    complexity_findings: list
    architecture: Any
    security: Any
    tests: Any
    coverage_findings: list
    findings: list
    readiness: Any = None


def run_engines(
    cfg: CodeFenceConfig, diff: Any, base_ref: str, boundary: ConfidentialityBoundary, blocked_context: list,
    graph: Any, trust_working_tree_snapshot: bool = False, run_test_suite: bool = True, compare_to_base: bool = True,
) -> EngineResults:
    """Run every deterministic engine against `diff` and flatten the results into Findings.

    Shared by `cf scan` (diff = the proposed change) and `cf baseline` (diff = the whole repository
    against git's empty tree), so a finding has the same identity in both."""
    repo_root = cfg.repo_root

    # 3. Minimal Change Engine / Architecture Guard.
    change_report = run_minimal_change_engine(
        repo_root, diff, cfg, baseline_graph=graph, base_ref=base_ref if compare_to_base else None
    )

    # 3b. Complexity risk.
    complexity_findings: list = []
    if cfg.get("architecture.check_complexity", True):
        from codefence.complexity_engine import analyze_complexity

        complexity_findings = analyze_complexity(
            repo_root, diff, threshold=cfg.get("architecture.complexity_threshold", 10), boundary=boundary,
            base_ref=base_ref if compare_to_base else None,
            include_tests=bool(cfg.get("architecture.complexity_include_tests", False)),
        )

    # 3c. Architecture Guard: layering, import cycles, drift against the reviewed snapshot.
    from codefence.architecture_guard import analyze_architecture

    architecture_report = analyze_architecture(
        repo_root, diff.changed_paths, graph, cfg, base_ref=base_ref,
        trust_working_tree_snapshot=trust_working_tree_snapshot,
    )

    # 4. Security Engine. Reuse the graph built by the caller (same boundary) instead of re-walking.
    security_report = run_security_engine(repo_root, diff, cfg, graph=graph)
    if graph.similarity_truncated:
        from codefence.safeio import UnscannedFile

        # Never a silent loss of coverage: say that the near-duplicate search was cut off.
        security_report.unscanned_files.append(UnscannedFile(
            "(duplicate detection)", "the near-duplicate search reached its comparison budget",
            impact="near-duplicate classes/functions may have been missed (exact-name duplicates were still checked)",
        ))

    # 5. Test Engine.
    if run_test_suite:
        test_report = run_tests(repo_root, timeout=cfg.get("timeouts.tests_seconds", 120),
                                isolation=cfg.get("security.test_isolation", "auto"), cfg=cfg)
    else:
        test_report = TestRunReport(ran=False, skipped_reason="not run for this analysis (--no-tests)")
    # "A route changed but no test was touched" is a static look at the diff: it must run even when the
    # suite itself is skipped (`--no-tests` skips RUNNING tests, not this check).
    coverage_findings = check_test_coverage_for_new_routes(diff, cfg, graph=graph)

    # 5a. Production readiness (spec §5: security, data, reliability, performance, supply chain, deployment ...).
    from codefence.readiness_engine import analyze_readiness

    readiness_report = analyze_readiness(repo_root, diff, cfg, boundary, graph)

    # 5b. Rule IDs and fingerprints for every engine finding.
    findings = build_findings(
        security_report, change_report, test_report, coverage_findings, blocked_context, complexity_findings,
        architecture_report, readiness_report,
    )
    return EngineResults(
        changes=change_report, complexity_findings=complexity_findings, architecture=architecture_report,
        security=security_report, tests=test_report, coverage_findings=coverage_findings, findings=findings,
        readiness=readiness_report,
    )


def run_validation(
    cfg: CodeFenceConfig,
    base_ref: str = "HEAD",
    task_description: str = "(not provided)",
    run_llm_review: bool = True,
    agent_name: str = "generic",
    ignore_rules: Iterable[str] = (),
    trust_working_tree_exceptions: bool = False,
    today: _dt.date | None = None,
    trust_working_tree_policy: bool | None = None,   # None: inherit the choice made when cfg was loaded
    use_baseline: bool = True,
    run_test_suite: bool = True,
) -> ValidationResult:
    repo_root = cfg.repo_root

    if not is_git_repo(repo_root):
        result = ValidationResult(
            decision="REJECT",
            reasons=["Not a git repository — CodeFence requires git to compute a diff."],
            error_kind="config",
        )
        return result

    # Fail closed on an unresolvable base ref. get_diff() tolerates git
    # errors, so a typo'd ref (`--base origin/mian`) used to yield an EMPTY
    # tracked diff -- every edit to existing files unscanned, possible
    # APPROVE. (A brand-new repo with no commits legitimately has no HEAD.)
    if not ref_exists(repo_root, base_ref) and not (base_ref == "HEAD" and not has_commits(repo_root)):
        return ValidationResult(
            decision="REJECT",
            reasons=[
                f"Base ref '{base_ref}' was not found in this repository, so the change cannot be "
                f"computed. Check the spelling; in CI, make sure the checkout fetched it "
                f"(e.g. actions/checkout with fetch-depth: 0)."
            ],
            error_kind="config",
        )

    # Policy is read from the COMMITTED version at the base ref, never from a
    # working tree an agent may have edited (see CodeFenceConfig.load). If
    # this cfg was resolved against a different ref (e.g. loaded for HEAD but
    # scanned with `--base origin/main`) or with different trust, re-resolve
    # it so the policy that governs is the one at THIS base.
    if trust_working_tree_policy is None:
        trust_working_tree_policy = cfg.policy_trusted_working_tree
    if cfg.policy_ref is not None and (
        cfg.policy_ref != base_ref or cfg.policy_trusted_working_tree != trust_working_tree_policy
    ):
        cfg = cfg.reloaded_for(base_ref, trust_working_tree_policy)
    policy_info = cfg.policy_info
    if policy_info.error:
        # Fail closed: do not quietly fall back to defaults and approve against a
        # policy the team did not write.
        return ValidationResult(
            decision="REJECT",
            reasons=[f"Policy is invalid, so CodeFence cannot tell what standards apply: {policy_info.error}. "
                     f"Fix .codefence/policy.yaml and commit it."],
            findings={"policy": policy_info.to_dict()},
            error_kind="config",
        )

    diff = get_diff(repo_root, base_ref=base_ref)
    ignored = cfg.get("security.scan_ignored", [])
    if ignored:
        from codefence.git_integration import include_ignored
        try:
            include_ignored(repo_root, diff, ignored)
        except (OSError, RuntimeError, ValueError):
            return ValidationResult(decision="REVISE", reasons=["Gitignored-file scan did not complete."])

    # 1. Context / Confidentiality: figure out which changed files are even
    #    allowed to be looked at, and never read blocked ones for content scanning.
    boundary = cfg.build_confidentiality_boundary()
    # filter_paths_on_disk (not filter_paths) so a symlink that resolves
    # outside repo_root is caught even when its own name/pattern looks fine.
    _, blocked_context = boundary.filter_paths_on_disk(repo_root, diff.changed_paths)
    confidential_touches = [p for p in diff.changed_paths if boundary.is_confidential(p)]

    # 2. Repository Intelligence / Architecture Graph (baseline, pre-change).
    #    confidentiality_boundary=boundary so a blocked file's symbol names
    #    (not just its content) never enter the graph -- and therefore
    #    never reach the LLM Reviewer's architecture_summary, `cf plan`,
    #    or duplication findings either.
    baseline_graph = cfg.build_graph(boundary)

    cache_stats = baseline_graph.cache_stats

    # 3-5b. Every engine, then one flat list of Findings with stable IDs and fingerprints.
    engines = run_engines(
        cfg, diff, base_ref, boundary, blocked_context, baseline_graph,
        trust_working_tree_snapshot=bool(trust_working_tree_exceptions), run_test_suite=run_test_suite,
    )
    change_report, security_report = engines.changes, engines.security
    test_report, coverage_findings = engines.tests, engines.coverage_findings
    complexity_findings, architecture_report = engines.complexity_findings, engines.architecture
    all_findings = engines.findings
    readiness_report = engines.readiness
    exception_set = load_exception_set(
        cfg, base_ref, trust_working_tree=trust_working_tree_exceptions, cli_ignores=ignore_rules
    )
    active_findings, suppressed_findings = apply_exceptions(
        all_findings, exception_set.effective, today=today, expired_out=exception_set.expired
    )

    # 5c. The findings baseline: pre-existing findings are not NEW. Applied after exceptions; a
    # separate mechanism with separate reporting (see baseline.py). Baselined findings leave the
    # reports the Decision Engine sees, but stay fully listed in the result.
    baseline_set = load_baseline(
        cfg, base_ref, trust_working_tree=trust_working_tree_exceptions, enabled=use_baseline
    )
    active_findings, baselined_findings, stale_baseline = apply_baseline(active_findings, baseline_set)

    removed = suppressed_findings + baselined_findings
    if removed:
        coverage_findings, complexity_findings = remove_suppressed_from_reports(
            removed, security_report, change_report, coverage_findings, complexity_findings,
            architecture_report, readiness_report,
        )

    # 6. LLM Reviewer (advisory only; degrades gracefully with no API key).
    llm_review: ReviewVerdict | None = None
    if run_llm_review:
        findings_summary_lines = change_report.all_messages() + security_report.all_messages()
        # NEVER diff.raw_patch: it is the unfiltered `git diff` and would send
        # protected files' contents and inline secrets to the external API.
        safe_patch, _withheld = build_llm_safe_patch(repo_root, base_ref, diff, boundary)
        llm_review = review_with_llm(
            task_description=task_description,
            architecture_summary=baseline_graph.to_summary_dict(),
            diff_patch=safe_patch,
            findings_summary="\n".join(findings_summary_lines) or "(none)",
            enabled=cfg.get("llm_reviewer.enabled", True),
            model=cfg.get("llm_reviewer.model", "claude-sonnet-4-6"),
            timeout=cfg.get("timeouts.llm_seconds", DEFAULT_LLM_SECONDS),
            provider=cfg.get("llm_reviewer.provider", "anthropic"),
        )

    # 7. Decision Engine.
    decision: Decision = make_decision(
        security=security_report,
        changes=change_report,
        tests=test_report,
        coverage_findings=coverage_findings,
        blocked_context=blocked_context,
        fail_on_severity=cfg.get("security.fail_on_severity", "medium"),
        llm_review=llm_review,
        complexity_findings=complexity_findings,
        architecture=architecture_report,
        weights=cfg.get("scoring.weights"),
        readiness=readiness_report,
    )

    if test_report.ran and test_report.isolation == "none":
        decision.reasons.append(
            "The repository's tests ran WITHOUT isolation: code in the change (including a conftest.py it added) could use "
            "the network and read your files while they ran. Run `cf scan` in a container or CI job that holds no "
            "credentials, use `--no-tests`, or set `security.test_isolation: required`."
        )
    for warning in policy_info.warnings:
        decision.reasons.append(f"Policy warning: {warning}.")
    if policy_info.pending_changes:
        decision.reasons.append(
            f"Policy edits in the working tree were NOT applied: policy is read from the committed version at "
            f"{policy_info.ref}, so an agent cannot weaken it. Changed: {', '.join(policy_info.pending_changes)}. "
            f"Commit them after review, or pass --trust-working-tree-policy for local experiments."
        )
    if policy_info.source == "committed" and policy_info.note:
        decision.reasons.append(f"Policy note: {policy_info.note}.")
    if suppressed_findings:
        decision.reasons.append(summarize_suppressed(suppressed_findings))
    if baselined_findings:
        by_rule: dict[str, int] = {}
        for f in baselined_findings:
            by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
        decision.reasons.append(
            f"{len(baselined_findings)} pre-existing finding(s) matched the baseline and were not counted "
            f"({', '.join(f'{r}×{n}' for r, n in sorted(by_rule.items()))}); listed under 'baselined_findings'. "
            f"Use --no-baseline to count them."
        )
    for note in baseline_set.notes:
        decision.reasons.append(note)
    if baseline_set.status == "invalid":
        decision.reasons.append(
            f"The baseline ({BASELINE_REL}) is unusable ({'; '.join(baseline_set.problems)}), so NO findings were "
            f"baselined: every finding counts. Regenerate it with `cf baseline create --force`."
        )
    else:
        for problem in baseline_set.problems:
            decision.reasons.append(f"Invalid baseline entry ignored (its finding counts): {problem}")
    if exception_set.pending:
        decision.reasons.append(
            f"{len(exception_set.pending)} exception(s) exist only in the working tree and were NOT applied "
            f"(only exceptions committed at {base_ref} take effect, so an agent cannot grant itself one): "
            + "; ".join(e.describe() for e in exception_set.pending)
            + ". Commit them, or pass --trust-working-tree-exceptions for local use."
        )
    for e in exception_set.expired:
        decision.reasons.append(f"Exception no longer applies (expired): {e.describe()}.")
    for problem in exception_set.problems:
        decision.reasons.append(f"Invalid exception ignored: {problem}")

    if confidential_touches:
        decision.reasons.append(
            f"{len(confidential_touches)} file(s) classified CONFIDENTIAL were touched (allowed, "
            f"extra audit visibility): " + ", ".join(confidential_touches)
        )

    # 8. Audit System: every scan is logged, pass or fail. Blocked access is
    # additionally recorded as its own event per file (not just buried
    # inside the scan_decision blob) -- the spec calls out "records blocked
    # access" as a distinct audit responsibility.
    audit_error: str | None = None
    try:
        audit = get_audit_log(cfg)
        for blocked in blocked_context:
            audit.record_event(
                event_type="blocked_access",
                detail={"agent": agent_name, "path": blocked.path, "matched_pattern": blocked.matched_pattern},
            )
        audit.record_event(
            event_type="scan_decision",
            detail={
                "agent": agent_name,
                "verdict": decision.verdict,
                "num_reasons": len(decision.reasons),
                "risk_total": decision.risk.total,
                "risk_breakdown": decision.risk.to_dict(),
                "changed_files": diff.changed_paths,
                "blocked_paths": [b.path for b in blocked_context],
                "confidential_touches": confidential_touches,
                # Granular metrics -- this is what spec section 15
                # (Evaluation) needs to aggregate later via `cf report`:
                "num_files_changed": len(diff.changed_paths),
                "lines_added": diff.total_added_lines,
                "lines_removed": diff.total_removed_lines,
                "num_vulnerabilities": len(security_report.sast_findings) + len(security_report.vulnerable_dependencies),
                "num_secrets_detected": len(security_report.secret_findings),
                "num_missing_auth": len(security_report.missing_auth),
                "num_duplications": len(change_report.duplications),
                "num_unnecessary_dependencies": len(change_report.new_dependencies),
                "num_complexity_violations": len(complexity_findings),
                "tests_ran": test_report.ran,
                "tests_passed": test_report.passed,
                "tests_failed": test_report.failed,
                "tests_errored": test_report.errors,
                "num_test_coverage_gaps": len(coverage_findings),
                "policy_source": policy_info.source,
                "policy_pending_changes": list(policy_info.pending_changes),
                "num_suppressed_findings": len(suppressed_findings),
                "num_baselined_findings": len(baselined_findings),
                "baseline_status": baseline_set.status,
                "suppressed_rules": sorted({f.rule_id for f in suppressed_findings}),
                "graph_files": len(baseline_graph.files),
                "graph_cache_hits": cache_stats.hits if cache_stats else 0,
                "graph_cache_misses": cache_stats.misses if cache_stats else 0,
            },
        )
        # Retention is housekeeping: throttled to once a day, and recorded as its own event.
        audit.apply_retention(cfg.get("audit.retention_days"), cfg.get("audit.max_events"))
    except Exception as exc:
        # An unreachable/misconfigured audit backend must never prevent the person from seeing
        # their scan result -- logging is not a gate on the decision. But it is not silent either:
        # the result says this scan was NOT recorded.
        audit_error = f"{type(exc).__name__}: {exc}"
        decision.reasons.append(
            f"Audit log unavailable ({audit_error}): this scan was NOT recorded. Run `cf doctor`."
        )

    result = ValidationResult(
        decision=decision.verdict,
        reasons=decision.reasons,
        findings={
            **decision.to_dict(),
            "agent": agent_name,
            "policy": policy_info.to_dict(),
            "changed_files": list(diff.changed_paths),
            "rule_findings": [f.to_dict() for f in active_findings],
            "suppressed_findings": [f.to_dict() for f in suppressed_findings],
            "audit": {"recorded": audit_error is None, "error": audit_error},
            "baselined_findings": [f.to_dict() for f in baselined_findings],
            "baseline": {
                "status": baseline_set.status, "entries": len(baseline_set.entries),
                "matched": len(baselined_findings), "problems": list(baseline_set.problems),
            },
            "exceptions": {
                "applied": len(exception_set.effective),
                "pending": [e.to_dict() for e in exception_set.pending],
                "expired": [e.to_dict() for e in exception_set.expired],
                "problems": exception_set.problems,
            },
            "architecture": architecture_report.to_dict(),
            "readiness": readiness_report.to_dict(),
            "performance": {
                "graph_files": len(baseline_graph.files),
                "graph_cache_enabled": bool(cache_stats and cache_stats.enabled),
                "graph_cache_hits": cache_stats.hits if cache_stats else 0,
                "graph_cache_misses": cache_stats.misses if cache_stats else 0,
                "graph_cache_pruned": cache_stats.pruned if cache_stats else 0,
                "graph_cache_note": cache_stats.note if cache_stats else None,
            },
        },
    )
    return result
