"""
Security Engine.

Orchestrates security checks against the changed files in a diff:
  - SAST via bandit (mature, existing tool — CodeFence does not reinvent
    a vulnerability database, per the spec).
  - Secret scanning via the Confidentiality Boundary's content-based
    detector, applied to changed/new files.
  - Missing-authorization checks: flags new or modified route/handler
    functions with "sensitive" names (delete_user, admin_*, etc.) that
    have no recognizable auth decorator, mirroring the end-to-end example
    in the spec (admin delete-user endpoint with missing authorization).

CodeFence's job here is orchestration + project-specific policy reasoning
on top of these tools' findings, not re-implementing them.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field

from codefence import safeio
from codefence.config import CodeFenceConfig
from codefence.confidentiality import REDACTED_TOKEN, ConfidentialityBoundary, SecretFinding
from codefence.git_integration import Diff, touches
from codefence.procutil import find_tool
from codefence.repo_intel import ArchitectureGraph, build_architecture_graph, is_test_path

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}
BANDIT_CHUNK = 150


@dataclass
class SastFinding:
    file: str
    lineno: int
    severity: str  # "low" | "medium" | "high"
    issue: str
    test_id: str
    scanner: str = "bandit"


@dataclass
class MissingAuthFinding:
    file: str
    function: str
    lineno: int

    def message(self) -> str:
        return (
            f"'{self.function}' in {self.file}:{self.lineno} looks like a sensitive/"
            f"destructive operation with no recognizable authorization check."
        )


@dataclass
class DependencyVulnFinding:
    package: str
    version: str
    vuln_id: str
    fix_versions: list[str]
    description: str = ""

    def message(self) -> str:
        fix = f"upgrade to {', '.join(self.fix_versions)}" if self.fix_versions else "no fix version published yet"
        return f"{self.package}=={self.version} has a known vulnerability ({self.vuln_id}); {fix}."


@dataclass
class SecurityReport:
    sast_findings: list[SastFinding] = field(default_factory=list)
    secret_findings: list[SecretFinding] = field(default_factory=list)
    missing_auth: list[MissingAuthFinding] = field(default_factory=list)
    vulnerable_dependencies: list[DependencyVulnFinding] = field(default_factory=list)
    unscanned_files: list = field(default_factory=list)   # safeio.UnscannedFile: changed files that could not be read (CF013)
    bandit_available: bool = True
    pip_audit_available: bool = True
    pip_audit_skipped_reason: str | None = None

    def max_severity(self) -> str | None:
        sevs = [f.severity for f in self.sast_findings]
        if not sevs:
            return None
        return max(sevs, key=lambda s: SEVERITY_ORDER.get(s, 0))

    def exceeds_severity_threshold(self, threshold: str) -> bool:
        top = self.max_severity()
        if top is None:
            return False
        return SEVERITY_ORDER.get(top, 0) >= SEVERITY_ORDER.get(threshold, 1)

    @property
    def has_secrets(self) -> bool:
        return bool(self.secret_findings)

    @property
    def has_missing_auth(self) -> bool:
        return bool(self.missing_auth)

    @property
    def has_vulnerable_dependencies(self) -> bool:
        return bool(self.vulnerable_dependencies)

    def all_messages(self) -> list[str]:
        msgs = [
            f"[{f.scanner}:{f.test_id}] {f.severity.upper()} {f.file}:{f.lineno} — {f.issue}"
            for f in self.sast_findings
        ]
        msgs += [
            f"Possible secret ({f.pattern_name}) in {f.file}:{f.lineno} — {f.excerpt}"
            for f in self.secret_findings
        ]
        msgs += [f.message() for f in self.missing_auth]
        msgs += [f.message() for f in self.vulnerable_dependencies]
        return msgs


# bandit's hardcoded-credential rules put the offending LITERAL in their message
# ("Possible hardcoded password: 'hunter2'"). Findings are copied into reports, SARIF,
# PR comments and the LLM prompt, so the literal must not be. Everything after the
# label is masked rather than trying to parse quotes: a password may itself contain
# quotes, and a quote-matching regex would leave part of it behind.
_BANDIT_SECRET_LITERAL_TESTS = frozenset({"B105", "B106", "B107"})


def _safe_bandit_message(test_id: str, text: str) -> str:
    if test_id in _BANDIT_SECRET_LITERAL_TESTS:
        label, sep, _literal = text.partition(": ")
        return f"{label}: {REDACTED_TOKEN}" if sep else REDACTED_TOKEN
    return ConfidentialityBoundary(block_patterns=[]).redact_content(text)[0]


def _json_start(text: str) -> str:
    """bandit's JSON, minus anything it printed before it (a progress bar on some versions). Still strictly validated by the caller."""
    if text.lstrip().startswith("{"):
        return text
    i = text.find("\n{")
    return text[i + 1:] if i != -1 else text


def run_bandit(
    repo_root: str, changed_python_files: list[str], timeout: float = 60,
    added_lines: "dict[str, set[int] | None] | None" = None, skip_in_tests: "frozenset[str] | set[str]" = frozenset(),
    file_errors: "list[tuple[str, str]] | None" = None,
) -> tuple[list[SastFinding], bool, str | None]:
    """Run bandit against the changed Python files only (scoped, not whole repo).

    Returns (findings, available, problem). `problem` is set whenever bandit did not
    produce a trustworthy result -- not installed, timed out, crashed, or emitted
    output that is not bandit's JSON -- and the caller must then NOT treat "no
    findings" as "clean". (bandit exits 1 when it *has* findings, so only exit codes
    other than 0/1 count as a crash.)"""
    from codefence.procutil import run_bounded

    existing = [f for f in changed_python_files if f.endswith(".py") and os.path.exists(os.path.join(repo_root, f))]
    if not existing:
        return [], True, None

    bandit_exe = find_tool("bandit")
    if bandit_exe is None:
        return [], False, "bandit is not installed or not on PATH"

    # Chunked so a very large change (or a whole-repo baseline) cannot exceed the OS argument-length
    # limit; `timeout` is ONE budget shared by all chunks, not per chunk.
    import time as _time

    deadline = _time.monotonic() + timeout
    results: list = []
    for i in range(0, len(existing), BANDIT_CHUNK):
        chunk = existing[i:i + BANDIT_CHUNK]
        remaining = deadline - _time.monotonic()
        if remaining <= 0:
            return [], True, f"bandit exceeded its {timeout:g}s time budget and was killed"
        try:
            # `--` so a changed file named like an option (`-r`) can't be read as one
            # --quiet: for roughly 100+ files bandit prints a "Working... 100%" progress bar to STDOUT ahead of the JSON,
            # which made the JSON unparseable: every change of 150+ Python files lost ALL its bandit findings (CF013 instead
            # of the real, e.g. HIGH, results) and a clearly vulnerable large change was only REVISE, not REJECT.
            # --ignore-nosec: an inline `# nosec` is text the CHANGE ITSELF can add to silence its own finding. Review
            # exceptions go through the audited exception mechanism, not through a comment in the diff.
            result = run_bounded([bandit_exe, "--quiet", "--ignore-nosec", "-f", "json", "--", *chunk], cwd=repo_root, timeout=remaining)
        except OSError as exc:
            return [], False, f"bandit could not be started: {exc}"
        if result.timed_out:
            return [], True, f"bandit exceeded its {timeout:g}s time budget and was killed"
        if result.returncode not in (0, 1):
            detail = (result.stderr.strip().splitlines() or ["no error output"])[-1][:200]
            return [], True, f"bandit crashed (exit {result.returncode}): {detail}"
        try:
            payload = json.loads(_json_start(result.stdout))
            if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
                raise ValueError("missing 'results'")
        except ValueError:
            return [], True, "bandit produced output that is not valid JSON results"
        results.extend(payload["results"])
        # Files bandit could NOT analyse (syntax error, undecodable) are reported under "errors", with exit 0:
        # silently dropping them would let an unparseable file through as "no findings".
        if file_errors is not None:
            for err in payload.get("errors") or []:
                if isinstance(err, dict):
                    file_errors.append((str(err.get("filename", "?")).replace(repo_root + os.sep, ""), str(err.get("reason", "analysis error"))))
    payload = {"results": results}

    findings = []
    for item in payload["results"]:
        rel_file = item.get("filename", "").replace(repo_root + os.sep, "")
        # B101 (assert_used) is how tests are written; bandit's own guidance is to
        # skip it in test code. Every OTHER finding in a test file is still reported.
        norm_file = rel_file[2:] if rel_file.startswith("./") else rel_file
        if item.get("test_id") == "B101" and is_test_path(norm_file):
            continue
        # Test code legitimately does what bandit warns about (hits a local server without a timeout, writes to
        # /tmp, imports subprocess, uses fixture passwords). Policy lists which test IDs to skip THERE; all
        # other findings in test files, and every finding in non-test code, are still reported.
        if item.get("test_id") in skip_in_tests and is_test_path(norm_file):
            continue
        # Report what the change INTRODUCED: a finding counts only if one of its lines was added.
        if added_lines is not None:
            lines = added_lines.get(norm_file, None)
            if lines is not None:
                span = item.get("line_range") or [item.get("line_number", 0)]
                if not any(n in lines for n in span):
                    continue
        findings.append(
            SastFinding(
                file=rel_file,
                lineno=item.get("line_number", 0),
                severity=item.get("issue_severity", "low").lower(),
                issue=_safe_bandit_message(item.get("test_id", ""), item.get("issue_text", "")),
                test_id=item.get("test_id", ""),
            )
        )
    return findings, True, None


def scan_secrets_in_diff(
    repo_root: str, diff: Diff, boundary: ConfidentialityBoundary,
    added_lines: "dict[str, set[int] | None] | None" = None,
) -> list[SecretFinding]:
    findings: list[SecretFinding] = []
    for path in diff.changed_paths:
        # classify_on_disk (not is_blocked/classify_path) so a symlink whose
        # name passes every pattern check but resolves outside repo_root is
        # still caught -- see confidentiality.py's resolves_within_repo.
        if not boundary.classify_on_disk(repo_root, path).allowed:
            continue
        content, _problem = safeio.read_text(os.path.join(repo_root, path))
        if content is None:
            continue                          # deleted / special / too large: surfaced as CF013 by run_security_engine
        only = added_lines.get(path) if added_lines is not None else None      # None: the whole file is new
        findings.extend(boundary.scan_content_for_secrets(path, content, only_lines=only))
    return findings


def find_missing_auth_checks(
    repo_root: str, diff: Diff, confidentiality_boundary: "ConfidentialityBoundary | None" = None,
    graph: "ArchitectureGraph | None" = None, added_lines: "dict[str, set[int] | None] | None" = None,
) -> list[MissingAuthFinding]:
    """Re-parse only the changed Python files and flag sensitive-looking
    functions with no auth decorator. Scoped to the diff, not the whole repo,
    so pre-existing code isn't re-flagged on every scan.

    Passes confidentiality_boundary through to build_architecture_graph so
    a blocked file is never parsed at all, even transiently, just to check
    its functions for missing auth decorators -- consistent with every
    other consumer of the architecture graph.
    """
    changed_py = [p for p in diff.changed_paths if p.endswith(".py")]
    if not changed_py:
        return []
    # A caller that already built the (boundary-filtered) graph for this scan
    # passes it in so we don't walk and parse the whole repo a second time.
    if graph is None:
        graph = build_architecture_graph(repo_root, confidentiality_boundary=confidentiality_boundary)
    findings = []
    for fn in graph.all_functions():
        if fn.file not in changed_py:
            continue
        # Test code is named after what it exercises (`test_delete_user`); it is
        # not an endpoint, and flagging it made a correct revision unapprovable.
        if is_test_path(fn.file):
            continue
        if added_lines is not None and not touches(added_lines.get(fn.file), fn.start_lineno or fn.lineno, fn.end_lineno or fn.lineno):
            continue                          # the change did not touch this function
        # A private (leading-underscore), undecorated function is a helper, not an endpoint: authorization belongs where a
        # request enters. A decorator (a route registration) makes it an entry point again, so it is still checked.
        # (`_remove_entity_headers` in werkzeug removes HTTP headers from a dict; found by the 2026-12-20 run.)
        if fn.name.startswith("_") and not fn.decorators:
            continue
        if fn.looks_sensitive() and not fn.has_auth_check():
            findings.append(MissingAuthFinding(file=fn.file, function=fn.name, lineno=fn.lineno))
    return findings


MANIFEST = "requirements.txt"


def _dist_key(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def filter_to_added_requirements(
    repo_root: str, vulns: "list[DependencyVulnFinding]", added: "set[int] | None",
) -> "list[DependencyVulnFinding]":
    """Keep a vulnerability only if the manifest line that pins that package was added or modified by this change
    (`added` None: the manifest is new, so every line is). A pin the change did not touch is pre-existing debt. A
    vulnerable package with NO line of its own (transitive, or from an included/editable source) is attributed to the
    change only if the change added or edited a `-r`/`-e`/`-c` line, i.e. itself introduced a new source of packages."""
    if added is None:
        return list(vulns)
    text, _problem = safeio.read_text(os.path.join(repo_root, MANIFEST))
    if text is None:
        return list(vulns)                 # cannot map lines: report rather than silently drop
    line_of: dict[str, int] = {}
    source_lines: set[int] = set()          # `-r other.txt`, `-e .`, `-c constraints.txt`: lines that pull packages in from elsewhere
    for n, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith(("-r", "--requirement", "-e", "--editable", "-c", "--constraint")):
            source_lines.add(n)
            continue
        m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        if m and not stripped.startswith(("-", "#")):
            line_of.setdefault(_dist_key(m.group(1)), n)
    # A package with NO line of its own was pulled in by something else: a transitive dependency, or a package of an
    # included/editable source. pip-audit resolves those against TODAY's index, so neither the package nor its version
    # comes from this change. It is attributable only if the change itself added or edited a line that brings packages in.
    brings_in_new_source = bool(source_lines & added)
    return [v for v in vulns
            if line_of.get(_dist_key(v.package)) in added
            or (line_of.get(_dist_key(v.package)) is None and brings_in_new_source)]


def run_pip_audit(repo_root: str, timeout: int = 30) -> tuple[list[DependencyVulnFinding], bool, str | None]:
    """Run pip-audit against the repo's requirements.txt, if one exists.

    This audits the whole manifest (pip-audit cannot audit a single line); the CALLER then keeps only the
    findings for pins this change added or modified (`filter_to_added_requirements`), and does not run it at
    all when the manifest is untouched. The spec asks CodeFence to orchestrate a real dependency scanner
    rather than reinvent a vulnerability database.

    Degrades gracefully (empty findings, `available=False`, and a reason)
    if pip-audit isn't installed, there's nothing to audit, or the
    underlying vulnerability-database lookup fails (e.g. no network) --
    exactly like the bandit and LLM-reviewer integrations. A dependency
    scanner that occasionally can't reach its data source should not take
    down the whole pipeline.
    """
    manifest = os.path.join(repo_root, "requirements.txt")
    if not os.path.exists(manifest):
        return [], True, None

    pip_audit_exe = find_tool("pip-audit")
    if pip_audit_exe is None:
        return [], False, "pip-audit is not installed"

    from codefence.procutil import run_bounded

    # run_bounded (own process group, whole group killed on timeout / Ctrl-C / SIGTERM): plain subprocess.run(timeout=)
    # kills only pip-audit itself and left its pip children running.
    try:
        result = run_bounded([pip_audit_exe, "-r", manifest, "-f", "json"], cwd=repo_root, timeout=timeout)
    except OSError as exc:
        return [], False, f"pip-audit could not be started: {exc}"
    if result.timed_out:
        return [], False, f"pip-audit timed out after {timeout}s (no network access?)"

    if not result.stdout.strip():
        # pip-audit writes an empty/error stdout when it can't reach its
        # vulnerability data source; stderr usually has the reason.
        reason = result.stderr.strip() or "pip-audit produced no output"
        return [], False, reason

    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return [], False, "pip-audit output was not valid JSON"

    findings: list[DependencyVulnFinding] = []
    seen_ids: set[tuple[str, str, str]] = set()
    for dep in payload.get("dependencies", []):
        for vuln in dep.get("vulns", []):
            key = (dep.get("name", ""), dep.get("version", ""), vuln.get("id", ""))
            if key in seen_ids:
                # pip-audit sometimes reports the same vuln ID twice when
                # multiple advisory sources (e.g. PyPA + OSV) describe it;
                # one finding per (package, version, vuln ID) is enough.
                continue
            seen_ids.add(key)
            findings.append(
                DependencyVulnFinding(
                    package=dep.get("name", ""),
                    version=dep.get("version", ""),
                    vuln_id=vuln.get("id", ""),
                    fix_versions=vuln.get("fix_versions", []),
                    description=(vuln.get("description") or "")[:280],
                )
            )
    return findings, True, None


def run_security_engine(
    repo_root: str, diff: Diff, cfg: CodeFenceConfig, graph: "ArchitectureGraph | None" = None
) -> SecurityReport:
    from codefence.git_integration import added_line_map

    report = SecurityReport()
    boundary = cfg.build_confidentiality_boundary()
    added = added_line_map(diff)          # which lines THIS change added: findings are scoped to them
    report.unscanned_files = safeio.find_unscannable(repo_root, diff, boundary)
    unreadable = {u.path for u in report.unscanned_files}
    # Hand bandit only files that are allowed by the boundary AND safe to open: bandit
    # opens files itself, so it would otherwise read protected files, follow links
    # out of the repo, and block on a FIFO.
    changed_py = [
        p for p in diff.changed_paths
        if p.endswith(".py") and p not in unreadable and boundary.classify_on_disk(repo_root, p).allowed
    ]

    bandit_file_errors: list[tuple[str, str]] = []
    sast_findings, bandit_available, bandit_problem = run_bandit(
        repo_root, changed_py, timeout=cfg.get("timeouts.bandit_seconds", 60), added_lines=added,
        skip_in_tests=frozenset(cfg.get("security.bandit_skip_in_tests", []) or []), file_errors=bandit_file_errors,
    )
    for bad_file, reason in bandit_file_errors:
        report.unscanned_files.append(safeio.UnscannedFile(
            bad_file, f"bandit could not analyse it ({reason})",
            impact="this Python file was NOT analysed for vulnerabilities",
        ))
    report.sast_findings = sast_findings
    report.bandit_available = bandit_available and bandit_problem is None
    if bandit_problem:
        # bandit is a local tool (no network involved), so a missing/crashed/hung bandit is a
        # broken installation: the Python security scan did not run, and the verdict must not
        # look clean. (Fail closed: CF013 forces at least REVISE.)
        report.unscanned_files.append(safeio.UnscannedFile(
            "(bandit)", bandit_problem,
            impact="the changed Python files were NOT analysed for vulnerabilities",
        ))

    if cfg.get("security.block_secrets", True):
        report.secret_findings = scan_secrets_in_diff(repo_root, diff, boundary, added_lines=added)

    from codefence.external_scanners import scan_external
    scan_external(report, cfg, diff, added, boundary)

    if cfg.get("security.require_auth_check", True):
        if graph is None:
            graph = cfg.build_graph(boundary)
        report.missing_auth = find_missing_auth_checks(
            repo_root, diff, confidentiality_boundary=boundary, graph=graph, added_lines=added,
        )

    if cfg.get("security.check_vulnerable_dependencies", True):
        if MANIFEST not in {p.replace(os.sep, "/") for p in diff.changed_paths}:
            # The change does not touch the dependency manifest, so it cannot have introduced a vulnerable pin.
            # (Skipping also avoids a slow network round-trip on most changes. A full inventory of existing
            # advisories is `cf baseline create`.)
            report.pip_audit_available = True
            report.pip_audit_skipped_reason = None
        else:
            vulns, available, audit_reason = run_pip_audit(repo_root, timeout=cfg.get("timeouts.pip_audit_seconds", 30))
            report.vulnerable_dependencies = filter_to_added_requirements(repo_root, vulns, added.get(MANIFEST))
            report.pip_audit_available = available
            report.pip_audit_skipped_reason = audit_reason

    return report
