"""
`cf doctor`: find the setup problems that would otherwise surface later as a confusing scan result.

Every check returns one of:
  ok    working
  info  worth knowing, nothing to fix
  warn  CodeFence will run, but something you probably expect will not happen
  fail  CodeFence cannot do part of its job correctly; exit code 3

Each non-ok result says what to do about it. Secrets are never printed: an API key is reported only as
"set" / "not set".
"""

from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass
from typing import Any

from codefence.procutil import find_tool, project_python, run_bounded

OK, INFO, WARN, FAIL = "ok", "info", "warn", "fail"


@dataclass
class Check:
    id: str
    status: str
    title: str
    detail: str = ""
    fix: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"id": self.id, "status": self.status, "title": self.title, "detail": self.detail, "fix": self.fix}


def _probe(argv: list[str], cwd: str, timeout: float = 15) -> tuple[bool, str]:
    try:
        r = run_bounded(argv, cwd=cwd, timeout=timeout)
    except OSError as exc:
        return False, str(exc)
    if r.timed_out:
        return False, f"did not answer within {timeout:g}s"
    out = (r.stdout.strip() or r.stderr.strip()).splitlines()
    return r.returncode == 0, out[0][:120] if out else ""


def run_checks(repo_root: str) -> list[Check]:
    from codefence import hooks
    from codefence.config import CodeFenceConfig
    from codefence.git_integration import is_git_repo

    checks: list[Check] = []
    add = checks.append

    # ---- environment
    v = sys.version_info
    add(Check("python", OK if v >= (3, 10) else FAIL, f"Python {v.major}.{v.minor}.{v.micro}",
              fix="" if v >= (3, 10) else "CodeFence needs Python 3.10 or newer."))

    git_ok, git_ver = _probe(["git", "--version"], repo_root, 10)
    add(Check("git", OK if git_ok else FAIL, git_ver if git_ok else "git is not available",
              fix="" if git_ok else "Install git: CodeFence computes every diff with it."))
    if not git_ok:
        return checks

    if not is_git_repo(repo_root):
        add(Check("repo", FAIL, f"{repo_root} is not a usable git repository",
                  detail="Not a repository, or git refuses to open it (e.g. owned by another user).",
                  fix="Run inside a git repository (`git init`), or fix ownership / `safe.directory`."))
        return checks
    has_commit, _ = _probe(["git", "rev-parse", "--verify", "-q", "HEAD"], repo_root, 10)
    add(Check("repo", OK if has_commit else WARN, "git repository" + ("" if has_commit else " with no commits yet"),
              fix="" if has_commit else "Commit once: policy and exceptions are only trusted when committed at the base ref."))

    # ---- policy
    cfg = CodeFenceConfig.load(repo_root)
    if not cfg.is_initialized():
        add(Check("init", FAIL, "CodeFence is not initialised", fix="Run `cf init`, then commit .codefence/policy.yaml."))
        return checks
    info = cfg.policy_info
    if info.error:
        add(Check("policy", FAIL, "the policy is invalid", detail=info.error,
                  fix="Fix .codefence/policy.yaml. Until then every scan fails closed (exit 3)."))
    else:
        src = info.source
        if src == "committed":
            add(Check("policy", OK, "policy is valid and committed"))
        else:
            add(Check("policy", WARN, f"policy source is '{src}', not committed",
                      detail="CodeFence only trusts a policy committed at the base ref, so built-in defaults apply.",
                      fix="`git add -f .codefence/policy.yaml && git commit`."))
        if info.pending_changes:
            add(Check("policy-pending", WARN, "uncommitted policy changes are NOT applied",
                      detail=", ".join(info.pending_changes[:5]), fix="Review and commit them, or scan with --trust-policy."))
        for w in info.warnings:
            add(Check("policy-key", WARN, f"policy: {w}", fix="Check the spelling against `cf init`'s generated policy."))

    # ---- exceptions / baseline / architecture snapshot
    from codefence.suppression import load_exception_set

    exc = load_exception_set(cfg, "HEAD")
    if exc.problems:
        add(Check("exceptions", WARN, f"{len(exc.problems)} problem(s) with accepted-risk exceptions",
                  detail="; ".join(exc.problems[:3]), fix="Fix .codefence/exceptions.yaml (or the exceptions: section)."))
    elif exc.pending:
        add(Check("exceptions", WARN, f"{len(exc.pending)} exception(s) exist only in the working tree and are NOT applied",
                  fix="Review and commit them."))
    else:
        add(Check("exceptions", OK, f"{len(exc.effective)} accepted-risk exception(s) in effect"))

    from codefence.baseline import BASELINE_REL, load_baseline

    bl = load_baseline(cfg, "HEAD")
    if bl.status == "none":
        add(Check("baseline", INFO, "no findings baseline", detail="Fine for a new project.",
                  fix="On an existing codebase: `cf baseline create`, review, commit."))
    elif bl.status == "pending":
        add(Check("baseline", WARN, f"{BASELINE_REL} is not committed, so it is NOT applied", fix="Review and commit it."))
    elif bl.status == "invalid" or bl.problems:
        add(Check("baseline", WARN if bl.status != "invalid" else FAIL, f"baseline problems: {'; '.join(bl.problems[:3])}",
                  fix="`cf baseline create --force`, review, commit."))
    else:
        add(Check("baseline", OK, f"findings baseline in effect ({len(bl.entries)} entries)"))

    layers = cfg.get("architecture.layers", [])
    snap_committed = _probe(["git", "cat-file", "-e", "HEAD:.codefence/architecture.json"], repo_root, 10)[0]
    if cfg.get("architecture.check_drift", True) and not snap_committed:
        add(Check("architecture", INFO, "no committed architecture snapshot: drift (CF016) is inactive",
                  fix="`cf architecture snapshot`, review, commit."))
    else:
        add(Check("architecture", OK, "architecture checks configured" + (f" ({len(layers)} layers)" if layers else "")))

    # ---- scanners
    bandit_exe = find_tool("bandit")
    ok, ver = _probe([bandit_exe, "--version"], repo_root) if bandit_exe else (False, "not installed")
    add(Check("bandit", OK if ok else FAIL, f"bandit: {ver}" if ok else f"bandit unavailable ({ver})",
              detail="" if ok else "Without it the changed Python files are not analysed for vulnerabilities, so every scan reports CF013 and cannot APPROVE.",
              fix="" if ok else "`pip install bandit`"))
    if cfg.get("security.check_vulnerable_dependencies", True):
        pip_audit_exe = find_tool("pip-audit")
        ok, ver = _probe([pip_audit_exe, "--version"], repo_root) if pip_audit_exe else (False, "not installed")
        add(Check("pip-audit", OK if ok else WARN, f"pip-audit: {ver}" if ok else f"pip-audit unavailable ({ver})",
                  detail="" if ok else "Known-vulnerable dependencies cannot be detected; scans say so but do not block.",
                  fix="" if ok else "`pip install pip-audit` (it needs network access to a vulnerability database)."))
    python = project_python()
    if cfg.get("security.test_isolation", "auto") == "strict" and python != sys.executable:
        add(Check("pytest", FAIL, "Strict isolation requires running CodeFence from the selected test interpreter",
                  detail=f"Test interpreter: {python}", fix="Install CodeFence in the active environment."))
    else:
        ok, ver = _probe([python, "-m", "pytest", "--version"], repo_root)
        add(Check("pytest", OK if ok else FAIL, f"pytest: {ver}" if ok else "Cannot run pytest",
                  detail=f"Test interpreter: {python}",
                  fix="" if ok else "Activate the project's Python environment and install pytest there."))

    # ---- LLM reviewer
    if cfg.get("llm_reviewer.enabled", True):
        provider = cfg.get("llm_reviewer.provider", "anthropic")
        if provider == "anthropic":
            has_key = bool(os.environ.get("ANTHROPIC_API_KEY"))
            add(Check("llm", OK if has_key else INFO, f"LLM reviewer: anthropic, API key {'set' if has_key else 'not set'}",
                      detail="" if has_key else "The advisory review will be skipped (reported as 'unconfigured').",
                      fix="" if has_key else "Set ANTHROPIC_API_KEY, or `llm_reviewer.enabled: false` / `provider: none`."))
        elif provider == "gemini":
            has_key = bool(os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"))
            model = str(cfg.get("llm_reviewer.model", ""))
            if model.lower().startswith("claude") or not model:
                add(Check("llm", WARN, f"LLM reviewer: gemini, but llm_reviewer.model is {model!r}, not a Gemini model",
                          detail="The review will fail (reported as 'failed'); a Claude model name is never sent to Google.",
                          fix="Set llm_reviewer.model to a Gemini model name from Google's current model list."))
            else:
                add(Check("llm", OK if has_key else INFO, f"LLM reviewer: gemini ({model}), API key {'set' if has_key else 'not set'}",
                          detail="" if has_key else "The advisory review will be skipped (reported as 'unconfigured').",
                          fix="" if has_key else "Set GEMINI_API_KEY, or `llm_reviewer.enabled: false` / `provider: none`."))
        else:
            add(Check("llm", INFO, f"LLM reviewer provider: {provider}"))
    else:
        add(Check("llm", INFO, "LLM reviewer is disabled by policy"))

    # ---- audit
    backend = cfg.get("audit.backend", "sqlite")
    try:
        from codefence.audit import get_audit_log

        log = get_audit_log(cfg)
        if backend == "postgres":
            from codefence.audit_postgres import check_postgres_connection

            reach, err = check_postgres_connection(cfg.get("audit.postgres_dsn"))
            if not reach:
                add(Check("audit", FAIL, "cannot reach the Postgres audit database", detail=_scrub_dsn(str(err), cfg),
                          fix="Check audit.postgres_dsn, network access and `pip install psycopg2-binary`."))
                raise _Done
        ai = log.info()
        if not ai.get("compatible", True):
            add(Check("audit", FAIL, f"audit schema v{ai['schema_version']} is newer than this CodeFence (v{ai['current_schema_version']})",
                      fix="Upgrade CodeFence; the database was not modified."))
        elif ai["schema_version"] < ai["current_schema_version"] and ai.get("exists", True):
            add(Check("audit", INFO, f"audit database is schema v{ai['schema_version']}; it migrates to v{ai['current_schema_version']} on the next write"))
        else:
            add(Check("audit", OK, f"audit log ({backend}) ok: {ai.get('events', 0)} event(s), schema v{ai['schema_version']}"))
        if ai.get("compatible", True) and ai.get("events", 0):
            vr = log.verify()
            if not vr.ok:
                add(Check("audit-integrity", FAIL, "the audit log's hash chain does NOT verify",
                          detail="; ".join(vr.problems[:3]), fix="Treat the log as damaged or tampered with: `cf audit verify`, restore from a trusted copy."))
            elif ai.get("chain", {}).get("warning"):
                add(Check("audit-integrity", WARN, "a key is configured but the audit chain is still UNKEYED",
                          detail=ai["chain"]["warning"], fix="`cf audit rotate --export FILE` (the old log is exported first)."))
            elif vr.keyed:
                add(Check("audit-integrity", OK, f"audit hash chain intact ({vr.checked} events, keyed)"))
            else:
                add(Check("audit-integrity", INFO, f"audit hash chain intact ({vr.checked} events), but UNKEYED",
                          detail="Unkeyed detects accidental damage and edits that do not recompute the chain, not a determined editor. "
                                 "Deleting the newest events is undetectable without an anchor.",
                          fix="Set CODEFENCE_AUDIT_KEY (held where the audited party cannot read it) and keep an anchor: `cf audit anchor -o ...`."))
        if cfg.get("audit.retention_days") or cfg.get("audit.max_events"):
            add(Check("audit-retention", OK, f"retention: {cfg.get('audit.retention_days')} days / {cfg.get('audit.max_events')} events"))
        else:
            add(Check("audit-retention", INFO, "no audit retention configured: the log grows without limit",
                      fix="Set audit.retention_days or audit.max_events."))
        if backend == "sqlite":
            d = os.path.dirname(cfg.audit_db_path)
            if os.path.isdir(d) and not os.access(d, os.W_OK):
                add(Check("audit-write", FAIL, f"{d} is not writable", fix="Fix permissions; scans cannot be recorded."))
    except _Done:
        pass
    except Exception as exc:  # noqa: BLE001 - a diagnostic reports, it does not crash
        add(Check("audit", FAIL, f"audit log unusable: {type(exc).__name__}: {_scrub_dsn(str(exc), cfg)}",
                  fix="Fix the audit configuration; scans still run but are reported as not recorded."))

    # ---- performance & hygiene
    if cfg.get("performance.graph_cache", True):
        cache = cfg.graph_cache_path
        parent = os.path.dirname(cache) if cache else None
        probe = parent
        while probe and not os.path.exists(probe):
            probe = os.path.dirname(probe)
        if cache and probe and not os.access(probe, os.W_OK):
            add(Check("graph-cache", WARN, f"graph cache location {parent} is not writable",
                      detail="Scans still work but re-parse every file each time.", fix="Set CODEFENCE_CACHE_DIR to a writable directory."))
        else:
            add(Check("graph-cache", OK, "graph cache enabled"))
    else:
        add(Check("graph-cache", INFO, "graph cache is disabled by policy"))

    if backend == "sqlite":
        ignored = _probe(["git", "check-ignore", "-q", ".codefence/audit.sqlite3"], repo_root, 10)[0]
        add(Check("gitignore", OK if ignored else WARN, "audit log is git-ignored" if ignored else "the audit log is not git-ignored",
                  detail="" if ignored else "It records file paths and blocked attempts; it should not be committed.",
                  fix="" if ignored else "Add `.codefence/audit.sqlite3*` to .gitignore (`cf init` does this)."))

    # ---- integrations
    hs = hooks.status(repo_root)
    add(Check("hook", OK if hs == "installed" else INFO,
              {"installed": "pre-commit hook installed", "none": "no pre-commit hook",
               "foreign": "a different pre-commit hook is installed"}[hs],
              fix="" if hs == "installed" else "`cf install-hook` (optional)."))
    from codefence import agent_hooks

    agents = agent_hooks.installed_agents(repo_root)
    problems = agent_hooks.command_issues(repo_root)
    if problems:
        add(Check("agent-hooks", FAIL, "Hook validation failed: " + ", ".join(problems),
                  fix="Check PATH and the shell. Review and reinstall with cf install-agent-hooks AGENT, then re-trust."))
    elif agents:
        add(Check("agent-hooks", WARN if os.name == "nt" else OK, f"agent hooks configured: {', '.join(agents)}",
                  detail=agent_hooks.WINDOWS_CODEX_STATUS if os.name == "nt" and "codex" in agents
                         else "Check trust, loading and enforcement inside the client."))
    else:
        add(Check("agent-hooks", INFO, "no agent hooks installed",
                  detail="Agent actions are judged only after the fact (`cf scan` on the diff), not before they happen.",
                  fix="`cf install-agent-hooks claude-code|cursor|codex|copilot|gemini|all` (optional)."))
    wf = os.path.join(repo_root, ".github", "workflows", "codefence.yml")
    if os.path.exists(wf):
        try:
            text = open(wf, encoding="utf-8", errors="replace").read()
        except OSError:
            text = ""
        unset = 'CODEFENCE_INSTALL_SPEC: ""' in text
        add(Check("ci", WARN if unset else OK, "GitHub Actions workflow present" + (" but CODEFENCE_INSTALL_SPEC is empty" if unset else ""),
                  fix="Set CODEFENCE_INSTALL_SPEC to a pinned source you control." if unset else ""))
    else:
        add(Check("ci", INFO, "no GitHub Actions workflow", fix="`cf init --with-ci` (optional)."))
    if shutil.which("gh") is None:
        add(Check("gh", INFO, "GitHub CLI (gh) not found", detail="`cf ci --pr` cannot post PR comments without it."))
    return checks


class _Done(Exception):
    pass


def _scrub_dsn(text: str, cfg: Any) -> str:
    """Remove a DSN password from an error message before printing it."""
    dsn = cfg.get("audit.postgres_dsn") or ""
    if "@" in dsn and "://" in dsn:
        creds = dsn.split("://", 1)[1].split("@", 1)[0]
        if ":" in creds:
            text = text.replace(creds.split(":", 1)[1], "***")
    return text


def exit_code(checks: list[Check]) -> int:
    return 3 if any(c.status == FAIL for c in checks) else 0


OPERATIONS = ("READ", "WRITE", "DELETE", "RUN COMMAND", "NETWORK REQUEST", "INSTALL DEPENDENCY")
BRIDGES = {
    "claude-code": "PreToolUse, recognized file tools, shell and WebFetch",
    "cursor": "beforeReadFile, beforeShellExecution and preToolUse where delivered. No after-edit veto",
    "codex": "PreToolUse, Bash and patch headers. Other tool events unconfirmed",
    "copilot": "preToolUse, recognized toolName and toolArgs. Event coverage unconfirmed",
    "gemini": "BeforeTool, file tools, shell and web fetch URLs. Delete event unconfirmed",
    "cf": "Explicit check-* calls only. Caller must enforce every verdict",
}


def mediation():
    return {
        name: {"mechanism": detail, "operations": {
            op: ("mediated" if name == "cf" else
                 "not mediated" if op == "INSTALL DEPENDENCY" else "partially mediated")
            for op in OPERATIONS}}
        for name, detail in BRIDGES.items()
    }


def mediation_table():
    rows = ["| Adapter | " + " | ".join(OPERATIONS) + " | Mechanism |", "|" + "---|" * 8]
    for name, info in mediation().items():
        rows.append("| " + " | ".join([name, *info["operations"].values(), info["mechanism"]]) + " |")
    return "\n".join(rows)
