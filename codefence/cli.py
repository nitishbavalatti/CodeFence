"""
CodeFence CLI(s).

The generic CLI:

    pip install codefence
    cf init      # generate .codefence/policy.yaml + audit db in current repo
    cf status    # show whether CodeFence is initialized + policy summary
    cf scan      # run the full validation pipeline against local git diff
    cf check     # alias for `cf scan` (kept for spec parity)
    cf run       # alias for `cf scan` (kept for spec parity)
    cf ci        # CI entrypoint

Per-agent CLIs (spec section 12.1, Agent-Agnostic): the same commands are
also installed under agent-specific binaries -- `cf-claude-code`,
`cf-cursor`, `cf-codex`, `cf-copilot`, `cf-gemini` -- built from the same factory below.
They behave identically for init/status/scan/check/run/ci, except every
audit event they write is tagged with which agent triggered it
(`cf status` shows this). They additionally expose per-operation checks
(`check-read`, `check-write`, `check-command`) that map directly onto the
Agent Adapter's operation types (codefence/agent_adapter.py) -- these are
what an agent's own tool-call wrapper/hook should call before it reads a
file, writes a file, or runs a shell command, so policy is enforced before
the action happens rather than only after the fact at `cf scan` time.

All of these are the exact same underlying commands; `_build_cli(agent_name)`
is a factory so behavior can never drift between the generic CLI and any
agent-specific one -- there is exactly one implementation of each command.
"""

from __future__ import annotations

import json
import os
import sys
import yaml

import click

from codefence import exitcodes
from codefence.audit import get_audit_log
from codefence.config import CodeFenceConfig

KNOWN_AGENTS = ["generic", "claude-code", "cursor", "codex", "copilot", "gemini"]


def _explain_rule(rule_id: str) -> int:
    from codefence.rules import get_rule

    rule = get_rule(rule_id.upper())
    if rule is None:
        click.echo(f"Unknown rule {rule_id!r}. Run `cf rules` to list them.", err=True)
        return exitcodes.CONFIG_ERROR
    click.echo(f"{rule.id}  {rule.name}  [{rule.category}, default level: {rule.level}]")
    click.echo(f"\nWhat it means:\n  {rule.summary}")
    click.echo(f"\nHow to fix it:\n  {rule.remediation}")
    if rule.suppressible:
        click.echo("\nIf it is a risk you accept:\n  "
                   f"cf ignore {rule.id} --file <path> --reason \"why this is acceptable\" [--expires YYYY-MM-DD]")
        if rule.baselinable:
            click.echo("\nIf it already existed before you adopted CodeFence:\n  cf baseline create   (then review and commit)")
        else:
            click.echo("\nIt describes a change, not the repository's state, so it cannot be baselined.")
    else:
        click.echo("\nThis is a HARD BOUNDARY: it cannot be ignored, suppressed or baselined. It always reaches a human.")
    return exitcodes.APPROVE


def _explain_callback(ctx: click.Context, param: click.Parameter, value: str | None) -> None:
    if value is None or ctx.resilient_parsing:
        return
    ctx.exit(_explain_rule(value))


class _CodeFenceGroup(click.Group):
    """Maps every way a command can end onto the documented exit codes (codefence/exitcodes.py).

    click's own defaults would make a usage error exit 2 -- which here means REVISE -- and an
    uncaught exception exit 1, which means REJECT. A caller must be able to tell "CodeFence
    judged the change" from "CodeFence could not run", so both are remapped. Everything here
    is non-zero: nothing becomes an APPROVE by failing."""

    def main(self, *args, **kwargs):
        if not kwargs.get("standalone_mode", True):
            return super().main(*args, **kwargs)
        kwargs["standalone_mode"] = False
        previous = _install_sigterm_handler()
        try:
            try:
                rv = super().main(*args, **kwargs)
            except exitcodes.Terminated:
                click.echo("Terminated: no decision was made.", err=True)
                sys.exit(exitcodes.TERMINATED)
            except click.exceptions.Abort:
                click.echo("Interrupted: no decision was made.", err=True)
                sys.exit(exitcodes.INTERRUPTED)
            except click.ClickException as exc:          # usage errors, bad parameters, ClickException(...)
                exc.show()
                sys.exit(exitcodes.CONFIG_ERROR)
            except KeyboardInterrupt:
                click.echo("Interrupted: no decision was made.", err=True)
                sys.exit(exitcodes.INTERRUPTED)
            except Exception as exc:                      # a CodeFence bug / unexpected tool failure
                click.echo(f"CodeFence internal error ({type(exc).__name__}): {exc}", err=True)
                if os.environ.get("CODEFENCE_DEBUG"):
                    import traceback

                    traceback.print_exc()
                else:
                    click.echo("No decision was made (this is NOT an approval). "
                               "Set CODEFENCE_DEBUG=1 for a traceback.", err=True)
                sys.exit(exitcodes.INTERNAL_ERROR)
            sys.exit(rv if isinstance(rv, int) else 0)
        finally:
            _restore_sigterm_handler(previous)


def _find_repo_root(start: str) -> str:
    """Walk upward from `start` looking for a .git directory; fall back to start."""
    current = os.path.abspath(start)
    while True:
        if os.path.isdir(os.path.join(current, ".git")):
            return current
        parent = os.path.dirname(current)
        if parent == current:
            return os.path.abspath(start)
        current = parent


def _install_sigterm_handler():
    """SIGTERM (CI cancel, `timeout`, `kill`) normally kills Python instantly, skipping all cleanup, which orphaned the scanner/test
    processes (they run in their own sessions). Turn it into an exception so the same cleanup as Ctrl-C runs."""
    import signal
    import threading

    if os.name != "posix" or threading.current_thread() is not threading.main_thread():
        return None

    def _handler(signum, frame):
        raise exitcodes.Terminated()

    try:
        return signal.signal(signal.SIGTERM, _handler)
    except (ValueError, OSError):
        return None


def _restore_sigterm_handler(previous) -> None:
    """Undo _install_sigterm_handler: when main() runs IN-PROCESS (tests via CliRunner, or anything embedding cf), a handler left behind
    turned a later SIGTERM aimed at that host process into an exception inside whatever code was running (a harness `timeout` did this to a test)."""
    import signal

    if previous is None:
        return
    try:
        signal.signal(signal.SIGTERM, previous)
    except (ValueError, OSError):
        pass


def _write_sarif_if_requested(result, sarif_path: str | None) -> None:
    if not sarif_path:
        return
    from codefence.sarif import write_sarif

    try:
        truncated = write_sarif(sarif_path, result)
        click.echo(f"SARIF written to {sarif_path}", err=True)
        if truncated:
            click.echo(f"WARNING: the SARIF export was truncated to {truncated['exported']:,} of {truncated['total_findings']:,} findings "
                       f"because {truncated['reason']}. The decision and exit code are unaffected; `cf scan --json` has every finding.", err=True)
    except OSError as exc:
        # The decision still stands; failing to write a side-output must not change the exit code.
        click.echo(f"Could not write SARIF to {sarif_path}: {exc}", err=True)


def _pipeline_options(include_base_help: str = "Git ref to diff the working tree against."):
    """The options every scan-like command shares, defined once so scan /
    check / run / ci can never drift apart."""
    def decorator(fn):
        for opt in reversed([
            click.option("--path", default=".", help="Repository path (default: current directory)."),
            click.option("--base", "base_ref", default="HEAD", help=include_base_help),
            click.option("--ignore", "ignore_rules", multiple=True, metavar="RULE",
                         help="Suppress a rule for this run (e.g. --ignore CF004; repeatable). "
                              "Hard boundaries (see `cf rules`) cannot be ignored."),
            click.option("--sarif", "sarif_path", default=None, metavar="FILE",
                         help="Also write findings as SARIF 2.1.0 to FILE (for GitHub code scanning)."),
            click.option("--no-tests", "no_tests", is_flag=True,
                         help="Do not run the repository's test suite (reported as NOT run; for fast local hooks)."),
            click.option("--no-llm", "no_llm", is_flag=True,
                         help="Do not call the optional LLM reviewer (reported as skipped)."),
            click.option("--no-baseline", "no_baseline", is_flag=True,
                         help="Ignore the findings baseline: count every finding, including pre-existing ones."),
            click.option("--trust-working-tree-exceptions", "trust_wt", is_flag=True,
                         help="Apply exceptions (and the architecture snapshot) not yet committed at --base. Off by default so an "
                              "agent cannot grant itself an exception; use for local work."),
            click.option("--trust-working-tree-policy", "trust_policy", is_flag=True,
                         help="Use the working-tree .codefence/policy.yaml instead of the version committed at "
                              "--base. Off by default so an agent cannot weaken the policy it is judged by."),
            click.option("--trust-working-tree", "trust_all", is_flag=True,
                         help="Shorthand for --trust-working-tree-policy and --trust-working-tree-exceptions."),
        ]):
            fn = opt(fn)
        return fn
    return decorator


def _run_pipeline(
    path: str, base_ref: str, json_output: bool, agent_name: str,
    ignore_rules: tuple[str, ...] = (), sarif_path: str | None = None, trust_wt: bool = False,
    trust_policy: bool = False, trust_all: bool = False, no_baseline: bool = False,
    no_tests: bool = False, no_llm: bool = False,
) -> int:
    """Shared implementation for scan/check/run: executes the full validation pipeline."""
    # Imported lazily so `cf init`/`cf status` don't need every engine module
    # to already exist while the project is still being built up stage by stage.
    from codefence.pipeline import run_validation

    repo_root = _find_repo_root(path)
    trust_exceptions, trust_pol = trust_wt or trust_all, trust_policy or trust_all
    cfg = CodeFenceConfig.load(repo_root, base_ref=base_ref, trust_working_tree_policy=trust_pol)
    if not cfg.is_initialized():
        click.echo("CodeFence is NOT initialized in this repository. Run `cf init` first.")
        return exitcodes.CONFIG_ERROR

    result = run_validation(
        cfg, base_ref=base_ref, agent_name=agent_name,
        ignore_rules=ignore_rules, trust_working_tree_exceptions=trust_exceptions,
        trust_working_tree_policy=trust_pol, use_baseline=not no_baseline,
        run_test_suite=not no_tests, run_llm_review=not no_llm,
    )

    if json_output:
        click.echo(json.dumps(result.to_dict(), indent=2))
    else:
        click.echo(result.render_text())
    _write_sarif_if_requested(result, sarif_path)

    return result.exit_code


def _ensure_gitignore_excludes_audit_db(repo_root: str, cfg: CodeFenceConfig) -> str | None:
    """Make sure `.codefence`'s local runtime state (the SQLite audit DB
    and its WAL/journal sidecar files) can never be accidentally committed.

    Confirmed live as a real, practical leak: `cf plan`'s task description
    is stored verbatim in the audit DB (e.g. "add a rate limiter before we
    announce the confidential Acme acquisition"), and a normal
    `git add -A && git commit && git push` -- with no CodeFence-specific
    awareness required from the developer -- stages and would permanently
    commit that file, onto a public repo if that's where the project
    lives. For a tool whose entire purpose is confidentiality governance,
    leaking its own operational history into the very repo it's
    protecting would be a serious, embarrassing gap.

    Deliberately does NOT exclude `.codefence/policy.yaml`: per the spec's
    "Project Engineering Constitution," policy is meant to be shared and
    committed so a team uses the same CodeFence configuration -- only the
    local runtime/audit state is excluded. A no-op when audit.backend is
    "postgres", since there's no local file to protect in that case.
    Returns a short status string for the init command to display, or
    None if nothing needed doing (postgres backend, or already present).
    """
    if cfg.get("audit.backend", "sqlite") == "postgres":
        return None

    entries = [
        ".codefence/audit.sqlite3", ".codefence/audit.sqlite3-journal",
        ".codefence/audit.sqlite3-wal", ".codefence/audit.sqlite3-shm",
    ]
    gitignore_path = os.path.join(repo_root, ".gitignore")
    existing = ""
    if os.path.exists(gitignore_path):
        with open(gitignore_path, "r", encoding="utf-8") as fh:
            existing = fh.read()

    if ".codefence/audit.sqlite3" in existing or ".codefence/" in existing:
        return None  # already protected, one way or another

    header = "\n# CodeFence local audit state -- never commit this (may contain task descriptions, scan history)\n"
    block = header + "\n".join(entries) + "\n"
    with open(gitignore_path, "a", encoding="utf-8") as fh:
        if existing and not existing.endswith("\n"):
            fh.write("\n")
        fh.write(block)
    return f"Added .codefence/audit.sqlite3 (and WAL/journal files) to {gitignore_path}"


def _harden_output_streams() -> None:
    """CodeFence's own report text contains characters (an em dash, emoji) that a legacy console or
    a `LANG=C` / `PYTHONIOENCODING=latin-1` environment cannot encode. Without this the verdict
    itself crashed with UnicodeEncodeError. Unencodable characters degrade to `\\uXXXX` escapes."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)      # absent on a replaced/wrapped stream
        if reconfigure is None:
            continue
        try:
            reconfigure(errors="backslashreplace")
        except (ValueError, OSError):
            pass


def _build_cli(agent_name: str) -> click.Group:
    """Build one agent's CLI. `agent_name` is baked into every command as a
    closure variable -- `cf` gets "generic", `cf-claude-code` gets
    "claude-code", and so on. Every audit event and operation check made
    through the resulting CLI carries that tag."""

    @click.group(cls=_CodeFenceGroup, help=f"CodeFence ({agent_name}) — a security and engineering boundary for AI-generated code.")
    @click.option("--explain", "explain", metavar="RULE_ID", is_eager=True, expose_value=False, callback=_explain_callback,
                  help="Explain a rule (what it means, how to fix, suppress or baseline it) and exit, e.g. `cf --explain CF005`.")
    @click.version_option(package_name="codefence")
    def cli() -> None:
        _harden_output_streams()

    @cli.command()
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--with-ci", is_flag=True, help="Also write a starter GitHub Actions workflow.")
    @click.option("--dry-run", is_flag=True, help="Show what was detected and what would be written; change nothing.")
    def init(path: str, with_ci: bool, dry_run: bool) -> None:
        """Initialize CodeFence in a repository: detects the project, writes .codefence/policy.yaml and the audit DB."""
        from codefence.project_profile import apply_profile, build_profile

        repo_root = _find_repo_root(path)
        cfg = CodeFenceConfig.load(repo_root)
        already = cfg.is_initialized()
        profile = None if already else build_profile(repo_root, cfg)
        if dry_run:
            if already:
                click.echo("CodeFence is already initialized here; `cf init` would leave the policy untouched.")
                return
            assert profile is not None            # only None when already initialised, handled above
            click.echo("Detected (dry run, nothing written):")
            for line in profile.summary_lines():
                click.echo(f"  {line}")
            for pat in profile.extra_block_patterns:
                click.echo(f"  would also protect files matching {pat!r} (a matching file exists and is not blocked yet)")
            for layer in profile.suggested_layers:
                click.echo(f"  would suggest (commented out) layer {layer['name']}: {', '.join(layer['paths'])}")
            return
        try:
            policy_path = cfg.write_default(transform=(lambda text: apply_profile(text, profile)) if profile else None)
        except OSError as exc:
            raise click.ClickException(
                f"cannot create {os.path.join(repo_root, '.codefence', 'policy.yaml')}: {exc.strerror or exc}. "
                f"`.codefence` must be a directory (or not exist)."
            ) from None
        try:
            audit = get_audit_log(cfg)
            audit.init_schema()
            audit.record_event(event_type="init", detail={"repo_root": repo_root, "agent": agent_name})
        except Exception as exc:
            # Never let an unreachable audit backend (e.g. Postgres misconfigured
            # or unreachable) block `cf init` from setting up the local policy.
            click.echo(f"   (warning: could not write to audit backend: {exc})")

        if already:
            click.echo(f"CodeFence already initialized at {policy_path} (left untouched).")
        else:
            click.echo("✅ CodeFence initialized.")
            click.echo(f"   Policy: {policy_path}")
            if cfg.get("audit.backend", "sqlite") == "postgres":
                click.echo(f"   Audit log: postgres ({cfg.get('audit.postgres_dsn')})")
            else:
                click.echo(f"   Audit log: {cfg.audit_db_path}")
            if profile is not None:
                click.echo("   Detected:")
                for line in profile.summary_lines():
                    click.echo(f"     {line}")
                for pat in profile.extra_block_patterns:
                    click.echo(f"     + also protecting {pat!r} (such a file exists here and was not blocked)")
                if profile.suggested_layers:
                    click.echo("     + a commented-out architecture layer suggestion was added to the policy (not enabled)")
                for note in profile.notes:
                    click.echo(f"     note: {note}")
                click.echo("   Defaults are CodeFence's standard, never looser; detection only adds protection or advice.")
                click.echo("   Run `cf profile` any time to see the detection and its assumptions.")
            click.echo("   Edit .codefence/policy.yaml to adjust strictness for this project.")
            click.echo("   Commit .codefence/policy.yaml: CodeFence only trusts the COMMITTED policy, so that an AI agent")
            click.echo("   cannot weaken the standards it is judged by by editing the file. (Until then it is flagged unreviewed.)")

        # Run regardless of `already`: protects repos that ran `cf init`
        # before this check existed, retroactively, on the next `cf init`.
        try:
            gitignore_status = _ensure_gitignore_excludes_audit_db(repo_root, cfg)
            if gitignore_status:
                click.echo(f"   {gitignore_status}")
        except OSError as exc:
            click.echo(f"   (warning: could not update .gitignore: {exc})")

        if with_ci:
            from codefence.config import read_packaged_data

            workflow_dir = os.path.join(repo_root, ".github", "workflows")
            os.makedirs(workflow_dir, exist_ok=True)
            dest = os.path.join(workflow_dir, "codefence.yml")
            template = read_packaged_data("github_workflow.yml")
            if os.path.exists(dest):
                click.echo(f"   CI workflow already exists at {dest} (left untouched).")
            elif template is not None:
                with open(dest, "w", encoding="utf-8", newline="") as fh:
                    fh.write(template)
                click.echo(f"   CI workflow written to {dest}")
                click.echo("   REQUIRED before it can run: set CODEFENCE_INSTALL_SPEC in that file to where CodeFence should be")
                click.echo("   installed from (e.g. a pinned git URL). It is deliberately not `pip install codefence`: that PyPI")
                click.echo("   name is not owned by this project. Commit .codefence/policy.yaml too (the workflow checks for it).")
            else:
                click.echo("   Could not find the packaged CI workflow template; skipped.")

    @cli.command()
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    def status(path: str) -> None:
        """Show whether CodeFence is initialized and summarize the active policy."""
        repo_root = _find_repo_root(path)
        cfg = CodeFenceConfig.load(repo_root)
        if not cfg.is_initialized():
            click.echo("CodeFence is NOT initialized in this repository. Run `cf init` first.")
            sys.exit(exitcodes.CONFIG_ERROR)

        click.echo(f"Repo:   {repo_root}")
        click.echo(f"Policy: {cfg.policy_path}")
        info = cfg.policy_info
        source_text = {
            "committed": f"committed at {info.ref} (reviewed)",
            "working-tree-uncommitted": "working tree, NOT committed (unreviewed; commit it to protect it)",
            "working-tree-trusted": "working tree (explicitly trusted)",
            "defaults": "built-in defaults",
        }.get(info.source, info.source)
        click.echo(f"        source: {source_text}")
        if info.pending_changes:
            click.echo(f"        working-tree edits NOT applied: {', '.join(info.pending_changes)}")
        if info.error:
            click.echo(f"        ERROR: {info.error}")
        click.echo(f"Agent:  {agent_name}")
        click.echo("")
        click.echo(f"  security.block_secrets           = {cfg.get('security.block_secrets')}")
        click.echo(f"  security.require_auth_check      = {cfg.get('security.require_auth_check')}")
        click.echo(f"  security.fail_on_severity        = {cfg.get('security.fail_on_severity')}")
        click.echo(f"  architecture.prevent_duplication = {cfg.get('architecture.prevent_duplication')}")
        click.echo(f"  changes.enforce_minimal_changes  = {cfg.get('changes.enforce_minimal_changes')}")
        click.echo(f"  dependencies.require_approval    = {cfg.get('dependencies.require_approval')}")
        click.echo(f"  confidentiality.block_patterns   = {len(cfg.confidential_patterns)} pattern(s)")
        click.echo(f"  audit.backend                    = {cfg.get('audit.backend', 'sqlite')}")

        try:
            audit = get_audit_log(cfg)
            if cfg.get("audit.backend", "sqlite") == "postgres" or os.path.exists(cfg.audit_db_path):
                recent = audit.recent_events(limit=5)
                click.echo("")
                click.echo(f"  Recent audit events ({len(recent)} shown):")
                for ev in recent:
                    click.echo(f"    [{ev['timestamp']}] {ev['event_type']}: {ev['detail']}")
        except Exception as exc:
            click.echo("")
            click.echo(f"  (could not read audit backend: {exc})")

    def _evidence_report(kind, path, base_ref):
        from codefence import evidence
        import subprocess

        from codefence.git_integration import ref_exists
        root = _find_repo_root(path)
        if not base_ref or base_ref.startswith("-") or not ref_exists(root, base_ref):
            click.echo(json.dumps({"status": "not assessed", "reason": "invalid base ref"}))
            sys.exit(3)
        cfg = CodeFenceConfig.load(root, base_ref=base_ref)
        if cfg.policy_info.error:
            raise click.ClickException("Invalid policy")
        try:
            report = getattr(evidence, kind)(cfg, base_ref)
        except (ValueError, TypeError, AttributeError, KeyError, OSError, subprocess.SubprocessError, yaml.YAMLError) as exc:
            click.echo(json.dumps({"status": "not assessed", "reason": type(exc).__name__}))
            sys.exit(3)
        click.echo(json.dumps(report, indent=2))
        if kind == "sbom" and any(p["value"] == "denied" for c in report["components"] for p in c["properties"]):
            sys.exit(2)
        if report.get("status") == "not assessed":
            sys.exit(3)

    @cli.command()
    @click.option("--path", default=".")
    @click.option("--base-ref", default="HEAD")
    def requirements(path, base_ref):
        """Compare committed requirement links against the change (JSON)."""
        _evidence_report("requirements", path, base_ref)

    @cli.command()
    @click.option("--path", default=".")
    @click.option("--base-ref", default="HEAD")
    def sbom(path, base_ref):
        """Write a partial offline CycloneDX inventory with licence and freshness evidence."""
        _evidence_report("sbom", path, base_ref)

    @cli.command("coverage-change")
    @click.option("--path", default=".")
    @click.option("--base-ref", default="HEAD")
    def coverage_change(path, base_ref):
        """Execute repository tests twice in disposable copies. Use only in an isolated environment."""
        _evidence_report("coverage_change", path, base_ref)

    @cli.command()
    @_pipeline_options()
    @click.option("--json", "json_output", is_flag=True, help="Emit machine-readable JSON instead of text.")
    @click.option("--explain", metavar="RULE_ID", is_eager=True, expose_value=False,
                  callback=_explain_callback, help="Explain a rule and exit without scanning.")
    def scan(json_output: bool, **opts) -> None:
        """Run the full CodeFence validation pipeline against the current diff."""
        sys.exit(_run_pipeline(opts.pop("path"), opts.pop("base_ref"), json_output, agent_name, **opts))

    @cli.command()
    @_pipeline_options()
    @click.option("--json", "json_output", is_flag=True, help="Emit machine-readable JSON instead of text.")
    def check(json_output: bool, **opts) -> None:
        """Alias for `scan`."""
        sys.exit(_run_pipeline(opts.pop("path"), opts.pop("base_ref"), json_output, agent_name, **opts))

    @cli.command()
    @_pipeline_options()
    @click.option("--json", "json_output", is_flag=True, help="Emit machine-readable JSON instead of text.")
    @click.option("--agent-script", type=click.Path(exists=True, dir_okay=False), help="External Python agent for offline JSON proposals.")
    @click.option("--task", default="", help="Task sent with selected context.")
    @click.option("--agent-timeout", default=60, type=click.IntRange(1, 240))
    def run(json_output: bool, agent_script: str | None, task: str, agent_timeout: int, **opts) -> None:
        """Review an isolated offline agent proposal, or scan when no session is requested."""
        if not agent_script:
            if task:
                raise click.UsageError("--task needs --agent-script")
            sys.exit(_run_pipeline(opts.pop("path"), opts.pop("base_ref"), json_output, agent_name, **opts))
        if not task.strip() or opts["base_ref"] != "HEAD" or any(opts[k] for k in (
                "trust_wt", "trust_policy", "trust_all", "ignore_rules", "sarif_path")):
            raise click.UsageError("Sessions require --task and committed HEAD policy, without scan overrides.")
        from codefence.session import run_session
        root = _find_repo_root(opts["path"])
        cfg = CodeFenceConfig.load(root)
        try:
            proposal, code = run_session(cfg, _build_adapter(cfg, root), agent_script, task, agent_timeout)
        except Exception as exc:
            proposal, code = {"decision": "REVISE", "reason": f"Session did not complete ({type(exc).__name__})"}, 2
        click.echo(json.dumps(proposal, indent=None if json_output else 2))
        sys.exit(code)

    @cli.command()
    @_pipeline_options("Git ref to diff against (e.g. origin/main).")
    @click.option("--pr", "pr_number", default=None, help="PR number to comment on via the `gh` CLI, if available.")
    @click.option("--fail-on", "fail_on", type=click.Choice(["reject", "revise"]), default=None,
                  help="Exit non-zero on REJECT only (default, or the policy's ci.fail_on) or also on REVISE (strict).")
    def ci(pr_number: str | None, fail_on: str | None, **opts) -> None:
        """CI entrypoint: scan, print a PR-comment-style report, optionally post it via `gh`, and exit accordingly."""
        from codefence.ci_integration import exit_code_for_ci, post_pr_comment_via_gh, render_pr_comment_markdown
        from codefence.pipeline import run_validation

        path, base_ref, sarif_path = opts["path"], opts["base_ref"], opts["sarif_path"]
        repo_root = _find_repo_root(path)
        trust_exceptions = opts["trust_wt"] or opts["trust_all"]
        trust_pol = opts["trust_policy"] or opts["trust_all"]
        cfg = CodeFenceConfig.load(repo_root, base_ref=base_ref, trust_working_tree_policy=trust_pol)
        if not cfg.is_initialized():
            click.echo("CodeFence is NOT initialized in this repository. Run `cf init` first.")
            sys.exit(exitcodes.CONFIG_ERROR)

        result = run_validation(
            cfg, base_ref=base_ref, agent_name=agent_name,
            ignore_rules=opts["ignore_rules"], trust_working_tree_exceptions=trust_exceptions,
            trust_working_tree_policy=trust_pol, use_baseline=not opts["no_baseline"],
            run_test_suite=not opts["no_tests"], run_llm_review=not opts["no_llm"],
        )
        body = render_pr_comment_markdown(result)
        click.echo(body)
        _write_sarif_if_requested(result, sarif_path)

        if pr_number:
            success, message = post_pr_comment_via_gh(repo_root, pr_number, body)
            click.echo(f"\n[gh] {message}")

        sys.exit(exit_code_for_ci(
            result.decision, fail_on if fail_on is not None else cfg.get("ci.fail_on", "reject"),
            error_kind=result.error_kind,
        ))

    # --- Per-operation checks: the seam an agent's own tool-call wrapper
    # calls BEFORE performing a read/write/command, mapping directly onto
    # codefence.agent_adapter's operation types. `cf scan` judges a change
    # after the fact; these judge a single action before it happens. ---

    def _build_adapter(cfg: CodeFenceConfig, repo_root: str | None = None):
        from codefence.agent_adapter import get_adapter
        from codefence.network_control import NetworkPolicy
        from codefence.sandbox import PermissionEngine

        boundary = cfg.build_confidentiality_boundary()
        network_policy = NetworkPolicy.from_config(cfg)
        # One NetworkPolicy instance shared by both the AgentAdapter (which
        # handles explicit NETWORK_REQUEST checks) and the PermissionEngine
        # (whose evaluate_command now also cross-checks network-capable
        # commands like curl/wget against it) -- a single source of truth,
        # not two independently-constructed policies that could drift out
        # of sync the way confidentiality did before being fixed.
        engine = PermissionEngine(
            protected_read_boundary=boundary, repo_root=repo_root, network_policy=network_policy,
            review_write_patterns=list(cfg.get("permissions.review_write_patterns") or []),
        )
        # Passing the audit log straight into the adapter (rather than
        # logging separately here) means the audit trail is a property of
        # the adapter itself: any caller using AgentAdapter directly as a
        # library, not just this CLI, gets the same guarantee.
        try:
            audit_log = get_audit_log(cfg)
        except Exception:
            audit_log = None

        dependency_checker = None
        if repo_root is not None:
            from codefence.change_engine import DEPENDENCY_FILES

            # Built once per check, from the same dependency-manifest lookup
            # the Minimal Change Engine already uses at scan time -- so a
            # pre-action "can I install X?" check and a post-hoc scan-time
            # "was X already declared?" check are guaranteed to agree.
            graph = cfg.build_graph(boundary)
            dependency_checker = lambda pkg: graph.declares_distribution(pkg, DEPENDENCY_FILES)

        return get_adapter(
            agent_name, engine, boundary, network_policy=network_policy, audit_log=audit_log,
            dependency_checker=dependency_checker,
            require_dependency_approval=cfg.get("dependencies.require_approval", True),
            repo_root=repo_root,
        )

    def _report_operation_result(result) -> int:
        from codefence.sandbox import Decision as _Decision

        click.echo(f"{result.decision.decision.value}: {result.decision.reason}")
        return {_Decision.ALLOW: 0, _Decision.REVIEW: 2, _Decision.BLOCK: 1}[result.decision.decision]

    @cli.command("check-read")
    @click.argument("target_path")
    @click.option("--path", "repo_path", default=".", help="Repository path (default: current directory).")
    def check_read(target_path: str, repo_path: str) -> None:
        """Check whether this agent is allowed to READ a file, before it does."""
        from codefence.agent_adapter import OperationType, AgentOperation

        repo_root = _find_repo_root(repo_path)
        cfg = CodeFenceConfig.load(repo_root)
        adapter = _build_adapter(cfg, repo_root=repo_root)
        result = adapter.evaluate(AgentOperation(op_type=OperationType.READ, target=target_path, agent_name=agent_name))
        sys.exit(_report_operation_result(result))

    @cli.command("check-write")
    @click.argument("target_path")
    @click.option("--path", "repo_path", default=".", help="Repository path (default: current directory).")
    @click.option("--delete", "as_delete", is_flag=True, help="Check as a DELETE operation instead of WRITE.")
    def check_write(target_path: str, repo_path: str, as_delete: bool) -> None:
        """Check whether this agent is allowed to WRITE (or DELETE) a file, before it does."""
        from codefence.agent_adapter import OperationType, AgentOperation

        repo_root = _find_repo_root(repo_path)
        cfg = CodeFenceConfig.load(repo_root)
        adapter = _build_adapter(cfg, repo_root=repo_root)
        op_type = OperationType.DELETE if as_delete else OperationType.WRITE
        result = adapter.evaluate(AgentOperation(op_type=op_type, target=target_path, agent_name=agent_name))
        sys.exit(_report_operation_result(result))

    @cli.command("report")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--json", "json_output", is_flag=True, help="Emit machine-readable JSON instead of text.")
    def report(path: str, json_output: bool) -> None:
        """Evaluation summary (spec section 15): aggregate metrics across every scan recorded for this repo."""
        from codefence.evaluation import aggregate_evaluation

        repo_root = _find_repo_root(path)
        cfg = CodeFenceConfig.load(repo_root)
        if not cfg.is_initialized():
            click.echo("CodeFence is NOT initialized in this repository. Run `cf init` first.")
            sys.exit(exitcodes.CONFIG_ERROR)

        try:
            audit = get_audit_log(cfg)
            events = audit.all_events()
        except Exception as exc:
            click.echo(f"Could not read audit backend: {exc}")
            sys.exit(exitcodes.CONFIG_ERROR)

        summary = aggregate_evaluation(events)
        if json_output:
            click.echo(json.dumps(summary.to_dict(), indent=2))
        else:
            click.echo(summary.render_text())

    @cli.command("plan")
    @click.argument("task_description")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--json", "json_output", is_flag=True, help="Emit machine-readable JSON instead of text.")
    def plan(task_description: str, path: str, json_output: bool) -> None:
        """Change Planner: expected implementation scope for a task, BEFORE the agent writes any code."""
        from codefence.change_planner import plan_change

        repo_root = _find_repo_root(path)
        cfg = CodeFenceConfig.load(repo_root)
        if not cfg.is_initialized():
            click.echo("CodeFence is NOT initialized in this repository. Run `cf init` first.")
            sys.exit(exitcodes.CONFIG_ERROR)

        graph = cfg.build_graph()
        change_plan = plan_change(task_description, graph)

        try:
            audit = get_audit_log(cfg)
            audit.record_event(
                event_type="change_plan",
                detail={"agent": agent_name, "task": task_description, "num_matches": len(change_plan.reusable_symbols)},
            )
        except Exception:
            pass

        if json_output:
            click.echo(json.dumps(change_plan.to_dict(), indent=2))
        else:
            click.echo(change_plan.render_text())

    @cli.command("check-command")
    @click.argument("command_string")
    @click.option("--path", "repo_path", default=".", help="Repository path (default: current directory).")
    def check_command(command_string: str, repo_path: str) -> None:
        """Check whether this agent is allowed to RUN a shell command, before it does."""
        from codefence.agent_adapter import OperationType, AgentOperation

        repo_root = _find_repo_root(repo_path)
        cfg = CodeFenceConfig.load(repo_root)
        adapter = _build_adapter(cfg, repo_root=repo_root)
        result = adapter.evaluate(
            AgentOperation(op_type=OperationType.RUN_COMMAND, target=command_string, agent_name=agent_name)
        )
        sys.exit(_report_operation_result(result))

    @cli.command("check-network")
    @click.argument("url_or_host")
    @click.option("--path", "repo_path", default=".", help="Repository path (default: current directory).")
    def check_network(url_or_host: str, repo_path: str) -> None:
        """Check whether this agent is allowed to reach a network destination, before it does."""
        from codefence.agent_adapter import OperationType, AgentOperation

        repo_root = _find_repo_root(repo_path)
        cfg = CodeFenceConfig.load(repo_root)
        adapter = _build_adapter(cfg, repo_root=repo_root)
        result = adapter.evaluate(
            AgentOperation(op_type=OperationType.NETWORK_REQUEST, target=url_or_host, agent_name=agent_name)
        )
        sys.exit(_report_operation_result(result))

    @cli.command("check-install", context_settings={"ignore_unknown_options": True})
    @click.argument("package_spec", nargs=-1, type=click.UNPROCESSED)
    @click.option("--path", "repo_path", default=".", help="Repository path (default: current directory).")
    def check_install(package_spec: tuple, repo_path: str) -> None:
        """Check whether this agent is allowed to install a dependency, before it does.

        Everything after the options is the install spec, so pip-style arguments
        (`-e .`, `--index-url URL pkg`) reach the gate as a verdict (REVIEW)
        instead of being rejected as unknown click options."""
        from codefence.agent_adapter import OperationType, AgentOperation

        package_name = " ".join(package_spec)

        repo_root = _find_repo_root(repo_path)
        cfg = CodeFenceConfig.load(repo_root)
        adapter = _build_adapter(cfg, repo_root=repo_root)
        result = adapter.evaluate(
            AgentOperation(op_type=OperationType.INSTALL_DEPENDENCY, target=package_name, agent_name=agent_name)
        )
        sys.exit(_report_operation_result(result))

    # --- The agent hook bridge: what an agent's own pre-action hook calls. Unlike `check-*` (CodeFence's own
    # arguments and exit codes) this reads the AGENT's JSON payload on stdin and answers in the agent's signal.
    # Everything it cannot understand is a BLOCK (exit 2): see codefence/hook_bridge.py and
    # docs/AGENT_MEDIATION.md. ---

    from codefence.hook_bridge import AGENTS as _HOOK_AGENTS

    @cli.command("hook")
    @click.argument("agent", type=click.Choice(list(_HOOK_AGENTS)))
    @click.option("--path", "repo_path", default=".", help="Repository path (default: current directory).")
    @click.option("--strict", is_flag=True, help="Treat REVIEW as a deny (never ask a human).")
    def hook_cmd(agent: str, repo_path: str, strict: bool) -> None:
        """Pre-action hook for an AI agent: read its JSON from stdin, judge it, answer in its own signal.

        Register it with `cf install-agent-hooks AGENT`; do not wire `cf check-*` in as a hook. Fails CLOSED:
        input it cannot understand, or any internal error, blocks the action (exit 2)."""
        from codefence import hook_bridge

        try:
            stdin_text = sys.stdin.buffer.read().decode("utf-8") if hasattr(sys.stdin, "buffer") else sys.stdin.read()
            repo_root = os.path.abspath(repo_path)
            try:
                repo_root = _find_repo_root(repo_path)
                cfg = CodeFenceConfig.load(repo_root)
                evaluate = _build_adapter(cfg, repo_root=repo_root).evaluate
            except (Exception, SystemExit):  # noqa: BLE001 - an unloadable policy must not become an allow
                def evaluate(_op):  # type: ignore[misc]
                    raise RuntimeError("CodeFence could not load its configuration")
            result = hook_bridge.run_hook(agent, stdin_text, repo_root, evaluate, strict=strict)
        except KeyboardInterrupt:
            result = hook_bridge.HookResult(hook_bridge.BLOCK_EXIT, "", "CodeFence BLOCK: interrupted; failing closed\n", "error")
        except BaseException as exc:  # noqa: BLE001 - last line of defence: never exit 0 by accident
            result = hook_bridge.HookResult(hook_bridge.BLOCK_EXIT, "", f"CodeFence BLOCK: {type(exc).__name__}; failing closed\n", "error")
        if result.stdout:
            click.echo(result.stdout)
        if result.stderr:
            click.echo(result.stderr, err=True, nl=False)
        sys.exit(result.exit_code)

    @cli.command("install-agent-hooks")
    @click.argument("agent", type=click.Choice(list(_HOOK_AGENTS) + ["all"]))
    @click.option("--path", "repo_path", default=".", help="Repository path (default: current directory).")
    def install_agent_hooks(agent: str, repo_path: str) -> None:
        """Write the agent's own hook configuration so it calls `cf hook AGENT` before each action."""
        from codefence import agent_hooks

        repo_root = _find_repo_root(repo_path)
        notes = {
            "claude-code": "Commit .claude/settings.json so the whole team gets it. Verify with /hooks inside Claude Code.",
            "cursor": "Cursor's docs do not confirm that preToolUse fires for file edits; its documented edit hook "
                      "(afterFileEdit) runs after the edit and cannot block, so WRITE is judged by `cf scan` there.",
            "codex": "Codex only runs hooks it trusts and that are enabled: review them with /hooks in the Codex CLI.",
            "copilot": "Copilot CLI and the cloud agent read .github/hooks/*.json from the repository.",
            "gemini": "Gemini CLI loads project hooks only in a trusted folder: confirm with the /hooks panel. Its hook timeout is in milliseconds.",
        }
        for name in (list(_HOOK_AGENTS) if agent == "all" else [agent]):
            try:
                res = agent_hooks.install(repo_root, name)
            except agent_hooks.AgentHookError as exc:
                click.echo(f"{name}: {exc}")
                sys.exit(exitcodes.CONFIG_ERROR)
            state = "created" if res.created else ("updated" if res.changed else "already installed")
            click.echo(f"{name}: hook {state}: {os.path.relpath(res.path, repo_root)}")
            click.echo(f"  {notes[name]}")
        if os.name == "nt" and agent in ("codex", "all"):
            click.echo("Warning: .codex/hooks.json contains a machine-specific cf.exe path. Do not commit it.")
        if os.name != "nt" or agent != "codex":
            click.echo("Other agents and POSIX hooks require cf on the agent's PATH.")
        click.echo("Run cf doctor and verify both allow and deny inside the client.")
        if os.name == "nt":
            click.echo("Windows hook protection is NOT WORKING pending a real Codex retest.")
        click.echo("Not mediated: tools with no file/command/URL argument (and MCP tools). `cf scan` still judges the resulting diff.")

    @cli.command("uninstall-agent-hooks")
    @click.argument("agent", type=click.Choice(list(_HOOK_AGENTS) + ["all"]))
    @click.option("--path", "repo_path", default=".", help="Repository path (default: current directory).")
    def uninstall_agent_hooks(agent: str, repo_path: str) -> None:
        """Remove only the entries CodeFence added to the agent's hook configuration."""
        from codefence import agent_hooks

        repo_root = _find_repo_root(repo_path)
        for name in (list(_HOOK_AGENTS) if agent == "all" else [agent]):
            try:
                res = agent_hooks.uninstall(repo_root, name)
            except agent_hooks.AgentHookError as exc:
                click.echo(f"{name}: {exc}")
                sys.exit(exitcodes.CONFIG_ERROR)
            click.echo(f"{name}: " + ("removed" if res.changed else "nothing to remove"))

    @cli.command("rules")
    @click.argument("rule_id", required=False)
    def rules_cmd(rule_id: str | None) -> None:
        """List every rule ID, or explain one (e.g. `cf rules CF005`)."""
        from codefence.rules import all_rules

        if rule_id:
            sys.exit(_explain_rule(rule_id))
        for rule in all_rules():
            lock = "" if rule.suppressible else "  (cannot be suppressed)"
            click.echo(f"{rule.id}  {rule.name:<26} {rule.category:<16} {rule.level}{lock}")

    @cli.command("ignore")
    @click.argument("rule_id", required=False)
    @click.option("--file", "file_glob", default=None, metavar="GLOB",
                  help="Limit the exception to files matching this path/glob (e.g. codefence/pipeline.py, legacy/).")
    @click.option("--fingerprint", default=None, help="Limit the exception to one specific finding (see the report's `fp`).")
    @click.option("--reason", default=None, help="Why this risk is accepted. Required.")
    @click.option("--expires", default=None, type=click.DateTime(formats=["%Y-%m-%d"]),
                  help="Date (YYYY-MM-DD) after which the exception stops applying.")
    @click.option("--list", "list_only", is_flag=True, help="List recorded exceptions.")
    @click.option("--remove", "remove_index", type=int, default=None, metavar="N", help="Remove exception number N (see --list).")
    @click.option("--path", "repo_path", default=".", help="Repository path (default: current directory).")
    def ignore_cmd(rule_id, file_glob, fingerprint, reason, expires, list_only, remove_index, repo_path) -> None:
        """Record an accepted-risk exception in .codefence/exceptions.yaml (or --list / --remove them).

        Hard-boundary rules (see `cf rules`) can never be suppressed.
        Commit the file: by default only exceptions already committed at the base ref take effect."""
        from codefence import suppression

        repo_root = _find_repo_root(repo_path)
        cfg = CodeFenceConfig.load(repo_root)
        if not cfg.is_initialized():
            click.echo("CodeFence is NOT initialized in this repository. Run `cf init` first.")
            sys.exit(exitcodes.CONFIG_ERROR)

        def audit(event_type: str, detail: dict) -> None:
            try:
                get_audit_log(cfg).record_event(event_type=event_type, detail={"agent": agent_name, **detail})
            except Exception:
                pass

        try:
            if list_only:
                items = suppression.list_exceptions(cfg)
                if not items:
                    click.echo("No exceptions recorded.")
                for i, item in enumerate(items, start=1):
                    entries, problems = suppression.parse_exceptions([item], "exceptions.yaml")
                    status = entries[0].describe() if entries else f"INVALID — {problems[0]}"
                    why = item.get("reason", "") if isinstance(item, dict) else ""
                    click.echo(f"{i}. {status}\n     reason: {why}")
                return
            if remove_index is not None:
                removed = suppression.remove_exception(cfg, remove_index)
                audit("exception_removed", {"exception": str(removed)})
                click.echo(f"Removed exception #{remove_index}.")
                return
            if not rule_id:
                click.echo("Give a RULE (e.g. `cf ignore CF005 --file app/x.py --reason ...`), or use --list / --remove.", err=True)
                sys.exit(exitcodes.CONFIG_ERROR)
            if not reason or not reason.strip():
                click.echo("--reason is required: an exception must say why the risk is accepted.", err=True)
                sys.exit(exitcodes.CONFIG_ERROR)
            entry = suppression.add_exception(
                cfg, rule_id, reason, path=file_glob, fingerprint=fingerprint,
                expires=expires.date() if expires else None,
            )
        except ValueError as exc:
            click.echo(f"Cannot update exceptions: {exc}", err=True)
            sys.exit(exitcodes.CONFIG_ERROR)

        audit("exception_added", {"rule": entry.rule, "path": entry.path, "fingerprint": entry.fingerprint,
                                  "reason": entry.reason, "expires": entry.expires.isoformat() if entry.expires else None})
        click.echo(f"Recorded: {entry.describe()}")
        click.echo(f"  in {cfg.exceptions_path}")
        click.echo("  Commit this file: exceptions only take effect once committed at the base ref "
                   "(or pass --trust-working-tree-exceptions for local runs).")

    @cli.group("cache")
    def cache_group() -> None:
        """Manage the incremental architecture-graph cache (a pure speed-up; safe to delete)."""

    @cache_group.command("info")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    def cache_info_cmd(path: str) -> None:
        """Show where this repo's graph cache lives and how big it is."""
        from codefence.graph_cache import cache_info

        cfg = CodeFenceConfig.load(_find_repo_root(path))
        cache_path = cfg.graph_cache_path
        if cache_path is None:
            click.echo("Graph cache is disabled (performance.graph_cache: false).")
            return
        info = cache_info(cache_path)
        click.echo(f"Cache file: {info['path']}")
        click.echo(f"Exists:     {info['exists']}")
        if info["exists"]:
            click.echo(f"Entries:    {info['entries']} file(s), {info['bytes']} bytes")

    @cache_group.command("clear")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    def cache_clear_cmd(path: str) -> None:
        """Delete this repo's graph cache; the next scan rebuilds it from scratch."""
        from codefence.graph_cache import clear_cache

        cfg = CodeFenceConfig.load(_find_repo_root(path))
        cache_path = cfg.graph_cache_path
        if cache_path is None:
            click.echo("Graph cache is disabled (performance.graph_cache: false); nothing to clear.")
            return
        click.echo("Graph cache cleared." if clear_cache(cache_path) else "No graph cache to clear.")

    @cli.command("install-hook")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--strict", is_flag=True, help="Also block the commit on REVISE (default: REVISE only warns).")
    @click.option("--force", is_flag=True, help="If a different pre-commit hook exists, move it aside and chain to it.")
    def install_hook_cmd(path: str, strict: bool, force: bool) -> None:
        """Install a git pre-commit hook that runs `cf scan` (without tests or LLM, so it stays fast)."""
        from codefence import hooks

        repo_root = _find_repo_root(path)
        cfg = CodeFenceConfig.load(repo_root)
        if not cfg.is_initialized():
            click.echo("CodeFence is NOT initialized in this repository. Run `cf init` first.")
            sys.exit(exitcodes.CONFIG_ERROR)
        try:
            res = hooks.install(repo_root, strict=strict, force=force)
        except hooks.HookError as exc:
            click.echo(f"Cannot install the hook: {exc}", err=True)
            sys.exit(exitcodes.CONFIG_ERROR)
        try:
            get_audit_log(cfg).record_event("hook_installed", {"agent": agent_name, "path": res.path, "action": res.action})
        except Exception:
            pass
        click.echo(f"Pre-commit hook {res.action}: {res.path}" + (f" ({res.detail})" if res.detail else ""))
        click.echo("  Blocks the commit on REJECT / errors" + (" and REVISE (--strict)." if strict else "; REVISE only warns."))
        click.echo("  Skips tests and the LLM review for speed (reported as not run); CI runs everything.")
        click.echo("  Skip once, deliberately: git commit --no-verify.   Remove: cf uninstall-hook.")

    @cli.command("uninstall-hook")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    def uninstall_hook_cmd(path: str) -> None:
        """Remove the pre-commit hook CodeFence installed (restoring any hook it moved aside)."""
        from codefence import hooks

        repo_root = _find_repo_root(path)
        try:
            res = hooks.uninstall(repo_root)
        except hooks.HookError as exc:
            click.echo(f"Cannot uninstall the hook: {exc}", err=True)
            sys.exit(exitcodes.CONFIG_ERROR)
        click.echo(f"Pre-commit hook: {res.action}" + (f" — {res.detail}" if res.detail else f" ({res.path})"))

    @cli.command("readiness")
    @click.option("--path", default=".")
    @click.option("--base", default="HEAD")
    @click.option("--json", "json_output", is_flag=True)
    def readiness_cmd(path, base, json_output):
        """Report static change evidence across the 20 engineering domains."""
        from codefence.pipeline import run_validation
        from codefence.project_profile import build_profile
        from codefence.domain_report import domain_report, render
        from codefence.applicability import assess_applicability, CONTEXT_FIELDS

        if not base or base.startswith("-"):
            raise click.BadParameter("invalid base")
        root = _find_repo_root(path)
        cfg = CodeFenceConfig.load(root, base_ref=base)
        result = run_validation(cfg, base_ref=base, run_llm_review=False, run_test_suite=False)
        profile = build_profile(root, cfg)
        context = {key: entry["value"] for key, entry in profile.facts.items()
                   if key in CONTEXT_FIELDS and entry["value"] in CONTEXT_FIELDS[key]}
        report = domain_report(result, profile.facts, assess_applicability(context))
        click.echo(json.dumps(report, indent=2) if json_output else render(report))
        sys.exit(result.exit_code)

    @cli.command("profile")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--json", "json_output", is_flag=True, help="Machine-readable output.")
    def profile_cmd(path: str, json_output: bool) -> None:
        """Show what CodeFence can detect about this project, with confidence, evidence and assumptions."""
        from codefence.project_profile import build_profile

        repo_root = _find_repo_root(path)
        cfg = CodeFenceConfig.load(repo_root, trust_working_tree_policy=True)
        p = build_profile(repo_root, cfg)
        if json_output:
            click.echo(json.dumps({"schema_version": exitcodes.JSON_SCHEMA_VERSION, **p.to_dict()}, indent=2))
            return
        for line in p.summary_lines():
            click.echo(line)
        if p.suggested_layers:
            click.echo("Suggested layers: " + "; ".join(f"{l['name']} ({', '.join(l['paths'])})" for l in p.suggested_layers))
        if p.extra_block_patterns:
            click.echo("Would additionally protect: " + ", ".join(p.extra_block_patterns))
        for n in p.notes:
            click.echo(f"note: {n}")
        click.echo("Assumptions (not detectable from code):")
        for a in p.assumptions:
            click.echo(f"  - {a}")
        from codefence.applicability import coverage_gaps

        if p.declared:
            click.echo("Relevance of the spec's 20 assessment domains for this project (advisory table; reviewed v2 fields may raise severity):")
            order = {"high": 0, "medium": 1, "low": 2, "not-applicable": 3, "unknown": 4}
            for a in sorted(p.applicability, key=lambda x: (order[x.relevance], x.domain.id)):
                if a.relevance == "not-applicable":
                    continue
                state = "assessed by " + ", ".join(a.domain.assessed_by) if a.assessed else "NOT assessed by CodeFence"
                click.echo(f"  {a.relevance:<6}  {a.domain.id:<5} {a.domain.name}  [{state}]")
            gaps = coverage_gaps(p.applicability)
            if gaps:
                click.echo("Relevant domains CodeFence does not assess (cover them another way): "
                           + "; ".join(f"{g.domain.id} {g.domain.name}" for g in gaps))
        else:
            click.echo("Declare `project:` context in the policy (type, criticality, data_sensitivity, deployment, workload, team) "
                       "to see which assessment domains matter for this project.")

    @cli.group("policy")
    def policy_group() -> None:
        """Inspect and validate the effective policy (read-only; never edits it)."""

    def _load_effective_policy(path: str):
        repo_root = _find_repo_root(path)
        return repo_root, CodeFenceConfig.load(repo_root)

    @policy_group.command("migrate")
    @click.option("--path", default=".")
    @click.option("--preset", type=click.Choice(["student", "startup", "enterprise"]))
    def policy_migrate(path, preset):
        """Print a v2 YAML candidate from the effective policy for review. No file is edited."""
        from codefence.constitution import migrate
        _, cfg = _load_effective_policy(path)
        if cfg.policy_info.error:
            click.echo("Invalid source policy", err=True)
            sys.exit(3)
        click.echo(yaml.safe_dump(migrate(cfg.raw, preset), sort_keys=False))

    @policy_group.command("show")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--json", "json_output", is_flag=True, help="Machine-readable output.")
    def policy_show_cmd(path: str, json_output: bool) -> None:
        """Show the policy that is actually enforced, where it came from, and any uncommitted edits ignored."""
        _, cfg = _load_effective_policy(path)
        info = cfg.policy_info
        if json_output:
            click.echo(json.dumps({"schema_version": exitcodes.JSON_SCHEMA_VERSION, "policy_info": info.to_dict(),
                                   "policy": cfg.raw}, indent=2, default=str))
        else:
            click.echo(f"Policy source: {info.source}" + (f" (ref {info.ref})" if info.ref else ""))
            click.echo(f"Policy format version: {cfg.get('version', 1)}")
            if info.note:
                click.echo(f"  note: {info.note}")
            for key in info.pending_changes:
                click.echo(f"  not applied (uncommitted edit): {key}")
            for w in info.warnings:
                click.echo(f"  warning: {w}")
            if info.error:
                click.echo(f"  ERROR: {info.error}")
                click.echo("  Strict built-in defaults are being enforced instead.")
            click.echo(yaml.safe_dump(cfg.raw, sort_keys=True, default_flow_style=False).rstrip())
        sys.exit(exitcodes.CONFIG_ERROR if info.error else exitcodes.APPROVE)

    @policy_group.command("validate")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--json", "json_output", is_flag=True, help="Machine-readable output.")
    def policy_validate_cmd(path: str, json_output: bool) -> None:
        """Validate the policy. Exit 0 if valid, 3 if it is invalid (the same fail-closed rule `cf scan` applies)."""
        _, cfg = _load_effective_policy(path)
        info = cfg.policy_info
        ok = info.error is None
        if json_output:
            click.echo(json.dumps({"schema_version": exitcodes.JSON_SCHEMA_VERSION, "ok": ok, "source": info.source,
                                   "error": info.error, "warnings": list(info.warnings)}, indent=2))
        else:
            click.echo(("✓ policy is valid" if ok else "✗ policy is INVALID") + f" (source: {info.source})")
            if info.error:
                click.echo(f"    {info.error}")
            for w in info.warnings:
                click.echo(f"  ! {w}")
        sys.exit(exitcodes.APPROVE if ok else exitcodes.CONFIG_ERROR)

    @cli.command("doctor")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--json", "json_output", is_flag=True, help="Machine-readable output.")
    def doctor_cmd(path: str, json_output: bool) -> None:
        """Check the setup: git, policy, scanners, audit database, integrations. Exit 3 if something is broken."""
        from codefence import doctor

        repo_root = _find_repo_root(path)
        checks = doctor.run_checks(repo_root)
        code = doctor.exit_code(checks)
        if json_output:
            click.echo(json.dumps({"schema_version": exitcodes.JSON_SCHEMA_VERSION, "ok": code == 0,
                                   "mediation": doctor.mediation(), "checks": [c.to_dict() for c in checks]}, indent=2))
        else:
            marks = {"ok": "✓", "info": "·", "warn": "!", "fail": "✗"}
            for c in checks:
                click.echo(f"{marks[c.status]} {c.title}")
                if c.detail:
                    click.echo(f"    {c.detail}")
                if c.fix and c.status != "ok":
                    click.echo(f"    → {c.fix}")
            click.echo("\nAdapter capabilities (simulated hooks only, installation and delivery unverified)")
            click.echo(doctor.mediation_table())
            click.echo("Partial requires recognized pre-action events. Shell commands do not imply install or network coverage.")
            n_fail = sum(c.status == "fail" for c in checks)
            n_warn = sum(c.status == "warn" for c in checks)
            click.echo(f"\n{n_fail} problem(s), {n_warn} warning(s).")
        sys.exit(code)

    @cli.command("context")
    @click.argument("task")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--budget-chars", type=click.IntRange(min=500, max=500000), default=24000, show_default=True,
                  help="Upper bound on the characters of repository text in the pack.")
    @click.option("--max-files", type=click.IntRange(min=1, max=50), default=8, show_default=True)
    @click.option("--no-tests", "no_tests", is_flag=True, help="Do not include related test files.")
    @click.option("--json", "json_output", is_flag=True, help="Machine-readable output (includes the content).")
    def context_cmd(task: str, path: str, budget_chars: int, max_files: int, no_tests: bool, json_output: bool) -> None:
        """Build the minimal PERMITTED context for TASK: relevant files (full or as outlines), their tests and
        neighbours, read through the confidentiality boundary, fenced as untrusted data."""
        from codefence.context_manager import build_context

        repo_root = _find_repo_root(path)
        cfg = CodeFenceConfig.load(repo_root, trust_working_tree_policy=True)
        if not cfg.is_initialized():
            click.echo("CodeFence is NOT initialized in this repository. Run `cf init` first.")
            sys.exit(exitcodes.CONFIG_ERROR)
        if cfg.policy_info.error:
            click.echo(f"Policy is invalid: {cfg.policy_info.error}", err=True)
            sys.exit(exitcodes.CONFIG_ERROR)
        pack = build_context(cfg, task, budget_chars=budget_chars, max_files=max_files, include_tests=not no_tests)
        try:
            # counts only: neither the task text nor any file content goes into the audit log
            get_audit_log(cfg).record_event("context_pack", {
                "agent": agent_name, **{k: v for k, v in pack.metrics.items()}, "keywords": pack.keywords})
        except Exception:
            pass
        if json_output:
            click.echo(json.dumps({"schema_version": exitcodes.JSON_SCHEMA_VERSION, **pack.to_dict()}, indent=2))
        else:
            click.echo(pack.render_text())

    @cli.group("audit")
    def audit_group() -> None:
        """Audit log: inspect, export and prune."""

    def _audit_cfg(path: str):
        repo_root = _find_repo_root(path)
        cfg = CodeFenceConfig.load(repo_root)
        if not cfg.is_initialized():
            click.echo("CodeFence is NOT initialized in this repository. Run `cf init` first.")
            sys.exit(exitcodes.CONFIG_ERROR)
        if cfg.policy_info.error:
            click.echo(f"Policy is invalid: {cfg.policy_info.error}", err=True)
            sys.exit(exitcodes.CONFIG_ERROR)
        try:
            return cfg, get_audit_log(cfg)
        except ValueError as exc:
            click.echo(f"Audit backend misconfigured: {exc}", err=True)
            sys.exit(exitcodes.CONFIG_ERROR)

    def _audit_guard(fn):
        """Audit-store problems (unreachable, locked, schema too new) are configuration errors, not crashes."""
        import functools

        from codefence.audit import AuditError

        @functools.wraps(fn)
        def wrapper(*a, **kw):
            try:
                return fn(*a, **kw)
            except AuditError as exc:
                click.echo(f"Audit log problem: {exc}", err=True)
                sys.exit(exitcodes.CONFIG_ERROR)
            except Exception as exc:
                if type(exc).__module__.startswith(("sqlite3", "psycopg2")):
                    click.echo(f"Audit store error ({type(exc).__name__}): {exc}", err=True)
                    sys.exit(exitcodes.CONFIG_ERROR)
                raise
        return wrapper

    @audit_group.command("info")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--json", "json_output", is_flag=True, help="Machine-readable output.")
    @_audit_guard
    def audit_info_cmd(path: str, json_output: bool) -> None:
        """Backend, schema version, event count, time span and the configured retention."""
        cfg, log = _audit_cfg(path)
        info = log.info()
        info["retention_days"] = cfg.get("audit.retention_days")
        info["max_events"] = cfg.get("audit.max_events")
        if json_output:
            click.echo(json.dumps({"schema_version": exitcodes.JSON_SCHEMA_VERSION, **info}, indent=2, default=str))
        else:
            for k in ("backend", "path", "repo_id", "schema_version", "current_schema_version", "compatible", "events",
                      "oldest", "newest", "retention_days", "max_events"):
                if k in info:
                    click.echo(f"{k}: {info[k]}")
        if not info.get("compatible", True):
            click.echo(f"Audit log problem: the database has schema version {info['schema_version']}, newer than this "
                       f"CodeFence understands ({info['current_schema_version']}). Upgrade CodeFence.", err=True)
            sys.exit(exitcodes.CONFIG_ERROR)

    @audit_group.command("verify")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--anchor", "anchor_file", default=None, help="A file written by `cf audit anchor` (kept somewhere the audited party "
                  "cannot edit): additionally proves the most recent events were not deleted.")
    @click.option("--json", "json_output", is_flag=True, help="Machine-readable output.")
    @_audit_guard
    def audit_verify_cmd(path: str, anchor_file: str | None, json_output: bool) -> None:
        """Verify the audit log's hash chain: detects edited, deleted, inserted or reordered events. Exit 0 intact,
        1 TAMPERING OR CORRUPTION DETECTED, 3 cannot verify (e.g. the key is missing)."""
        cfg, log = _audit_cfg(path)
        anchor = None
        if anchor_file:
            try:
                with open(anchor_file, encoding="utf-8") as fh:
                    anchor = json.load(fh)
                if not isinstance(anchor, dict) or "id" not in anchor or "hash" not in anchor:
                    raise ValueError("expected an object with 'id' and 'hash'")
            except (OSError, ValueError) as exc:
                click.echo(f"Cannot read the anchor file {anchor_file}: {exc}", err=True)
                sys.exit(exitcodes.CONFIG_ERROR)
        res = log.verify(anchor)
        if json_output:
            click.echo(json.dumps({"schema_version": exitcodes.JSON_SCHEMA_VERSION, **res.to_dict()}, indent=2))
        else:
            click.echo(f"{'INTACT' if res.ok else 'PROBLEM'}: {res.checked} chained event(s) checked"
                       f"{', keyed (HMAC)' if res.keyed else ', unkeyed (SHA-256)'}"
                       f"{f', {res.legacy_unchained} older event(s) predate the chain and are not covered' if res.legacy_unchained else ''}"
                       f"{', anchor matched' if res.anchor_checked and res.ok else ''}.")
            for w in res.warnings:
                click.echo(f"  note: {w}")
            for prob in res.problems:
                click.echo(f"  ✗ {prob}")
            if res.ok and not res.keyed:
                click.echo("  note: unkeyed: this detects accidental damage and edits that do not recompute the chain; set "
                           "CODEFENCE_AUDIT_KEY (held where the audited party cannot read it) to resist a determined editor.")
            if res.ok and not res.anchor_checked:
                click.echo("  note: without an --anchor the deletion of the most recent events cannot be detected.")
        if not res.ok:
            sys.exit(exitcodes.CONFIG_ERROR if (res.problems and "no key is available" in res.problems[0]) else exitcodes.REJECT)

    @audit_group.command("anchor")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--output", "-o", default=None, help="Write the anchor to this file instead of stdout.")
    @_audit_guard
    def audit_anchor_cmd(path: str, output: str | None) -> None:
        """Print the chain's head (event id + hash). Store it OUTSIDE the repository (a CI artifact, a ticket, another
        machine) and give it to `cf audit verify --anchor` later: it is what proves recent events were not deleted."""
        cfg, log = _audit_cfg(path)
        text = json.dumps(log.anchor(), indent=2) + "\n"
        if output:
            with open(output, "w", encoding="utf-8") as fh:
                fh.write(text)
            click.echo(f"Anchor written to {output}. Keep it somewhere the audited party cannot edit.", err=True)
        else:
            click.echo(text, nl=False)

    @audit_group.command("rotate")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--export", "export_file", required=True, help="Where to write the OLD log first (JSONL, with its hashes). Required: "
                  "rotation replaces the log, so the old one must be kept somewhere.")
    @_audit_guard
    def audit_rotate_cmd(path: str, export_file: str) -> None:
        """Start a new hash chain (e.g. to adopt a key: a chain's mode cannot change in place). The old log is exported
        first and its head hash is recorded in the new chain's first event."""
        from codefence.audit_export import export_events

        cfg, log = _audit_cfg(path)
        if os.path.exists(export_file):
            click.echo(f"{export_file} already exists; refusing to overwrite an audit export.", err=True)
            sys.exit(exitcodes.CONFIG_ERROR)
        n = export_events(log.iter_events(), "jsonl", output_path=export_file)
        info = log.rotate()
        click.echo(f"Exported {n} event(s) to {export_file} and started a new chain "
                   f"({'keyed (HMAC)' if log.key else 'unkeyed'}; previous chain was {info['previous_mode'] or 'unchained'}).")
        click.echo("  Keep the export safe: it is the only copy of the old history. `cf audit anchor -o ...` records the new head.")

    @audit_group.command("prune")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--older-than-days", type=click.IntRange(min=1), default=None, help="Override audit.retention_days.")
    @click.option("--keep-last", type=click.IntRange(min=1), default=None, help="Override audit.max_events.")
    @click.option("--dry-run", is_flag=True, help="Report what would be deleted; delete nothing.")
    @_audit_guard
    def audit_prune_cmd(path: str, older_than_days: int | None, keep_last: int | None, dry_run: bool) -> None:
        """Delete old audit events per audit.retention_days / audit.max_events (or the overrides)."""
        cfg, log = _audit_cfg(path)
        days = older_than_days if older_than_days is not None else cfg.get("audit.retention_days")
        cap = keep_last if keep_last is not None else cfg.get("audit.max_events")
        if not days and not cap:
            click.echo("No retention is configured (audit.retention_days / audit.max_events) and no override was given: "
                       "nothing to prune.", err=True)
            sys.exit(exitcodes.CONFIG_ERROR)
        n = log.prune(retention_days=days, max_events=cap, dry_run=dry_run)
        click.echo(f"{'Would delete' if dry_run else 'Deleted'} {n} audit event(s) "
                   f"(retention_days={days}, max_events={cap}).")

    @audit_group.command("export")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--format", "fmt", type=click.Choice(["jsonl", "json", "csv"]), default="jsonl", show_default=True)
    @click.option("--since", default=None, help="Only events at/after this ISO date or datetime (UTC if no zone).")
    @click.option("--until", default=None, help="Only events before this ISO date or datetime.")
    @click.option("--type", "event_types", multiple=True, help="Only these event types (repeatable).")
    @click.option("--output", "-o", default=None, help="Write to this file (atomically) instead of stdout.")
    @_audit_guard
    def audit_export_cmd(path: str, fmt: str, since: str | None, until: str | None, event_types: tuple, output: str | None) -> None:
        """Export audit events (oldest first) as JSONL, JSON or CSV. Events may contain file paths and task
        descriptions: treat the export as sensitive."""
        from codefence.audit_export import ExportError, export_events, parse_when

        cfg, log = _audit_cfg(path)
        try:
            lo, hi = parse_when(since, "--since"), parse_when(until, "--until")
        except ExportError as exc:
            click.echo(str(exc), err=True)
            sys.exit(exitcodes.CONFIG_ERROR)
        events = log.iter_events(since=lo, until=hi, event_types=list(event_types) or None)
        if output:
            count = export_events(events, fmt, output_path=output)
            click.echo(f"Exported {count} event(s) to {output}", err=True)
        else:
            export_events(events, fmt, stream=sys.stdout)

    @cli.group("baseline")
    def baseline_group() -> None:
        """Findings baseline: adopt CodeFence on an existing repo and fail only on NEW findings."""

    def _baseline_cfg(path: str):
        repo_root = _find_repo_root(path)
        cfg = CodeFenceConfig.load(repo_root)
        if not cfg.is_initialized():
            click.echo("CodeFence is NOT initialized in this repository. Run `cf init` first.")
            sys.exit(exitcodes.CONFIG_ERROR)
        if cfg.policy_info.error:
            click.echo(f"Policy is invalid: {cfg.policy_info.error}", err=True)
            sys.exit(exitcodes.CONFIG_ERROR)
        return repo_root, cfg

    def _baseline_audit(cfg, event: str, detail: dict) -> None:
        try:
            get_audit_log(cfg).record_event(event, {"agent": agent_name, **detail})
        except Exception:
            pass

    def _count_by_rule(items) -> str:
        counts: dict[str, int] = {}
        for it in items:
            rid = it.rule_id if hasattr(it, "rule_id") else it.rule
            counts[rid] = counts.get(rid, 0) + 1
        return ", ".join(f"{r}×{n}" for r, n in sorted(counts.items())) or "none"

    def _warn_refused(refused) -> None:
        if refused:
            click.echo(f"\n⚠ {len(refused)} hard-boundary finding(s) already exist in the repository and can NEVER be "
                       f"baselined: {_count_by_rule(refused)}. They are not re-reported on changes that do not add or edit "
                       f"those lines, but a change that does is blocked. Fix them:", err=True)
            for f in refused[:10]:
                click.echo(f"   {f.rule_id} {f.file or ''} — {f.message}", err=True)

    @baseline_group.command("create")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--force", is_flag=True, help="Overwrite an existing baseline.")
    def baseline_create_cmd(path: str, force: bool) -> None:
        """Snapshot every existing finding into .codefence/baseline.json. Review it, then COMMIT it:
        only a baseline committed at the base ref takes effect."""
        from codefence import baseline as bl

        repo_root, cfg = _baseline_cfg(path)
        if os.path.exists(bl.baseline_path(cfg)) and not force:
            click.echo(f"{bl.BASELINE_REL} already exists. Use `cf baseline update` to prune it, or --force to replace it.", err=True)
            sys.exit(exitcodes.CONFIG_ERROR)
        findings, refused = bl.collect_repo_findings(cfg)
        out = bl.write_baseline(cfg, bl.entries_from_findings(findings))
        _baseline_audit(cfg, "baseline_created", {"entries": len(findings), "rules": _count_by_rule(findings)})
        click.echo(f"Baselined {len(findings)} existing finding(s) ({_count_by_rule(findings)}).")
        click.echo(f"  {out}")
        click.echo("  Review it, then COMMIT it. From then on `cf scan` fails only on findings that are not in it.")
        _warn_refused(refused)

    @baseline_group.command("update")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--add-new", is_flag=True, help="ALSO add findings that are not in the baseline yet. Without this, "
                  "update only removes entries whose finding has been fixed, so the baseline can shrink but not grow.")
    def baseline_update_cmd(path: str, add_new: bool) -> None:
        """Remove resolved entries from the baseline (and, with --add-new, accept current findings)."""
        from codefence import baseline as bl

        repo_root, cfg = _baseline_cfg(path)
        existing = bl.load_baseline(cfg, "HEAD", trust_working_tree=True)
        if existing.status == "none":
            click.echo(f"No baseline at {bl.BASELINE_REL}. Run `cf baseline create` first.", err=True)
            sys.exit(exitcodes.CONFIG_ERROR)
        if existing.status == "invalid":
            click.echo(f"The existing baseline is unusable ({'; '.join(existing.problems)}). Use `cf baseline create --force`.", err=True)
            sys.exit(exitcodes.CONFIG_ERROR)
        current, refused = bl.collect_repo_findings(cfg)
        diff = bl.compare(current, existing)
        keep = [e for e in existing.entries if e.key not in {r.key for r in diff.resolved}]
        added = bl.entries_from_findings(diff.new) if add_new else []
        bl.write_baseline(cfg, keep + added)
        _baseline_audit(cfg, "baseline_updated", {"removed": len(diff.resolved), "added": len(added),
                                                  "not_added": 0 if add_new else len(diff.new)})
        click.echo(f"Baseline updated: {len(diff.resolved)} resolved entr(ies) removed, {len(added)} added.")
        if diff.new and not add_new:
            click.echo(f"  {len(diff.new)} finding(s) are NOT in the baseline and were left out ({_count_by_rule(diff.new)}). "
                       f"They will fail scans; fix them, or re-run with --add-new to accept them as pre-existing.")
        click.echo("  Review the change to the file and commit it.")
        _warn_refused(refused)

    @baseline_group.command("show")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--json", "json_output", is_flag=True, help="Machine-readable output.")
    def baseline_show_cmd(path: str, json_output: bool) -> None:
        """List what the baseline currently contains (as committed at HEAD)."""
        from codefence import baseline as bl

        repo_root, cfg = _baseline_cfg(path)
        b = bl.load_baseline(cfg, "HEAD")
        if json_output:
            click.echo(json.dumps({"schema_version": exitcodes.JSON_SCHEMA_VERSION, "status": b.status,
                                   "problems": b.problems, "notes": b.notes,
                                   "entries": [e.to_dict() for e in b.entries]}, indent=2))
            return
        click.echo(f"Baseline status: {b.status}; {len(b.entries)} entr(ies): {_count_by_rule(b.entries)}")
        for e in sorted(b.entries, key=lambda e: (e.rule, e.file or "", e.fingerprint)):
            click.echo(f"  {e.rule} {e.file or '-'} fp {e.fingerprint}")
        for note in b.notes + b.problems:
            click.echo(f"  note: {note}")

    @baseline_group.command("diff")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    @click.option("--json", "json_output", is_flag=True, help="Machine-readable output.")
    def baseline_diff_cmd(path: str, json_output: bool) -> None:
        """Compare the whole repository to the baseline: what is new, what has been resolved.
        Exit 0 if nothing is new, 2 if there are new findings."""
        from codefence import baseline as bl

        repo_root, cfg = _baseline_cfg(path)
        b = bl.load_baseline(cfg, "HEAD", trust_working_tree=True)
        current, _refused = bl.collect_repo_findings(cfg)
        d = bl.compare(current, b)
        if json_output:
            click.echo(json.dumps({"schema_version": exitcodes.JSON_SCHEMA_VERSION, "unchanged": d.unchanged,
                                   "new": [f.to_dict() for f in d.new], "resolved": [e.to_dict() for e in d.resolved]}, indent=2))
        else:
            click.echo(f"{d.unchanged} unchanged, {len(d.new)} new, {len(d.resolved)} resolved.")
            for f in d.new:
                click.echo(f"  NEW      {f.rule_id} {f.file or ''} — {f.message}")
            for e in d.resolved:
                click.echo(f"  RESOLVED {e.rule} {e.file or ''} (fp {e.fingerprint})")
        sys.exit(exitcodes.REVISE if d.new else exitcodes.APPROVE)

    @cli.group("architecture")
    def architecture_group() -> None:
        """Architecture snapshot: the reviewed structural reference used to detect drift (CF016)."""

    @architecture_group.command("snapshot")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    def architecture_snapshot_cmd(path: str) -> None:
        """Write .codefence/architecture.json from the CURRENT code. Review it, then commit it:
        only a snapshot committed at the base ref is trusted, so an agent cannot approve its own
        new dependencies."""
        from codefence.architecture_guard import SNAPSHOT_REL, build_snapshot, parse_layers, write_snapshot

        repo_root = _find_repo_root(path)
        cfg = CodeFenceConfig.load(repo_root, trust_working_tree_policy=True)
        if not cfg.is_initialized():
            click.echo("CodeFence is NOT initialized in this repository. Run `cf init` first.")
            sys.exit(exitcodes.CONFIG_ERROR)
        if cfg.policy_info.error:
            click.echo(f"Policy is invalid: {cfg.policy_info.error}", err=True)
            sys.exit(exitcodes.CONFIG_ERROR)
        snapshot = build_snapshot(cfg.build_graph(), parse_layers(cfg.get("architecture.layers", [])))
        out = write_snapshot(repo_root, snapshot)
        try:
            get_audit_log(cfg).record_event("architecture_snapshot", {
                "agent": agent_name, "units": len(snapshot["units"]), "edges": len(snapshot["edges"])})
        except Exception:
            pass
        click.echo(f"Wrote {SNAPSHOT_REL}: {len(snapshot['units'])} unit(s), {len(snapshot['edges'])} dependency edge(s).")
        click.echo(f"  {out}")
        click.echo("  Review it, then COMMIT it. Until it is committed at the base ref, drift is not checked.")

    @architecture_group.command("show")
    @click.option("--path", default=".", help="Repository path (default: current directory).")
    def architecture_show_cmd(path: str) -> None:
        """Print the current units and the dependency edges between them."""
        from codefence.architecture_guard import build_snapshot, parse_layers

        repo_root = _find_repo_root(path)
        cfg = CodeFenceConfig.load(repo_root, trust_working_tree_policy=True)
        snapshot = build_snapshot(cfg.build_graph(), parse_layers(cfg.get("architecture.layers", [])))
        click.echo(f"{len(snapshot['units'])} unit(s): " + ", ".join(snapshot["units"]))
        for a, b in snapshot["edges"]:
            click.echo(f"  {a} -> {b}")

    return cli


# One shared implementation (_build_cli above); one CLI object per
# installed entry point (see pyproject.toml [project.scripts]).
main = _build_cli("generic")                    # `cf`, `codefence`
main_claude_code = _build_cli("claude-code")     # `cf-claude-code`
main_cursor = _build_cli("cursor")               # `cf-cursor`
main_codex = _build_cli("codex")                 # `cf-codex`
main_copilot = _build_cli("copilot")             # `cf-copilot`
main_gemini = _build_cli("gemini")               # `cf-gemini`


if __name__ == "__main__":
    main()
