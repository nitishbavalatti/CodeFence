"""
Git / CI Integration (spec section 12.8).

CodeFence doesn't need a bespoke GitHub App server to add value in CI: a
CI job can simply run `cf ci` (this module's entrypoint) against the diff
between the PR branch and its base ref, exit non-zero on REJECT so the
build fails, and post a formatted comment via the `gh` CLI (GitHub's own
official CLI) if it's available and authenticated. No GitHub API client
or token-handling code lives in CodeFence itself -- it defers entirely to
`gh`, which the user already has to auth however their org requires.

    Pull Request -> CodeFence -> Security + Architecture + Scope + Tests -> Pass / Revise / Fail
"""

from __future__ import annotations

import html
import re
import shutil
import os
import subprocess

from codefence.pipeline import ValidationResult, printable

_DECISION_EMOJI = {"APPROVE": "✅", "REVISE": "⚠️", "REJECT": "❌"}


_FIELD_LIMIT = 400
_LLM_LIMIT = 3000


def _clip(text: object, limit: int = _FIELD_LIMIT) -> str:
    s = re.sub(r"\s+", " ", printable(text)).strip()      # one line: untrusted text cannot start a heading/list/quote
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _md_safe(text: object, limit: int = _FIELD_LIMIT) -> str:
    """Neutralise AGENT-CONTROLLED text for a Markdown comment that GitHub renders.

    File names, policy keys, exception paths, bandit text and the LLM's own
    output can all contain Markdown / HTML meant to act on whoever reads the
    comment: `@org/team` mentions that ping people, links that phish, images that
    beacon, `<!--` that hides text. HTML is escaped, Markdown punctuation is
    backslash-escaped, `@` and `://` are broken with an invisible joiner so
    nothing autolinks, and newlines are collapsed so it cannot forge a new block.
    """
    s = html.escape(_clip(text, limit), quote=False)
    s = re.sub(r"([\\`*_{}\[\]()#+\-.!|~>])", r"\\\1", s)
    return s.replace("@", "@\u200b").replace("://", ":\u200b//")


def _code(text: object, limit: int = _FIELD_LIMIT) -> str:
    """An inline code span the content cannot break out of (a file name may itself
    contain backticks, so the delimiter is made longer than any run inside it)."""
    s = _clip(text, limit)
    if "`" not in s and s == s.strip():
        return f"`{s}`"
    longest = max((len(m) for m in re.findall(r"`+", s)), default=0)
    fence = "`" * (longest + 1)
    return f"{fence} {s} {fence}"


# GitHub rejects a comment body over 65,536 characters. Keep well inside it, and never let one list grow with the size of the scan
# (a PR that vendors a library produced a 5 MB comment).
COMMENT_MAX_CHARS = 60_000
MAX_RULE_LINES = 50
MAX_SUPPRESSED_LINES = 25
MAX_BLOCKED_PATHS = 40
_LEVEL_RANK = {"error": 0, "warning": 1, "note": 2}


def _by_priority(findings: list) -> list:
    """Hard-boundary rules first, then by severity; stable, so equal priority keeps scan order."""
    from codefence.rules import all_rules

    hard = {r.id for r in all_rules() if not r.suppressible}
    return sorted(findings, key=lambda f: (0 if f.get("rule_id") in hard else 1, _LEVEL_RANK.get(f.get("level"), 3)))


def render_pr_comment_markdown(result: ValidationResult, task_description: str = "") -> str:
    """Render a ValidationResult as a Markdown PR comment body. Every string that
    originates in the repository under review is neutralised first."""
    emoji = _DECISION_EMOJI.get(result.decision, "•")
    lines = [f"### {emoji} CodeFence: **{result.decision}**"]
    if task_description:
        lines.append(f"_Task: {_md_safe(task_description)}_")
    lines.append("")

    if result.reasons:
        lines.append("**Findings:**")
        for r in result.reasons:
            lines.append(f"- {_md_safe(r)}")
    else:
        lines.append("No findings.")

    rule_findings = result.findings.get("rule_findings", [])
    if rule_findings:
        lines.append("")
        shown = _by_priority(rule_findings)[:MAX_RULE_LINES]
        lines.append("**By rule:**" if len(rule_findings) <= MAX_RULE_LINES else
                     f"**By rule** (the {MAX_RULE_LINES} most severe of {len(rule_findings)}; `cf scan --json` or the SARIF has all of them):")
        for f in shown:
            where = (" " + _code(f"{f['file']}:{f['line']}" if f.get("line") else f["file"])) if f.get("file") else ""
            lines.append(f"- `{f['rule_id']}`{where} — {_md_safe(f['message'])}")
        if len(rule_findings) > MAX_RULE_LINES:
            lines.append(f"- _…and {len(rule_findings) - MAX_RULE_LINES} more._")
    suppressed = result.findings.get("suppressed_findings", [])
    if suppressed:
        lines.append("")
        lines.append(f"**Suppressed by accepted-risk exceptions ({len(suppressed)}):**")
        for f in suppressed[:MAX_SUPPRESSED_LINES]:
            where = _code(f["file"]) if f.get("file") else "(repo-wide)"
            lines.append(f"- `{f['rule_id']}` {where} — _{_md_safe(f['suppression']['reason'])}_")
        if len(suppressed) > MAX_SUPPRESSED_LINES:
            lines.append(f"- _…and {len(suppressed) - MAX_SUPPRESSED_LINES} more._")

    risk = result.findings.get("risk_score", {})
    if risk:
        lines.append("")
        lines.append(
            f"**Risk score:** {risk.get('total', 0)} "
            f"(security {risk.get('security', 0)}, architecture {risk.get('architecture', 0)}, "
            f"complexity {risk.get('complexity', 0)}, dependency {risk.get('dependency', 0)}, "
            f"testing {risk.get('testing', 0)}, scope {risk.get('scope', 0)})"
        )

    blocked = result.findings.get("blocked_context", [])
    if blocked:
        lines.append("")
        lines.append("**Blocked from agent context (never read):** " + ", ".join(_code(b["path"]) for b in blocked[:MAX_BLOCKED_PATHS])
                     + (f" …and {len(blocked) - MAX_BLOCKED_PATHS} more" if len(blocked) > MAX_BLOCKED_PATHS else ""))

    llm = result.findings.get("llm_review")
    if llm and llm.get("ran"):
        lines.append("")
        lines.append("**LLM Reviewer (advisory):**")
        # The reviewer's text is model output steered by the diff it read: untrusted.
        review = printable(llm.get("comments", ""))[:_LLM_LIMIT]
        lines.extend("> " + _md_safe(ln, limit=_LLM_LIMIT) if ln.strip() else ">" for ln in review.splitlines()[:60])

    if result.decision != "APPROVE":
        lines.append("")
        lines.append("_Address the findings above and push a new commit to re-run CodeFence._")

    lines.append("")
    footer = "<sub>Posted by CodeFence — a governance layer for AI-generated code.</sub>"
    lines.append(footer)
    body = "\n".join(lines)
    if len(body) > COMMENT_MAX_CHARS:                    # last line of defence: keep the verdict (top) and the footer
        note = "\n\n_…comment truncated to fit GitHub's 65,536-character limit; `cf scan --json` has the full result._\n\n"
        body = body[: COMMENT_MAX_CHARS - len(note) - len(footer)].rstrip() + note + footer
    return body


def gh_cli_available() -> bool:
    return shutil.which("gh") is not None


def post_pr_comment_via_gh(repo_root: str, pr_number: str, body: str) -> tuple[bool, str]:
    """Post `body` as a comment on the given PR using the `gh` CLI.

    Returns (success, message). Never raises: CI should still report the
    scan result even if commenting fails (e.g. missing auth).
    """
    if not gh_cli_available():
        return False, "`gh` CLI not found on PATH; skipping PR comment."

    from codefence.procutil import run_group

    if not str(pr_number).strip() or str(pr_number).lstrip().startswith("-"):
        return False, "invalid PR number; not posting a comment."           # never let a value be read as a gh option
    try:
        # The body goes on STDIN (`--body-file -`): as an argument, anything over ~128 KB fails with E2BIG ("Argument list too long").
        result = run_group(
            ["gh", "pr", "comment", pr_number, "--body-file", "-"],
            cwd=repo_root, input=body.encode("utf-8"), timeout=_gh_timeout(),
        )
    except OSError as exc:
        return False, f"gh could not be started: {exc}; the comment was not posted (the decision is unaffected)."
    except subprocess.TimeoutExpired:
        return False, f"gh pr comment timed out after {_gh_timeout():g}s; the comment was not posted (the decision is unaffected)."
    if result.returncode != 0:
        return False, f"gh pr comment failed: {result.stderr.decode('utf-8', 'replace').strip()}"
    return True, "Comment posted."


def _gh_timeout() -> float:
    try:
        v = float(os.environ.get("CODEFENCE_GH_TIMEOUT", "60"))
        return v if v > 0 else 60.0
    except ValueError:
        return 60.0


def exit_code_for_ci(decision: str, fail_on: object = "reject", error_kind: str | None = None) -> int:
    """How the build reacts to a decision.

    `fail_on="reject"` (the default, the documented behaviour): APPROVE and REVISE both let the
    build proceed (REVISE is a warning a human should look at), REJECT fails it.

    Anything else is STRICT: REVISE fails the build too. Strict is also what an unrecognised value
    means -- a typo in the policy must not silently weaken the gate. REJECT always fails.
    REVISE includes "a changed file could not be scanned" (CF013), which a strict gate should not
    let through."""
    if error_kind:
        return 3                      # codefence.exitcodes.CONFIG_ERROR: never a pass, never confused with a verdict
    if decision == "REJECT":
        return 1
    if fail_on == "reject":
        return 0
    return 1 if decision == "REVISE" else 0
