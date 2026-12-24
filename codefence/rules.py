"""
Rule registry: a stable ID for every kind of finding CodeFence can raise.

IDs are part of CodeFence's public surface -- CI configs
(`cf check --ignore CF004`), policy exceptions, SARIF output and any
dashboard built on top key off them. So:

  * An ID is NEVER reused or renumbered. Retire a rule by marking it
    deprecated, not by recycling its number.
  * New rules take the next free number. CF014-CF016 are the coupling /
    layering / drift checks; CF017 is 'a check did not complete'; CF019 onward
    are the production-readiness checks (rules_readiness.py).

`suppressible=False` marks the hard boundaries. No policy exception and no
`--ignore` flag can silence them: a secret in a diff, a change to a
protected file, or a failing test suite must always reach a human. (An
exception file is itself something an AI agent could edit, so the rules
that exist to stop the agent can never be waived by one.)
"""

from __future__ import annotations

from dataclasses import dataclass, replace as _dc_replace


@dataclass(frozen=True)
class Rule:
    id: str
    name: str                 # short kebab-case slug
    category: str             # security | confidentiality | architecture | dependency | testing | scope | complexity
    #                           (readiness rules add: data | reliability | performance | observability | privacy |
    #                            deployment | configuration | accessibility | async | cost)
    level: str                # default SARIF level: "error" | "warning" | "note"
    summary: str
    remediation: str
    suppressible: bool = True
    security_severity: str | None = None  # GitHub code-scanning 0.0-10.0 string, security rules only
    # False for rules that describe a CHANGE rather than the repository's state (missing tests for
    # this diff, this diff is too big): a baseline of "existing findings" has no meaning for them.
    baselinable: bool = True
    # Spec §9 record fields. Filled from _META below so the rule definitions above stay readable.
    impact: str = ""
    confidence: str = "high"             # high: deterministic | medium: pattern/tool based | low: heuristic (spec: label them)
    references: tuple[str, ...] = ()     # standards links (CWE); only ones that are certain
    policy_key: str | None = None        # the policy setting that governs this rule, if any
    # Spec section(s) of the master specification this rule assesses (e.g. ("5.4",)). Empty for the original engines.
    domains: tuple[str, ...] = ()
    # Which engine raises it: "core" (the original engines) or "readiness" (production-readiness checks, CF019+).
    engine: str = "core"


RULES: dict[str, Rule] = {r.id: r for r in [
    Rule("CF001", "secret-detected", "security", "error",
         "A probable secret (key, token, password) appears in the change.",
         "Remove the secret from the change, rotate it if it was ever exposed, and load it from the environment or a secret manager.",
         suppressible=False, security_severity="9.0"),
    Rule("CF002", "protected-file-touched", "confidentiality", "note",
         "The change touches a file classified SECRET/CONFIDENTIAL. Its contents were never read or shown to the agent.",
         "Confirm the change to this protected file is intended and reviewed by a human.",
         suppressible=False),
    Rule("CF003", "missing-tests", "testing", "warning",
         "A route/endpoint file changed but no test file was added or modified.",
         "Add or update tests covering the changed endpoint.", baselinable=False),
    Rule("CF004", "excessive-scope", "scope", "warning",
         "The change adds more files or lines than the policy's soft caps.",
         "Split the change, or confirm every new file and line is necessary.", baselinable=False),
    Rule("CF005", "duplicate-functionality", "architecture", "warning",
         "A new class/function looks like a duplicate of one that already exists.",
         "Reuse the existing symbol instead of adding a parallel implementation."),
    Rule("CF006", "new-dependency", "dependency", "warning",
         "The change introduces a third-party dependency that is not declared in the project.",
         "Prefer existing dependencies or the standard library; if it is truly needed, get it approved and declare it."),
    Rule("CF007", "prompt-injection", "security", "error",
         "Repository content attempts to give instructions to the AI agent. (Reserved: not emitted yet -- "
         "untrusted repo content is currently fenced when sent to the reviewer rather than reported.)",
         "Treat the content as untrusted data; CodeFence policy always takes precedence over repository text.",
         suppressible=False),
    Rule("CF008", "static-analysis-finding", "security", "warning",
         "Static analysis (bandit) reported a security issue in a changed file. Level follows bandit's severity.",
         "Fix the flagged code; see the bandit test id in the finding message.", security_severity="5.0"),
    Rule("CF009", "missing-authorization", "security", "warning",
         "A sensitive/destructive operation has no recognizable authorization check.",
         "Protect the operation with the project's existing authorization mechanism.", security_severity="7.0"),
    Rule("CF010", "vulnerable-dependency", "dependency", "warning",
         "A declared dependency has a known vulnerability.",
         "Upgrade to a fixed version (see the finding for fix versions).", security_severity="7.0"),
    Rule("CF011", "high-complexity", "complexity", "note",
         "A function in the change exceeds the cyclomatic-complexity threshold.",
         "Break the function into smaller pieces."),
    Rule("CF013", "unscannable-file", "security", "warning",
         "A changed file could not be scanned (too large, or not a regular file such as a FIFO, device or socket), "
         "so it was not checked for secrets or vulnerabilities.",
         "Remove it or replace it with an ordinary file under the size limit; if it is a legitimate large asset, "
         "record an accepted-risk exception for its path."),
    Rule("CF012", "tests-failed", "testing", "error",
         "The repository's test suite failed with this change applied.",
         "Fix the failing tests or the change that broke them.", suppressible=False),
    Rule("CF018", "possible-secret", "security", "error",
         "A line looks like a hard-coded credential from its SHAPE (a password/api-key assignment with a literal "
         "value, or a URL with a password in it) rather than from a recognised credential format. Treated as a "
         "REJECT by default, but it can be a test fixture or a documentation example.",
         "Move the value to an environment variable or a secret store. If it is a throwaway test value or a "
         "documentation example, accept it with `cf ignore CF018 --file <path> --reason \"...\"` (audited).",
         security_severity="8.0"),
    Rule("CF014", "layering-violation", "architecture", "warning",
         "A changed file imports a module that its architectural layer is not allowed to depend on "
         "(per `architecture.layers` / `architecture.forbidden_imports` in the policy).",
         "Route the dependency through an allowed layer (for example call the service layer instead of "
         "importing the database module), or change the layer rules if the architecture has deliberately changed."),
    Rule("CF015", "circular-dependency", "architecture", "warning",
         "A changed file is part of an import cycle. (Imports inside functions or under TYPE_CHECKING are not counted.)",
         "Break the cycle: move the shared code into a lower-level module, invert the dependency, or defer one import "
         "into the function that needs it."),
    Rule("CF016", "architecture-drift", "architecture", "warning",
         "A changed file introduces a dependency between two parts of the system that the reviewed architecture "
         "snapshot (.codefence/architecture.json) does not contain.",
         "If the new dependency is intended, review it and re-run `cf architecture snapshot` to approve it; "
         "otherwise remove it."),
    Rule("CF017", "check-incomplete", "testing", "error",
         "The test suite did not finish (timed out or the runner aborted), so the change was not verified. "
         "An unfinished check is never treated as a pass.",
         "Fix the hang/crash, or raise `timeouts.tests_seconds` in the policy if the suite is legitimately slow.",
         suppressible=False),
]}


_CWE = "https://cwe.mitre.org/data/definitions/{}.html"

# rule id -> §9 fields. `confidence`: "high" = deterministic check; "medium" = pattern- or tool-based (can be wrong
# about intent); "low" = heuristic, a prompt to look rather than a proven defect.
_META: dict[str, dict] = {
    "CF001": dict(impact="A leaked credential can give an attacker the access it grants, and stays in git history.",
                  references=(_CWE.format(798),), policy_key="security.block_secrets"),
    "CF002": dict(impact="A protected file changed without its contents being visible to the agent; a human must confirm the edit.",
                  policy_key="confidentiality.block_patterns"),
    "CF003": dict(impact="A new or changed endpoint ships without a test, so regressions in it go unnoticed.",
                  policy_key="tests.require_tests_for_new_endpoints"),
    "CF004": dict(impact="Large changes are harder to review and more likely to contain unrelated edits.",
                  policy_key="changes.max_added_lines"),
    "CF005": dict(impact="Parallel implementations drift apart and double the maintenance and bug-fix cost.",
                  confidence="low", policy_key="architecture.prevent_duplication"),
    "CF006": dict(impact="Each new dependency adds supply-chain risk, licence obligations and upgrade work.",
                  confidence="medium", policy_key="dependencies.require_approval"),
    "CF007": dict(impact="Untrusted repository text could try to steer the agent. Reserved: not emitted today.",
                  confidence="low"),
    "CF008": dict(impact="Depends on the bandit check reported; see its test id for the specific weakness.",
                  confidence="medium", policy_key="security.fail_on_severity"),
    "CF009": dict(impact="An operation that changes or exposes data may be callable by someone who should not be allowed to.",
                  references=(_CWE.format(862),), confidence="medium", policy_key="security.require_auth_check"),
    "CF010": dict(impact="A known-vulnerable component can be exploited through the application that uses it.",
                  references=(_CWE.format(1395),), policy_key="security.check_vulnerable_dependencies"),
    "CF011": dict(impact="Very complex functions are harder to understand, test and change safely.",
                  references=(_CWE.format(1121),), confidence="low", policy_key="architecture.complexity_threshold"),
    "CF012": dict(impact="The change breaks behaviour the project's own tests check."),
    "CF013": dict(impact="A file that was not scanned could hide a secret or a vulnerability, so the result is incomplete."),
    "CF014": dict(impact="Layer boundaries erode, so changes in one part ripple unpredictably into others.",
                  policy_key="architecture.layers"),
    "CF015": dict(impact="Import cycles make modules hard to test in isolation and can cause import-time failures.",
                  references=(_CWE.format(1047),), policy_key="architecture.check_cycles"),
    "CF016": dict(impact="New coupling between parts of the system that nobody has reviewed.",
                  policy_key="architecture.check_drift"),
    "CF017": dict(impact="The change was not verified, and an unverified change must not be treated as a pass.",
                  policy_key="timeouts.tests_seconds"),
    "CF018": dict(impact="If real, a hard-coded credential is exposed to everyone who can read the repository.",
                  references=(_CWE.format(798),), confidence="low", policy_key="security.block_secrets"),
}

RULES = {rid: _dc_replace(rule, **_META[rid]) for rid, rule in RULES.items()}

# Production-readiness rules (CF019+). Imported last: rules_readiness builds `Rule` objects from this module.
from codefence.rules_readiness import READINESS_RULES  # noqa: E402

for _r in READINESS_RULES:
    if _r.id in RULES:
        raise RuntimeError(f"duplicate rule id {_r.id}")
    RULES[_r.id] = _r


def get_rule(rule_id: str) -> Rule | None:
    return RULES.get(rule_id.strip().upper())


def is_suppressible(rule_id: str) -> bool:
    rule = get_rule(rule_id)
    return bool(rule and rule.suppressible)


def all_rules() -> list[Rule]:
    return sorted(RULES.values(), key=lambda r: r.id)
