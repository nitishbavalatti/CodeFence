"""
Project context and domain applicability (spec §5 "applicability must be determined by project context", §6).

The developer MAY declare what code cannot show (type, criticality, data sensitivity, deployment, workload, team) in the
policy's `project:` section. Nothing is ever guessed: with nothing declared, relevance is reported as "unknown".

What declared context does and does not do:
  * It drives a RELEVANCE REPORT for each of the spec's 20 assessment domains (`cf profile`): which domains matter for
    this kind of project, why, and which of the relevant ones CodeFence does not assess yet.
  * This relevance table never changes a verdict. Version 2 can separately raise severity from reviewed fields. The policy file can be edited by an AI
    agent, so a field that relaxed enforcement would be a way to talk the tool out of its own gates. Declared context
    can only add information.

Relevance is derived from a small, readable table that follows the examples in spec §6 (a portfolio site vs a CRUD API
vs a high-traffic shop vs a regulated system). It is an engineering judgement, not a measurement: it is advice about where
to look, with the reasons attached so it can be argued with.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# --- vocabularies (the policy schema validates against these) -------------------------------------------------------
PROJECT_TYPES = ("static-site", "cli", "library", "api", "web-app", "realtime-service", "mobile-backend",
                 "data-pipeline", "distributed-system")
CRITICALITY = ("prototype", "personal", "internal-tool", "customer-facing", "mission-critical")
DATA_SENSITIVITY = ("public", "internal", "confidential", "regulated")
DEPLOYMENT = ("local", "single-vm", "containers", "managed-cloud", "multi-region", "on-premises")
WORKLOAD = ("low", "moderate", "high")
TEAM = ("individual", "startup", "multi-team")

CONTEXT_FIELDS: dict[str, tuple[str, ...]] = {
    "type": PROJECT_TYPES, "criticality": CRITICALITY, "data_sensitivity": DATA_SENSITIVITY,
    "deployment": DEPLOYMENT, "workload": WORKLOAD, "team": TEAM,
}

# --- the 20 domains of spec §5 --------------------------------------------------------------------------------------
# `assessed_by`: the CodeFence rules that look at this domain today (empty = not assessed at all).
# `partial`: the rules cover only part of the domain; the note says which part.
@dataclass(frozen=True)
class Domain:
    id: str
    name: str
    assessed_by: tuple[str, ...] = ()
    note: str = ""


DOMAINS: tuple[Domain, ...] = (
    Domain("5.1", "Requirements and system design",
           note="cf requirements compares committed criteria, test links and changed paths. No scan rule infers acceptance or design intent."),
    Domain("5.2", "Architecture and project structure", ("CF005", "CF014", "CF015", "CF016"), "Python only"),
    Domain("5.3", "Code quality and maintainability", ("CF004", "CF005", "CF011"), "Python only; heuristic"),
    Domain("5.4", "Application and API security", ("CF001", "CF008", "CF009", "CF018"),
           note="Checks secrets, Bandit findings, authorization heuristics, CORS, CSRF, cookies, JWT, mass assignment, throttling and headers. Recognizes selected Django class views, literal URLconf links, input checks and unsafe HTML markers. No general dataflow verification."),
    Domain("5.5", "Scalability and performance",
           note="Checks blocking calls in async functions, per-request connections, unbounded queries and cache growth. Also checks container resource declarations. Flags repeated handler work and worker growth. No load tests or capacity estimates."),
    Domain("5.6", "Database and data integrity",
           note="Checks N+1 patterns, explicit index omissions, migration risks, connection creation, multi-write transactions and query bounds. Does not inspect live schemas or query plans."),
    Domain("5.7", "Testing and quality assurance", ("CF003", "CF012", "CF017"),
           note="Runs configured tests and flags untested routes, assertion gaps and flaky patterns. cf coverage-change compares measured file coverage when possible. Flake rates are unknown."),
    Domain("5.8", "Reliability and fault tolerance",
           note="Checks selected timeouts, retries, idempotency and web health signals. Also checks probes and Compose health. Flags unguarded outbound calls. Breaker effectiveness and uptime are unknown."),
    Domain("5.9", "Asynchronous processing and distributed systems",
           note="Checks Django pre-commit dispatch and explicit Celery retry policies. Broker defaults, ordering and delivery semantics are not verified."),
    Domain("5.10", "Infrastructure and deployment",
           note="Checks Dockerfile user, base image and remote scripts. Also checks Kubernetes, Compose and literal Terraform settings. Runtime admission policies are not verified."),
    Domain("5.11", "CI/CD and release governance",
           note="Checks workflow injection, mutable actions, permissions and remote scripts. Checks direct test dependencies, environments, migration recovery and publication steps. External approval policies are not verified."),
    Domain("5.12", "Monitoring and observability",
           note="Checks sensitive logging and health endpoint evidence. Flags print, missing log context and Prometheus export hints. End-to-end propagation is unknown."),
    Domain("5.13", "Disaster recovery and continuity",
           note="Recovery objectives and successful restores require operational evidence. Checks selected database mounts and backup scripts."),
    Domain("5.14", "Dependency and supply-chain security", ("CF006", "CF010"),
           note="Checks new dependencies, direct vulnerabilities, pins, lockfile presence, package sources, remote scripts and action refs. Checks hash presence. cf sbom uses available licence and version snapshots. Missing metadata stays unassessed."),
    Domain("5.15", "Configuration and environment management", ("CF001", "CF002"),
           note="Checks secrets, protected paths and unsafe settings defaults. Checks startup reads and accessible example files. Environment parity is not verified."),
    Domain("5.16", "Privacy, compliance, and data governance",
           note="Checks sensitive logs and selected field declarations. Flags selected retention, deletion, access log and URL patterns. No compliance verification."),
    Domain("5.17", "Cost and resource efficiency",
           note="Checks per-item SDK requests and missing generation token caps. Actual costs require usage and pricing data."),
    Domain("5.18", "Documentation and developer experience",
           note="Documentation quality needs review. Checks setup, environment sections and changed routes against existing contracts."),
    Domain("5.19", "Accessibility and usability",
           note="Checks static HTML and Jinja labels, image alternatives, language, icon names and tabindex. Keyboard and screen-reader behavior require rendered UI testing."),
    Domain("5.20", "Incident response",
           note="Checks alert rule severity, runbook links and swallowed delivery failures. Escalation and response effectiveness require operational evidence."),
)


def _with_readiness_rules(domains: tuple[Domain, ...]) -> tuple[Domain, ...]:
    """Merge the production-readiness rules (CF019+) into each domain they declare, straight from the rule registry,
    so this table cannot drift from the rules that actually exist."""
    from dataclasses import replace

    from codefence.rules import RULES

    by_domain: dict[str, list[str]] = {}
    for rid in sorted(RULES):
        for dom in RULES[rid].domains:
            by_domain.setdefault(dom, []).append(rid)
    return tuple(replace(d, assessed_by=tuple(dict.fromkeys((*d.assessed_by, *by_domain.get(d.id, ()))))) for d in domains)


DOMAINS = _with_readiness_rules(DOMAINS)
DOMAIN_IDS = tuple(d.id for d in DOMAINS)

_LABELS = {0: "not-applicable", 1: "low", 2: "medium", 3: "high"}
_UNKNOWN = "unknown"


@dataclass
class DomainRelevance:
    domain: Domain
    relevance: str                      # high | medium | low | not-applicable | unknown
    reasons: list[str] = field(default_factory=list)

    @property
    def assessed(self) -> bool:
        return bool(self.domain.assessed_by)

    def to_dict(self) -> dict[str, Any]:
        return {"domain": self.domain.id, "name": self.domain.name, "relevance": self.relevance,
                "assessed_by": list(self.domain.assessed_by), "assessed": self.assessed,
                "coverage_note": self.domain.note, "reasons": list(self.reasons)}


# --- the table -------------------------------------------------------------------------------------------------------
# Each rule: (predicate on the declared context, {domain: delta}, reason). Scores start from BASE and are clamped to
# 0..3. A delta of "NA" forces not-applicable. Rules are applied in order, so a later "NA" always wins.
NA = "NA"

BASE: dict[str, int] = {d.id: 1 for d in DOMAINS}
BASE.update({"5.3": 2, "5.4": 2, "5.7": 2, "5.14": 2, "5.15": 2})   # always at least medium for any software

_RULES: list[tuple[str, str, dict[str, Any], str]] = [
    # (field, value-or-"*", {domain: delta|NA}, reason)
    ("type", "static-site", {"5.6": NA, "5.9": NA, "5.8": -1, "5.19": 2, "5.5": 1, "5.10": 1},
     "a static site has no server logic or database, but its accessibility, performance and deployment hygiene matter"),
    ("type", "cli", {"5.6": NA, "5.9": NA, "5.19": NA, "5.12": -1, "5.10": -1, "5.5": -1},
     "a command-line tool has no UI, server or standing infrastructure"),
    ("type", "library", {"5.6": NA, "5.9": NA, "5.19": NA, "5.12": NA, "5.10": -1, "5.13": NA, "5.20": NA, "5.18": 2},
     "a library is consumed by others: its API documentation and supply chain matter more than its operations"),
    ("type", "api", {"5.4": 1, "5.6": 1, "5.8": 1, "5.19": NA, "5.18": 1},
     "an API exposes data and operations: authorization, validation, data integrity and a documented contract matter"),
    ("type", "web-app", {"5.4": 1, "5.6": 1, "5.19": 2, "5.8": 1},
     "a web application serves people through a browser: security, data integrity and accessibility all apply"),
    ("type", "mobile-backend", {"5.4": 1, "5.6": 1, "5.8": 1, "5.5": 1, "5.19": NA},
     "a mobile backend serves many clients you do not control"),
    ("type", "realtime-service", {"5.5": 2, "5.8": 2, "5.9": 1, "5.12": 1, "5.19": NA},
     "a real-time service is judged on latency, concurrency and failure behaviour"),
    ("type", "data-pipeline", {"5.6": 2, "5.9": 2, "5.8": 1, "5.12": 1, "5.19": NA},
     "a data pipeline lives or dies on data integrity, retries, ordering and duplicate handling"),
    ("type", "distributed-system", {"5.5": 1, "5.8": 2, "5.9": 2, "5.12": 2, "5.10": 1, "5.19": NA},
     "a distributed system fails in partial and surprising ways: reliability, messaging and observability dominate"),

    ("criticality", "prototype", {"5.13": NA, "5.20": NA, "5.17": -1, "5.18": -1, "5.12": -1, "5.11": -1},
     "a prototype does not need recovery plans or incident response"),
    ("criticality", "personal", {"5.13": -1, "5.20": NA, "5.11": -1, "5.12": -1},
     "a personal project has no on-call or customers to protect"),
    ("criticality", "internal-tool", {"5.12": 1, "5.18": 1},
     "an internal tool has real users and should be maintainable and observable at a basic level"),
    ("criticality", "customer-facing", {"5.1": 1, "5.8": 1, "5.12": 1, "5.13": 2, "5.20": 2, "5.11": 1, "5.4": 1, "5.16": 1},
     "customers depend on a customer-facing product, so its reliability, recovery and incident handling matter"),
    ("criticality", "mission-critical", {"5.8": 3, "5.12": 2, "5.13": 3, "5.20": 3, "5.11": 2, "5.4": 1, "5.9": 1, "5.6": 1},
     "a mission-critical system must keep working and be recoverable and auditable"),

    ("data_sensitivity", "public", {"5.16": -1}, "public data raises few privacy obligations"),
    ("data_sensitivity", "confidential", {"5.16": 2, "5.4": 1, "5.12": 1, "5.13": 1, "5.15": 1},
     "confidential data needs access control, audit trails and protected configuration"),
    ("data_sensitivity", "regulated", {"5.16": 3, "5.4": 2, "5.12": 2, "5.13": 2, "5.15": 1, "5.6": 1, "5.20": 1},
     "regulated data (health, finance, personal data law) brings access control, audit, retention and breach-response duties"),

    ("workload", "moderate", {"5.5": 1, "5.17": 1}, "moderate traffic makes performance and cost visible"),
    ("workload", "high", {"5.5": 3, "5.8": 1, "5.9": 1, "5.12": 1, "5.17": 1, "5.6": 1},
     "high traffic makes capacity, caching, queues, database performance and observability decisive"),

    ("deployment", "local", {"5.10": NA, "5.12": -1, "5.13": -1}, "software that only runs locally has no deployment to govern"),
    ("deployment", "multi-region", {"5.8": 1, "5.13": 1, "5.10": 1, "5.12": 1}, "multi-region deployment is chosen for availability and recovery"),
    ("deployment", "containers", {"5.10": 1}, "containers make the build and deployment artefacts part of the design"),
    ("deployment", "managed-cloud", {"5.10": 1, "5.17": 1}, "cloud deployment makes configuration, infrastructure-as-code and spend relevant"),

    ("team", "multi-team", {"5.2": 1, "5.18": 1, "5.11": 1}, "several teams need clear boundaries, documentation and release governance"),
]


def declared_context(raw_policy_project: Any) -> dict[str, str]:
    """The valid declared fields only (an invalid value is rejected by the policy schema before it gets here; this
    stays defensive because it is also called with whatever a caller passes)."""
    out: dict[str, str] = {}
    if not isinstance(raw_policy_project, dict):
        return out
    for key, allowed in CONTEXT_FIELDS.items():
        val = raw_policy_project.get(key)
        if isinstance(val, str) and val in allowed:
            out[key] = val
    return out


def assess_applicability(context: dict[str, str]) -> list[DomainRelevance]:
    """-> one DomainRelevance per spec domain. With no declared context every domain is 'unknown': CodeFence does not
    guess what the project needs."""
    if not context:
        return [DomainRelevance(d, _UNKNOWN, ["no project context declared (see the `project:` policy section)"]) for d in DOMAINS]
    score = dict(BASE)
    forced_na: dict[str, str] = {}
    reasons: dict[str, list[str]] = {d.id: [] for d in DOMAINS}
    for field_name, value, deltas, why in _RULES:
        if context.get(field_name) != value:
            continue
        for dom, delta in deltas.items():
            if delta == NA:
                forced_na[dom] = f"{field_name}={value}: {why}"
            else:
                score[dom] = score[dom] + delta
                reasons[dom].append(f"{field_name}={value}: {why}")
    out: list[DomainRelevance] = []
    for d in DOMAINS:
        if d.id in forced_na:
            out.append(DomainRelevance(d, "not-applicable", [forced_na[d.id]]))
            continue
        level = _LABELS[max(1, min(3, score[d.id]))]
        rs = reasons[d.id] or ["no declared context raises or lowers it"]
        out.append(DomainRelevance(d, level, rs))
    return out


def coverage_gaps(items: list[DomainRelevance]) -> list[DomainRelevance]:
    """Domains that matter (medium or high) and that no CodeFence rule assesses: cover them some other way."""
    return [i for i in items if i.relevance in ("high", "medium") and not i.assessed]


def undeclared_fields(context: dict[str, str]) -> list[str]:
    return [k for k in CONTEXT_FIELDS if k not in context]
