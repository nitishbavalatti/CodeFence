"""
Production-readiness rules (CF019 onward). The checks live in readiness_py.py / readiness_files.py; this module is
the catalogue: the stable ID, default level, and the spec-§9 record (impact, confidence, references, remediation)
that `cf rules`, `--explain`, SARIF and docs/05_API.md are generated from.

Conventions
-----------
  * level    -- the DEFAULT level. error/warning make the verdict REVISE; note is reported and does not block. A
                check may lower or raise a single finding (e.g. a CORS wildcard WITHOUT credentials is a note, WITH
                credentials a warning) and says so in the finding's evidence.
  * confidence -- "high" deterministic construct; "medium" pattern-based (can be wrong about intent); "low" heuristic
                (a prompt to look, not a proven defect). Spec §9: heuristic results must be labelled.
  * No readiness rule is a hard boundary: all are suppressible with an audited reason, and all are baselinable.
  * `references` hold only CWE links that are certain.
"""

from __future__ import annotations

from codefence.rules import Rule

_CWE = "https://cwe.mitre.org/data/definitions/{}.html"
_POLICY = "readiness.enabled"


def _rule(
    rid: str, name: str, category: str, level: str, domains: tuple[str, ...], confidence: str,
    summary: str, remediation: str, impact: str, cwe: tuple[int, ...] = (), security_severity: str | None = None,
) -> Rule:
    return Rule(
        id=rid, name=name, category=category, level=level, summary=summary, remediation=remediation,
        suppressible=True, security_severity=security_severity, baselinable=True, impact=impact,
        confidence=confidence, references=tuple(_CWE.format(n) for n in cwe), policy_key=_POLICY,
        domains=domains, engine="readiness",
    )


READINESS_RULES: list[Rule] = [
    # ---------------------------------------------------------------- 5.4 Application and API security
    _rule("CF019", "permissive-cors", "security", "warning", ("5.4",), "medium",
          "Cross-origin resource sharing is configured to accept any origin (a `*` wildcard, a catch-all regex, or the "
          "request's own Origin echoed back). With credentials this lets any website read authenticated responses; "
          "without credentials it is reported as a note.",
          "List the exact origins that need access. Never combine a wildcard or a reflected Origin with credentials. "
          "A genuinely public, unauthenticated API may keep `*`: accept it with `cf ignore CF019 --reason ...`.",
          "A malicious page can make the visitor's browser call this API with the visitor's cookies and read the answer.",
          cwe=(942,), security_severity="5.5"),
    _rule("CF020", "csrf-protection-disabled", "security", "warning", ("5.4",), "medium",
          "Cross-site request forgery protection is switched off: a view is `csrf_exempt`, the CSRF setting is "
          "disabled, or a Django settings file's MIDDLEWARE list has no CsrfViewMiddleware.",
          "Keep CSRF protection on for any endpoint that authenticates with a browser cookie. If the endpoint is a "
          "webhook or token-authenticated API, say so with `cf ignore CF020 --reason ...`.",
          "A malicious site can make a logged-in user's browser submit state-changing requests to this application.",
          cwe=(352,), security_severity="6.0"),
    _rule("CF021", "insecure-cookie", "security", "warning", ("5.4",), "medium",
          "A session or authentication cookie is created without the Secure or HttpOnly protections (explicitly "
          "disabled, or omitted for a cookie whose name marks it as a session/token cookie).",
          "Set `secure=True` and `httponly=True` (and a `samesite` value) on session and authentication cookies; in "
          "framework settings enable SESSION_COOKIE_SECURE and SESSION_COOKIE_HTTPONLY.",
          "Without Secure the cookie travels over plain HTTP; without HttpOnly any injected script can read it.",
          cwe=(614, 1004), security_severity="5.0"),
    _rule("CF022", "jwt-verification-disabled", "security", "error", ("5.4",), "high",
          "A JSON Web Token is decoded without verifying its signature, expiry or audience, or with the `none` "
          "algorithm.",
          "Always verify: pass the key and an explicit `algorithms=[...]` list and keep verify_signature / verify_exp / "
          "verify_aud enabled. If you only need the unverified header to select a key, do not trust its claims.",
          "Anyone can forge a token and be treated as any user, or keep using an expired one.",
          cwe=(347,), security_severity="8.0"),
    _rule("CF023", "mass-assignment", "security", "warning", ("5.4",), "medium",
          "The raw request body is unpacked straight into a model or ORM call (`Model(**request.json)`), or copied "
          "onto an object field by field with setattr, with no allow-list of fields.",
          "Validate the body with a schema (pydantic, marshmallow, a form) or copy only an explicit allow-list of "
          "fields; never accept fields such as `is_admin` or `role` from the client.",
          "A client can set fields it should never control (roles, ownership, prices) by adding them to the request.",
          cwe=(915,), security_severity="6.5"),
    _rule("CF024", "unthrottled-auth-endpoint", "security", "note", ("5.4",), "low",
          "A login, password-reset, token or code-verification endpoint exists and the repository shows no rate "
          "limiting or throttling anywhere. Rate limiting enforced upstream (gateway, proxy, WAF) is invisible to "
          "CodeFence.",
          "Add per-client throttling to credential-guessing endpoints (flask-limiter, slowapi, django-ratelimit, DRF "
          "throttles), or accept this with `cf ignore CF024 --reason \"limited at the gateway\"`.",
          "Credentials, one-time codes and reset tokens can be guessed at machine speed.",
          cwe=(307,), security_severity="3.5"),
    _rule("CF025", "missing-security-headers", "security", "note", ("5.4",), "low",
          "An application object that serves HTML is created and the repository shows no security-header handling "
          "(CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Talisman or SecurityMiddleware). Headers added by a "
          "reverse proxy are invisible to CodeFence.",
          "Add the headers in the app (flask-talisman, secure, Starlette middleware, Django SecurityMiddleware) or at "
          "your proxy and accept this with `cf ignore CF025 --reason ...`.",
          "Browsers get no instruction to block framing, content-type sniffing or downgrade to HTTP.",
          cwe=(693,), security_severity="3.0"),

    # ---------------------------------------------------------------- 5.6 Database and data integrity
    _rule("CF026", "n-plus-one-query", "data", "warning", ("5.6",), "medium",
          "A database query is issued once per item inside a loop, keyed by the loop variable (the N+1 pattern): one "
          "query for the list plus one more for each element.",
          "Fetch the related rows in one query (a join, `select_related` / `prefetch_related`, `joinedload`, or "
          "`WHERE id IN (...)`) and look results up in memory. Loops over a small fixed set are not reported.",
          "Latency and database load grow linearly with the number of rows; it is fast with test data and slow in production.",
          ),
    _rule("CF027", "unindexed-foreign-key", "data", "note", ("5.6",), "medium",
          "A SQLAlchemy foreign-key column has no index (`index=True`, a unique constraint, or an Index in "
          "`__table_args__`). PostgreSQL and SQLite do not index foreign keys automatically (MySQL/InnoDB does).",
          "Add `index=True` to the column or an `Index(...)` in `__table_args__` if the column is used in joins, "
          "filters or ON DELETE checks.",
          "Joins, lookups by parent and cascading deletes scan the whole table once it grows."),
    _rule("CF028", "unsafe-migration", "data", "warning", ("5.6",), "medium",
          "A schema migration drops a table or column or deletes a model, adds a NOT NULL column with no default "
          "(Alembic), or cannot be reversed (an empty downgrade, `RunSQL` without `reverse_sql`, `RunPython` without "
          "reverse code; reversibility gaps are notes).",
          "Use expand/contract: ship code that no longer reads the column first, then drop it; add NOT NULL columns "
          "with a server default (or nullable first, backfill, then tighten); provide a downgrade or say why none exists.",
          "Data is lost or the migration fails or locks the table on a populated database, with no way back."),
    _rule("CF029", "connection-per-request", "data", "warning", ("5.6", "5.5"), "medium",
          "A database, cache or search client (psycopg2, pymysql, MongoClient, redis, SQLAlchemy `create_engine` ...) "
          "is created inside an HTTP request handler or inside a loop instead of once at startup.",
          "Create the client or engine once (module level or application factory) and reuse its connection pool.",
          "Every request pays connection setup and can exhaust the database's connection limit under load."),
    _rule("CF030", "non-atomic-multi-write", "data", "note", ("5.6",), "low",
          "A function performs several database writes (or commits more than once) with no transaction scope in "
          "sight: no `atomic`, `begin()`, `with connection:` or ATOMIC_REQUESTS. A failure part-way leaves partial data.",
          "Wrap the related writes in one transaction (`transaction.atomic`, `with session.begin()`, `with conn:`), "
          "or accept this with a reason if the writes are independent.",
          "A crash or exception between the writes leaves the data inconsistent."),
    # ---------------------------------------------------------------- 5.8 Reliability
    _rule("CF031", "network-call-without-timeout", "reliability", "warning", ("5.8",), "high",
          "A network call that has no timeout by default (urllib `urlopen`, `http.client`, `smtplib`, "
          "`socket.create_connection`, a `requests.Session` call) is made without one, or a client is given "
          "`timeout=None`. Direct `requests.get/post` without a timeout is reported by the static-analysis rule (CF008).",
          "Pass an explicit timeout (connect and read) to every network call.",
          "One slow or hung dependency blocks the calling thread forever and cascades into an outage.",
          cwe=(400,)),
    _rule("CF032", "unbounded-retry", "reliability", "warning", ("5.8",), "medium",
          "A retry never gives up (a `while True` loop that swallows the error, `@retry` with no stop condition, "
          "`backoff` with no max tries or time), or retries immediately with no delay. Without a delay it is a note.",
          "Bound retries by attempts or elapsed time and back off between them (exponential, with jitter).",
          "A failing dependency is hammered at full speed and the caller never recovers or reports failure.",
          cwe=(400,)),
    _rule("CF033", "retry-non-idempotent", "reliability", "warning", ("5.8",), "medium",
          "An operation that is not idempotent (POST, a payment/charge, sending a message, an INSERT) is wrapped in "
          "automatic retry, or an HTTP retry policy includes POST, and no idempotency key or de-duplication is visible.",
          "Send an idempotency key (and make the server de-duplicate on it), or retry only idempotent methods.",
          "A retry after a timeout whose first attempt actually succeeded charges, sends or creates twice."),
    # ---------------------------------------------------------------- 5.5 Scalability and performance
    _rule("CF034", "blocking-call-in-async", "performance", "warning", ("5.5",), "high",
          "An `async def` function makes a blocking call (`time.sleep`, `requests`, `urlopen`, `subprocess.run`, "
          "a synchronous database driver) directly on the event loop.",
          "Use the async equivalent (`asyncio.sleep`, `httpx.AsyncClient`, `asyncio.create_subprocess_exec`) or run the "
          "blocking call with `asyncio.to_thread` / `run_in_executor`.",
          "The whole event loop stalls while the call runs: every other request waits, so throughput collapses."),
    _rule("CF035", "unbounded-query-result", "performance", "note", ("5.5", "5.6"), "low",
          "An HTTP endpoint loads every row of a query (`.all()` / `fetchall()`) with no limit, pagination or slice in "
          "sight.",
          "Paginate (`limit`/`offset` or keyset) or stream the result and cap the page size. Small, bounded lookup "
          "tables can be accepted with a reason.",
          "Memory, latency and payload size grow with the table; one large table can take the endpoint down.",
          cwe=(770,)),
    _rule("CF036", "unbounded-cache-growth", "performance", "note", ("5.5",), "low",
          "A module-level dict/list/set used as a cache or `seen` set is added to inside functions and nothing in the "
          "file ever removes from it and no size limit or TTL library is used.",
          "Use a bounded cache (`functools.lru_cache(maxsize=N)`, `cachetools.TTLCache`) or evict explicitly.",
          "The process's memory grows for as long as it runs until it is killed.",
          cwe=(770,)),

    # ---------------------------------------------------------------- 5.14 Dependency and supply-chain security
    _rule("CF037", "unpinned-requirement", "dependency", "note", ("5.14",), "medium",
          "A deployable application's requirements file adds a package with no version pin (no `==`; a bare name or only "
          "a lower bound). Libraries legitimately declare ranges and are not reported.",
          "Pin exact versions (`pip-compile`, `uv pip compile`, Poetry/uv/PDM lock files) so every build installs the "
          "same code; keep ranges in the library's own metadata only.",
          "Two builds of the same commit can install different code; a compromised or breaking release is pulled in silently."),
    _rule("CF038", "missing-lockfile", "dependency", "note", ("5.14",), "medium",
          "A deployable application declares dependencies (package.json, Pipfile, Poetry/uv/PDM project) but no lock "
          "file is committed next to it.",
          "Commit the lock file (package-lock.json / yarn.lock / pnpm-lock.yaml, Pipfile.lock, poetry.lock, uv.lock, "
          "pdm.lock) and install from it in CI and in the image.",
          "Builds are not reproducible and a malicious or broken new release is installed without review."),
    _rule("CF039", "insecure-package-source", "dependency", "warning", ("5.14",), "high",
          "Packages are fetched over plain HTTP, from an extra index (dependency confusion), or with TLS verification "
          "turned off (`--trusted-host`, `strict-ssl false`, `curl -k`, `GIT_SSL_NO_VERIFY`).",
          "Use HTTPS package indexes with verification on, a single trusted index (or a private index that proxies PyPI), "
          "and hash-checked installs where possible.",
          "An attacker on the network or a public package with the same name as a private one can inject code into the build.",
          cwe=(295,), security_severity="5.5"),
    # ---------------------------------------------------------------- 5.7 Testing and quality assurance
    _rule("CF040", "test-without-assertion", "testing", "note", ("5.7",), "medium",
          "A test function asserts nothing: no `assert`, no `assert*` / `pytest.raises` call, no checking helper, or its "
          "body is empty or only `assert True`.",
          "Assert the behaviour the test is about. A deliberate smoke test can say so with a reason (`cf ignore CF040`).",
          "A regression that changes a return value without raising can go unnoticed."),
    _rule("CF041", "flaky-test-pattern", "testing", "note", ("5.7",), "low",
          "A test depends on something that varies between runs: a fixed `time.sleep`, unseeded randomness, the wall "
          "clock (`datetime.now()`) with no clock freezing, or a live call to an external host.",
          "Replace sleeps with polling on a condition or a fake clock, seed random generators, freeze or inject the "
          "clock, and use a fake server or recorded response instead of the internet.",
          "The test passes and fails at random, trains the team to ignore red builds and slows the suite."),
    # ---------------------------------------------------------------- 5.12 / 5.16 Observability and privacy
    _rule("CF042", "sensitive-data-in-logs", "privacy", "warning", ("5.12", "5.16"), "medium",
          "A log call includes a value named like a credential or personal identifier (password, token, secret, api key, "
          "card number, SSN ...) or dumps the whole request headers or cookies.",
          "Log an identifier, not the secret; mask or hash sensitive values (`mask(token)`), and never log Authorization "
          "headers or cookies.",
          "Credentials and personal data end up in log files, aggregators and backups with a much wider audience than the database.",
          cwe=(532,), security_severity="5.0"),
    _rule("CF043", "sensitive-field-unprotected", "privacy", "warning", ("5.16",), "medium",
          "A database model stores a password, card number, CVV or national ID in an ordinary text column with no "
          "encryption or hashing in sight.",
          "Store passwords only as salted hashes (argon2/bcrypt via the framework), and encrypt card or ID numbers "
          "(or do not store them: use the payment provider's token).",
          "A database leak, backup or SQL injection exposes the raw values.",
          cwe=(256, 312), security_severity="6.0"),

    # ---------------------------------------------------------------- 5.10 / 5.11 / 5.15 Deployment, CI/CD, configuration
    _rule("CF044", "container-runs-as-root", "deployment", "warning", ("5.10",), "medium",
          "The final stage of a Dockerfile never switches to a non-root user (no `USER`, or the last `USER` is root). "
          "Images known to run unprivileged (distroless nonroot, `-unprivileged`, rootless, bitnami) and `scratch` are not reported.",
          "Create an unprivileged user and add `USER <name>` before the entrypoint; run the app on a port above 1024.",
          "A vulnerability in the app gives the attacker root inside the container, which makes a container escape far easier."),
    _rule("CF045", "unpinned-base-image", "deployment", "warning", ("5.10",), "high",
          "A Dockerfile `FROM` uses an image with no tag or the moving `latest` tag and no digest.",
          "Pin a specific version tag (`python:3.12.4-slim`) and, for reproducible builds, its `@sha256:` digest.",
          "The same Dockerfile builds different images on different days; an upstream change or compromise reaches production unreviewed."),
    _rule("CF046", "remote-script-execution", "deployment", "warning", ("5.10", "5.11", "5.14"), "high",
          "Code is downloaded and executed in one step (`curl ... | sh`, `bash <(curl ...)`) or fetched into an image "
          "with `ADD https://...` without a checksum.",
          "Download to a file, verify a pinned checksum or signature, then run it; prefer the distribution's package "
          "manager or a pinned release artifact; use `ADD --checksum=sha256:...` for remote files.",
          "Whoever controls that URL (or a network position on the path) runs code in your build or image.",
          cwe=(494,), security_severity="6.5"),
    _rule("CF047", "workflow-script-injection", "deployment", "error", ("5.11",), "high",
          "A GitHub Actions `run:` step (or github-script) interpolates attacker-controllable event data "
          "(issue/PR titles and bodies, branch names, commit messages) directly into a script with `${{ ... }}`.",
          "Pass the value through an environment variable (`env: TITLE: ${{ github.event.issue.title }}`) and use "
          "`\"$TITLE\"` in the script, so the shell never parses it as code.",
          "A crafted title or branch name runs commands in the workflow with its token and secrets.",
          cwe=(94,), security_severity="8.0"),
    _rule("CF048", "workflow-mutable-action-ref", "deployment", "warning", ("5.11", "5.14"), "high",
          "A workflow uses an action pinned to a branch (`@main`, `@master`, `@latest`), or a third-party action pinned "
          "only to a movable tag (reported as a note).",
          "Pin third-party actions to a full commit SHA (keep the version in a comment) and let Dependabot update them.",
          "The action's owner (or anyone who compromises their repository) can change what runs with your secrets without any change in your repo."),
    _rule("CF049", "workflow-dangerous-permissions", "deployment", "warning", ("5.11",), "medium",
          "A workflow grants `permissions: write-all`, or runs on `pull_request_target` and checks out the pull "
          "request's own code (the classic \"pwn request\", reported as an error).",
          "Grant only the scopes a job needs (`permissions: contents: read`). Never run untrusted PR code from "
          "`pull_request_target`: use `pull_request`, or split a privileged workflow that does not check out the PR head.",
          "Untrusted code runs with a write token and repository secrets.",
          cwe=(250,), security_severity="7.5"),
    _rule("CF050", "insecure-config-setting", "configuration", "warning", ("5.15",), "medium",
          "Configuration that is unsafe outside development: `DEBUG = True` in a non-dev settings module, "
          "`ALLOWED_HOSTS = ['*']`, or a secret read from the environment with a hard-coded fallback "
          "(`os.getenv('SECRET_KEY', 'changeme')`).",
          "Default to the safe value: debug off, an explicit host list, and no fallback for secrets (fail at startup "
          "if the variable is missing). Put development values in a dev-only settings file.",
          "A forgotten default reaches production: debug pages leak code and secrets, anyone can forge sessions signed with the fallback key.",
          cwe=(489, 798), security_severity="5.5"),
    _rule("CF051", "missing-health-endpoint", "deployment", "note", ("5.8", "5.12"), "low",
          "A Dockerfile is added or changed for a web service and the repository has no `HEALTHCHECK`, no "
          "health/readiness route and no liveness/readiness probe in any YAML manifest.",
          "Add a cheap `/healthz` route (and a readiness check if the service has dependencies) and wire it to "
          "`HEALTHCHECK` or your orchestrator's probes.",
          "Orchestrators cannot tell a hung process from a healthy one, so a stuck instance keeps receiving traffic."),
    _rule("CF052", "task-enqueued-before-commit", "reliability", "warning", ('5.9',), "medium",
          "A delay or apply_async call executes inside a Django atomic block or decorated function.",
          "Register a callback with transaction.on_commit and bind the arguments at registration.",
          "A worker may see missing rows or act on rolled-back data."),
    _rule("CF053", "consumer-retry-policy", "reliability", "note", ('5.9',), "low",
          "A Celery shared task has a repository broker setting but no visible retry bound or dead-letter policy.",
          "Check broker defaults and document a retry limit or dead-letter route.",
          "Repeated failures can consume worker capacity or lose work."),
    _rule("CF054", "paid-api-call-in-loop", "performance", "note", ('5.17',), "medium",
          "A metered SDK request uses a loop variable from a collection without a visible fixed size.",
          "Batch inputs where supported and set a request budget.",
          "Request counts and latency grow with input size."),
    _rule("CF055", "missing-output-token-limit", "performance", "note", ('5.17',), "medium",
          "A recognized generation request omits an explicit output token budget.",
          "Pass a model-supported output token limit based on the task.",
          "Long responses can consume more time and budget than intended."),
    _rule("CF056", "inaccessible-markup", "accessibility", "note", ('5.19',), "medium",
          "An HTML or Jinja tag lacks language, image alternative, control label or icon name, or sets positive tabindex.",
          "Declare lang, add appropriate alt and labels, name icon controls and use document focus order.",
          "Keyboard and screen-reader users may miss controls or encounter confusing focus order."),
    _rule("CF057", "pod-security-settings", "deployment", "warning", ('5.10', '5.15'), "high",
          "Kubernetes explicitly permits root, privileged execution, host networking or sensitive literal environment settings.",
          "Use non-root identities, isolated networking and secret references.",
          "A workload can gain host privileges or leak credentials."),
    _rule("CF058", "pod-resource-and-health", "deployment", "note", ('5.5', '5.8', '5.10'), "medium",
          "A Kubernetes container lacks requests or limits, uses latest, or exposes a port without probes.",
          "Set measured budgets, pin the image and configure probes for serving containers.",
          "Scheduling, rollout and health decisions can be unreliable."),
    _rule("CF059", "compose-exposure", "deployment", "warning", ('5.10', '5.15'), "medium",
          "Compose grants privilege, uses sensitive literal settings or publishes a database on all interfaces.",
          "Drop privilege, reference secrets and restrict published addresses.",
          "A local development service can expose credentials or database access."),
    _rule("CF060", "compose-dependency-health", "deployment", "note", ('5.8', '5.10'), "low",
          "A Compose service named by depends_on has no enabled healthcheck in the file.",
          "Check image defaults and gate dependent startup on service health.",
          "A dependent process can start before its dependency is usable."),
    _rule("CF061", "workflow-release-gates", "deployment", "note", ('5.11',), "low",
          "A deployment lacks an environment or test dependency, migrates without a backup step, or publishes without provenance.",
          "Review deployment environments, job dependencies, recovery steps and artifact attestations.",
          "A release may bypass testing or be difficult to verify or reverse."),
    _rule("CF062", "terraform-resource-risk", "deployment", "warning", ('5.10', '5.15'), "medium",
          "Literal Terraform settings expose buckets or admin ports, disable encryption or embed credentials. S3 state without visible locking is advisory.",
          "Restrict ingress and ACLs, enable encryption, reference a secret store and configure state locking.",
          "Public access, data disclosure or concurrent state changes can cause damage."),
    _rule("CF063", "environment-contract", "configuration", "note", ('5.15',), "low",
          "A Python environment read is missing from an existing example or a startup module assigns an optional value without a visible guard.",
          "Document the variable and validate required startup settings.",
          "A deployment may fail only after it starts serving traffic."),
    _rule("CF064", "unchecked-request-data", "security", "note", ('5.4',), "low",
          "A route reads request data without a recognizable schema, conversion or conditional check.",
          "Validate input at the request boundary.",
          "Invalid data may reach business logic."),
    _rule("CF065", "unsafe-html-trust", "security", "warning", ('5.4',), "medium",
          "A handler or template marks request data as trusted HTML.",
          "Keep escaping enabled or sanitize with an allowlist first.",
          "Untrusted markup may execute in a browser."),
    _rule("CF066", "unhandled-outbound-failure", "reliability", "note", ('5.8',), "low",
          "A route makes a direct outbound request without a visible handler or resilience decorator.",
          "Define failure behavior and test the fallback.",
          "An upstream outage can break the route."),
    _rule("CF067", "service-observability", "reliability", "note", ('5.12',), "low",
          "A handler prints, logs without context, or uses a metrics client without visible export.",
          "Add structured request context and check the metrics integration.",
          "Failures can be hard to trace."),
    _rule("CF068", "personal-data-lifecycle", "privacy", "note", ('5.16',), "low",
          "A personal field lacks visible lifecycle handling, appears in a URL or belongs to a route without visible access logging.",
          "Review retention, deletion and audit handling and keep identifiers out of URLs.",
          "Personal data may persist or appear in logs."),
    _rule("CF069", "resource-growth", "performance", "note", ('5.5',), "medium",
          "An unbounded queue, loop-created worker or repeated parsing operation appears.",
          "Bound queues and concurrency and reuse repeated computations where valid.",
          "Resource usage may grow with demand."),
    _rule("CF070", "recovery-evidence", "deployment", "note", ('5.13',), "low",
          "A database service lacks visible persistence or backup linkage, or a dump script lacks remote copy or restore verification.",
          "Check persistent storage, independent backups and restore drills.",
          "Restart or host failure may lose data."),
    _rule("CF071", "documentation-drift", "documentation", "note", ('5.18',), "low",
          "An environment section omits a setting, a runnable README lacks startup guidance or a route changed without its existing contract.",
          "Review setup instructions, settings and API contract changes.",
          "Developers may rely on stale deployment or API information."),
    _rule("CF072", "incident-alert-quality", "reliability", "note", ('5.20',), "medium",
          "An alert lacks a severity or runbook URL or its delivery failure is ignored.",
          "Label alerts, link response procedures and report delivery errors.",
          "Responders can miss or misroute an incident."),
    _rule("CF073", "dependency-integrity", "dependency", "note", ('5.14',), "medium",
          "A hash-checking requirements file or a remote npm lock entry lacks integrity data.",
          "Regenerate dependency hashes using trusted artifacts.",
          "Dependency changes may not be detected."),
]
