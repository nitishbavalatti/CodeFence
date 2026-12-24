# Production readiness checks

The 55 checks below report changed constructs. Each heading gives default level and confidence. A note is advisory. Warnings and errors require REVISE. Per-finding levels in the evidence take precedence. No readiness finding can override a hard gate.

Use `cf scan --explain ID` for guidance. For every entry, substitute its ID in `cf ignore ID --file path --reason "reviewed justification" --expires YYYY-MM-DD`. Review and commit the policy change. A findings baseline records pre-existing findings separately. Keep architecture snapshots separate.

## Domain coverage

* **5.1 Requirements and system design** cf requirements compares committed criteria, test links and changed paths. No scan rule infers acceptance or design intent.
* **5.2 Architecture and project structure** Python only
* **5.3 Code quality and maintainability** Python only; heuristic
* **5.4 Application and API security** Checks secrets, Bandit findings, authorization heuristics, CORS, CSRF, cookies, JWT, mass assignment, throttling and headers. Recognizes selected Django class views, literal URLconf links, input checks and unsafe HTML markers. No general dataflow verification.
* **5.5 Scalability and performance** Checks blocking calls in async functions, per-request connections, unbounded queries and cache growth. Also checks container resource declarations. Flags repeated handler work and worker growth. No load tests or capacity estimates.
* **5.6 Database and data integrity** Checks N+1 patterns, explicit index omissions, migration risks, connection creation, multi-write transactions and query bounds. Does not inspect live schemas or query plans.
* **5.7 Testing and quality assurance** Runs configured tests and flags untested routes, assertion gaps and flaky patterns. cf coverage-change compares measured file coverage when possible. Flake rates are unknown.
* **5.8 Reliability and fault tolerance** Checks selected timeouts, retries, idempotency and web health signals. Also checks probes and Compose health. Flags unguarded outbound calls. Breaker effectiveness and uptime are unknown.
* **5.9 Asynchronous processing and distributed systems** Checks Django pre-commit dispatch and explicit Celery retry policies. Broker defaults, ordering and delivery semantics are not verified.
* **5.10 Infrastructure and deployment** Checks Dockerfile user, base image and remote scripts. Also checks Kubernetes, Compose and literal Terraform settings. Runtime admission policies are not verified.
* **5.11 CI/CD and release governance** Checks workflow injection, mutable actions, permissions and remote scripts. Checks direct test dependencies, environments, migration recovery and publication steps. External approval policies are not verified.
* **5.12 Monitoring and observability** Checks sensitive logging and health endpoint evidence. Flags print, missing log context and Prometheus export hints. End-to-end propagation is unknown.
* **5.13 Disaster recovery and continuity** Recovery objectives and successful restores require operational evidence. Checks selected database mounts and backup scripts.
* **5.14 Dependency and supply-chain security** Checks new dependencies, direct vulnerabilities, pins, lockfile presence, package sources, remote scripts and action refs. Checks hash presence. cf sbom uses available licence and version snapshots. Missing metadata stays unassessed.
* **5.15 Configuration and environment management** Checks secrets, protected paths and unsafe settings defaults. Checks startup reads and accessible example files. Environment parity is not verified.
* **5.16 Privacy, compliance, and data governance** Checks sensitive logs and selected field declarations. Flags selected retention, deletion, access log and URL patterns. No compliance verification.
* **5.17 Cost and resource efficiency** Checks per-item SDK requests and missing generation token caps. Actual costs require usage and pricing data.
* **5.18 Documentation and developer experience** Documentation quality needs review. Checks setup, environment sections and changed routes against existing contracts.
* **5.19 Accessibility and usability** Checks static HTML and Jinja labels, image alternatives, language, icon names and tabindex. Keyboard and screen-reader behavior require rendered UI testing.
* **5.20 Incident response** Checks alert rule severity, runbook links and swallowed delivery failures. Escalation and response effectiveness require operational evidence.

## Evidence and limits

### CF019 permissive-cors (warning, medium)

Cross-origin resource sharing is configured to accept any origin (a `*` wildcard, a catch-all regex, or the request's own Origin echoed back). With credentials this lets any website read authenticated responses; without credentials it is reported as a note.

**Impact.** A malicious page can make the visitor's browser call this API with the visitor's cookies and read the answer.

**Response.** List the exact origins that need access. Never combine a wildcard or a reflected Origin with credentials. A genuinely public, unauthenticated API may keep `*`: accept it with `cf ignore CF019 --reason ...`.

**Review limits.** Public endpoints may intentionally allow all origins. No browser or gateway evaluation.

### CF020 csrf-protection-disabled (warning, medium)

Cross-site request forgery protection is switched off: a view is `csrf_exempt`, the CSRF setting is disabled, or a Django settings file's MIDDLEWARE list has no CsrfViewMiddleware.

**Impact.** A malicious site can make a logged-in user's browser submit state-changing requests to this application.

**Response.** Keep CSRF protection on for any endpoint that authenticates with a browser cookie. If the endpoint is a webhook or token-authenticated API, say so with `cf ignore CF020 --reason ...`.

**Review limits.** A stateless endpoint may use bearer tokens. Middleware ordering is unknown.

### CF021 insecure-cookie (warning, medium)

A session or authentication cookie is created without the Secure or HttpOnly protections (explicitly disabled, or omitted for a cookie whose name marks it as a session/token cookie).

**Impact.** Without Secure the cookie travels over plain HTTP; without HttpOnly any injected script can read it.

**Response.** Set `secure=True` and `httponly=True` (and a `samesite` value) on session and authentication cookies; in framework settings enable SESSION_COOKIE_SECURE and SESSION_COOKIE_HTTPONLY.

**Review limits.** Local development can use HTTP. Proxy cookie rewriting is invisible.

### CF022 jwt-verification-disabled (error, high)

A JSON Web Token is decoded without verifying its signature, expiry or audience, or with the `none` algorithm.

**Impact.** Anyone can forge a token and be treated as any user, or keep using an expired one.

**Response.** Always verify: pass the key and an explicit `algorithms=[...]` list and keep verify_signature / verify_exp / verify_aud enabled. If you only need the unverified header to select a key, do not trust its claims.

**Review limits.** Diagnostic decoding can occur before independent verification. Later verification is not traced.

### CF023 mass-assignment (warning, medium)

The raw request body is unpacked straight into a model or ORM call (`Model(**request.json)`), or copied onto an object field by field with setattr, with no allow-list of fields.

**Impact.** A client can set fields it should never control (roles, ownership, prices) by adding them to the request.

**Response.** Validate the body with a schema (pydantic, marshmallow, a form) or copy only an explicit allow-list of fields; never accept fields such as `is_admin` or `role` from the client.

**Review limits.** A model may restrict writable fields internally. Cross-module validation is unknown.

### CF024 unthrottled-auth-endpoint (note, low)

A login, password-reset, token or code-verification endpoint exists and the repository shows no rate limiting or throttling anywhere. Rate limiting enforced upstream (gateway, proxy, WAF) is invisible to CodeFence.

**Impact.** Credentials, one-time codes and reset tokens can be guessed at machine speed.

**Response.** Add per-client throttling to credential-guessing endpoints (flask-limiter, slowapi, django-ratelimit, DRF throttles), or accept this with `cf ignore CF024 --reason "limited at the gateway"`.

**Review limits.** An external gateway may throttle requests. Effective quotas are unknown.

### CF025 missing-security-headers (note, low)

An application object that serves HTML is created and the repository shows no security-header handling (CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Talisman or SecurityMiddleware). Headers added by a reverse proxy are invisible to CodeFence.

**Impact.** Browsers get no instruction to block framing, content-type sniffing or downgrade to HTTP.

**Response.** Add the headers in the app (flask-talisman, secure, Starlette middleware, Django SecurityMiddleware) or at your proxy and accept this with `cf ignore CF025 --reason ...`.

**Review limits.** Edge proxies may set headers. Actual responses are not sampled.

### CF026 n-plus-one-query (warning, medium)

A database query is issued once per item inside a loop, keyed by the loop variable (the N+1 pattern): one query for the list plus one more for each element.

**Impact.** Latency and database load grow linearly with the number of rows; it is fast with test data and slow in production.

**Response.** Fetch the related rows in one query (a join, `select_related` / `prefetch_related`, `joinedload`, or `WHERE id IN (...)`) and look results up in memory. Loops over a small fixed set are not reported.

**Review limits.** A query may hit a cache. SQL execution counts are not measured.

### CF027 unindexed-foreign-key (note, medium)

A SQLAlchemy foreign-key column has no index (`index=True`, a unique constraint, or an Index in `__table_args__`). PostgreSQL and SQLite do not index foreign keys automatically (MySQL/InnoDB does).

**Impact.** Joins, lookups by parent and cascading deletes scan the whole table once it grows.

**Response.** Add `index=True` to the column or an `Index(...)` in `__table_args__` if the column is used in joins, filters or ON DELETE checks.

**Review limits.** A composite index may already cover the key. Live indexes are not inspected.

### CF028 unsafe-migration (warning, medium)

A schema migration drops a table or column or deletes a model, adds a NOT NULL column with no default (Alembic), or cannot be reversed (an empty downgrade, `RunSQL` without `reverse_sql`, `RunPython` without reverse code; reversibility gaps are notes).

**Impact.** Data is lost or the migration fails or locks the table on a populated database, with no way back.

**Response.** Use expand/contract: ship code that no longer reads the column first, then drop it; add NOT NULL columns with a server default (or nullable first, backfill, then tighten); provide a downgrade or say why none exists.

**Review limits.** Tables can be empty. Engine-specific locking behavior is unknown.

### CF029 connection-per-request (warning, medium)

A database, cache or search client (psycopg2, pymysql, MongoClient, redis, SQLAlchemy `create_engine` ...) is created inside an HTTP request handler or inside a loop instead of once at startup.

**Impact.** Every request pays connection setup and can exhaust the database's connection limit under load.

**Response.** Create the client or engine once (module level or application factory) and reuse its connection pool.

**Review limits.** An apparent client factory may reuse a pool. Runtime connection counts are unknown.

### CF030 non-atomic-multi-write (note, low)

A function performs several database writes (or commits more than once) with no transaction scope in sight: no `atomic`, `begin()`, `with connection:` or ATOMIC_REQUESTS. A failure part-way leaves partial data.

**Impact.** A crash or exception between the writes leaves the data inconsistent.

**Response.** Wrap the related writes in one transaction (`transaction.atomic`, `with session.begin()`, `with conn:`), or accept this with a reason if the writes are independent.

**Review limits.** Independent writes may be intentional. Framework transaction wrappers may be elsewhere.

### CF031 network-call-without-timeout (warning, high)

A network call that has no timeout by default (urllib `urlopen`, `http.client`, `smtplib`, `socket.create_connection`, a `requests.Session` call) is made without one, or a client is given `timeout=None`. Direct `requests.get/post` without a timeout is reported by the static-analysis rule (CF008).

**Impact.** One slow or hung dependency blocks the calling thread forever and cascades into an outage.

**Response.** Pass an explicit timeout (connect and read) to every network call.

**Review limits.** Client defaults may cap latency. Wrappers are not resolved.

### CF032 unbounded-retry (warning, medium)

A retry never gives up (a `while True` loop that swallows the error, `@retry` with no stop condition, `backoff` with no max tries or time), or retries immediately with no delay. Without a delay it is a note.

**Impact.** A failing dependency is hammered at full speed and the caller never recovers or reports failure.

**Response.** Bound retries by attempts or elapsed time and back off between them (exponential, with jitter).

**Review limits.** A higher-level deadline may interrupt the loop. Backoff timing is not simulated.

### CF033 retry-non-idempotent (warning, medium)

An operation that is not idempotent (POST, a payment/charge, sending a message, an INSERT) is wrapped in automatic retry, or an HTTP retry policy includes POST, and no idempotency key or de-duplication is visible.

**Impact.** A retry after a timeout whose first attempt actually succeeded charges, sends or creates twice.

**Response.** Send an idempotency key (and make the server de-duplicate on it), or retry only idempotent methods.

**Review limits.** Server-side deduplication can protect a write. No API contract verification.

### CF034 blocking-call-in-async (warning, high)

An `async def` function makes a blocking call (`time.sleep`, `requests`, `urlopen`, `subprocess.run`, a synchronous database driver) directly on the event loop.

**Impact.** The whole event loop stalls while the call runs: every other request waits, so throughput collapses.

**Response.** Use the async equivalent (`asyncio.sleep`, `httpx.AsyncClient`, `asyncio.create_subprocess_exec`) or run the blocking call with `asyncio.to_thread` / `run_in_executor`.

**Review limits.** A worker offload may surround the call. Event-loop stalls are not measured.

### CF035 unbounded-query-result (note, low)

An HTTP endpoint loads every row of a query (`.all()` / `fetchall()`) with no limit, pagination or slice in sight.

**Impact.** Memory, latency and payload size grow with the table; one large table can take the endpoint down.

**Response.** Paginate (`limit`/`offset` or keyset) or stream the result and cap the page size. Small, bounded lookup tables can be accepted with a reason.

**Review limits.** A tiny lookup table may be bounded by design. Dataset size is unknown.

### CF036 unbounded-cache-growth (note, low)

A module-level dict/list/set used as a cache or `seen` set is added to inside functions and nothing in the file ever removes from it and no size limit or TTL library is used.

**Impact.** The process's memory grows for as long as it runs until it is killed.

**Response.** Use a bounded cache (`functools.lru_cache(maxsize=N)`, `cachetools.TTLCache`) or evict explicitly.

**Review limits.** Keys may belong to a finite set. Memory growth is not profiled.

### CF037 unpinned-requirement (note, medium)

A deployable application's requirements file adds a package with no version pin (no `==`; a bare name or only a lower bound). Libraries legitimately declare ranges and are not reported.

**Impact.** Two builds of the same commit can install different code; a compromised or breaking release is pulled in silently.

**Response.** Pin exact versions (`pip-compile`, `uv pip compile`, Poetry/uv/PDM lock files) so every build installs the same code; keep ranges in the library's own metadata only.

**Review limits.** Libraries often publish version ranges. External constraints may pin installs.

### CF038 missing-lockfile (note, medium)

A deployable application declares dependencies (package.json, Pipfile, Poetry/uv/PDM project) but no lock file is committed next to it.

**Impact.** Builds are not reproducible and a malicious or broken new release is installed without review.

**Response.** Commit the lock file (package-lock.json / yarn.lock / pnpm-lock.yaml, Pipfile.lock, poetry.lock, uv.lock, pdm.lock) and install from it in CI and in the image.

**Review limits.** A monorepo can keep a lock elsewhere. Registry resolution is not reproduced.

### CF039 insecure-package-source (warning, high)

Packages are fetched over plain HTTP, from an extra index (dependency confusion), or with TLS verification turned off (`--trusted-host`, `strict-ssl false`, `curl -k`, `GIT_SSL_NO_VERIFY`).

**Impact.** An attacker on the network or a public package with the same name as a private one can inject code into the build.

**Response.** Use HTTPS package indexes with verification on, a single trusted index (or a private index that proxies PyPI), and hash-checked installs where possible.

**Review limits.** A trusted local mirror may intentionally use HTTP. Transport is not inspected.

### CF040 test-without-assertion (note, medium)

A test function asserts nothing: no `assert`, no `assert*` / `pytest.raises` call, no checking helper, or its body is empty or only `assert True`.

**Impact.** A regression that changes a return value without raising can go unnoticed.

**Response.** Assert the behaviour the test is about. A deliberate smoke test can say so with a reason (`cf ignore CF040`).

**Review limits.** Smoke tests may rely on exceptions. Indirect assertion helpers can be missed.

### CF041 flaky-test-pattern (note, low)

A test depends on something that varies between runs: a fixed `time.sleep`, unseeded randomness, the wall clock (`datetime.now()`) with no clock freezing, or a live call to an external host.

**Impact.** The test passes and fails at random, trains the team to ignore red builds and slows the suite.

**Response.** Replace sleeps with polling on a condition or a fake clock, seed random generators, freeze or inject the clock, and use a fake server or recorded response instead of the internet.

**Review limits.** External fixtures can freeze time or network. No repeated execution measurement.

### CF042 sensitive-data-in-logs (warning, medium)

A log call includes a value named like a credential or personal identifier (password, token, secret, api key, card number, SSN ...) or dumps the whole request headers or cookies.

**Impact.** Credentials and personal data end up in log files, aggregators and backups with a much wider audience than the database.

**Response.** Log an identifier, not the secret; mask or hash sensitive values (`mask(token)`), and never log Authorization headers or cookies.

**Review limits.** A logger may redact fields downstream. Variable names do not establish content.

### CF043 sensitive-field-unprotected (warning, medium)

A database model stores a password, card number, CVV or national ID in an ordinary text column with no encryption or hashing in sight.

**Impact.** A database leak, backup or SQL injection exposes the raw values.

**Response.** Store passwords only as salted hashes (argon2/bcrypt via the framework), and encrypt card or ID numbers (or do not store them: use the payment provider's token).

**Review limits.** Model hooks may transform values. Database encryption is not inspected.

### CF044 container-runs-as-root (warning, medium)

The final stage of a Dockerfile never switches to a non-root user (no `USER`, or the last `USER` is root). Images known to run unprivileged (distroless nonroot, `-unprivileged`, rootless, bitnami) and `scratch` are not reported.

**Impact.** A vulnerability in the app gives the attacker root inside the container, which makes a container escape far easier.

**Response.** Create an unprivileged user and add `USER <name>` before the entrypoint; run the app on a port above 1024.

**Review limits.** The base image or runtime may set a user. Effective UID is unknown.

### CF045 unpinned-base-image (warning, high)

A Dockerfile `FROM` uses an image with no tag or the moving `latest` tag and no digest.

**Impact.** The same Dockerfile builds different images on different days; an upstream change or compromise reaches production unreviewed.

**Response.** Pin a specific version tag (`python:3.12.4-slim`) and, for reproducible builds, its `@sha256:` digest.

**Review limits.** A mirror may enforce immutable tags. Image metadata is not fetched.

### CF046 remote-script-execution (warning, high)

Code is downloaded and executed in one step (`curl ... | sh`, `bash <(curl ...)`) or fetched into an image with `ADD https://...` without a checksum.

**Impact.** Whoever controls that URL (or a network position on the path) runs code in your build or image.

**Response.** Download to a file, verify a pinned checksum or signature, then run it; prefer the distribution's package manager or a pinned release artifact; use `ADD --checksum=sha256:...` for remote files.

**Review limits.** A trusted bootstrap environment can verify downloads separately. Script contents are not fetched.

### CF047 workflow-script-injection (error, high)

A GitHub Actions `run:` step (or github-script) interpolates attacker-controllable event data (issue/PR titles and bodies, branch names, commit messages) directly into a script with `${{ ... }}`.

**Impact.** A crafted title or branch name runs commands in the workflow with its token and secrets.

**Response.** Pass the value through an environment variable (`env: TITLE: ${{ github.event.issue.title }}`) and use `"$TITLE"` in the script, so the shell never parses it as code.

**Review limits.** Prior validation may constrain expressions. Workflow inputs are not executed.

### CF048 workflow-mutable-action-ref (warning, high)

A workflow uses an action pinned to a branch (`@main`, `@master`, `@latest`), or a third-party action pinned only to a movable tag (reported as a note).

**Impact.** The action's owner (or anyone who compromises their repository) can change what runs with your secrets without any change in your repo.

**Response.** Pin third-party actions to a full commit SHA (keep the version in a comment) and let Dependabot update them.

**Review limits.** Repository policy can restrict changes to tags. Upstream commit history is unknown.

### CF049 workflow-dangerous-permissions (warning, medium)

A workflow grants `permissions: write-all`, or runs on `pull_request_target` and checks out the pull request's own code (the classic "pwn request", reported as an error).

**Impact.** Untrusted code runs with a write token and repository secrets.

**Response.** Grant only the scopes a job needs (`permissions: contents: read`). Never run untrusted PR code from `pull_request_target`: use `pull_request`, or split a privileged workflow that does not check out the PR head.

**Review limits.** Repository settings can reduce token privileges. Effective permissions are unknown.

### CF050 insecure-config-setting (warning, medium)

Configuration that is unsafe outside development: `DEBUG = True` in a non-dev settings module, `ALLOWED_HOSTS = ['*']`, or a secret read from the environment with a hard-coded fallback (`os.getenv('SECRET_KEY', 'changeme')`).

**Impact.** A forgotten default reaches production: debug pages leak code and secrets, anyone can forge sessions signed with the fallback key.

**Response.** Default to the safe value: debug off, an explicit host list, and no fallback for secrets (fail at startup if the variable is missing). Put development values in a dev-only settings file.

**Review limits.** Development settings can be imported conditionally. Runtime environment values are unknown.

### CF051 missing-health-endpoint (note, low)

A Dockerfile is added or changed for a web service and the repository has no `HEALTHCHECK`, no health/readiness route and no liveness/readiness probe in any YAML manifest.

**Impact.** Orchestrators cannot tell a hung process from a healthy one, so a stuck instance keeps receiving traffic.

**Response.** Add a cheap `/healthz` route (and a readiness check if the service has dependencies) and wire it to `HEALTHCHECK` or your orchestrator's probes.

**Review limits.** An external orchestrator may probe a separate endpoint. Deployed probes are unknown.

### CF052 task-enqueued-before-commit (warning, medium)

A delay or apply_async call executes inside a Django atomic block or decorated function.

**Impact.** A worker may see missing rows or act on rolled-back data.

**Response.** Register a callback with transaction.on_commit and bind the arguments at registration.

**Review limits.** Unrelated delay methods can match. Deferred wrappers and broker transactions are not resolved.

### CF053 consumer-retry-policy (note, low)

A Celery shared task has a repository broker setting but no visible retry bound or dead-letter policy.

**Impact.** Repeated failures can consume worker capacity or lose work.

**Response.** Check broker defaults and document a retry limit or dead-letter route.

**Review limits.** Celery defaults and external broker configuration may suffice. Only explicit shared tasks and simple Python settings are recognized.

### CF054 paid-api-call-in-loop (note, medium)

A metered SDK request uses a loop variable from a collection without a visible fixed size.

**Impact.** Request counts and latency grow with input size.

**Response.** Batch inputs where supported and set a request budget.

**Review limits.** Batching may be unsupported. SDK aliases and bound clients are limited to direct assignments.

### CF055 missing-output-token-limit (note, medium)

A recognized generation request omits an explicit output token budget.

**Impact.** Long responses can consume more time and budget than intended.

**Response.** Pass a model-supported output token limit based on the task.

**Review limits.** Providers may supply defaults. Arbitrary request payload sizes and dynamic options are not inferred.

### CF056 inaccessible-markup (note, medium)

An HTML or Jinja tag lacks language, image alternative, control label or icon name, or sets positive tabindex.

**Impact.** Keyboard and screen-reader users may miss controls or encounter confusing focus order.

**Response.** Declare lang, add appropriate alt and labels, name icon controls and use document focus order.

**Review limits.** Rendered labels may come from components. No CSS, browser tree, ARIA target validation or contrast analysis.

### CF057 pod-security-settings (warning, high)

Kubernetes explicitly permits root, privileged execution, host networking or sensitive literal environment settings.

**Impact.** A workload can gain host privileges or leak credentials.

**Response.** Use non-root identities, isolated networking and secret references.

**Review limits.** Admission controllers can override the manifest. Helm rendering and effective permissions are unknown.

### CF058 pod-resource-and-health (note, medium)

A Kubernetes container lacks requests or limits, uses latest, or exposes a port without probes.

**Impact.** Scheduling, rollout and health decisions can be unreliable.

**Response.** Set measured budgets, pin the image and configure probes for serving containers.

**Review limits.** Cluster defaults can inject resources. Portless services and measured resource needs are outside scope.

### CF059 compose-exposure (warning, medium)

Compose grants privilege, uses sensitive literal settings or publishes a database on all interfaces.

**Impact.** A local development service can expose credentials or database access.

**Response.** Drop privilege, reference secrets and restrict published addresses.

**Review limits.** Local-only overrides may change exposure. Effective merged Compose files are not evaluated.

### CF060 compose-dependency-health (note, low)

A Compose service named by depends_on has no enabled healthcheck in the file.

**Impact.** A dependent process can start before its dependency is usable.

**Response.** Check image defaults and gate dependent startup on service health.

**Review limits.** Images can provide their own health checks. Startup order is not simulated.

### CF061 workflow-release-gates (note, low)

A deployment lacks an environment or test dependency, migrates without a backup step, or publishes without provenance.

**Impact.** A release may bypass testing or be difficult to verify or reverse.

**Response.** Review deployment environments, job dependencies, recovery steps and artifact attestations.

**Review limits.** Reusable jobs or external gates may supply safeguards. Only direct dependencies and selected commands are inspected.

### CF062 terraform-resource-risk (warning, medium)

Literal Terraform settings expose buckets or admin ports, disable encryption or embed credentials. S3 state without visible locking is advisory.

**Impact.** Public access, data disclosure or concurrent state changes can cause damage.

**Response.** Restrict ingress and ACLs, enable encryption, reference a secret store and configure state locking.

**Review limits.** Modules and variables may change meaning. Token checks cover selected literal resources and S3 locking, without evaluating HCL.

### CF063 environment-contract (note, low)

A Python environment read is missing from an existing example or a startup module assigns an optional value without a visible guard.

**Impact.** A deployment may fail only after it starts serving traffic.

**Response.** Document the variable and validate required startup settings.

**Review limits.** Startup frameworks can validate later. Protected templates are never inspected.

### CF064 unchecked-request-data (note, low)

A route reads request data without a recognizable schema, conversion or conditional check.

**Impact.** Invalid data may reach business logic.

**Response.** Validate input at the request boundary.

**Review limits.** Validation may run in middleware. The presence of a conditional does not prove it protects the input.

### CF065 unsafe-html-trust (warning, medium)

A handler or template marks request data as trusted HTML.

**Impact.** Untrusted markup may execute in a browser.

**Response.** Keep escaping enabled or sanitize with an allowlist first.

**Review limits.** Sanitization can precede a trust marker. Transitive dataflow and alternate template languages are unknown.

### CF066 unhandled-outbound-failure (note, low)

A route makes a direct outbound request without a visible handler or resilience decorator.

**Impact.** An upstream outage can break the route.

**Response.** Define failure behavior and test the fallback.

**Review limits.** Outer handlers may catch failures. Retry decorators do not prove recovery.

### CF067 service-observability (note, low)

A handler prints, logs without context, or uses a metrics client without visible export.

**Impact.** Failures can be hard to trace.

**Response.** Add structured request context and check the metrics integration.

**Review limits.** Log processors and sidecars can add context. Export and correlation are not verified across processes.

### CF068 personal-data-lifecycle (note, low)

A personal field lacks visible lifecycle handling, appears in a URL or belongs to a route without visible access logging.

**Impact.** Personal data may persist or appear in logs.

**Response.** Review retention, deletion and audit handling and keep identifiers out of URLs.

**Review limits.** An external retention service may exist. Field names and URL fragments do not prove regulated data.

### CF069 resource-growth (note, medium)

An unbounded queue, loop-created worker or repeated parsing operation appears.

**Impact.** Resource usage may grow with demand.

**Response.** Bound queues and concurrency and reuse repeated computations where valid.

**Review limits.** Input may be bounded by a caller. Variable identities, purity and workload costs are not proved.

### CF070 recovery-evidence (note, low)

A database service lacks visible persistence or backup linkage, or a dump script lacks remote copy or restore verification.

**Impact.** Restart or host failure may lose data.

**Response.** Check persistent storage, independent backups and restore drills.

**Review limits.** Managed backups and volume claim templates may exist elsewhere. Mount destinations and restore success are not verified.

### CF071 documentation-drift (note, low)

An environment section omits a setting, a runnable README lacks startup guidance or a route changed without its existing contract.

**Impact.** Developers may rely on stale deployment or API information.

**Response.** Review setup instructions, settings and API contract changes.

**Review limits.** Generated docs may be published elsewhere. Only root README, selected contracts and comparable changes are checked.

### CF072 incident-alert-quality (note, medium)

An alert lacks a severity or runbook URL or its delivery failure is ignored.

**Impact.** Responders can miss or misroute an incident.

**Response.** Label alerts, link response procedures and report delivery errors.

**Review limits.** Routing may attach labels or runbooks externally. Notification delivery is not exercised.

### CF073 dependency-integrity (note, medium)

A hash-checking requirements file or a remote npm lock entry lacks integrity data.

**Impact.** Dependency changes may not be detected.

**Response.** Regenerate dependency hashes using trusted artifacts.

**Review limits.** Other tools may verify packages. Hash presence does not prove the hash matches the artifact.
