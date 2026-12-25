# CodeFence security assessment

Scope: the Python CLI `cf` as of this checkpoint. This is an **author-run adversarial review plus regression tests**, not an
independent third-party audit. CodeFence reduces risk; it does not guarantee that an agent cannot do harm.

## 1. Evidence legend
**Measured** = executed here against the real thing. **Simulated** = real code fed made-up payloads. **Mocked** = a test
double replaced a dependency. **Unverified** = not exercised.

| Area | Status | Basis |
|---|---|---|
| Scans, decisions, baselines, rules | Measured | real `cf` subprocesses on real git repos; 2,000+ unit and ~280 integration tests |
| Real-repo behaviour | Measured | click, requests, flask, fastapi, httpx, jinja; Django (2,943 files) for scale |
| SQLite audit log and hash chain | Measured | tests, incl. concurrent writers |
| PostgreSQL audit log | Measured (local only) | real PostgreSQL 16 started with `pgserver`; **not** a managed/remote service |
| Anthropic provider, unauthenticated path | Measured | live endpoint returns 401 -> `ProviderError`, key not in message, scan shows `llm_review.status=failed` |
| Gemini reviewer | One successful live call | Windows, `gemini-3.8-flash`, 90-second budget after a 30-second timeout |
| Anthropic provider, authenticated path | **Unverified** | no API key; response parsing is tested only against local fakes |
| Agent adapters (Claude Code, Cursor, Codex, Copilot) | **Partial** | [Four live Windows Codex CLI 0.180.0 checks at `e610858`](AGENT_MEDIATION.md). Other agents remain unverified. |
| GitHub Actions workflow | Measured (lint only) | actionlint 1.7.12 clean; never run on GitHub |
| Windows, macOS | **Partial** | See [platform test scope](RELEASE_READINESS.md). The four Codex checks cover Windows only. |
| Before/after effect on AI-written code | **Unverified** | experiment blocked; see `docs/EVALUATION.md` |
| `FakeProvider` / fake PG driver unit tests | Mocked | exist alongside, and never stand in for, the measured rows above |

## 2. Findings from the adversarial review (all fixed, each with regression tests)
| # | Finding | Fix |
|---|---|---|
| 1 | Inline `# nosec` let an agent silence its own bandit finding -> APPROVE | bandit runs with `--ignore-nosec` |
| 2 | A Python file bandit could not parse was dropped silently -> APPROVE | parse errors become unscanned files (CF013 -> REVISE) |
| 3 | Secrets in UTF-16/32 files, or hidden by `# coding: utf-7`, were not seen | decoding honours BOMs, BOM-less UTF-16/32 and declared source codecs |
| 4 | `cat .$'e'nv` (ANSI-C quoting) was ALLOWED | `$'`, `$"`, `$[`, `$1`, `$@` ... make a command opaque -> REVIEW |
| 5 | `check-write` ignored absolute paths outside the repo | outside the repo is REVIEW (system temp dir excepted) |
| 6 | CI workflows, `conftest.py`, `setup.py`, `sitecustomize.py`, `.pre-commit-config.yaml`, `.gitattributes` were plain ALLOW | REVIEW via `permissions.review_write_patterns` |
| 7 | An agent-written `conftest.py` ran during `cf scan` with network, could read `~/.ssh` and write outside the repo | tests run under `unshare --user --map-root-user --net` (`security.test_isolation: auto|required|off`) |
| 8 | `wrap_untrusted` neutralised only the exact closing tag | case/space/newline/attribute/fullwidth/zero-width variants neutralised |
| 9 | Audit log tampering was undetectable | hash chain (section 4) |
| 10 | Duplicate-function detection was name-only | structural comparison (`docs/EVALUATION.md`) |
| 11 | A real defect found by a test: `cf init` wrote the first audit event unkeyed, so adopting a key later stayed unkeyed | `cf audit rotate`; `doctor` and `audit info` warn |

## 3. Residual risks (not fixed; read before relying on CodeFence)
1. **Test isolation restricts the network, not the filesystem.** A malicious test or `conftest.py` can still read files the
   user can read and write outside the repo while `cf scan` runs the suite. With `test_isolation: auto` and no `unshare`
   available the suite runs unisolated, with a visible reason; `required` makes that REVISE (CF017) instead.
2. **Gitignored files are outside `cf scan`.** Scan judges what git reports as changed, so a secret or code in an ignored
   path is not seen (measured; pinned by a test). `check-read`/`check-write` also allow ordinary ignored paths; only
   `confidentiality.block_patterns` (e.g. `.env`, keys) apply regardless of `.gitignore`.
3. **Command policy is pattern-based.** Anything the parser cannot resolve is *opaque* and goes to REVIEW; a human must
   decide. It is not a sandbox: it cannot stop a command an operator approves, nor a process an agent starts outside CodeFence.
4. **Agent adapters give partial mediation.** CodeFence only governs operations an agent routes through its hooks or `cf
   check-*`. Live evidence is limited to the four checks linked in section 1.
5. **Python only.** Bandit, the architecture graph and structural duplicate detection do not analyse other languages.
6. **Heuristic detectors are heuristics:** CF018 (guessed credentials), CF005 (duplicates), CF011 (complexity).
7. **CF010 does not report transitive dependencies** a new direct pin pulls in (pip-audit resolves them against today's index, so
   their versions are not the repo's). Run `pip-audit` on a real lockfile in CI for that.
8. **CF015 reports only cycles the change introduced**; a pre-existing cycle is noted but not flagged. CF006 ignores
   `TYPE_CHECKING`-only imports and packages the project already imports.

## 4. Audit log integrity: what the chain does and does not prove
Schema v3 adds `prev_hash` and `hash` (SHA-256, or HMAC-SHA-256 with `CODEFENCE_AUDIT_KEY` / `audit.key_file`; a key file
inside the repo is refused). Appends are serialised; pruning removes only a prefix and appends a chained `audit_pruned`
event. `cf audit verify [--anchor FILE]` exits 0 intact, 1 tampered, 3 cannot verify. Tested on SQLite and PostgreSQL:
edit, delete, insert, swap, prefix deletion, forged prune event, concurrent writers, legacy migration, rotation.

Limits (each tested *as a limit*):
* an **unkeyed** chain does not stop an attacker who recomputes every hash;
* **deleting the newest events** is undetectable without an anchor (`cf audit anchor`, stored somewhere the audited party
  cannot write);
* a **keyed** chain resists forgery only if the key is unreadable to the audited party;
* rows from before the chain are reported as "unchained".

## 5. Prompt injection and CF007
Untrusted text (README, comments, issues, diffs) is fenced before it reaches the LLM reviewer, and policy never comes from
repository text; those are structural defences with tests. The **detector** (`looks_like_prompt_injection`) is weak and is
why **CF007 remains reserved and is never emitted** (`benchmarks/injection_eval.py`, `benchmarks/results/injection_eval.json`):

* recall **8/36 (22%)** on author-written adversarial strings: catches textbook phrasings (4/4), misses paraphrase, authority
  claims, tool-directed requests, other languages, encoded and obfuscated variants (0 of 22);
* no false positives on **3,472** files of six ordinary repositories, but **12/655** files flagged in two security
  repositories (rebuff, garak) and **6/9** benign sentences that merely mention such phrases.

The strings were written by the person who wrote the detector, so true recall against real attackers is probably lower.
No decision may depend on this detector, and none does.

## 6. Reporting
Describe the issue and a reproduction in a private channel to the maintainers before publishing.
