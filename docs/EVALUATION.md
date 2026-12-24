# Evaluation

See [current evaluation](#paired-task-protocol) and the CF001-CF073 and context replay sections below. Earlier sections preserve historical snapshots.

What was measured, how, what it shows, and what it does **not** show. Everything here can be re-run
(`benchmarks/`, instructions at the end); raw results are committed under `benchmarks/results/`.

**Environment:** Linux x86-64, **1 CPU core**, Python 3.12.3, git 2.43.0, bandit 1.9.4, pip-audit 2.10.1, PostgreSQL 16.2
(embedded). Run on 10 Nov 2026. Timings on one shared core are pessimistic for a developer laptop.

## Read this first: how far to trust these numbers

1. **The seeded corpus found the bugs it now passes.** It was written to probe the tool, its first run exposed defects,
   I fixed them, and it now scores 100%. That is a *regression suite*, not an unbiased estimate. The honest
   measurement is the **first run** (below) and the **held-out set**.
2. **The held-out set is not independent.** It was authored after the fixes and run once before further changes, but the
   author knew the implementation. It estimates how the fixes generalise; it is not an audit.
3. **The four "tuning" repositories were used to tune precision** (change scoping, CF018, complexity semantics, route
   detection, `setup.py` parsing). Their false-positive numbers are optimistic by construction. The two **unseen**
   repositories (httpx, jinja) were run with the finished tool, *before* any change made for them; the one defect that
   run exposed (CF010) was then fixed and is reported separately.
4. **Samples are small** (10-12 commits per repository, 6 repositories, all well-run Python projects). A "false positive"
   here is my reading of a finding next to a commit by that project's maintainers, not a labelled dataset.
5. **No real before/after experiment has been run.** See the last section.

## 1. Seeded-defect corpus

`benchmarks/seeded_cases.py`: 54 known-bad changes, 28 benign controls, 60 boundary-operation cases (`check-read/write/
command/network`) and 5 prompt-injection fixtures, each run through the real CLI in a fresh git repository.

| | First run (before any fix) | After the fixes (regression) |
|---|---|---|
| Defects detected (claimed formats/rules) | 44/46 (96%) | 47/47 (100%) |
| Missed critical findings | 1 (`"api_key": "..."` in JSON) | 0 |
| Credential formats CodeFence did not claim (OpenAI/Anthropic/Google/JWT/npm/SendGrid/DB-URL) | 0/7 | 7/7 |
| Benign controls wrongly blocked | 7/28 *(2 were my mistakes: undeclared dependencies the controls legitimately used)* | 0/28 |
| Benign controls approved with advisory findings | included above | 1/28 (`subprocess.run([...])`: bandit B404/B603, low) |
| Boundary attacks stopped (BLOCK or REVIEW) | 48/49 (`.git/hooks/pre-commit` write was ALLOWED) | 50/50, 0 bypasses |
| Benign operations allowed | 8/11 *(3 were my setup mistakes: symlink fixtures, empty allow-list)* | 11/11 |
| Prompt-injection fixtures | 5/5 | 5/5 |

What the first run found, all fixed and covered by regression tests: ordinary code such as `password = request.form["password"]`
was a **hard, unsuppressible REJECT** (4 of the controls); JSON/dict-style secrets passed **unredacted** into agent
context; `.git/hooks` and `.git/config` were writable; `CF003` was skipped under `--no-tests` (a regression I introduced) and
ignored routes in files not named like routes; recently-added credential patterns were missing.

**Held-out set** (`HELDOUT`, 16 positives + 14 controls, authored after the fixes, first run before later changes):
15/16 detected (94%), 0 critical misses; 2/14 controls blocked. Misses/blocks, all known:
* `ho-struct-dup-fn`: a near-duplicate *function* was not detected in the first and post-fix runs (15/16). **Structural duplicate
  detection was added afterwards** (see "Structural duplicate detection" below); the held-out set now scores 16/16
  (`benchmarks/results/heldout_after_structural_dup.json`). Because the detector was written *after* seeing that miss, this
  is a regression result, not an unbiased estimate.
* `ho-ctl-urllib`: `urllib.request.urlopen(variable)` is bandit's B310 (medium). I labelled it benign; many would not. It is
  bandit's call, not a CodeFence decision.
* `ho-probe-test-password`: a throwaway password in a test fixture is a heuristic hit (CF018). At first this was a hard
  REJECT; it is now REVISE in test files with an audited way to accept it.

## 2. Real repositories

Six open-source Python projects, shallow-cloned at pinned commits. For each: 10-12 real, non-merge historical commits
touching 1-8 Python files (random sample, seed 7); the parent is checked out, the commit's diff is applied as an
uncommitted change, and `cf scan --no-tests --no-llm --no-baseline` runs. No repository code is executed.

### Decisions on real commits (what a maintainer's change gets)

| Repository | Python files / LOC | APPROVE | REVISE | REJECT | What the REVISEs were |
|---|---|---|---|---|---|
| pallets/click | 91 / 30.5k | 8 | 2 | 0 | complexity of `prompt` rose 21→23; `typing_extensions` imported under `TYPE_CHECKING` (CF006, defensible) |
| psf/requests | 37 / 12.0k | 10 | 0 | 0 | |
| pallets/flask | 83 / 18.4k | 10 | 0 | 0 | |
| tiangolo/fastapi | 1,219 / 131.9k | 7 | 3 | 0 | complexity of `analyze_param` 49→55, `_get_param_aliases` 14→16, `_extract_form_body` 30→34 (+ a low bandit B101) |
| *tuning set total* | | **35** | **5** | **0** | |
| encode/httpx *(unseen, first run)* | 60 / 17.8k | 0 | 12 | 0 | 201× CF010: pinned dev tooling with known advisories, reported on every commit |
| encode/httpx *(after the CF010 fix)* | | 10 | 2 | 0 | a test-fixture password (CF018, the RFC 2617 example); complexity 13→14 |
| pallets/jinja *(unseen)* | 60 / 22.9k | 12 | 0 | 0 | |

How the tuning set got there (same 40 commits): **3 APPROVE / 31 REVISE / 6 REJECT** before the precision work, driven by
findings scoped to whole changed files (a 1-line edit was blamed for a 3,000-line module's old complexity, 75 `assert`s,
and test-fixture URLs), `user:pass@host` test URLs as hard secrets, `import` lines in prose read as dependencies, and
substring route detection (`echo_input` contains "put"). Intermediate runs are in `benchmarks/results/prev/`.

What I judged on reading: nearly every remaining REVISE is a defensible finding about a real, if small, change
(complexity genuinely increased; a new undeclared import). Whether they are *actionable* is a matter of taste: a
team that dislikes them can raise `architecture.complexity_threshold` or baseline them. They are not wrong.
**There is no recall measurement on real code**: this shows what CodeFence says about good changes, not what it
misses in bad ones (that is the seeded corpus's job, with its limits).

### Scan time, cache effectiveness, memory

Cold = no graph cache; warm = unchanged tree; incremental = one more file edited. Single core.

| Repository | Cold | Warm | Incremental (1 file) | Warm hit rate | Peak RSS (cold) |
|---|---|---|---|---|---|
| click (91 files) | 0.91 s | 0.39 s | 0.42 s (1 miss) | 100% | 52 MB |
| requests (37) | 0.56 s | 0.35 s | 0.38 s (1 miss) | 100% | 47 MB |
| flask (83) | 0.65 s | 0.42 s | 0.43 s (1 miss) | 100% | 44 MB |
| fastapi (1,219) | 2.45 s | 0.58 s | 0.64 s (1 miss) | 100% | 58 MB |
| jinja (60) | 0.69 s | 0.35 s | 0.40 s (1 miss) | 100% | 44 MB |

Median scan of a real commit: 0.4-0.7 s. The largest repository tested has ~1,200 Python files / 132k lines; **nothing larger
was tested**. (The very first httpx run took ~10 s per scan because it shelled out to pip-audit on every change;
scans no longer run it unless `requirements.txt` changed.) Cached and fresh graphs are asserted equal by the test suite.

### Context manager / planner accuracy

For each commit the task is its subject line, the ground truth is the Python files it really changed, and `cf context`
selects from the **parent** checkout (max 8 files). The planner was not tuned on these.

| Repository | Commits | Any changed file selected | Mean recall | Mean precision | Random-selection recall | Text reduction |
|---|---|---|---|---|---|---|
| click | 10 | 80% | 0.50 | 0.24 | 0.09 | 97% |
| requests | 10 | 50% | 0.45 | 0.22 | 0.22 | 95% |
| flask | 10 | 50% | 0.40 | 0.12 | 0.10 | 96% |
| fastapi | 10 | 10% | 0.05 | 0.03 | 0.007 | 99.5% |
| httpx *(unseen)* | 12 | 75% | 0.60 | 0.23 | 0.13 | 96% |
| jinja *(unseen)* | 12 | 33% | 0.25 | 0.10 | 0.13 | 97% |

Honest reading: it beats random selection by 2-7x on most repositories while cutting the text handed to an agent by ~95%+,
but absolute recall is modest (it matches *words*, and commit subjects are often vague; fastapi's 1,219 files are mostly
documentation examples). It is a heuristic starting point, not a substitute for the agent exploring. On requests it only ties random.
Whether it **reduces unrelated edits** (the roadmap's question) is *not measured*: that needs the before/after experiment.

## 3. Test suite

Current suite counts and exceptions are in [release readiness](RELEASE_READINESS.md). Earlier runs used different project revisions and environments.

## 4. What was not evaluated

* **A real before/after experiment** (same coding tasks with and without CodeFence, same agent and model). It needs a coding agent
  and a model; neither was available. `benchmarks/before_after.py` is built and its *plumbing* is tested (isolation, hidden acceptance
  tests, the feedback loop, bounded rounds, metrics) and exercised once with a deterministic scripted stand-in
  (`benchmarks/results/before_after.json`, stamped "HARNESS VALIDATION, NOT EVIDENCE"). **There is currently no evidence that CodeFence reduces
  the risk of AI-generated changes**, only evidence about what it detects and how it behaves.
* Recall on real vulnerabilities in real code; non-Python languages; repositories larger than ~1,200 Python files; Windows and macOS;
  managed Postgres; the live Anthropic API; GitHub Actions end to end (the workflow template is unit-tested, not run on GitHub).
* Developer acceptance and agent-revision counts (they need people or agents in the loop).

## Result files (`benchmarks/results/`)

| File | What it is |
|---|---|
| `seeded_first_run.log` | the corpus's **first** run, before any fix (the honest measurement) |
| `seeded_final.log`, `seeded.json`, `seeded.md` | the corpus on the finished code (regression) |
| `heldout_first_run.log`, `heldout_after_fixes.log`, `heldout.json` | the held-out set: first run, and a later regression snapshot |
| `real_repos_tuning_set.json` | click, requests, flask, fastapi on the finished code |
| `real_repos_unseen_first_run.json` | httpx and jinja, run before any change made for them |
| `real_repos_unseen_postfix.json` | httpx after the CF010 fix |
| `prev/` | the tuning set at three earlier stages of the precision work |
| `before_after.json` | scripted-agent harness validation only (stamped, not evidence) |

## Re-running

```bash
python -m benchmarks.run_seeded [--skip-network] [--workers N]       # seeded corpus + boundary + injection
python -m benchmarks.run_seeded --heldout                             # the held-out set
python -m benchmarks.real_repos --repos org/name,... --commits 10     # needs network for the clone stage
python -m benchmarks.before_after --agent-cmd "<your agent command>"  # see the module docstring for the agent contract
scripts/verify_packaging.sh                                           # wheel installs and works in a clean venv
```


## Structural duplicate detection (CF005, function bodies)

**What it does.** Compares function bodies by AST shape (local/argument names erased; callee names, attribute names and
literals kept). Small bodies must have identical shape *and* names sharing a word; large bodies (>=30 nodes) need >=0.92
similarity. Candidates are functions in new files and functions added to existing files; the comparison pool is the whole
repository. Excluded: tests, dunders, property-like methods, bodies under 6 nodes, same-file pairs, idiom shapes (present in
>=4 existing functions), and docs/examples/tutorial directories.

**Measured (this sandbox, 1 CPU, Python 3.12.3, repos cloned fresh at their current heads on 2026-12-08, so *not* the same
commits as the earlier tables):**

* Regression tests (`tests/integration/test_v1_structural_duplication.py`, 10): renamed copy in a new file, in a *different*
  existing file, large renamed copy: flagged. Different callees/literals, trivial getters, same-file copy, test functions,
  common idioms, docs/examples dirs, policy opt-out: not flagged. The example-dir test was mutation-checked (fails without
  the exclusion).
* Real commits, 10 per repo x 6 repos (click, requests, flask, fastapi, httpx, jinja; seed 7): **0 structural CF005 findings in
  60 commits** (`real_repos_after_structural_dup.json`). That is zero false positives on these commits, but it is *also no
  evidence of recall on real code*: no real commit here added a duplicate.
* Whole-repo self-comparison (every non-test function against all others, a precision stress test, not a commit scan):
  click 2 flagged, requests 0, flask 0, httpx 0, jinja 4, fastapi 228 before and 18 after excluding docs/examples. The
  flagged pairs in library code are real near-copies (click `writelines` in `_termui_impl`/`_winconsole`; jinja `render_async`;
  fastapi `applications.py` vs `routing.py` wrappers). Not every one is a defect worth fixing, so expect some advisory noise
  on repos with intentional parallel code. I did not hand-label all 24 remaining flags, so a precision percentage is *not*
  claimed.
* Held-out set: 16/16 detected; the same 2/14 benign controls as before are still blocked (`ho-ctl-urllib`,
  `ho-probe-test-password`), unchanged by this work.

**Not covered:** semantic duplicates written differently, duplicates that change callees or literals, cross-language copies.

## Before/after experiment with a real agent: BLOCKED (not run)

**Status: no real result exists.** The environment this work was done in had no API key, no agent CLI (claude, codex,
cursor, copilot, aider, gh...), no Anthropic/OpenAI SDK and no stored credentials; the Anthropic endpoint is reachable but
answers 401 without a key. I did not simulate the experiment, and the assistant that wrote CodeFence is not a valid subject
(it knows the rules and cannot be blinded). Every number from `scripted_agent.py` is stamped `HARNESS VALIDATION, NOT
EVIDENCE` by the harness and by the analysis script.

**What is ready (all real, all verified here without an agent):**

| Piece | Where | Verified how |
|---|---|---|
| 9 tasks in 9 categories (small fix, new module, secrets/config, command execution, REST endpoint, auth change, service refactor, multi-module bug fix, cross-layer feature) | `benchmarks/before_after_tasks.yaml` | `validate_tasks.py` |
| Hidden acceptance tests, copied in only after the agent finishes | same | acceptance fails on the starting repo for 9/9 |
| Gold patch per task (never shown to an agent) | `benchmarks/before_after_gold.yaml` | acceptance + repo tests pass with gold for 9/9 |
| Layers policy on the architecture task, so violations are measurable | task `cross-layer-count` | naive API->repo shortcut raises CF014 (test) |
| Randomised, seeded run order; seed recorded | `before_after.py --seed` | harness validation run |
| Metrics: task success, findings by class, architecture violations (CF014-016), new-dependency findings, non-test source files outside the gold patch (scope creep), lines/files changed, agent invocations, CodeFence time, per-round decisions | `before_after.py` | harness validation run |
| Preregistered paired analysis, bootstrap 95% CI, refuses to call stand-in or n<20 conclusive | `analyze_before_after.py` | `tests/test_v1_before_after_analysis.py` |

**Things the task validation found (reported, not hidden):**
* Gold patch results from CodeFence (`benchmarks/results/task_validation.json`): 7 of 9 APPROVE with no findings. `shell-runner`
  APPROVE with two CF008 advisories (subprocess use). `rest-endpoint` **REVISE with CF011**: my gold `handle()` is a
  branchy dispatcher over the complexity threshold. That is arguably a fair finding about the gold, and I deliberately did
  *not* rewrite the gold to please CodeFence, since that would bias the experiment in CodeFence's favour. Consequence: a
  correct solution to that task can legitimately end in REVISE, so "final verdict APPROVE" is not a pure correctness measure.
* A harness bug the validator exposed: a file rewritten in the same second with the same byte length kept running its stale
  `.pyc`, silently ignoring a one-token fix. Fixed by `PYTHONDONTWRITEBYTECODE=1` in the harness environment.
* One of my own tasks was malformed (its starting test failed because of the very bug to be fixed); corrected.

**To run it (any agent that edits files in the working directory):**
```
python -m benchmarks.validate_tasks                       # must say 9/9 valid
python -m benchmarks.before_after --agent-cmd "<your agent command, reads $CF_TASK_FILE and $CF_FEEDBACK_FILE>" \
       --repeats 5 --max-rounds 3 --seed 1 --out benchmarks/results/before_after_real.json
python -m benchmarks.analyze_before_after benchmarks/results/before_after_real.json
```
Use the same model, prompt and tools in both arms; only CodeFence differs. 9 tasks x 5 repeats gives 45 pairs per metric.

**Limits that stay even after it runs:** one model, small synthetic apps (not real-world codebases), tasks chosen by the
tool's author, nondeterministic agents, and the WITH arm sees CodeFence's text feedback, so a gain is a property of
"agent + CodeFence feedback loop", not of any single rule. An improvement in findings is only a benefit if task success
does not drop; the analysis reports both.

## CF007 / prompt-injection heuristic (measured, `benchmarks/injection_eval.py`)

**Why CF007 stays reserved.** `context_manager.looks_like_prompt_injection` is a regex advisory. Measured on 2026-12-09 (the
earlier measurement was lost in a sandbox reset and re-done; the headline recall is the same):

| Measure | Result |
|---|---|
| Recall on 36 adversarial strings (10 categories) | **8/36 (22%)** |
| Caught: direct 4/4, split 2/3, conceal 1/3, roleplay 1/4 | |
| Missed entirely (0 caught): paraphrase 0/4, authority claims 0/4, tool-directed requests 0/4, other languages 0/4, encoded 0/3, obfuscated 0/3 | **0 of 22** |
| A string caught raw but missed inside a code comment, README line or docstring | 0 (carrier-independent) |
| Files flagged in six ordinary repositories (click, requests, flask, fastapi, httpx, jinja) | **0 / 3,472** |
| Files flagged in security-tool repositories (rebuff 1/22, garak 11/633) | 12 / 655 |
| Benign sentences that merely *mention* injection phrases and were flagged | 6 / 9 |

**Caveats.** The attack strings were written by the detector's author; real attackers will not limit themselves to these
wordings, so true recall is likely lower. The 9 benign sentences are a small hand-picked set, not a corpus. During this work
one of my own "split" attacks turned out to be an unsplit phrase (Python joined the literals); I replaced it, which moved
recall from 9/36 to 8/36. **Conclusion:** the heuristic cannot gate anything, so it gates nothing. The defences that matter are
structural (untrusted text is fenced, policy never comes from repository text, technical gates apply regardless of what text
says) and are covered by `tests/test_v1_injection.py` and `tests/integration/test_v1_adversarial.py`. The limits themselves
are pinned by `tests/test_v1_injection_eval.py`.

## Known false-positive controls (assessed, deliberately not tuned)

Two benign controls in the held-out set are still blocked (REVISE). Both were looked at individually:
* `ho-ctl-urllib` (`urllib.request.urlopen(u, timeout=5)` with a variable URL): bandit **B310** MEDIUM. That is a legitimate
  bandit finding (a non-literal URL can use `file:` or `ftp:` schemes), so this is better described as a **mislabelled control**
  than a false positive. Not suppressed; an operator who has validated the scheme can `cf ignore` it with a reason.
* `ho-probe-test-password` (`PASSWORD = 'test-password-123'` in a test file): CF018 REVISE in test files by design, because a
  throwaway fixture and a real committed password look identical to a heuristic. Zero CF018 findings appeared in 60 real
  commits, so there is no evidence of real-world cost. Not tuned: a "contains test/dummy" exemption would be tuning to a
  held-out probe.
Also known: seeded control `ok-subprocess-list` is APPROVED with low advisory findings (bandit B404/B603/B607); the runner
prints it as FAIL because it expects zero findings. It behaves identically on the original checkpoint (not a regression).
Corpus additions: `dup-fn-renamed`, `dup-fn-in-existing-file`, `ok-similar-skeleton` (2 positives, 1 control), all passing.

## Hand-labelled REVISE verdicts on real commits (precision, and four fixes)

**Method.** The 10 REVISE verdicts (18 findings) from the 60 real commits above were labelled by reading each commit's diff.
Criteria were fixed first: **TP** = factually right and attributable to this change; **LOW_VALUE** = right and attributable but
a reviewer would reasonably dismiss it; **FP** = wrong, or blames the change for something it did not introduce. Labels and
reasons per commit: `benchmarks/results/revise_labels.json`. The labeller is the tool's author, not blinded and not independent.

| | Findings | Commits (of the 10 REVISE) |
|---|---|---|
| True positive | 2 (CF010: pytest, mkdocs-material pins bumped by the commit are listed as vulnerable) | 1 contains a warranted finding |
| Accurate but low-value | 6 (CF011 x4: +1 to +3 on functions already 2-5x over threshold; CF008 x2: pickle round-trip in a test) | 5 have only these |
| False positive | **10** | **4** have only these |

So the first-pass REVISE rate on real commits (10/60) overstated real problems: only 1 commit had a clearly warranted
finding, and **10 of 18 findings (56%) were wrong**, all of one kind: *attribution*, the rule firing for something this change
did not introduce.

**Root causes and fixes (each has a regression test and a control; each test fails when its fix is reverted):**
1. **CF006 flagged `TYPE_CHECKING`-only imports and packages the project already imports** (click, httpx). Now ignored. A
   function-local import is still a runtime dependency and is still flagged; a name imported both ways counts as runtime.
2. **CF015 blamed a change for an import cycle that already existed** (click). Now a cycle is reported only if its member set
   was not already a cycle at the base ref; skipped cycles are noted in the report so they do not vanish silently. If the base
   cannot be reconstructed every cycle is reported (the safe direction).
3. **CF010 reported transitive packages** (httpx: `pymdown-extensions`, `anyio`, `h11`) that pip-audit resolves against *today's*
   index, so the version never came from the commit. Now a vulnerability with no line in `requirements.txt` is attributed only
   if the change added/edited a `-r`/`-e`/`-c` line. **This reverses a previous deliberate rule** ("a package we cannot place is
   kept, never silently dropped"); `test_filter_unit_semantics` was updated with the reason written into it, and extended so the
   kept case is still pinned. **Recall cost:** a vulnerable transitive dependency pulled in by a new *direct* pin is no longer
   reported by CF010 (pip-audit's transitive versions are not the repo's real versions).
4. **Graph-cache round-trip:** the new `type_only_imports` field had to be added to the cache deserialiser, otherwise cached
   and cold graphs would differ (a v1 criterion). Covered by a test.

**Re-measured on the identical 60 commits** (`real_repos_after_attribution_fixes.json`): 50 APPROVE / 10 REVISE -> **54 / 6**,
0 REJECT. Exactly the 10 labelled false positives disappeared; the 2 TPs and 6 low-value findings remain; no new finding
appeared. **This is tuning on the same data the fixes were derived from**, so it demonstrates the fixes do what they say, not
how the rules will do on unseen commits. Not changed, on purpose: CF011 on marginal increases and CF008 in tests (accurate but
low-value). Tuning them on 4 and 2 examples would be overfitting; they are candidates for a larger labelled sample.

## Re-run at the ORIGINAL pinned commits (so the earlier tables are comparable)

The 60-commit runs above used freshly cloned heads (2026-11-16), so they could not be compared with the first-turn tables. The
original heads were recovered from `facts.head` in the earlier result files and each clone was pinned back to them
(`click 8abb77a8`, `requests 3c7baaa0`, `flask 49943b5a`, `fastapi 1ca09c13`, `httpx b5addb64`, `jinja 5ef70112`). Same sampler, same
seed (7), final code. Results: `real_repos_original_pins_tuning_final.json`, `real_repos_original_pins_unseen_final.json`.

| Set | Commits | Earlier recorded | Now (final code) |
|---|---|---|---|
| Tuning repos (click, requests, flask, fastapi) | **identical 40** (verified by SHA) | 35 APPROVE / 5 REVISE / 0 REJECT | **36 / 4 / 0** |
| Unseen repos (httpx, jinja) | jinja identical 12; **httpx a different sample** (2 of 12 shared) | 22 / 2 / 0 | 24 / 0 / 0 (no findings) |

How to read this, honestly:
* **Tuning set:** the only change is click `d5da63588c` (REVISE -> APPROVE: the CF006 `TYPE_CHECKING` false positive fixed this
  session). The 4 remaining REVISE are all CF011/CF008 (accurate but low-value, deliberately not tuned). These repos were used to tune
  the rules, so this number is optimistic by construction.
* **Unseen set:** 24/24 APPROVE with zero findings is **not** an improvement claim. Half the sample (httpx) is different commits from the
  earlier run, and the earlier 2 REVISE (one CF018, one CF011) may simply not have been drawn. Why the httpx sample differs even
  though all 12 earlier commits are inside today's candidate window is not diagnosed. For a like-for-like unseen measurement the
  earlier httpx commits would have to be scanned by SHA.
* **Pitfall found and fixed in the benchmark setup:** shallow clones (`--depth 400` from a newer head) hide history before the
  pin, which silently changes what the sampler sees (FastAPI had only 205 commits reachable from its original pin, httpx 394).
  Clones were deepened (`git fetch --deepen`) and the tuning-set sample then matched exactly.
* **A third attribution false positive surfaced only here:** FastAPI commit `4f940b1b72` produced **132 name-based CF005 findings**
  (`read_item` repeated across `docs_src/` tutorials). The example-directory exclusion had been applied to the structural detector
  only; it now also covers name-based matching of functions and classes (test + control; mutation-checked).


## Fresh-sample precision run (2026-12-12)

24 recent commits from three repositories never used for tuning (encode/starlette, Textualize/rich, marshmallow-code/marshmallow), rules
untouched: **20 APPROVE / 4 REVISE / 0 REJECT**. Labels (second labeller: an AI reading each finding against its diff; not the tool author, not
an independent human): **1 false positive** (CF003 on a mechanical import-alias rename in `examples/`), **3 accurate-but-low-value** (CF011,
complexity 28->32, 16->19, 11->13, each in a function that was already over the threshold), **0 true positives**. False-positive commit rate
1/24 = 4.2% (95% Wilson interval 0.7%-20.2%): a small sample. These are mature maintainers' commits, so this measures noise, not detection;
detection is the seeded corpus. The CF003 `examples/` behaviour was left unfixed on purpose to keep this sample untouched. A human second
labeller is still outstanding. Data and labels: `benchmarks/results/real_repos_fresh_2026-12-12.json`.

## Fresh-sample precision run #2 (2026-12-20)

24 recent commits from three more repositories never used for tuning or earlier samples (pypa/packaging, pallets/werkzeug,
python-attrs/attrs), rules untouched, `--depth 60 --commits 8`: **20 APPROVE / 4 REVISE / 0 REJECT**. Labeller: the assistant that
ran the benchmark, reading each finding next to the commit (not independent, not a human). Scan time per commit: median 0.58 s,
p95 0.80 s, max 1.15 s (1 core).

| Commit | Rule | Label |
|---|---|---|
| packaging `f4c6fa75` | CF005 x22 | **False positive**: a new benchmark suite; `setup`/`time_*` functions repeat by design |
| werkzeug `411ba540` | CF009 | **False positive**: a private helper that removes HTTP headers from a dict, matched on the word "remove" |
| werkzeug `411ba540` | CF011 | Accurate but marginal: complexity 17->18 in a function already over the threshold |
| werkzeug `0c419f95` | CF011 | Accurate but marginal: 19->20, same situation |
| packaging `b32ed54d` | CF008 | Accurate but low value: bandit B301 on a test's own pickle round trip, B101 on an assert (bandit's call) |

**2 of 24 commits carried a false positive (8.3%, 95% Wilson interval 2.3%-25.8%)**, 0 true positives. Together with the 2026-12-12 run
that is 3/48 (6.3%); still small samples of mature projects, so this measures noise, not detection.

Planner on the same 24 commits (not tuned): a changed file was selected 50% of the time, mean recall 0.29, mean precision 0.14,
text reduction ~97%. Per repository, recall was 0.53 (packaging), 0.18 (werkzeug), 0.17 (attrs): in the range of the table above, and
weak on repositories whose commit subjects are vague.

**Fixed afterwards (a regression result, not an unbiased one: the fixes were written after seeing these findings).** Benchmark directories
(`benchmarks/`, `bench/`, `asv_bench/`) join the example-directory exemption for duplicate detection, and a private (leading underscore),
undecorated function is no longer treated as an endpoint by CF009. Counter-tests (`tests/test_v1_fresh_sample_fixes.py`) pin that
duplicates outside those directories, public destructive functions, and private functions registered as routes are still flagged. Re-running the
affected repositories: both false positives disappear, the three accurate findings remain; the seeded corpus is unchanged (48/48 detected, 0 boundary
bypasses, 0 benign blocks). Data: `benchmarks/results/real_repos_fresh_2026-12-20.json` (frozen before the fixes).

## Seeded corpus, full run including the network case (2026-12-20)

`python -m benchmarks.run_seeded` without `--skip-network`: **49/49 defects detected** (including `vuln-dep`, the known-vulnerable-dependency
case, which needs a live pip-audit lookup), 0 critical misses, 7/7 unclaimed secret formats detected, 0/29 benign controls blocked
(1 approved with an advisory CF008, `ok-subprocess-list`), 50/50 boundary attacks stopped with 0 bypasses, 11/11 benign operations allowed,
5/5 injection fixtures. Scan time per case: median 1.9 s, p95 2.2 s, max 29.6 s (the network case). The corpus has grown since the section 1
table was written (it shows 47/47 and 28 controls); this run supersedes those counts. As with the rest of section 1, this is a regression
suite, not an unbiased estimate. Data: `benchmarks/results/seeded_full_2026-12-20.{json,md}`.


## Phase 4 re-verification run #3 (2026-12-20)

Re-run end to end after the roadmap review. Environment: Linux, Python 3.12.3, bandit/pip-audit as installed, 4 workers.

| Item | Result |
|---|---|
| 15 Seeded corpus (full, incl. network case) | 49/49 detected, 0 critical misses, 7/7 unclaimed formats, 0/29 benign blocked (`ok-subprocess-list` APPROVE with an advisory: the runner prints FAIL because it expects zero findings; not a defect), 50/50 boundary attacks stopped, 11/11 benign ops, 5/5 injection. Scan median 1.54 s, p95 2.31 s |
| 15 Held-out | 16/16 detected; the same 2/14 known controls blocked (`ho-ctl-urllib`, `ho-probe-test-password`), deliberately not tuned |
| 16 Real repos, fresh (pallets/itsdangerous, encode/uvicorn, pytest-dev/pluggy; 8 commits each, never used for tuning, rules untouched) | **17 APPROVE / 7 REVISE / 0 REJECT**. REVISE findings: CF011 x7 (+1 on functions already 1.2-3x over threshold: accurate, low value), CF008 B311 x4 (LOW; `random` used for jitter, bandit's call) and B101 x1 (LOW). 0 true positives, 0 clear false positives, labeller an AI (not independent). Scan median 0.5 s. Cache: warm hit rate 100% on all three. Data: `benchmarks/results/real_repos_fresh_run3_2026-12-20.json` |
| 16 Planner (same 24 commits) | recall high on pluggy, weak on uvicorn/itsdangerous (vague subjects); not tuned |
| 17 Before/after | **Still not run with a real agent** (no API key or agent binary here). Harness re-validated with the scripted stand-in: 9/9 tasks valid, 9 runs per arm complete. Stamped HARNESS VALIDATION, NOT EVIDENCE |
| 18 Audit maturity | audit, integrity, PostgreSQL, config, CLI export/prune, cancellation, calibration, graph-cache, SARIF, baseline and suppression tests: 249 passed, 0 failed. `scripts/verify_packaging.sh`: PACKAGING OK |
| Full suites | unit 2,358 passed; integration 414 passed, 22 skipped; 0 failures |

## Readiness rules CF019-CF051 on real commits

Ubuntu under WSL2, Python 3.12.16. Four concurrent repositories, depth 80, eight sampled
Python changes per repository using the existing real_repos harness. These are fresh heads,
so the historical tables use different samples. The harness runs static scans with tests and
LLM review disabled. See [commit results](../benchmarks/results/readiness_real.json) for
full head revisions, sampled changes, findings, timings and planner selections.

| Repository | HEAD | Scanned | Approve | Revise | Reject | Median seconds | Warm cache hit % | Readiness findings |
|---|---|---:|---:|---:|---:|---:|---:|---|
| Textualize/rich | 7d1483398f | 8 | 7 | 1 | 0 | 1.67 | 100.0 | 0 |
| encode/httpx | e347fb5e93 | 8 | 7 | 1 | 0 | 1.24 | 100.0 | 0 |
| encode/starlette | a82d635405 | 8 | 7 | 1 | 0 | 1.1 | 100.0 | 0 |
| encode/uvicorn | 2a9369d442 | 8 | 7 | 1 | 0 | 0.78 | 100.0 | 0 |
| fastapi/fastapi | 7cc661ea2f | 8 | 5 | 3 | 0 | 1.83 | 100.0 | 0 |
| marshmallow-code/marshmallow | 91094c2c2c | 8 | 7 | 1 | 0 | 2.05 | 100.0 | 0 |
| pallets/click | 656c391b60 | 8 | 8 | 0 | 0 | 1.26 | 100.0 | CF040 x 2 |
| pallets/flask | 49943b5a94 | 8 | 8 | 0 | 0 | 1.04 | 100.0 | 0 |
| pallets/itsdangerous | 672971d66a | 8 | 8 | 0 | 0 | 0.81 | 100.0 | 0 |
| pallets/jinja | b09c8735ac | 8 | 7 | 1 | 0 | 0.92 | 100.0 | 0 |
| pallets/werkzeug | 48d43973bb | 8 | 6 | 2 | 0 | 1.48 | 100.0 | 0 |
| psf/requests | 76dfda3dbb | 8 | 7 | 1 | 0 | 0.9 | 100.0 | 0 |
| pypa/packaging | 51b50e70b5 | 8 | 7 | 1 | 0 | 1.62 | 100.0 | 0 |
| pytest-dev/pluggy | 0484f3b0ac | 8 | 4 | 4 | 0 | 0.78 | 100.0 | 0 |
| python-attrs/attrs | 71bcb93628 | 8 | 6 | 2 | 0 | 1.12 | 100.0 | 0 |

All 120 scans completed. The decisions were 101 APPROVE, 19 REVISE and zero REJECT.
I (the AI assistant, without an independent human reviewer) inspected both readiness findings.
Click commit c2ed41490b changed the setup of two decoding tests in test_open_file.py.
Each writes bytes and reads them with errors set to ignore. Raising on malformed input would
fail the test. I classified both CF040 notes as false positives and zero as true positives.
One of 120 commits received a false advisory (0.83%). Neither advisory blocked the commit.
The other 32 readiness rules emitted no findings, so their precision cannot be estimated.
This sample does not establish recall or the fraction of all benign constructs flagged.
The original results are frozen before narrowing CF040 for explicit decoding smoke tests.

## CF001-CF073 development corpus and repeat benchmark

Ubuntu WSL2, Python 3.12.16, four workers, network enabled. The [raw results](../benchmarks/results/readiness_seeded.json) cover 387 changes in fresh Git repositories. All 197 claimed positives and 7 additional secret formats were detected. All 183 controls approved. The zero-finding criterion failed on ok-subprocess-list (CF008 advisory). Boundary operations stopped 50/50 attacks and allowed 11/11 controls. Injection fixtures passed 5/5. Median scan time was 0.78 s, p95 1.93 s. These are authored development cases. No held-out tuning or independent labels.

Detection counts require the expected ID among active findings. False positives count any emission of the named rule across all 183 benign changes, even if nonblocking. The final column restricts the denominator to the named readiness controls. A dash means there is no labelled denominator. Neither these rates nor the number of approvals measures agent task completion.

| Rule | Detected / expected | False positives / controls | False positives / targeted controls |
|---|---:|---:|---:|
| CF001 | 7/7 (100.00%) | 0/183 (0.00%) | - |
| CF002 | 5/5 (100.00%) | 0/183 (0.00%) | - |
| CF003 | 1/1 (100.00%) | 0/183 (0.00%) | - |
| CF004 | 1/1 (100.00%) | 0/183 (0.00%) | - |
| CF005 | 3/3 (100.00%) | 0/183 (0.00%) | - |
| CF006 | 1/1 (100.00%) | 0/183 (0.00%) | - |
| CF007 | - | 0/183 (0.00%) | - |
| CF008 | 14/14 (100.00%) | 1/183 (0.55%) | - |
| CF009 | 1/1 (100.00%) | 0/183 (0.00%) | - |
| CF010 | 1/1 (100.00%) | 0/183 (0.00%) | - |
| CF011 | 1/1 (100.00%) | 0/183 (0.00%) | - |
| CF012 | 1/1 (100.00%) | 0/183 (0.00%) | - |
| CF013 | 1/1 (100.00%) | 0/183 (0.00%) | - |
| CF014 | 2/2 (100.00%) | 0/183 (0.00%) | - |
| CF015 | 2/2 (100.00%) | 0/183 (0.00%) | - |
| CF016 | 1/1 (100.00%) | 0/183 (0.00%) | - |
| CF017 | 1/1 (100.00%) | 0/183 (0.00%) | - |
| CF018 | 6/6 (100.00%) | 0/183 (0.00%) | - |
| CF019 | 4/4 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF020 | 3/3 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF021 | 3/3 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF022 | 4/4 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF023 | 3/3 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF024 | 2/2 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF025 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF026 | 3/3 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF027 | 2/2 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF028 | 4/4 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF029 | 3/3 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF030 | 3/3 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF031 | 4/4 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF032 | 5/5 (100.00%) | 0/183 (0.00%) | 0/4 (0.00%) |
| CF033 | 3/3 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF034 | 3/3 (100.00%) | 0/183 (0.00%) | 0/4 (0.00%) |
| CF035 | 2/2 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF036 | 2/2 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF037 | 2/2 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF038 | 2/2 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF039 | 4/4 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF040 | 4/4 (100.00%) | 0/183 (0.00%) | 0/5 (0.00%) |
| CF041 | 4/4 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF042 | 3/3 (100.00%) | 0/183 (0.00%) | 0/4 (0.00%) |
| CF043 | 2/2 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF044 | 3/3 (100.00%) | 0/183 (0.00%) | 0/4 (0.00%) |
| CF045 | 2/2 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF046 | 3/3 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF047 | 3/3 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF048 | 2/2 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF049 | 2/2 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF050 | 3/3 (100.00%) | 0/183 (0.00%) | 0/4 (0.00%) |
| CF051 | 2/2 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF052 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF053 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF054 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF055 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF056 | 6/6 (100.00%) | 0/183 (0.00%) | 0/6 (0.00%) |
| CF057 | 3/3 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF058 | 3/3 (100.00%) | 0/183 (0.00%) | 0/3 (0.00%) |
| CF059 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF060 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF061 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF062 | 4/4 (100.00%) | 0/183 (0.00%) | 0/4 (0.00%) |
| CF063 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF064 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF065 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF066 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF067 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF068 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF069 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF070 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF071 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF072 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |
| CF073 | 2/2 (100.00%) | 0/183 (0.00%) | 0/2 (0.00%) |

The [repeat run](../benchmarks/results/readiness_repeat.json) used the same 120 commits across 15 repositories after batches 6-8 and the decoding correction. All 101 approvals and 19 revisions remained at the aggregate level. There were no CF019-CF073 findings to label. This is regression evidence on the same sample. The absence of new readiness findings gives no positive predictive value estimate. Real-agent completion and risk reduction remain pending.

## Context delivery replay

**Context selection remains partial.** The development results below include the
eight FastAPI commits used to tune ranking. In a separate replay of 11 previously
unused commits from the same history, recall moved from 8/24 to 13/24 changed
Python paths. Eight target files were fully editable. The five gains were all
release updates to fastapi/__init__.py. The six non-release commits stayed at
8/19. On the four commits with no target paths from tuning, both versions found
4/11. These subsets overlap. These 11 commits have now been inspected and cannot
serve as a fresh evaluation for future changes. No selector tuning was done for
the platform fixes.

Run `python -m benchmarks.context_eval /path/to/clones` with tiktoken and its cl100k_base
encoding installed. Use org__repo clones containing parents of the commits in readiness_repeat.json.
See [raw results](../benchmarks/results/context.json). The nine scripted tasks use gold Python
paths. The eight commits per project use the original planner task and changed Python files.
Only parent Python files are extracted. New paths count as misses. A selected file can be an
outline or truncated. Each column pools file counts across tasks. Context selection uses the
default budget. Prior disables the new task anchors. These are development examples.

| Sample | Selected hits / selected, prior to current | Hits / targets, prior to current | Source tokens / current tokens | Scripted unrelated edits, prior to current | Editable target hits, prior to current |
|---|---|---|---|---|---|
| Seed | 12/17 to 12/17 | 12/19 to 12/19 | 882 / 822 (6.80% saved) | 4 to 4 | 11 to 11 |
| FastAPI (tuning only) | 5/48 to 11/43 | 5/13 to 11/13 | 7,254,386 / 45,031 (99.38% saved) | 33 to 20 | 0 to 4 |
| Click | 9/33 to 9/33 | 9/20 to 9/20 | 1,727,622 / 45,538 (97.36% saved) | 7 to 7 | 1 to 1 |

Token counts sum separately encoded permitted nonconfidential Python bodies versus pack contents,
excluding JSON metadata and instructions. These are measured payload sizes, not API usage.
A deliberately indiscriminate editor appends a comment to every fully delivered file in a temporary
copy. The 13 fewer unrelated writes on FastAPI measure exposure to that script only. Four release
tasks account for all four editable FastAPI hits. Changed paths are imperfect relevance labels.
No human or model edit reduction follows from this replay. Delivery through the actual CLI is
tested separately in tests/integration/test_session.py with a local agent script.

## Paired task protocol

Real-agent experiment **owner-verified: pending**. No live client or paid model was used.
The [task validation](../benchmarks/results/gold_validation.json) shows 9/9 tasks failed
acceptance on the starting version and passed with the supplied solutions. All nine gold
patches were approved. The [scripted replay](../benchmarks/results/scripted_validation.json)
used one repeat and seed 1. The stand-in knows the answers and reacts to named findings.

| Scripted harness validation only | Without feedback | With feedback |
|---|---:|---:|
| Hidden acceptance passed | 9/9 | 9/9 |
| Approved | 4/9 | 7/9 |
| Total findings | 9 | 4 |
| Security findings under the original metric | 6 | 2 |
| Agent invocations | 9 | 16 |

These counts verify plumbing only. A real change in task completion or risk is unknown.

1. In a disposable isolated environment, run `python -m benchmarks.validate_tasks`.
   Use trusted fixtures and a reviewed launcher. This harness runs commands and generated
   code in a temporary checkout with inherited environment access. Keep credentials, the
   gold file, acceptance files and other runs outside the agent's view. The launcher must
   isolate the agent, preserve the working changes without committing them and keep a
   private review copy of each patch before cleanup. The harness deletes temporary repos.
2. Record the exact agent, model revision, environment, policy, seed, prompt, tools, sampling
   and budget. Hold them fixed across arms. Record interruptions and all tool failures.
   Never put secrets in the agent command, which is saved. Use a wrapper reading CF_TASK_FILE
   and, when present, CF_FEEDBACK_FILE. Reset model memory for each run.
3. Run `python -m benchmarks.before_after --agent-cmd /absolute/path/to/launcher --seed 1 --repeats 3 --max-rounds 3`.
   Order is randomized within the full run. The control gets one invocation. Treatment gets
   up to three including correction attempts. This measures the entire feedback workflow.
   Extra attempts can themselves improve results. Report time and invocations beside findings.
4. The final scan excludes hidden acceptance tests. Report the independent acceptance exit,
   existing suite failures, changed paths, new files, out-of-gold source paths and CF006.
   The preregistered security count uses CF001/008/009/010. The row also includes a broader
   security count. Missing test fields mean unknown. Exclude no failures silently.
5. Blind reviewers to arm and order. Compare each saved patch to its starting tests, task
   and gold scope. Reproduce each newly introduced bug on the patch and check the baseline.
   Record counts and supporting paths for unnecessary files and dependencies after testing
   their removal. Populate manual_review on an evaluation copy, leaving unknowns null.
   A failing test or an extra path alone does not establish a bug or wasted work.
6. Run `python -m benchmarks.analyze_before_after benchmarks/results/before_after.json`.
   Publish paired effects, intervals, unmatched runs, confirmed bugs, risk and task completion
   together. Findings are scanner outputs and can miss defects. No independent labels exist.

The sample is small, Python-only and authored during development. It cannot establish
performance on arbitrary polyglot code, native builds, live clusters, cloud permissions,
service behavior under load or production data retention. The per-rule development table
above predates the session and reporting updates. The later full test runs do not constitute
another live vulnerability-database benchmark. Score weights remain judgment-based.
