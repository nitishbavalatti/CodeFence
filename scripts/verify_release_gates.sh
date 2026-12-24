#!/bin/sh
# Release-gate checks that need REAL infrastructure (a git that runs hooks, a package index, optionally a live API key).
# Run on a normal developer machine or CI runner:   sh scripts/verify_release_gates.sh
# Unlike the test suite, this FAILS (non-zero) instead of skipping when git does not run hooks.
set -u
cd "$(dirname "$0")/.." || exit 3
fail=0
say() { printf '\n== %s\n' "$*"; }

say "1. does this git run repository hooks?"
d=$(mktemp -d) && git -C "$d" init -q && printf '#!/bin/sh\ntouch "%s/ran"\nexit 0\n' "$d" > "$d/.git/hooks/pre-commit" && chmod +x "$d/.git/hooks/pre-commit"
echo x > "$d/f" && git -C "$d" add f && git -C "$d" -c user.name=t -c user.email=t@t commit -qm probe 2>/dev/null
if [ -e "$d/ran" ]; then echo "yes"; else echo "NO: this git ignores hooks; the hook tests below would skip. Run elsewhere."; exit 1; fi

say "2. real git-commit hook tests (must run, not skip)"
out=$(python -m pytest tests/integration/test_v1_hooks.py tests/integration/test_git_integration.py -q -p no:randomly -rs 2>&1); echo "$out" | tail -5
echo "$out" | grep -qi "skipped" && { echo "FAIL: some hook tests were skipped"; fail=1; }
echo "$out" | grep -qE "[0-9]+ failed" && fail=1

say "3. workflow lint + pre-commit.com framework"
if command -v actionlint >/dev/null; then actionlint .github/workflows/*.yml 2>/dev/null || true; else echo "(actionlint not installed: skipped)"; fi
python -m pytest tests/integration/test_precommit_framework.py -q -p no:randomly -m slow -rs 2>&1 | tail -3

say "4. live Anthropic call (only if ANTHROPIC_API_KEY is set)"
if [ -n "${ANTHROPIC_API_KEY:-}" ]; then
  python - <<'PY' || fail=1
from codefence.llm_reviewer import review_with_llm
v = review_with_llm("smoke test", {}, "+x = 1", "(none)", provider="anthropic", timeout=30)
print(v.status, v.provider, v.latency_ms, "ms"); raise SystemExit(0 if v.status == "ok" else 1)
PY
else echo "(ANTHROPIC_API_KEY not set: skipped)"; fi

say "result"; [ "$fail" = 0 ] && echo "PASS" || echo "FAIL"; exit "$fail"
