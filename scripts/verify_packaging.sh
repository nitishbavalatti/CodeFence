#!/usr/bin/env bash
# Build the wheel, install it into a CLEAN virtualenv (no system site-packages, real dependency
# resolution) and exercise the installed `cf` end to end. Proves the wheel works, not just the checkout.
#   scripts/verify_packaging.sh [workdir]
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${1:-$(mktemp -d)}"
rm -rf "$WORK/wheelhouse" "$WORK/venv" "$WORK/repo"
mkdir -p "$WORK"
python3 -m pip wheel "$SRC" --no-deps -w "$WORK/wheelhouse" -q
WHEEL="$(ls "$WORK"/wheelhouse/codefence-*.whl)"
echo "wheel: $WHEEL"
echo "--- wheel contents (data files must be INSIDE the package):"
python3 - "$WHEEL" <<'PY'
import sys, zipfile
names = zipfile.ZipFile(sys.argv[1]).namelist()
need = ["codefence/data/default_policy.yaml", "codefence/data/github_workflow.yml", "codefence/cli.py"]
missing = [n for n in need if n not in names]
assert not missing, f"missing from wheel: {missing}"
assert not any(n.startswith("codefence-") and ".data/data/policies" in n for n in names), "stray data-files install"
print("ok:", ", ".join(need))
PY
python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install -q "$WHEEL"
cd "$WORK" && mkdir repo && cd repo      # NOT inside the source tree: cwd must not shadow the installed package
PY="$WORK/venv/bin/python"
"$PY" -c "import codefence, sys; print('imported from:', codefence.__file__); assert 'site-packages' in codefence.__file__"
git init -q && git config user.email t@t && git config user.name t
CF="$WORK/venv/bin/cf"
"$CF" --version
"$CF" init --with-ci | sed 's/^/  /'
head -3 .codefence/policy.yaml | grep -q "^#" || { echo "FAIL: generated policy lost its comments (packaged default not found)"; exit 1; }
test -f .github/workflows/codefence.yml || { echo "FAIL: CI template not installed"; exit 1; }
git add -A && git add -f .codefence/policy.yaml && git commit -qm init
printf 'def ok():\n    return 1\n' > a.py
"$CF" scan --no-tests --no-llm --json >/dev/null && echo "scan: exit 0 (APPROVE)"
"$CF" doctor | tail -3
for c in "audit info" "rules" "baseline show" "architecture show"; do "$CF" $c >/dev/null && echo "cf $c: ok"; done
"$CF" --explain CF001 >/dev/null && echo "cf --explain: ok"
for entry in codefence cf-claude-code cf-cursor cf-codex cf-copilot cf-gemini; do "$WORK/venv/bin/$entry" --help >/dev/null && echo "$entry: ok"; done
echo "PACKAGING OK"
