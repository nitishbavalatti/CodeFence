# Mutation check for the Gemini agent integration: breaks hook_bridge / agent_hooks / agent_adapter / cli one way at a time (each
# way reintroduces a bug found while building it, or removes one protection) and reports which tests catch it.
# Usage (repo root):  python scripts/mutate_gemini_agent.py        Restores every file afterwards.
import re, shutil, subprocess, sys
BR, AH, AD, CLI = "codefence/hook_bridge.py", "codefence/agent_hooks.py", "codefence/agent_adapter.py", "codefence/cli.py"
M = [
 ("brace expansion disabled (regression)",      BR, 'globs.extend(_brace_expand(rel))', 'globs.append(rel)'),
 ("extglob refusal removed entirely",           BR, '        if _EXTGLOB.search(pattern):      # first', '        if False:      # first'),
 ("extglob checked only inside _glob_regex",    BR, '    for pattern in patterns:\n        if _EXTGLOB.search(pattern):      # first: `+(a|b)` has no * or ? and would otherwise be mistaken for a plain filename\n            raise PayloadError(f"glob {pattern!r} uses extglob syntax CodeFence cannot judge; failing closed")\n', ''),
 ("symlink dirs skipped if seen anywhere (regr)",BR, 'parent = ancestors.get(os.path.dirname(dirpath), frozenset())', 'parent = frozenset().union(*ancestors.values()) if ancestors else frozenset()'),
 (".git no longer excluded",                    BR, 'dirnames[:] = [d for d in dirnames if d != ".git"]', 'dirnames[:] = list(dirnames)'),
 ("globs case-sensitive",                       BR, 're.compile(body, re.IGNORECASE)', 're.compile(body)'),
 ("slash-free glob only at root",               BR, '    if "/" not in pattern:\n        body = "(?:.*/)?" + body', '    if False:\n        body = "(?:.*/)?" + body'),
 ("bare secret name only at root",              BR, 'globs.append(rel)    # not confirmed', 'pass    # not confirmed'),
 ("directory literal not expanded",             BR, 'globs.append(rel.rstrip("/") + "/**")', 'found[rel] = None'),
 ("'**' matches one segment only (regression)", BR, '            out.append(".*")\n            i += 2', '            out.append("[^/]*")\n            i += 2'),
 ("'**/' not optional",                         BR, 'out.append("(?:.*/)?")\n            i += 3', 'out.append(".*/")\n            i += 3'),
 ("match limit removed",                        BR, 'if len(found) > MAX_GLOB_MATCHES:', 'if False:'),
 ("'..' glob allowed",                          BR, 'if _GLOB_MAGIC.search(rel):\n                raise PayloadError(f"read_many_files pattern {pattern!r} climbs', 'if False:\n                raise PayloadError(f"read_many_files pattern {pattern!r} climbs'),
 ("outside-repo absolute glob allowed",         BR, 'if rel.startswith(".."):\n                raise PayloadError(f"read_many_files pattern {pattern!r} is a glob outside', 'if False:\n                raise PayloadError(f"read_many_files pattern {pattern!r} is a glob outside'),
 ("empty include accepted",                     BR, 'if not isinstance(patterns, list) or not patterns or not all(', 'if not isinstance(patterns, list) or not all('),
 ("legacy paths arg ignored",                   BR, 'inp.get("include", inp.get("paths"))', 'inp.get("include")'),
 ("web_fetch prompt URLs ignored",              BR, 'urls = [direct] if direct else [u.rstrip', 'urls = [direct] if direct else [] and [u.rstrip'),
 ("trailing punctuation kept on URLs",          BR, "u.rstrip(\".,;:!?'\\\"\") for u in", "u for u in"),
 ("web_fetch with no URL fails open",           BR, 'raise PayloadError(f"tool {tool!r} has no URL CodeFence can find to judge")', 'return Parsed([], mediated=False)'),
 ("gemini allow prints nothing",                BR, 'return HookResult(0, json.dumps({"decision": "allow"}), "", "allow", reason)', 'return HookResult(0, "", "", "allow", reason)'),
 ("gemini deny prints no JSON",                 BR, 'stdout = json.dumps({"decision": "deny", "reason": msg})', 'stdout = ""'),
 ("gemini deny exits 1",                        BR, 'return HookResult(BLOCK_EXIT, stdout, msg + "\\n", decision, reason)', 'return HookResult(1, stdout, msg + "\\n", decision, reason)'),
 ("wrong event name accepted",                  BR, 'if hook_event not in (None, expected_event):', 'if False:'),
 ("gemini expects PreToolUse",                  BR, 'expected_event = "BeforeTool" if agent == "gemini" else "PreToolUse"', 'expected_event = "PreToolUse"'),
 ("block no longer stops early",                BR, '            if worst == Decision.BLOCK:\n                break', '            if False:\n                break'),
 ("zero-match reason lost",                     BR, '"the call matched no files in the repository, so nothing is read"', '"ok"'),
 ("dir_path not a path key",                    BR, ', "dir_path", "absolute_path")', ', "absolute_path")'),
 ("absolute_path not a path key",               BR, ', "dir_path", "absolute_path")', ', "dir_path")'),
 ("read_many_files not recognised",             BR, '_MULTI_READ_TOOLS = {_norm("read_many_files")}', '_MULTI_READ_TOOLS = {_norm("zzz")}'),
 ("grep_search not a search tool",              BR, '"grep_search", "search_file_content")}', '"zzz")}'),
 ("timeout in seconds not ms",                  AH, 'GEMINI_TIMEOUT_MS = TIMEOUT_SECONDS * 1000', 'GEMINI_TIMEOUT_MS = TIMEOUT_SECONDS'),
 ("matcher drops read_many_files",              AH, 'read_file|read_many_files|write_file', 'read_file|write_file'),
 ("matcher drops web_fetch",                    AH, '|list_directory|web_fetch"', '|list_directory"'),
 ("matcher drops run_shell_command",            AH, '"run_shell_command|read_file', '"read_file'),
 ("hook command not fail-closed",               AH, 'return f"cf hook {agent} || exit 2"', 'return f"cf hook {agent}"'),
 ("gemini settings path wrong",                 AH, '"gemini": os.path.join(".gemini", "settings.json")', '"gemini": os.path.join(".gemini", "hooks.json")'),
 ("gemini event key wrong",                     AH, '"hooks": {"BeforeTool": [{"matcher": _GEMINI_MATCHER', '"hooks": {"PreToolUse": [{"matcher": _GEMINI_MATCHER'),
 ("gemini hook has no name",                    AH, '"name": "codefence", "type": "command"', '"type": "command"'),
 ("adapter not registered",                     AD, '    "gemini": GeminiCliAdapter,\n', ''),
 ("adapter tagged wrongly",                     AD, 'class GeminiCliAdapter(GenericCLIAdapter):\n    agent_name = "gemini"', 'class GeminiCliAdapter(GenericCLIAdapter):\n    agent_name = "gemini-cli"'),
 ("gemini not a known agent",                   CLI, 'KNOWN_AGENTS = ["generic", "claude-code", "cursor", "codex", "copilot", "gemini"]', 'KNOWN_AGENTS = ["generic", "claude-code", "cursor", "codex", "copilot"]'),
 ("main_gemini missing",                        CLI, 'main_gemini = _build_cli("gemini")', 'main_gemini = _build_cli("generic")'),
 ("hook AGENTS lacks gemini",                   BR, 'AGENTS = ("claude-code", "cursor", "codex", "copilot", "gemini")', 'AGENTS = ("claude-code", "cursor", "codex", "copilot")'),
]
TESTS = ["tests/test_gemini_agent.py", "tests/test_hook_bridge.py", "tests/test_stage14_agent_clis.py", "tests/integration/test_gemini_agent.py"]
if "--unit-only" in sys.argv: TESTS = TESTS[:3]
orig = {f: open(f).read() for f in {m[1] for m in M}}
bad = []
try:
    # Sanity: the unmutated tree must be green, otherwise every "caught" below means nothing.
    base = subprocess.run([sys.executable, "-m", "pytest", *TESTS, "-q", "-p", "no:randomly", "-p", "no:cacheprovider", "--no-header", "--timeout=120", "--tb=no"], capture_output=True, text=True)
    print("baseline:", base.stdout.strip().splitlines()[-1])
    if base.returncode != 0: sys.exit("the unmutated tree is not green; refusing to mutate")
    for name, f, a, b in M:
        if a not in orig[f]:
            print(f"PATTERN? {name}"); bad.append(name); continue
        shutil.rmtree("codefence/__pycache__", ignore_errors=True)       # no stale bytecode from the previous mutation
        open(f, "w").write(orig[f].replace(a, b, 1))
        r = subprocess.run([sys.executable, "-m", "pytest", *TESTS, "-q", "-x", "-p", "no:randomly", "-p", "no:cacheprovider", "--no-header", "--timeout=120", "--tb=no", "-rf"], capture_output=True, text=True)
        failed = re.findall(r"^FAILED (\S+)", r.stdout, re.M)
        open(f, "w").write(orig[f])                                      # RESTORE before the next mutation: they must not accumulate
        ok = r.returncode != 0
        print(f"{'CAUGHT  ' if ok else 'SURVIVED'} {name:46} {failed[0].split('::',1)[-1][:60] if failed else ''}")
        if not ok: bad.append(name)
finally:
    for f, t in orig.items(): open(f, "w").write(t)
print(f"\n{len(M)} mutations, {len(M)-len(bad)} caught, survivors/pattern errors: {bad}")
