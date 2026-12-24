# Mutation check for the Gemini provider tests: breaks codefence/llm_provider.py in 46 ways, one at a time, and reports which tests catch each.
# Usage (from the repo root):  cp codefence/llm_provider.py /tmp/lp.orig && python scripts/mutate_gemini_provider.py
# It restores the source when done; verify with `diff codefence/llm_provider.py /tmp/lp.orig`.
import subprocess, sys, json, re, shutil
SRC="codefence/llm_provider.py"; ORIG=open("/tmp/lp.orig").read()
MUTS=[
 ("key sent in URL query",            'f"{GEMINI_API_BASE}/{model}:generateContent",', 'f"{GEMINI_API_BASE}/{model}:generateContent?key={self._key()}",'),
 ("wrong header name",                '"x-goog-api-key": self._key()', '"authorization": self._key()'),
 ("follow redirects",                 'allow_redirects=False,', 'allow_redirects=True,'),
 ("forward generic key to Google",    '    factory = PROVIDERS.get(name)\n    if factory is None:', '    if name == "gemini":\n        return GeminiProvider(api_key=api_key)\n    factory = PROVIDERS.get(name)\n    if factory is None:'),
 ("accept claude model names",        ' or model.lower().startswith("claude")', ''),
 ("accept any model string",          'if not re.fullmatch(r"[A-Za-z0-9._-]+", model or "") or model.lower().startswith("claude"):', 'if False:'),
 ("regex allows path/query chars",    'r"[A-Za-z0-9._-]+"', 'r"[A-Za-z0-9._/?=:-]+"'),
 ("empty text returned as reply",     '        if not text:\n            finish', '        if False:\n            finish'),
 ("include thought parts",            ' and not p.get("thought")', ''),
 ("only first part kept",             'text = "\\n".join(', 'text = "".join(' ),
 ("wrong endpoint host",              'generativelanguage.googleapis.com', 'generativelanguage.example.com'),
 ("wrong URL suffix",                 ':generateContent"', ':streamGenerateContent"'),
 ("system prompt dropped",            '"systemInstruction": {"parts": [{"text": system}]},', ''),
 ("user role dropped",                '"contents": [{"role": "user", "parts": [{"text": prompt}]}],', '"contents": [{"parts": [{"text": prompt}]}],'),
 ("max tokens ignored",               '"generationConfig": {"maxOutputTokens": max_tokens}', '"generationConfig": {}'),
 ("timeout ignored",                  'timeout=(min(10, timeout), timeout),', 'timeout=None,'),
 ("transport error not wrapped",      '        except requests.RequestException as exc:\n            raise ProviderError(f"request failed: {exc}") from exc\n        except ValueError as exc:\n            raise ProviderMalformedError(f"the response was not valid JSON: {exc}") from exc\n        if not isinstance(data, dict):\n            raise ProviderMalformedError("the response was not a JSON object")', '        except ValueError as exc:\n            raise ProviderMalformedError(f"the response was not valid JSON: {exc}") from exc\n        if not isinstance(data, dict):\n            raise ProviderMalformedError("the response was not a JSON object")'),
 ("invalid JSON -> ProviderError",    'raise ProviderMalformedError(f"the response was not valid JSON: {exc}") from exc\n        if not isinstance(data, dict):', 'raise ProviderError(f"the response was not valid JSON: {exc}") from exc\n        if not isinstance(data, dict):'),
 ("non-dict reply not rejected",      '        if not isinstance(data, dict):\n            raise ProviderMalformedError("the response was not a JSON object")\n        candidates', '        candidates'),
 ("candidates not type-checked",      'if not isinstance(candidates, list) or not candidates or not isinstance(candidates[0], dict):', 'if not candidates:'),
 ("blockReason not reported",         '" (prompt blocked: {reason})" if reason else ""', '"" if reason else ""'),
 ("finishReason not reported",        'finishReason: {finish})', 'finishReason)'),
 ("GOOGLE_API_KEY ignored",           ' or os.environ.get("GOOGLE_API_KEY")', ''),
 ("GOOGLE key beats GEMINI key",      'os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")', 'os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY")'),
 ("explicit key ignored",             'return self.api_key or os.environ.get("GEMINI_API_KEY")', 'return os.environ.get("GEMINI_API_KEY")'),
 ("always configured",                'return None if self._key() else "GEMINI_API_KEY (or GOOGLE_API_KEY) not set"', 'return None'),
 ("not in PROVIDERS registry",        '    "gemini": GeminiProvider,\n', ''),
 ("not in known names",               'KNOWN_PROVIDER_NAMES = ("anthropic", "gemini", "fake", "none")', 'KNOWN_PROVIDER_NAMES = ("anthropic", "fake", "none")'),
 ("provider name wrong",              'name: str = "gemini"', 'name: str = "google"'),

 ('model check case-sensitive claude', 'or model.lower().startswith("claude")', 'or model.startswith("claude")'),
 ('empty model allowed', 'r"[A-Za-z0-9._-]+"', 'r"[A-Za-z0-9._-]*"'),
 ('None model not guarded', 'if not re.fullmatch(r"[A-Za-z0-9._-]+", model or "")', 'if not re.fullmatch(r"[A-Za-z0-9._-]+", model)'),
 ('slash allowed in model', 'r"[A-Za-z0-9._-]+"', 'r"[A-Za-z0-9._/-]+"'),
 ('? and = allowed in model', 'r"[A-Za-z0-9._-]+"', 'r"[A-Za-z0-9._?=-]+"'),
 ('colon allowed in model', 'r"[A-Za-z0-9._-]+"', 'r"[A-Za-z0-9._:-]+"'),
 ('space allowed in model', 'r"[A-Za-z0-9._-]+"', 'r"[A-Za-z0-9._ -]+"'),
 ('only ConnectionError wrapped', '        except requests.RequestException as exc:\n            raise ProviderError(f"request failed: {exc}") from exc\n        except ValueError as exc:\n            raise ProviderMalformedError(f"the response was not valid JSON: {exc}") from exc\n        if not isinstance(data, dict):', '        except requests.ConnectionError as exc:\n            raise ProviderError(f"request failed: {exc}") from exc\n        except ValueError as exc:\n            raise ProviderMalformedError(f"the response was not valid JSON: {exc}") from exc\n        if not isinstance(data, dict):'),
 ('only Timeout wrapped', '        except requests.RequestException as exc:\n            raise ProviderError(f"request failed: {exc}") from exc\n        except ValueError as exc:\n            raise ProviderMalformedError(f"the response was not valid JSON: {exc}") from exc\n        if not isinstance(data, dict):', '        except requests.Timeout as exc:\n            raise ProviderError(f"request failed: {exc}") from exc\n        except ValueError as exc:\n            raise ProviderMalformedError(f"the response was not valid JSON: {exc}") from exc\n        if not isinstance(data, dict):'),
 ('HTTP errors not raised', '            response.raise_for_status()\n            data = response.json()\n        except requests.RequestException as exc:\n            raise ProviderError(f"request failed: {exc}") from exc\n        except ValueError as exc:\n            raise ProviderMalformedError(f"the response was not valid JSON: {exc}") from exc\n        if not isinstance(data, dict):', '            data = response.json()\n        except requests.RequestException as exc:\n            raise ProviderError(f"request failed: {exc}") from exc\n        except ValueError as exc:\n            raise ProviderMalformedError(f"the response was not valid JSON: {exc}") from exc\n        if not isinstance(data, dict):'),
 ('key leaked into error message', '        except requests.RequestException as exc:\n            raise ProviderError(f"request failed: {exc}") from exc\n        except ValueError as exc:\n            raise ProviderMalformedError(f"the response was not valid JSON: {exc}") from exc\n        if not isinstance(data, dict):', '        except requests.RequestException as exc:\n            raise ProviderError(f"request failed: {exc} key={self._key()}") from exc\n        except ValueError as exc:\n            raise ProviderMalformedError(f"the response was not valid JSON: {exc}") from exc\n        if not isinstance(data, dict):'),
 ('empty candidate list -> IndexError', 'if not isinstance(candidates, list) or not candidates or not isinstance(candidates[0], dict):', 'if not isinstance(candidates, list) or not isinstance(candidates[0], dict):'),
 ('content not type-checked', 'parts = content.get("parts") if isinstance(content, dict) else None', 'parts = content.get("parts")'),
 ('parts not type-checked', 'for p in (parts if isinstance(parts, list) else [])', 'for p in parts'),
 ('whitespace text accepted', '        ).strip()\n        if not text:', '        )\n        if not text:'),
 ('missing finishReason crashes', 'finish = cand.get("finishReason")', 'finish = cand["finishReason"]'),
 ("missing 'candidates' defaults to [{}]", 'candidates = data.get("candidates")', 'candidates = data.get("candidates", [{}])'),
]
rows=[]; tests_failed_ever=set(); survivors=[]
allt=subprocess.run([sys.executable,"-m","pytest","tests/test_v1_gemini_provider.py","--collect-only","-q","-p","no:randomly","-p","no:cacheprovider"],capture_output=True,text=True).stdout
allt={l.split("::",1)[1] for l in allt.splitlines() if "::" in l}
for name,a,b in MUTS:
    if a not in ORIG: rows.append((name,"PATTERN NOT FOUND",[])); continue
    head,sep,tail=ORIG.partition("@dataclass\nclass GeminiProvider")
    if sep and a in tail and not a.startswith("    factory = PROVIDERS") and "KNOWN_PROVIDER_NAMES" not in a and '"gemini": GeminiProvider' not in a:
        mutated=head+sep+tail.replace(a,b,1)
    else:
        mutated=ORIG.replace(a,b,1)
    open(SRC,"w").write(mutated)
    r=subprocess.run([sys.executable,"-m","pytest","tests/test_v1_gemini_provider.py","-q","-p","no:randomly","-p","no:cacheprovider","--no-header","-rf","--timeout=60"],capture_output=True,text=True)
    failed=sorted({m.group(1) for m in re.finditer(r"^FAILED tests/test_v1_gemini_provider.py::(.+?)(?: - .*)?$",r.stdout,re.M)})
    tests_failed_ever|=set(failed)
    rows.append((name,"CAUGHT" if failed else "SURVIVED",failed))
    if not failed: survivors.append(name)
open(SRC,"w").write(ORIG)
for n,s,f in rows: print(f"{s:9} {n:34} {len(f)} test(s)" + (f"  e.g. {f[0]}" if f else ""))
print(f"\nmutations: {len(rows)}  caught: {sum(s=='CAUGHT' for _,s,_ in rows)}  survived: {len(survivors)} {survivors}")
never=sorted(allt-tests_failed_ever)
print(f"tests that failed under at least one mutation: {len(tests_failed_ever)}/{len(allt)}")
print("tests that NEVER failed under any mutation:", never)
