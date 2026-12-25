"""
Requirements & Project Profiler (spec §6) -- the engine behind zero-config `cf init` and `cf profile`.

It looks at the repository and reports what it can SEE, each detection with a confidence and the
evidence for it. What it cannot see (expected users, data sensitivity, criticality, deployment
target) is listed under `assumptions`, never guessed: the spec is explicit that CodeFence must not
invent requirements.

How a profile may influence the generated policy (and nothing else):
  * it may ADD protected-file patterns for secret-bearing files that exist in the repo and are not
    already blocked (strictly more conservative);
  * it may add a COMMENTED-OUT layering suggestion (advisory: layer rules produce findings, so they
    are never switched on without a human reading them);
  * it never loosens a default, disables a check, or grants a permission.

Resource bounds: file listing capped, each source file read through safeio (size-capped, no special
files), and only a bounded number of files are searched for auth patterns.
"""

from __future__ import annotations

import os
import re
import subprocess
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

MAX_FILES = 20000
MAX_AUTH_SCAN_FILES = 300
AUTH_SCAN_MAX_BYTES = 200_000

_LANG_BY_EXT = {
    ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript",
    ".go": "Go", ".rs": "Rust", ".java": "Java", ".kt": "Kotlin", ".rb": "Ruby", ".php": "PHP",
    ".cs": "C#", ".c": "C", ".cpp": "C++", ".swift": "Swift",
}
_SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "__pycache__", ".tox", "build", "dist", ".codefence",
              ".mypy_cache", ".pytest_cache", "site-packages"}

_WEB = {"flask": "Flask", "django": "Django", "fastapi": "FastAPI", "starlette": "Starlette", "tornado": "Tornado",
        "aiohttp": "aiohttp", "sanic": "Sanic", "bottle": "Bottle", "pyramid": "Pyramid", "falcon": "Falcon"}
_CLI = {"click": "Click", "typer": "Typer", "fire": "Fire"}
_TEST = {"pytest": "pytest", "nose": "nose", "nose2": "nose2", "tox": "tox"}
_DB = {"sqlalchemy": "SQLAlchemy", "psycopg2": "psycopg2", "psycopg2-binary": "psycopg2", "pymongo": "PyMongo",
       "redis": "Redis", "peewee": "peewee", "tortoise-orm": "Tortoise ORM", "mysqlclient": "MySQL"}
_OTHER = {"celery": "Celery (background jobs)", "rq": "RQ (background jobs)", "boto3": "AWS SDK", "requests": "requests",
          "httpx": "httpx"}

_AUTH_PATTERNS = {
    "login_required": r"\blogin_required\b", "jwt_required": r"\bjwt_required\b", "requires_auth": r"\brequires?_auth\b",
    "Depends(get_current_user)": r"Depends\(\s*\w*(?:current_user|auth|token|user)\w*", "OAuth2/HTTPBearer": r"\b(?:OAuth2PasswordBearer|HTTPBearer|HTTPBasic)\b",
    "permission_classes": r"\bpermission_classes\b|\bIsAuthenticated\b", "flask_login": r"\bflask_login\b|\bcurrent_user\b",
    "authenticate()": r"\bauthenticate\w*\s*\(",
}

_LAYER_DIRS = {
    "api": {"api", "routes", "routers", "views", "controllers", "endpoints", "handlers", "web"},
    "service": {"services", "service", "usecases", "use_cases", "domain", "core", "logic"},
    "data": {"repositories", "repository", "dao", "db", "database", "models", "storage", "persistence"},
}
_LAYER_MAY_IMPORT = {"api": ["service"], "service": ["data"], "data": []}

# Secret-bearing file shapes beyond the defaults (policy block_patterns + ALWAYS_PROTECTED_PATTERNS).
_EXTRA_SENSITIVE = ["*.tfstate", "*.tfstate.backup", "terraform.tfvars", "*.auto.tfvars", "*.kdbx", "*.keystore", "*.jks",
                    ".htpasswd", "service-account*.json", "*serviceaccount*.json", "*.gpg", "*.ovpn"]


@dataclass
class Detection:
    value: Any
    confidence: str = "high"             # high | medium | low
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"value": self.value, "confidence": self.confidence, "evidence": self.evidence}


@dataclass
class ProjectProfile:
    languages: dict[str, int] = field(default_factory=dict)
    primary_language: Detection | None = None
    frameworks: list[Detection] = field(default_factory=list)
    app_type: Detection | None = None
    test_runner: Detection | None = None
    manifests: list[str] = field(default_factory=list)
    routes: int = 0
    auth: Detection | None = None
    layout: Detection | None = None
    suggested_layers: list[dict[str, Any]] = field(default_factory=list)
    extra_block_patterns: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    files_scanned: int = 0
    declared: dict[str, str] = field(default_factory=dict)             # developer-declared context (policy `project:`)
    applicability: list[Any] = field(default_factory=list)             # list[DomainRelevance]

    facts: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = lambda x: x.to_dict() if x else None  # noqa: E731
        return {
            "languages": self.languages, "primary_language": d(self.primary_language),
            "frameworks": [f.to_dict() for f in self.frameworks], "app_type": d(self.app_type),
            "test_runner": d(self.test_runner), "manifests": self.manifests, "routes": self.routes, "auth": d(self.auth),
            "layout": d(self.layout), "suggested_layers": self.suggested_layers,
            "extra_block_patterns": self.extra_block_patterns, "notes": self.notes, "assumptions": self.assumptions,
            "files_scanned": self.files_scanned,
            "declared_context": dict(self.declared), "facts": self.facts,
            "applicability": [a.to_dict() for a in self.applicability],
        }

    def summary_lines(self) -> list[str]:
        out = []
        if self.primary_language:
            out.append(f"Language: {self.primary_language.value}" + (f" (+ {', '.join(l for l in self.languages if l != self.primary_language.value)})" if len(self.languages) > 1 else ""))
        if self.app_type:
            out.append(f"Looks like: {self.app_type.value} [{self.app_type.confidence} confidence: {'; '.join(self.app_type.evidence[:2])}]")
        for f in self.frameworks:
            out.append(f"Framework: {f.value} [{f.confidence}: {f.evidence[0] if f.evidence else ''}]")
        out.append(f"Tests: {self.test_runner.value} [{'; '.join(self.test_runner.evidence[:1])}]" if self.test_runner else "Tests: no test runner detected")
        if self.routes:
            out.append(f"Routes: {self.routes} found")
        if self.auth:
            out.append(f"Authentication patterns: {', '.join(self.auth.value)} [{self.auth.confidence}]")
        elif self.routes:
            out.append("Authentication patterns: none found next to the routes")
        if self.layout:
            out.append(f"Layout: {self.layout.value}")
        if self.declared:
            out.append("Declared context: " + ", ".join(f"{k}={v}" for k, v in self.declared.items()) + " [declared in policy]")
        for key, fact in self.facts.items():
            value = fact["value"] if fact["value"] is not None else "unknown"
            out.append(f"{key} = {value} [{fact['origin']}, confidence {fact['confidence']}]")
        return out


# ------------------------------------------------------------------ file listing

def _list_files(repo_root: str) -> list[str]:
    try:
        r = subprocess.run(["git", "-C", repo_root, "ls-files", "-co", "--exclude-standard", "-z"],
                           capture_output=True, check=False, timeout=30)
        if r.returncode == 0 and r.stdout:
            files = [p.decode("utf-8", "surrogateescape") for p in r.stdout.split(b"\0") if p]
            return files[:MAX_FILES]
    except (OSError, subprocess.TimeoutExpired):
        pass
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
        for name in filenames:
            out.append(os.path.relpath(os.path.join(dirpath, name), repo_root))
            if len(out) >= MAX_FILES:
                return out
    return out


def _read(repo_root: str, rel: str, limit: int = AUTH_SCAN_MAX_BYTES) -> str | None:
    """Bounded, special-file-safe read; a too-large or unreadable file is simply not evidence."""
    from codefence import safeio

    text, _problem = safeio.read_text(os.path.join(repo_root, rel), max_bytes=limit)
    return text


# ------------------------------------------------------------------ dependency manifests

def _norm(name: str) -> str:
    return re.split(r"[\[<>=!~;@ ]", name.strip().lower().replace("_", "-"), maxsplit=1)[0]


def _deps_from_requirements(text: str) -> set[str]:
    deps = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line and not line.startswith(("-", "git+", "http")):
            deps.add(_norm(line))
    deps.discard("")
    return deps


def _deps_from_pyproject(text: str) -> set[str]:
    deps: set[str] = set()
    try:
        # `tomllib` is stdlib from 3.11; on 3.10 the declared `tomli` dependency is the same parser.
        try:
            import tomllib as _toml
        except ModuleNotFoundError:
            import tomli as _toml  # type: ignore[no-redef]

        data = _toml.loads(text)
        proj = data.get("project", {}) if isinstance(data, dict) else {}
        for item in proj.get("dependencies", []) or []:
            deps.add(_norm(str(item)))
        for group in (proj.get("optional-dependencies", {}) or {}).values():
            for item in group or []:
                deps.add(_norm(str(item)))
        poetry = ((data.get("tool", {}) or {}).get("poetry", {}) or {})
        for section in ("dependencies", "dev-dependencies"):
            deps.update(_norm(k) for k in (poetry.get(section, {}) or {}) if k.lower() != "python")
    except ImportError:                       # no TOML parser at all (should not happen: tomli is a declared dependency on 3.10)
        for m in re.finditer(r'"([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~][^"]*)?"', text):
            deps.add(_norm(m.group(1)))
    except Exception:  # noqa: BLE001 - a malformed manifest is simply not evidence
        pass
    deps.discard("")
    return deps


def _deps_from_setup_cfg(text: str) -> set[str]:
    m = re.search(r"install_requires\s*=\s*((?:\n[ \t]+.+)+)", text)
    return {_norm(l) for l in (m.group(1).splitlines() if m else []) if l.strip()} - {""}


def _deps_from_pipfile(text: str) -> set[str]:
    deps, in_pkgs = set(), False
    for line in text.splitlines():
        if line.startswith("["):
            in_pkgs = line.strip() in ("[packages]", "[dev-packages]")
        elif in_pkgs and "=" in line:
            deps.add(_norm(line.split("=", 1)[0]))
    return deps - {""}


# ------------------------------------------------------------------ the profiler

def build_profile(repo_root: str, cfg: Any | None = None) -> ProjectProfile:
    prof = ProjectProfile()
    files = _list_files(repo_root)
    prof.files_scanned = len(files)

    # languages
    langs = Counter(_LANG_BY_EXT[e] for f in files if (e := os.path.splitext(f)[1].lower()) in _LANG_BY_EXT)
    prof.languages = dict(langs.most_common())
    if langs:
        top, n = langs.most_common(1)[0]
        prof.primary_language = Detection(top, "high" if n >= 0.6 * sum(langs.values()) else "medium", [f"{n} of {sum(langs.values())} source files"])
        if top != "Python":
            prof.notes.append(f"The primary language is {top}. CodeFence's deep analysis (architecture graph, complexity, "
                              f"layering, duplication) is Python-only; for other languages the secret, path, command and "
                              f"network controls and the audit log still apply.")
    else:
        prof.assumptions.append("No source files were found; nothing language-specific was inferred.")

    # manifests and dependencies
    deps: dict[str, str] = {}
    base = lambda p: os.path.basename(p).lower()  # noqa: E731
    for rel in files:
        b = base(rel)
        depth = rel.count("/")
        if depth > 1:
            continue
        parser = None
        if re.fullmatch(r"requirements[\w.\-]*\.txt|constraints\.txt", b):
            parser = _deps_from_requirements
        elif b == "pyproject.toml":
            parser = _deps_from_pyproject
        elif b == "setup.cfg":
            parser = _deps_from_setup_cfg
        elif b == "pipfile":
            parser = _deps_from_pipfile
        if parser is None:
            continue
        prof.manifests.append(rel)
        text = _read(repo_root, rel)
        if text:
            for d in parser(text):
                deps.setdefault(d, rel)

    for table, label in ((_WEB, "web"), (_CLI, "cli"), (_DB, "db"), (_OTHER, "other")):
        for key, nice in table.items():
            if key in deps:
                prof.frameworks.append(Detection(nice, "high", [f"{key} in {deps[key]}"]))
    web = [f for f in prof.frameworks if f.value in _WEB.values()]
    cli = [f for f in prof.frameworks if f.value in _CLI.values()]

    # test runner
    has_tests_dir = any(f.startswith(("tests/", "test/")) or "/tests/" in f or os.path.basename(f).startswith("test_") for f in files)
    if "pytest" in deps or any(base(f) in ("pytest.ini", "conftest.py") for f in files):
        ev = [f"pytest in {deps['pytest']}"] if "pytest" in deps else ["pytest.ini / conftest.py present"]
        prof.test_runner = Detection("pytest", "high", ev)
    elif has_tests_dir:
        prof.test_runner = Detection("pytest (assumed)", "low", ["test files exist but no runner is declared; CodeFence runs pytest with the selected Python"])
        prof.assumptions.append("Test files were found but no test runner is declared: pytest is assumed (it also runs unittest-style tests).")
    else:
        prof.assumptions.append("No tests were found: CodeFence will report 'no tests collected', not a pass.")

    # graph-based facts (routes, layout)
    graph = None
    if prof.primary_language and prof.primary_language.value == "Python" or "Python" in prof.languages:
        try:
            graph = cfg.build_graph(cfg.build_confidentiality_boundary()) if cfg is not None else None
        except Exception:  # noqa: BLE001
            graph = None
    route_files: list[str] = []
    if graph is not None:
        for rel, info in graph.files.items():
            if any(fn.is_route for fn in info.functions):
                route_files.append(rel)
                prof.routes += sum(1 for fn in info.functions if fn.is_route)

    # application type
    if web or prof.routes:
        ev = ([f"{web[0].value} dependency"] if web else []) + ([f"{prof.routes} route handler(s)"] if prof.routes else [])
        prof.app_type = Detection("web application / API", "high" if web and prof.routes else "medium", ev)
    elif cli or any(base(f) == "__main__.py" for f in files):
        prof.app_type = Detection("command-line tool", "medium", [cli[0].value + " dependency" if cli else "__main__.py present"])
    elif prof.primary_language:
        prof.app_type = Detection("library or application (type not determined)", "low", ["no web framework, routes or CLI entry point found"])
    from codefence.applicability import assess_applicability, declared_context, undeclared_fields

    prof.declared = declared_context(cfg.get("project") if cfg is not None else None)
    if prof.declared:
        missing = undeclared_fields(prof.declared)
        prof.assumptions.append(
            "Not declared in the policy's `project:` section: " + (", ".join(missing) if missing else "nothing")
            + ". Undeclared facts are not assumed; declared ones are used only for the relevance report and never loosen a check."
            if missing else
            "All project context fields are declared; they never loosen a check. Reviewed v2 settings can raise severity.")
    else:
        prof.assumptions += [
            "Expected users, traffic, data sensitivity, criticality and deployment target cannot be read from code: "
            "no production-readiness requirement was assumed. Declare them in the policy's `project:` section to get a "
            "relevance report per assessment domain.",
        ]
    prof.applicability = assess_applicability(prof.declared)

    # authentication
    auth_hits: dict[str, list[str]] = {}
    scan_list = route_files[:MAX_AUTH_SCAN_FILES] or [f for f in files if f.endswith(".py")][:MAX_AUTH_SCAN_FILES]
    compiled = {k: re.compile(v) for k, v in _AUTH_PATTERNS.items()}
    for rel in scan_list:
        text = _read(repo_root, rel)
        if not text:
            continue
        for name, rx in compiled.items():
            if rx.search(text):
                auth_hits.setdefault(name, []).append(rel)
    if auth_hits:
        prof.auth = Detection(sorted(auth_hits), "high" if route_files and any(f in route_files for v in auth_hits.values() for f in v) else "medium",
                              [f"{k} in {v[0]}" for k, v in sorted(auth_hits.items())][:3])
    elif prof.routes:
        prof.notes.append("Routes were found with no recognisable authentication pattern next to them; "
                          "`security.require_auth_check` stays ON, so unauthenticated new routes will be flagged (CF009).")

    # layout & layers
    dirs = {os.path.dirname(f) for f in files if f.endswith(".py")}
    tops = sorted({d.split("/")[0] for d in dirs if d and d.split("/")[0] not in ("tests", "test", "docs", "scripts")})
    if any(f.startswith("src/") for f in files if f.endswith(".py")):
        prof.layout = Detection("src layout", "high", ["python files under src/"])
    elif tops:
        prof.layout = Detection("flat layout", "medium", [f"top-level packages: {', '.join(tops[:4])}"])
    found: dict[str, list[str]] = {}
    for d in sorted(dirs):
        if not d:
            continue
        leaf = d.split("/")[-1].lower()
        for layer, names in _LAYER_DIRS.items():
            if leaf in names and not d.startswith(("tests", "test")):
                found.setdefault(layer, []).append(d)
    if len(found) >= 2:
        for layer in ("api", "service", "data"):
            if layer in found:
                prof.suggested_layers.append({
                    "name": layer, "paths": [f"{d}/**" for d in sorted(set(found[layer]))],
                    "may_import": [m for m in _LAYER_MAY_IMPORT[layer] if m in found]})

    # extra protected files (only ones that exist and are not already blocked)
    if cfg is not None:
        boundary = cfg.build_confidentiality_boundary()
        import fnmatch

        for pattern in _EXTRA_SENSITIVE:
            hits = [f for f in files if fnmatch.fnmatchcase(os.path.basename(f), pattern)]
            if hits and any(not boundary.is_blocked(h) for h in hits):
                prof.extra_block_patterns.append(pattern)
    prof.facts = _context_facts(prof, files)
    return prof


def _context_facts(profile: ProjectProfile, paths: list[str]) -> dict[str, dict[str, Any]]:
    """Distinguish observations from owner statements and unknown assumptions."""
    from codefence.applicability import CONTEXT_FIELDS
    facts: dict[str, dict[str, Any]] = {key: {"value": None, "origin": "ASSUMPTION", "confidence": "unknown", "evidence": []}
             for key in (*CONTEXT_FIELDS, "trust", "lifecycle")}

    def observed(key, value, confidence, evidence):
        facts[key] = {"value": value, "origin": "repository", "confidence": confidence, "evidence": evidence}

    detected = profile.app_type
    if detected and detected.confidence != "low":
        kind = "cli" if detected.value == "command-line tool" else "web-app"
        if any(f.value == "FastAPI" for f in profile.frameworks):
            kind = "api"
        observed("type", kind, detected.confidence, detected.evidence)
    elif "index.html" in paths and not profile.routes:
        observed("type", "static-site", "medium", ["index.html without detected backend routes"])
    if profile.auth:
        observed("trust", "authentication patterns", profile.auth.confidence, profile.auth.evidence)
    container = next((p for p in paths if p in ("Dockerfile", "compose.yml", "compose.yaml", "docker-compose.yml")), None)
    if container:
        observed("deployment", "containers", "medium", [container])
    for key, value in profile.declared.items():
        facts[key] = {"value": value, "origin": "declared", "confidence": "high",
                      "evidence": ["project." + key]}
    return facts


# ------------------------------------------------------------------ turning a profile into policy text

def render_header(profile: ProjectProfile) -> str:
    lines = ["# Generated by `cf init`. Review it, then COMMIT it (only a committed policy is trusted).",
             "# What was detected (from repository evidence; nothing here is a guess about your requirements):"]
    lines += [f"#   {l}" for l in profile.summary_lines()] or ["#   (nothing detected)"]
    lines.append("# Every default below is CodeFence's standard unless a line is marked 'detected'.")
    return "\n".join(lines) + "\n\n"


_ANCHOR = '    - "config/production*.yaml"\n'


def apply_profile(policy_text: str, profile: ProjectProfile) -> str:
    """Return the policy text with the header, detected protected-file patterns and a commented layer
    suggestion applied. If the result would not parse to a mapping that still contains the original
    keys, the ORIGINAL text is returned (a broken generated policy is worse than a generic one)."""
    import yaml

    text = policy_text
    if profile.extra_block_patterns and _ANCHOR in text:
        extra = "".join(f'    - "{p}"        # detected: such a file exists in this repository\n' for p in profile.extra_block_patterns)
        text = text.replace(_ANCHOR, _ANCHOR + extra, 1)
    if profile.suggested_layers:
        sugg = ["", "# Detected directory layout suggests these architecture layers (CF014). NOT enabled: layer rules create",
                "# findings, so review them and move them into `architecture.layers` yourself.",
                "# architecture:", "#   layers:"]
        for layer in profile.suggested_layers:
            paths = ", ".join(f'"{p}"' for p in layer["paths"])
            may = ", ".join(layer["may_import"])
            sugg.append(f"#     - {{name: {layer['name']}, paths: [{paths}], may_import: [{may}]}}")
        text = text.rstrip("\n") + "\n" + "\n".join(sugg) + "\n"
    text = render_header(profile) + text
    try:
        before, after = yaml.safe_load(policy_text) or {}, yaml.safe_load(text) or {}
        if not isinstance(after, dict) or not set(before) <= set(after):
            return policy_text
        added = after.get("confidentiality", {}).get("block_patterns", [])
        if not set(before.get("confidentiality", {}).get("block_patterns", [])) <= set(added):
            return policy_text
        # Never loosen: every other value must be identical.
        for k in before:
            if k != "confidentiality" and before[k] != after[k]:
                return policy_text
    except yaml.YAMLError:
        return policy_text
    return text
