"""
Repository Intelligence.

Understands project structure: files, classes, functions, imports,
decorated "routes" (Flask/FastAPI-style), and simple call relationships.
This is intentionally AST-based and Python-first for the MVP (the spec
calls for Tree-sitter + multi-language support later — see
ARCHITECTURE_NOTES.md).

Everything here is read-only, static analysis. No execution of repo code.
"""

from __future__ import annotations

import ast
import fnmatch
import os
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Sequence

    from codefence.confidentiality import ConfidentialityBoundary

DEFAULT_IGNORE_DIRS = {
    ".git", ".codefence", "__pycache__", "node_modules", ".venv", "venv",
    ".mypy_cache", ".pytest_cache", "dist", "build", ".tox",
}

# Decorator name fragments that indicate an HTTP route in common Python
# web frameworks (Flask, FastAPI, Django REST, aiohttp, bottle, tornado-ish).
# The LAST dotted segment of a decorator that marks a web route handler. Matched as a whole segment, never as a
# substring: `"put"` in `echo_input` or `"get"` in `_get_cache` made unrelated decorators look like routes.
ROUTE_DECORATOR_NAMES = frozenset({
    "route", "api_route", "add_url_rule", "websocket", "websocket_route", "api_view", "action", "endpoint",
})
ROUTE_HTTP_VERBS = frozenset({"get", "post", "put", "delete", "patch", "head", "options"})
ROUTE_DECORATOR_HINTS = tuple(sorted(ROUTE_DECORATOR_NAMES | ROUTE_HTTP_VERBS))     # kept for importers

# Fragments that hint a route/function might be doing something destructive
# or privileged, used later by the security engine for auth-check flags.
SENSITIVE_NAME_HINTS = (
    "delete", "remove", "drop", "admin", "grant", "revoke", "elevate",
    "impersonate", "sudo", "shutdown",
)


@dataclass
class FunctionInfo:
    name: str
    qualname: str
    file: str
    lineno: int
    is_route: bool = False
    # First and last line of the definition INCLUDING its decorators: lets an analyser ask "did this change
    # touch this function?" instead of blaming a change for code it never edited.
    start_lineno: int = 0
    end_lineno: int = 0
    route_decorators: list[str] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)
    decorators: list[str] = field(default_factory=list)
    docstring: str | None = None
    # Identifiers (never string-literal contents) at which the parser saw an
    # authorization check: auth-named decorators, FastAPI Depends()/Security(),
    # in-body permission calls / role conditions / PermissionError / 401-403.
    # Computed only for functions whose name matches SENSITIVE_NAME_HINTS.
    auth_signals: list[str] = field(default_factory=list)
    # Structural fingerprint of the body (see `_function_shape`) and its node count: lets duplicate detection
    # see a copy whose name was changed. Empty/0 when absent (e.g. an entry cached by an older parser).
    shape: str = ""
    body_nodes: int = 0

    def looks_sensitive(self) -> bool:
        lname = self.name.lower()
        if not any(hint in lname for hint in SENSITIVE_NAME_HINTS):
            return False
        # `require_admin`, `is_admin`, `get_current_admin`... mention "admin" because
        # they ARE the authorization check; they are not operations that need one.
        # A destructive verb in the name (`require_admin_and_delete_everything`)
        # always wins.
        ordered = _name_token_list(self.name)
        tokens = set(ordered)
        # A leading predicate word (`can_delete_user`, `is_admin`, `check_...`) makes
        # it a checker whatever follows; otherwise a destructive verb wins.
        if ordered and ordered[0] in _PREDICATE_FIRST_TOKENS:
            return False
        if not (tokens & _DESTRUCTIVE_TOKENS) and (
            tokens & _ENFORCER_TOKENS or {"get", "current"} <= tokens
        ):
            return False
        return True

    def has_auth_decorator(self) -> bool:
        auth_hints = ("auth", "login_required", "permission", "authorize", "require_role")
        # Strip string literals first: a route PATH such as '/oauth/revoke' or
        # '/author/list' contains "auth" but is not an authorization check.
        return any(
            any(h in _STRING_LITERAL_RE.sub("", d).lower() for h in auth_hints) for d in self.decorators
        )

    def has_auth_check(self) -> bool:
        """Any recognizable authorization check: a decorator, a FastAPI
        dependency, or an in-body permission check."""
        return self.has_auth_decorator() or bool(self.auth_signals)


@dataclass
class ClassInfo:
    name: str
    qualname: str
    file: str
    lineno: int
    bases: list[str] = field(default_factory=list)
    methods: list[str] = field(default_factory=list)


@dataclass
class FileInfo:
    path: str  # relative to repo root
    imports: list[str] = field(default_factory=list)
    # The subset of `imports` that only run lazily: inside a function body or under
    # `if TYPE_CHECKING:`. These are the standard way to BREAK an import cycle, so cycle
    # detection ignores them (layering still counts them: the dependency is real).
    lazy_imports: list[str] = field(default_factory=list)
    # Names imported ONLY under `if TYPE_CHECKING:` (never at runtime anywhere in the file). Unlike a function-local
    # import, which is a real runtime dependency, these cost nothing at runtime: CF006 does not count them as new deps.
    type_only_imports: list[str] = field(default_factory=list)
    classes: list[ClassInfo] = field(default_factory=list)
    functions: list[FunctionInfo] = field(default_factory=list)
    parse_error: str | None = None


@dataclass
class CacheStats:
    """What the incremental graph cache did on one build (for measurement
    and tests; not part of the graph's identity)."""
    enabled: bool = False
    hits: int = 0       # files reused from cache (not re-parsed)
    misses: int = 0     # files parsed (new or content changed)
    pruned: int = 0     # cache entries dropped (file deleted/ignored/now blocked)
    note: str | None = None  # e.g. "cache unreadable; rebuilt from scratch"


@dataclass
class ArchitectureGraph:
    repo_root: str
    files: dict[str, FileInfo] = field(default_factory=dict)
    # compare=False/repr=False: a cached build and a cold build of the same
    # repo must compare EQUAL -- the cache is an optimisation, never a
    # behavioural difference.
    cache_stats: CacheStats | None = field(default=None, compare=False, repr=False)
    # Set when the name-similarity search hit MAX_SIMILARITY_COMPARISONS: some near-duplicates may
    # not have been looked for (exact duplicates always are). The pipeline reports it (CF013).
    similarity_truncated: bool = field(default=False, compare=False, repr=False)

    # ---- convenience indexes, built lazily ----
    def all_classes(self) -> list[ClassInfo]:
        return [c for f in self.files.values() for c in f.classes]

    def all_functions(self) -> list[FunctionInfo]:
        return [fn for f in self.files.values() for fn in f.functions]

    def all_routes(self) -> list[FunctionInfo]:
        return [fn for fn in self.all_functions() if fn.is_route]

    def find_classes_by_name_similarity(self, name: str, threshold: float = 0.75) -> list[ClassInfo]:
        """Find existing classes whose name matches or closely resembles `name`.

        Used by the Minimal Change Engine to catch "the agent invented a new
        AuthService when one already exists" style duplication. Uses exact
        match (after normalization) or a high string-similarity ratio, NOT
        naive substring containment — otherwise short names like "Auth"
        would false-positive-match everything containing that substring.
        """
        return self._name_matches("class", name, threshold)

    def find_functions_by_name_similarity(self, name: str, threshold: float = 0.85) -> list[FunctionInfo]:
        """Same idea as find_classes_by_name_similarity but for functions.

        Functions get a stricter (higher) threshold than classes: short,
        common verb-like function names (get, run, handle_x) collide far
        more often than class names do, so we require closer resemblance
        before calling it a likely duplicate.
        """
        return self._name_matches("function", name, threshold)

    def _name_matches(self, kind: str, name: str, threshold: float) -> list:
        """Every symbol whose normalised name equals `name`'s or has similarity >= threshold, in
        the original order.

        Computes EXACTLY what the naive loop (difflib against every symbol) computes, but skips
        candidates that provably cannot match: difflib's `real_quick_ratio` / `quick_ratio` are
        upper bounds of `ratio`, so a candidate below the threshold on either is below it on
        `ratio`; a length window follows from the first bound; identical normalised names are
        compared once. The naive search was O(new x existing) and made a large change to a large
        repo effectively hang."""
        import bisect
        import difflib
        import math

        items: "Sequence[FunctionInfo | ClassInfo]" = self.all_functions() if kind == "function" else self.all_classes()
        signature = (kind, len(self.files), len(items))
        indexes = self.__dict__.setdefault("_name_indexes", {})
        index = indexes.get(kind)
        if index is None or index["signature"] != signature:
            positions: dict[str, list[int]] = {}
            for i, item in enumerate(items):
                positions.setdefault(_normalize_name(item.name), []).append(i)
            by_len: dict[int, list[tuple[str, int]]] = {}
            for norm in positions:
                by_len.setdefault(len(norm), []).append((norm, _character_mask(norm)))
            index = {"signature": signature, "items": items, "positions": positions, "by_len": by_len,
                     "lengths": sorted(by_len), "results": {}}
            indexes[kind] = index

        target = _normalize_name(name)
        cached = index["results"].get((target, threshold))
        if cached is not None:
            return [index["items"][i] for i in cached]

        matched: set[str] = set()
        if target in index["positions"]:
            matched.add(target)                                   # exact: never needs a similarity search
        complete = True
        if threshold <= 1.0:
            length = len(target)
            target_mask = _character_mask(target)
            if threshold > 0:
                low = max(0, math.floor(length * threshold / (2 - threshold)) - 1)
                high = math.ceil(length * (2 - threshold) / threshold) + 1
            else:
                low, high = 0, max(index["lengths"], default=0)
            matcher = difflib.SequenceMatcher(a="", b=target)
            lengths = index["lengths"]
            used = self.__dict__.get("_similarity_used", 0)
            pos = bisect.bisect_left(lengths, low)
            while pos < len(lengths) and lengths[pos] <= high and complete:
                total = length + lengths[pos]
                for norm, mask in index["by_len"][lengths[pos]]:
                    if norm == target:
                        continue
                    if used >= MAX_SIMILARITY_COMPARISONS:
                        complete = False
                        self.similarity_truncated = True
                        break
                    used += 1
                    # Consume the same comparison budget, even for eliminated candidates.
                    if total and (total - (mask ^ target_mask).bit_count()) / total < threshold:
                        continue
                    matcher.set_seq1(norm)
                    if (matcher.real_quick_ratio() >= threshold and matcher.quick_ratio() >= threshold
                            and matcher.ratio() >= threshold):
                        matched.add(norm)
                pos += 1
            self.__dict__["_similarity_used"] = used
        positions_list = sorted(i for norm in matched for i in index["positions"][norm])
        if complete:
            index["results"][(target, threshold)] = positions_list
        return [index["items"][i] for i in positions_list]

    def _declared(self, dependency_files: list[str]) -> set[str]:
        from codefence.dependencies import declared_distributions

        cache = self.__dict__.setdefault("_declared_cache", {})
        key = tuple(dependency_files)
        if key not in cache:
            cache[key] = declared_distributions(self.repo_root, list(dependency_files))
        return cache[key]

    def has_dependency_declared(self, package: str, dependency_files: list[str]) -> bool:
        """Is this IMPORT name (or distribution name) provided by something the
        repo's manifests declare? Parsed, not substring-matched: `flask` is not
        declared by `flask-cors`, and a comment mentioning `requests` declares
        nothing."""
        from codefence.dependencies import module_is_declared, normalize_dist_name

        declared = self._declared(dependency_files)
        return module_is_declared(package, declared) or normalize_dist_name(package) in declared

    def declares_distribution(self, name: str, dependency_files: list[str]) -> bool:
        """Is this exact DISTRIBUTION (what you `pip install`) declared? Stricter
        than has_dependency_declared: `yaml` is not `pyyaml`."""
        from codefence.dependencies import normalize_dist_name

        return normalize_dist_name(name) in self._declared(dependency_files)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "num_files": len(self.files),
            "num_classes": len(self.all_classes()),
            "num_functions": len(self.all_functions()),
            "num_routes": len(self.all_routes()),
            "classes": [c.name for c in self.all_classes()],
            "routes": [fn.qualname for fn in self.all_routes()],
        }


# Hard cap on difflib comparisons per graph. Reaching it is REPORTED (CF013), never silent.
MAX_SIMILARITY_COMPARISONS = 2_000_000


def local_top_level_modules(graph: "ArchitectureGraph") -> set[str]:
    """Names this repository itself provides as importable top-level modules/packages
    (`pkg/x.py` -> `pkg`, `tool.py` -> `tool`, and `src/pkg/x.py` -> `pkg`). An import of
    one of these is the project importing itself, never a third-party dependency."""
    names: set[str] = set()
    for rel in graph.files:
        parts = rel.replace(os.sep, "/").split("/")
        if parts[0] == "src" and len(parts) > 1:
            parts = parts[1:]
        head = parts[0]
        names.add(head[:-3] if head.endswith(".py") and len(parts) == 1 else head)
    names.discard("__init__")
    return names


def _character_mask(name: str) -> int:
    """One bit for each of the first four occurrences of each ASCII character.

    The bit difference counts a lower bound on unmatched characters. Ignoring
    non-ASCII characters and higher counts can only decrease that bound.
    """
    mask = 0
    for ch in name:
        if ch.isascii():
            shift = ord(ch) * 4
            bits = (mask >> shift) & 15
            mask |= min(15, 2 * bits + 1) << shift
    return mask


def _normalize_name(name: str) -> str:
    return name.replace("_", "").lower()


def _similarity(a: str, b: str) -> float:
    import difflib
    return difflib.SequenceMatcher(a=a, b=b).ratio()


def _symlink_safe(real_root: str, full_path: str, boundary: "ConfidentialityBoundary | None") -> bool:
    """False if `full_path`, once symlinks are resolved, escapes the repo OR
    lands on a file the boundary blocks.

    Name-based filtering alone is not enough, in two ways: a symlink named
    `app/helper.py` can point OUTSIDE the repo (its symbols would be parsed
    into the graph and sent to the reviewer), or at an in-repo blocked file
    like `secrets/vault.py` (an alias with an innocuous name). We therefore
    judge the RESOLVED location, always -- even with no boundary supplied.
    """
    try:
        real = os.path.realpath(full_path)
    except OSError:
        return False
    if not (real == real_root or real.startswith(real_root + os.sep)):
        return False
    if boundary is not None:
        resolved_rel = os.path.relpath(real, real_root).replace(os.sep, "/")
        if boundary.is_blocked(resolved_rel):
            return False
    return True


def _is_ignored(rel_path: str, ignore_dirs: set[str]) -> bool:
    parts = rel_path.split(os.sep)
    return any(part in ignore_dirs for part in parts)


_STRING_LITERAL_RE = re.compile(r"""(['"])(?:\\.|(?!\1).)*\1""")

_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

# Whole-word tokens (split on _ . and camelCase) that mean "this is an
# authorization/authentication concept". Token-based, not substring, so
# `controller` is not `role` and `generate_token` is not authorization.
_AUTH_TOKENS = frozenset({
    "auth", "authn", "authz", "authorize", "authorise", "authorized", "authenticate", "authenticated",
    "authentication", "authorization", "permission", "permissions", "perm", "perms", "admin",
    "administrator", "role", "roles", "login", "jwt", "scope", "scopes", "acl", "rbac", "superuser",
    "principal", "oauth", "bearer",
})
# Additionally accepted as the NAME OF A DECORATOR (`@token_required`)...
_DECORATOR_EXTRA_TOKENS = frozenset({"token", "apikey", "protected", "secured", "guard"})
# ...and inside FastAPI's Depends()/Security() (`Depends(get_current_user)`).
_DEPENDS_EXTRA_TOKENS = frozenset({"user", "current", "token", "identity", "apikey"})
_DENY_EXCEPTION_TOKENS = frozenset({"permission", "forbidden", "unauthorized", "unauthenticated"})


_DESTRUCTIVE_TOKENS = frozenset({"delete", "remove", "drop", "grant", "revoke", "elevate", "impersonate", "sudo", "shutdown"})
_PREDICATE_FIRST_TOKENS = frozenset({
    "can", "is", "has", "check", "verify", "validate", "authorize", "authorise", "may", "should",
})
_ENFORCER_TOKENS = frozenset({
    "require", "requires", "required", "check", "verify", "is", "has", "can", "authorize", "authorise",
    "validate", "ensure", "assert", "guard",
})


def is_test_path(path: str) -> bool:
    """Is this file test code? Test functions (`test_delete_user`) are named
    after the thing they exercise and are not endpoints that need auth."""
    parts = path.replace("\\", "/").split("/")
    base = parts[-1]
    return (
        any(part in ("tests", "test") for part in parts[:-1])
        or base.startswith("test_") or base.endswith("_test.py") or base == "conftest.py"
    )


def _name_has_sensitive_hint(name: str) -> bool:
    lname = name.lower()
    return any(hint in lname for hint in SENSITIVE_NAME_HINTS)


def _name_token_list(name: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", _CAMEL_RE.sub("_", name).lower()) if t]


def _name_tokens(name: str) -> set[str]:
    return set(_name_token_list(name))


def _final_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _identifiers(node: ast.AST) -> list[str]:
    """Every Name / attribute identifier under `node`. String constants are
    deliberately excluded: 'admin' in a log message or a route path is not an
    authorization check."""
    out: list[str] = []
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            out.append(n.id)
        elif isinstance(n, ast.Attribute):
            out.append(n.attr)
    return out


def _is_auth_status(node: ast.AST) -> bool:
    return any(isinstance(n, ast.Constant) and n.value in (401, 403) and not isinstance(n.value, bool)
               for n in ast.walk(node))


def _depends_signals(node: ast.AST) -> list[str]:
    signals: list[str] = []
    for n in ast.walk(node):
        if not (isinstance(n, ast.Call) and _final_name(n) in ("Depends", "Security")):
            continue
        if _final_name(n) == "Security":
            signals.append("Security(...)")           # FastAPI's security-scheme wrapper is itself the check
            continue
        if n.args:
            for ident in _identifiers(n.args[0]):
                if _name_tokens(ident) & (_AUTH_TOKENS | _DEPENDS_EXTRA_TOKENS):
                    signals.append(f"Depends({ident})")
                    break
    return signals


def _auth_signals(func: ast.AST) -> list[str]:
    """Where this function performs a recognizable authorization check.
    Heuristic by design (see ARCHITECTURE_NOTES): it recognizes the common
    shapes -- it cannot prove a check is correct or sufficient."""
    signals: list[str] = []

    for dec in getattr(func, "decorator_list", []):
        name = _final_name(dec)
        if name and _name_tokens(name) & (_AUTH_TOKENS | _DECORATOR_EXTRA_TOKENS):
            signals.append(f"@{name}")
        signals += _depends_signals(dec)

    args = getattr(func, "args", None)
    if args is not None:
        for a in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]:
            if a is not None and a.annotation is not None:
                signals += _depends_signals(a.annotation)
        for d in [*args.defaults, *args.kw_defaults]:
            if d is not None:
                signals += _depends_signals(d)

    for stmt in getattr(func, "body", []):
        for n in ast.walk(stmt):
            if isinstance(n, ast.Call):
                name = _final_name(n)
                if name and _name_tokens(name) & _AUTH_TOKENS:
                    signals.append(f"call:{name}")
                if name == "abort" and any(_is_auth_status(a) for a in n.args):
                    signals.append("abort(401/403)")
            elif isinstance(n, (ast.If, ast.Assert, ast.IfExp)):
                for ident in _identifiers(n.test):
                    if _name_tokens(ident) & _AUTH_TOKENS:
                        signals.append(f"check:{ident}")
                        break
            elif isinstance(n, ast.Raise) and n.exc is not None:
                name = _final_name(n.exc)
                if (name and _name_tokens(name) & _DENY_EXCEPTION_TOKENS) or _is_auth_status(n.exc):
                    signals.append(f"raise:{name or '401/403'}")
    return sorted(set(signals))


def _decorator_to_str(node: ast.expr) -> str:
    try:
        return ast.unparse(node)
    except Exception:
        return getattr(node, "id", "") or ""


def _looks_like_route_decorator(dec_str: str) -> bool:
    """`@app.route(...)`, `@router.post(...)`, `@bp.get`, `@api_view([...])`, `@route`: yes. A decorator that merely
    CONTAINS those letters (`@_pause_echo(echo_input)`, `@cache.get_or_set`): no. An HTTP verb only counts as a
    method of something (`obj.get`), so a bare `@get` helper is not mistaken for a route."""
    head = dec_str.split("(", 1)[0].strip().lower()
    parts = [p for p in head.split(".") if p]
    if not parts:
        return False
    last = parts[-1]
    return last in ROUTE_DECORATOR_NAMES or (last in ROUTE_HTTP_VERBS and len(parts) >= 2)


def _shape_tokens(node: ast.AST, out: list[str], callee: bool = False) -> None:
    """Pre-order walk emitting one label per AST node. Local/argument names are erased so a renamed copy
    matches; callee names, attribute names and literal values are kept so "same skeleton, different job"
    does not."""
    if isinstance(node, ast.Name):
        out.append(f"call:{node.id}" if callee else "Name")
        return
    if isinstance(node, ast.arg):
        out.append("arg")
        return
    if isinstance(node, ast.Attribute):
        out.append(f"attr:{node.attr}")
    elif isinstance(node, ast.Constant):
        out.append(f"const:{type(node.value).__name__}:{node.value!r}"[:80])
        return
    else:
        out.append(type(node).__name__)
    for fname, value in ast.iter_fields(node):
        kids = value if isinstance(value, list) else [value]
        for kid in kids:
            if isinstance(kid, ast.AST):
                _shape_tokens(kid, out, callee=(fname == "func" and isinstance(node, ast.Call)))


def _function_shape(fn: ast.AST) -> tuple[str, int]:
    """(shape, node_count) of a function body, docstring excluded, one CJK character per node."""
    import zlib

    body = list(getattr(fn, "body", []))
    first = body[0] if body else None
    if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
        body = body[1:]
    labels: list[str] = []
    try:
        for stmt in body:
            _shape_tokens(stmt, labels)
    except RecursionError:  # pathological nesting: no shape, never a crash
        return "", 0
    shape = "".join(chr(0x4E00 + zlib.crc32(lb.encode()) % 20000) for lb in labels)
    return shape, len(labels)


def _parse_file(repo_root: str, rel_path: str) -> FileInfo:
    from codefence import safeio

    # safeio: never block on a FIFO, never follow a link to /dev/zero, never load a
    # file past the size cap. The reason is recorded as parse_error.
    source, problem = safeio.read_text(os.path.join(repo_root, rel_path))
    if source is None:
        return FileInfo(path=rel_path, parse_error=problem)
    return _parse_source(rel_path, source)


def _import_names(node: ast.AST) -> list[str]:
    """Dotted names one import statement brings in. Relative imports keep their leading dots
    (`.helpers.f`, `..pkg`) so they can be told apart from absolute ones: they are always
    project-local."""
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if isinstance(node, ast.ImportFrom):
        mod = node.module or ""
        base = "." * node.level + mod
        return [
            f"{base}.{alias.name}" if mod else f"{base}{alias.name}" if node.level else alias.name
            for alias in node.names
        ]
    return []


def _is_type_checking_test(test: ast.expr) -> bool:
    name = test.attr if isinstance(test, ast.Attribute) else test.id if isinstance(test, ast.Name) else None
    return name == "TYPE_CHECKING"


def _type_only_import_names(tree: ast.AST) -> list[str]:
    """Imported names that appear only under `if TYPE_CHECKING:` (a name also imported at runtime is not type-only)."""
    in_tc: list[str] = []
    runtime: set[str] = set()

    def walk(node: ast.AST, tc: bool) -> None:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            if tc:
                in_tc.extend(_import_names(node))
            else:
                runtime.update(_import_names(node))
            return
        if isinstance(node, ast.If) and _is_type_checking_test(node.test):
            for stmt in node.body:
                walk(stmt, True)
            for stmt in node.orelse:
                walk(stmt, tc)
            return
        for child in ast.iter_child_nodes(node):
            walk(child, tc)

    walk(tree, False)
    return sorted({n for n in in_tc if n not in runtime})


def _lazy_import_names(tree: ast.AST) -> list[str]:
    out: list[str] = []

    def walk(node: ast.AST, lazy: bool) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.Import, ast.ImportFrom)):
                if lazy:
                    out.extend(_import_names(child))
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                walk(child, True)
            elif isinstance(child, ast.If) and _is_type_checking_test(child.test):
                for stmt in child.body:
                    walk_stmt(stmt)
                for stmt in child.orelse:
                    walk(stmt, lazy)
            else:
                walk(child, lazy)

    def walk_stmt(stmt: ast.AST) -> None:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            out.extend(_import_names(stmt))
        else:
            walk(stmt, True)

    walk(tree, False)
    return out


def _parse_source(rel_path: str, source: str) -> FileInfo:
    """Parse already-read Python source into a FileInfo. Split out from
    _parse_file so the graph cache can hash the bytes it reads and, on a
    miss, parse that same text without reading the file a second time."""
    info = FileInfo(path=rel_path)
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        info.parse_error = f"SyntaxError: {exc}"
        return info
    except Exception as exc:  # pragma: no cover - defensive
        info.parse_error = str(exc)
        return info

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            info.imports.extend(_import_names(node))
    info.lazy_imports.extend(_lazy_import_names(tree))
    info.type_only_imports = _type_only_import_names(tree)

    # Top-level and nested classes/functions with qualified names.
    def visit(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                qualname = f"{prefix}{child.name}"
                bases = [_decorator_to_str(b) for b in child.bases]
                methods = [
                    n.name for n in child.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                ]
                info.classes.append(
                    ClassInfo(
                        name=child.name, qualname=qualname, file=rel_path,
                        lineno=child.lineno, bases=bases, methods=methods,
                    )
                )
                visit(child, prefix=f"{qualname}.")
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qualname = f"{prefix}{child.name}"
                decorators = [_decorator_to_str(d) for d in child.decorator_list]
                is_route = any(_looks_like_route_decorator(d) for d in decorators)
                calls = sorted({
                    _decorator_to_str(n.func)
                    for n in ast.walk(child)
                    if isinstance(n, ast.Call) and isinstance(n.func, (ast.Name, ast.Attribute))
                })
                docstring = ast.get_docstring(child)
                shape, body_nodes = _function_shape(child)
                info.functions.append(
                    FunctionInfo(
                        name=child.name, qualname=qualname, file=rel_path,
                        lineno=child.lineno, is_route=is_route,
                        start_lineno=min([child.lineno, *[d.lineno for d in child.decorator_list]]),
                        end_lineno=getattr(child, "end_lineno", None) or child.lineno,
                        route_decorators=[d for d in decorators if _looks_like_route_decorator(d)],
                        calls=calls, decorators=decorators, docstring=docstring,
                        # Only sensitive-named functions are ever asked "is this protected?"
                        # (CF009), so only they pay for the extra AST walk.
                        auth_signals=_auth_signals(child) if _name_has_sensitive_hint(child.name) else [],
                        shape=shape, body_nodes=body_nodes,
                    )
                )
                visit(child, prefix=f"{qualname}.")
            else:
                visit(child, prefix=prefix)

    visit(tree, prefix="")
    return info


def build_architecture_graph(
    repo_root: str,
    ignore_dirs: set[str] | None = None,
    extra_ignore_patterns: list[str] | None = None,
    confidentiality_boundary: "ConfidentialityBoundary | None" = None,
    cache_path: str | None = None,
) -> ArchitectureGraph:
    """Walk the repo and build a static architecture graph from Python sources.

    `confidentiality_boundary`, when given (any object with an
    `is_blocked(rel_path) -> bool` method -- i.e. a ConfidentialityBoundary),
    causes any file the boundary blocks to be skipped entirely: never
    opened, never parsed, never present in the resulting graph at all.

    This matters far beyond just "don't show file content": this graph
    backs the Change Planner (`cf plan`), the Minimal Change Engine's
    duplication detection, and -- most seriously -- the LLM Reviewer's
    `architecture_summary`, which gets transmitted to an external API.
    Confirmed live: a file matching a `secrets/**` block pattern was
    parsed anyway, and its class name leaked straight into
    `to_summary_dict()` with zero confidentiality awareness -- meaning a
    secret file's symbol names would have been sent to Anthropic's API,
    surfaced in a `cf ci` PR comment, or shown in `cf plan`'s output,
    regardless of the fact that the file's *content* was correctly
    blocked everywhere else. Symbol *names* are still repository content,
    same as file content -- the Confidentiality Boundary has to cover
    both, not just raw bytes.

    `cache_path`, when given, enables the incremental per-file cache
    (see graph_cache.py): files whose content hash is unchanged since the
    last build reuse their stored parse result instead of being re-parsed.
    The walk and the confidentiality filtering below run EVERY time,
    before the cache is ever consulted -- a blocked file is never read,
    hashed, looked up in, or written to the cache. The result is identical
    to a cold build (the cache is purely an optimisation).
    """
    ignore_dirs = ignore_dirs or DEFAULT_IGNORE_DIRS
    extra_ignore_patterns = extra_ignore_patterns or []
    graph = ArchitectureGraph(repo_root=os.path.abspath(repo_root))
    real_root = os.path.realpath(graph.repo_root)

    cache = None
    if cache_path:
        from codefence.graph_cache import GraphCache

        cache = GraphCache.open(cache_path)
        graph.cache_stats = cache.stats

    for dirpath, dirnames, filenames in os.walk(graph.repo_root):
        dirnames[:] = [d for d in dirnames if d not in ignore_dirs]
        for filename in filenames:
            if not filename.endswith(".py"):
                continue
            full_path = os.path.join(dirpath, filename)
            rel_path = os.path.relpath(full_path, graph.repo_root)
            if _is_ignored(rel_path, ignore_dirs):
                continue
            # Git always reports '/' separators. A mismatched graph key makes
            # a changed definition look like a duplicate of itself on Windows.
            rel_path = rel_path.replace(os.sep, "/")
            if any(fnmatch.fnmatch(rel_path, pat) for pat in extra_ignore_patterns):
                continue
            if confidentiality_boundary is not None and confidentiality_boundary.is_blocked(rel_path):
                continue  # never parse a SECRET-classified file into the graph at all
            if not _symlink_safe(real_root, full_path, confidentiality_boundary):
                continue  # symlink that escapes the repo or aliases a blocked file
            if cache is not None:
                graph.files[rel_path] = cache.get_or_parse(graph.repo_root, rel_path)
            else:
                graph.files[rel_path] = _parse_file(graph.repo_root, rel_path)

    if cache is not None:
        cache.finish(set(graph.files))

    return graph
