"""
Python (AST) production-readiness checks. Each check is registered against one rule from rules_readiness.py and
yields `Hit`s; readiness_engine handles parsing, scoping to the added lines, fingerprint identity and fail-safe
reporting. See readiness_engine.py for the design rules: evidence-driven, no line numbers in identities, notes for
anything scale-dependent.

Batches in this module (spec section -> rules):
  5.4  application and API security   CF019-CF025
"""

from __future__ import annotations

import ast
import re
from typing import Iterator

from codefence.readiness_engine import (
    FileCtx, Hit, chain, const_value, is_false, is_true, kw, py_src, register, str_values,
)

# ------------------------------------------------------------------------------------------------ shared helpers

_DEV_NAME = re.compile(r"(?i)(^|[._/\\-])(dev|development|local|test|testing|tests|debug|example|sample|demo)([._/\\-]|$)")
_DEV_CLASS = re.compile(r"(?i)(test|dev|local|debug)")


def _dev_like(ctx: FileCtx, node: ast.AST | None = None) -> bool:
    """Settings that are meant for development or tests: a dev-named file, or a class such as `TestingConfig`.
    Insecure values there are normal and are not reported."""
    if _DEV_NAME.search(ctx.path):
        return True
    if node is not None:
        cls = ctx.enclosing_class(node)
        if cls is not None and _DEV_CLASS.search(cls.name):
            return True
    return False


def iter_settings(ctx: FileCtx) -> Iterator[tuple[str, ast.expr, ast.Assign | ast.AnnAssign | ast.Call]]:
    """(name, value, node) for every settings-style assignment: `NAME = v` (module or class level),
    `app.config["NAME"] = v`, `app.config.update(NAME=v)` / `from_mapping`."""
    assert ctx.tree is not None
    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    yield t.id, node.value, node
                elif isinstance(t, ast.Subscript) and "config" in chain(t.value):
                    key = const_value(t.slice)
                    if isinstance(key, str):
                        yield key, node.value, node
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            yield node.target.id, node.value, node
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr in ("update", "from_mapping") and "config" in chain(node.func.value)):
            for k in node.keywords:
                if k.arg:
                    yield k.arg, k.value, node
            if node.args and isinstance(node.args[0], ast.Dict):
                for key, val in zip(node.args[0].keys, node.args[0].values):
                    if isinstance(key, ast.Constant) and isinstance(key.value, str):
                        yield key.value, val, node


def _callee_last(call: ast.Call) -> str:
    f = call.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return ""


_ROUTE_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}
_ROUTE_DECORATORS = _ROUTE_METHODS | {"route", "api_route", "websocket"}


def route_info(fn: ast.FunctionDef | ast.AsyncFunctionDef, ctx: FileCtx | None = None) -> tuple[str | None, set[str]] | None:
    """(path, HTTP methods) if `fn` is registered as an HTTP route by a decorator (`@app.route`, `@router.post`,
    `@bp.get` ...), else None. With context, include Django views and explicit URLconf registrations."""
    for dec in fn.decorator_list:
        if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)):
            continue
        attr = dec.func.attr
        root = chain(dec.func.value)[:1]
        if attr not in _ROUTE_DECORATORS or (root and root[0] in {"mock", "patch", "pytest", "self"}):
            continue
        path = None
        if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
            path = dec.args[0].value
        else:
            for name in ("rule", "path"):
                v = kw(dec, name)
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    path = v.value
        if attr in _ROUTE_METHODS:
            methods = {attr.upper()}
        else:
            methods = {m.upper() for m in str_values(kw(dec, "methods"))} or {"GET"}
        return path, methods
    if ctx is not None:
        cls = ctx.enclosing_class(fn)
        if cls and fn.name in _ROUTE_METHODS and any(
            ctx.qual(b).startswith(("django.views.", "rest_framework.views.")) for b in cls.bases
        ):
            return _django_paths(ctx).get(cls.name, cls.name), {fn.name.upper()}
        if not cls and fn.name in _django_paths(ctx):
            methods = {m.upper() for d in fn.decorator_list if isinstance(d, ast.Call)
                       and ctx.qual(d.func).endswith("require_http_methods") and d.args for m in str_values(d.args[0])}
            if any(ctx.qual(d).endswith("require_POST") for d in fn.decorator_list):
                methods.add("POST")
            if any(isinstance(n, ast.Attribute) and n.attr == "POST" for n in ast.walk(fn)):
                methods.add("POST")
            return _django_paths(ctx)[fn.name], methods or {"GET"}
    return None


def _django_paths(ctx):
    """Index literal path registrations once per repository, resolving simple imported views."""
    if not hasattr(ctx.facts, "_url_index"):
        index = {}
        for path in ctx.facts.paths():
            if path.split("/")[-1] != "urls.py":
                continue
            source = ctx.facts.read(path)
            if not source:
                continue
            try:
                tree = ast.parse(source)
            except (ValueError, SyntaxError):
                continue
            package = path.split("/")[:-1]
            aliases = {}
            for n in ast.walk(tree):
                if isinstance(n, ast.ImportFrom):
                    prefix = package[:len(package)-n.level+1] if n.level else []
                    for a in n.names:
                        aliases[a.asname or a.name] = ".".join(filter(None, [*prefix, n.module, a.name]))
            for call in ast.walk(tree):
                if not isinstance(call, ast.Call) or len(call.args) < 2:
                    continue
                if _callee_last(call) not in ("path", "re_path", "url"):
                    continue
                target = chain(call.args[1])
                if target[-1:] == ["as_view"]:
                    target.pop()
                route = const_value(call.args[0])
                if target and isinstance(route, str):
                    module = aliases.get(target[0], target[0] if len(target)>1 else ".".join(package+["urls", target[0]]))
                    mod, _, name = ".".join([module, *target[1:]]).rpartition(".")
                    index.setdefault(mod.replace(".", "/") + ".py", {})[name] = route
        ctx.facts._url_index = index
    return ctx.facts._url_index.get(ctx.path, {})


def _functions(ctx: FileCtx) -> Iterator[ast.FunctionDef | ast.AsyncFunctionDef]:
    assert ctx.tree is not None
    for n in ast.walk(ctx.tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield n


# ================================================================================================ 5.4 security

# ---- CF019 permissive-cors --------------------------------------------------------------------------------------

_CORS_HEADER = "access-control-allow-origin"
_WILD_REGEX = {".*", ".+", "^.*$", "^.+$", "(.*)"}


def _reflects_origin(value: ast.AST) -> bool:
    """Does the expression read the request's Origin header (so the response echoes whatever origin asked)?"""
    for n in ast.walk(value):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.lower() == "origin":
            return True
    return False


def _cors_detail(variant: str, credentials: bool) -> str:
    if credentials:
        return (f"CORS accepts any origin AND allows credentials ({variant}): any website can make credentialed "
                f"requests to this application from a visitor's browser and read the responses")
    return f"CORS accepts any origin ({variant}); fine for a public unauthenticated API, risky for anything with user data"


@register("CF019", py_src)
def check_permissive_cors(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    settings = {name: (val, node) for name, val, node in iter_settings(ctx)}
    django_creds = is_true(settings.get("CORS_ALLOW_CREDENTIALS", (None, None))[0])
    for name in ("CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL"):
        if name in settings and is_true(settings[name][0]) and not _dev_like(ctx, settings[name][1]):
            setting_node = settings[name][1]
            yield Hit(setting_node.lineno, f"setting:{name}", _cors_detail(f"{name} = True", django_creds),
                      ctx.end(setting_node), "warning" if django_creds else "note")

    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.Call):
            q = ctx.qual(node.func)
            last = q.rsplit(".", 1)[-1]
            sym = ctx.symbol(node)
            # flask-cors: CORS(app, ...) / @cross_origin()
            if q.startswith("flask_cors.") and last in ("CORS", "cross_origin"):
                origins, resources = kw(node, "origins"), kw(node, "resources")
                wild = origins is None and resources is None          # flask-cors default is "*"
                if origins is not None:
                    wild = "*" in str_values(origins) or any(v in _WILD_REGEX for v in str_values(origins))
                if isinstance(resources, ast.Dict):
                    for val in resources.values:
                        if isinstance(val, ast.Dict):
                            origin_vals = [v for k, v in zip(val.keys, val.values) if const_value(k) == "origins"]
                            if not origin_vals or any("*" in str_values(v) for v in origin_vals):
                                wild = True
                        else:
                            wild = True
                if wild:
                    creds = is_true(kw(node, "supports_credentials"))
                    yield Hit(node.lineno, f"{sym}:flask-cors", _cors_detail(f"flask_cors.{last}", creds),
                              ctx.end(node), "warning" if creds else "note")
            # Starlette / FastAPI CORSMiddleware
            is_mw = last == "CORSMiddleware" or (
                last in ("add_middleware", "Middleware") and node.args and ctx.qual(node.args[0]).endswith("CORSMiddleware"))
            if is_mw:
                allowed_origins = str_values(kw(node, "allow_origins"))
                regex = const_value(kw(node, "allow_origin_regex"))
                if "*" in allowed_origins or (isinstance(regex, str) and regex in _WILD_REGEX):
                    creds = is_true(kw(node, "allow_credentials"))
                    yield Hit(node.lineno, f"{sym}:cors-middleware",
                              _cors_detail("CORSMiddleware allow_origins=['*']", creds), ctx.end(node),
                              "warning" if creds else "note")
            # headers.add / set / add_header("Access-Control-Allow-Origin", value)
            if (isinstance(node.func, ast.Attribute) and node.func.attr in ("add", "set", "add_header", "setdefault", "append")
                    and len(node.args) >= 2 and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str) and node.args[0].value.lower() == _CORS_HEADER):
                yield from _cors_header_hit(ctx, node, node.args[1], sym)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if (isinstance(t, ast.Subscript) and "headers" in chain(t.value)
                        and isinstance(const_value(t.slice), str) and const_value(t.slice).lower() == _CORS_HEADER):
                    yield from _cors_header_hit(ctx, node, node.value, ctx.symbol(node))
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value.lower() == _CORS_HEADER:
                    yield from _cors_header_hit(ctx, node, v, ctx.symbol(node))


def _cors_header_hit(ctx: FileCtx, node: ast.expr | ast.stmt, value: ast.AST, sym: str) -> Iterator[Hit]:
    if isinstance(value, ast.Constant) and value.value == "*":
        yield Hit(node.lineno, f"{sym}:cors-header-star", _cors_detail("Access-Control-Allow-Origin: *", False),
                  ctx.end(node), "note")
    elif not isinstance(value, ast.Constant) and _reflects_origin(value):
        yield Hit(node.lineno, f"{sym}:cors-header-reflected",
                  "the Access-Control-Allow-Origin header echoes the request's Origin back: every origin is allowed, "
                  "including with credentials", ctx.end(node), "warning")


# ---- CF020 csrf-protection-disabled -----------------------------------------------------------------------------

@register("CF020", py_src)
def check_csrf_disabled(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    for node in ast.walk(ctx.tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                q = ctx.qual(dec.func if isinstance(dec, ast.Call) else dec)
                if q.endswith("csrf_exempt") or (q.endswith(".exempt") and "csrf" in q.lower()):
                    yield Hit(dec.lineno, f"{node.name}:csrf-exempt",
                              f"'{node.name}' is exempt from CSRF protection; if it authenticates with a browser cookie "
                              f"a malicious site can submit forged requests as the user (webhooks authenticated by a "
                              f"signature or token are a legitimate exception: accept this with a reason)",
                              dec.lineno)
        elif isinstance(node, ast.Call):
            q = ctx.qual(node.func)
            if q.endswith("csrf_exempt") or (q.endswith(".exempt") and "csrf" in q.lower()):
                target = ctx.qual(node.args[0]) if node.args else "a view"
                yield Hit(node.lineno, f"{ctx.symbol(node)}:csrf-exempt-call:{target}",
                          f"{target or 'a view'} is wrapped in csrf_exempt, switching off CSRF protection for it",
                          ctx.end(node))
    for name, value, node in iter_settings(ctx):
        if name in ("WTF_CSRF_ENABLED", "WTF_CSRF_CHECK_DEFAULT", "CSRF_ENABLED") and is_false(value) \
                and not _dev_like(ctx, node):
            yield Hit(node.lineno, f"setting:{name}", f"{name} is False: CSRF protection is disabled application-wide",
                      ctx.end(node))
        if name in ("MIDDLEWARE", "MIDDLEWARE_CLASSES") and isinstance(value, (ast.List, ast.Tuple)) \
                and not _dev_like(ctx, node):
            entries = [e.value for e in value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            if entries and len(entries) == len(value.elts) and any(e.startswith("django.") for e in entries) \
                    and not any("csrf" in e.lower() for e in entries):
                yield Hit(node.lineno, f"setting:{name}",
                          f"this Django {name} list has no CsrfViewMiddleware, so CSRF protection is off for every view",
                          ctx.end(node))


# ---- CF021 insecure-cookie --------------------------------------------------------------------------------------

_AUTH_COOKIE = re.compile(r"(?i)(sess|token|auth|jwt|sid|login|remember)")
_COOKIE_SETTINGS_FALSE = {
    "SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE", "REMEMBER_COOKIE_SECURE",
    "SESSION_COOKIE_HTTPONLY", "REMEMBER_COOKIE_HTTPONLY",
}


@register("CF021", py_src)
def check_insecure_cookie(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "set_cookie":
            name_node = node.args[0] if node.args else kw(node, "key")
            name = const_value(name_node) if isinstance(name_node, ast.Constant) else None
            splat = any(k.arg is None for k in node.keywords)
            sym = ctx.symbol(node)
            label = name if isinstance(name, str) else "a cookie"
            for flag in ("secure", "httponly"):
                v = kw(node, flag)
                if is_false(v):
                    yield Hit(node.lineno, f"{sym}:cookie:{label}:{flag}-false",
                              f"cookie {label!r} is set with {flag}=False", ctx.end(node), "warning")
                elif v is None and not splat and isinstance(name, str) and _AUTH_COOKIE.search(name):
                    yield Hit(node.lineno, f"{sym}:cookie:{label}:{flag}-missing",
                              f"session/authentication cookie {label!r} is set without {flag}=True "
                              f"(frameworks default to off)", ctx.end(node), "note")
    for name, value, node in iter_settings(ctx):
        if _dev_like(ctx, node):
            continue
        if name in _COOKIE_SETTINGS_FALSE and is_false(value):
            yield Hit(node.lineno, f"setting:{name}", f"{name} is False", ctx.end(node), "warning")
        elif name == "SESSION_COOKIE_SAMESITE" and (
                (isinstance(value, ast.Constant) and value.value is None)
                or (isinstance(value, ast.Constant) and str(value.value).lower() == "none")):
            yield Hit(node.lineno, f"setting:{name}", "SESSION_COOKIE_SAMESITE disables same-site protection",
                      ctx.end(node), "note")


# ---- CF022 jwt-verification-disabled ----------------------------------------------------------------------------

_JWT_DECODE = {"jwt.decode", "jwt.api_jwt.decode", "jose.jwt.decode", "authlib.jose.jwt.decode", "jwt.PyJWT.decode"}
_JWT_VERIFY_FLAGS = {"verify_signature": "error", "verify_exp": "warning", "verify_aud": "warning",
                     "verify_iss": "warning", "verify_nbf": "warning"}


@register("CF022", py_src)
def check_jwt_verification(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    for node in ast.walk(ctx.tree):
        if not isinstance(node, ast.Call):
            continue
        q = ctx.qual(node.func)
        sym = ctx.symbol(node)
        if q in _JWT_DECODE or (q.endswith(".decode") and q.split(".")[0] in ("jwt", "jose")):
            opts = kw(node, "options")
            if isinstance(opts, ast.Dict):
                for k, v in zip(opts.keys, opts.values):
                    flag = const_value(k)
                    if flag in _JWT_VERIFY_FLAGS and is_false(v):
                        yield Hit(node.lineno, f"{sym}:jwt:{flag}",
                                  f"jwt.decode is called with {flag}=False, so "
                                  + ("the token's signature is not checked and anyone can forge one"
                                     if flag == "verify_signature" else f"the token's {flag[7:]} is not enforced"),
                                  ctx.end(node), _JWT_VERIFY_FLAGS[flag])
            if is_false(kw(node, "verify")):
                yield Hit(node.lineno, f"{sym}:jwt:verify", "jwt.decode is called with verify=False: the signature is "
                          "not checked", ctx.end(node), "error")
            if any(a.lower() == "none" for a in str_values(kw(node, "algorithms"))):
                yield Hit(node.lineno, f"{sym}:jwt:alg-none", "jwt.decode accepts the 'none' algorithm: unsigned "
                          "tokens are valid", ctx.end(node), "error")
        elif q.endswith("jwt.encode") and str(const_value(kw(node, "algorithm"), "")).lower() == "none":
            yield Hit(node.lineno, f"{sym}:jwt:encode-none", "jwt.encode signs with the 'none' algorithm: the token "
                      "carries no signature", ctx.end(node), "error")
        elif q.endswith("get_unverified_claims"):
            yield Hit(node.lineno, f"{sym}:jwt:unverified-claims", "token claims are read without verification; "
                      "never make an authorization decision from them", ctx.end(node), "warning")


# ---- CF023 mass-assignment --------------------------------------------------------------------------------------

_BODY_ATTRS = {"json", "get_json", "form", "data", "POST", "values", "args", "body"}
_WRITE_CALLS = {"create", "update", "update_or_create", "get_or_create", "insert_one", "insert", "update_one",
                "replace_one", "bulk_create", "upsert", "merge", "add"}
_NOT_MODELS = {"dict", "jsonify", "render_template", "url_for", "format", "Response", "make_response", "HTTPException",
               "abort", "print", "str", "redirect", "join", "get", "info", "debug", "warning", "error", "exception",
               "Template", "JSONResponse", "HTMLResponse", "PlainTextResponse"}
_VALIDATED_SUFFIX = ("Schema", "Form", "In", "Input", "Create", "Update", "Request", "Payload", "DTO", "Serializer",
                     "Params", "Body")
_VALIDATED_MODULE = re.compile(r"(?i)(schema|form|serializer|pydantic|dto|marshmallow)")


def _is_body_expr(e: ast.AST | None) -> bool:
    ch = chain(e)
    return bool(ch) and (ch[0] in ("request", "req") or ch[:2] == ["self", "request"]) and any(a in _BODY_ATTRS for a in ch[1:])


def _tainted_names(fn: ast.AST) -> set[str]:
    tainted: set[str] = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            v = n.value
            if _is_body_expr(v):
                tainted.add(n.targets[0].id)
            elif isinstance(v, ast.Call) and _callee_last(v) in ("dict", "copy", "deepcopy") and v.args \
                    and (_is_body_expr(v.args[0]) or (isinstance(v.args[0], ast.Name) and v.args[0].id in tainted)):
                tainted.add(n.targets[0].id)
    return tainted


def _validated_class(ctx: FileCtx, name: str) -> bool:
    if name.endswith(_VALIDATED_SUFFIX):
        return True
    imported = ctx.aliases.get(name, "")
    if imported and _VALIDATED_MODULE.search(imported.rsplit(".", 1)[0]):
        return True
    assert ctx.tree is not None
    for n in ast.walk(ctx.tree):
        if isinstance(n, ast.ClassDef) and n.name == name:
            return any(re.search(r"(?i)(BaseModel|Schema|Form|Serializer)", ctx.qual(b) or "") for b in n.bases)
    return False


@register("CF023", py_src)
def check_mass_assignment(ctx: FileCtx) -> Iterator[Hit]:
    for fn in _functions(ctx):
        tainted = _tainted_names(fn)

        def is_body(e: ast.AST | None) -> bool:
            return _is_body_expr(e) or (isinstance(e, ast.Name) and e.id in tainted)

        for n in ast.walk(fn):
            if isinstance(n, ast.Call):
                last = _callee_last(n)
                splat = [k for k in n.keywords if k.arg is None and is_body(k.value)]
                if splat and last not in _NOT_MODELS:
                    constructor = last[:1].isupper() and not _validated_class(ctx, last)
                    if constructor or last in _WRITE_CALLS:
                        yield Hit(n.lineno, f"{fn.name}:{last}",
                                  f"the request body is unpacked straight into {last}(**...): the client chooses "
                                  f"which fields are set, including ones it must not control (role, owner, price)",
                                  ctx.end(n))
                if (last == "update" and isinstance(n.func, ast.Attribute) and chain(n.func.value)[-1:] == ["__dict__"]
                        and n.args and is_body(n.args[0])):
                    yield Hit(n.lineno, f"{fn.name}:__dict__.update",
                              "the request body is merged into an object's __dict__: every attribute can be overwritten",
                              ctx.end(n))
            elif isinstance(n, ast.For) and isinstance(n.iter, ast.Call) and isinstance(n.iter.func, ast.Attribute) \
                    and n.iter.func.attr == "items" and is_body(n.iter.func.value):
                for inner in ast.walk(n):
                    if isinstance(inner, ast.Call) and _callee_last(inner) == "setattr":
                        yield Hit(inner.lineno, f"{fn.name}:setattr-loop",
                                  "every key of the request body is copied onto an object with setattr: the client "
                                  "chooses which attributes are overwritten", ctx.end(inner))


# ---- CF024 unthrottled-auth-endpoint ----------------------------------------------------------------------------

_AUTH_ENDPOINT = re.compile(
    r"(?i)(?:^|[/_\-.])(log[-_]?in|sign[-_]?in|auth|authenticate|token|password|passwd|reset|forgot|otp|2fa|mfa|"
    r"verify[-_]?(?:code|otp|email|phone)?|register|sign[-_]?up)(?:$|[/_\-.])"
)
_RATE_LIMIT_EVIDENCE = (r"(?i)(flask_limiter|slowapi|fastapi_limiter|django_ratelimit|ratelimit|rate_limit|ratelimiter|"
                        r"throttl|limiter)")


@register("CF024", py_src)
def check_unthrottled_auth_endpoint(ctx: FileCtx) -> Iterator[Hit]:
    candidates = []
    for fn in _functions(ctx):
        info = route_info(fn, ctx)
        if info is None:
            continue
        path, methods = info
        if "POST" not in methods and not (methods & {"PUT", "PATCH"}):
            continue
        if _AUTH_ENDPOINT.search(path or "") or _AUTH_ENDPOINT.search(fn.name):
            decorated = any(re.search(_RATE_LIMIT_EVIDENCE, ctx.qual(d.func if isinstance(d, ast.Call) else d) or "")
                            for d in fn.decorator_list)
            if not decorated:
                candidates.append((fn, path))
    if not candidates:
        return
    if ctx.facts.truncated or ctx.facts.any_text(_RATE_LIMIT_EVIDENCE, include_tests=True):
        return                                  # limiter evidence exists (or the scan was cut short: absence is unproven)
    for fn, path in candidates:
        yield Hit(fn.lineno, f"{fn.name}:no-rate-limit",
                  f"'{fn.name}' ({path or 'credential endpoint'}) accepts credentials or codes and no rate limiting or "
                  f"throttling exists anywhere in the repository", ctx.end(fn))


# ---- CF025 missing-security-headers -----------------------------------------------------------------------------

_APP_FACTORIES = {"flask.Flask", "fastapi.FastAPI", "quart.Quart", "starlette.applications.Starlette", "sanic.Sanic"}
_HTML_EVIDENCE = (r"(render_template|render_template_string|TemplateResponse|HTMLResponse|Jinja2Templates|StaticFiles|"
                  r"send_from_directory|template_folder)")
_HEADER_EVIDENCE = (r"(?i)(talisman|content-security-policy|x-content-type-options|strict-transport-security|"
                    r"x-frame-options|secure_hsts|SecurityMiddleware|secure\.Secure|django-csp|referrer-policy)")


@register("CF025", py_src)
def check_missing_security_headers(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    created: list[ast.Call | ast.FunctionDef | ast.AsyncFunctionDef] = [n for n in ast.walk(ctx.tree) if isinstance(n, ast.Call) and ctx.qual(n.func) in _APP_FACTORIES]
    if not created and "django" in ctx.source and "django" in ctx.facts.web_frameworks:
        created = [fn for fn in _functions(ctx) if route_info(fn, ctx) and any(
            isinstance(n, ast.Call) and ctx.qual(n.func) == "django.shortcuts.render" for n in ast.walk(fn))]
    if not created:
        return
    if ctx.facts.truncated:
        return
    if (not ctx.facts.any_text(_HTML_EVIDENCE) and not isinstance(created[0], (ast.FunctionDef, ast.AsyncFunctionDef))) or ctx.facts.any_text(_HEADER_EVIDENCE, include_tests=True):
        return
    node = created[0]
    yield Hit(node.lineno, "app:no-security-headers",
              "this application serves HTML and no security headers (CSP, HSTS, X-Content-Type-Options, "
              "X-Frame-Options) are set anywhere in the repository", ctx.end(node))


# ================================================================================================ shared: loops, SQL

_LOOPS = (ast.For, ast.AsyncFor, ast.While)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _names_in(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _target_names(target: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}


def _sql_text(node: ast.AST | None) -> str:
    """The leading literal text of a SQL argument (a str, or the first literal piece of an f-string)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
    if isinstance(node, ast.BinOp) and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
        return node.left.value
    return ""


def _is_write_sql(text: str) -> bool:
    return bool(re.match(r"\s*(insert|update|delete|replace|merge)\b", text, re.I))


def _bounded_iterable(node: ast.AST) -> bool:
    """A loop over a literal collection or `range(<constant>)` is bounded by the source code itself."""
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return True
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "range"
            and all(isinstance(a, ast.Constant) for a in node.args))


def _loop_vars_around(ctx: FileCtx, call: ast.AST) -> set[str]:
    """Variables bound by every loop/comprehension that `call` sits in the BODY of (within its own function)."""
    out: set[str] = set()
    child: ast.AST = call
    for a in ctx.ancestors(call):
        if isinstance(a, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            break
        if isinstance(a, (ast.For, ast.AsyncFor)) and child is not a.iter and not _bounded_iterable(a.iter):
            out |= _target_names(a.target)
        elif isinstance(a, _COMPREHENSIONS):
            for gen in a.generators:
                if child is not gen.iter and not _bounded_iterable(gen.iter):
                    out |= _target_names(gen.target)
        child = a
    return out


def _in_loop_body(ctx: FileCtx, call: ast.AST) -> bool:
    child: ast.AST = call
    for a in ctx.ancestors(call):
        if isinstance(a, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            return False
        if isinstance(a, (ast.For, ast.AsyncFor)) and child is not a.iter:
            return True
        if isinstance(a, ast.While):
            return True
        if isinstance(a, _COMPREHENSIONS) and any(child is not g.iter for g in a.generators):
            return True
        child = a
    return False


def _session_vars(ctx: FileCtx, module_class: str) -> set[str]:
    """Dotted names bound to a `requests.Session()`-style object in this file (`s`, `self.session`)."""
    assert ctx.tree is not None
    found: set[str] = set()
    for n in ast.walk(ctx.tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and ctx.qual(n.value.func) == module_class:
            for t in n.targets:
                d = ".".join(chain(t))
                if d:
                    found.add(d)
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            for item in n.items:
                if isinstance(item.context_expr, ast.Call) and ctx.qual(item.context_expr.func) == module_class \
                        and item.optional_vars is not None:
                    found.add(".".join(chain(item.optional_vars)))
    return {f for f in found if f}


# ================================================================================================ 5.6 data

_ORM_READ = {"get", "filter", "exclude", "first", "last", "exists", "count", "all", "values", "values_list",
             "get_or_create", "aggregate", "one", "one_or_none", "scalar", "get_or_none"}


def _is_query_call(call: ast.Call) -> str | None:
    """A description of the read query this call performs, or None."""
    ch = chain(call)
    if not ch:
        return None
    last, low = ch[-1], [c.lower() for c in ch]
    if last in ("execute", "fetchone", "fetchall") and call.args:
        sql = _sql_text(call.args[0])
        if re.match(r"\s*select\b", sql, re.I) or (isinstance(call.args[0], ast.Call) and _callee_last(call.args[0]) == "select"):
            return "SQL SELECT"
    if "objects" in ch and last in _ORM_READ:
        return "Django ORM query"
    if "query" in low and last in _ORM_READ:
        return "SQLAlchemy query"
    if last in ("get", "scalar", "scalars") and ch[0].lower() in ("session", "db", "sess") and len(ch) == 2:
        return "SQLAlchemy session lookup"
    if last in ("find_one",) and any(t in "".join(low) for t in ("coll", "mongo", "db")):
        return "MongoDB lookup"
    return None


@register("CF026", py_src)
def check_n_plus_one(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    for node in ast.walk(ctx.tree):
        if not isinstance(node, ast.Call):
            continue
        what = _is_query_call(node)
        if what is None:
            continue
        loop_vars = _loop_vars_around(ctx, node)
        if not loop_vars or not (_names_in(node) & loop_vars):
            continue
        yield Hit(node.lineno, f"{ctx.symbol(node)}:{'.'.join(chain(node))}",
                  f"a {what} runs once per item of a loop and depends on the loop variable (N+1 queries)",
                  ctx.end(node))


def _call_names(node: ast.AST) -> set[str]:
    return {_callee_last(n) for n in ast.walk(node) if isinstance(n, ast.Call)}


@register("CF027", py_src)
def check_unindexed_foreign_key(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    for cls in [n for n in ast.walk(ctx.tree) if isinstance(n, ast.ClassDef)]:
        table_args = ""
        for stmt in cls.body:
            if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__table_args__" for t in stmt.targets):
                table_args = ast.get_source_segment(ctx.source, stmt) or ""
        for stmt in cls.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                attr, value = stmt.targets[0].id, stmt.value
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                attr, value = stmt.target.id, stmt.value
            else:
                continue
            if not (isinstance(value, ast.Call) and _callee_last(value) in ("Column", "mapped_column")):
                continue
            if "ForeignKey" not in _call_names(value):
                continue
            if any(is_true(kw(value, k)) for k in ("index", "primary_key", "unique")):
                continue
            colname = const_value(value.args[0]) if value.args and isinstance(value.args[0], ast.Constant) else attr
            if re.search(rf"\b({re.escape(attr)}|{re.escape(str(colname))})\b", table_args):
                continue
            yield Hit(stmt.lineno, f"{cls.name}.{attr}:fk-no-index",
                      f"foreign key {cls.name}.{attr} has no index (SQLAlchemy does not create one; PostgreSQL and "
                      f"SQLite do not either)", ctx.end(stmt))


_MIGRATION_PATH = re.compile(r"(?i)(^|/)(migrations?|alembic|versions)/")


def _first_const(call: ast.Call) -> str:
    vals = [str(a.value) for a in call.args if isinstance(a, ast.Constant)]
    return ".".join(vals[:2])


def _empty_body(fn: ast.FunctionDef) -> bool:
    return all(isinstance(s, (ast.Pass, ast.Raise)) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
               for s in fn.body)


@register("CF028", py_src)
def check_unsafe_migration(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    if not _MIGRATION_PATH.search(ctx.path):
        return
    top = {n.name: n for n in ctx.tree.body if isinstance(n, ast.FunctionDef)}
    upgrade = top.get("upgrade")
    if upgrade is not None:                                              # Alembic
        ops = [n for n in ast.walk(upgrade) if isinstance(n, ast.Call)]
        for c in ops:
            last = _callee_last(c)
            if last in ("drop_table", "drop_column") and chain(c)[:1] == ["op"]:
                yield Hit(c.lineno, f"alembic:{last}:{_first_const(c)}",
                          f"this migration runs op.{last}({_first_const(c)}): the data is destroyed and the previous "
                          f"application version breaks if it still reads it", ctx.end(c), "warning")
            elif last == "add_column" and chain(c)[:1] == ["op"]:
                col = next((a for a in c.args if isinstance(a, ast.Call) and _callee_last(a) == "Column"), None)
                if (col is not None and is_false(kw(col, "nullable")) and kw(col, "server_default") is None
                        and kw(col, "default") is None and not is_true(kw(col, "primary_key"))):
                    yield Hit(c.lineno, f"alembic:add_column:{_first_const(c)}",
                              f"op.add_column adds NOT NULL column without a server_default ({_first_const(c)}): it "
                              f"fails on a table that already has rows", ctx.end(c), "warning")
        if ops and ("downgrade" not in top or _empty_body(top["downgrade"])):
            yield Hit(upgrade.lineno, "alembic:no-downgrade", "this migration has no working downgrade(): it cannot "
                      "be rolled back", ctx.end(upgrade), "note")
    for cls in [n for n in ctx.tree.body if isinstance(n, ast.ClassDef) and n.name == "Migration"]:     # Django
        for node in ast.walk(cls):
            if not isinstance(node, ast.Call):
                continue
            last = _callee_last(node)
            if last in ("RemoveField", "DeleteModel"):
                what = const_value(kw(node, "model_name")) or const_value(kw(node, "name")) or _first_const(node)
                yield Hit(node.lineno, f"django:{last}:{what}", f"{last}({what}) destroys data and breaks the previous "
                          f"application version that still uses it", ctx.end(node), "warning")
            elif last == "RunSQL" and kw(node, "reverse_sql") is None and len(node.args) < 2:
                yield Hit(node.lineno, "django:RunSQL:irreversible", "RunSQL has no reverse_sql: the migration cannot "
                          "be reversed", ctx.end(node), "note")
            elif last == "RunPython" and kw(node, "reverse_code") is None and len(node.args) < 2:
                yield Hit(node.lineno, "django:RunPython:irreversible", "RunPython has no reverse_code: the migration "
                          "cannot be reversed", ctx.end(node), "note")


_CLIENT_FACTORIES = {
    "psycopg2.connect", "psycopg.connect", "pymysql.connect", "MySQLdb.connect", "mysql.connector.connect",
    "pymongo.MongoClient", "redis.Redis", "redis.StrictRedis", "redis.from_url", "sqlalchemy.create_engine",
    "asyncpg.connect", "asyncpg.create_pool", "elasticsearch.Elasticsearch", "motor.motor_asyncio.AsyncIOMotorClient",
}


@register("CF029", py_src)
def check_connection_per_request(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    for node in ast.walk(ctx.tree):
        if not isinstance(node, ast.Call):
            continue
        q = ctx.qual(node.func)
        if q not in _CLIENT_FACTORIES:
            continue
        fn = ctx.enclosing_function(node)
        in_route = any(isinstance(a, (ast.FunctionDef, ast.AsyncFunctionDef)) and route_info(a, ctx) is not None
                       for a in ctx.ancestors(node))
        if fn is None or not (in_route or _in_loop_body(ctx, node)):
            continue
        where = "an HTTP request handler" if in_route else "a loop"
        yield Hit(node.lineno, f"{fn.name}:{q}", f"{q}() is called inside {where}: a new connection (and, for "
                  f"create_engine, a new pool) is built every time", ctx.end(node))


_TX_NAMES = re.compile(r"(?i)(atomic|transaction|begin|savepoint)")
_WRITE_METHODS = {"create", "bulk_create", "update_or_create", "get_or_create", "bulk_update"}


@register("CF030", py_src)
def check_non_atomic_multi_write(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    uses_django = any(v.startswith("django") for v in ctx.aliases.values())
    atomic_requests = ctx.facts.any_text(r"ATOMIC_REQUESTS['\"]?\s*[:=]\s*True")
    for fn in _functions(ctx):
        if any(_TX_NAMES.search(ctx.qual(d.func if isinstance(d, ast.Call) else d) or "") for d in fn.decorator_list):
            continue
        writes: list[ast.Call] = []
        commits: list[ast.Call] = []
        tx = atomic_requests
        for n in ast.walk(fn):
            if isinstance(n, (ast.With, ast.AsyncWith)):
                for item in n.items:
                    text = ast.get_source_segment(ctx.source, item.context_expr) or ""
                    if re.search(r"(?i)(atomic|transaction|begin|conn)", text):
                        tx = True
            if not isinstance(n, ast.Call):
                continue
            last = _callee_last(n)
            if last in ("begin", "begin_nested", "atomic", "start_transaction", "savepoint"):
                tx = True
            if last == "execute" and n.args:
                sql = _sql_text(n.args[0])
                if re.match(r"\s*(begin|start transaction)\b", sql, re.I):
                    tx = True
                elif _is_write_sql(sql):
                    writes.append(n)
            elif last == "commit" and chain(n)[:-1] and any(t in chain(n)[0].lower() for t in ("session", "db", "conn")):
                commits.append(n)
            elif uses_django and (last in _WRITE_METHODS or (last in ("save", "delete") and not n.args
                                                            and chain(n)[0] not in ("self", "cls", "file", "image", "img"))):
                writes.append(n)
        if tx:
            continue
        if len(writes) >= 2:
            first = sorted(writes, key=lambda c: c.lineno)[0]
            yield Hit(first.lineno, f"{fn.name}:multi-write", f"'{fn.name}' performs {len(writes)} database writes "
                      f"with no transaction scope: a failure part-way leaves partial data", ctx.end(fn))
        elif len(commits) >= 2:
            first = sorted(commits, key=lambda c: c.lineno)[0]
            yield Hit(first.lineno, f"{fn.name}:multi-commit", f"'{fn.name}' commits {len(commits)} times: each commit "
                      f"is a separate transaction, so a failure between them leaves partial data", ctx.end(fn))


# ================================================================================================ 5.8 reliability

# qualified name -> index of the positional `timeout` parameter (None: keyword only)
_NO_DEFAULT_TIMEOUT = {
    "urllib.request.urlopen": 2, "http.client.HTTPConnection": 2, "http.client.HTTPSConnection": 2,
    "smtplib.SMTP": 3, "smtplib.SMTP_SSL": 3, "socket.create_connection": 1, "ftplib.FTP": 4,
    "imaplib.IMAP4": 2, "poplib.POP3": 2, "telnetlib.Telnet": 2,
}
_HTTP_VERBS = {"get", "post", "put", "delete", "patch", "head", "options", "request"}


@register("CF031", py_src)
def check_network_timeout(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    sessions = _session_vars(ctx, "requests.Session") | _session_vars(ctx, "requests.session")
    for node in ast.walk(ctx.tree):
        if not isinstance(node, ast.Call):
            continue
        q = ctx.qual(node.func)
        splat = any(k.arg is None for k in node.keywords)
        sym = ctx.symbol(node)
        if q in _NO_DEFAULT_TIMEOUT and not splat:
            idx = _NO_DEFAULT_TIMEOUT[q]
            if kw(node, "timeout") is None and len(node.args) <= idx:
                yield Hit(node.lineno, f"{sym}:{q}", f"{q}() has no timeout: a stalled peer blocks this call forever",
                          ctx.end(node))
        elif (isinstance(node.func, ast.Attribute) and node.func.attr in _HTTP_VERBS
              and ".".join(chain(node.func.value)) in sessions and not splat):
            tm = kw(node, "timeout")
            if tm is None or (isinstance(tm, ast.Constant) and tm.value is None):
                yield Hit(node.lineno, f"{sym}:session.{node.func.attr}",
                          f"requests session .{node.func.attr}() has no timeout (a Session has no default)", ctx.end(node))
        elif q.split(".")[0] in ("httpx", "aiohttp") and isinstance(kw(node, "timeout"), ast.Constant) \
                and kw(node, "timeout").value is None:                                        # type: ignore[union-attr]
            yield Hit(node.lineno, f"{sym}:{q}:timeout-none", f"{q}() is given timeout=None: it waits forever",
                      ctx.end(node))
        elif q == "aiohttp.ClientTimeout" and isinstance(kw(node, "total"), ast.Constant) \
                and kw(node, "total").value is None:                                          # type: ignore[union-attr]
            yield Hit(node.lineno, f"{sym}:aiohttp-total-none", "aiohttp.ClientTimeout(total=None) disables the overall "
                      "timeout", ctx.end(node))


_BOUND_NAMES = re.compile(r"(?i)(attempt|retr(y|ies)|tries|max_|deadline|timeout|elapsed|remaining|budget|limit)")


def _walk_no_nested(nodes: list[ast.stmt]) -> Iterator[ast.AST]:
    """Walk statements but not into nested functions, classes or loops (their break/return are not ours)."""
    stack: list[ast.AST] = list(nodes)
    while stack:
        n = stack.pop()
        yield n
        for c in ast.iter_child_nodes(n):
            if not isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda, ast.For, ast.While, ast.AsyncFor)):
                stack.append(c)


def _has_delay(nodes: list[ast.stmt], ctx: FileCtx) -> bool:
    return any(isinstance(n, ast.Call) and (_callee_last(n) in ("sleep", "wait")) for n in _walk_no_nested(nodes))


def _retry_shape(loop: ast.AST) -> tuple[ast.Try, ast.ExceptHandler] | None:
    """A try whose success path leaves the loop (break/return) and which has an except handler that swallows the
    error (no raise / return / break), so the loop goes round again: the classic retry loop."""
    for n in _walk_no_nested(loop.body):                                                 # type: ignore[attr-defined]
        if isinstance(n, ast.Try):
            leaves = any(isinstance(x, (ast.Break, ast.Return)) for x in _walk_no_nested(n.body))
            for h in n.handlers:
                if leaves and not any(isinstance(x, (ast.Raise, ast.Return, ast.Break)) for x in _walk_no_nested(h.body)):
                    return n, h
    return None


def _retry_decorator(ctx: FileCtx, dec: ast.AST) -> str:
    q = ctx.qual(dec.func if isinstance(dec, ast.Call) else dec)
    if q in ("tenacity.retry", "retrying.retry", "retry.retry", "retry.api.retry") or q.endswith("tenacity.retry"):
        return "tenacity" if q.startswith("tenacity") else "retry"
    if q in ("backoff.on_exception", "backoff.on_predicate"):
        return "backoff"
    return ""


@register("CF032", py_src)
def check_unbounded_retry(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    for fn in _functions(ctx):
        for dec in fn.decorator_list:
            lib = _retry_decorator(ctx, dec)
            if lib == "tenacity" and (not isinstance(dec, ast.Call) or kw(dec, "stop") is None):
                yield Hit(dec.lineno, f"{fn.name}:tenacity-no-stop", f"@retry on '{fn.name}' has no stop condition: it "
                          f"retries forever", dec.lineno, "warning")
            elif lib == "backoff" and isinstance(dec, ast.Call):
                unlimited = [k for k in ("max_tries", "max_time") if kw(dec, k) is None
                             or (isinstance(kw(dec, k), ast.Constant) and kw(dec, k).value is None)]  # type: ignore[union-attr]
                if len(unlimited) == 2:
                    yield Hit(dec.lineno, f"{fn.name}:backoff-unbounded", f"backoff on '{fn.name}' sets neither max_tries "
                              f"nor max_time: it retries forever", dec.lineno, "warning")
    for node in ast.walk(ctx.tree):
        if not isinstance(node, (ast.While, ast.For)):
            continue
        shape = _retry_shape(node)
        if shape is None:
            continue
        _try, handler = shape
        sym = ctx.symbol(node)
        delayed = _has_delay(handler.body, ctx)
        forever = isinstance(node, ast.While) and isinstance(node.test, ast.Constant) and bool(node.test.value)
        bounded = any(_BOUND_NAMES.search(n.id) for n in ast.walk(node) if isinstance(n, ast.Name))
        if forever and not bounded:
            yield Hit(node.lineno, f"{sym}:retry-forever",
                      "this loop retries a failing operation forever" + ("" if delayed else " with no delay between attempts")
                      + " and never reports failure", ctx.end(node), "note" if delayed else "warning")
        elif not delayed and isinstance(node, ast.For):
            yield Hit(node.lineno, f"{sym}:retry-no-delay", "this loop retries a failing operation immediately, with no "
                      "delay or backoff between attempts", ctx.end(node), "note")


_NON_IDEMPOTENT = {"post", "create", "charge", "send_mail", "send_email", "send_message", "sendmail", "publish",
                   "insert_one", "bulk_create", "transfer", "refund", "payout"}


@register("CF033", py_src)
def check_retry_non_idempotent(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    for fn in _functions(ctx):
        if not any(_retry_decorator(ctx, d) for d in fn.decorator_list):
            continue
        body = ast.get_source_segment(ctx.source, fn) or ""
        if re.search(r"(?i)idempot|dedup|request[_-]?id", body):
            continue
        for n in ast.walk(fn):
            if isinstance(n, ast.Call):
                last = _callee_last(n)
                risky = last in _NON_IDEMPOTENT or (last == "execute" and n.args
                                                    and re.match(r"\s*insert\b", _sql_text(n.args[0]), re.I))
                if risky:
                    yield Hit(fn.lineno, f"{fn.name}:{last}", f"'{fn.name}' is retried automatically but calls {last}(), "
                              f"which is not idempotent, and shows no idempotency key", ctx.end(fn))
                    break
    if re.search(r"(?i)idempot", ctx.source):
        return
    for n in ast.walk(ctx.tree):
        if isinstance(n, ast.Call) and _callee_last(n) == "Retry" and "urllib3" in ctx.qual(n.func):
            methods = kw(n, "allowed_methods") or kw(n, "method_whitelist")
            if (isinstance(methods, ast.Constant) and methods.value is None) or any(
                    m.upper() == "POST" for m in str_values(methods)):
                yield Hit(n.lineno, f"{ctx.symbol(n)}:urllib3-retry-post", "this HTTP retry policy retries POST requests "
                          "(non-idempotent) and no idempotency key is visible", ctx.end(n))


# ================================================================================================ 5.5 performance

_BLOCKING = {
    "time.sleep", "urllib.request.urlopen", "subprocess.run", "subprocess.call", "subprocess.check_call",
    "subprocess.check_output", "os.system", "os.popen", "socket.create_connection", "smtplib.SMTP", "smtplib.SMTP_SSL",
    "psycopg2.connect", "pymysql.connect", "MySQLdb.connect",
    *(f"requests.{v}" for v in _HTTP_VERBS),
}


@register("CF034", py_src)
def check_blocking_in_async(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    sessions = _session_vars(ctx, "requests.Session")
    for fn in [n for n in ast.walk(ctx.tree) if isinstance(n, ast.AsyncFunctionDef)]:
        stack: list[ast.AST] = list(fn.body)
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                continue                                   # a nested sync function / lambda does not run on the loop here
            stack.extend(ast.iter_child_nodes(n))
            if not isinstance(n, ast.Call):
                continue
            q = ctx.qual(n.func)
            is_session = (isinstance(n.func, ast.Attribute) and n.func.attr in _HTTP_VERBS
                          and ".".join(chain(n.func.value)) in sessions)
            if q in _BLOCKING or is_session:
                yield Hit(n.lineno, f"{fn.name}:{q or 'session.' + _callee_last(n)}",
                          f"async function '{fn.name}' calls blocking {q or 'requests session call'}(): the event loop "
                          f"stalls until it returns", ctx.end(n))


_ROUTE_BOUND_WORDS = re.compile(r"(?i)^(limit|offset|page|per_page|page_size|pagesize|size|skip|cursor|after|before|paginat\w*)$")
_QUERY_TOKENS = {"query", "objects", "session", "scalars", "select", "cursor", "cur", "conn", "connection", "db", "execute"}
_BOUND_CALLS = {"limit", "paginate", "first", "one", "scalar_one", "fetchone", "fetchmany", "islice", "slice",
                "iter_pages", "get_page", "Paginator", "offset", "get", "count", "exists"}


@register("CF035", py_src)
def check_unbounded_query_result(ctx: FileCtx) -> Iterator[Hit]:
    for fn in _functions(ctx):
        if route_info(fn, ctx) is None:
            continue
        unbounded: list[ast.Call] = []
        bounded = False
        for n in ast.walk(fn):
            if isinstance(n, ast.Call):
                last = _callee_last(n)
                ch = [c.lower() for c in chain(n)]
                if last in ("all", "fetchall") and _QUERY_TOKENS & set(ch):
                    unbounded.append(n)
                elif last in _BOUND_CALLS and last not in ("get", "count", "exists"):
                    bounded = True
                if n.args and re.search(r"(?i)\b(limit|fetch\s+first|top\s+\d+)\b", _sql_text(n.args[0])):
                    bounded = True
            elif isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Slice):
                bounded = True
            elif isinstance(n, ast.Name) and _ROUTE_BOUND_WORDS.match(n.id):
                bounded = True
            elif isinstance(n, ast.arg) and _ROUTE_BOUND_WORDS.match(n.arg):
                bounded = True
            elif isinstance(n, ast.Constant) and isinstance(n.value, str) and _ROUTE_BOUND_WORDS.match(n.value):
                bounded = True
            elif isinstance(n, ast.keyword) and n.arg and _ROUTE_BOUND_WORDS.match(n.arg):
                bounded = True
        if unbounded and not bounded:
            n = unbounded[0]
            yield Hit(n.lineno, f"{fn.name}:{'.'.join(chain(n))}",
                      f"endpoint '{fn.name}' loads every row ({_callee_last(n)}()) with no limit, page or slice", ctx.end(n))


_CACHE_NAME = re.compile(r"(?i)(cache|memo|seen|visited)")


@register("CF036", py_src)
def check_unbounded_cache(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    if re.search(r"(?i)(maxsize|cachetools|ttlcache|lrucache|expiringdict|\bttl\b)", ctx.source):
        return
    for stmt in ctx.tree.body:
        if not (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name)):
            continue
        name = stmt.targets[0].id
        v = stmt.value
        empty = (isinstance(v, (ast.Dict, ast.List, ast.Set)) and not getattr(v, "keys", getattr(v, "elts", [1]))) or (
            isinstance(v, ast.Call) and _callee_last(v) in ("dict", "list", "set", "defaultdict", "OrderedDict") and not v.args[:0])
        if not (_CACHE_NAME.search(name) and empty):
            continue
        grows = None
        for fn in _functions(ctx):
            for n in ast.walk(fn):
                if (isinstance(n, ast.Assign) and any(isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name)
                                                      and t.value.id == name for t in n.targets)) or (
                        isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
                        and n.func.value.id == name and n.func.attr in ("append", "add", "setdefault", "update")):
                    grows = grows or n
        evicts = re.search(rf"\b{name}\.(pop|popitem|clear|remove|discard)\(|\bdel\s+{name}\b|\b{name}\s*=\s*", ctx.source[ctx.source.find(name) + len(name):])
        if grows is not None and not evicts:
            yield Hit(grows.lineno, f"{name}:grows", f"module-level '{name}' is added to inside functions and never "
                      f"pruned or size-limited: memory grows for the life of the process", ctx.end(grows))


# ================================================================================================ 5.7 testing

def py_test_path(path: str) -> bool:
    from codefence.readiness_engine import py_test
    return py_test(path)


_ASSERT_HELPER = re.compile(r"(?i)^(assert|check|verify|expect|validate|ensure|should|compare|must|require)")
_IMPLICIT_ASSERT_FIXTURES = {"snapshot", "benchmark", "data_regression", "file_regression", "num_regression",
                             "image_regression", "approvaltests"}


def _is_trivially_true(test: ast.expr) -> bool:
    return isinstance(test, ast.Constant) and bool(test.value)


def _decorated_skip(ctx: FileCtx, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for d in fn.decorator_list:
        q = ctx.qual(d.func if isinstance(d, ast.Call) else d)
        if "skip" in q or "fixture" in q or q.endswith("xfail"):
            return True
    return False


def _decoding_smoke_test(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """A final read of deliberately prepared bytes tests that decoding does not raise."""
    if not fn.body or not isinstance(fn.body[-1], ast.With):
        return False
    block = fn.body[-1]
    if len(block.items) != 1 or len(block.body) != 1:
        return False
    item = block.items[0]
    opener, stream = item.context_expr, item.optional_vars
    if not (isinstance(opener, ast.Call) and isinstance(stream, ast.Name)
            and _callee_last(opener) in {"open", "open_file"}
            and const_value(kw(opener, "errors")) in ("ignore", "replace")):
        return False
    last = block.body[0]
    if not (isinstance(last, ast.Expr) and isinstance(last.value, ast.Call)
            and chain(last.value.func) == [stream.id, "read"]):
        return False
    path = opener.args[0] if opener.args else None
    if isinstance(path, ast.Call) and chain(path.func) == ["str"] and path.args:
        path = path.args[0]
    return isinstance(path, ast.Name) and any(
        isinstance(s, ast.Expr) and isinstance(s.value, ast.Call)
        and chain(s.value.func) == [path.id, "write_bytes"] for s in fn.body[:-1]
    )


@register("CF040", py_test_path)
def check_test_without_assertion(ctx: FileCtx) -> Iterator[Hit]:
    for fn in _functions(ctx):
        if not fn.name.startswith("test") or _decorated_skip(ctx, fn):
            continue
        if {a.arg for a in fn.args.args + fn.args.kwonlyargs} & _IMPLICIT_ASSERT_FIXTURES:
            continue
        real = trivial = False
        for n in ast.walk(fn):
            if isinstance(n, ast.Assert):
                if _is_trivially_true(n.test):
                    trivial = True
                else:
                    real = True
            elif isinstance(n, ast.Raise):
                real = True
            elif isinstance(n, ast.Call):
                last = _callee_last(n)
                if last in ("fail", "raises", "warns", "approx", "expect", "xfail") or _ASSERT_HELPER.match(last):
                    real = True
        if real or _decoding_smoke_test(fn):
            continue
        body = [s for s in fn.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
        empty = not body or all(isinstance(s, ast.Pass) for s in body)
        what = "is empty" if empty else ("only asserts a constant True" if trivial else "has no assertion")
        yield Hit(fn.lineno, f"{ctx.symbol(fn)}:{'empty' if empty else 'no-assert'}",
                  f"test '{fn.name}' {what}: check whether failure would be observable", ctx.end(fn))


_LOCAL_HOST = re.compile(r"(?i)https?://(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|testserver|[^/]*example\.(com|org|net)|"
                         r"[^/]*\.(test|invalid|example|localhost))(?=[:/]|$)")
_FREEZE = re.compile(r"(?i)(freeze_time|freezegun|time_machine|monkeypatch|mock\.patch|\bpatch\()")
_SEED = re.compile(r"(seed\(|default_rng\(\s*[^)\s]|RandomState\(\s*[^)\s]|hypothesis)")


@register("CF041", py_test_path)
def check_flaky_test_pattern(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    seeded = bool(_SEED.search(ctx.source))
    frozen = bool(_FREEZE.search(ctx.source))
    for n in ast.walk(ctx.tree):
        if not isinstance(n, ast.Call):
            continue
        q = ctx.qual(n.func)
        fn = ctx.enclosing_function(n)
        if fn is None or not fn.name.startswith("test"):
            continue
        sym = ctx.symbol(n)
        if q == "time.sleep" and not (n.args and isinstance(n.args[0], ast.Constant) and not n.args[0].value):
            yield Hit(n.lineno, f"{sym}:sleep", "the test waits with a fixed time.sleep: it is slow and fails when the "
                      "machine is loaded", ctx.end(n))
        elif (q.startswith("random.") or q.startswith("numpy.random.")) and not q.endswith(("seed", "default_rng")) and not seeded:
            yield Hit(n.lineno, f"{sym}:random", f"the test uses unseeded randomness ({q}): a failure cannot be reproduced",
                      ctx.end(n))
        elif q in ("datetime.datetime.now", "datetime.datetime.utcnow", "datetime.datetime.today", "datetime.date.today",
                   "datetime.now", "datetime.utcnow", "datetime.today", "date.today") and not frozen:
            yield Hit(n.lineno, f"{sym}:wall-clock", f"the test reads the wall clock ({q}) without freezing it: it can "
                      f"fail around midnight, month ends and DST changes", ctx.end(n))
        elif (q.split(".")[0] in ("requests", "httpx") or q == "urllib.request.urlopen") and n.args \
                and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str) \
                and n.args[0].value.startswith(("http://", "https://")) and not _LOCAL_HOST.match(n.args[0].value):
            yield Hit(n.lineno, f"{sym}:live-network", "the test calls a live external host: it fails when the network "
                      "or the service is down and is not repeatable", ctx.end(n))


# ================================================================================================ 5.12 / 5.16 privacy

_LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "fatal", "log"}
_SENSITIVE_TOKENS = {"password", "passwd", "pwd", "secret", "passphrase", "apikey", "ssn", "cvv", "otp", "token", "tokens"}
_SENSITIVE_PAIRS = {("api", "key"), ("credit", "card"), ("card", "number"), ("private", "key"), ("access", "key"),
                    ("auth", "header"), ("secret", "key"), ("social", "security")}
_NOT_A_SECRET = {"count", "len", "length", "size", "limit", "max", "min", "type", "kind", "name", "expires", "expiry",
                 "ttl", "usage", "num", "total", "budget", "cost", "ids", "per", "rate", "id", "field", "url", "path"}


def _identifier_tokens(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [t for t in re.split(r"[_\W]+", spaced.lower()) if t]


def _looks_sensitive(name: str) -> bool:
    toks = _identifier_tokens(name)
    if set(toks) & _NOT_A_SECRET:
        return False
    if set(toks) & _SENSITIVE_TOKENS:
        return True
    return any(pair in _SENSITIVE_PAIRS for pair in zip(toks, toks[1:]))


_MASKERS = re.compile(r"(?i)(mask|redact|hash|sanitiz|obfuscat|scrub|censor|digest|^len$|^bool$|^type$)")
_REQUEST_DUMPS = {"headers", "cookies", "authorization"}


def _leaves(node: ast.AST) -> Iterator[tuple[ast.AST, str]]:
    """(leaf expression, identifier) for every value an expression reads: names, attributes, constant subscripts."""
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            yield n, n.id
        elif isinstance(n, ast.Attribute):
            yield n, n.attr
        elif isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str):
            yield n, n.slice.value


@register("CF042", py_src)
def check_sensitive_logging(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    for call in ast.walk(ctx.tree):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr in _LOG_METHODS):
            continue
        recv = chain(call.func.value)
        if not recv or not (recv[-1].lower().rstrip("_") in ("logger", "log", "logging", "_logger", "_log")
                            or recv[-1].lower().endswith("logger")):
            continue
        sym = ctx.symbol(call)
        seen: set[str] = set()
        for arg in [*call.args[1:], *[k.value for k in call.keywords], *([call.args[0]] if call.args and not isinstance(call.args[0], ast.Constant) else [])]:
            for leaf, ident in _leaves(arg):
                masked = any(isinstance(a, ast.Call) and a is not call and _MASKERS.search(_callee_last(a))
                             for a in ctx.ancestors(leaf) if a is not call and _within(a, arg)) or any(
                    isinstance(a, ast.Subscript) and isinstance(a.slice, ast.Slice) for a in ctx.ancestors(leaf) if _within(a, arg))
                if masked:
                    continue
                dump = (isinstance(leaf, ast.Attribute) and leaf.attr in _REQUEST_DUMPS
                        and chain(leaf.value)[-1:] == ["request"])
                if (dump or _looks_sensitive(ident)) and ident not in seen:
                    seen.add(ident)
                    what = (f"the whole request {ident}" if dump else f"'{ident}'")
                    yield Hit(call.lineno, f"{sym}:{ident}", f"{what} is written to the log: credentials and personal data "
                              f"must not be logged", ctx.end(call))


def _within(node: ast.AST, root: ast.AST) -> bool:
    return any(n is node for n in ast.walk(root))


_SENSITIVE_FIELDS = {"password", "passwd", "pwd", "cvv", "ssn", "card_number", "credit_card", "credit_card_number",
                     "cc_number", "social_security_number", "secret_answer"}
_COLUMN_FACTORIES = {"Column", "mapped_column", "CharField", "TextField"}
_PROTECTED_TYPE = re.compile(r"(?i)(encrypt|LargeBinary|BYTEA|BinaryField|hash|argon|bcrypt)")


@register("CF043", py_src)
def check_sensitive_field(ctx: FileCtx) -> Iterator[Hit]:
    assert ctx.tree is not None
    for cls in [n for n in ast.walk(ctx.tree) if isinstance(n, ast.ClassDef)]:
        if any(re.search(r"(AbstractBaseUser|AbstractUser|UserMixin|PermissionsMixin)", ctx.qual(b) or "") for b in cls.bases):
            continue                                                  # the framework hashes these
        for stmt in cls.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                attr, value = stmt.targets[0].id, stmt.value
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                attr, value = stmt.target.id, stmt.value
            else:
                continue
            if attr.lower() not in _SENSITIVE_FIELDS or not (isinstance(value, ast.Call) and _callee_last(value) in _COLUMN_FACTORIES):
                continue
            if _PROTECTED_TYPE.search(ast.get_source_segment(ctx.source, value) or ""):
                continue
            yield Hit(stmt.lineno, f"{cls.name}.{attr}:plaintext", f"{cls.name}.{attr} is stored in an ordinary text column: "
                      f"store only a salted hash (passwords) or an encrypted value", ctx.end(stmt))
