"""Local evidence for request, worker and privacy checks."""
import ast
import re
from collections import Counter

from codefence.readiness_engine import Hit, const_value, kw, py_src, register
from codefence.readiness_markup import is_template
from codefence.readiness_py import _functions, _is_body_expr, _tainted_names, route_info


def _routes(ctx):
    for fn in _functions(ctx):
        if route_info(fn, ctx):
            yield fn


def _calls(fn):
    return [n for n in ast.walk(fn) if isinstance(n, ast.Call)]


@register("CF064", py_src)
def validation(ctx):
    for fn in _routes(ctx):
        reads = [n for n in ast.walk(fn) if isinstance(n, ast.Attribute) and _is_body_expr(n)]
        if not reads:
            continue
        if any(isinstance(n, (ast.If, ast.Assert)) for n in ast.walk(fn)):
            continue
        if any(re.search(r"(?:validate|is_valid|model_validate|parse_obj|load|Schema|Form|Serializer|Input|int|float)$",
                         ctx.qual(c.func)) for c in _calls(fn)):
            continue
        yield Hit(reads[0].lineno, ctx.symbol(fn), "Handler reads request data without a visible validation step",
                  ctx.end(reads[0]))


@register("CF065", py_src)
def trusted_html(ctx):
    for fn in _functions(ctx):
        tainted = _tainted_names(fn)
        for call in _calls(fn):
            if ctx.qual(call.func) not in ("markupsafe.Markup", "flask.Markup", "django.utils.safestring.mark_safe"):
                continue
            if call.args and (_is_body_expr(call.args[0]) or ctx.qual(call.args[0]) in tainted):
                yield Hit(call.lineno, ctx.symbol(call) + ":trusted", "Request data explicitly marked as safe HTML", ctx.end(call))


@register("CF065", is_template, kind="text")
def safe_filter(ctx):
    for m in re.finditer(r"\{\{\s*request\.(\w+)[^{}|]*\|\s*safe\b", ctx.source):
        yield Hit(ctx.source.count("\n", 0, m.start())+1, "safe:" + m[1], "Request value bypasses template escaping")


@register("CF066", py_src)
def outbound(ctx):
    for fn in _routes(ctx):
        if any(re.search(r"breaker|tenacity|circuit|retry", ctx.qual(d.func if isinstance(d, ast.Call) else d))
               for d in fn.decorator_list):
            continue
        for call in _calls(fn):
            name = ctx.qual(call.func)
            if not re.fullmatch(r"(?:httpx|requests)\.(?:get|post|request|put|patch|delete)|urllib\.request\.urlopen", name):
                continue
            if any(isinstance(a, ast.Try) and a.handlers for a in ctx.ancestors(call)):
                continue
            yield Hit(call.lineno, f"{ctx.symbol(fn)}:{name}", f"{name} has no visible local failure handler", ctx.end(call))


@register("CF067", py_src)
def observability(ctx):
    for fn in _functions(ctx):
        if not (route_info(fn, ctx) or any(ctx.qual(d.func if isinstance(d, ast.Call) else d).endswith(
                (".task", ".shared_task")) for d in fn.decorator_list)):
            continue
        for call in _calls(fn):
            name = ctx.qual(call.func)
            key = ctx.symbol(fn)
            if name == "print":
                yield Hit(call.lineno, key + ":print", "Service handler writes to print instead of a service logger", ctx.end(call))
            elif re.fullmatch(r"(?:logger|log|logging)\.(info|error|warning|exception)", name) and not call.keywords:
                if not ctx.facts.any_text(r"structlog|JsonFormatter|dictConfig|correlation_id|request_id|trace_id") and not ctx.facts.truncated:
                    yield Hit(call.lineno, key + ":context", "No structured fields or request correlation visible for handler log", ctx.end(call))
        if ctx.facts.any_text(r"from prometheus_client import|import prometheus_client") and not ctx.facts.any_text(
                r"/metrics|start_http_server|make_wsgi_app|make_asgi_app|generate_latest") and not ctx.facts.truncated:
            yield Hit(fn.lineno, ctx.symbol(fn) + ":metrics", "Prometheus client present without visible metrics export")


_PII = re.compile(r"(?i)\b(email|ssn|phone|birth_date|passport_number)\b")


@register("CF068", py_src)
def privacy(ctx):
    for cls in ast.walk(ctx.tree):
        if not isinstance(cls, ast.ClassDef) or not any(ctx.qual(b).endswith(".Model") for b in cls.bases):
            continue
        if any(isinstance(n, ast.Assign) and any(_PII.fullmatch(ctx.qual(t)) for t in n.targets) for n in cls.body):
            if not ctx.facts.any_text(r"\b(retention|purge|delete|anonymize|expires_at)\b") and not ctx.facts.truncated:
                yield Hit(cls.lineno, cls.name + ":retention", "Personal field without visible retention or deletion path", ctx.end(cls))
            for call in _calls(cls):
                if ctx.qual(call.func).endswith(".ForeignKey") and ctx.qual(kw(call, "on_delete")).endswith((".DO_NOTHING", ".SET_NULL")):
                    yield Hit(call.lineno, cls.name + ":cascade", "Personal data survives related object deletion", ctx.end(call))
    for fn in _routes(ctx):
        path, _ = route_info(fn, ctx)
        if _PII.search(path or "") and not any(re.search(r"audit|log", ctx.qual(c.func)) for c in _calls(fn)):
            yield Hit(fn.lineno, ctx.symbol(fn) + ":access", "Personal-data route has no visible access log", ctx.end(fn))
    for n in ast.walk(ctx.tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and re.search(
                r"(?i)[?&](?:email|ssn|phone|passport_number)=|[<{](?:str:)?(?:email|ssn|phone)[>}]", n.value):
            yield Hit(n.lineno, ctx.symbol(n) + ":url", "Personal field in a URL parameter", ctx.end(n))


@register("CF069", py_src)
def limits(ctx):
    for call in _calls(ctx.tree):
        name = ctx.qual(call.func)
        if name in ("queue.Queue", "asyncio.Queue", "queue.LifoQueue", "queue.PriorityQueue"):
            size = call.args[0] if call.args else kw(call, "maxsize")
            if size is None or const_value(size, 1) == 0:
                yield Hit(call.lineno, ctx.symbol(call) + ":" + name, "Queue has no capacity limit", ctx.end(call))
        if name in ("threading.Thread", "asyncio.create_task") and any(
                isinstance(a, (ast.For, ast.AsyncFor, ast.While)) for a in ctx.ancestors(call)):
            fn = ctx.enclosing_function(call)
            if fn and not any(ctx.qual(c.func).endswith(("Semaphore", "join")) for c in _calls(fn)):
                yield Hit(call.lineno, ctx.symbol(call) + ":" + name, "Loop creates workers without a visible concurrency bound", ctx.end(call))
    for fn in _routes(ctx):
        seen = Counter()
        for call in _calls(fn):
            name = ctx.qual(call.func)
            if name in ("json.loads", "yaml.safe_load", "hashlib.sha256", "re.compile") and call.args and isinstance(call.args[0], ast.Name):
                k = name, call.args[0].id
                seen[k] += 1
                if seen[k] == 2:
                    yield Hit(call.lineno, f"{ctx.symbol(fn)}:{name}:{k[1]}", f"Repeated {name} on the same variable in a handler", ctx.end(call))
