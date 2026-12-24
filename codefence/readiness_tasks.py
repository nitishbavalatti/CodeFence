"""Django transaction scope, broker-backed consumers and metered clients."""
import ast

from codefence.readiness_engine import FileCtx, Hit, const_value, kw, py_src, register
from codefence.readiness_py import _loop_vars_around


def _atomic(ctx, expr):
    target = expr.func if isinstance(expr, ast.Call) else expr
    return ctx.qual(target) == "django.db.transaction.atomic"


def _inside_transaction(ctx, call):
    child = call
    for parent in ctx.ancestors(call):
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return child in parent.body and any(_atomic(ctx, d) for d in parent.decorator_list)
        if isinstance(parent, ast.Lambda):
            return False
        if isinstance(parent, ast.With) and child in parent.body:
            if any(_atomic(ctx, item.context_expr) for item in parent.items):
                return True
        child = parent
    return False


@register("CF052", py_src)
def premature_dispatch(ctx: FileCtx):
    assert ctx.tree is not None
    for node in ast.walk(ctx.tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        if node.func.attr not in ("delay", "apply_async") or not _inside_transaction(ctx, node):
            continue
        target = ctx.qual(node.func)
        if target:
            yield Hit(node.lineno, f"{ctx.symbol(node)}:{target}",
                      f"{target} dispatches inside a Django atomic transaction", ctx.end(node))


_BROKER = r"(?im)^\s*(?:CELERY_BROKER_URL|broker_url|BROKER_URL)\s*="
_RETRY = r"(?im)^\s*(?:CELERY_TASK_ANNOTATIONS|task_annotations|task_queues|CELERY_TASK_QUEUES)\s*=[^\n]*(?:max_retries|dead.letter)"


@register("CF053", py_src)
def consumer_policy(ctx: FileCtx):
    assert ctx.tree is not None
    for fn in ast.walk(ctx.tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in fn.decorator_list:
            expr = dec.func if isinstance(dec, ast.Call) else dec
            if ctx.qual(expr) not in ("celery.shared_task", "celery.app.shared_task"):
                continue
            if not ctx.facts.any_text(_BROKER) or ctx.facts.truncated or ctx.facts.any_text(_RETRY):
                continue
            if isinstance(dec, ast.Call) and any(k.arg in (None, "max_retries", "base", "retry_kwargs")
                                                for k in dec.keywords):
                continue
            if any(isinstance(n, ast.Call) and kw(n, "max_retries") for n in ast.walk(fn)):
                continue
            yield Hit(dec.lineno, ctx.symbol(fn), "Celery broker configured, no explicit retry bound or "
                      "dead-letter policy found for this shared task", fn.lineno)


_CLIENTS = {"openai.OpenAI": "openai", "openai.AsyncOpenAI": "openai",
            "anthropic.Anthropic": "anthropic", "anthropic.AsyncAnthropic": "anthropic"}
_METHODS = {"openai": {"chat.completions.create", "embeddings.create", "responses.create"},
            "anthropic": {"messages.create"}, "bedrock": {"invoke_model", "converse"}}


def _metered_calls(ctx):
    clients = {}
    for node in ast.walk(ctx.tree):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or not isinstance(node.value, ast.Call):
            continue
        call = node.value
        constructor = ctx.qual(call.func)
        provider = _CLIENTS.get(constructor)
        if constructor == "boto3.client" and const_value(call.args[0] if call.args else kw(call, "service_name")) == "bedrock-runtime":
            provider = "bedrock"
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if provider and ctx.qual(target):
                clients[ctx.enclosing_function(node), ctx.qual(target)] = provider
    for call in ast.walk(ctx.tree):
        if not isinstance(call, ast.Call):
            continue
        name = ctx.qual(call.func)
        for provider, methods in _METHODS.items():
            for method in methods:
                prefix, sep, _ = name.rpartition("." + method)
                if not sep:
                    continue
                bound = clients.get((ctx.enclosing_function(call), prefix), clients.get((None, prefix)))
                if bound == provider or (prefix == "openai" and provider == "openai" and prefix in ctx.aliases.values()):
                    yield call, name, method


@register("CF054", py_src)
def paid_loop(ctx: FileCtx):
    for call, name, _ in _metered_calls(ctx):
        variables = _loop_vars_around(ctx, call)
        if any(isinstance(n, ast.Name) and n.id in variables for arg in [*call.args, *call.keywords]
               for n in ast.walk(arg)):
            yield Hit(call.lineno, f"{ctx.symbol(call)}:{name}", f"{name} uses a loop item per request", ctx.end(call))


@register("CF055", py_src)
def output_limit(ctx: FileCtx):
    for call, name, method in _metered_calls(ctx):
        if method not in ("chat.completions.create", "messages.create", "responses.create"):
            continue
        if any(k.arg is None or (k.arg in ("max_tokens", "max_completion_tokens", "max_output_tokens")
                                 and const_value(k.value, True) is not None) for k in call.keywords):
            continue
        yield Hit(call.lineno, f"{ctx.symbol(call)}:{name}", f"{name} has no explicit output token cap", ctx.end(call))
