"""Literal Terraform settings and Python startup configuration."""
import ast
import re

from codefence.readiness_engine import Hit, const_value, py_src, register

_TOKEN = re.compile(r'#[^\n]*|//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|[\w.-]+|[^\s]', re.S)


def _blocks(source):
    tokens = [m for m in _TOKEN.finditer(source) if not m[0].startswith(("#", "//", "/*"))]
    stack = []
    for i, token in enumerate(tokens):
        if token[0] == "{":
            stack.append(i)
        elif token[0] == "}":
            if not stack:
                raise ValueError("unexpected closing brace")
            start = stack.pop()
            resource = start >= 3 and tokens[start-3][0] == "resource"
            backend = start >= 2 and tokens[start-2][0] == "backend"
            ingress = start >= 1 and tokens[start-1][0] == "ingress"
            if resource or backend or ingress:
                kind = tokens[start-2 if resource else start-1][0].strip('"')
                name = tokens[start-1][0].strip('"')
                if ingress and stack and stack[-1] >= 2:
                    name = tokens[stack[-1]-1][0].strip('"')
                yield backend, kind, name, tokens[start+1:i], tokens[start], token
    if stack:
        raise ValueError("incomplete Terraform block")


@register("CF062", lambda p: p.endswith(".tf"), kind="text")
def terraform(ctx):
    for backend, kind, name, body, start, end in _blocks(ctx.source):
        def finding(token, field, msg, level=None, last=None):
            line = ctx.source.count("\n", 0, token.start()) + 1
            finish = ctx.source.count("\n", 0, last.start()) + 1 if last else line
            return Hit(line, f"{kind}:{name}:{field}", msg, finish, level)
        pairs = [(body[i][0], body[i+2]) for i in range(len(body)-2) if body[i+1][0] == "="]
        fields = {k: v[0] for k, v in pairs}
        if backend and kind == "s3" and "dynamodb_table" not in fields and fields.get("use_lockfile", "false") == "false":
            yield finding(start, "lock", "S3 state backend has no visible locking mechanism", "note", end)
        for field, value in pairs:
            if field == "acl" and "bucket" in kind and value[0] in ('"public-read"', '"public-read-write"'):
                yield finding(value, field, "Bucket ACL grants public access")
            if field in ("encrypted", "storage_encrypted", "encryption_enabled") and value[0] == "false":
                yield finding(value, field, "Resource explicitly disables encryption")
            if field in ("password", "master_password", "secret_key", "access_key", "client_secret") and (
                value[0].startswith('"') and value[0] != '""' and '$' not in value[0]
            ):
                yield finding(value, field, "Terraform setting contains a literal credential")
        if kind in ("ingress", "aws_vpc_security_group_ingress_rule") or (
                kind == "aws_security_group_rule" and fields.get("type") == '"ingress"'):
            low = fields.get("from_port", "")
            high = fields.get("to_port", low)
            public = any(t[0] == '"0.0.0.0/0"' for t in body)
            if public and low.isdigit() and high.isdigit() and any(int(low) <= p <= int(high) for p in (22, 3389)):
                yield finding(start, "ingress", "Public ingress includes SSH or RDP", last=end)


def _reads(ctx):
    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.Subscript) and ctx.qual(node.value) == "os.environ" and isinstance(node.ctx, ast.Load):
            key = const_value(node.slice)
        elif isinstance(node, ast.Call) and ctx.qual(node.func) in ("os.getenv", "os.environ.get") and node.args:
            key = const_value(node.args[0])
        else:
            continue
        if isinstance(key, str) and re.fullmatch(r"[A-Z_][A-Z_0-9]*", key):
            yield node, key


@register("CF063", py_src)
def environment(ctx):
    for node, key in _reads(ctx):
        example = next((p for p in (".env.example", "env.example") if ctx.facts.exists(p)), None)
        if not example:
            ctx.notes.add("CF063 environment example not assessed (missing or protected)")
        else:
            template = ctx.facts.read(example)
            if template is None:
                raise ValueError("cannot read environment example")
            if not re.search(rf"(?m)^\s*(?:export\s+)?{key}\s*=", template):
                yield Hit(node.lineno, key + ":example", f"{key} has no entry in {example}", ctx.end(node))
        parent = ctx.parents.get(id(node))
        if (isinstance(node, ast.Call) and len(node.args) == 1 and not node.keywords
                and isinstance(parent, ast.Assign) and isinstance(ctx.parents.get(id(parent)), ast.Module)
                and re.search(r"(?:^|/)(?:settings|config|main|wsgi|asgi)\.py$", ctx.path)):
            names = {t.id for t in parent.targets if isinstance(t, ast.Name)}
            if not any(isinstance(s, (ast.If, ast.Assert)) and
                       any(isinstance(n, ast.Name) and n.id in names for n in ast.walk(s.test))
                       for s in ctx.tree.body if s.lineno > node.lineno):
                yield Hit(node.lineno, key + ":startup", f"{key} read at startup without a visible check or default", ctx.end(node))
