"""
Production-readiness checks over non-Python files: dependency manifests (5.14), and, in later batches, Dockerfiles,
CI workflows, settings and templates (5.10 / 5.11 / 5.15 / 5.19). They are text/JSON/YAML checks registered exactly
like the AST checks in readiness_py.py (see readiness_engine.py for the shared rules).
"""

from __future__ import annotations

import json
import posixpath
import re
from typing import Iterator

from codefence.readiness_engine import FileCtx, Hit, register


def _base(path: str) -> str:
    return posixpath.basename(path.replace("\\", "/"))


def _dir(path: str) -> str:
    d = posixpath.dirname(path.replace("\\", "/"))
    return d


def _join(d: str, name: str) -> str:
    return f"{d}/{name}" if d else name


def is_requirements(path: str) -> bool:
    return bool(re.fullmatch(r"requirements[-_.\w]*\.txt", _base(path)))


def is_dockerfile(path: str) -> bool:
    b = _base(path)
    return b == "Dockerfile" or b.startswith("Dockerfile.") or b.endswith(".dockerfile")


def is_workflow(path: str) -> bool:
    p = path.replace("\\", "/")
    return bool(re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", p))


def is_shell(path: str) -> bool:
    return path.endswith(".sh")


def _is_application(ctx: FileCtx) -> bool:
    """Evidence that this repository ships a deployable application (so exact pins / lock files matter), rather than
    a library whose consumers resolve its dependencies."""
    f = ctx.facts
    return bool(f.serves_web or f.exists("Dockerfile") or f.exists("Procfile") or f.exists("docker-compose.yml")
                or f.exists("docker-compose.yaml") or f.exists("compose.yaml"))


# ---- CF037 unpinned-requirement ---------------------------------------------------------------------------------

_REQ_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
_DEV_REQ = re.compile(r"(?i)(dev|test|docs?|lint|ci|typing|style)")


@register("CF037", is_requirements, kind="text")
def check_unpinned_requirement(ctx: FileCtx) -> Iterator[Hit]:
    if _DEV_REQ.search(_base(ctx.path)) or not _is_application(ctx):
        return
    for n, raw in enumerate(ctx.lines, 1):
        line = raw.split(" #")[0].strip()
        if not line or line.startswith(("#", "-", "git+", "http://", "https://", ".", "/")) or "--hash" in line:
            continue
        m = _REQ_LINE.match(line)
        if not m:
            continue
        name, spec = m.group(1), m.group(3).split(";")[0].strip()
        if "==" in spec or "===" in spec or spec.startswith("@") or "~=" in spec:
            continue
        if re.search(r"(<=|<)\s*\d", spec):
            continue                                        # has an upper bound
        yield Hit(n, f"requirement:{name.lower()}",
                  f"'{name}' is not pinned to an exact version" + (f" ({spec})" if spec else ""), n)


# ---- CF038 missing-lockfile -------------------------------------------------------------------------------------

_NODE_LOCKS = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lockb", "bun.lock")


@register("CF038", lambda p: _base(p) in ("package.json", "Pipfile", "pyproject.toml"), kind="text")
def check_missing_lockfile(ctx: FileCtx) -> Iterator[Hit]:
    base, d = _base(ctx.path), _dir(ctx.path)
    end = max(len(ctx.lines), 1)

    def missing(*names: str) -> bool:
        return not any(ctx.facts.exists(_join(d, n)) for n in names)

    if base == "package.json":
        data = json.loads(ctx.source or "{}")
        if not isinstance(data, dict):
            return
        deps = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
        scripts = data.get("scripts") or {}
        is_app = data.get("private") is True or any(k in scripts for k in ("start", "build", "dev"))
        if deps and is_app and missing(*_NODE_LOCKS):
            yield Hit(1, "package.json:no-lockfile", "package.json declares dependencies for an application but no "
                      "lock file (package-lock.json, yarn.lock, pnpm-lock.yaml) is committed beside it", end)
    elif base == "Pipfile":
        if missing("Pipfile.lock") and _is_application(ctx):
            yield Hit(1, "Pipfile:no-lockfile", "Pipfile has no committed Pipfile.lock", end)
    else:
        for marker, lock, label in (("[tool.poetry]", "poetry.lock", "Poetry"), ("[tool.uv]", "uv.lock", "uv"),
                                    ("[tool.pdm]", "pdm.lock", "PDM")):
            if marker in ctx.source and missing(lock) and _is_application(ctx):
                yield Hit(1, f"pyproject:{lock}", f"this {label} project has no committed {lock}", end)


# ---- CF039 insecure-package-source ------------------------------------------------------------------------------

_SOURCE_PATTERNS: list[tuple[str, re.Pattern[str], str, str]] = [
    ("http-index", re.compile(r"(?i)(--index-url|--extra-index-url|(?<!\S)-i|--registry|\bregistry\s*=)[=\s]+http://"),
     "a package index is reached over plain HTTP", "warning"),
    ("http-vcs", re.compile(r"(?i)\bgit\+http://|^\s*http://\S+\.(whl|tar\.gz|zip)"),
     "a dependency is downloaded over plain HTTP", "warning"),
    ("trusted-host", re.compile(r"(?i)--trusted-host|PIP_TRUSTED_HOST"),
     "pip is told to trust a host without TLS verification", "warning"),
    ("tls-off", re.compile(r"(?i)strict-ssl\s*[= ]\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|--no-check-certificate|"
                           r"\bcurl\b[^|;&\n]*\s(-k|--insecure)\b|http\.sslVerify\s+false|GIT_SSL_NO_VERIFY|npm_config_strict_ssl\s*=\s*false"),
     "TLS certificate verification is switched off while fetching packages or code", "warning"),
    ("extra-index", re.compile(r"(?i)--extra-index-url"),
     "an extra package index is configured: a public package with the same name as a private one can win (dependency confusion)",
     "note"),
]


@register("CF039", lambda p: is_requirements(p) or is_dockerfile(p) or is_shell(p) or is_workflow(p)
          or _base(p) in ("pip.conf", ".npmrc", "Makefile"), kind="text")
def check_insecure_package_source(ctx: FileCtx) -> Iterator[Hit]:
    for n, raw in enumerate(ctx.lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        for key, rx, what, level in _SOURCE_PATTERNS:
            if rx.search(line):
                if key == "http-index" and rx.search(line) and re.search(r"(?i)--extra-index-url[=\s]+http://", line):
                    pass
                yield Hit(n, f"source:{key}", f"{what}: {line[:90]}", n, level)


# ================================================================================================ 5.10 Dockerfile

class _Instr:
    __slots__ = ("line", "end", "op", "args")

    def __init__(self, line: int, end: int, op: str, args: str):
        self.line, self.end, self.op, self.args = line, end, op.upper(), args


def parse_dockerfile(lines: list[str]) -> list[_Instr]:
    """Instructions with `\\` continuations joined and comments dropped (line = first physical line)."""
    out: list[_Instr] = []
    i = 0
    while i < len(lines):
        raw = lines[i]
        if not raw.strip() or raw.lstrip().startswith("#"):
            i += 1
            continue
        start, text = i, raw.rstrip()
        while text.endswith("\\") and i + 1 < len(lines):
            i += 1
            nxt = lines[i].strip()
            text = text[:-1].rstrip() + " " + ("" if nxt.startswith("#") else nxt)
        op, _, args = text.strip().partition(" ")
        out.append(_Instr(start + 1, i + 1, op, args.strip()))
        i += 1
    return out


_SAFE_BASE = re.compile(r"(?i)(unprivileged|nonroot|distroless|chainguard|rootless|bitnami)")


def _from_parts(args: str) -> tuple[str, str | None]:
    """(image, stage alias) of a FROM instruction (platform flags dropped)."""
    toks = [t for t in args.split() if not t.startswith("--")]
    image = toks[0] if toks else ""
    alias = toks[2] if len(toks) >= 3 and toks[1].lower() == "as" else None
    return image, alias


@register("CF044", is_dockerfile, kind="text")
def check_container_root(ctx: FileCtx) -> Iterator[Hit]:
    instrs = parse_dockerfile(ctx.lines)
    froms = [i for i, ins in enumerate(instrs) if ins.op == "FROM"]
    if not froms:
        return
    last = instrs[froms[-1]]
    image, _alias = _from_parts(last.args)
    if image.lower() == "scratch" or _SAFE_BASE.search(image):
        return
    user = None
    for ins in instrs[froms[-1] + 1:]:
        if ins.op == "USER":
            user = ins.args.split(":")[0].strip().strip('"').lower()
    if user is None or user in ("root", "0"):
        yield Hit(last.line, "final-stage:root",
                  "the final stage of this Dockerfile runs as root (" + ("no USER instruction" if user is None else f"USER {user}")
                  + "): a compromise of the app is a root compromise of the container", max(ins.end for ins in instrs))


@register("CF045", is_dockerfile, kind="text")
def check_unpinned_base_image(ctx: FileCtx) -> Iterator[Hit]:
    stages: set[str] = set()
    for ins in parse_dockerfile(ctx.lines):
        if ins.op != "FROM":
            continue
        image, alias = _from_parts(ins.args)
        if alias:
            stages.add(alias.lower())
        if not image or image.lower() == "scratch" or image.lower() in stages or "$" in image or "@sha256:" in image:
            continue
        name = image.rsplit("/", 1)[-1]
        tag = name.split(":", 1)[1] if ":" in name else None
        if tag is None or tag.lower() == "latest":
            yield Hit(ins.line, f"base:{image}", f"base image '{image}' " + ("has no tag (defaults to latest)" if tag is None
                      else "uses the moving 'latest' tag") + ": builds are not reproducible", ins.end)


_REMOTE_EXEC = [
    ("pipe-to-shell", re.compile(r"(?i)\b(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b")),
    ("process-substitution", re.compile(r"(?i)\b(ba|z)?sh\s+<\(\s*(curl|wget)\b")),
    ("command-substitution", re.compile(r"(?i)\b(ba|z)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)\b")),
    ("powershell-iex", re.compile(r"(?i)\biex\b.*\b(iwr|invoke-webrequest|downloadstring)\b")),
]


@register("CF046", lambda p: is_dockerfile(p) or is_shell(p) or is_workflow(p) or _base(p) == "Makefile", kind="text")
def check_remote_script_execution(ctx: FileCtx) -> Iterator[Hit]:
    docker = is_dockerfile(ctx.path)
    for n, raw in enumerate(ctx.lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        for key, rx in _REMOTE_EXEC:
            if rx.search(line):
                yield Hit(n, f"remote-exec:{key}", f"downloaded code is executed without verification: {line[:90]}", n)
                break
        else:
            if docker and re.match(r"(?i)ADD\s+(--[^\s]+\s+)*https?://", line) and "--checksum" not in line.lower():
                yield Hit(n, "remote-exec:add-url", f"ADD fetches a remote file without a checksum: {line[:90]}", n)


@register("CF051", is_dockerfile, kind="text")
def check_missing_health_endpoint(ctx: FileCtx) -> Iterator[Hit]:
    f = ctx.facts
    if f.truncated or not f.serves_web:
        return
    if any(ins.op == "HEALTHCHECK" for ins in parse_dockerfile(ctx.lines)):
        return
    if f.any_text(r"""['"]/?(health|healthz|ready|readyz|livez|live|ping|_health|status)['"/]""", include_tests=False):
        return
    for p in f.paths():
        if re.search(r"\.ya?ml$", p) and not p.startswith(".github/"):
            t = f.read(p) or ""
            if re.search(r"(livenessProbe|readinessProbe|startupProbe|healthcheck)", t):
                return
    yield Hit(1, "dockerfile:no-health", "this web service is containerised but nothing checks that it is alive: no HEALTHCHECK, "
              "no health route and no liveness/readiness probe in any manifest", max(len(ctx.lines), 1))


# ================================================================================================ 5.11 GitHub workflows

def _compose(source: str):
    import yaml

    return yaml.compose(source, Loader=yaml.SafeLoader)


def _mapping(node) -> dict:
    """{key string: value node} of a YAML mapping node (empty for anything else)."""
    import yaml

    if not isinstance(node, yaml.MappingNode):
        return {}
    return {k.value: v for k, v in node.value if isinstance(k, yaml.ScalarNode)}


def _steps(root) -> Iterator[tuple[str, object]]:
    import yaml

    for job_name, job in _mapping(_mapping(root).get("jobs")).items():
        steps = _mapping(job).get("steps")
        if isinstance(steps, yaml.SequenceNode):
            for step in steps.value:
                yield job_name, step


_UNTRUSTED = re.compile(
    r"github\.head_ref|github\.event\.(issue\.(title|body)|pull_request\.(title|body|head\.(ref|label)|head\.repo\.default_branch)"
    r"|comment\.body|review\.body|review_comment\.body|discussion\.(title|body)|pages\.[^}]*page_name"
    r"|commits\.[^}]*\.(message|author\.(name|email))|head_commit\.(message|author\.(name|email))"
    r"|workflow_run\.(head_branch|head_commit\.message|display_title)|release\.(name|body))"
)
_EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.S)


def _scalar_line(node, offset_text: str) -> int:
    block = getattr(node, "style", None) in ("|", ">")
    return node.start_mark.line + 1 + (1 if block else 0) + offset_text.count("\n")


@register("CF047", is_workflow, kind="text")
def check_workflow_injection(ctx: FileCtx) -> Iterator[Hit]:
    import yaml

    root = _compose(ctx.source)
    for job, step in _steps(root):
        fields = _mapping(step)
        targets = []
        if "run" in fields:
            targets.append(fields["run"])
        uses = fields.get("uses")
        if isinstance(uses, yaml.ScalarNode) and uses.value.startswith("actions/github-script"):
            script = _mapping(fields.get("with")).get("script")
            if script is not None:
                targets.append(script)
        for node in targets:
            if not isinstance(node, yaml.ScalarNode):
                continue
            for m in _EXPR.finditer(node.value):
                expr = m.group(1).strip()
                if _UNTRUSTED.search(expr):
                    yield Hit(_scalar_line(node, node.value[:m.start()]), f"{job}:{expr}",
                              f"job '{job}' pastes attacker-controllable '{expr}' into a script: a crafted value runs commands "
                              f"with the workflow's token and secrets", _scalar_line(node, node.value[:m.end()]))


_MUTABLE_REFS = {"main", "master", "dev", "develop", "latest", "head", "trunk", "edge", "nightly"}


@register("CF048", is_workflow, kind="text")
def check_mutable_action_ref(ctx: FileCtx) -> Iterator[Hit]:
    import yaml

    root = _compose(ctx.source)
    for _job, step in _steps(root):
        uses = _mapping(step).get("uses")
        if not isinstance(uses, yaml.ScalarNode) or "@" not in uses.value or uses.value.startswith(("./", "docker://")):
            continue
        action, _, ref = uses.value.partition("@")
        owner = action.split("/")[0]
        line = uses.start_mark.line + 1
        if re.fullmatch(r"[0-9a-f]{40}", ref):
            continue
        if ref.lower() in _MUTABLE_REFS:
            yield Hit(line, f"uses:{uses.value}", f"'{uses.value}' follows a branch: its code can change at any time",
                      line, "warning")
        elif owner not in ("actions", "github"):
            yield Hit(line, f"uses:{uses.value}", f"third-party action '{uses.value}' is pinned to a tag, which its owner can "
                      f"move; pin the full commit SHA", line, "note")


def _triggers(root) -> set[str]:
    import yaml

    on = _mapping(root).get("on")
    if on is None:
        # PyYAML (YAML 1.1) turns the bare key `on` into a boolean on load, but compose() keeps the text.
        on = _mapping(root).get("true")
    if isinstance(on, yaml.ScalarNode):
        return {on.value}
    if isinstance(on, yaml.SequenceNode):
        return {n.value for n in on.value if isinstance(n, yaml.ScalarNode)}
    return set(_mapping(on))


@register("CF049", is_workflow, kind="text")
def check_workflow_permissions(ctx: FileCtx) -> Iterator[Hit]:
    import yaml

    root = _compose(ctx.source)

    def walk(node) -> Iterator[object]:
        yield node
        if isinstance(node, yaml.MappingNode):
            for _k, v in node.value:
                yield from walk(v)
        elif isinstance(node, yaml.SequenceNode):
            for v in node.value:
                yield from walk(v)

    for key_node, value in (root.value if isinstance(root, yaml.MappingNode) else []):
        if isinstance(key_node, yaml.ScalarNode) and key_node.value == "permissions" and isinstance(value, yaml.ScalarNode) \
                and value.value == "write-all":
            yield Hit(value.start_mark.line + 1, "permissions:write-all", "the workflow grants permissions: write-all: "
                      "every scope is writable by every step", value.start_mark.line + 1, "warning")
    for _job, job in _mapping(_mapping(root).get("jobs")).items():
        perm = _mapping(job).get("permissions")
        if isinstance(perm, yaml.ScalarNode) and perm.value == "write-all":
            yield Hit(perm.start_mark.line + 1, f"{_job}:permissions:write-all", f"job '{_job}' grants permissions: "
                      f"write-all", perm.start_mark.line + 1, "warning")
    if "pull_request_target" in _triggers(root):
        for job, step in _steps(root):
            fields = _mapping(step)
            uses = fields.get("uses")
            if isinstance(uses, yaml.ScalarNode) and uses.value.startswith("actions/checkout"):
                ref = _mapping(fields.get("with")).get("ref")
                if isinstance(ref, yaml.ScalarNode) and re.search(r"github\.event\.pull_request\.head|github\.head_ref", ref.value):
                    yield Hit(ref.start_mark.line + 1, f"{job}:pull_request_target-checkout-head",
                              f"job '{job}' runs on pull_request_target and checks out the pull request's own code: untrusted "
                              f"code runs with a write token and secrets", ref.start_mark.line + 1, "error")


# ================================================================================================ 5.15 configuration

@register("CF050", lambda p: p.endswith(".py") and not _is_test_path(p), kind="py")
def check_insecure_config(ctx: FileCtx) -> Iterator[Hit]:
    import ast

    from codefence.readiness_engine import const_value, is_true, str_values
    from codefence.readiness_py import _dev_like, _looks_sensitive, iter_settings

    assert ctx.tree is not None
    for name, value, setting_node in iter_settings(ctx):
        if _dev_like(ctx, setting_node):
            continue
        if name in ("DEBUG", "debug") and is_true(value):
            yield Hit(setting_node.lineno, "setting:DEBUG", "DEBUG is True in a settings module that is not marked as development: "
                      "debug pages expose source, settings and secrets", ctx.end(setting_node))
        elif name == "ALLOWED_HOSTS" and "*" in str_values(value):
            yield Hit(setting_node.lineno, "setting:ALLOWED_HOSTS", "ALLOWED_HOSTS contains '*': host-header attacks are not blocked",
                      ctx.end(setting_node))
    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Attribute) and t.attr == "debug" for t in node.targets) \
                and is_true(node.value) and not _dev_like(ctx, node):
            yield Hit(node.lineno, "setting:app.debug", "app.debug is set to True outside development settings", ctx.end(node))
        if isinstance(node, ast.Call) and len(node.args) >= 2 and ctx.qual(node.func) in ("os.environ.get", "os.getenv", "environ.get"):
            var, default = const_value(node.args[0]), node.args[1]
            if isinstance(var, str) and isinstance(default, ast.Constant) and isinstance(default.value, str) and default.value \
                    and (_looks_sensitive(var) or re.search(r"(?i)(secret|password|api_?key|private_key)", var)):
                yield Hit(node.lineno, f"{ctx.symbol(node)}:env-default:{var}", f"{var} falls back to a hard-coded value when "
                          f"the variable is unset: a missing setting silently ships a known secret", ctx.end(node))


def _is_test_path(path: str) -> bool:
    from codefence.readiness_engine import is_test_file

    return is_test_file(path)
