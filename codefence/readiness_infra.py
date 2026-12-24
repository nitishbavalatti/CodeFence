"""Deployment and release evidence. Never include configuration values in messages."""
import re

import yaml

from codefence.readiness_engine import Hit, register
from codefence.readiness_files import _mapping, is_workflow


def yaml_path(path):
    return path.endswith((".yaml", ".yml"))


def _seq(node):
    return node.value if isinstance(node, yaml.SequenceNode) else ()


def _text(node):
    return node.value if isinstance(node, yaml.ScalarNode) else ""


def _hit(node, key, detail, level=None):
    return Hit(node.start_mark.line + 1, key, detail, max(node.start_mark.line + 1,
               node.end_mark.line + bool(node.end_mark.column)), level)


def _documents(ctx):
    if not hasattr(ctx, "_documents"):
        ctx._documents = list(yaml.compose_all(ctx.source, Loader=yaml.SafeLoader))
    return ctx._documents


def _pods(ctx):
    for doc in _documents(ctx):
        root = _mapping(doc)
        kind = _text(root.get("kind"))
        if not root.get("apiVersion") or kind not in {
            "Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"
        }:
            continue
        spec = _mapping(root.get("spec"))
        if kind == "CronJob":
            spec = _mapping(_mapping(spec.get("jobTemplate")).get("spec"))
        if kind != "Pod":
            spec = _mapping(_mapping(spec.get("template")).get("spec"))
        name = _text(_mapping(root.get("metadata")).get("name")) or kind
        yield name, kind, spec


def _unsafe_context(security, key):
    for field, value in (("privileged", "true"), ("runAsUser", "0"), ("runAsNonRoot", "false")):
        node = security.get(field)
        if _text(node).lower() == value:
            yield _hit(node, f"{key}:{field}", f"Pod security context explicitly sets {field} to {value}")


_SECRET = re.compile(r"(?i)(?:password|passwd|secret|token|api_?key|private_key)$")


def _literal(key, value):
    return _SECRET.search(key) and value and not value.startswith(("$", "{{", "vault:", "ref+"))


@register("CF057", yaml_path, kind="text")
def pod_security(ctx):
    for name, _, spec in _pods(ctx):
        if _text(spec.get("hostNetwork")).lower() == "true":
            yield _hit(spec["hostNetwork"], name + ":hostNetwork", "Pod shares the host network")
        yield from _unsafe_context(_mapping(spec.get("securityContext")), name)
        for section in ("containers", "initContainers", "ephemeralContainers"):
            for node in _seq(spec.get(section)):
                c = _mapping(node)
                key = name + ":" + _text(c.get("name"))
                yield from _unsafe_context(_mapping(c.get("securityContext")), key)
                for env in map(_mapping, _seq(c.get("env"))):
                    var = _text(env.get("name"))
                    if _literal(var, _text(env.get("value"))):
                        yield _hit(env["value"], key + ":" + var, "Sensitive environment setting uses a literal")


@register("CF058", yaml_path, kind="text")
def pod_resources(ctx):
    for name, kind, spec in _pods(ctx):
        for node in _seq(spec.get("containers")):
            c = _mapping(node)
            key = name + ":" + _text(c.get("name"))
            if _text(c.get("image")).endswith(":latest"):
                yield _hit(c["image"], key + ":latest", "Container image uses the mutable latest tag")
            resources = _mapping(c.get("resources"))
            for field in ("limits", "requests"):
                if not _mapping(resources.get(field)):
                    yield _hit(node, key + ":" + field, "Container has no explicit resource " + field)
            if kind not in ("Job", "CronJob") and c.get("ports"):
                for field in ("readinessProbe", "livenessProbe"):
                    if not _mapping(c.get(field)):
                        yield _hit(node, key + ":" + field, "Port-serving container lacks " + field)


def _services(ctx):
    if not re.search(r"(?:^|/)(?:docker-)?compose(?:[.-][^/]+)?\.ya?ml$", ctx.path):
        return
    for doc in _documents(ctx):
        yield _mapping(_mapping(doc).get("services"))


def _names(node):
    return set(_mapping(node)) | {_text(n) for n in _seq(node)} | {_text(node)} - {""}


def _environment(node):
    for k, v in _mapping(node).items():
        yield k, _text(v), v
    for item in _seq(node):
        k, _, v = _text(item).partition("=")
        yield k, v, item


def _database(image):
    return re.search(r"(?i)(?:^|/)(postgres|mysql|mariadb|mongo|redis|cassandra)(?:[:@]|$)", image)


@register("CF059", yaml_path, kind="text")
def compose_security(ctx):
    for services in _services(ctx):
        for name, node in services.items():
            svc = _mapping(node)
            if _text(svc.get("privileged")).lower() == "true":
                yield _hit(svc["privileged"], name + ":privileged", "Compose service runs privileged")
            for k, v, loc in _environment(svc.get("environment")):
                if _literal(k, v):
                    yield _hit(loc, name + ":" + k, "Sensitive Compose setting uses a literal")
            if _database(_text(svc.get("image"))):
                for port in _seq(svc.get("ports")):
                    fields = _mapping(port)
                    if re.fullmatch(r"(?:0\.0\.0\.0:)?\d+:\d+(?:/tcp)?", _text(port)) or (
                        fields.get("published") and _text(fields.get("host_ip")) in ("", "0.0.0.0")
                    ):
                        yield _hit(port, name + ":published", "Database port published on all interfaces")


@register("CF060", yaml_path, kind="text")
def compose_health(ctx):
    for services in _services(ctx):
        needed = set().union(*(_names(_mapping(s).get("depends_on")) for s in services.values()))
        for name in sorted(needed & services.keys()):
            health = _mapping(_mapping(services[name]).get("healthcheck"))
            if not health or _text(health.get("disable")).lower() == "true":
                yield _hit(services[name], name + ":health", "Another service depends on this service without a visible healthcheck")


def _jobs(ctx):
    for doc in _documents(ctx):
        yield _mapping(_mapping(doc).get("jobs"))


def _steps_text(job, key):
    return "\n".join(_text(_mapping(s).get(key)) for s in _seq(job.get("steps")))


@register("CF061", is_workflow, kind="text")
def release_gates(ctx):
    for jobs in _jobs(ctx):
        tests = {k for k, v in jobs.items() if re.search(r"(?i)\b(?:pytest|npm test|go test)\b",
                 _steps_text(_mapping(v), "run")) or re.fullmatch(r"(?i)tests?", k)}
        for key, node in jobs.items():
            job = _mapping(node)
            runs = _steps_text(job, "run")
            uses = _steps_text(job, "uses")
            if re.search(r"(?i)(?:^|[-_ ])deploy(?:$|[-_ ])", key) or re.search(r"\b(?:kubectl apply|helm upgrade)\b", runs):
                if not job.get("environment"):
                    yield _hit(node, key + ":approval", "Deployment job declares no approval environment")
                if tests - {key} and not tests.intersection(_names(job.get("needs"))):
                    yield _hit(node, key + ":tests", "Deployment has no direct dependency on a detected test job")
                if re.search(r"\b(?:migrate|alembic upgrade)\b", runs) and not re.search(
                        r"(?i)\b(?:backup|rollback|pg_dump|mysqldump)\b", runs + uses):
                    yield _hit(node, key + ":migration", "Deployment migrates data without a visible backup or rollback step")
            if re.search(r"actions/upload-artifact@|pypa/gh-action-pypi-publish@", uses) and not re.search(
                    r"attest-build-provenance|actions/attest@|slsa|cosign", uses + runs):
                yield _hit(node, key + ":provenance", "Published artifact has no visible provenance step in this job")
