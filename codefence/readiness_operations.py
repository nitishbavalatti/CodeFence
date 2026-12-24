"""Recovery, documentation, integrity and alerting evidence."""
import ast
import re

from codefence.readiness_config import _reads
from codefence.readiness_engine import Hit, py_src, register
from codefence.readiness_files import _mapping, is_requirements
from codefence.readiness_infra import _database, _documents, _hit, _pods, _seq, _services, _text, yaml_path
from codefence.readiness_py import _functions, route_info


@register("CF070", yaml_path, kind="text")
def persistence(ctx):
    for services in _services(ctx):
        for name, node in services.items():
            s = _mapping(node)
            if _database(_text(s.get("image"))):
                if not _seq(s.get("volumes")):
                    yield _hit(node, name + ":storage", "Database has no explicit persistent mount")
                if ctx.facts.any_path(lambda p: "backup" in p.lower()) and not any(
                        "backup" in k for k in services) and not ctx.facts.any_path(lambda p: name in p and "backup" in p):
                    yield _hit(node, name + ":backup", "Backup tooling present without a visible link to this database")
    for name, _, spec in _pods(ctx):
        persistent = {_text(v.get("name")) for v in map(_mapping, _seq(spec.get("volumes")))
                      if v.get("persistentVolumeClaim") or v.get("hostPath")}
        for c in map(_mapping, _seq(spec.get("containers"))):
            if _database(_text(c.get("image"))) and not any(
                    _text(m.get("name")) in persistent for m in map(_mapping, _seq(c.get("volumeMounts")))):
                yield _hit(c["image"], name + ":storage", "Database has no matched persistent volume in the pod spec")


@register("CF070", lambda p: p.endswith(".sh") and "backup" in p.lower(), kind="text")
def backups(ctx):
    lines = [s.partition("#")[0] for s in ctx.lines]
    for i, line in enumerate(lines, 1):
        if not re.search(r"\b(pg_dump|mysqldump|mongodump)\b", line):
            continue
        if not any(re.search(r"\b(scp|rsync|s3|gsutil|rclone)\b", s) for s in lines):
            yield Hit(i, "backup:local", "Database dump has no visible remote copy step")
        if not any(re.search(r"\b(pg_restore|mongorestore|restore|verify_restore)\b", s) for s in lines):
            yield Hit(i, "backup:restore", "Database dump has no visible restore check")


@register("CF071", py_src)
def docs(ctx):
    readme = ctx.facts.read("README.md")
    example = ctx.facts.read(".env.example") or ctx.facts.read("env.example")
    for node, key in _reads(ctx):
        if readme and re.search(r"(?im)^#+.*(?:environment|configuration)", readme) and not example and not re.search(rf"\b{key}\b", readme):
            yield Hit(node.lineno, key + ":docs", f"{key} absent from available README and no accessible example", ctx.end(node))
    contracts = {p for p in ctx.facts.paths() if p.lower().split("/")[-1] in (
        "openapi.json", "openapi.yaml", "openapi.yml", "api.md", "swagger.json")}
    if contracts and not contracts.intersection(ctx.facts.changed):
        for fn in _functions(ctx):
            info = route_info(fn, ctx)
            if info and info[0] and not info[0].startswith("/_"):
                yield Hit(fn.lineno, ctx.symbol(fn) + ":contract", "Public route changed without a matching API document change", ctx.end(fn))


@register("CF071", lambda p: p.lower() == "readme.md", kind="text")
def setup(ctx):
    if ctx.facts.any_path(lambda p: p in ("main.py", "manage.py", "app/__main__.py")) and not re.search(
            r"(?im)\b(install|setup|run|python3?|uvicorn|quickstart)\b", ctx.source):
        yield Hit(1, "readme:start", "Runnable entry point exists but README has no visible setup or run steps", len(ctx.lines))


@register("CF072", yaml_path, kind="text")
def alert_rules(ctx):
    for doc in _documents(ctx):
        for group in map(_mapping, _seq(_mapping(doc).get("groups"))):
            for node in _seq(group.get("rules")):
                rule = _mapping(node)
                name = _text(rule.get("alert")) or (_text(rule.get("title")) if rule.get("condition") else "")
                if not name:
                    continue
                if not _text(_mapping(rule.get("labels")).get("severity")):
                    yield _hit(node, name + ":severity", "Alert has no severity label")
                if not _text(_mapping(rule.get("annotations")).get("runbook_url")):
                    yield _hit(node, name + ":runbook", "Alert has no runbook URL")


@register("CF072", py_src)
def swallowed_alert(ctx):
    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.Try) and any(isinstance(c, ast.Call) and re.search(
            r"(?:^|\.)(?:send_alert|notify_oncall|page_oncall|trigger_incident)$", ctx.qual(c.func))
                for s in node.body for c in ast.walk(s)):
            for handler in node.handlers:
                if all(isinstance(s, ast.Pass) or (isinstance(s, ast.Return) and s.value is None) for s in handler.body):
                    yield Hit(handler.lineno, ctx.symbol(handler) + ":alert", "Alert delivery failure silently discarded", ctx.end(handler))


@register("CF073", is_requirements, kind="text")
def hashes(ctx):
    if not re.search(r"(?m)^\s*--require-hashes\b|^[^#\n]*--hash=", ctx.source):
        return
    for m in re.finditer(r"(?m)^([A-Za-z0-9_.-]+)==(?:[^\n]*\\\n)*[^\n]*$", ctx.source):
        if "--hash=" not in m[0].partition("#")[0]:
            yield Hit(ctx.source.count("\n", 0, m.start())+1, m[1], "Pinned requirement lacks a hash in a hash-checking file")


@register("CF073", lambda p: p.endswith("package-lock.json"), kind="text")
def lock_integrity(ctx):
    import json
    entries = json.loads(ctx.source).get("packages", {})
    for name, entry in entries.items():
        if name and entry.get("resolved", "").startswith("https://") and not entry.get("integrity"):
            match = re.search(re.escape(json.dumps(name)) + r"\s*:", ctx.source)
            if match:
                yield Hit(ctx.source.count("\n", 0, match.start())+1, name, "Remote lockfile entry lacks integrity metadata")
