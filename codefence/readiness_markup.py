"""Static accessibility evidence in HTML and Jinja start tags and descendants."""
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import PurePosixPath
import re

from codefence.readiness_engine import Hit, register

_SKIP = {"build", "dist", "vendor", "node_modules", "htmlcov"}
_VOID = set("area base br col embed hr img input link meta param source track wbr".split())


def is_template(path):
    p = PurePosixPath(path.lower().replace("\\", "/"))
    return p.suffix in {".html", ".htm", ".jinja", ".jinja2", ".j2"} and _SKIP.isdisjoint(p.parts[:-1])


@dataclass
class Element:
    tag: str
    attrs: dict
    line: int
    end: int
    named: bool = False
    icon: bool = False
    wrapped: bool = False


class Markup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.labels = set()
        self.stack = []
        self.elements = []

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "").strip() for k, v in attrs}
        line = self.getpos()[0]
        e = Element(tag, a, line, line + self.get_starttag_text().count("\n"))
        e.named = bool(a.get("aria-label") or a.get("aria-labelledby") or a.get("title"))
        if tag == "label" and a.get("for"):
            self.labels.add(a["for"])
        if len(self.stack) > 256:
            raise ValueError("markup nesting limit exceeded")
        e.wrapped = any(p.tag == "label" and not p.attrs.get("for") for p in self.stack)
        if tag in ("svg", "i", "img") or "icon" in a.get("class", "").lower():
            for parent in self.stack:
                if parent.tag in ("button", "a"):
                    parent.icon = True
                    if a.get("aria-hidden") != "true" and (e.named or a.get("alt")):
                        parent.named = True
        self.elements.append(e)
        if tag not in _VOID:
            self.stack.append(e)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in _VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if not data.strip():
            return
        for e in reversed(self.stack):
            if e.attrs.get("aria-hidden") == "true" or e.tag in ("script", "style"):
                break
            if e.tag in ("a", "button"):
                e.named = True


def _issues(e, labels):
    a = e.attrs
    if e.tag == "img" and "alt" not in a:
        yield "missing alt"
    if e.tag == "html" and not a.get("lang"):
        yield "missing lang"
    if e.tag in ("textarea", "select", "input") and not (e.wrapped or e.named or a.get("id") in labels):
        if e.tag != "input" or a.get("type", "").lower() not in ("hidden", "button", "submit", "reset", "image"):
            yield "missing label"
    if e.tag in ("a", "button") and e.icon and not e.named:
        yield "unnamed icon"
    if re.fullmatch(r"\+?0*[1-9][0-9]*", a.get("tabindex", "")):
        yield "positive tabindex"


@register("CF056", is_template, kind="text")
def markup(ctx):
    parser = Markup()
    parser.feed(re.sub(r"\{#.*?#\}", lambda m: "\n" * m[0].count("\n"), ctx.source, flags=re.S))
    parser.close()
    for e in parser.elements:
        for issue in _issues(e, parser.labels):
            identity = next((e.attrs[k] for k in ("id", "name", "class", "type") if e.attrs.get(k)), "")
            yield Hit(e.line, f"{e.tag}:{identity}:{issue}", f"<{e.tag}> has {issue}", e.end)
