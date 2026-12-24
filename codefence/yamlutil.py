"""
Bounded YAML loading for files an AI agent can write.

`.codefence/policy.yaml` and `.codefence/exceptions.yaml` are parsed from the
working tree, and `.codefence/` is excluded from the diff. A YAML "alias bomb"
-- a few hundred bytes of anchors and aliases -- loads instantly (the aliases
share structure) but expands to billions of nodes the moment anything walks,
compares, copies or re-serialises it; `cf ignore` re-serialises the exceptions
file with `safe_dump`, which expands every alias.

So the document is first checked on the parser's EVENT stream, which never
expands anything: size, node count, nesting depth and alias count are bounded,
and only then is it loaded. Real policy files use no aliases at all, so the
limits are generous for legitimate use and fatal for a bomb.
"""

from __future__ import annotations

import yaml

MAX_BYTES = 256 * 1024
MAX_NODES = 20_000
MAX_DEPTH = 100
MAX_ALIASES = 10


class YamlTooComplex(ValueError):
    """The document exceeds a size / nesting / alias limit (not a YAML syntax error)."""


def decode_config_bytes(data: bytes) -> str:
    """Text of a config file, whatever an editor or an agent saved it as: UTF-8 (with or without a
    BOM), UTF-16 with a BOM (Windows editors), anything else decoded leniently. Never raises: a
    decoding problem must surface as an ordinary 'invalid policy' (REJECT), not as a crash that
    takes down every command, including the live permission hooks."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16")
        except UnicodeError:
            pass
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    return data.decode("utf-8", errors="replace")


def safe_load_limited(text: str):
    if len(text.encode("utf-8", errors="replace")) > MAX_BYTES:
        raise YamlTooComplex(f"larger than {MAX_BYTES // 1024} KB")
    nodes = aliases = depth = 0
    for event in yaml.parse(text, Loader=yaml.SafeLoader):      # events only: nothing is expanded here
        if isinstance(event, yaml.AliasEvent):
            aliases += 1
            if aliases > MAX_ALIASES:
                raise YamlTooComplex(f"more than {MAX_ALIASES} aliases (a possible alias bomb)")
        elif isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
            nodes += 1
            depth += 1
            if depth > MAX_DEPTH:
                raise YamlTooComplex(f"nested deeper than {MAX_DEPTH} levels")
        elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
            depth -= 1
        elif isinstance(event, yaml.ScalarEvent):
            nodes += 1
        if nodes > MAX_NODES:
            raise YamlTooComplex(f"more than {MAX_NODES} nodes")
    return yaml.safe_load(text)
