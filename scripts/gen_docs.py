"""
Generate the machine-derived tables in docs/05_API.md (the CLI command list, the rule catalogue, the policy sections).

    python scripts/gen_docs.py            # print the generated blocks
    python scripts/gen_docs.py --write    # update docs/05_API.md in place

`tests/test_docs.py` fails if the committed file drifts from these blocks, so the reference cannot go stale silently.
"""

from __future__ import annotations

import os
import re
import sys

import click
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.path.join(ROOT, "docs", "05_API.md")


def commands_block() -> str:
    from codefence.cli import main

    rows: list[tuple[str, str]] = []

    def walk(group: click.Group, prefix: str = "") -> None:
        for name, cmd in sorted(group.commands.items()):
            if isinstance(cmd, click.Group):
                walk(cmd, prefix + name + " ")
            else:
                para = (cmd.help or "").strip().split("\n\n")[0]
                first = " ".join(para.split()).replace("|", "\\|")
                first = first if len(first) <= 190 else first[:187].rsplit(" ", 1)[0] + "…"
                rows.append((f"cf {prefix}{name}", first))

    walk(main)
    out = ["| Command | What it does |", "|---|---|"]
    out += [f"| `{c}` | {h} |" for c, h in rows]
    return "\n".join(out) + "\n"


def rules_block() -> str:
    from codefence.rules import all_rules

    out = ["| ID | Name | Domain | Level | Suppressible | Baselinable |", "|---|---|---|---|---|---|"]
    for r in all_rules():
        out.append(f"| {r.id} | {r.name} | {r.category} | {r.level} | {'yes' if r.suppressible else '**NO (hard boundary)**'} | "
                   f"{'yes' if (r.suppressible and r.baselinable) else 'no'} |")
    return "\n".join(out) + "\n"


def policy_block() -> str:
    path = os.path.join(ROOT, "codefence", "data", "default_policy.yaml")
    data = yaml.safe_load(open(path, encoding="utf-8"))
    out = ["| Section | Keys |", "|---|---|"]
    for section, body in data.items():
        keys = ", ".join(f"`{k}`" for k in body) if isinstance(body, dict) else "(single value)"
        out.append(f"| `{section}` | {keys} |")
    return "\n".join(out) + "\n"


BLOCKS = {"COMMANDS": commands_block, "RULES": rules_block, "POLICY": policy_block}


def render(text: str) -> str:
    for name, fn in BLOCKS.items():
        text = re.sub(rf"<!-- BEGIN {name} -->\n.*?<!-- END {name} -->",
                      lambda m, n=name, f=fn: f"<!-- BEGIN {n} -->\n{f()}<!-- END {n} -->", text, flags=re.S)
    return text


if __name__ == "__main__":
    if "--write" in sys.argv:
        current = open(TARGET, encoding="utf-8").read()
        open(TARGET, "w", encoding="utf-8").write(render(current))
        print(f"updated {TARGET}")
    else:
        for name, fn in BLOCKS.items():
            print(f"### {name}\n{fn()}")
