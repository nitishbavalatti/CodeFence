"""The generated blocks in docs/05_API.md must match the code, so the reference cannot go stale silently."""

import importlib.util
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_gen_docs():
    spec = importlib.util.spec_from_file_location("gen_docs", os.path.join(ROOT, "scripts", "gen_docs.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_api_reference_matches_the_code():
    gen = _load_gen_docs()
    committed = open(gen.TARGET, encoding="utf-8").read()
    assert gen.render(committed) == committed, "docs/05_API.md is stale: run `python scripts/gen_docs.py --write`"


def test_every_cli_command_is_documented():
    gen = _load_gen_docs()
    text = open(gen.TARGET, encoding="utf-8").read()
    for command in ("cf scan", "cf doctor", "cf policy show", "cf policy validate", "cf audit verify", "cf baseline create"):
        assert f"`{command}`" in text


def test_every_rule_is_documented():
    from codefence.rules import all_rules

    gen = _load_gen_docs()
    text = open(gen.TARGET, encoding="utf-8").read()
    for r in all_rules():
        assert r.id in text


def test_readiness_guide_covers_the_registry_and_domain_notes():
    from pathlib import Path
    from codefence.rules import all_rules
    from codefence.applicability import DOMAINS

    text = (Path(ROOT) / "docs/PRODUCTION_READINESS_RULES.md").read_text(encoding="utf8")
    for rule in all_rules():
        if rule.engine == "readiness":
            assert text.count(f"### {rule.id} ") == 1
            assert f"### {rule.id} {rule.name} ({rule.level}, {rule.confidence})" in text
    for dom in DOMAINS:
        assert dom.note in text
