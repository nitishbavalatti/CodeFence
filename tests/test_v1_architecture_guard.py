"""Architecture Guard (CF014 layering, CF015 cycles, CF016 drift) and policy-schema validation: unit level."""

import random

import pytest

from codefence.architecture_guard import (
    ModuleIndex, analyze_architecture, build_edges, build_snapshot, parse_layers, parse_snapshot,
    path_matches, strongly_connected_components, unit_of,
)
from codefence.config import CodeFenceConfig
from codefence.policy_schema import validate_policy
from codefence.repo_intel import build_architecture_graph


def make(tmp_path, files):
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    return build_architecture_graph(str(tmp_path))


def cfg_for(tmp_path, **arch):
    return CodeFenceConfig(repo_root=str(tmp_path), raw={"architecture": arch})


LAYERS = [
    {"name": "api", "paths": ["app/api/**"], "may_import": ["service"]},
    {"name": "service", "paths": ["app/service/**"], "may_import": ["repo"]},
    {"name": "repo", "paths": ["app/db/**"], "may_import": []},
]


# ------------------------------------------------------------------ globbing

@pytest.mark.parametrize("pattern,path,expected", [
    ("app/api/**", "app/api/routes.py", True),
    ("app/api/**", "app/api/v1/routes.py", True),
    ("app/api/**", "app/apix/routes.py", False),
    ("app/**/x.py", "app/x.py", True),
    ("app/**/x.py", "app/a/b/x.py", True),
    ("app/api/", "app/api/routes.py", True),
    ("app/api/", "app/apiary.py", False),
    ("./app/api/**", "app/api/r.py", True),
    ("app\\api\\**", "app/api/r.py", True),
])
def test_path_matches(pattern, path, expected):
    assert path_matches(pattern, path) is expected


# ------------------------------------------------------------------ resolution

def test_import_resolution_absolute_relative_and_src_layout(tmp_path):
    g = make(tmp_path, {
        "pkg/__init__.py": "", "pkg/a.py": "", "pkg/sub/__init__.py": "", "pkg/sub/b.py": "",
        "src/acme/__init__.py": "", "src/acme/core.py": "",
    })
    idx = ModuleIndex(g)
    assert idx.resolve("pkg/x.py", "pkg.a") == "pkg/a.py"
    assert idx.resolve("pkg/x.py", "pkg.a.some_function") == "pkg/a.py"       # from pkg.a import some_function
    assert idx.resolve("pkg/x.py", "pkg.sub") == "pkg/sub/__init__.py"
    assert idx.resolve("pkg/x.py", ".a") == "pkg/a.py"                          # from . import a
    assert idx.resolve("pkg/x.py", ".a.thing") == "pkg/a.py"
    assert idx.resolve("pkg/sub/b.py", "..a") == "pkg/a.py"                     # from .. import a
    assert idx.resolve("pkg/x.py", "acme.core") == "src/acme/core.py"           # src layout
    assert idx.resolve("pkg/x.py", "requests") is None                          # third party
    assert idx.resolve("pkg/x.py", "os.path") is None                           # stdlib
    assert idx.resolve("pkg/x.py", "...toofar") is None                         # beyond the top: never crashes


def test_edges_from_real_parse_including_relative(tmp_path):
    g = make(tmp_path, {
        "pkg/__init__.py": "", "pkg/a.py": "X = 1\n", "pkg/b.py": "from .a import X\nfrom . import a\nimport os\n",
    })
    e = build_edges(g)
    assert e.all == {("pkg/b.py", "pkg/a.py")}


# ------------------------------------------------------------------ layering (CF014)

def test_layer_violation_flagged_and_allowed_direction_not(tmp_path):
    g = make(tmp_path, {
        "app/api/routes.py": "from app.db import models\nfrom app.service import users\n",
        "app/service/users.py": "from app.db import models\n",
        "app/db/models.py": "",
    })
    cfg = cfg_for(tmp_path, layers=LAYERS)
    r = analyze_architecture(str(tmp_path), ["app/api/routes.py", "app/service/users.py"], g, cfg)
    msgs = [(v.file, v.target) for v in r.of_kind("layering")]
    assert msgs == [("app/api/routes.py", "app/db/models.py")]
    assert "may import: service" in r.of_kind("layering")[0].message()


def test_layering_is_scoped_to_changed_files(tmp_path):
    g = make(tmp_path, {"app/api/routes.py": "from app.db import models\n", "app/db/models.py": ""})
    r = analyze_architecture(str(tmp_path), ["README.md"], g, cfg_for(tmp_path, layers=LAYERS))
    assert r.violations == []


def test_unlayered_files_are_unconstrained(tmp_path):
    g = make(tmp_path, {"app/api/routes.py": "from app import util\n", "app/util.py": "", "app/db/models.py": "from app import util\n"})
    r = analyze_architecture(str(tmp_path), ["app/api/routes.py", "app/db/models.py"], g, cfg_for(tmp_path, layers=LAYERS))
    assert r.violations == []


def test_forbidden_imports_carry_their_reason(tmp_path):
    g = make(tmp_path, {"web/views.py": "import core.secrets_store\n", "core/secrets_store.py": ""})
    cfg = cfg_for(tmp_path, forbidden_imports=[{"from": "web/**", "to": "core/secrets_store.py", "reason": "no direct vault access"}])
    r = analyze_architecture(str(tmp_path), ["web/views.py"], g, cfg)
    assert len(r.of_kind("layering")) == 1 and "no direct vault access" in r.violations[0].message()


def test_nothing_configured_means_no_layering_findings_and_cheap(tmp_path):
    g = make(tmp_path, {"a.py": "import b\n", "b.py": ""})
    r = analyze_architecture(str(tmp_path), ["a.py"], g, cfg_for(tmp_path, check_cycles=False, check_drift=False))
    assert r.violations == [] and r.checks_run == []


# ------------------------------------------------------------------ cycles (CF015)

def test_two_module_cycle_flagged_for_changed_members_only(tmp_path):
    g = make(tmp_path, {"p/__init__.py": "", "p/a.py": "from p import b\n", "p/b.py": "from p import a\n", "p/c.py": ""})
    r = analyze_architecture(str(tmp_path), ["p/a.py", "p/c.py"], g, cfg_for(tmp_path))
    cyc = r.of_kind("cycle")
    assert [v.file for v in cyc] == ["p/a.py"] and cyc[0].members == ("p/a.py", "p/b.py")


def test_function_local_import_breaks_a_cycle(tmp_path):
    g = make(tmp_path, {"a.py": "import b\n", "b.py": "def f():\n    import a\n    return a\n"})
    assert analyze_architecture(str(tmp_path), ["a.py", "b.py"], g, cfg_for(tmp_path)).of_kind("cycle") == []


def test_type_checking_import_breaks_a_cycle(tmp_path):
    g = make(tmp_path, {
        "a.py": "import b\n",
        "b.py": "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import a\n",
    })
    assert analyze_architecture(str(tmp_path), ["a.py", "b.py"], g, cfg_for(tmp_path)).of_kind("cycle") == []


def test_typing_dot_type_checking_form_also_recognised(tmp_path):
    g = make(tmp_path, {"a.py": "import b\n", "b.py": "import typing\nif typing.TYPE_CHECKING:\n    import a\n"})
    assert analyze_architecture(str(tmp_path), ["a.py"], g, cfg_for(tmp_path)).of_kind("cycle") == []


def test_eager_import_in_else_branch_of_type_checking_still_counts(tmp_path):
    g = make(tmp_path, {"a.py": "import b\n", "b.py": "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    pass\nelse:\n    import a\n"})
    assert len(analyze_architecture(str(tmp_path), ["a.py"], g, cfg_for(tmp_path)).of_kind("cycle")) == 1


def test_three_cycle_and_self_import_ignored(tmp_path):
    g = make(tmp_path, {"a.py": "import b\nimport a\n", "b.py": "import c\n", "c.py": "import a\n"})
    cyc = analyze_architecture(str(tmp_path), ["a.py"], g, cfg_for(tmp_path)).of_kind("cycle")
    assert len(cyc) == 1 and cyc[0].members == ("a.py", "b.py", "c.py")


def test_cycle_check_can_be_disabled(tmp_path):
    g = make(tmp_path, {"a.py": "import b\n", "b.py": "import a\n"})
    assert analyze_architecture(str(tmp_path), ["a.py"], g, cfg_for(tmp_path, check_cycles=False)).of_kind("cycle") == []


def test_scc_matches_bruteforce_reachability_on_random_graphs():
    rnd = random.Random(1234)
    for _ in range(60):
        n = rnd.randint(2, 12)
        nodes = [f"n{i}" for i in range(n)]
        edges = {(rnd.choice(nodes), rnd.choice(nodes)) for _ in range(rnd.randint(0, 25))}
        edges = {e for e in edges if e[0] != e[1]}
        reach = {a: {a} for a in nodes}
        changed = True
        while changed:
            changed = False
            for a, b in edges:
                for x in nodes:
                    if a in reach[x] and b not in reach[x]:
                        reach[x].add(b)
                        changed = True
        expected = {frozenset(y for y in nodes if y in reach[x] and x in reach[y]) for x in nodes}
        got = {frozenset(c) for c in strongly_connected_components(nodes, edges)}
        assert got == expected


def test_very_deep_import_chain_does_not_recurse(tmp_path):
    n = 3000
    nodes = [f"m{i}" for i in range(n)]
    edges = {(nodes[i], nodes[i + 1]) for i in range(n - 1)} | {(nodes[-1], nodes[0])}
    comps = strongly_connected_components(nodes, edges)
    assert len(comps) == 1 and len(comps[0]) == n


# ------------------------------------------------------------------ snapshot format

def test_snapshot_roundtrip_and_rejection_of_garbage(tmp_path):
    g = make(tmp_path, {"app/api/r.py": "from app.service import s\n", "app/service/s.py": ""})
    snap = build_snapshot(g, parse_layers(LAYERS))
    import json
    edges, problem = parse_snapshot(json.dumps(snap))
    assert problem is None and edges == {("layer:api", "layer:service")}
    for bad in ["", "not json", "[]", '{"format": 99, "edges": []}', '{"format": 1}', '{"format": 1, "edges": [["a"]]}',
                '{"format": 1, "edges": [[1, 2]]}']:
        assert parse_snapshot(bad)[0] is None, bad


def test_unit_of_uses_layer_else_two_directory_levels():
    layers = parse_layers(LAYERS)
    assert unit_of("app/api/x.py", layers) == "layer:api"
    assert unit_of("other/deep/er/x.py", layers) == "other/deep"
    assert unit_of("x.py", layers) == "(root)"


# ------------------------------------------------------------------ policy schema

def test_valid_policy_has_no_problems():
    errs, warns = validate_policy({"security": {"fail_on_severity": "high"}, "ci": {"fail_on": "revise"},
                                   "timeouts": {"tests_seconds": 5.5}, "architecture": {"layers": LAYERS}})
    assert errs == [] and warns == []


@pytest.mark.parametrize("policy,fragment", [
    ({"security": {"fail_on_severity": "hgih"}}, "fail_on_severity"),
    ({"security": {"block_secrets": "false"}}, "block_secrets"),            # a string is truthy: must not be coerced
    ({"security": {"block_secrets": 0}}, "block_secrets"),
    ({"architecture": {"complexity_threshold": -3}}, "complexity_threshold"),
    ({"architecture": {"complexity_threshold": True}}, "complexity_threshold"),
    ({"changes": {"max_added_lines": "400"}}, "max_added_lines"),
    ({"ci": {"fail_on": 7}}, "ci.fail_on"),
    ({"timeouts": {"tests_seconds": 0}}, "tests_seconds"),
    ({"confidentiality": {"block_patterns": ".env"}}, "block_patterns"),
    ({"confidentiality": {"block_patterns": [1]}}, "block_patterns"),
    ({"audit": {"backend": "mongo"}}, "audit.backend"),
    ({"audit": {"retention_days": 0}}, "retention_days"),
    ({"security": "off"}, "must be a mapping"),
    ({"architecture": {"layers": "api"}}, "layers"),
    ({"architecture": {"layers": ["api"]}}, "must be a mapping"),
    ({"architecture": {"layers": [{"name": "a", "paths": []}]}}, "non-empty list"),
    ({"architecture": {"layers": [{"name": "a", "paths": ["x/**"], "may_import": ["ghost"]}]}}, "unknown layer 'ghost'"),
    ({"architecture": {"layers": [{"name": "a", "paths": ["x"]}, {"name": "a", "paths": ["y"]}]}}, "duplicate layer"),
    ({"architecture": {"layers": [{"name": "a", "paths": ["x"], "mays_import": []}]}}, "unknown key"),
    ({"architecture": {"forbidden_imports": [{"from": "a"}]}}, "'to'"),
    ({"architecture": {"forbidden_imports": [{"from": "a", "to": "b", "why": "x"}]}}, "unknown key"),
])
def test_invalid_policy_values_are_errors(policy, fragment):
    errs, _ = validate_policy(policy)
    assert errs and any(fragment in e for e in errs), errs


def test_unknown_keys_warn_but_do_not_error():
    errs, warns = validate_policy({"securty": {"x": 1}, "security": {"fail_on_severty": "high"}})
    assert errs == []
    assert any("securty" in w for w in warns) and any("fail_on_severty" in w for w in warns)


def test_null_section_is_tolerated_and_exceptions_pass_through():
    assert validate_policy({"security": None, "exceptions": [{"rule": "CF005"}]}) == ([], [])
