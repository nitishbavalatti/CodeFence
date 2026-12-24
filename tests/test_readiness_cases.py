"""
Production-readiness rules (CF019+): every rule is exercised by seeded positives and benign controls from
benchmarks/readiness_cases.py, plus the properties every rule must have (stable fingerprints, scoped to the change,
registered check, explain text, domain sync). The same case table feeds the end-to-end seeded corpus.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from benchmarks.readiness_cases import CASES  # noqa: E402
from codefence import readiness_engine as eng  # noqa: E402
from codefence.applicability import DOMAINS  # noqa: E402
from codefence.findings import KINDS, fingerprints_for, readiness_kinds  # noqa: E402
from codefence.rules import RULES  # noqa: E402

READINESS_IDS = [rid for rid, r in sorted(RULES.items()) if r.engine == "readiness"]


def run(case, added=None):
    files = {**case.base_extra, **case.files}
    facts = eng.RepoFacts(eng.DictRepo(files))
    return eng.analyze_sources(case.files, facts, added)


def _ids(kind):
    return [c.id for c in CASES if c.kind == kind]


@pytest.mark.parametrize("case", [c for c in CASES if c.kind == "positive"], ids=_ids("positive"))
def test_positive_is_reported(case):
    report = run(case)
    assert report.problems == []
    hits = report.of_rule(case.rule)
    assert hits, f"{case.id}: {case.rule} not reported; got {[(f.rule_id, f.key) for f in report.findings]}"
    if case.level:
        assert any(f.effective_level == case.level for f in hits), (case.id, [f.effective_level for f in hits])


@pytest.mark.parametrize("case", [c for c in CASES if c.kind == "control"], ids=_ids("control"))
def test_control_is_clean(case):
    """A benign control must produce NO readiness finding from ANY rule (any hit is a false positive)."""
    report = run(case)
    assert report.problems == []
    assert report.findings == [], [(f.rule_id, f.key, f.detail) for f in report.findings]


@pytest.mark.parametrize("rid", READINESS_IDS)
def test_every_rule_has_a_check_positives_controls_and_a_record(rid):
    eng._load_checks()
    rule = RULES[rid]
    assert any(c.rule_id == rid for c in eng.CHECKS), f"{rid} has no registered check"
    assert sum(c.rule == rid and c.kind == "positive" for c in CASES) >= 2, f"{rid} needs >= 2 positives"
    assert sum(c.rule == rid and c.kind == "control" for c in CASES) >= 2, f"{rid} needs >= 2 controls"
    assert rule.domains and rule.impact and rule.summary and rule.remediation and rule.confidence in {"high", "medium", "low"}
    assert rule.suppressible and rule.baselinable, "readiness rules are never hard boundaries"
    assert any(rid in d.assessed_by for dom in rule.domains for d in DOMAINS if d.id == dom), "applicability table out of sync"
    assert any(r == rid for r, _k in readiness_kinds()) and f"readiness_{rid.lower()}" in KINDS


@pytest.mark.parametrize("case", [c for c in CASES if c.kind == "positive"], ids=_ids("positive"))
def test_fingerprints_survive_line_shifts(case):
    """Adding lines above a finding must not create a 'new' finding (baselines and suppressions depend on it)."""
    def prints(files):
        facts = eng.RepoFacts(eng.DictRepo({**case.base_extra, **files}))
        rep = eng.analyze_sources(files, facts)
        out = []
        for rid, kind in readiness_kinds():
            items = rep.of_rule(rid)
            out += [(rid, fp) for fp in fingerprints_for(kind, items)] if items else []
        return sorted(out)

    def shift(path, src):
        return ("\n\n\n" if path.endswith(".json") else "# a new comment\n\n\n") + src      # JSON has no comments

    shifted = {p: shift(p, src) for p, src in case.files.items()}
    assert prints(case.files) == prints(shifted) != []


@pytest.mark.parametrize("case", [c for c in CASES if c.kind == "positive"], ids=_ids("positive"))
def test_findings_are_scoped_to_the_added_lines(case):
    """A finding on code the change did not touch is pre-existing, not introduced."""
    untouched = {p: set() for p in case.files}          # the change added no lines
    assert run(case, untouched).findings == []


def test_a_crashing_check_is_a_problem_not_a_pass(monkeypatch):
    def boom(ctx):
        raise RuntimeError("bad")
    eng._load_checks()
    monkeypatch.setattr(eng, "CHECKS", [eng.Check("CF019", eng.py_src, boom)])
    rep = eng.analyze_sources({"app/a.py": "x = 1\n"}, eng.RepoFacts(eng.DictRepo({})))
    assert rep.findings == [] and rep.problems and "CF019" in rep.problems[0]


def test_unparsable_python_is_a_problem_not_a_pass():
    rep = eng.analyze_sources({"app/a.py": "def (:\n"}, eng.RepoFacts(eng.DictRepo({})))
    assert rep.problems and "could not be parsed" in rep.problems[0]


def test_environment_template_requires_permission(tmp_path):
    from codefence.config import CodeFenceConfig
    (tmp_path / ".env.example").write_text("HOST=\n")
    changed = {"app/config.py": "import os\nREGION = os.environ['REGION']\n"}
    direct = eng.analyze_sources(changed, eng.RepoFacts(eng.DictRepo({".env.example": "HOST=\n"})))
    assert direct.of_rule("CF063")
    boundary = CodeFenceConfig.load(str(tmp_path)).build_confidentiality_boundary()
    facts = eng.RepoFacts(eng.FsRepo(str(tmp_path), [".env.example"], boundary))
    report = eng.analyze_sources(changed, facts)
    assert not report.of_rule("CF063")
    assert any("not assessed" in note for note in report.notes)


@pytest.mark.parametrize("folder", ["build", "dist", "vendor", "node_modules", "htmlcov"])
def test_generated_markup_is_out_of_scope(folder):
    assert not eng.candidate_paths([f"ui/{folder}/index.html"])


def test_invalid_deployment_yaml_is_a_problem():
    report = eng.analyze_sources({"deploy.yml": "kind: ["}, eng.RepoFacts(eng.DictRepo({})))
    assert report.problems and not report.findings


@pytest.mark.parametrize("files,rule", [
    ({"app/views.py": "from django.views import View\nclass Orders(View):\n    def get(self, request):\n        return list(Order.objects.all())\n"}, "CF035"),
    ({"app/views.py": "def login(request):\n    return request.POST['user']\n",
      "app/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('login/', views.login)]\n"}, "CF024"),
    ({"app/views.py": "from django.shortcuts import render\nfrom django.views import View\nclass Home(View):\n    def get(self, request):\n        return render(request, 'index.html')\n"}, "CF025"),
    ({"app/views.py": "from django.views import View\nclass Profile(View):\n    def post(self, request):\n        return User(**request.POST)\n"}, "CF023"),
    ({"main.tf": 'resource "aws_db_instance" "db" { password = "example-only" }'}, "CF062"),
    ({"compose.yml": "services: {api: {environment: {API_KEY: example-only}}}"}, "CF059"),
    ({"app/watch.py": "def notify():\n    try:\n        send_alert()\n    except Exception:\n        pass\n"}, "CF072"),
    ({"scripts/backup.sh": "pg_dump > local.sql\n"}, "CF070"),
    ({"app/views.py": "from markupsafe import Markup\ndef show(request):\n    return Markup(request.args['html'])\n"}, "CF065"),
])
def test_additional_readiness_evidence(files, rule):
    result = eng.analyze_sources(files, eng.RepoFacts(eng.DictRepo(files)))
    assert not result.problems
    assert result.of_rule(rule)
    assert "example-only" not in str(result.findings)
