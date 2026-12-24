"""Detector bugs found by running CodeFence over real repositories (click, requests, flask, fastapi)."""

import pytest

from codefence.dependencies import _parse_setup_py
from codefence.repo_intel import _looks_like_route_decorator, build_architecture_graph


@pytest.mark.parametrize("decorator,is_route", [
    ("app.route('/x')", True), ("bp.route('/x', methods=['POST'])", True), ("router.post('/y')", True), ("app.get('/z')", True),
    ("router.delete('/z')", True), ("api_view(['GET'])", True), ("route", True), ("app.websocket('/ws')", True),
    ("app.add_url_rule('/x', view_func=f)", True), ("blueprint.patch('/p')", True),
    # substring look-alikes that used to count as routes
    ("_pause_echo(echo_input)", False), ("cache.get_or_set", False), ("contextlib.contextmanager", False),
    ("functools.wraps(f)", False), ("click.command()", False), ("app.errorhandler(404)", False),
    ("app.template_filter()", False), ("pytest.mark.parametrize('x', [1])", False), ("dispatch_table", False),
    ("get", False), ("property", False), ("staticmethod", False), ("budget_post_processing", False),
])
def test_route_decorators_match_whole_dotted_segments_not_substrings(decorator, is_route):
    assert _looks_like_route_decorator(decorator) is is_route


def test_a_context_manager_decorated_with_a_look_alike_is_not_a_route_in_the_graph(tmp_path):
    (tmp_path / "testing.py").write_text(
        "import contextlib\n\n\ndef _pause_echo(x):\n    return x\n\n\n@_pause_echo(1)\ndef visible_input():\n    return 1\n\n\n"
        "@contextlib.contextmanager\ndef hidden_input():\n    yield\n")
    info = build_architecture_graph(str(tmp_path)).files["testing.py"]
    assert not any(f.is_route for f in info.functions)


def test_setup_py_install_requires_variable_is_resolved():
    text = ('requires = [\n    "charset_normalizer>=2,<4",\n    "urllib3>=1.21.1,<1.27",\n    "certifi>=2017.4.17",\n]\n'
            'extras = {"socks": ["PySocks>=1.5.6"], "use_chardet": ["chardet>=3.0.2"]}\n'
            'setup(name="requests", install_requires=requires, extras_require=extras)\n')
    names = _parse_setup_py(text)
    assert {"urllib3", "certifi", "charset-normalizer", "pysocks", "chardet"} <= {n.replace("_", "-") for n in names}
    assert "socks" not in names and "use_chardet" not in names              # extras KEYS are not packages


def test_literal_install_requires_still_works_and_undefined_variable_is_harmless():
    assert "requests" in _parse_setup_py('setup(install_requires=["requests>=2"])\n')
    assert _parse_setup_py("setup(install_requires=undefined_name)\n") == set()
