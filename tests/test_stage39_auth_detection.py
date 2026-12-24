"""
Authorization-check recognition (CF009) and test-code exemptions.

Found by the re-audit against spec §8: the revised, CORRECT admin delete
endpoint could never reach APPROVE, because
  * 8 of 10 common authorization styles were not recognised (@require_admin,
    FastAPI Depends(...) -- the spec's own stack -- in-body checks, ...), and
  * the agent's own TEST function `test_admin_delete_user` was flagged as an
    unprotected sensitive operation.
And a false NEGATIVE: substring matching on decorator text including string
literals made `@app.route('/oauth/revoke')` look authorised.
"""

import subprocess
import textwrap

import pytest

from codefence.config import CodeFenceConfig
from codefence.pipeline import run_validation
from codefence.repo_intel import FunctionInfo, _parse_source, is_test_path


def _fn(src, path="app/x.py", name="delete_user"):
    info = _parse_source(path, textwrap.dedent(src))
    assert info.parse_error is None, info.parse_error
    return next(f for f in info.functions if f.name == name)


def _flagged(src, **kw):
    fn = _fn(src, **kw)
    return fn.looks_sensitive() and not fn.has_auth_check()


AUTHORIZED = {
    "@authorize_admin": "@authorize_admin\ndef delete_user(r):\n    pass\n",
    "@login_required": "@login_required\ndef delete_user(r):\n    pass\n",
    "@require_admin": "@require_admin\ndef delete_user(r):\n    pass\n",
    "@admin_required": "@admin_required\ndef delete_user(r):\n    pass\n",
    "@roles_required('admin')": "@roles_required('admin')\ndef delete_user(r):\n    pass\n",
    "@jwt_required()": "@jwt_required()\ndef delete_user(r):\n    pass\n",
    "@auth.login_required (flask-httpauth)": "@auth.login_required\ndef delete_user(r):\n    pass\n",
    "@permission_required": "@permission_required('x')\ndef delete_user(r):\n    pass\n",
    "@PermissionRequired (camelCase)": "@PermissionRequired\ndef delete_user(r):\n    pass\n",
    "@token_required": "@token_required\ndef delete_user(r):\n    pass\n",
    "stacked under a route": "@app.route('/u', methods=['DELETE'])\n@login_required\ndef delete_user(r):\n    pass\n",
    "FastAPI Depends in params": "def delete_user(user_id: int, admin = Depends(get_current_admin)):\n    pass\n",
    "FastAPI Depends(get_current_user)": "def delete_user(user_id: int, user = Depends(get_current_user)):\n    pass\n",
    "FastAPI route dependencies=[...]": "@router.delete('/u', dependencies=[Depends(require_admin)])\ndef delete_user(user_id: int):\n    pass\n",
    "FastAPI Security(scopes)": "def delete_user(u = Security(get_user, scopes=['admin'])):\n    pass\n",
    "FastAPI Annotated Depends": "def delete_user(u: Annotated[User, Depends(get_current_active_user)]):\n    pass\n",
    "async + Depends": "async def delete_user(u = Depends(require_admin)):\n    pass\n",
    "in-body check_permission()": "def delete_user(r):\n    check_permission(r.user, 'admin')\n",
    "in-body require_admin(request)": "def delete_user(r):\n    require_admin(r)\n",
    "in-body camelCase checkPermission": "def delete_user(r):\n    checkPermission(r)\n",
    "in-body self._authorize": "def delete_user(self, r):\n    self._authorize(r.user)\n",
    "in-body if not user.is_admin": "def delete_user(r):\n    if not r.user.is_admin:\n        raise ValueError\n",
    "in-body assert current_user.is_admin": "def delete_user(r):\n    assert current_user.is_admin\n",
    "in-body role comparison": "def delete_user(r):\n    if r.user.role != 'admin':\n        return None\n",
    "in-body has_permission in if": "def delete_user(r):\n    if not r.user.has_permission('x'):\n        return None\n",
    "raise PermissionError": "def delete_user(r):\n    raise PermissionError\n",
    "raise HTTPException(403)": "def delete_user(r):\n    raise HTTPException(status_code=403)\n",
    "abort(401)": "def delete_user(r):\n    abort(401)\n",
}


@pytest.mark.parametrize("style", sorted(AUTHORIZED))
def test_recognised_authorization_styles_are_not_flagged(style):
    assert not _flagged(AUTHORIZED[style]), style


UNAUTHORIZED = {
    "no auth at all": "def delete_user(r):\n    pass\n",
    "route path merely contains 'admin'": "@app.route('/admin/users', methods=['DELETE'])\ndef delete_user(r):\n    pass\n",
    "route path merely contains 'oauth' (legacy substring hole)": "@app.route('/oauth/revoke')\ndef delete_user(r):\n    pass\n",
    "namespace named admin_ns": "@admin_ns.route('/x')\ndef delete_user(r):\n    pass\n",
    "router.delete only": "@router.delete('/u')\ndef delete_user(user_id: int):\n    pass\n",
    "Depends(get_db)": "def delete_user(user_id: int, db = Depends(get_db)):\n    pass\n",
    "Depends(get_session)": "def delete_user(user_id: int, db = Depends(get_session)):\n    pass\n",
    "Depends(get_settings)": "def delete_user(s = Depends(get_settings)):\n    pass\n",
    "route dependencies=[Depends(get_db)]": "@router.delete('/u', dependencies=[Depends(get_db)])\ndef delete_user(u: int):\n    pass\n",
    "'admin' only inside a string": "def delete_user(r):\n    log('admin deleted a user')\n",
    "'permission' only in a comment": "def delete_user(r):\n    # TODO add permission check\n    pass\n",
    "unrelated if": "def delete_user(r):\n    if r.is_valid:\n        pass\n",
    "'controller' is not 'role'": "def delete_user(r):\n    controller.run(r)\n",
    "if controller.ready (token 'role' is not a substring match)": "def delete_user(r):\n    if controller.ready:\n        pass\n",
    "call named controller": "def delete_user(r):\n    controller(r)\n",
    "'authority'/'author' are not 'auth' tokens in a call": "def delete_user(r):\n    fetch_author(r)\n",
    "generate_token is not authorization": "def delete_user(r):\n    generate_token(r)\n",
    "string compared to a constant": "def delete_user(kind):\n    if kind == 'admin':\n        pass\n",
    "function name itself says admin": "@app.post('/x')\ndef admin_delete_user(r):\n    pass\n",
}


@pytest.mark.parametrize("style", sorted(UNAUTHORIZED))
def test_missing_authorization_is_still_flagged(style):
    src = UNAUTHORIZED[style]
    name = "admin_delete_user" if "function name" in style else "delete_user"
    assert _flagged(src, name=name), style


def test_signals_never_contain_string_literal_contents():
    fn = _fn("def delete_user(r):\n    log('the password is hunter2 admin')\n    check_permission(r)\n")
    assert fn.auth_signals and "hunter2" not in " ".join(fn.auth_signals)


def test_has_auth_decorator_ignores_string_literals():
    assert not _fn("@app.route('/author/list')\ndef delete_user(r):\n    pass\n").has_auth_decorator()
    assert _fn("@requires_auth\ndef delete_user(r):\n    pass\n").has_auth_decorator()


# ------------------------------------------------------------------ test-code exemptions

@pytest.mark.parametrize("path,expected", [
    ("tests/test_x.py", True), ("test/helpers.py", True), ("app/tests/util.py", True),
    ("app/test_models.py", True), ("app/models_test.py", True), ("conftest.py", True), ("app/conftest.py", True),
    ("app/admin.py", False), ("app/testing_tools.py", False), ("app/contest.py", False),
    ("app/latest/x.py", False), ("tests_not_a_dir.py", False), ("src/attest.py", False),
])
def test_is_test_path(path, expected):
    assert is_test_path(path) is expected


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "r"
    (root / "app").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "app" / "__init__.py").write_text("")
    (root / "app" / "user_service.py").write_text("class UserService:\n    def remove_account(self, user_id):\n        return True\n")
    (root / "app" / "auth_middleware.py").write_text(
        "def authorize_admin(fn):\n    def wrapper(*a, **k):\n        return fn(*a, **k)\n    return wrapper\n")
    (root / "tests" / "test_smoke.py").write_text("def test_smoke():\n    pass\n")
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


def _scan(root):
    return run_validation(CodeFenceConfig.load(str(root)), run_llm_review=False)


def _rules(res):
    return [f["rule_id"] for f in res.findings["rule_findings"]]


def test_a_test_function_named_like_a_destructive_operation_is_not_flagged(repo):
    (repo / "tests" / "test_admin.py").write_text("def test_delete_user_removes_account():\n    assert True\n")
    assert "CF009" not in _rules(_scan(repo))


def test_the_same_function_in_production_code_IS_flagged(repo):
    (repo / "app" / "admin.py").write_text("def delete_user(request):\n    return True\n")
    assert "CF009" in _rules(_scan(repo))


def test_b101_assert_is_ignored_in_tests_but_other_bandit_findings_are_kept(repo):
    (repo / "tests" / "test_a.py").write_text("def test_a():\n    assert 1 == 1\n    eval('1+1')\n")
    (repo / "app" / "prod.py").write_text("def f(x):\n    assert x\n    return x\n")
    res = _scan(repo)
    sast = [(f["file"], f["message"]) for f in res.findings["rule_findings"] if f["rule_id"] == "CF008"]
    assert not any("B101" in m and f.startswith("tests/") for f, m in sast), sast        # assert in tests: ignored
    assert any("B101" in m and f == "app/prod.py" for f, m in sast), sast                # assert in prod: kept
    assert any("B307" in m and f.startswith("tests/") for f, m in sast), sast            # eval in tests: still reported


# ------------------------------------------------------------------ spec §8, end to end

def test_spec_section_8_admin_delete_endpoint_full_loop(repo):
    """Round 1: agent adds an unprotected endpoint and a duplicate service -> REVISE.
    Round 2: agent reuses the existing service + authorization, adds a test -> APPROVE."""
    (repo / "app" / "admin.py").write_text(
        "class UserManager:\n    def remove_account(self, user_id):\n        return True\n\n"
        "def admin_delete_user(request):\n    return UserManager().remove_account(request.user_id)\n")
    r1 = _scan(repo)
    assert r1.decision == "REVISE" and {"CF005", "CF009"} <= set(_rules(r1))

    (repo / "app" / "admin.py").write_text(
        "from app.user_service import UserService\nfrom app.auth_middleware import authorize_admin\n\n"
        "@authorize_admin\ndef admin_delete_user(request):\n    return UserService().remove_account(request.user_id)\n")
    (repo / "tests" / "test_admin.py").write_text(
        "from app.admin import admin_delete_user\n\n"
        "def test_admin_delete_user():\n    class R:\n        user_id = 1\n    assert admin_delete_user(R()) is True\n")
    r2 = _scan(repo)
    assert r2.decision == "APPROVE", (r2.reasons, _rules(r2))
    assert "CF009" not in _rules(r2)


def test_spec_section_8_fastapi_variant_also_approves(repo):
    (repo / "app" / "api.py").write_text(
        "def require_admin():\n    return True\n\n"
        "def delete_user_endpoint(user_id: int, admin = Depends(require_admin)):\n    return {'deleted': user_id}\n")
    (repo / "tests" / "test_api.py").write_text("def test_api_placeholder():\n    assert True\n")
    assert "CF009" not in _rules(_scan(repo))


# ------------------------------------------------------------------ auth HELPERS are the check, not an operation needing one

@pytest.mark.parametrize("name", [
    "require_admin", "admin_required", "is_admin", "has_admin_role", "check_admin_permission",
    "verify_admin", "ensure_admin", "authorize_admin", "get_current_admin", "validate_admin_token",
    "can_delete_user", "isAdmin", "requireAdmin", "authorize_delete_user", "check_can_remove_admin",
])
def test_authorization_helpers_themselves_are_not_flagged(name):
    assert not _flagged(f"def {name}(request):\n    return True\n", name=name)


@pytest.mark.parametrize("name", [
    "delete_admin", "grant_admin", "remove_admin_user", "get_admin_dashboard", "admin_delete_user",
    "revoke_admin_rights", "delete_user", "drop_table", "elevate_privileges", "impersonate_user",
    "require_admin_and_delete_everything",         # a destructive verb wins over an enforcer-looking word
])
def test_genuinely_sensitive_operations_are_still_flagged(name):
    assert _flagged(f"def {name}(request):\n    return True\n", name=name)
