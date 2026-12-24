import os
import textwrap

from codefence.repo_intel import build_architecture_graph


def _write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(textwrap.dedent(content))


def test_builds_graph_with_classes_functions_routes(tmp_path):
    _write(
        str(tmp_path / "app" / "auth_service.py"),
        """
        class AuthService:
            def login(self, username, password):
                return True

            def logout(self, session_id):
                return True
        """,
    )
    _write(
        str(tmp_path / "app" / "routes.py"),
        """
        from app.auth_service import AuthService

        auth = AuthService()

        @app.route("/login", methods=["POST"])
        def handle_login(request):
            return auth.login(request.username, request.password)

        def delete_user(user_id):
            # no auth decorator on purpose
            return True
        """,
    )

    graph = build_architecture_graph(str(tmp_path))
    summary = graph.to_summary_dict()

    assert summary["num_files"] == 2
    assert "AuthService" in summary["classes"]
    assert any("handle_login" in r for r in summary["routes"])

    auth_classes = graph.find_classes_by_name_similarity("AuthService")
    assert len(auth_classes) == 1
    assert auth_classes[0].methods == ["login", "logout"]

    # A near-duplicate name should still be caught by similarity matching.
    dup_matches = graph.find_classes_by_name_similarity("Auth_Service")
    assert len(dup_matches) == 1

    delete_fn = next(fn for fn in graph.all_functions() if fn.name == "delete_user")
    assert delete_fn.looks_sensitive()
    assert not delete_fn.has_auth_decorator()


def test_ignores_venv_and_git_dirs(tmp_path):
    _write(str(tmp_path / ".venv" / "lib" / "thing.py"), "class Ignored: pass")
    _write(str(tmp_path / ".git" / "hooks" / "thing.py"), "class AlsoIgnored: pass")
    _write(str(tmp_path / "real.py"), "class Real: pass")

    graph = build_architecture_graph(str(tmp_path))
    assert set(graph.files.keys()) == {"real.py"}


def test_handles_syntax_error_gracefully(tmp_path):
    _write(str(tmp_path / "broken.py"), "def broken(:\n    pass")
    graph = build_architecture_graph(str(tmp_path))
    assert graph.files["broken.py"].parse_error is not None
    # Should not crash the whole scan
    assert "broken.py" in graph.files


def test_dependency_declared_lookup(tmp_path):
    _write(str(tmp_path / "requirements.txt"), "flask==2.0.0\nrequests==2.31.0\n")
    graph = build_architecture_graph(str(tmp_path))
    assert graph.has_dependency_declared("flask", ["requirements.txt"])
    assert not graph.has_dependency_declared("django", ["requirements.txt"])
