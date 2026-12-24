import pytest

from .harness import Harness


def pytest_collection_modifyitems(items):
    for item in items:
        if "/integration/" in str(item.fspath).replace("\\", "/"):
            item.add_marker(pytest.mark.integration)


@pytest.fixture()
def h(tmp_path):
    return Harness(tmp_path / "cf-cache")


@pytest.fixture()
def repo(h, tmp_path):
    return h.make_repo(tmp_path / "repo")
