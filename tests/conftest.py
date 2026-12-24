"""Shared fixtures.

The architecture-graph cache lives in a per-user cache directory by
design (see codefence/graph_cache.py). Tests must never read or write the
developer's real ~/.cache/codefence, and must never share cache state with
each other -- so every test gets its own throwaway cache root.
"""

import pytest


@pytest.fixture(autouse=True)
def _isolated_graph_cache(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("CODEFENCE_CACHE_DIR", str(tmp_path_factory.mktemp("cf-cache")))


@pytest.fixture(autouse=True)
def _no_real_dns(monkeypatch):
    """CodeFence resolves hostnames in its network check. Tests must be deterministic and
    offline: every real lookup fails (-> the static decision stands) unless a test patches it."""
    import socket

    def refuse(*args, **kwargs):
        raise OSError("DNS disabled in tests")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
