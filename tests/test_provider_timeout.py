import pytest
import requests
from codefence.llm_provider import get_provider, ProviderTimeoutError


@pytest.mark.parametrize("name", ["gemini", "anthropic"])
def test_http_timeout_is_identifiable(monkeypatch, name):
    def timeout(*args, **kwargs):
        raise requests.exceptions.ReadTimeout("dummy")
    monkeypatch.setattr(requests, "post", timeout)
    with pytest.raises(ProviderTimeoutError) as exc:
        get_provider(name, api_key="dummy").complete("system", "prompt", "model", 50, 1)
    assert exc.value.kind == "timeout"
