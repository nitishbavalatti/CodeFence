"""The Gemini provider (HTTP mocked: never exercised against the real service). What is pinned here:
the request shape, that the key stays in a header, that no other provider's key can reach Google, and that every odd reply is a
classified failure rather than an approval."""

from unittest import mock

import pytest
import requests

from codefence.llm_provider import GeminiProvider, ProviderError, ProviderMalformedError, get_provider
from codefence.llm_reviewer import review_with_llm

MODEL = "gemini-test-model"


def ok_response(payload):
    r = mock.Mock()
    r.raise_for_status.return_value = None
    r.json.return_value = payload
    return r


def good(text="Looks fine. APPROVE (advisory)."):
    return {"candidates": [{"content": {"role": "model", "parts": [{"text": text}]}, "finishReason": "STOP"}]}


@pytest.fixture(autouse=True)
def _no_ambient_keys(monkeypatch):
    for k in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(k, raising=False)


def call(provider=None, model=MODEL, **kw):
    return (provider or GeminiProvider(api_key="k-123")).complete("SYS", "PROMPT", model, 500, 30)


# ------------------------------------------------------------------ the request

def test_request_shape_key_in_header_and_no_redirects():
    with mock.patch("requests.post", return_value=ok_response(good())) as post:
        assert call() == "Looks fine. APPROVE (advisory)."
    (url,), kw = post.call_args
    assert url == f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL}:generateContent"
    assert "k-123" not in url and "key=" not in url                      # requests echoes the URL in errors: never put the key there
    assert kw["headers"]["x-goog-api-key"] == "k-123"
    assert kw["json"] == {"systemInstruction": {"parts": [{"text": "SYS"}]},
                          "contents": [{"role": "user", "parts": [{"text": "PROMPT"}]}],
                          "generationConfig": {"maxOutputTokens": 500}}
    assert kw["allow_redirects"] is False and kw["timeout"] == (10, 30)


def test_key_sources_and_precedence(monkeypatch):
    assert GeminiProvider().configuration_problem() == "GEMINI_API_KEY (or GOOGLE_API_KEY) not set"
    monkeypatch.setenv("GOOGLE_API_KEY", "g")
    assert GeminiProvider().configuration_problem() is None and GeminiProvider()._key() == "g"
    monkeypatch.setenv("GEMINI_API_KEY", "m")
    assert GeminiProvider()._key() == "m"                                 # GEMINI_API_KEY wins
    assert GeminiProvider(api_key="explicit")._key() == "explicit"


def test_an_anthropic_key_can_never_reach_google(monkeypatch):
    """review_with_llm / get_provider carry ONE generic api_key argument, which is Anthropic's."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-SECRET")
    assert get_provider("gemini", api_key="sk-ant-SECRET")._key() is None
    with mock.patch("requests.post") as post:
        v = review_with_llm("t", {}, "diff", "(none)", api_key="sk-ant-SECRET", model=MODEL, provider="gemini")
    post.assert_not_called()
    assert v.status == "unconfigured" and v.provider == "gemini"


# ------------------------------------------------------------------ model names

@pytest.mark.parametrize("model", ["claude-sonnet-4-6", "Claude-3", "", "a/b", "m?key=x", "m:evil", "gemini x", None])
def test_a_bad_or_claude_model_name_is_refused_before_any_request(model):
    with mock.patch("requests.post") as post:
        with pytest.raises(ProviderError):
            call(model=model)
    post.assert_not_called()


def test_the_default_policy_model_is_refused_so_nothing_is_sent_to_google_by_accident():
    with mock.patch("requests.post") as post:
        v = review_with_llm("t", {}, "d", "(none)", model="claude-sonnet-4-6", provider=GeminiProvider(api_key="k"))
    post.assert_not_called()
    assert v.status == "failed" and v.ran is False and "not a usable Gemini model" in v.skipped_reason


# ------------------------------------------------------------------ replies

def test_thought_parts_are_dropped_and_text_parts_joined():
    payload = {"candidates": [{"content": {"parts": [{"text": "private reasoning", "thought": True},
                                                      {"text": "Part one."}, {"text": "Part two. REVISE"}]}}]}
    with mock.patch("requests.post", return_value=ok_response(payload)):
        assert call() == "Part one.\nPart two. REVISE"


@pytest.mark.parametrize("payload,fragment", [
    ([], "not a JSON object"),
    ({}, "no candidate"),
    ({"candidates": []}, "no candidate"),
    ({"candidates": ["x"]}, "no candidate"),
    ({"candidates": [{}]}, "no text"),
    ({"candidates": [{"content": {"parts": []}, "finishReason": "MAX_TOKENS"}]}, "MAX_TOKENS"),
    ({"candidates": [{"content": {"parts": [{"text": "   "}]}}]}, "no text"),
    ({"candidates": [{"content": {"parts": [{"text": "x", "thought": True}]}}]}, "no text"),
    ({"candidates": [{"content": "nope"}]}, "no text"),
    ({"promptFeedback": {"blockReason": "SAFETY"}}, "SAFETY"),
])
def test_unusable_replies_are_malformed_never_an_empty_approval(payload, fragment):
    with mock.patch("requests.post", return_value=ok_response(payload)):
        with pytest.raises(ProviderMalformedError) as exc:
            call()
    assert fragment in str(exc.value)


def test_invalid_json_is_malformed():
    r = ok_response(None)
    r.json.side_effect = ValueError("bad")
    with mock.patch("requests.post", return_value=r):
        with pytest.raises(ProviderMalformedError):
            call()


@pytest.mark.parametrize("exc", [requests.ConnectionError("down"), requests.Timeout("slow"), requests.HTTPError("403")])
def test_transport_errors_are_provider_errors_and_never_contain_the_key(exc):
    with mock.patch("requests.post", side_effect=exc):
        with pytest.raises(ProviderError) as e:
            call()
    assert "k-123" not in str(e.value)


def test_an_http_error_status_is_a_failed_request_not_a_malformed_reply():
    """The error comes from raise_for_status() on a RESPONSE (not from requests.post), as a real 403/429/500 does.
    It must be classified 'failed' even when the body happens to be parseable JSON."""
    r = ok_response(good())                       # a body that would otherwise look like a valid reply
    r.raise_for_status.side_effect = requests.HTTPError("403 Client Error: Forbidden")
    with mock.patch("requests.post", return_value=r):
        with pytest.raises(ProviderError) as e:
            call()
    assert not isinstance(e.value, ProviderMalformedError) and e.value.kind == "failed"
    assert "k-123" not in str(e.value)
    with mock.patch("requests.post", return_value=r):
        v = review_with_llm("t", {}, "d", "(none)", model=MODEL, provider=GeminiProvider(api_key="k-123"))
    assert (v.ran, v.status) == (False, "failed")      # through the reviewer too: a failed review, never an approval


def test_end_to_end_through_the_reviewer_records_the_provider_and_the_suggestion():
    with mock.patch("requests.post", return_value=ok_response(good("Concerning. REJECT"))):
        v = review_with_llm("t", {}, "d", "(none)", model=MODEL, provider=GeminiProvider(api_key="k"))
    assert (v.ran, v.status, v.provider, v.suggested_decision) == (True, "ok", "gemini", "REJECT")


def test_registered_and_accepted_by_the_policy_schema():
    from codefence.llm_provider import KNOWN_PROVIDER_NAMES, PROVIDERS
    from codefence.policy_schema import validate_policy

    assert "gemini" in PROVIDERS and "gemini" in KNOWN_PROVIDER_NAMES
    assert not [i for i in validate_policy({"llm_reviewer": {"provider": "gemini", "model": MODEL}}) if "provider" in str(i)]
    assert [i for i in validate_policy({"llm_reviewer": {"provider": "gemin1"}})]   # a typo is still an error
