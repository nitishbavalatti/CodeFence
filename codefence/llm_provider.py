"""
Provider-neutral LLM interface (spec roadmap item 13).

The reviewer (llm_reviewer.py) builds the prompt -- including all prompt-injection framing and the
confidentiality filtering -- and hands plain text to a provider. A provider's only job is
"send this system prompt + user prompt, return the model's text, or fail in a classified way".

Providers:
  * `anthropic`  the Anthropic Messages API over HTTPS (needs ANTHROPIC_API_KEY).
  * `gemini`     the Gemini Developer API (`generateContent`, key in the `x-goog-api-key` HEADER, from GEMINI_API_KEY or
                 GOOGLE_API_KEY). There is deliberately NO default model: Gemini model names change quickly, so the
                 policy must name one (`llm_reviewer.model`). Never exercised against the real service.
  * `fake`       a deterministic, offline test double: scripted replies, optional delay/failure.
                 For tests and demos; it proves the abstraction without a network. It can also be
                 selected in policy (`llm_reviewer.provider: fake`) with the reply taken from the
                 CODEFENCE_FAKE_LLM_REPLY environment variable.
  * `none`       explicitly no LLM review.

Adding a provider = implement `LLMProvider` and register it in `PROVIDERS`. Only `anthropic` has been
exercised against a real service (and only manually by the project owner; the automated tests mock
HTTP), `gemini` has NOT been exercised against the real service at all (mocked HTTP only), `fake` is exercised by the tests.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Callable, Protocol

ANTHROPIC_API_URL = "https://api.anthropic.com/v1/messages"
DEFAULT_MODEL = "claude-sonnet-4-6"


class ProviderError(Exception):
    """The provider could not produce a usable reply. `kind` classifies it for reporting:
    'failed' (transport/HTTP/auth error) or 'malformed' (a reply we cannot interpret)."""

    kind = "failed"


class ProviderTimeoutError(ProviderError):
    kind = "timeout"


class ProviderMalformedError(ProviderError):
    kind = "malformed"


class LLMProvider(Protocol):
    name: str

    def configuration_problem(self) -> str | None:
        """None if ready to use, else a short human reason (never containing a secret)."""

    def complete(self, system: str, prompt: str, model: str, max_tokens: int, timeout: float) -> str:
        """Return the model's text reply. Raise ProviderError on any failure."""


# ------------------------------------------------------------------ anthropic

@dataclass
class AnthropicProvider:
    api_key: str | None = None
    name: str = "anthropic"

    def _key(self) -> str | None:
        return self.api_key or os.environ.get("ANTHROPIC_API_KEY")

    def configuration_problem(self) -> str | None:
        return None if self._key() else "ANTHROPIC_API_KEY not set"

    def complete(self, system: str, prompt: str, model: str, max_tokens: int, timeout: float) -> str:
        import requests

        try:
            response = requests.post(
                ANTHROPIC_API_URL,
                headers={
                    "x-api-key": self._key() or "",
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json={"model": model, "max_tokens": max_tokens, "system": system,
                      "messages": [{"role": "user", "content": prompt}]},
                timeout=(min(10, timeout), timeout),
                allow_redirects=False,   # a redirect would re-send the x-api-key header to wherever it points
            )
            response.raise_for_status()
            data = response.json()
        except requests.exceptions.JSONDecodeError as exc:
            # Listed FIRST: requests' JSONDecodeError is both a RequestException and a ValueError, and a 200 whose body is
            # not JSON is a MALFORMED reply, not a transport failure.
            raise ProviderMalformedError(f"the response was not valid JSON: {exc}") from exc
        except requests.exceptions.Timeout as exc:
            raise ProviderTimeoutError("HTTP request timed out") from exc
        except requests.RequestException as exc:
            # str(exc) never contains request headers, so the API key cannot leak through it.
            raise ProviderError(f"request failed: {exc}") from exc
        except ValueError as exc:
            raise ProviderMalformedError(f"the response was not valid JSON: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("content"), list):
            raise ProviderMalformedError("the response had no 'content' list")
        return "\n".join(
            b.get("text", "") for b in data["content"] if isinstance(b, dict) and b.get("type") == "text"
        ).strip()


# ------------------------------------------------------------------ gemini

GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"


@dataclass
class GeminiProvider:
    """Gemini Developer API via `models/{model}:generateContent`.

    * The key travels in the `x-goog-api-key` header, never the URL: `requests` puts the URL in its exception text, which ends
      up in reports and the audit log, so a `?key=` query string would leak the credential.
    * The key comes ONLY from this provider's own `api_key` or GEMINI_API_KEY / GOOGLE_API_KEY. `get_provider` does not hand
      it the generic `api_key` argument, which belongs to Anthropic: forwarding it would send an Anthropic key to Google.
    * No default model. A Claude model name is refused here rather than sent to Google.
    * Thinking models count their reasoning tokens against the output limit, so a short limit can end with no visible text.
      That is reported as a malformed reply, never as an empty approval.
    """

    api_key: str | None = None
    name: str = "gemini"

    def _key(self) -> str | None:
        return self.api_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")

    def configuration_problem(self) -> str | None:
        return None if self._key() else "GEMINI_API_KEY (or GOOGLE_API_KEY) not set"

    def complete(self, system: str, prompt: str, model: str, max_tokens: int, timeout: float) -> str:
        import re

        import requests

        if not re.fullmatch(r"[A-Za-z0-9._-]+", model or "") or model.lower().startswith("claude"):
            raise ProviderError(
                f"{model!r} is not a usable Gemini model name; set llm_reviewer.model to a Gemini model "
                f"(the default is a Claude model and is never sent to Google)")
        try:
            response = requests.post(
                f"{GEMINI_API_BASE}/{model}:generateContent",
                headers={"x-goog-api-key": self._key() or "", "content-type": "application/json"},
                json={"systemInstruction": {"parts": [{"text": system}]},
                      "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                      "generationConfig": {"maxOutputTokens": max_tokens}},
                timeout=(min(10, timeout), timeout),
                allow_redirects=False,   # a redirect would re-send the key header to wherever it points
            )
            response.raise_for_status()
            data = response.json()
        except requests.exceptions.JSONDecodeError as exc:
            raise ProviderMalformedError(f"the response was not valid JSON: {exc}") from exc
        except requests.exceptions.Timeout as exc:
            raise ProviderTimeoutError("HTTP request timed out") from exc
        except requests.RequestException as exc:
            raise ProviderError(f"request failed: {exc}") from exc
        except ValueError as exc:
            raise ProviderMalformedError(f"the response was not valid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise ProviderMalformedError("the response was not a JSON object")
        candidates = data.get("candidates")
        if not isinstance(candidates, list) or not candidates or not isinstance(candidates[0], dict):
            feedback = data.get("promptFeedback")
            reason = feedback.get("blockReason") if isinstance(feedback, dict) else None
            raise ProviderMalformedError("no candidate in the response" + (f" (prompt blocked: {reason})" if reason else ""))
        cand = candidates[0]
        content = cand.get("content")
        parts = content.get("parts") if isinstance(content, dict) else None
        text = "\n".join(
            p["text"] for p in (parts if isinstance(parts, list) else [])
            if isinstance(p, dict) and isinstance(p.get("text"), str) and not p.get("thought")
        ).strip()
        if not text:
            finish = cand.get("finishReason")
            raise ProviderMalformedError(
                f"the reply contained no text (finishReason: {finish}); with a thinking model the output limit may have been "
                f"used up by reasoning")
        return text


# ------------------------------------------------------------------ fake (deterministic, offline)

@dataclass
class FakeProvider:
    """Scripted replies. `replies` is a list consumed in order (the last one repeats) or a callable
    `(system, prompt) -> str`. `fail_with` raises that error; `delay` sleeps first (to exercise timeouts).
    Every call is recorded in `calls` so tests can assert exactly what would have been sent."""

    replies: list[str] | Callable[[str, str], str] = field(default_factory=lambda: ["Looks fine. APPROVE (advisory)."])
    fail_with: Exception | None = None
    delay: float = 0.0
    unconfigured: str | None = None
    name: str = "fake"
    calls: list[dict] = field(default_factory=list)

    def configuration_problem(self) -> str | None:
        return self.unconfigured

    def complete(self, system: str, prompt: str, model: str, max_tokens: int, timeout: float) -> str:
        self.calls.append({"system": system, "prompt": prompt, "model": model, "max_tokens": max_tokens, "timeout": timeout})
        if self.delay:
            time.sleep(self.delay)
        if self.fail_with is not None:
            raise self.fail_with
        if callable(self.replies):
            return self.replies(system, prompt)
        idx = min(len(self.calls) - 1, len(self.replies) - 1)
        return self.replies[idx]


class _EnvFakeProvider(FakeProvider):
    """`provider: fake` selected from policy: the reply comes from CODEFENCE_FAKE_LLM_REPLY."""

    def __init__(self) -> None:
        super().__init__(replies=lambda s, p: os.environ.get("CODEFENCE_FAKE_LLM_REPLY", "Fake reviewer: no opinion."))


# ------------------------------------------------------------------ registry

PROVIDERS: dict[str, Callable[[], LLMProvider]] = {
    "anthropic": AnthropicProvider,
    "gemini": GeminiProvider,
    "fake": _EnvFakeProvider,
}
KNOWN_PROVIDER_NAMES = ("anthropic", "gemini", "fake", "none")


def get_provider(name: str | None, api_key: str | None = None) -> LLMProvider | None:
    """None means 'no provider' (name 'none'). An unknown name raises ValueError: a typo must not
    silently switch the reviewer off."""
    if name in (None, "anthropic"):
        return AnthropicProvider(api_key=api_key)
    if name == "none":
        return None
    factory = PROVIDERS.get(name)
    if factory is None:
        raise ValueError(f"unknown llm_reviewer.provider {name!r}; known: {', '.join(KNOWN_PROVIDER_NAMES)}")
    return factory()
