"""Language-model access. Optional: with no key configured the analyst works from retrieved evidence only.

The provider call goes through the SSRF-safe fetcher (HTTPS, port 443, size cap, no redirects). The API key
comes from TG_ANTHROPIC_API_KEY only and is never returned, stored or logged."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Protocol

from app.core.config import Settings
from app.ingestion.fetch import Fetcher, FetchError

API_URL = "https://api.anthropic.com/v1/messages"
API_VERSION = "2023-06-01"


class LLMError(Exception):
    """Safe-to-display reason the model call failed."""


class LLM(Protocol):
    name: str  # provider label shown to users
    model: str

    def complete(self, system: str, user: str) -> str: ...


class AnthropicLLM:
    name = "Anthropic"

    def __init__(
        self, api_key: str, model: str, max_tokens: int, post: Callable[[str, dict, bytes], bytes]
    ) -> None:
        self._key = api_key
        self.model = model
        self._max_tokens = max_tokens
        self._post = post

    def complete(self, system: str, user: str) -> str:
        body = json.dumps(
            {
                "model": self.model,
                "max_tokens": self._max_tokens,
                "temperature": 0,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            }
        ).encode()
        headers = {
            "x-api-key": self._key,
            "anthropic-version": API_VERSION,
            "content-type": "application/json",
            "Accept": "application/json",
        }
        try:
            raw = self._post(API_URL, headers, body)
        except FetchError as exc:
            if exc.status in (401, 403):
                raise LLMError("the model provider rejected the API key") from exc
            if exc.status == 429:
                raise LLMError("the model provider is rate limiting requests; try again shortly") from exc
            raise LLMError(f"the model request failed: {exc}") from exc
        try:
            blocks = json.loads(raw)["content"]
            text = "".join(b["text"] for b in blocks if isinstance(b, dict) and b.get("type") == "text")
        except (ValueError, KeyError, TypeError) as exc:
            raise LLMError("the model provider returned an unexpected response") from exc
        if not text.strip():
            raise LLMError("the model returned no text")
        return text


def build_llm(settings: Settings, fetcher_factory: Callable[[], Fetcher] | None = None) -> LLM | None:
    if not settings.anthropic_api_key:
        return None
    factory = fetcher_factory or (lambda: llm_fetcher(settings))

    def post(url: str, headers: dict, body: bytes) -> bytes:
        return factory().fetch(url, headers=headers, method="POST", body=body).data

    return AnthropicLLM(settings.anthropic_api_key, settings.ai_model, settings.ai_max_output_tokens, post)


def llm_fetcher(settings: Settings) -> Fetcher:
    return Fetcher(
        max_bytes=2 * 1024 * 1024,
        total_timeout=settings.ai_timeout_seconds,
        max_redirects=0,
        allowed_ports=frozenset({443}),
    )
