# ruff: noqa: F811
"""The Anthropic client: request shape, key handling, error mapping, and the SSRF-safe transport.

No call here reaches the real provider (no key is available in this environment). The end-to-end tests send the
request to a local TLS server that stands in for api.anthropic.com, so they prove what the application sends and
how it reacts, not how the live service behaves."""

from __future__ import annotations

import json
import socket

import pytest

from app.ai.llm import API_URL, API_VERSION, AnthropicLLM, LLMError, build_llm, llm_fetcher
from app.core.config import Settings
from app.ingestion.fetch import Fetcher, FetchError

from .test_fetch_headers import OPENSSL, client_ctx, loopback_only, tls_material, tls_server  # noqa: F401

KEY = "sk-ant-test-key-0123456789abcdef"


def ok_body(text="hello"):
    return json.dumps({"content": [{"type": "text", "text": text}], "role": "assistant"}).encode()


def client(post):
    return AnthropicLLM(KEY, "claude-sonnet-5-5", 900, post)


# ------------------------------------------------------------------ request shape
def test_request_goes_to_the_messages_endpoint_with_key_only_in_the_header():
    sent = {}

    def post(url, headers, body):
        sent.update(url=url, headers=headers, body=json.loads(body), raw=body)
        return ok_body("the answer")

    assert client(post).complete("SYSTEM TEXT", "USER TEXT") == "the answer"
    assert sent["url"] == API_URL == "https://api.anthropic.com/v1/messages"
    assert sent["headers"]["x-api-key"] == KEY and sent["headers"]["anthropic-version"] == API_VERSION
    assert sent["body"] == {
        "model": "claude-sonnet-5-5",
        "max_tokens": 900,
        "temperature": 0,
        "system": "SYSTEM TEXT",
        "messages": [{"role": "user", "content": "USER TEXT"}],
    }
    assert KEY.encode() not in sent["raw"]


def test_text_blocks_are_joined_and_other_blocks_ignored():
    raw = json.dumps(
        {
            "content": [
                {"type": "text", "text": "a"},
                {"type": "tool_use", "id": "x"},
                {"type": "text", "text": "b"},
            ]
        }
    ).encode()
    assert client(lambda u, h, b: raw).complete("s", "u") == "ab"


# ------------------------------------------------------------------ error mapping (messages are safe to show)
@pytest.mark.parametrize(
    ("status", "message"),
    [
        (401, "the model provider rejected the API key"),
        (403, "the model provider rejected the API key"),
        (429, "the model provider is rate limiting requests; try again shortly"),
    ],
)
def test_http_errors_are_mapped_without_leaking_anything(status, message):
    def post(url, headers, body):
        raise FetchError(f"HTTP {status}", status=status)

    with pytest.raises(LLMError) as e:
        client(post).complete("s", "u")
    assert str(e.value) == message and KEY not in str(e.value)


def test_other_fetch_errors_become_a_generic_failure():
    def post(url, headers, body):
        raise FetchError("timed out", status=None)

    with pytest.raises(LLMError, match="the model request failed: timed out"):
        client(post).complete("s", "u")


@pytest.mark.parametrize(
    "raw", [b"not json", b"{}", b'{"content": 5}', b'{"content": [{"type": "text"}]}', b"[]"]
)
def test_malformed_responses_are_rejected(raw):
    with pytest.raises(LLMError, match="unexpected response"):
        client(lambda u, h, b: raw).complete("s", "u")


@pytest.mark.parametrize("raw", [b'{"content": []}', b'{"content": [{"type": "text", "text": "  "}]}'])
def test_empty_replies_are_rejected(raw):
    with pytest.raises(LLMError, match="returned no text"):
        client(lambda u, h, b: raw).complete("s", "u")


# ------------------------------------------------------------------ configuration
def test_no_key_means_no_model():
    assert build_llm(Settings(anthropic_api_key=None)) is None
    assert build_llm(Settings(anthropic_api_key="")) is None


def test_a_key_builds_a_client_with_the_configured_model():
    s = Settings(anthropic_api_key=KEY, ai_model="m-1", ai_max_output_tokens=123)
    llm = build_llm(s, fetcher_factory=lambda: None)
    assert (llm.name, llm.model) == ("Anthropic", "m-1") and llm._max_tokens == 123


def test_the_provider_fetcher_is_locked_down():
    f = llm_fetcher(Settings(anthropic_api_key=KEY, ai_timeout_seconds=7))
    assert f.max_redirects == 0 and f.allowed_ports == frozenset({443}) and f.max_bytes == 2 * 1024 * 1024


def test_the_key_is_not_in_the_settings_repr():
    assert KEY not in repr(Settings(anthropic_api_key=KEY)) and KEY not in str(
        Settings(anthropic_api_key=KEY)
    )


# ------------------------------------------------------------------ end to end through the real fetcher
def local_provider(tls_material, **kw):
    seen: list[dict] = []
    bodies: list[tuple[str, bytes]] = []
    server = tls_server(tls_material, seen, bodies=bodies, **kw)
    port = server.server_address[1]

    def resolver(host, p, type=0):  # noqa: A002
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]

    class ToLocalServer:
        """Real Fetcher (verified TLS, no redirects, size cap); only the port is swapped so api.anthropic.com
        resolves to the local stand-in server."""

        def fetch(self, url, **kw):
            assert url.startswith("https://api.anthropic.com/")
            local = url.replace("https://api.anthropic.com/", f"https://api.anthropic.com:{port}/", 1)
            return Fetcher(
                max_bytes=2 * 1024 * 1024,
                max_redirects=0,
                resolver=resolver,
                ip_ok=loopback_only,
                tls_context=client_ctx(tls_material),
                allowed_ports=None,
            ).fetch(local, **kw)

    def factory():
        return ToLocalServer()

    llm = build_llm(Settings(anthropic_api_key=KEY), fetcher_factory=factory)
    return llm, server, seen, bodies


def test_complete_round_trip_over_verified_tls(tls_material):
    llm, server, seen, bodies = local_provider(tls_material, reply=ok_body("round trip"))
    try:
        assert llm.complete("sys", "usr") == "round trip"
    finally:
        server.shutdown()
        server.server_close()
    assert seen[0]["x-api-key"] == KEY and seen[0]["Host"].startswith("api.anthropic.com")
    path, body = bodies[0]
    assert path == "/v1/messages" and json.loads(body)["messages"][0]["content"] == "usr"


def test_a_provider_401_is_reported_as_a_rejected_key(tls_material):
    llm, server, _, _ = local_provider(tls_material, status=401, reply=b'{"error": "bad key"}')
    try:
        with pytest.raises(LLMError, match="rejected the API key"):
            llm.complete("sys", "usr")
    finally:
        server.shutdown()
        server.server_close()


def test_a_redirect_from_the_provider_is_refused_and_nothing_follows_it(tls_material):
    other: list[dict] = []
    target = tls_server(tls_material, other)
    llm, server, seen, _ = local_provider(
        tls_material, redirect_to=f"https://other.test.local:{target.server_address[1]}/steal"
    )
    try:
        with pytest.raises(LLMError, match="the model request failed"):
            llm.complete("secret system prompt", "secret evidence")
    finally:
        for s in (server, target):
            s.shutdown()
            s.server_close()
    assert other == []  # neither the prompt nor the key was sent to the redirect target
