"""Caller-supplied headers (API keys) must reach the intended HTTPS host and nowhere else."""

from __future__ import annotations

import http.server
import shutil
import socket
import ssl
import subprocess
import threading

import pytest

from app.ingestion.fetch import Fetcher, FetchError

from .helpers import local_server

OPENSSL = shutil.which("openssl")
pytestmark = pytest.mark.skipif(OPENSSL is None, reason="openssl not available")


def loopback_only(ip: str) -> bool:
    return ip == "127.0.0.1"


def resolver(host, port, type=0):  # noqa: A002
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]


@pytest.fixture(scope="module")
def tls_material(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    key, crt = d / "k.pem", d / "c.pem"
    subprocess.run(  # noqa: S603
        [
            OPENSSL,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(crt),
            "-days",
            "2",
            "-subj",
            "/CN=api.test.local",
            "-addext",
            "subjectAltName=DNS:api.test.local,DNS:other.test.local,DNS:api.anthropic.com",
        ],
        check=True,
        capture_output=True,
    )
    return key, crt


def tls_server(
    tls_material,
    seen: list[dict],
    redirect_to: str | None = None,
    bodies: list[tuple[str, bytes]] | None = None,
    status: int = 200,
    reply: bytes = b"ok",
):
    key, crt = tls_material

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):  # noqa: ANN002
            pass

        def _respond(self):
            if redirect_to:
                self.send_response(302)
                self.send_header("Location", redirect_to)
                self.send_header("Content-Length", "0")
            else:
                self.send_response(status)
                self.send_header("Content-Length", str(len(reply)))
            self.send_header("Connection", "close")
            self.end_headers()
            if not redirect_to:
                self.wfile.write(reply)

        def do_GET(self):  # noqa: N802
            seen.append(dict(self.headers))
            self._respond()

        def do_POST(self):  # noqa: N802
            seen.append(dict(self.headers))
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if bodies is not None:
                bodies.append((self.path, body))
            self._respond()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def client_ctx(tls_material):
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(tls_material[1])
    return ctx


def make(tls_material, **kw):
    return Fetcher(
        max_bytes=1000,
        resolver=resolver,
        ip_ok=loopback_only,
        tls_context=client_ctx(tls_material),
        allowed_ports=None,
        **kw,
    )


def test_headers_are_sent_over_verified_https(tls_material):
    seen: list[dict] = []
    server = tls_server(tls_material, seen)
    try:
        r = make(tls_material).fetch(
            f"https://api.test.local:{server.server_address[1]}/x", headers={"x-apikey": "k-123"}
        )
    finally:
        server.shutdown()
        server.server_close()
    assert r.data == b"ok" and seen[0]["x-apikey"] == "k-123"
    assert seen[0]["Host"].startswith("api.test.local")


def test_headers_are_never_sent_over_plain_http():
    seen: list[dict] = []

    def route(h):
        seen.append(dict(h.headers))
        h.reply(200, b"ok")

    with local_server({"/x": route}) as (host, port):
        Fetcher(max_bytes=100, ip_ok=loopback_only, allowed_ports=None).fetch(
            f"http://{host}:{port}/x", headers={"x-apikey": "k-123"}
        )
    assert "x-apikey" not in {k.lower() for k in seen[0]}


def test_headers_are_dropped_when_a_redirect_leads_to_another_host(tls_material):
    seen_a: list[dict] = []
    seen_b: list[dict] = []
    b = tls_server(tls_material, seen_b)
    a = tls_server(tls_material, seen_a, redirect_to=f"https://other.test.local:{b.server_address[1]}/y")
    try:
        r = make(tls_material, max_redirects=2).fetch(
            f"https://api.test.local:{a.server_address[1]}/x", headers={"x-apikey": "k-123"}
        )
    finally:
        for s in (a, b):
            s.shutdown()
            s.server_close()
    assert r.data == b"ok"
    assert seen_a[0]["x-apikey"] == "k-123"  # the intended host received the key
    assert "x-apikey" not in {k.lower() for k in seen_b[0]}  # the redirect target did not
    assert seen_b[0]["Host"].startswith("other.test.local")


def test_redirects_can_be_disabled_entirely(tls_material):
    seen: list[dict] = []
    server = tls_server(tls_material, seen, redirect_to="https://elsewhere.example/")
    try:
        with pytest.raises(FetchError, match="too many redirects"):
            make(tls_material, max_redirects=0).fetch(
                f"https://api.test.local:{server.server_address[1]}/x", headers={"x-apikey": "k-123"}
            )
    finally:
        server.shutdown()
        server.server_close()


def test_post_sends_the_body_and_headers_to_the_intended_host(tls_material):
    seen: list[dict] = []
    bodies: list[tuple[str, bytes]] = []
    server = tls_server(tls_material, seen, bodies=bodies)
    try:
        r = make(tls_material).fetch(
            f"https://api.test.local:{server.server_address[1]}/v1/x",
            headers={"x-apikey": "k-123", "content-type": "application/json"},
            method="POST",
            body=b'{"a": 1}',
        )
    finally:
        server.shutdown()
        server.server_close()
    assert r.data == b"ok"
    assert bodies == [("/v1/x", b'{"a": 1}')]
    assert seen[0]["x-apikey"] == "k-123" and seen[0]["content-type"] == "application/json"


def test_a_post_is_never_replayed_to_a_redirect_target(tls_material):
    seen_a: list[dict] = []
    seen_b: list[dict] = []
    bodies_b: list[tuple[str, bytes]] = []
    b = tls_server(tls_material, seen_b, bodies=bodies_b)
    a = tls_server(tls_material, seen_a, redirect_to=f"https://other.test.local:{b.server_address[1]}/y")
    try:
        with pytest.raises(FetchError, match="redirected a POST request; refused"):
            make(tls_material, max_redirects=2).fetch(
                f"https://api.test.local:{a.server_address[1]}/x",
                headers={"x-apikey": "k-123"},
                method="POST",
                body=b"secret-prompt",
            )
    finally:
        for s in (a, b):
            s.shutdown()
            s.server_close()
    assert seen_b == [] and bodies_b == []  # the redirect target received nothing
