from __future__ import annotations

import socket
import ssl
from unittest.mock import MagicMock

import pytest

from app.ingestion import fetch as fetch_mod
from app.ingestion.fetch import (
    Fetcher,
    FetchError,
    _PinnedHTTPSConnection,
    filename_for,
    is_public_ip,
    parse_url,
)

from .helpers import local_server, slow_body


# ------------------------------------------------------------------ IP policy
@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1", "127.255.255.254", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
        "169.254.169.254", "169.254.0.1", "100.64.0.1", "100.100.100.200", "0.0.0.0", "255.255.255.255",
        "224.0.0.1", "240.0.0.1", "192.0.0.192", "192.0.2.1", "198.51.100.1", "203.0.113.1",
        "::1", "::", "fe80::1", "fd00:ec2::254", "fc00::1", "ff02::1", "2001:db8::1",
        "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
        "64:ff9b::7f00:1", "64:ff9b::a00:1", "2002:7f00:1::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        "not-an-ip", "", "999.1.1.1",
    ],
)
def test_non_public_addresses_are_refused(ip):
    assert is_public_ip(ip) is False


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "2001:4860:4860::8888"])
def test_public_addresses_are_allowed(ip):
    assert is_public_ip(ip) is True


# ------------------------------------------------------------------ URL syntax
@pytest.mark.parametrize(
    ("url", "fragment"),
    [
        ("", "empty"),
        ("ftp://example.com/x", "only http"),
        ("file:///etc/passwd", "only http"),
        ("gopher://example.com/", "only http"),
        ("javascript:alert(1)", "only http"),
        ("http://", "no host"),
        ("http://user:pw@example.com/", "credentials"),
        ("http://user@example.com/", "credentials"),
        ("http://127.0.0.1\\@example.com/", "credentials"),  # parser-differential trick
        ("http://example.com:22/", "port 22"),
        ("http://example.com:6379/", "port 6379"),
        ("http://example.com:99999/", "malformed"),
        ("http://exa mple.com/", "whitespace"),
        ("http://example.com/\r\nHost: evil", "whitespace"),
        ("http://example.com/" + "a" * 3000, "too long"),
    ],
)
def test_bad_urls_are_refused(url, fragment):
    with pytest.raises(FetchError) as e:
        parse_url(url, frozenset({80, 443, 8080, 8443}))
    assert fragment in str(e.value)


def test_parse_url_normalises_ports_hosts_and_targets():
    p = parse_url("HTTPS://Example.COM/a/b?x=1#frag", frozenset({443}))
    assert (p.scheme, p.host, p.port, p.target) == ("https", "example.com", 443, "/a/b?x=1")
    assert parse_url("http://example.com", frozenset({80})).target == "/"
    assert parse_url("http://bücher.de/", None).host == "xn--bcher-kva.de"
    assert parse_url("http://example.com:8080/", frozenset({8080})).port == 8080


# ------------------------------------------------------------------ resolution policy (no network)
def make_resolver(mapping):
    calls = []

    def resolver(host, port, type=0):  # noqa: A002
        calls.append(host)
        if host not in mapping:
            raise socket.gaierror("nope")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in mapping[host]]

    resolver.calls = calls
    return resolver


@pytest.mark.parametrize(
    "ips",
    [["127.0.0.1"], ["10.1.2.3"], ["169.254.169.254"], ["8.8.8.8", "127.0.0.1"], ["127.0.0.1", "8.8.8.8"], ["::1"]],
)
def test_hosts_resolving_to_any_private_address_are_refused_before_connecting(ips, monkeypatch):
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("must not connect"))
    f = Fetcher(max_bytes=1000, resolver=make_resolver({"evil.example": ips}))
    with pytest.raises(FetchError, match="non-public"):
        f.fetch("http://evil.example/")


@pytest.mark.parametrize("host", ["localhost", "2130706433", "0x7f.0.0.1", "0177.0.0.1", "127.1", "[::1]", "[::ffff:7f00:1]"])
def test_loopback_in_every_spelling_is_refused_by_the_real_resolver(host):
    f = Fetcher(max_bytes=1000)  # real getaddrinfo + real policy
    with pytest.raises(FetchError):
        f.fetch(f"http://{host}/")


def test_unresolvable_host():
    f = Fetcher(max_bytes=1000, resolver=make_resolver({}))
    with pytest.raises(FetchError, match="could not be resolved"):
        f.fetch("http://nope.example/")


# ------------------------------------------------------------------ real fetching against a local server
def loopback_only(ip: str) -> bool:
    """Test policy: allow ONLY the local test server, keep the real policy for everything else."""
    return ip == "127.0.0.1" or is_public_ip(ip)


def local_fetcher(**kw):
    kw.setdefault("max_bytes", 1024 * 1024)
    kw.setdefault("allowed_ports", None)
    kw.setdefault("ip_ok", loopback_only)
    return Fetcher(**kw)


def test_successful_fetch_returns_bytes_type_and_final_url():
    routes = {"/ok": lambda h: h.reply(200, b"<html><body>hello 203.0.113.9</body></html>")}
    with local_server(routes) as (host, port):
        r = local_fetcher().fetch(f"http://{host}:{port}/ok?x=1")
    assert b"203.0.113.9" in r.data and r.content_type == "text/html" and r.final_url.endswith("/ok?x=1")


def test_connection_is_pinned_to_the_validated_ip_and_host_header_is_the_name():
    seen = {}

    def echo(h):
        seen["host"] = h.headers["Host"]
        seen["ua"] = h.headers["User-Agent"]
        seen["enc"] = h.headers["Accept-Encoding"]
        seen["cookie"] = h.headers.get("Cookie")
        seen["auth"] = h.headers.get("Authorization")
        h.reply(200, b"ok", "text/plain")

    resolver_calls = []

    def rebinding_resolver(host, port, type=0):  # noqa: A002
        # First answer is loopback (allowed by the test policy). A second lookup would return the
        # cloud metadata address; if the fetcher ever resolved twice it could be redirected there.
        resolver_calls.append(host)
        ip = "127.0.0.1" if len(resolver_calls) == 1 else "169.254.169.254"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    with local_server({"/echo": echo}) as (_, port):
        r = local_fetcher(resolver=rebinding_resolver).fetch(f"http://reports.example:{port}/echo")
    assert r.data == b"ok"
    assert len(resolver_calls) == 1  # resolved exactly once per hop
    assert seen["host"] == f"reports.example:{port}"
    assert seen["ua"].startswith("ThreatGraphAI/") and seen["enc"] == "identity"
    assert seen["cookie"] is None and seen["auth"] is None


def test_redirect_to_a_private_address_is_blocked_on_the_hop():
    with local_server({"/go": lambda h: h.reply(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})}) as (host, port):
        with pytest.raises(FetchError, match="non-public"):
            local_fetcher().fetch(f"http://{host}:{port}/go")


def test_redirect_to_a_disallowed_scheme_or_credentials_is_blocked():
    with local_server(
        {
            "/file": lambda h: h.reply(302, headers={"Location": "file:///etc/passwd"}),
            "/creds": lambda h: h.reply(302, headers={"Location": "http://u:p@example.com/"}),
        }
    ) as (host, port):
        for path, msg in (("/file", "only http"), ("/creds", "credentials")):
            with pytest.raises(FetchError, match=msg):
                local_fetcher().fetch(f"http://{host}:{port}{path}")


def test_redirect_chain_is_followed_with_relative_locations():
    routes = {
        "/a": lambda h: h.reply(301, headers={"Location": "/b"}),
        "/b": lambda h: h.reply(307, headers={"Location": "c?x=1#frag"}),
        "/c": lambda h: h.reply(200, b"done", "text/plain"),
    }
    with local_server(routes) as (host, port):
        r = local_fetcher().fetch(f"http://{host}:{port}/a")
    assert r.data == b"done" and r.final_url.endswith("/c?x=1")


def test_redirect_loop_and_missing_location():
    routes = {
        "/loop": lambda h: h.reply(302, headers={"Location": "/loop"}),
        "/nolocation": lambda h: h.reply(302),
    }
    with local_server(routes) as (host, port):
        with pytest.raises(FetchError, match="too many redirects"):
            local_fetcher(max_redirects=3).fetch(f"http://{host}:{port}/loop")
        with pytest.raises(FetchError, match="Location"):
            local_fetcher().fetch(f"http://{host}:{port}/nolocation")


def test_size_limit_by_content_length_and_by_streaming():
    def chunked_endless(h):  # no Content-Length: must be stopped while streaming
        h.send_response(200)
        h.send_header("Content-Type", "text/plain")
        h.send_header("Connection", "close")
        h.end_headers()
        try:
            for _ in range(10_000):
                h.wfile.write(b"a" * 1024)
        except OSError:
            pass

    routes = {"/declared": lambda h: h.reply(200, b"a" * 5000), "/stream": chunked_endless}
    with local_server(routes) as (host, port):
        with pytest.raises(FetchError, match="larger than"):
            local_fetcher(max_bytes=1000).fetch(f"http://{host}:{port}/declared")
        with pytest.raises(FetchError, match="larger than"):
            local_fetcher(max_bytes=100_000).fetch(f"http://{host}:{port}/stream")


def test_slow_download_hits_the_wall_clock_limit():
    import time

    with local_server({"/slow": lambda h: slow_body(h, seconds=10)}) as (host, port):
        t0 = time.monotonic()
        with pytest.raises(FetchError, match="time limit"):
            local_fetcher(total_timeout=1.0).fetch(f"http://{host}:{port}/slow")
        assert time.monotonic() - t0 < 5


def test_slowly_dripped_headers_hit_the_wall_clock_limit():
    import time

    def drip_headers(h):
        h.wfile.write(b"HTTP/1.1 200 OK\r\nX-Slow: ")
        h.wfile.flush()
        end = time.monotonic() + 10
        try:
            while time.monotonic() < end:  # the header line never ends
                h.wfile.write(b"a")
                h.wfile.flush()
                time.sleep(0.2)
        except OSError:
            pass

    with local_server({"/h": drip_headers}) as (host, port):
        t0 = time.monotonic()
        with pytest.raises(FetchError, match="time limit"):
            local_fetcher(total_timeout=1.0).fetch(f"http://{host}:{port}/h")
        assert time.monotonic() - t0 < 5


def test_non_200_and_connection_failures():
    with local_server({"/err": lambda h: h.reply(500, b"boom")}) as (host, port):
        with pytest.raises(FetchError, match="HTTP 500"):
            local_fetcher().fetch(f"http://{host}:{port}/err")
        with pytest.raises(FetchError, match="HTTP 404"):
            local_fetcher().fetch(f"http://{host}:{port}/missing")
    with pytest.raises(FetchError, match="could not connect"):  # server is gone now
        local_fetcher().fetch(f"http://{host}:{port}/x")


def test_default_port_allowlist_applies_to_the_real_fetcher():
    with pytest.raises(FetchError, match="port 9999"):
        Fetcher(max_bytes=1000).fetch("http://example.com:9999/")


# ------------------------------------------------------------------ TLS pinning
def test_tls_connects_to_the_pinned_ip_but_verifies_the_hostname(monkeypatch):
    connected = {}
    fake_sock = MagicMock()

    def fake_create_connection(address, timeout=None):
        connected["address"] = address
        return fake_sock

    monkeypatch.setattr(fetch_mod.socket, "create_connection", fake_create_connection)
    ctx = MagicMock(spec=ssl.SSLContext)
    ctx.wrap_socket.return_value = MagicMock()
    conn = _PinnedHTTPSConnection("reports.example", 443, "93.184.216.34", 5, ctx)
    conn.connect()
    assert connected["address"] == ("93.184.216.34", 443)  # the validated IP, not a fresh DNS lookup
    ctx.wrap_socket.assert_called_once_with(fake_sock, server_hostname="reports.example")


def test_default_tls_context_verifies_certificates():
    ctx = Fetcher(max_bytes=1).__dict__["_tls"]
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True


# ------------------------------------------------------------------ filenames from content types
@pytest.mark.parametrize(
    ("url", "ctype", "expected"),
    [
        ("https://x.example/reports/apt-report.html", "text/html", "apt-report.html"),
        ("https://x.example/a/b.pdf", "application/pdf", "b.pdf"),
        ("https://x.example/", "text/html", "x.html"),
        ("https://x.example/dl?id=1", "text/plain", "dl.txt"),
        ("https://x.example/run.exe", "text/plain", "run.txt"),  # extension comes from the content type
    ],
)
def test_filename_for(url, ctype, expected):
    assert filename_for(url, ctype) == expected


@pytest.mark.parametrize("ctype", ["application/octet-stream", "application/zip", "image/png", ""])
def test_unsupported_content_types_are_refused(ctype):
    with pytest.raises(FetchError, match="not supported"):
        filename_for("https://x.example/a", ctype)
