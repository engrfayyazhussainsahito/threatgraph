"""SSRF-safe URL fetching for report ingestion.

Defences, in the order they apply:
  1. URL syntax: http/https only, no credentials, allowed ports only, sane length.
  2. DNS is resolved ONCE per hop and EVERY returned address must be public. Private, loopback,
     link-local (incl. cloud metadata 169.254.169.254), CGNAT, reserved, multicast, and
     NAT64/6to4/Teredo-embedded addresses are refused.
  3. The socket connects to the validated IP (pinned), not to the hostname, so DNS rebinding
     between check and connect is impossible. TLS still verifies the certificate against the
     original hostname (SNI + hostname check).
  4. Redirects are followed manually (max N); every hop repeats steps 1-3.
  5. Hard caps on response bytes and total wall-clock time; no compression is requested, no
     cookies or credentials are ever sent, and environment proxy settings are ignored.
The fetcher only downloads bytes. Nothing fetched is executed or rendered.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

USER_AGENT = "ThreatGraphAI/0.1 (+defensive CTI report ingestion)"
MAX_URL_LENGTH = 2048
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_ACCEPT = "text/html,text/plain,application/pdf;q=0.9,*/*;q=0.1"

_BLOCKED_V6 = [
    ipaddress.ip_network(n)
    for n in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "::/96")
]


class FetchError(Exception):
    """Safe-to-display reason the fetch was refused or failed."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status  # HTTP status when the server answered with a non-200 code


def is_public_ip(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return is_public_ip(str(ip.ipv4_mapped))
        if any(ip in net for net in _BLOCKED_V6):
            return False
    return ip.is_global and not ip.is_multicast


@dataclass(frozen=True)
class ParsedUrl:
    url: str
    scheme: str
    host: str
    port: int
    target: str  # path + query


def parse_url(url: str, allowed_ports: frozenset[int] | None) -> ParsedUrl:
    if not url or len(url) > MAX_URL_LENGTH or any(ord(c) < 33 or ord(c) == 127 for c in url):
        raise FetchError("URL is empty, too long, or contains whitespace/control characters")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise FetchError("URL is malformed") from exc
    if parts.scheme not in ("http", "https"):
        raise FetchError("only http and https URLs are allowed")
    if parts.username is not None or parts.password is not None:
        raise FetchError("URLs containing credentials are not allowed")
    host = parts.hostname
    if not host:
        raise FetchError("URL has no host")
    try:
        host = host.encode("idna").decode("ascii") if not host.isascii() else host
    except UnicodeError as exc:
        raise FetchError("URL host is not a valid domain name") from exc
    port = port or (443 if parts.scheme == "https" else 80)
    if allowed_ports is not None and port not in allowed_ports:
        allowed = ", ".join(map(str, sorted(allowed_ports)))
        raise FetchError(f"port {port} is not allowed (allowed: {allowed})")
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    return ParsedUrl(url=url, scheme=parts.scheme, host=host.lower(), port=port, target=target)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float, context: ssl.SSLContext) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_ip = ip

    def connect(self) -> None:
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


@dataclass(frozen=True)
class FetchResult:
    data: bytes
    final_url: str
    content_type: str


Resolver = Callable[..., list]


class Fetcher:
    def __init__(
        self,
        *,
        max_bytes: int,
        total_timeout: float = 20.0,
        connect_timeout: float = 10.0,
        max_redirects: int = 5,
        allowed_ports: frozenset[int] | None = frozenset({80, 443, 8080, 8443}),
        resolver: Resolver = socket.getaddrinfo,
        ip_ok: Callable[[str], bool] = is_public_ip,
        tls_context: ssl.SSLContext | None = None,
    ) -> None:
        self.max_bytes = max_bytes
        self.total_timeout = total_timeout
        self.connect_timeout = connect_timeout
        self.max_redirects = max_redirects
        self.allowed_ports = allowed_ports
        self._resolver = resolver
        self._ip_ok = ip_ok
        self._tls = tls_context or ssl.create_default_context()

    def _resolve(self, host: str, port: int) -> list[str]:
        try:
            infos = self._resolver(host, port, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError) as exc:
            raise FetchError("host name could not be resolved") from exc
        addresses = list(dict.fromkeys(info[4][0] for info in infos))
        if not addresses:
            raise FetchError("host name could not be resolved")
        blocked = [a for a in addresses if not self._ip_ok(a)]
        if blocked:  # one bad address is enough: never gamble on which one the OS picks
            raise FetchError("host resolves to a non-public address; request refused")
        return addresses

    def _connect(self, p: ParsedUrl, ip: str, timeout: float) -> http.client.HTTPConnection:
        if p.scheme == "https":
            return _PinnedHTTPSConnection(p.host, p.port, ip, timeout, self._tls)
        return _PinnedHTTPConnection(p.host, p.port, ip, timeout)

    def fetch(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> FetchResult:
        deadline = time.monotonic() + self.total_timeout
        current = url
        first_host: str | None = None
        for _hop in range(self.max_redirects + 1):
            p = parse_url(current, self.allowed_ports)
            first_host = first_host or p.host
            addresses = self._resolve(p.host, p.port)
            # caller headers (API keys): HTTPS only, and never to another host after a redirect
            extra = headers if (p.host == first_host and p.scheme == "https") else None
            conn, resp, watchdog, state = self._request(p, addresses, deadline, extra, method, body)
            try:
                if resp.status in _REDIRECT_STATUSES:
                    location = resp.getheader("Location")
                    if not location:
                        raise FetchError("redirect without a Location header")
                    current = urljoin(current, location).split("#", 1)[0]
                    if method != "GET":  # never replay a request body on a redirect
                        raise FetchError("server redirected a POST request; refused")
                    continue
                if resp.status != 200:
                    raise FetchError(f"server answered HTTP {resp.status}", status=resp.status)
                length = resp.getheader("Content-Length")
                if length and length.isdigit() and int(length) > self.max_bytes:
                    raise FetchError(self._too_large())
                data = self._read_body(resp, deadline, state)
                ctype = (resp.getheader("Content-Type") or "").split(";")[0].strip().lower()
                return FetchResult(data=data, final_url=current, content_type=ctype)
            finally:
                watchdog.cancel()
                conn.close()
        raise FetchError(f"too many redirects (more than {self.max_redirects})")

    def _too_large(self) -> str:
        return f"response is larger than the {self.max_bytes // (1024 * 1024)} MB limit"

    @staticmethod
    def _watchdog(conn: http.client.HTTPConnection, deadline: float) -> tuple[threading.Timer, dict]:
        """At the deadline, shut the socket down so even a blocked read or a slowly dripped header
        is interrupted. read() alone cannot enforce a wall-clock limit against a slow server."""
        state = {"expired": False}

        def kill() -> None:
            state["expired"] = True
            sock = getattr(conn, "sock", None)
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        timer = threading.Timer(max(0.0, deadline - time.monotonic()), kill)
        timer.daemon = True
        timer.start()
        return timer, state

    def _request(  # noqa: ANN202
        self,
        p: ParsedUrl,
        addresses: list[str],
        deadline: float,
        extra: dict[str, str] | None = None,
        method: str = "GET",
        body: bytes | None = None,
    ):
        last_error: Exception | None = None
        for ip in addresses:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FetchError("download exceeded the time limit")
            conn = self._connect(p, ip, min(self.connect_timeout, remaining))
            watchdog, state = self._watchdog(conn, deadline)
            try:
                conn.request(
                    method,
                    p.target,
                    body=body,
                    headers={
                        "User-Agent": USER_AGENT,
                        "Accept": _ACCEPT,
                        "Accept-Encoding": "identity",
                        "Connection": "close",
                        **(extra or {}),
                    },
                )
                return conn, conn.getresponse(), watchdog, state
            except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
                watchdog.cancel()
                conn.close()
                if state["expired"]:
                    raise FetchError("download exceeded the time limit") from exc
                last_error = exc
        raise FetchError(f"could not connect to the server ({type(last_error).__name__})")

    def _read_body(self, resp: http.client.HTTPResponse, deadline: float, state: dict) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            if time.monotonic() > deadline:
                raise FetchError("download exceeded the time limit")
            try:
                chunk = resp.read1(64 * 1024)  # returns what has arrived instead of waiting for 64 KB
            except (OSError, http.client.HTTPException) as exc:
                if state["expired"]:
                    raise FetchError("download exceeded the time limit") from exc
                raise FetchError(f"download failed ({type(exc).__name__})") from exc
            if not chunk:
                return b"".join(chunks)
            total += len(chunk)
            if total > self.max_bytes:
                raise FetchError(self._too_large())
            chunks.append(chunk)


EXTENSION_FOR_CONTENT_TYPE = {
    "text/html": "html",
    "application/xhtml+xml": "html",
    "text/plain": "txt",
    "text/markdown": "md",
    "text/csv": "csv",
    "application/json": "json",
    "application/pdf": "pdf",
}


def filename_for(final_url: str, content_type: str) -> str:
    """Pick a display filename whose extension reflects what the server SAYS it sent; the bytes are
    then sniffed against it by the normal upload validation."""
    ext = EXTENSION_FOR_CONTENT_TYPE.get(content_type)
    if ext is None:
        raise FetchError(f"content type '{content_type or 'unknown'}' is not supported")
    parts = urlsplit(final_url)
    base = (parts.path.rstrip("/").rsplit("/", 1)[-1] or parts.hostname or "page").split(".")[0] or "page"
    return f"{base[:80]}.{ext}"
