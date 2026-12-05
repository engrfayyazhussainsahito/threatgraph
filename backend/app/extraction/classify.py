"""Initial classification of freshly extracted indicators.

This module only states facts that follow from the value itself (it sits in an RFC 5737
documentation range, it is a reserved example domain...). It NEVER returns malicious, suspicious
or benign: those verdicts need evidence and an analyst. Everything else stays `unknown`.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

_DOC_V4 = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
_DOC_V6 = ipaddress.ip_network("2001:db8::/32")
_EXAMPLE_REGISTERED = ("example.com", "example.net", "example.org")
_EXAMPLE_TLDS = ("example", "test", "invalid")
# SHA/MD5 of zero-length input: a well-known constant, not evidence about any real sample.
_EMPTY_HASHES = {
    "md5": "d41d8cd98f00b204e9800998ecf8427e",
    "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}


@dataclass(frozen=True)
class Classification:
    verdict: str = "unknown"
    reason: str | None = None
    tags: list[str] = field(default_factory=list)


def _classify_ip(value: str) -> Classification:
    ip = ipaddress.ip_address(value)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        inner = _classify_ip(str(ip.ipv4_mapped))
        return Classification(inner.verdict, inner.reason, ["ipv4-mapped", *inner.tags])
    if any(ip in net for net in _DOC_V4) or (ip.version == 6 and ip in _DOC_V6):
        rfc = "RFC 3849" if ip.version == 6 else "RFC 5737"
        return Classification("example", f"{rfc} documentation address range", ["documentation-range"])
    tags: list[str] = []
    if ip.is_loopback:
        tags.append("loopback")
    elif ip.is_link_local:
        tags.append("link-local")
    elif ip.is_multicast:
        tags.append("multicast")
    elif ip.is_unspecified:
        tags.append("unspecified")
    elif ip.is_private:
        tags.append("private-address")
    elif not ip.is_global:
        tags.append("non-global")
    if tags:
        tags.append("non-routable")
    return Classification(tags=tags)


def _domain_tags(domain: str) -> list[str]:
    tags = []
    if domain.endswith(".onion"):
        tags.append("tor-hidden-service")
    if any(label.startswith("xn--") for label in domain.split(".")):
        tags.append("idn-punycode")  # review for look-alike (homograph) characters
    return tags


def _classify_domain(domain: str) -> Classification:
    labels = domain.split(".")
    if labels[-1] in _EXAMPLE_TLDS:
        reason = f"reserved example name (RFC 2606/6761, .{labels[-1]})"
        return Classification("example", reason, ["reserved-name"])
    if ".".join(labels[-2:]) in _EXAMPLE_REGISTERED:
        return Classification("example", "reserved example domain (RFC 2606)", ["reserved-name"])
    return Classification(tags=_domain_tags(domain))


def classify(kind: str, value: str) -> Classification:
    if kind in ("ipv4", "ipv6"):
        return _classify_ip(value)
    if kind == "domain":
        return _classify_domain(value)
    if kind == "email":
        inner = _classify_domain(value.rpartition("@")[2])
        return Classification(inner.verdict, inner.reason, inner.tags)
    if kind == "url":
        authority = value.partition("://")[2]
        for ch in "/?#":
            authority = authority.split(ch, 1)[0]
        tags = ["contains-credentials"] if "@" in authority else []
        host = authority.rpartition("@")[2]
        if host.startswith("["):
            inner = _classify_ip(host[1 : host.find("]")])
        else:
            host = host.rpartition(":")[0] if host.rpartition(":")[2].isdigit() else host
            try:
                ipaddress.ip_address(host)
                inner = _classify_ip(host)
            except ValueError:
                inner = _classify_domain(host)
        return Classification(inner.verdict, inner.reason, [*tags, *inner.tags])
    if kind in _EMPTY_HASHES and value == _EMPTY_HASHES[kind]:
        return Classification(tags=["hash-of-empty-input"])
    return Classification()
