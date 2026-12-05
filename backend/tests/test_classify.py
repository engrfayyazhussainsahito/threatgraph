from __future__ import annotations

import pytest

from app.extraction import classify, extract

from .corpus.cases import CASES


@pytest.mark.parametrize(
    ("kind", "value", "verdict"),
    [
        ("ipv4", "192.0.2.10", "example"),
        ("ipv4", "198.51.100.7", "example"),
        ("ipv4", "203.0.113.200", "example"),
        ("ipv6", "2001:db8::1", "example"),
        ("domain", "example.com", "example"),
        ("domain", "login.example.org", "example"),
        ("domain", "host.example", "example"),
        ("domain", "api.test", "example"),
        ("url", "https://www.example.net/a", "example"),
        ("url", "http://203.0.113.5/x", "example"),
        ("email", "a@example.com", "example"),
        ("ipv4", "8.8.4.4", "unknown"),
        ("domain", "evil-site.net", "unknown"),
        ("sha256", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "unknown"),
        ("cve", "CVE-2024-3094", "unknown"),
    ],
)
def test_verdicts_follow_only_from_the_value(kind, value, verdict):
    assert classify(kind, value).verdict == verdict


@pytest.mark.parametrize(
    ("kind", "value", "tag"),
    [
        ("ipv4", "10.1.2.3", "private-address"),
        ("ipv4", "127.0.0.1", "loopback"),
        ("ipv4", "169.254.169.254", "link-local"),
        ("ipv4", "0.0.0.0", "unspecified"),
        ("ipv4", "224.0.0.1", "multicast"),
        ("ipv4", "100.64.0.1", "non-global"),
        ("ipv6", "::1", "loopback"),
        ("ipv6", "fd00::1", "private-address"),
        ("ipv6", "::ffff:10.0.0.1", "private-address"),
        ("domain", "abcdefghijklmnop.onion", "tor-hidden-service"),
        ("domain", "xn--pple-43d.com", "idn-punycode"),
        ("url", "http://user:pw@evil.com/x", "contains-credentials"),
        ("md5", "d41d8cd98f00b204e9800998ecf8427e", "hash-of-empty-input"),
        ("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "hash-of-empty-input"),
        ("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "hash-of-empty-input"),
    ],
)
def test_descriptive_tags(kind, value, tag):
    assert tag in classify(kind, value).tags


def test_non_routable_addresses_are_not_called_benign():
    for ip in ("10.1.2.3", "127.0.0.1", "169.254.169.254", "::1"):
        assert classify("ipv4" if "." in ip else "ipv6", ip).verdict == "unknown"


def test_classifier_never_assigns_a_judgement_verdict_to_anything_in_the_corpus():
    seen = set()
    for case in CASES:
        for ind in extract(case.text).indicators:
            seen.add(classify(ind.type, ind.value).verdict)
    assert seen <= {"example", "unknown"}
    assert "malicious" not in seen and "suspicious" not in seen and "benign" not in seen


def test_example_verdict_carries_a_reason():
    c = classify("ipv4", "203.0.113.9")
    assert c.verdict == "example" and "RFC 5737" in (c.reason or "")
    assert classify("ipv4", "8.8.4.4").reason is None


def test_placeholder_domain_is_suppressed_not_extracted():
    r = extract("xxx.xxx.xxx.xxx")
    assert not r.indicators and {s.reason for s in r.suppressed} == {"placeholder-domain"}
