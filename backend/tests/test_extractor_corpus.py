from __future__ import annotations

import random
import time

import pytest

from app.extraction import extract

from .corpus.cases import CASES, H_MD5, H_SHA256

ALLOWED_TYPES = {"ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "cve"}


def found(text: str) -> set[tuple[str, str]]:
    return {(i.type, i.value) for i in extract(text).indicators}


@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
def test_corpus_exact_match(case):
    got = found(case.text)
    missing, extra = case.expected - got, got - case.expected
    assert not missing and not extra, f"missing={sorted(missing)} extra={sorted(extra)}"


@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
def test_every_indicator_points_at_its_exact_source_text(case):
    for ind in extract(case.text).indicators:
        assert 0 <= ind.start < ind.end <= len(case.text)
        assert case.text[ind.start : ind.end] == ind.raw
        assert ind.type in ALLOWED_TYPES


def test_corpus_has_breadth():
    assert len(CASES) >= 150
    assert len({c.id for c in CASES}) == len(CASES), "duplicate case ids"
    kinds = {t for c in CASES for t, _ in c.expected}
    assert kinds == ALLOWED_TYPES


# ------------------------------------------------------------------ provenance details
def test_defanged_flag_and_raw_text_for_defanged_url():
    text = "payload at hxxp://evil[.]com/path today"
    by_type = {i.type: i for i in extract(text).indicators}
    assert by_type["url"].defanged and by_type["url"].raw == "hxxp://evil[.]com/path"
    assert by_type["domain"].defanged and by_type["domain"].raw == "evil[.]com"
    assert text[by_type["domain"].start : by_type["domain"].end] == "evil[.]com"


def test_plain_indicator_is_not_flagged_defanged():
    (ind,) = extract("evil.com").indicators
    assert ind.defanged is False and ind.raw == "evil.com" and (ind.start, ind.end) == (0, 8)


def test_each_occurrence_is_reported_and_unique_groups_them():
    text = "evil.com first, then EVIL[.]COM later"
    result = extract(text)
    domains = [i for i in result.indicators if i.type == "domain"]
    assert len(domains) == 2 and domains[0].start < domains[1].start
    groups = result.unique()
    assert list(groups) == [("domain", "evil.com")]
    assert len(groups[("domain", "evil.com")]) == 2


def test_extraction_is_deterministic_and_ordered_by_position():
    text = f"{H_MD5} then 203.0.113.1 and evil.com and CVE-2024-3094"
    a, b = extract(text), extract(text)
    assert a.indicators == b.indicators and a.suppressed == b.suppressed
    starts = [i.start for i in a.indicators]
    assert starts == sorted(starts)


def test_empty_and_whitespace_input():
    for text in ("", "   \n\t", "\x00\x01"):
        r = extract(text)
        assert r.indicators == [] and r.suppressed == []


# ------------------------------------------------------------------ suppression is transparent
SUPPRESSION = [
    ("Upgrade to version 2.3.4.5 or later", "version-like"),
    ("1.2.3.4.5", "version-like"),
    ("Chrome 120.0.6099.109", "invalid-ipv4-octet"),
    ("300.1.1.1", "invalid-ipv4-octet"),
    ("010.001.002.003", "leading-zero-octets"),
    ("run payload.sh now", "ambiguous-file-extension"),
    ("download report.zip", "ambiguous-file-extension"),
    ("self.name = 1", "code-identifier"),
    ("logger.info('x')", "code-identifier"),
    ("ASP.NET", "known-tech-name"),
    ("std::vector and Add::Bad", "ipv6-no-digits"),
    ("0" * 32, "placeholder-hash"),
    ("1234567890" * 3 + "12", "all-digit-hash"),
    ("http://localhost:8080/x", "url-host-invalid"),
    (f"http://evil.com/dl?id={H_MD5}", "hash-inside-url"),
]


@pytest.mark.parametrize(("text", "reason"), SUPPRESSION, ids=[r + ":" + t[:20] for t, r in SUPPRESSION])
def test_suppressed_candidates_are_recorded_with_a_reason(text, reason):
    result = extract(text)
    reasons = {s.reason for s in result.suppressed}
    assert reason in reasons, f"got {reasons}"
    for s in result.suppressed:
        assert text[s.start : s.end] == s.raw


def test_suppressed_candidates_are_never_also_indicators():
    text = "version 2.3.4.5 and payload.sh and 8.8.4.4"
    result = extract(text)
    assert {(i.type, i.value) for i in result.indicators} == {("ipv4", "8.8.4.4")}
    assert {s.raw for s in result.suppressed} >= {"2.3.4.5", "payload.sh"}


# ------------------------------------------------------------------ robustness
FRAGMENTS = [
    "http", "hxxp", "hxxps", "://", "[.]", "(.)", "{.}", "[dot]", "(at)", "[@]", "[:]", ".", "..", "com",
    "sh", "1", "2", "255", "256", ":", "::", "@", "-", "_", "a", "f", "g", "CVE-2024-1", "CVE-2024-12345",
    "​", "é", "а", "xn--", "%", "\\", "<", ">", "(", ")", "[", "]", "/", "?", "=", "&", "\n", " ",
    "\t", "0" * 32, "a" * 40, "１", "١", "😀", "\x00", "www", "evil", "203.0.113.1", "2001:db8::1",
]


def test_fuzz_never_crashes_and_offsets_stay_valid():
    rng = random.Random(1337)
    for _ in range(3000):
        text = "".join(rng.choice(FRAGMENTS) for _ in range(rng.randint(0, 60)))
        result = extract(text)
        assert result == extract(text)  # deterministic
        for ind in result.indicators:
            assert 0 <= ind.start < ind.end <= len(text)
            assert text[ind.start : ind.end] == ind.raw
            assert ind.type in ALLOWED_TYPES and ind.value
        for s in result.suppressed:
            assert 0 <= s.start < s.end <= len(text) and text[s.start : s.end] == s.raw


def test_fuzz_random_unicode():
    rng = random.Random(7)
    for _ in range(300):
        text = "".join(chr(rng.randint(1, 0x2FFF)) for _ in range(rng.randint(0, 200)))
        for ind in extract(text).indicators:
            assert text[ind.start : ind.end] == ind.raw


PATHOLOGICAL = {
    "hyphen-runs": "a-" * 400_000,
    "dot-runs": "a." * 400_000,
    "digit-dot-runs": "1." * 400_000,
    "colon-runs": ":" * 800_000,
    "hex-colon-runs": "a:" * 400_000,
    "defang-runs": "[.]" * 250_000,
    "scheme-runs": "http://" * 100_000,
    "at-runs": "a@" * 400_000,
    "long-token": "a" * 1_500_000,
    "long-hex": "f" * 1_500_000,
    "mixed-dots-hyphens": "a-b.c-d." * 150_000,
    "paren-runs": "http://a.com/" + "(" * 300_000,
}


@pytest.mark.parametrize("name", list(PATHOLOGICAL))
def test_pathological_input_finishes_quickly(name):
    text = PATHOLOGICAL[name]
    t0 = time.perf_counter()
    result = extract(text)
    elapsed = time.perf_counter() - t0
    assert elapsed < 8, f"{name}: {elapsed:.1f}s"
    assert len(result.indicators) + len(result.suppressed) < 1_000_000


def test_large_realistic_document_is_fast_and_complete():
    block = (
        f"Sample {H_SHA256} contacted hxxp://evil[.]com/a and 203.0.113.9 plus 2001:db8::1 "
        "and wrote to admin@evil.com. Version 1.2.3.4 observed.\n"
    )
    text = block * 20_000  # ~3 MB
    t0 = time.perf_counter()
    result = extract(text)
    assert time.perf_counter() - t0 < 15
    # sha256, url, domain (URL host and email domain are the same), ipv4, ipv6, email
    assert len(result.unique()) == 6
