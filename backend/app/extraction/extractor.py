"""Deterministic IOC extraction. No AI, no network, no randomness.

Pipeline: refang (undo defanging, keeping an edit map back to the original text) -> find
candidates with bounded regexes -> validate -> report with exact original offsets.

Anything that looked like an indicator but was rejected on purpose (version numbers, file names,
code identifiers, placeholder hashes...) is returned in `Extraction.suppressed` with a reason, so
an analyst can see and overrule the decision. Candidates that are merely malformed (a time such as
12:30:45, an unknown TLD) are dropped silently because they are not plausible indicators.

`confidence` on an Indicator is the confidence that the string really is an indicator OF THAT TYPE.
It says nothing about whether the indicator is malicious.
"""

from __future__ import annotations

import ipaddress
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

EXTRACTOR_VERSION = "1"
MAX_SUPPRESSED = 5000
MAX_NESTED_URLS = 3
MAX_URL_LENGTH = 2048

# TLDs that are also common file extensions. A bare "payload.sh" is far more likely a file name
# than a domain, so these are only accepted when defanged, inside a URL or in an email address.
AMBIGUOUS_FILE_TLDS = frozenset(
    {"cab", "cc", "dot", "java", "md", "mov", "pl", "pm", "ps", "py", "rs", "sh", "so", "zip"}
)
# Reserved names (RFC 2606 / 6761) are not in the IANA root zone but are worth extracting and
# labelling as "example" rather than ignoring.
EXTRA_TLDS = frozenset({"example", "test", "invalid"})
KNOWN_TECH_NAMES = frozenset({"asp.net", "vb.net"})
CODE_PREFIXES = frozenset(
    {
        "self", "this", "os", "sys", "np", "pd", "obj", "args", "kwargs", "logger", "log", "console",
        "window", "document", "request", "req", "res", "response", "config", "cfg", "ctx", "json",
        "math", "str", "fs", "df", "cls", "ret", "result", "item", "node", "el", "elem", "e", "err",
        "error",
    }
)

_L = r"A-Za-z0-9À-ÖØ-öø-ɏͰ-ϿЀ-ӿ"
_LABEL = rf"[{_L}]+(?:-+[{_L}]+)*"


@dataclass(frozen=True)
class Indicator:
    type: str  # ipv4 ipv6 domain url email md5 sha1 sha256 cve
    value: str  # canonical form
    raw: str  # exactly as written in the source text (possibly defanged)
    start: int  # offsets into the ORIGINAL text; text[start:end] == raw
    end: int
    defanged: bool
    confidence: float
    derived_from: str | None = None  # "url" / "email" when this is a host or domain of one


@dataclass(frozen=True)
class Suppressed:
    raw: str
    start: int
    end: int
    reason: str
    type_guess: str


@dataclass
class Extraction:
    indicators: list[Indicator] = field(default_factory=list)
    suppressed: list[Suppressed] = field(default_factory=list)

    def unique(self) -> dict[tuple[str, str], list[Indicator]]:
        """Group occurrences by (type, canonical value), in order of first appearance."""
        groups: dict[tuple[str, str], list[Indicator]] = {}
        for ind in self.indicators:
            groups.setdefault((ind.type, ind.value), []).append(ind)
        return groups


@lru_cache(maxsize=1)
def _tlds() -> frozenset[str]:
    path = Path(__file__).with_name("tlds.txt")
    names = {
        line.strip().lower()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    }
    return frozenset(names | EXTRA_TLDS)


# --------------------------------------------------------------------------- refanging
_REFANG_RE = re.compile(
    r"(?P<zw>[​‌‍⁠﻿])"
    r"|(?P<sep>\[://\])"
    r"|(?P<colon>\[:\])"
    r"|(?P<slash>\[/\])"
    r"|\b(?P<hxxp>hxxps?)(?=\[?:)"
    r"|\b(?P<fxp>fxp)(?=\[?:)"
    r"|(?P<dot>\[\.\]|\(\.\)|\{\.\})"
    r"|(?<=[A-Za-z0-9])(?P<dotw> ?[\[({]dot[\])}] ?)(?=[A-Za-z0-9])"
    r"|(?P<at>\[@\]|\(@\)|\{@\})"
    r"|(?<=[A-Za-z0-9])(?P<atw>[\[({]at[\])}])(?=[A-Za-z0-9])"
    r"|(?<=[A-Za-z0-9])(?P<bs>\\\.)(?=[A-Za-z0-9])",
    re.IGNORECASE,
)


class _Refanged:
    """Refanged text plus a map from refanged offsets back to the original text."""

    def __init__(self, original: str) -> None:
        self.original = original
        pieces: list[str] = []
        self._rs: list[int] = []  # refanged start of each edit
        self._re: list[int] = []  # refanged end
        self._os: list[int] = []  # original start
        self._oe: list[int] = []  # original end
        last_o = 0
        out_len = 0
        for m in _REFANG_RE.finditer(original):
            kind = m.lastgroup
            if kind == "zw":
                rep = ""
            elif kind == "sep":
                rep = "://"
            elif kind == "colon":
                rep = ":"
            elif kind == "slash":
                rep = "/"
            elif kind == "hxxp":
                rep = "https" if m.group(0).lower().endswith("s") else "http"
            elif kind == "fxp":
                rep = "ftp"
            elif kind in ("dot", "dotw", "bs"):
                rep = "."
            else:  # at / atw
                rep = "@"
            gap = original[last_o : m.start()]
            pieces.append(gap)
            out_len += len(gap)
            self._rs.append(out_len)
            pieces.append(rep)
            out_len += len(rep)
            self._re.append(out_len)
            self._os.append(m.start())
            self._oe.append(m.end())
            last_o = m.end()
        pieces.append(original[last_o:])
        self.text = "".join(pieces) if self._rs else original

    def orig_start(self, p: int) -> int:
        i = bisect_right(self._rs, p) - 1
        if i >= 0 and self._rs[i] <= p < self._re[i]:
            return self._os[i]
        j = bisect_right(self._re, p) - 1
        return p + (self._oe[j] - self._re[j]) if j >= 0 else p

    def orig_end(self, e: int) -> int:
        p = e - 1
        i = bisect_right(self._rs, p) - 1
        if i >= 0 and self._rs[i] <= p < self._re[i]:
            return self._oe[i]
        j = bisect_right(self._re, p) - 1
        return p + (self._oe[j] - self._re[j]) + 1 if j >= 0 else p + 1

    def edited_in(self, s: int, e: int) -> bool:
        i = bisect_right(self._re, s)
        return i < len(self._rs) and self._rs[i] < e


# --------------------------------------------------------------------------- patterns
_URL_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])(?:https?|ftps?|sftp)://"
    r"[^\s<>\"'`\\^{}|‘’“”«»‹›　-〿＀-￯]{1," + str(MAX_URL_LENGTH) + "}",
    re.IGNORECASE,
)
_NESTED_SCHEME_RE = re.compile(r"(?:https?|ftps?|sftp)://", re.IGNORECASE)
_EMAIL_RE = re.compile(
    rf"(?<![A-Za-z0-9._%+@-])([A-Za-z0-9._%+-]{{1,64}})@({_LABEL}(?:\.{_LABEL})+)(?![{_L}_@-])"
)
_DOMAIN_RE = re.compile(rf"(?<![{_L}._@/\\-])({_LABEL}(?:\.{_LABEL})+)(?![{_L}_@-])")
_IPV4_RE = re.compile(
    r"(?<![A-Za-z0-9_.])[0-9]{1,6}(?:\.[0-9]{1,6}){3,15}(?![A-Za-z0-9_])(?!\.[A-Za-z0-9])"
)
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9_:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}"
    r"(?:\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})?(?:%[A-Za-z0-9_.-]{1,32})?(?![A-Za-z0-9_:])"
)
_HASH_RE = re.compile(r"(?<![A-Za-z0-9])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![A-Za-z0-9])")
_CVE_RE = re.compile(r"(?<![A-Za-z0-9_-])CVE-([0-9]{4})-([0-9]{4,7})(?![A-Za-z0-9_])", re.IGNORECASE)
_VERSION_CONTEXT_RE = re.compile(
    r"(?:\b(?:version|ver|build|release|rev|revision|v)\.?[:=]?\s*)$", re.IGNORECASE
)
_HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
_BASE_CONFIDENCE = {
    "url": 0.95, "email": 0.9, "ipv4": 0.9, "ipv6": 0.9, "domain": 0.85,
    "md5": 0.85, "sha1": 0.9, "sha256": 0.95, "cve": 0.98,
}


# --------------------------------------------------------------------------- validators
def canonical_domain(raw: str) -> str | None:
    """Lowercase, punycode-encode and validate a dotted name. None if it is not a valid domain."""
    if len(raw) > 400:
        return None
    out: list[str] = []
    for label in raw.split("."):
        label = label.lower()
        if not label.isascii():
            try:
                label = label.encode("idna").decode("ascii")
            except UnicodeError:
                return None
        if not 1 <= len(label) <= 63 or label[0] == "-" or label[-1] == "-":
            return None
        out.append(label)
    name = ".".join(out)
    if len(out) < 2 or len(name) > 253 or out[-1] not in _tlds():
        return None
    return name


def _canonical_ipv6(text: str) -> str | None:
    try:
        ip = ipaddress.IPv6Address(text)
    except ValueError:
        return None
    return f"::ffff:{ip.ipv4_mapped}" if ip.ipv4_mapped else ip.compressed


def _valid_ipv4(text: str) -> bool:
    parts = text.split(".")
    return len(parts) == 4 and all(
        p.isascii() and p.isdigit() and len(p) <= 3 and int(p) <= 255 and (len(p) == 1 or p[0] != "0")
        for p in parts
    )


def _confidence(kind: str, defanged: bool, derived: bool = False) -> float:
    base = _BASE_CONFIDENCE[kind]
    if derived:
        base = max(base, 0.95)
    if defanged:  # someone deliberately defanged it, which signals intent to share an indicator
        base = min(0.99, base + 0.05)
    return round(base, 2)


def _inside(starts: list[int], ends: list[int], s: int, e: int) -> bool:
    i = bisect_right(starts, s) - 1
    return i >= 0 and ends[i] >= e and starts[i] <= s


def _trim_url(url: str) -> str:
    while url:
        last = url[-1]
        if last in ".,;:!?":
            url = url[:-1]
        elif last in ")]}" and url.count(last) > url.count({")": "(", "]": "[", "}": "{"}[last]):
            url = url[:-1]
        else:
            break
    return url


def _parse_url(url: str) -> tuple[str, str, str, str | None, int, str, str, str] | None:
    """Return (scheme, userinfo, host_kind, host_canonical, host_offset, host_raw, port, rest)."""
    scheme, _, remainder = url.partition("://")
    authority_end = len(remainder)
    for ch in "/?#":
        idx = remainder.find(ch)
        if idx != -1:
            authority_end = min(authority_end, idx)
    authority, rest = remainder[:authority_end], remainder[authority_end:]
    userinfo = ""
    host_offset = len(scheme) + 3
    if "@" in authority:
        userinfo, _, authority = authority.rpartition("@")
        host_offset += len(userinfo) + 1
    port = ""
    if authority.startswith("["):
        close = authority.find("]")
        if close == -1:
            return None
        host_raw, tail = authority[1:close], authority[close + 1 :]
        host_offset += 1
        if tail and not (tail.startswith(":") and tail[1:].isdigit()):
            return None
        port = tail[1:]
        canon = _canonical_ipv6(host_raw.split("%", 1)[0])
        kind = "ipv6"
    else:
        host_raw, sep, maybe_port = authority.rpartition(":")
        if not sep:
            host_raw, maybe_port = authority, ""
        elif not maybe_port.isdigit():
            return None
        port = maybe_port
        host_raw = host_raw.rstrip(".")
        if _valid_ipv4(host_raw):
            kind, canon = "ipv4", host_raw
        else:
            kind, canon = "domain", canonical_domain(host_raw)
    if canon is None or (port and int(port) > 65535) or not host_raw:
        return None
    return scheme.lower(), userinfo, kind, canon, host_offset, host_raw, port, rest


# --------------------------------------------------------------------------- main entry point
def extract(text: str) -> Extraction:
    rf = _Refanged(text)
    t = rf.text
    result = Extraction()
    seen: set[tuple[str, str, int, int]] = set()

    def add(kind: str, value: str, s: int, e: int, derived: str | None = None) -> None:
        os_, oe = rf.orig_start(s), rf.orig_end(e)
        if (kind, value, os_, oe) in seen:
            return
        seen.add((kind, value, os_, oe))
        defanged = rf.edited_in(s, e)
        result.indicators.append(
            Indicator(
                kind, value, text[os_:oe], os_, oe, defanged,
                _confidence(kind, defanged, bool(derived)), derived,
            )
        )

    def suppress(s: int, e: int, reason: str, guess: str) -> None:
        if len(result.suppressed) < MAX_SUPPRESSED:
            os_, oe = rf.orig_start(s), rf.orig_end(e)
            result.suppressed.append(Suppressed(text[os_:oe], os_, oe, reason, guess))

    # ---- URLs (and their hosts, plus a few nested redirect targets)
    url_starts: list[int] = []
    url_ends: list[int] = []

    def handle_url(start: int, raw_url: str) -> bool:
        url = _trim_url(raw_url)
        end = start + len(url)
        parsed = _parse_url(url) if url else None
        if parsed is None:
            suppress(start, max(end, start + 1), "url-host-invalid", "url")
            return False
        scheme, userinfo, kind, host, host_off, host_raw, port, rest = parsed
        shown_host = f"[{host}]" if kind == "ipv6" else host
        auth = f"{userinfo}@" if userinfo else ""
        suffix = f":{port}" if port else ""
        canon = f"{scheme}://{auth}{shown_host}{suffix}{rest}"
        add("url", canon, start, end)
        hs = start + host_off
        add(kind, host, hs, hs + len(host_raw), derived="url")
        return True

    for m in _URL_RE.finditer(t):
        raw_url = m.group(0)
        if handle_url(m.start(), raw_url):
            trimmed = _trim_url(raw_url)
            url_starts.append(m.start())
            url_ends.append(m.start() + len(trimmed))
            nested = [n.start() for n in _NESTED_SCHEME_RE.finditer(trimmed) if n.start() > 0]
            for off in nested[:MAX_NESTED_URLS]:
                handle_url(m.start() + off, trimmed[off:])

    # ---- emails (domain part reported as a domain)
    email_starts: list[int] = []
    email_ends: list[int] = []
    for m in _EMAIL_RE.finditer(t):
        s, e = m.span()
        if _inside(url_starts, url_ends, s, e):
            continue
        local, domain_raw = m.group(1), m.group(2)
        if local[0] == "." or local[-1] == "." or ".." in local:
            continue
        domain = canonical_domain(domain_raw)
        if domain is None:
            continue
        add("email", f"{local.lower()}@{domain}", s, e)
        add("domain", domain, m.start(2), m.end(2), derived="email")
        email_starts.append(s)
        email_ends.append(e)

    # ---- IPv6
    v6_starts: list[int] = []
    v6_ends: list[int] = []
    for m in _IPV6_RE.finditer(t):
        s, e = m.span()
        core = m.group(0).split("%", 1)[0]
        canon = _canonical_ipv6(core)
        if canon is None or _inside(url_starts, url_ends, s, e):
            continue
        if not any(ch in "0123456789" for ch in core):
            suppress(s, e, "ipv6-no-digits", "ipv6")
            continue
        add("ipv6", canon, s, e)
        v6_starts.append(s)
        v6_ends.append(e)

    # ---- IPv4
    for m in _IPV4_RE.finditer(t):
        s, e = m.span()
        if _inside(url_starts, url_ends, s, e) or _inside(v6_starts, v6_ends, s, e):
            continue
        raw = m.group(0)
        parts = raw.split(".")
        if len(parts) != 4:
            suppress(s, e, "version-like", "ipv4")
        elif any(len(p) > 3 or int(p) > 255 for p in parts):
            suppress(s, e, "invalid-ipv4-octet", "ipv4")
        elif any(len(p) > 1 and p[0] == "0" for p in parts):
            suppress(s, e, "leading-zero-octets", "ipv4")
        elif _VERSION_CONTEXT_RE.search(t[max(0, s - 16) : s]):
            suppress(s, e, "version-like", "ipv4")
        else:
            add("ipv4", raw, s, e)

    # ---- domains
    for m in _DOMAIN_RE.finditer(t):
        s, e = m.span()
        if _inside(url_starts, url_ends, s, e) or _inside(email_starts, email_ends, s, e):
            continue
        domain = canonical_domain(m.group(1))
        if domain is None:
            continue
        labels = domain.split(".")
        defanged = rf.edited_in(s, e)
        if len(labels) >= 3 and len(set(labels)) == 1:
            suppress(s, e, "placeholder-domain", "domain")
        elif domain in KNOWN_TECH_NAMES:
            suppress(s, e, "known-tech-name", "domain")
        elif not defanged and (
            t[e : e + 1] == "(" or (len(labels) == 2 and labels[0] in CODE_PREFIXES)
        ):
            suppress(s, e, "code-identifier", "domain")
        elif not defanged and labels[-1] in AMBIGUOUS_FILE_TLDS:
            suppress(s, e, "ambiguous-file-extension", "domain")
        else:
            add("domain", domain, s, e)

    # ---- hashes
    for m in _HASH_RE.finditer(t):
        s, e = m.span()
        h = m.group(0).lower()
        if _inside(url_starts, url_ends, s, e):
            suppress(s, e, "hash-inside-url", _HASH_TYPES[len(h)])
        elif len(set(h)) == 1:
            suppress(s, e, "placeholder-hash", _HASH_TYPES[len(h)])
        elif h.isdigit():
            suppress(s, e, "all-digit-hash", _HASH_TYPES[len(h)])
        else:
            add(_HASH_TYPES[len(h)], h, s, e)

    # ---- CVE identifiers (kept even inside URLs: the identifier itself is unambiguous)
    max_year = datetime.now(UTC).year + 1
    for m in _CVE_RE.finditer(t):
        if 1999 <= int(m.group(1)) <= max_year:
            add("cve", f"CVE-{m.group(1)}-{m.group(2)}", m.start(), m.end())

    result.indicators.sort(key=lambda i: (i.start, i.end, i.type, i.value))
    result.suppressed.sort(key=lambda x: (x.start, x.end, x.reason))
    return result
