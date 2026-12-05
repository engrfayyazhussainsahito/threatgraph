"""IOC extraction test corpus. Written BEFORE the extractor (Phase 2 rule).

Each case is (id, text, expected) where `expected` is the EXACT set of (type, canonical_value)
the extractor must return for `text`: anything missing or extra fails the test, so every case
guards both recall and precision.

Conventions the extractor must follow:
  * A URL also yields its host (domain / ipv4 / ipv6); an email also yields its domain.
  * Canonical forms: lowercase hosts, IDN as punycode, IPv6 compressed lowercase, hashes
    lowercase, CVE uppercase, URL = lowercase scheme+host with path/query case preserved.
  * Confidence is about "is this string really an indicator of that type", never maliciousness.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Case:
    id: str
    text: str
    expected: frozenset[tuple[str, str]]


CASES: list[Case] = []


def c(case_id: str, text: str, *expected: tuple[str, str]) -> None:
    CASES.append(Case(case_id, text, frozenset(expected)))


H_MD5 = "098f6bcd4621d373cade4e832627b4f6"
H_SHA1 = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"
H_SHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
H_EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e"

# --------------------------------------------------------------------------- IPv4
c("ipv4-plain", "C2 at 8.8.4.4 port 443", ("ipv4", "8.8.4.4"))
c("ipv4-sentence-end", "It connects to 203.0.113.5.", ("ipv4", "203.0.113.5"))
c(
    "ipv4-list",
    "Hosts: 198.51.100.1, 198.51.100.2; 198.51.100.3 (backup) and '198.51.100.4'.",
    *[("ipv4", f"198.51.100.{i}") for i in (1, 2, 3, 4)],
)
c(
    "ipv4-port-and-brackets",
    "203.0.113.9:8080 and [203.0.113.10]:443",
    ("ipv4", "203.0.113.9"),
    ("ipv4", "203.0.113.10"),
)
c("ipv4-cidr", "Range 198.51.100.0/24 was scanned", ("ipv4", "198.51.100.0"))
c(
    "ipv4-edge-values",
    "0.0.0.0 255.255.255.255 1.1.1.1",
    ("ipv4", "0.0.0.0"),
    ("ipv4", "255.255.255.255"),
    ("ipv4", "1.1.1.1"),
)
c("ipv4-own-line", "IP:\n203.0.113.77\nnext line", ("ipv4", "203.0.113.77"))
c(
    "ipv4-dash-range",
    "203.0.113.1-203.0.113.5",
    ("ipv4", "203.0.113.1"),
    ("ipv4", "203.0.113.5"),
)
c("ipv4-cjk-adjacent", "服务器203.0.113.8，已封锁", ("ipv4", "203.0.113.8"))

# --------------------------------------------------------------------------- IPv6
c("ipv6-short", "Server 2001:db8::1 responded", ("ipv6", "2001:db8::1"))
c("ipv6-full-form", "2001:0db8:0000:0000:0000:0000:0000:0001", ("ipv6", "2001:db8::1"))
c(
    "ipv6-bracket-port",
    "[2001:db8:85a3::8a2e:370:7334]:443",
    ("ipv6", "2001:db8:85a3::8a2e:370:7334"),
)
c("ipv6-zone-id", "fe80::1%eth0 is link-local", ("ipv6", "fe80::1"))
c("ipv6-loopback", "listening on ::1", ("ipv6", "::1"))
c("ipv6-trailing-double-colon", "prefix 2001:db8:: was used", ("ipv6", "2001:db8::"))
c("ipv6-sentence-end", "Beacon to 2001:db8::7.", ("ipv6", "2001:db8::7"))
c("ipv6-uppercase", "2001:DB8::ABCD", ("ipv6", "2001:db8::abcd"))
c("ipv6-v4-mapped", "::ffff:192.0.2.1", ("ipv6", "::ffff:192.0.2.1"))  # inner IPv4 not repeated

# --------------------------------------------------------------------------- domains
c("domain-plain", "Resolved bad-domain.net today", ("domain", "bad-domain.net"))
c("domain-subdomains", "sub.deep.example.org", ("domain", "sub.deep.example.org"))
c("domain-uppercase", "EVIL.COM", ("domain", "evil.com"))
c(
    "domain-punctuation",
    "a1.com, b2.com; (c3.com) 'd4.com' e5.com: f6.com! g7.com.",
    *[("domain", f"{x}.com") for x in ("a1", "b2", "c3", "d4", "e5", "f6", "g7")],
)
c("domain-idn-unicode", "see bücher.de", ("domain", "xn--bcher-kva.de"))
c("domain-punycode", "xn--bcher-kva.de", ("domain", "xn--bcher-kva.de"))
c(
    "domain-homograph-cyrillic",
    "аpple.com",  # Cyrillic 'а' + "pple"
    ("domain", "xn--pple-43d.com"),
)
c("domain-onion", "abcdefghijklmnop.onion", ("domain", "abcdefghijklmnop.onion"))
c("domain-long-tld", "cdn.example.technology", ("domain", "cdn.example.technology"))
c("domain-digits", "a1b2.io", ("domain", "a1b2.io"))
c("domain-www", "www.example.com", ("domain", "www.example.com"))
c("domain-multi-label-tld", "my-bad-site.co.uk", ("domain", "my-bad-site.co.uk"))
c("domain-label-63", "a" * 63 + ".com", ("domain", "a" * 63 + ".com"))
c("domain-label-64", "a" * 64 + ".com")
c("domain-too-long", ".".join(["a" * 60] * 5) + ".com")
c("domain-trailing-hyphen-label", "bad-.com")
c("domain-double-dot", "evil..com")
c("domain-underscore-label-not-extracted", "_dmarc.example.com")
c("domain-cjk-adjacent", "访问evil.com，注意", ("domain", "evil.com"))
c("domain-cjk-with-space", "域名是 evil.com，请注意", ("domain", "evil.com"))

# --------------------------------------------------------------------------- URLs
c(
    "url-basic",
    "Download from http://evil.com/a.php?x=1&y=2 now",
    ("url", "http://evil.com/a.php?x=1&y=2"),
    ("domain", "evil.com"),
)
c(
    "url-port",
    "https://evil.com:8443/path",
    ("url", "https://evil.com:8443/path"),
    ("domain", "evil.com"),
)
c("url-ip-host", "http://203.0.113.50/payload", ("url", "http://203.0.113.50/payload"), ("ipv4", "203.0.113.50"))
c(
    "url-markdown-link",
    "[click here](http://evil.com/x)",
    ("url", "http://evil.com/x"),
    ("domain", "evil.com"),
)
c(
    "url-trailing-punctuation",
    "(see http://evil.com/x).",
    ("url", "http://evil.com/x"),
    ("domain", "evil.com"),
)
c(
    "url-balanced-parens",
    "http://evil.com/wiki/Foo_(bar)",
    ("url", "http://evil.com/wiki/Foo_(bar)"),
    ("domain", "evil.com"),
)
c(
    "url-uppercase-scheme-host",
    "HTTP://EVIL.COM/Path",
    ("url", "http://evil.com/Path"),
    ("domain", "evil.com"),
)
c(
    "url-userinfo",
    "http://user:pw@evil.com/login",
    ("url", "http://user:pw@evil.com/login"),
    ("domain", "evil.com"),  # 'pw@evil.com' inside the URL is NOT reported as an email
)
c("url-ftp", "ftp://files.evil.com/pub", ("url", "ftp://files.evil.com/pub"), ("domain", "files.evil.com"))
c("url-quoted", '"http://evil.com/x"', ("url", "http://evil.com/x"), ("domain", "evil.com"))
c("url-angle-brackets", "<http://evil.com/x>", ("url", "http://evil.com/x"), ("domain", "evil.com"))
c(
    "url-ipv6-host",
    "http://[2001:db8::1]:8080/x",
    ("url", "http://[2001:db8::1]:8080/x"),
    ("ipv6", "2001:db8::1"),
)
c(
    "url-nested-redirect",
    "http://a-site.com/redir?u=http://b-site.com/x",
    ("url", "http://a-site.com/redir?u=http://b-site.com/x"),
    ("url", "http://b-site.com/x"),
    ("domain", "a-site.com"),
    ("domain", "b-site.com"),
)
c("url-no-host", "http:// is a scheme and https:// too")
c("url-localhost", "http://localhost:8080/x")
c("url-single-label-host", "https://x and ftp://intranet/file")
c(
    "url-private-ip-still-extracted",
    "http://192.168.1.1/admin",
    ("url", "http://192.168.1.1/admin"),
    ("ipv4", "192.168.1.1"),
)
c(
    "url-file-like-path-not-a-domain",
    "http://evil.com/payload.sh and http://evil.com/a.zip",
    ("url", "http://evil.com/payload.sh"),
    ("url", "http://evil.com/a.zip"),
    ("domain", "evil.com"),
)
c(
    "url-hash-inside-query-not-a-file-hash",
    f"http://evil.com/dl?id={H_MD5}",
    ("url", f"http://evil.com/dl?id={H_MD5}"),
    ("domain", "evil.com"),
)
c(
    "url-cve-inside-path-is-kept",
    "https://nvd.nist.gov/vuln/detail/CVE-2024-3094",
    ("url", "https://nvd.nist.gov/vuln/detail/CVE-2024-3094"),
    ("domain", "nvd.nist.gov"),
    ("cve", "CVE-2024-3094"),
)

# --------------------------------------------------------------------------- emails
c(
    "email-basic",
    "Contact bad.actor@evil.com now",
    ("email", "bad.actor@evil.com"),
    ("domain", "evil.com"),
)
c(
    "email-plus-and-case",
    "Ops+Tag@Evil.Com",
    ("email", "ops+tag@evil.com"),
    ("domain", "evil.com"),
)
c("email-mailto", "mailto:x@evil.com", ("email", "x@evil.com"), ("domain", "evil.com"))
c("email-sentence-end", "Mail admin@evil.com.", ("email", "admin@evil.com"), ("domain", "evil.com"))
c(
    "email-subdomain",
    "a@mail.sub.evil.org",
    ("email", "a@mail.sub.evil.org"),
    ("domain", "mail.sub.evil.org"),
)
c("email-traps", "icon@2x.png @username user@localhost name@host")
c("handle-with-domain-not-extracted", "follow @evil.com for updates")

# --------------------------------------------------------------------------- hashes
c(
    "hash-three-lengths",
    f"{H_MD5} {H_SHA1} {H_SHA256}",
    ("md5", H_MD5),
    ("sha1", H_SHA1),
    ("sha256", H_SHA256),
)
c("hash-uppercase-normalised", H_SHA256.upper(), ("sha256", H_SHA256))
c(
    "hash-with-labels",
    f"MD5: {H_MD5}\nSHA1={H_SHA1}\nsha256 : {H_SHA256}",
    ("md5", H_MD5),
    ("sha1", H_SHA1),
    ("sha256", H_SHA256),
)
c("hash-as-filename", f"{H_MD5}.exe", ("md5", H_MD5))
c(
    "hash-table",
    f"{H_MD5}  sample1.bin\n{H_SHA1}  sample2.bin",
    ("md5", H_MD5),
    ("sha1", H_SHA1),
)
c("hash-sha256-has-no-embedded-md5-or-sha1", H_SHA256, ("sha256", H_SHA256))
c("hash-65-chars", H_SHA256 + "a")
c("hash-63-chars", H_SHA256[:-1])
c("hash-31-chars", H_MD5[:-1])
c("hash-33-chars", H_MD5 + "a")
c("hash-with-non-hex-char", H_SHA1[:20] + "g" + H_SHA1[21:])
c("hash-uuid-hyphenated", "123e4567-e89b-12d3-a456-426614174000")
c("hash-all-zero-placeholder", "0" * 32)
c("hash-single-char-placeholder", "a" * 40)
c("hash-all-digits", "1234567890" * 3 + "12")
c("hash-empty-input-md5-still-extracted", H_EMPTY_MD5, ("md5", H_EMPTY_MD5))

# --------------------------------------------------------------------------- CVEs
c("cve-basic", "CVE-2021-44228", ("cve", "CVE-2021-44228"))
c("cve-lowercase-normalised", "see cve-2021-44228.", ("cve", "CVE-2021-44228"))
c("cve-seven-digits", "CVE-2023-1234567", ("cve", "CVE-2023-1234567"))
c("cve-too-few-digits", "CVE-2021-123")
c("cve-year-before-1999", "CVE-1998-1234")
c("cve-year-in-future", "CVE-2150-1234")
c("cve-glued-prefix", "XCVE-2021-44228")
c("cve-glued-suffix", "CVE-2021-44228x")
c("cve-punctuation", "(CVE-2024-3094), CVE-2024-3095;", ("cve", "CVE-2024-3094"), ("cve", "CVE-2024-3095"))

# --------------------------------------------------------------------------- defanged forms
c("df-url-hxxp", "hxxp://evil[.]com/path", ("url", "http://evil.com/path"), ("domain", "evil.com"))
c("df-url-hxxps-bracket-colon", "hxxps[:]//evil[.]com", ("url", "https://evil.com"), ("domain", "evil.com"))
c("df-url-mixed-case-scheme", "hXXps://evil(.)com/x", ("url", "https://evil.com/x"), ("domain", "evil.com"))
c("df-url-bracket-scheme-sep", "hxxp[://]evil[.]com", ("url", "http://evil.com"), ("domain", "evil.com"))
c(
    "df-domain-notations",
    "a1[.]com b2(.)com c3{.}com d4[dot]com e5(dot)com f6 [dot] com",
    *[("domain", f"{x}.com") for x in ("a1", "b2", "c3", "d4", "e5", "f6")],
)
c(
    "df-ipv4-notations",
    "203[.]0[.]113[.]10 203(.)0(.)113(.)11 203.0.113[.]12",
    ("ipv4", "203.0.113.10"),
    ("ipv4", "203.0.113.11"),
    ("ipv4", "203.0.113.12"),
)
c(
    "df-email-notations",
    "bad[@]evil[.]com bad2(at)evil(dot)com bad3[at]evil[.]com",
    ("email", "bad@evil.com"),
    ("email", "bad2@evil.com"),
    ("email", "bad3@evil.com"),
    ("domain", "evil.com"),
)
c("df-backslash-dot", r"evil\.com", ("domain", "evil.com"))
c(
    "df-in-prose",
    "Beacons went to hxxps://c2[.]evil[.]net/gate.php and 198[.]51[.]100[.]23.",
    ("url", "https://c2.evil.net/gate.php"),
    ("domain", "c2.evil.net"),
    ("ipv4", "198.51.100.23"),
)
c("df-defanged-file-tld-is-intent", "evil[.]sh", ("domain", "evil.sh"))
c("df-zero-width-char-inside", "evil​.com", ("domain", "evil.com"))
c("df-not-a-defang-brackets", "see refs [1], [2] and [3]")
c("df-not-a-defang-prose-dot", "The [dot] product is small.")

# --------------------------------------------------------------------------- false-positive traps
c("trap-version-with-context", "Upgrade to version 2.3.4.5 or later")
c("trap-version-v-prefix", "v1.2.3.4 is vulnerable")
c("trap-version-bad-octet", "Chrome 120.0.6099.109 and build 10.0.19045.3693")
c("trap-five-and-six-part-numbers", "1.2.3.4.5 and 10.20.30.40.50.60 and 11.22.33.44.55.66")
c("trap-three-part-versions", "1.2.3 2.0.0-rc.1 1.2.3-beta.4")
c("trap-octets-out-of-range", "300.1.1.1 1.2.3.256 999.999.999.999 1.2.3.1000")
c("trap-leading-zero-octets", "010.001.002.003 and 192.168.001.001")
c("trap-dates-and-times", "2026-11-20 12:30:45 11.20.2026 20.11.2026 10:30")
c("trap-mac-addresses", "00:1A:2B:3C:4D:5E 00-1A-2B-3C-4D-5E 001A.2B3C.4D5E")
c("trap-ipv6-code-and-words", "std::vector Foo::bar Add::Bad dead::beef a::b ::")
c("trap-ipv6-too-few-groups", "1:2:3 12:34:56:78:9a:bc")
c("trap-filenames-with-tld-extensions", "payload.sh run.py report.zip README.md main.rs libfoo.so install.pl movie.mov")
c(
    "trap-non-tld-names",
    "invoice.pdf setup.exe config.json a.b.c kernel32.dll script.ps1 index.php style.css node.js "
    "foo.local printer.lan host.internal db.corp",
)
c(
    "trap-code-identifiers",
    "self.name = x; logger.info('x'); os.path.join; console.log; this.id; np.array; obj.at(1); request.get(url)",
)
c("trap-abbreviations", "e.g. i.e. U.S.A. Ph.D. etc.")
c("trap-known-tech-names", "ASP.NET and vb.net")
c("trap-fullwidth-digits", "１９２.０.２.１")
c("trap-arabic-indic-digits", "١.٢.٣.٤")
c("trap-placeholder-text", "<IP_ADDRESS> <DOMAIN> {{ip}} xxx.xxx.xxx.xxx")
c("trap-number-with-suffix", "1.2.3.4abc 4.3.2.1x")
c("trap-ellipsis-and-numbers", "wait... for it... 1,234.56 3.14159")

# --------------------------------------------------------------------------- found by probing (regressions)
c("url-smart-quotes", "\u201chttp://evil.com/x\u201d", ("url", "http://evil.com/x"), ("domain", "evil.com"))
c("url-guillemets", "\u00abhttp://evil.com/x\u00bb", ("url", "http://evil.com/x"), ("domain", "evil.com"))
c("df-url-slash-bracket", "hxxp://evil[.]com[/]path", ("url", "http://evil.com/path"), ("domain", "evil.com"))
c("df-url-all-caps", "HXXPS://EVIL[.]COM", ("url", "https://evil.com"), ("domain", "evil.com"))
c("df-domain-in-quotes", '"evil[.]com"', ("domain", "evil.com"))
c("df-ipv4-with-port", "203[.]0[.]113[.]10:8080", ("ipv4", "203.0.113.10"))
c("domain-bare-with-path", "evil.com/path/x.php", ("domain", "evil.com"))
c("domain-with-port-and-path", "evil.com:8080/path", ("domain", "evil.com"))
c("domain-crlf-line-endings", "line1\r\nevil.com\r\nline3", ("domain", "evil.com"))
c("domain-numeric-prefix-labels", "1.2.3.4.example.com", ("domain", "1.2.3.4.example.com"))
c("domain-punycode-label", "xn--80ak6aa92e.com", ("domain", "xn--80ak6aa92e.com"))
c("url-host-trailing-dot", "http://evil.com.", ("url", "http://evil.com"), ("domain", "evil.com"))
c("url-no-path-with-port", "http://evil.com:8080", ("url", "http://evil.com:8080"), ("domain", "evil.com"))
c(
    "url-two-in-a-row-comma-space",
    "http://evil.com/x, http://b-site.com",
    ("url", "http://evil.com/x"),
    ("url", "http://b-site.com"),
    ("domain", "evil.com"),
    ("domain", "b-site.com"),
)
c("url-ftp-userinfo-ip-host", "ftp://u@203.0.113.5/", ("url", "ftp://u@203.0.113.5/"), ("ipv4", "203.0.113.5"))
c(
    "url-percent-encoded-redirect-is-not-decoded",
    "https://example.com/?next=https%3A%2F%2Fevil.com",
    ("url", "https://example.com/?next=https%3A%2F%2Fevil.com"),
    ("domain", "example.com"),
)
c("email-angle-brackets", "<a@evil.com>, next", ("email", "a@evil.com"), ("domain", "evil.com"))
c("ipv4-private-still-extracted", "10.0.0.1", ("ipv4", "10.0.0.1"))
c("ipv4-in-code-span", "`203.0.113.9`", ("ipv4", "203.0.113.9"))
c("ipv4-followed-by-colon-text", "IP: 203.0.113.9: blocked", ("ipv4", "203.0.113.9"))
c("ipv6-with-prefix-length", "2001:db8::1/64", ("ipv6", "2001:db8::1"))
c("ipv6-bare-brackets", "[2001:db8::2]", ("ipv6", "2001:db8::2"))
c("hash-in-parentheses", f"({H_SHA1})", ("sha1", H_SHA1))
c("hash-after-function-style-label", "MD5(file)= " + "ab12" * 8, ("md5", "ab12" * 8))
c("cve-in-square-brackets", "[CVE-2024-3094]", ("cve", "CVE-2024-3094"))
c("trap-windows-path", r"C:\Users\x\evil.com")
c("trap-space-before-tld-is-not-defang", "see evil .com")
c("trap-version-colon-and-ver-word", "Version: 1.2.3.4 and ver 5.6.7.8")
c("trap-version-glued-to-letters", "Win10.0.0.1")

# --------------------------------------------------------------------------- realistic mixtures
c(
    "mix-paragraph",
    f"Version 2.4.1.7 of the loader (SHA-256 {H_SHA256}) beacons to "
    "hxxps://update[.]cdn-sync[.]net/gate.php\nevery 300s, falling back to 203.0.113.45:8443. "
    "Operators logged in from 2001:db8::7.\nContact bad.guy@mail-relay.org; see CVE-2024-3094 and run.sh. "
    "Timestamp 12:30:45, MAC 00:1A:2B:3C:4D:5E.",
    ("sha256", H_SHA256),
    ("url", "https://update.cdn-sync.net/gate.php"),
    ("domain", "update.cdn-sync.net"),
    ("ipv4", "203.0.113.45"),
    ("ipv6", "2001:db8::7"),
    ("email", "bad.guy@mail-relay.org"),
    ("domain", "mail-relay.org"),
    ("cve", "CVE-2024-3094"),
)
c(
    "mix-table-of-iocs",
    "| Type | Value |\n|---|---|\n| IP | 198.51.100.7 |\n| Domain | login-check[.]example[.]net |\n"
    f"| MD5 | {H_MD5} |\n| URL | hxxp://login-check[.]example[.]net/a |\n",
    ("ipv4", "198.51.100.7"),
    ("domain", "login-check.example.net"),
    ("md5", H_MD5),
    ("url", "http://login-check.example.net/a"),
)
c(
    "mix-no-iocs-at-all",
    "The group reportedly used spearphishing, version 3 of their tooling, and a 2.5 hour dwell time. "
    "No technical indicators were published.",
)
