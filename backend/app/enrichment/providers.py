"""Enrichment providers. Each one declares what it can look up, what it costs (rate limit, cache time)
and whether using it sends the indicator to a third party. No provider ever invents data: if a service
cannot be reached or answers unexpectedly, the lookup fails with a clear message."""

from __future__ import annotations

import base64
import ipaddress
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol
from urllib.parse import quote

from app.core.config import Settings
from app.ingestion.fetch import Fetcher, FetchError

IP_SUBTYPES = frozenset({"ipv4", "ipv6"})
HASH_SUBTYPES = frozenset({"md5", "sha1", "sha256"})


class ProviderError(Exception):
    """Safe-to-display reason a lookup failed."""


@dataclass
class ProviderOutcome:
    found: bool
    data: dict = field(default_factory=dict)
    source_url: str | None = None  # a human-readable page about the answer, when the provider has one


class Provider(Protocol):
    name: str
    label: str
    subtypes: frozenset[str]
    external: bool  # True: the indicator value is sent to a third party
    rate_per_minute: int
    ttl_seconds: int
    attribution: str

    def unavailable_reason(self) -> str | None: ...
    def lookup(self, subtype: str, value: str) -> ProviderOutcome: ...


# --------------------------------------------------------------------------- local, offline
class LocalFactsProvider:
    """Deterministic facts computed on this server. Sends nothing anywhere."""

    name = "local-facts"
    label = "Local facts (offline)"
    subtypes = frozenset({"ipv4", "ipv6", "domain", "url", "email"})
    external = False
    rate_per_minute = 600
    ttl_seconds = 24 * 3600
    attribution = (
        "Computed locally by ThreatGraph AI from the value itself; no outside service was contacted."
    )

    def unavailable_reason(self) -> str | None:
        return None

    def lookup(self, subtype: str, value: str) -> ProviderOutcome:
        if subtype in IP_SUBTYPES:
            ip = ipaddress.ip_address(value)
            data: dict = {
                "version": ip.version,
                "is_global": ip.is_global,
                "is_private": ip.is_private,
                "is_loopback": ip.is_loopback,
                "is_multicast": ip.is_multicast,
                "is_link_local": ip.is_link_local,
                "is_reserved": ip.is_reserved,
                "reverse_pointer": ip.reverse_pointer,
            }
        elif subtype == "domain":
            labels = value.split(".")
            data = {
                "labels": len(labels),
                "tld": labels[-1],
                "longest_label": max(len(x) for x in labels),
                "contains_punycode": any(x.startswith("xn--") for x in labels),
                "contains_digits": any(c.isdigit() for c in value),
            }
            if data["contains_punycode"]:
                try:
                    data["unicode_form"] = value.encode("ascii").decode("idna")
                except UnicodeError:
                    data["unicode_form"] = None
        elif subtype == "email":
            local, _, domain = value.rpartition("@")
            data = {"local_part_length": len(local), "domain": domain}
        else:  # url
            data = {"length": len(value), "scheme": value.split(":", 1)[0].lower()}
        return ProviderOutcome(found=True, data=data)


# --------------------------------------------------------------------------- VirusTotal (needs a key)
FetchFn = Callable[[str, dict[str, str]], bytes]


class VirusTotalProvider:
    """VirusTotal API v3 lookup (https://docs.virustotal.com). Enabled only when TG_VIRUSTOTAL_API_KEY is set.

    Sends the indicator to VirusTotal. Only a reduced set of fields is kept: analysis counts, reputation,
    last analysis time and tags. The default limit follows the public API's free quota."""

    name = "virustotal"
    label = "VirusTotal"
    subtypes = IP_SUBTYPES | HASH_SUBTYPES | {"domain", "url"}
    external = True
    attribution = "Data from VirusTotal (virustotal.com), retrieved through its public API."
    BASE = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: str | None, fetch: FetchFn, rate_per_minute: int, ttl_seconds: int) -> None:
        self._key = api_key
        self._fetch = fetch
        self.rate_per_minute = rate_per_minute
        self.ttl_seconds = ttl_seconds

    def unavailable_reason(self) -> str | None:
        return None if self._key else "not configured (set TG_VIRUSTOTAL_API_KEY)"

    def _path(self, subtype: str, value: str) -> tuple[str, str]:
        if subtype in IP_SUBTYPES:
            return (
                f"{self.BASE}/ip_addresses/{quote(value, safe='')}",
                f"https://www.virustotal.com/gui/ip-address/{value}",
            )
        if subtype == "domain":
            return (
                f"{self.BASE}/domains/{quote(value, safe='')}",
                f"https://www.virustotal.com/gui/domain/{value}",
            )
        if subtype in HASH_SUBTYPES:
            return (
                f"{self.BASE}/files/{quote(value, safe='')}",
                f"https://www.virustotal.com/gui/file/{value}",
            )
        ident = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        return f"{self.BASE}/urls/{ident}", f"https://www.virustotal.com/gui/url/{ident}"

    def lookup(self, subtype: str, value: str) -> ProviderOutcome:
        if not self._key:
            raise ProviderError("VirusTotal is not configured")
        url, page = self._path(subtype, value)
        try:
            body = self._fetch(url, {"x-apikey": self._key, "Accept": "application/json"})
        except FetchError as exc:
            if exc.status == 404:
                return ProviderOutcome(found=False, data={}, source_url=None)
            if exc.status in (401, 403):
                raise ProviderError("VirusTotal rejected the API key") from exc
            if exc.status == 429:
                raise ProviderError("VirusTotal reports its quota is exhausted; try again later") from exc
            raise ProviderError(f"VirusTotal lookup failed: {exc}") from exc
        try:
            attrs = json.loads(body)["data"]["attributes"]
            stats = attrs["last_analysis_stats"]
        except (ValueError, KeyError, TypeError) as exc:
            raise ProviderError("VirusTotal returned an unexpected response") from exc
        if not isinstance(stats, dict):
            raise ProviderError("VirusTotal returned an unexpected response")
        last = attrs.get("last_analysis_date")
        data = {
            "analysis_stats": {k: int(v) for k, v in stats.items() if isinstance(v, int)},
            "reputation": attrs.get("reputation") if isinstance(attrs.get("reputation"), int) else None,
            "last_analysis_date": datetime.fromtimestamp(last, UTC).isoformat()
            if isinstance(last, int)
            else None,
            "tags": [t for t in attrs.get("tags", []) if isinstance(t, str)][:20],
        }
        return ProviderOutcome(found=True, data=data, source_url=page)


# --------------------------------------------------------------------------- registry
class Registry:
    def __init__(self) -> None:
        self._providers: dict[str, Provider] = {}

    def register(self, provider: Provider) -> None:
        if provider.name in self._providers:
            raise ValueError(f"provider '{provider.name}' already registered")
        self._providers[provider.name] = provider

    def get(self, name: str) -> Provider | None:
        return self._providers.get(name)

    def all(self) -> list[Provider]:
        return list(self._providers.values())


def build_registry(settings: Settings, fetcher_factory: Callable[[], Fetcher]) -> Registry:
    registry = Registry()
    registry.register(LocalFactsProvider())

    def fetch(url: str, headers: dict[str, str]) -> bytes:
        return fetcher_factory().fetch(url, headers=headers).data

    registry.register(
        VirusTotalProvider(
            settings.virustotal_api_key,
            fetch,
            settings.virustotal_per_minute,
            settings.enrichment_ttl_hours * 3600,
        )
    )
    return registry
