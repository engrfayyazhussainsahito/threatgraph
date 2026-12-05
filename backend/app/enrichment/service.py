"""Run enrichment lookups with the safety rules in one place: eligibility, cache, rate limit, attribution."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.ratelimit import HitLimiter
from app.db.base import utcnow
from app.db.models import EnrichmentResult, Node, User, Verdict
from app.enrichment.providers import Provider, ProviderError, Registry, build_registry
from app.ingestion.fetch import Fetcher

# Values that must never leave this server: reserved/private/test data and URLs carrying credentials.
NEVER_SEND_TAGS = frozenset(
    {
        "documentation-range",
        "non-routable",
        "private-address",
        "loopback",
        "link-local",
        "multicast",
        "unspecified",
        "non-global",
        "reserved-name",
        "test",
        "example",
        "contains-credentials",
        "hash-of-empty-input",
        "ipv4-mapped",
    }
)


class EnrichmentRefused(Exception):
    def __init__(self, message: str, status: int = 422) -> None:
        super().__init__(message)
        self.status = status


class RateLimited(EnrichmentRefused):
    def __init__(self, provider: str, per_minute: int) -> None:
        super().__init__(f"{provider} is limited to {per_minute} lookups per minute; try again shortly", 429)


def enrichment_fetcher(settings: Settings) -> Fetcher:
    """API calls: HTTPS only, small answers, no redirects (a redirect could carry the API key elsewhere)."""
    return Fetcher(
        max_bytes=1024 * 1024,
        total_timeout=settings.enrichment_timeout_seconds,
        max_redirects=0,
        allowed_ports=frozenset({443}),
    )


@dataclass
class LookupResult:
    row: EnrichmentResult
    cached: bool


class EnrichmentService:
    def __init__(self, settings: Settings, fetcher_factory=None) -> None:  # noqa: ANN001
        self.registry: Registry = build_registry(
            settings, fetcher_factory or (lambda: enrichment_fetcher(settings))
        )
        self._limiters = {p.name: HitLimiter(p.rate_per_minute, 60) for p in self.registry.all()}

    def providers(self) -> list[Provider]:
        return self.registry.all()

    @staticmethod
    def eligibility(provider: Provider, node: Node) -> str | None:
        """Why this node cannot be looked up with this provider, or None."""
        if node.type != "ioc" or not node.subtype:
            return "only indicators can be enriched"
        if node.subtype not in provider.subtypes:
            return f"{provider.label} does not support {node.subtype} indicators"
        if provider.external:
            tags = set((node.attributes or {}).get("tags", []))
            if node.simulated:
                return "SIMULATED data is never sent to an outside service"
            if node.verdict == Verdict.EXAMPLE.value or tags & NEVER_SEND_TAGS:
                return "reserved, private, example or credential-bearing values are never sent outside"
        return None

    def lookup(
        self, db: Session, node: Node, provider_name: str, user: User, *, refresh: bool
    ) -> LookupResult:
        provider = self.registry.get(provider_name)
        if provider is None:
            raise EnrichmentRefused("unknown provider", 404)
        reason = provider.unavailable_reason()
        if reason:
            raise EnrichmentRefused(f"{provider.label} is {reason}", 409)
        refusal = self.eligibility(provider, node)
        if refusal:
            raise EnrichmentRefused(refusal)

        now = utcnow()
        key = (
            EnrichmentResult.provider == provider.name,
            EnrichmentResult.subtype == node.subtype,
            EnrichmentResult.value == node.canonical_value,
        )
        row = db.scalar(select(EnrichmentResult).where(*key))
        if row is not None and not refresh and row.expires_at > now:
            return LookupResult(row, cached=True)

        if not self._limiters[provider.name].allow("all"):
            raise RateLimited(provider.label, provider.rate_per_minute)
        try:
            outcome = provider.lookup(node.subtype, node.canonical_value)
        except ProviderError as exc:
            raise EnrichmentRefused(str(exc), 502) from exc

        fields = dict(
            status="ok" if outcome.found else "not_found",
            data=outcome.data,
            source_url=outcome.source_url,
            fetched_at=now,
            expires_at=now + timedelta(seconds=provider.ttl_seconds),
            requested_by_email=user.email,
        )
        if row is None:
            row = EnrichmentResult(
                provider=provider.name, subtype=node.subtype, value=node.canonical_value, **fields
            )
            db.add(row)
        else:
            for k, v in fields.items():
                setattr(row, k, v)
        db.commit()
        return LookupResult(row, cached=False)

    def stored(self, db: Session, node: Node) -> list[EnrichmentResult]:
        if node.subtype is None:
            return []
        return list(
            db.scalars(
                select(EnrichmentResult)
                .where(
                    EnrichmentResult.subtype == node.subtype, EnrichmentResult.value == node.canonical_value
                )
                .order_by(EnrichmentResult.provider)
            )
        )
