"""Enrichment endpoints. Looking an indicator up is an explicit analyst action; nothing is sent to an
outside service automatically."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db, require_roles
from app.core import audit
from app.db.base import utcnow
from app.db.models import EnrichmentResult, Node, Role, User
from app.enrichment.service import EnrichmentRefused, EnrichmentService

router = APIRouter(prefix="/enrichment", tags=["enrichment"])
analyst_or_admin = require_roles(Role.ADMIN, Role.ANALYST)


class ProviderOut(BaseModel):
    name: str
    label: str
    available: bool
    unavailable_reason: str | None
    sends_data_to_third_party: bool
    subtypes: list[str]
    rate_per_minute: int
    cache_hours: float
    attribution: str


class ResultOut(BaseModel):
    provider: str
    label: str
    kind: str  # "external data" | "computed locally"
    status: str
    data: dict
    source_url: str | None
    fetched_at: datetime
    expires_at: datetime
    stale: bool
    cached: bool
    requested_by: str | None
    attribution: str
    note: str = "External data. It does not set or change the indicator's verdict."


class LookupIn(BaseModel):
    provider: str = Field(max_length=32)
    refresh: bool = False


def get_service(request: Request) -> EnrichmentService:
    return request.app.state.enrichment


def _result(service: EnrichmentService, row: EnrichmentResult, cached: bool) -> ResultOut:
    provider = service.registry.get(row.provider)
    return ResultOut(
        provider=row.provider,
        label=provider.label if provider else row.provider,
        kind="external data" if provider is None or provider.external else "computed locally",
        status=row.status,
        data=row.data,
        source_url=row.source_url,
        fetched_at=row.fetched_at,
        expires_at=row.expires_at,
        stale=row.expires_at <= utcnow(),
        cached=cached,
        requested_by=row.requested_by_email,
        attribution=provider.attribution
        if provider
        else f"Provider '{row.provider}' is no longer configured.",
    )


def _node(db: Session, node_id: int) -> Node:
    node = db.get(Node, node_id)
    if node is None or node.type != "ioc":
        raise HTTPException(404, "indicator not found")
    return node


@router.get("/providers", response_model=list[ProviderOut])
def providers(
    service: EnrichmentService = Depends(get_service), _: User = Depends(get_current_user)
) -> list[ProviderOut]:
    out = []
    for p in service.providers():
        reason = p.unavailable_reason()
        out.append(
            ProviderOut(
                name=p.name,
                label=p.label,
                available=reason is None,
                unavailable_reason=reason,
                sends_data_to_third_party=p.external,
                subtypes=sorted(p.subtypes),
                rate_per_minute=p.rate_per_minute,
                cache_hours=round(p.ttl_seconds / 3600, 2),
                attribution=p.attribution,
            )
        )
    return out


@router.get("/iocs/{node_id}", response_model=list[ResultOut])
def stored(
    node_id: int,
    db: Session = Depends(get_db),
    service: EnrichmentService = Depends(get_service),
    _: User = Depends(get_current_user),
) -> list[ResultOut]:
    return [_result(service, r, True) for r in service.stored(db, _node(db, node_id))]


@router.post("/iocs/{node_id}", response_model=ResultOut)
def lookup(
    node_id: int,
    body: LookupIn,
    request: Request,
    db: Session = Depends(get_db),
    service: EnrichmentService = Depends(get_service),
    user: User = Depends(analyst_or_admin),
) -> ResultOut:
    node = _node(db, node_id)
    try:
        result = service.lookup(db, node, body.provider, user, refresh=body.refresh)
    except EnrichmentRefused as exc:
        audit.record(
            db,
            action="enrichment.refused",
            request=request,
            user=user,
            target=f"ioc:{node.id}",
            detail=f"provider={body.provider} reason={str(exc)[:200]}",
        )
        raise HTTPException(exc.status, str(exc)) from exc
    audit.record(
        db,
        action="enrichment.lookup",
        request=request,
        user=user,
        target=f"ioc:{node.id}",
        detail=f"provider={body.provider} cached={result.cached}",
    )
    return _result(service, result.row, result.cached)
