"""Analytics endpoints: the correlation rule catalog, findings, and the three-date timeline.
Read-only; open to any signed-in user, like the graph."""

from __future__ import annotations

from datetime import date, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.analytics import rules, service
from app.api.deps import get_current_user, get_db, heavy_read
from app.db.models import User

router = APIRouter(prefix="/analytics", tags=["analytics"])


class RuleOut(BaseModel):
    id: str
    version: int
    name: str
    summary: str
    method: str
    scoring: str
    cap: float
    applies_to: str
    does_not_show: str


class FactorOut(BaseModel):
    name: str
    points: float
    detail: str


class SubjectOut(BaseModel):
    id: int
    type: str
    subtype: str | None
    value: str
    verdict: str
    simulated: bool


class DocOut(BaseModel):
    id: int
    title: str
    simulated: bool


class QuoteOut(BaseModel):
    evidence_id: int
    document_id: int | None
    node_id: int | None
    edge_id: int | None
    text: str


class FindingOut(BaseModel):
    id: str
    rule_id: str
    rule_version: int
    rule_name: str
    score: float
    raw_score: float
    cap: float
    capped: bool
    factors: list[FactorOut]
    explanation: str
    does_not_show: str
    subjects: list[SubjectOut]
    documents: list[DocOut]
    evidence_ids: list[int]
    evidence: list[QuoteOut]
    simulated: bool


class CorrelationsOut(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[FindingOut]
    rules_run: list[str]
    excluded: dict[str, int]
    cap: float
    note: str


class AxisOut(BaseModel):
    id: str
    label: str
    meaning: str
    source: str
    caveat: str


class EventDateOut(BaseModel):
    date: date
    precision: str
    text: str


class SightingOut(BaseModel):
    evidence_id: int
    node: SubjectOut
    document: DocOut
    quote: str
    event_dates: list[EventDateOut]
    published_at: datetime | None
    collected_at: datetime
    axis_date: date
    axis_precision: Literal["day", "month"]
    flags: list[str]


class TimelineOut(BaseModel):
    axis: str
    axes: list[AxisOut]
    total: int
    limit: int
    offset: int
    items: list[SightingOut]
    summary: dict
    spans: dict
    note: str


@router.get("/rules", response_model=list[RuleOut])
def list_rules(_: User = Depends(get_current_user)) -> list[dict]:
    return service.rule_catalog()


@router.get("/correlations", response_model=CorrelationsOut)
def correlations(
    rule: list[str] = Query(default=[]),
    min_score: float = Query(0.0, ge=0.0, le=1.0),
    include_simulated: bool = True,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(heavy_read),
) -> dict:
    unknown = [r for r in rule if r not in rules.RULES]
    if unknown:
        from fastapi import HTTPException

        raise HTTPException(422, f"unknown rule: {', '.join(sorted(unknown))}")
    return service.correlations(db, rule or None, min_score, include_simulated, limit, offset)


@router.get("/timeline", response_model=TimelineOut)
def timeline(
    axis: Literal["event", "published", "collected"] = "event",
    date_from: date | None = Query(None, alias="from"),
    date_to: date | None = Query(None, alias="to"),
    node_id: int | None = None,
    document_id: int | None = None,
    subtype: str | None = Query(None, max_length=32),
    order: Literal["asc", "desc"] = "asc",
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(heavy_read),
) -> dict:
    return service.timeline(
        db, axis=axis, date_from=date_from, date_to=date_to, node_id=node_id, document_id=document_id,
        subtype=subtype, descending=order == "desc", limit=limit, offset=offset,
    )  # fmt: skip
