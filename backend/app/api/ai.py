"""AI analyst endpoints. Questions are answered from the stored evidence only (see app/ai)."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai import PROMPT_VERSION
from app.ai.retrieval import ContextItem, items_for_ids
from app.ai.service import (
    DISCLAIMER_AI,
    DISCLAIMER_EXTRACTIVE,
    AnalystService,
    Answer,
    RateLimited,
)
from app.api.deps import get_current_user, get_db, require_roles
from app.core import audit
from app.db.models import AiQuery, Document, Role, User

router = APIRouter(prefix="/ai", tags=["ai"])
analyst_or_admin = require_roles(Role.ADMIN, Role.ANALYST)
HISTORY_LIMIT = 100


class AskIn(BaseModel):
    question: str = Field(min_length=3, max_length=1000)
    document_id: int | None = None
    use_ai: bool = True


class EvidenceOut(BaseModel):
    ref: str
    evidence_id: int
    kind: str
    subject: str
    text: str
    node_id: int | None
    edge_id: int | None
    document_id: int | None
    document_title: str | None
    simulated: bool
    confidence: float
    verdict: str | None
    note: str | None
    cited: bool


class AnswerOut(BaseModel):
    id: int
    question: str
    mode: str  # ai | extractive | refused
    ai_generated: bool
    label: str
    model: str | None
    answer: str
    refused: bool
    refusal_reason: str | None
    citations: list[int]
    evidence: list[EvidenceOut]
    removed_sentences: list[dict]
    notes: list[str]
    matched: list[str]
    disclaimer: str
    created_at: datetime


class StatusOut(BaseModel):
    ai_available: bool
    model: str | None
    sends_data_to_third_party: bool
    unavailable_reason: str | None
    rate_limit_per_minute: int
    prompt_version: str


class HistoryItem(BaseModel):
    id: int
    question: str
    mode: str
    ai_generated: bool
    refused: bool
    user_email: str | None
    created_at: datetime


def get_service(request: Request) -> AnalystService:
    return request.app.state.analyst


def _label(mode: str) -> str:
    return {"ai": "AI-generated answer", "extractive": "Retrieved evidence (no AI)", "refused": "No answer"}[
        mode
    ]


def _evidence(items: list[ContextItem], cited: set[int]) -> list[EvidenceOut]:
    return [
        EvidenceOut(
            ref=i.ref,
            evidence_id=i.evidence_id,
            kind=i.kind,
            subject=i.subject,
            text=i.text,
            node_id=i.node_id,
            edge_id=i.edge_id,
            document_id=i.document_id,
            document_title=i.document_title,
            simulated=i.simulated,
            confidence=i.confidence,
            verdict=i.verdict,
            note=i.note,
            cited=i.evidence_id in cited,
        )
        for i in items
    ]


def _out(
    q: AiQuery, items: list[ContextItem], disclaimer: str, notes: list[str], matched: list[str]
) -> AnswerOut:
    return AnswerOut(
        id=q.id,
        question=q.question,
        mode=q.mode,
        ai_generated=q.mode == "ai",
        label=_label(q.mode),
        model=q.model,
        answer=q.answer,
        refused=q.mode == "refused",
        refusal_reason=q.refusal_reason,
        citations=q.citations or [],
        evidence=_evidence(items, set(q.citations or [])),
        removed_sentences=q.dropped or [],
        notes=notes,
        matched=matched,
        disclaimer=disclaimer,
        created_at=q.created_at,
    )


def _answer_out(a: Answer) -> AnswerOut:
    return _out(a.query, a.items, a.disclaimer, a.notes, a.matched)


@router.get("/status", response_model=StatusOut)
def status(service: AnalystService = Depends(get_service), _: User = Depends(get_current_user)) -> StatusOut:
    return StatusOut(
        ai_available=service.llm is not None,
        model=service.model_label,
        sends_data_to_third_party=service.llm is not None,
        unavailable_reason=None if service.llm else "not configured (set TG_ANTHROPIC_API_KEY)",
        rate_limit_per_minute=service.settings.ai_rate_limit,
        prompt_version=PROMPT_VERSION,
    )


def _run(
    db: Session,
    service: AnalystService,
    user: User,
    request: Request,
    question: str,
    document_id: int | None,
    use_ai: bool,
    summarize: bool,
) -> AnswerOut:
    if document_id is not None and db.get(Document, document_id) is None:
        raise HTTPException(404, "document not found")
    try:
        answer = service.ask(db, user, question, document_id=document_id, use_ai=use_ai, summarize=summarize)
    except RateLimited:
        audit.record(db, action="ai.rate_limited", request=request, user=user)
        raise HTTPException(
            429, f"limit of {service.settings.ai_rate_limit} questions per minute reached"
        ) from None
    q = answer.query
    audit.record(
        db,
        action="ai.ask",
        request=request,
        user=user,
        target=f"ai_query:{q.id}",
        detail=(
            f"mode={q.mode} model={q.model} retrieved={len(q.retrieved or [])} "
            f"cited={len(q.citations or [])} removed={len(q.dropped or [])}"
        ),
    )
    return _answer_out(answer)


@router.post("/ask", response_model=AnswerOut)
def ask(
    body: AskIn,
    request: Request,
    db: Session = Depends(get_db),
    service: AnalystService = Depends(get_service),
    user: User = Depends(analyst_or_admin),
) -> AnswerOut:
    return _run(db, service, user, request, body.question.strip(), body.document_id, body.use_ai, False)


@router.post("/summarize/{document_id}", response_model=AnswerOut)
def summarize(
    document_id: int,
    request: Request,
    use_ai: bool = True,
    db: Session = Depends(get_db),
    service: AnalystService = Depends(get_service),
    user: User = Depends(analyst_or_admin),
) -> AnswerOut:
    return _run(
        db,
        service,
        user,
        request,
        "Summarize what the stored evidence says about this document.",
        document_id,
        use_ai,
        True,
    )


@router.get("/history", response_model=list[HistoryItem])
def history(
    all_users: bool = Query(False, alias="all"),
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
) -> list[HistoryItem]:
    stmt = select(AiQuery).order_by(AiQuery.id.desc()).limit(HISTORY_LIMIT)
    if not (all_users and user.role == Role.ADMIN.value):
        stmt = stmt.where(AiQuery.user_id == user.id)
    return [
        HistoryItem(
            id=q.id,
            question=q.question,
            mode=q.mode,
            ai_generated=q.mode == "ai",
            refused=q.mode == "refused",
            user_email=q.user_email,
            created_at=q.created_at,
        )
        for q in db.scalars(stmt)
    ]


@router.get("/queries/{query_id}", response_model=AnswerOut)
def get_query(
    query_id: int, db: Session = Depends(get_db), user: User = Depends(analyst_or_admin)
) -> AnswerOut:
    q = db.get(AiQuery, query_id)
    if q is None or (q.user_id != user.id and user.role != Role.ADMIN.value):
        raise HTTPException(404, "not found")
    items = items_for_ids(db, q.retrieved or [])
    notes = []
    if len(items) < len(q.retrieved or []):
        notes.append("Some evidence shown to the model has since been deleted along with its document.")
    disclaimer = DISCLAIMER_AI if q.mode == "ai" else DISCLAIMER_EXTRACTIVE
    return _out(q, items, disclaimer, notes, [])
