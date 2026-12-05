"""Indicator (observable) endpoints: list, inspect with evidence, and set analyst verdicts."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db, require_roles
from app.api.schemas import EvidenceOut, IocDetail, IocPage, VerdictUpdate
from app.core import audit
from app.core.verdicts import VerdictError, set_node_verdict
from app.db.models import Document, Evidence, Node, Role, User, Verdict

router = APIRouter(prefix="/iocs", tags=["indicators"])
analyst_or_admin = require_roles(Role.ADMIN, Role.ANALYST)
OBSERVABLE_TYPES = ("ioc", "vulnerability")
EVIDENCE_PAGE = 200
SORTS = ("recent", "value", "evidence")


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _out(node: Node, evidence_count: int, document_count: int) -> dict:
    return {
        "id": node.id, "type": node.type, "subtype": node.subtype, "value": node.canonical_value,
        "verdict": node.verdict, "tags": list((node.attributes or {}).get("tags", [])),
        "simulated": node.simulated, "first_seen": node.first_seen, "last_seen": node.last_seen,
        "evidence_count": int(evidence_count or 0), "document_count": int(document_count or 0),
    }


@router.get("", response_model=IocPage)
def list_iocs(
    subtype: str | None = Query(None, pattern="^(ipv4|ipv6|domain|url|email|md5|sha1|sha256|cve)$"),
    verdict: Verdict | None = None,
    q: str | None = Query(None, max_length=200),
    document_id: int | None = None,
    simulated: bool | None = None,
    sort: str = Query("recent", pattern="^(recent|value|evidence)$"),
    limit: int = Query(25, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> IocPage:
    ev = (
        select(
            Evidence.node_id.label("node_id"),
            func.count(Evidence.id).label("n"),
            func.count(func.distinct(Evidence.document_id)).label("docs"),
        )
        .group_by(Evidence.node_id)
        .subquery()
    )
    filters = [Node.type.in_(OBSERVABLE_TYPES)]
    if subtype:
        filters.append(Node.subtype == subtype)
    if verdict:
        filters.append(Node.verdict == verdict.value)
    if q and q.strip():
        filters.append(Node.canonical_value.ilike(f"%{_escape_like(q.strip().lower())}%", escape="\\"))
    if document_id is not None:
        filters.append(Node.id.in_(select(Evidence.node_id).where(Evidence.document_id == document_id)))
    if simulated is not None:
        filters.append(Node.simulated.is_(simulated))

    order = {
        "recent": (Node.last_seen.desc(), Node.id.desc()),
        "value": (Node.canonical_value.asc(), Node.id.asc()),
        "evidence": (func.coalesce(ev.c.n, 0).desc(), Node.id.desc()),
    }[sort]
    rows = db.execute(
        select(Node, ev.c.n, ev.c.docs).outerjoin(ev, ev.c.node_id == Node.id)
        .where(*filters).order_by(*order).limit(limit).offset(offset)
    ).all()
    total = db.scalar(select(func.count(Node.id)).where(*filters)) or 0
    return IocPage(total=total, limit=limit, offset=offset, items=[_out(n, c, d) for n, c, d in rows])


@router.get("/{ioc_id}", response_model=IocDetail)
def get_ioc(ioc_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> IocDetail:
    node = db.get(Node, ioc_id)
    if node is None or node.type not in OBSERVABLE_TYPES:
        raise HTTPException(404, "indicator not found")
    total, docs = db.execute(
        select(func.count(Evidence.id), func.count(func.distinct(Evidence.document_id))).where(
            Evidence.node_id == node.id
        )
    ).one()
    rows = db.execute(
        select(Evidence, Document.title)
        .outerjoin(Document, Document.id == Evidence.document_id)
        .where(Evidence.node_id == node.id)
        .order_by(Evidence.id)
        .limit(EVIDENCE_PAGE)
    ).all()
    evidence = [
        EvidenceOut(
            id=e.id, document_id=e.document_id, document_title=title, location=e.location,
            evidence_text=e.evidence_text, confidence=e.confidence, extracted_by=e.extracted_by,
            created_at=e.created_at,
        )
        for e, title in rows
    ]
    return IocDetail(
        **_out(node, total, docs), verdict_reason=node.verdict_reason,
        verdict_evidence_ids=list(node.verdict_evidence_ids or []), verdict_set_by=node.verdict_set_by,
        verdict_set_at=node.verdict_set_at, evidence_total=total, evidence=evidence,
    )


@router.patch("/{ioc_id}/verdict", response_model=IocDetail)
def update_verdict(
    ioc_id: int,
    body: VerdictUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
) -> IocDetail:
    node = db.get(Node, ioc_id)
    if node is None or node.type not in OBSERVABLE_TYPES:
        raise HTTPException(404, "indicator not found")
    previous = node.verdict
    try:
        set_node_verdict(db, node, body.verdict, body.reason, body.evidence_ids, set_by=user.email)
    except VerdictError as exc:
        db.rollback()
        raise HTTPException(422, str(exc)) from exc
    audit.record(
        db, action="ioc.verdict", request=request, user=user, target=f"ioc:{node.id}",
        detail=f"{previous}->{node.verdict} evidence={list(node.verdict_evidence_ids or [])}",
    )
    return get_ioc(ioc_id, db, user)
