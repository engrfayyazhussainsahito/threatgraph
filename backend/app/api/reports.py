"""Reports: assemble, annotate with evidence-backed conclusions, finalize, export."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db, heavy_read, require_roles
from app.core import audit
from app.db.models import Document, Evidence, Report, Role, User
from app.reports.builder import MAX_DOCUMENTS, build_sections
from app.reports.export import render_markdown

router = APIRouter(prefix="/reports", tags=["reports"])
analyst_or_admin = require_roles(Role.ADMIN, Role.ANALYST)
admin_only = require_roles(Role.ADMIN)
MAX_CONCLUSIONS = 100


class ReportCreate(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    document_ids: list[int] = Field(min_length=1, max_length=MAX_DOCUMENTS)


class ConclusionCreate(BaseModel):
    text: str = Field(min_length=1, max_length=2000)
    evidence_ids: list[int] = Field(min_length=1, max_length=20)


class ReportSummary(BaseModel):
    id: int
    title: str
    status: str
    document_count: int
    conclusion_count: int
    created_by: str | None
    created_at: datetime
    finalized_at: datetime | None


class ReportPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[ReportSummary]


class ReportOut(BaseModel):
    id: int
    title: str
    status: str
    document_ids: list[int]
    created_by: str | None
    created_at: datetime
    finalized_by: str | None
    finalized_at: datetime | None
    frozen: bool
    sections: dict[str, Any]


def _summary(r: Report) -> ReportSummary:
    return ReportSummary(
        id=r.id,
        title=r.title,
        status=r.status,
        document_count=len(r.document_ids or []),
        conclusion_count=len(r.conclusions or []),
        created_by=r.created_by_email,
        created_at=r.created_at,
        finalized_at=r.finalized_at,
    )


def _out(db: Session, r: Report) -> ReportOut:
    frozen = r.status == "final" and r.snapshot is not None
    sections = r.snapshot if frozen else build_sections(db, r)
    return ReportOut(
        id=r.id,
        title=r.title,
        status=r.status,
        document_ids=list(r.document_ids or []),
        created_by=r.created_by_email,
        created_at=r.created_at,
        finalized_by=r.finalized_by_email,
        finalized_at=r.finalized_at,
        frozen=frozen,
        sections=sections,
    )


def _get(db: Session, report_id: int) -> Report:
    r = db.get(Report, report_id)
    if r is None:
        raise HTTPException(404, "report not found")
    return r


def _draft(db: Session, report_id: int) -> Report:
    r = _get(db, report_id)
    if r.status != "draft":
        raise HTTPException(409, "report is finalized and can no longer be changed")
    return r


@router.post("", response_model=ReportOut, status_code=201)
def create_report(
    body: ReportCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
) -> ReportOut:
    ids = list(dict.fromkeys(body.document_ids))
    found = set(db.scalars(select(Document.id).where(Document.id.in_(ids))))
    missing = [i for i in ids if i not in found]
    if missing:
        raise HTTPException(422, f"unknown document ids: {missing}")
    r = Report(title=body.title.strip(), document_ids=ids, conclusions=[], created_by_email=user.email)
    db.add(r)
    db.commit()
    audit.record(
        db,
        action="report.create",
        request=request,
        user=user,
        target=f"report:{r.id}",
        detail=f"documents={ids}",
    )
    return _out(db, r)


@router.get("", response_model=ReportPage)
def list_reports(
    status: str | None = Query(None, pattern="^(draft|final)$"),
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> ReportPage:
    filters = [Report.status == status] if status else []
    total = db.scalar(select(func.count(Report.id)).where(*filters)) or 0
    rows = db.scalars(select(Report).where(*filters).order_by(Report.id.desc()).limit(limit).offset(offset))
    return ReportPage(total=total, limit=limit, offset=offset, items=[_summary(r) for r in rows])


@router.get("/{report_id}", response_model=ReportOut)
def get_report(
    report_id: int, db: Session = Depends(get_db), _: User = Depends(heavy_read)
) -> ReportOut:
    return _out(db, _get(db, report_id))


@router.post("/{report_id}/conclusions", response_model=ReportOut, status_code=201)
def add_conclusion(
    report_id: int,
    body: ConclusionCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
) -> ReportOut:
    r = _draft(db, report_id)
    if len(r.conclusions or []) >= MAX_CONCLUSIONS:
        raise HTTPException(422, f"a report holds at most {MAX_CONCLUSIONS} conclusions")
    ids = list(dict.fromkeys(body.evidence_ids))
    rows = dict(db.execute(select(Evidence.id, Evidence.document_id).where(Evidence.id.in_(ids))).all())
    unknown = [i for i in ids if i not in rows]
    if unknown:
        raise HTTPException(422, f"unknown evidence ids: {unknown}")
    outside = [i for i in ids if rows[i] not in set(r.document_ids or [])]
    if outside:
        raise HTTPException(422, f"evidence ids {outside} do not belong to this report's documents")
    text = body.text.strip()
    if not text:
        raise HTTPException(422, "conclusion text is empty")
    existing = list(r.conclusions or [])
    next_id = max((c["id"] for c in existing), default=0) + 1
    existing.append(
        {
            "id": next_id,
            "text": text,
            "evidence_ids": ids,
            "author": user.email,
            "created_at": datetime.now(UTC).isoformat(),
        }
    )
    r.conclusions = existing  # reassign: JSON columns do not track in-place changes
    db.commit()
    audit.record(
        db,
        action="report.conclusion.add",
        request=request,
        user=user,
        target=f"report:{r.id}",
        detail=f"conclusion={next_id} evidence={ids}",
    )
    return _out(db, r)


@router.delete("/{report_id}/conclusions/{conclusion_id}", response_model=ReportOut)
def delete_conclusion(
    report_id: int,
    conclusion_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
) -> ReportOut:
    r = _draft(db, report_id)
    kept = [c for c in (r.conclusions or []) if c["id"] != conclusion_id]
    if len(kept) == len(r.conclusions or []):
        raise HTTPException(404, "conclusion not found")
    r.conclusions = kept
    db.commit()
    audit.record(
        db,
        action="report.conclusion.delete",
        request=request,
        user=user,
        target=f"report:{r.id}",
        detail=f"conclusion={conclusion_id}",
    )
    return _out(db, r)


@router.post("/{report_id}/finalize", response_model=ReportOut)
def finalize(
    report_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(analyst_or_admin)
) -> ReportOut:
    r = _draft(db, report_id)
    sections = build_sections(db, r)
    if not sections["scope"]["documents"]:
        raise HTTPException(409, "none of this report's documents exist any more")
    r.snapshot = sections
    r.status = "final"
    r.finalized_by_email = user.email
    r.finalized_at = datetime.now(UTC)
    db.commit()
    audit.record(db, action="report.finalize", request=request, user=user, target=f"report:{r.id}")
    return _out(db, r)


@router.get("/{report_id}/export")
def export(
    report_id: int,
    request: Request,
    format: str = Query("md", pattern="^(md|json)$"),
    db: Session = Depends(get_db),
    user: User = Depends(heavy_read),
) -> Response:
    r = _get(db, report_id)
    out = _out(db, r)
    payload = out.model_dump(mode="json")
    stamp = {
        "id": out.id,
        "title": out.title,
        "status": out.status,
        "created_by": out.created_by,
        "created_at": out.created_at.isoformat(),
        "finalized_by": out.finalized_by,
        "finalized_at": out.finalized_at.isoformat() if out.finalized_at else None,
        "sections": out.sections,
    }
    if format == "json":
        body, media, ext = (
            json.dumps({**payload, "export_format": "threatgraph-report-v1"}, indent=2),
            "application/json",
            "json",
        )
    else:
        body, media, ext = render_markdown(stamp), "text/markdown; charset=utf-8", "md"
    audit.record(
        db,
        action="report.export",
        request=request,
        user=user,
        target=f"report:{r.id}",
        detail=f"format={ext}",
    )
    name = f"threatgraph-report-{r.id}.{ext}"
    assert re.fullmatch(r"[a-z0-9.-]+", name)
    return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.delete("/{report_id}", status_code=204)
def delete_report(
    report_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(admin_only)
) -> Response:
    r = _get(db, report_id)
    status = r.status
    db.delete(r)
    db.commit()
    audit.record(
        db,
        action="report.delete",
        request=request,
        user=user,
        target=f"report:{report_id}",
        detail=f"status={status}",
    )
    return Response(status_code=204)
