"""Document ingestion endpoints. Uploading and fetching need analyst or admin; reading is for all."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, Request, UploadFile
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db, get_settings, require_roles
from app.api.schemas import (
    DocumentCreated,
    DocumentDeleted,
    DocumentDetail,
    DocumentOut,
    DocumentPage,
    UrlIngestRequest,
)
from app.core import audit
from app.core.config import Settings
from app.db.models import Document, Edge, Evidence, IngestionLog, Node, Role, User
from app.graph.builder import reconcile_edges
from app.ingestion.fetch import FetchError, parse_url
from app.ingestion.pipeline import process_document
from app.ingestion.upload import UploadRejected, read_limited, store_original, validate_upload

router = APIRouter(prefix="/documents", tags=["documents"])
analyst_or_admin = require_roles(Role.ADMIN, Role.ANALYST)
admin_only = require_roles(Role.ADMIN)
PREVIEW_CHARS = 4000


def _parse_published(value: str | None) -> datetime | None:
    if not value or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError as exc:
        raise HTTPException(422, "published_at must be an ISO date or datetime, e.g. 2026-03-01") from exc
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _check_rate(request: Request, user: User) -> None:
    if not request.app.state.ingest_limiter.allow(f"user:{user.id}"):
        raise HTTPException(429, "too many ingestion requests; wait a minute and try again")


def _with_counts(db: Session, docs: list[Document]) -> list[DocumentOut]:
    ids = [d.id for d in docs]
    counts = dict(
        db.execute(
            select(Evidence.document_id, func.count(func.distinct(Evidence.node_id)))
            .where(Evidence.document_id.in_(ids))
            .group_by(Evidence.document_id)
        ).all()
    ) if ids else {}
    out = []
    for d in docs:
        item = DocumentOut.model_validate(d)
        item.indicator_count = int(counts.get(d.id, 0))
        out.append(item)
    return out


@router.post("", response_model=DocumentCreated, status_code=202)
def upload_document(
    request: Request,
    background: BackgroundTasks,
    file: UploadFile = File(...),
    title: str | None = Form(default=None, max_length=200),
    published_at: str | None = Form(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: User = Depends(analyst_or_admin),
) -> DocumentCreated:
    _check_rate(request, user)
    published = _parse_published(published_at)
    try:
        data = read_limited(file.file, settings.max_upload_bytes)
        validated = validate_upload(file.filename, data, max_bytes=settings.max_upload_bytes)
    except UploadRejected as exc:
        audit.record(
            db, action="document.upload_rejected", request=request, user=user, detail=exc.message[:300]
        )
        raise HTTPException(exc.status, exc.message) from exc

    existing = db.scalar(select(Document).where(Document.sha256 == validated.sha256))
    if existing is not None:
        out = DocumentCreated.model_validate(_with_counts(db, [existing])[0].model_dump())
        out.duplicate = True
        return out

    store_original(data, validated.sha256, settings.data_dir)
    doc = Document(
        title=(title or "").strip() or validated.title, source_type="upload", sha256=validated.sha256,
        mime=validated.mime, size=validated.size, kind=validated.kind, status="pending",
        published_at=published, submitted_by=user.id, submitted_by_email=user.email,
    )
    db.add(doc)
    db.commit()
    audit.record(
        db, action="document.upload", request=request, user=user, target=f"document:{doc.id}",
        detail=f"{validated.title} sha256={validated.sha256}",
    )
    background.add_task(process_document, request.app.state.session_factory, doc.id, settings,
                        request.app.state.fetcher_factory)
    return DocumentCreated.model_validate(_with_counts(db, [doc])[0].model_dump())


@router.post("/url", response_model=DocumentCreated, status_code=202)
def ingest_url(
    body: UrlIngestRequest,
    request: Request,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: User = Depends(analyst_or_admin),
) -> DocumentCreated:
    _check_rate(request, user)
    try:
        parsed = parse_url(body.url.strip(), settings.fetch_ports)  # cheap syntax checks up front
    except FetchError as exc:
        raise HTTPException(422, str(exc)) from exc
    published = body.published_at
    if published is not None:
        published = published.replace(tzinfo=UTC) if published.tzinfo is None else published.astimezone(UTC)
    doc = Document(
        title=(body.title or "").strip() or f"{parsed.host}{parsed.target}"[:200], source_type="url",
        source_ref=body.url.strip(), status="pending", published_at=published,
        submitted_by=user.id, submitted_by_email=user.email,
    )
    db.add(doc)
    db.commit()
    audit.record(
        db, action="document.fetch_url", request=request, user=user, target=f"document:{doc.id}",
        detail=body.url.strip()[:500],
    )
    background.add_task(process_document, request.app.state.session_factory, doc.id, settings,
                        request.app.state.fetcher_factory)
    return DocumentCreated.model_validate(_with_counts(db, [doc])[0].model_dump())


@router.get("", response_model=DocumentPage)
def list_documents(
    status: str | None = Query(None, pattern="^(pending|processing|processed|failed)$"),
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> DocumentPage:
    stmt, count = select(Document), select(func.count(Document.id))
    if status:
        stmt, count = stmt.where(Document.status == status), count.where(Document.status == status)
    docs = list(db.scalars(stmt.order_by(Document.id.desc()).limit(limit).offset(offset)))
    return DocumentPage(total=db.scalar(count) or 0, limit=limit, offset=offset, items=_with_counts(db, docs))


@router.get("/{document_id}", response_model=DocumentDetail)
def get_document(
    document_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)
) -> DocumentDetail:
    doc = db.get(Document, document_id)
    if doc is None:
        raise HTTPException(404, "document not found")
    base = _with_counts(db, [doc])[0].model_dump()
    logs = list(
        db.scalars(select(IngestionLog).where(IngestionLog.document_id == doc.id).order_by(IngestionLog.id))
    )
    text = doc.text or ""
    return DocumentDetail(
        **base, log=logs, extraction=doc.extraction, text_length=len(text), text_preview=text[:PREVIEW_CHARS]
    )


@router.delete("/{document_id}", response_model=DocumentDeleted)
def delete_document(
    document_id: int,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(admin_only),
) -> DocumentDeleted:
    """Remove a document and everything derived only from it.

    Indicators left with no evidence are deleted. A 'malicious' verdict whose cited evidence was
    removed is reset to unknown, because a verdict must never outlive its evidence.
    """
    doc = db.get(Document, document_id)
    if doc is None:
        raise HTTPException(404, "document not found")
    gone_ids = set(db.scalars(select(Evidence.id).where(Evidence.document_id == doc.id)))
    touched = set(db.scalars(select(Evidence.node_id).where(Evidence.document_id == doc.id))) - {None}
    touched_edges = set(db.scalars(select(Evidence.edge_id).where(Evidence.document_id == doc.id))) - {None}
    db.execute(delete(Evidence).where(Evidence.document_id == doc.id))
    edges_deleted, _ = reconcile_edges(db, touched_edges)  # relationships keep only their remaining evidence

    nodes_deleted = verdicts_reset = 0
    for node in db.scalars(select(Node).where(Node.id.in_(touched))) if touched else []:
        remaining = db.scalar(select(func.count(Evidence.id)).where(Evidence.node_id == node.id)) or 0
        has_edges = db.scalar(
            select(func.count(Edge.id)).where((Edge.src_node_id == node.id) | (Edge.dst_node_id == node.id))
        )
        if remaining == 0 and not has_edges:
            db.delete(node)
            nodes_deleted += 1
        elif node.verdict_evidence_ids:
            left = [i for i in node.verdict_evidence_ids if i not in gone_ids]
            if len(left) != len(node.verdict_evidence_ids) and not left:
                node.verdict, node.verdict_evidence_ids = "unknown", None
                node.verdict_reason = "reset: the evidence supporting the previous verdict was deleted"
                node.verdict_set_by = f"system (document {doc.id} deleted by {admin.email})"
                verdicts_reset += 1
            elif left != node.verdict_evidence_ids:
                node.verdict_evidence_ids = left
    db.delete(doc)
    db.commit()
    audit.record(
        db, action="document.delete", request=request, user=admin, target=f"document:{document_id}",
        detail=(
            f"evidence={len(gone_ids)} indicators_deleted={nodes_deleted} edges_deleted={edges_deleted} "
            f"verdicts_reset={verdicts_reset}"
        ),
    )
    return DocumentDeleted(
        document_id=document_id, evidence_deleted=len(gone_ids), indicators_deleted=nodes_deleted,
        edges_deleted=edges_deleted, verdicts_reset=verdicts_reset,
    )
