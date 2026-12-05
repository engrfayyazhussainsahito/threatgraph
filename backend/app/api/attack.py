"""ATT&CK endpoints: import an official bundle, browse techniques, review suggested document mappings."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db, get_settings, require_roles
from app.attack import mapping as mapping_service
from app.attack.importer import ImportError_, import_bundle
from app.core import audit
from app.core.config import Settings
from app.db.models import (
    AttackTactic,
    AttackTechnique,
    AttackVersion,
    Document,
    MappingStatus,
    Role,
    TechniqueMapping,
    User,
)

router = APIRouter(prefix="/attack", tags=["attack"])
admin_only = require_roles(Role.ADMIN)
analyst_or_admin = require_roles(Role.ADMIN, Role.ANALYST)


# --------------------------------------------------------------------------- schemas
class VersionOut(BaseModel):
    id: int
    domain: str
    version: str
    spec_version: str | None
    bundle_modified: datetime | None
    sha256: str
    source_name: str | None
    imported_at: datetime
    imported_by_email: str | None
    is_current: bool
    stats: dict | None


class StatusOut(BaseModel):
    loaded: bool
    current: list[VersionOut]
    techniques: int
    subtechniques: int
    inactive: int  # deprecated or revoked
    tactics: int
    attribution: str


class ImportOut(BaseModel):
    created: bool
    version: VersionOut


class TacticOut(BaseModel):
    shortname: str
    attack_id: str | None
    name: str
    domain: str


class TechniqueOut(BaseModel):
    attack_id: str
    name: str
    domain: str
    tactics: list[str]
    platforms: list[str]
    is_subtechnique: bool
    parent_attack_id: str | None
    deprecated: bool
    revoked: bool
    is_current: bool
    url: str | None
    object_version: str | None
    modified: datetime | None


class TechniqueDetail(TechniqueOut):
    description: str
    accepted_documents: int
    suggested_documents: int


class TechniquePage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[TechniqueOut]


class MappingOut(BaseModel):
    id: int
    document_id: int
    document_title: str
    document_simulated: bool
    attack_id: str
    technique_name: str
    status: str
    confidence: float
    method: str
    explanation: str
    evidence_text: str
    location: dict | None
    attack_version: str | None
    decided_by_email: str | None
    decided_at: datetime | None
    note: str | None
    created_at: datetime


class MappingPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[MappingOut]


class SuggestOut(BaseModel):
    created: int
    refreshed: int
    kept_decisions: int
    ignored: list[dict]
    truncated: bool
    attack_version: str | None


class DecisionIn(BaseModel):
    decision: Literal["accept", "reject", "reopen"]
    note: str | None = Field(None, max_length=1000)


def _version_out(v: AttackVersion) -> VersionOut:
    return VersionOut.model_validate(v, from_attributes=True)


def _technique_out(t: AttackTechnique) -> dict:
    return {
        "attack_id": t.attack_id,
        "name": t.name,
        "domain": t.domain,
        "tactics": t.tactics or [],
        "platforms": t.platforms or [],
        "is_subtechnique": t.is_subtechnique,
        "parent_attack_id": t.parent_attack_id,
        "deprecated": t.deprecated,
        "revoked": t.revoked,
        "is_current": t.is_current,
        "url": t.url,
        "object_version": t.object_version,
        "modified": t.modified,
    }


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# --------------------------------------------------------------------------- reference data
@router.get("/status", response_model=StatusOut)
def status(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> StatusOut:
    current = list(db.scalars(select(AttackVersion).where(AttackVersion.is_current.is_(True))))
    cur = AttackTechnique.is_current.is_(True)

    def count(*conds) -> int:  # noqa: ANN002
        return db.scalar(select(func.count(AttackTechnique.id)).where(cur, *conds)) or 0

    return StatusOut(
        loaded=bool(current),
        current=[_version_out(v) for v in current],
        techniques=count(AttackTechnique.is_subtechnique.is_(False)),
        subtechniques=count(AttackTechnique.is_subtechnique.is_(True)),
        inactive=count(or_(AttackTechnique.deprecated.is_(True), AttackTechnique.revoked.is_(True))),
        tactics=db.scalar(select(func.count(AttackTactic.id))) or 0,
        attribution="Technique data: MITRE ATT&CK®, © The MITRE Corporation, under the ATT&CK Terms of Use",
    )


@router.get("/versions", response_model=list[VersionOut])
def versions(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> list[VersionOut]:
    return [_version_out(v) for v in db.scalars(select(AttackVersion).order_by(AttackVersion.id.desc()))]


@router.post("/import", response_model=ImportOut)
async def import_attack(
    request: Request,
    file: UploadFile = File(...),
    allow_older: bool = Query(False),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    admin: User = Depends(admin_only),
) -> ImportOut:
    """Admin-only: load an official ATT&CK STIX bundle (for example enterprise-attack.json)."""
    limit = settings.attack_max_bytes
    chunks, total = [], 0
    while chunk := await file.read(1024 * 1024):
        total += len(chunk)
        if total > limit:
            raise HTTPException(413, f"file is larger than the {limit // (1024 * 1024)} MB limit")
        chunks.append(chunk)
    raw = b"".join(chunks)
    try:
        version, created = import_bundle(
            db, raw, source_name=file.filename, imported_by=admin.email, allow_older=allow_older
        )
    except ImportError_ as exc:
        audit.record(db, action="attack.import_rejected", request=request, user=admin, detail=str(exc)[:500])
        raise HTTPException(409 if exc.code == "older_version" else 422, str(exc)) from exc
    audit.record(
        db,
        action="attack.import" if created else "attack.import_duplicate",
        request=request,
        user=admin,
        target=f"attack:{version.domain}:{version.version}",
        detail=f"sha256={version.sha256}",
    )
    return ImportOut(created=created, version=_version_out(version))


@router.get("/tactics", response_model=list[TacticOut])
def tactics(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> list[TacticOut]:
    rows = db.scalars(select(AttackTactic).order_by(AttackTactic.domain, AttackTactic.position))
    return [TacticOut.model_validate(t, from_attributes=True) for t in rows]


@router.get("/techniques", response_model=TechniquePage)
def list_techniques(
    q: str | None = Query(None, max_length=100),
    tactic: str | None = Query(None, max_length=64),
    platform: str | None = Query(None, max_length=64),
    subtechniques: bool = True,
    include_inactive: bool = False,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> TechniquePage:
    conds = [AttackTechnique.is_current.is_(True)]
    if not include_inactive:
        conds += [AttackTechnique.deprecated.is_(False), AttackTechnique.revoked.is_(False)]
    if not subtechniques:
        conds.append(AttackTechnique.is_subtechnique.is_(False))
    if q:
        like = f"%{_escape_like(q.strip())}%"
        conds.append(
            or_(
                AttackTechnique.name.ilike(like, escape="\\"),
                AttackTechnique.attack_id.ilike(like, escape="\\"),
            )
        )
    rows_all = None
    if tactic or platform:  # JSON list membership is checked in Python so it works on every database
        rows_all = [
            t
            for t in db.scalars(select(AttackTechnique).where(*conds))
            if (not tactic or tactic in (t.tactics or []))
            and (not platform or platform in (t.platforms or []))
        ]
        rows_all.sort(key=lambda t: t.attack_id)
        total, page = len(rows_all), rows_all[offset : offset + limit]
    else:
        total = db.scalar(select(func.count(AttackTechnique.id)).where(*conds)) or 0
        page = list(
            db.scalars(
                select(AttackTechnique)
                .where(*conds)
                .order_by(AttackTechnique.attack_id)
                .limit(limit)
                .offset(offset)
            )
        )
    return TechniquePage(total=total, limit=limit, offset=offset, items=[_technique_out(t) for t in page])


@router.get("/techniques/{attack_id}", response_model=TechniqueDetail)
def technique_detail(
    attack_id: str, db: Session = Depends(get_db), _: User = Depends(get_current_user)
) -> TechniqueDetail:
    t = db.scalar(select(AttackTechnique).where(AttackTechnique.attack_id == attack_id.upper()))
    if t is None:
        raise HTTPException(404, "technique not found")

    def docs(status_value: str) -> int:
        return (
            db.scalar(
                select(func.count(func.distinct(TechniqueMapping.document_id))).where(
                    TechniqueMapping.technique_id == t.id, TechniqueMapping.status == status_value
                )
            )
            or 0
        )

    return TechniqueDetail(
        **_technique_out(t),
        description=t.description,
        accepted_documents=docs(MappingStatus.ACCEPTED.value),
        suggested_documents=docs(MappingStatus.SUGGESTED.value),
    )


# --------------------------------------------------------------------------- mappings
def _mapping_out(m: TechniqueMapping, doc: Document, version: str | None) -> MappingOut:
    return MappingOut(
        id=m.id,
        document_id=m.document_id,
        document_title=doc.title,
        document_simulated=doc.simulated,
        attack_id=m.technique.attack_id,
        technique_name=m.technique.name,
        status=m.status,
        confidence=m.confidence,
        method=m.method,
        explanation=m.explanation,
        evidence_text=m.evidence_text,
        location=m.location,
        attack_version=version,
        decided_by_email=m.decided_by_email,
        decided_at=m.decided_at,
        note=m.note,
        created_at=m.created_at,
    )


@router.get("/mappings", response_model=MappingPage)
def list_mappings(
    status: MappingStatus | None = None,
    document_id: int | None = None,
    attack_id: str | None = Query(None, max_length=16),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> MappingPage:
    conds = []
    if status:
        conds.append(TechniqueMapping.status == status.value)
    if document_id is not None:
        conds.append(TechniqueMapping.document_id == document_id)
    base = select(TechniqueMapping).join(AttackTechnique, AttackTechnique.id == TechniqueMapping.technique_id)
    if attack_id:
        conds.append(AttackTechnique.attack_id == attack_id.upper())
    total = db.scalar(select(func.count()).select_from(base.where(*conds).subquery())) or 0
    rows = db.scalars(
        base.where(*conds)
        .order_by(TechniqueMapping.confidence.desc(), TechniqueMapping.document_id, AttackTechnique.attack_id)
        .limit(limit)
        .offset(offset)
    ).all()
    versions = {v.id: v.version for v in db.scalars(select(AttackVersion))}
    docs = (
        {d.id: d for d in db.scalars(select(Document).where(Document.id.in_({m.document_id for m in rows})))}
        if rows
        else {}
    )
    return MappingPage(
        total=total,
        limit=limit,
        offset=offset,
        items=[_mapping_out(m, docs[m.document_id], versions.get(m.attack_version_id)) for m in rows],
    )


@router.post("/documents/{document_id}/suggest", response_model=SuggestOut)
def suggest_for_document(
    document_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(analyst_or_admin)
) -> SuggestOut:
    doc = db.get(Document, document_id)
    if doc is None:
        raise HTTPException(404, "document not found")
    if doc.status != "processed" or not doc.text:
        raise HTTPException(409, "the document has not been processed yet")
    if not mapping_service.has_attack_data(db):
        raise HTTPException(409, "no ATT&CK release is loaded; an admin must import one first")
    summary = mapping_service.suggest_for_document(db, doc)
    audit.record(
        db,
        action="attack.suggest",
        request=request,
        user=user,
        target=f"document:{doc.id}",
        detail=f"created={summary.created} refreshed={summary.refreshed} kept={summary.kept_decisions}",
    )
    return SuggestOut(**summary.__dict__)


@router.post("/mappings/{mapping_id}/decision", response_model=MappingOut)
def decide(
    mapping_id: int,
    body: DecisionIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
) -> MappingOut:
    m = db.get(TechniqueMapping, mapping_id)
    if m is None:
        raise HTTPException(404, "mapping not found")
    if body.decision == "accept":
        mapping_service.accept(db, m, user, body.note)
    elif body.decision == "reject":
        mapping_service.reject(db, m, user, body.note)
    else:
        mapping_service.reopen(db, m)
    audit.record(
        db,
        action=f"attack.mapping_{body.decision}",
        request=request,
        user=user,
        target=f"mapping:{m.id}",
        detail=f"document={m.document_id} technique={m.technique.attack_id}",
    )
    db.refresh(m)
    doc = db.get(Document, m.document_id)
    version = db.get(AttackVersion, m.attack_version_id) if m.attack_version_id else None
    return _mapping_out(m, doc, version.version if version else None)
