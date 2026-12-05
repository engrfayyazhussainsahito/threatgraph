from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.db.models import Role, Verdict


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    email: str
    role: Role
    is_active: bool
    created_at: datetime


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(max_length=256)
    role: Role = Role.VIEWER


class UserUpdate(BaseModel):
    role: Role | None = None
    is_active: bool | None = None


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    user_id: int | None
    actor_email: str | None
    action: str
    target: str | None
    ip: str | None
    detail: str | None
    timestamp: datetime


class AuditPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[AuditOut]


class HealthOut(BaseModel):
    status: str
    version: str
    database: str


class DashboardCounts(BaseModel):
    documents: int
    iocs: int
    nodes: int
    edges: int
    evidence: int


class DashboardStats(BaseModel):
    generated_at: datetime
    counts: DashboardCounts
    ioc_verdicts: dict[str, int]
    simulated_nodes: int
    simulated_documents: int


# --------------------------------------------------------------------------- documents
class DocumentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    title: str
    source_type: str
    source_ref: str | None
    sha256: str | None
    mime: str | None
    size: int | None
    kind: str | None
    status: str
    error: str | None
    simulated: bool
    published_at: datetime | None
    collected_at: datetime
    submitted_by_email: str | None
    indicator_count: int = 0


class DocumentCreated(DocumentOut):
    duplicate: bool = False


class DocumentPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[DocumentOut]


class IngestionLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    stage: str
    outcome: str
    detail: str | None
    timestamp: datetime


class DocumentDetail(DocumentOut):
    log: list[IngestionLogOut]
    extraction: dict | None
    text_length: int
    text_preview: str


class UrlIngestRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    title: str | None = Field(default=None, max_length=200)
    published_at: datetime | None = None


class DocumentDeleted(BaseModel):
    document_id: int
    evidence_deleted: int
    indicators_deleted: int
    edges_deleted: int = 0
    verdicts_reset: int


# --------------------------------------------------------------------------- indicators
class IocOut(BaseModel):
    id: int
    type: str
    subtype: str | None
    value: str
    verdict: str
    tags: list[str]
    simulated: bool
    first_seen: datetime | None
    last_seen: datetime | None
    evidence_count: int
    document_count: int


class IocPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[IocOut]


class EvidenceOut(BaseModel):
    id: int
    document_id: int | None
    document_title: str | None
    location: dict | None
    evidence_text: str
    confidence: float
    extracted_by: str
    created_at: datetime


class IocDetail(IocOut):
    verdict_reason: str | None
    verdict_evidence_ids: list[int]
    verdict_set_by: str | None
    verdict_set_at: datetime | None
    evidence_total: int
    evidence: list[EvidenceOut]


class VerdictUpdate(BaseModel):
    verdict: Verdict
    reason: str | None = Field(default=None, max_length=2000)
    evidence_ids: list[int] = Field(default_factory=list, max_length=100)
