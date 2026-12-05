"""Relational model for users, audit, documents and the evidence-backed knowledge graph.

Provenance fields (source document, location, evidence text, confidence, timestamp) live on
`Evidence`; every Node and Edge is meant to be backed by one or more Evidence rows.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, UTCDateTime, utcnow


class Role(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class Verdict(StrEnum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    EXAMPLE = "example"
    UNKNOWN = "unknown"


def _in_list(column: str, enum_cls: type[StrEnum]) -> str:
    values = ", ".join(f"'{m.value}'" for m in enum_cls)
    return f"{column} IN ({values})"


class User(Base):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint(_in_list("role", Role), name="ck_users_role"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default=Role.VIEWER.value)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_log_timestamp", "timestamp"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Document(Base):
    __tablename__ = "documents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(512))
    source_type: Mapped[str] = mapped_column(String(16))  # upload | url | feed
    source_ref: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    sha256: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    mime: Mapped[str | None] = mapped_column(String(128), nullable=True)
    size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    collected_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    # pending | processing | processed | failed
    status: Mapped[str] = mapped_column(String(16), default="pending")
    simulated: Mapped[bool] = mapped_column(Boolean, default=False)
    kind: Mapped[str | None] = mapped_column(String(8), nullable=True)  # text | html | pdf
    # extracted text; Evidence offsets point into it
    text: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    extraction: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # counts + suppressed candidates
    submitted_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    submitted_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)


class IngestionLog(Base):
    __tablename__ = "ingestion_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    document_id: Mapped[int] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), index=True)
    stage: Mapped[str] = mapped_column(String(32))
    outcome: Mapped[str] = mapped_column(String(8))  # ok | warn | error
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Node(Base):
    __tablename__ = "nodes"
    __table_args__ = (
        UniqueConstraint("type", "canonical_value", name="uq_nodes_type_value"),
        CheckConstraint(_in_list("verdict", Verdict), name="ck_nodes_verdict"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    type: Mapped[str] = mapped_column(String(32), index=True)  # ioc, actor, malware, technique...
    subtype: Mapped[str | None] = mapped_column(String(32), nullable=True)  # ipv4, domain, sha256...
    canonical_value: Mapped[str] = mapped_column(String(2048))
    display_name: Mapped[str | None] = mapped_column(String(512), nullable=True)
    verdict: Mapped[str] = mapped_column(String(16), default=Verdict.UNKNOWN.value, index=True)
    verdict_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    verdict_evidence_ids: Mapped[list | None] = mapped_column(JSON, nullable=True)  # Evidence ids cited
    verdict_set_by: Mapped[str | None] = mapped_column(String(320), nullable=True)
    verdict_set_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    attributes: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # {"tags": [...]}
    simulated: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    evidence: Mapped[list[Evidence]] = relationship(back_populates="node", cascade="all, delete-orphan")


class Edge(Base):
    __tablename__ = "edges"
    __table_args__ = (
        CheckConstraint("confidence >= 0.0 AND confidence <= 1.0", name="ck_edges_confidence"),
        CheckConstraint("src_node_id != dst_node_id", name="ck_edges_no_self_loop"),
        UniqueConstraint("src_node_id", "dst_node_id", "relation_type", name="uq_edges_src_dst_relation"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    src_node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), index=True)
    dst_node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), index=True)
    relation_type: Mapped[str] = mapped_column(String(64), index=True)
    explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    first_seen: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    evidence: Mapped[list[Evidence]] = relationship(back_populates="edge", cascade="all, delete-orphan")


class Evidence(Base):
    __tablename__ = "evidence"
    __table_args__ = (
        CheckConstraint("confidence >= 0.0 AND confidence <= 1.0", name="ck_evidence_confidence"),
        CheckConstraint(
            "(node_id IS NOT NULL AND edge_id IS NULL) OR (node_id IS NULL AND edge_id IS NOT NULL)",
            name="ck_evidence_one_subject",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    node_id: Mapped[int | None] = mapped_column(
        ForeignKey("nodes.id", ondelete="CASCADE"), index=True, nullable=True
    )
    edge_id: Mapped[int | None] = mapped_column(
        ForeignKey("edges.id", ondelete="CASCADE"), index=True, nullable=True
    )
    document_id: Mapped[int | None] = mapped_column(
        ForeignKey("documents.id", ondelete="SET NULL"), index=True, nullable=True
    )
    location: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # e.g. {"start": 10, "end": 24}
    evidence_text: Mapped[str] = mapped_column(Text)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    extracted_by: Mapped[str] = mapped_column(String(64))  # "user:<id>", "extractor:v1", "ai:<model>"
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    node: Mapped[Node | None] = relationship(back_populates="evidence")
    edge: Mapped[Edge | None] = relationship(back_populates="evidence")


class SavedGraphView(Base):
    """A user's saved graph: which nodes were on screen, the filters, and where nodes were placed."""

    __tablename__ = "saved_graph_views"
    __table_args__ = (UniqueConstraint("user_id", "name", name="uq_graph_views_user_name"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    filters: Mapped[dict] = mapped_column(JSON, default=dict)
    layout: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)



class MappingStatus(StrEnum):
    SUGGESTED = "suggested"
    ACCEPTED = "accepted"
    REJECTED = "rejected"


class AttackVersion(Base):
    """One import of an official ATT&CK STIX bundle. Rows are never edited, so the history of
    which release was loaded, by whom, from which file (sha256) and what changed is preserved."""

    __tablename__ = "attack_versions"
    __table_args__ = (UniqueConstraint("domain", "sha256", name="uq_attack_versions_domain_sha"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(String(64), index=True)  # e.g. enterprise-attack
    version: Mapped[str] = mapped_column(String(32))  # the bundle's x_mitre_version, e.g. "20.1"
    spec_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    bundle_modified: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    sha256: Mapped[str] = mapped_column(String(64))
    source_name: Mapped[str | None] = mapped_column(String(255), nullable=True)  # file name as uploaded
    imported_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    imported_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    is_current: Mapped[bool] = mapped_column(Boolean, default=False)
    stats: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # added/changed/unchanged/... counts


class AttackTactic(Base):
    __tablename__ = "attack_tactics"
    __table_args__ = (UniqueConstraint("domain", "shortname", name="uq_attack_tactics_domain_short"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(String(64))
    shortname: Mapped[str] = mapped_column(String(64))  # what techniques reference
    attack_id: Mapped[str | None] = mapped_column(String(16), nullable=True)  # TA0001
    name: Mapped[str] = mapped_column(String(128))
    position: Mapped[int] = mapped_column(Integer, default=0)  # matrix column order


class AttackTechnique(Base):
    __tablename__ = "attack_techniques"
    __table_args__ = (
        UniqueConstraint("stix_id", name="uq_attack_techniques_stix"),
        UniqueConstraint("domain", "attack_id", name="uq_attack_techniques_domain_attack"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    stix_id: Mapped[str] = mapped_column(String(80))
    domain: Mapped[str] = mapped_column(String(64), index=True)
    attack_id: Mapped[str] = mapped_column(String(16), index=True)  # T1059 or T1059.001
    name: Mapped[str] = mapped_column(String(255), index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    tactics: Mapped[list] = mapped_column(JSON, default=list)  # tactic shortnames
    platforms: Mapped[list] = mapped_column(JSON, default=list)
    is_subtechnique: Mapped[bool] = mapped_column(Boolean, default=False)
    parent_attack_id: Mapped[str | None] = mapped_column(String(16), nullable=True)
    url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    deprecated: Mapped[bool] = mapped_column(Boolean, default=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    object_version: Mapped[str | None] = mapped_column(String(16), nullable=True)  # x_mitre_version
    modified: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    is_current: Mapped[bool] = mapped_column(Boolean, default=True)  # present in the newest import
    added_in_version_id: Mapped[int | None] = mapped_column(
        ForeignKey("attack_versions.id", ondelete="SET NULL"), nullable=True
    )
    changed_in_version_id: Mapped[int | None] = mapped_column(
        ForeignKey("attack_versions.id", ondelete="SET NULL"), nullable=True
    )


class TechniqueMapping(Base):
    """A suggested link between a document and an ATT&CK technique, awaiting an analyst decision.

    Suggestions are produced deterministically from the document text (a cited technique ID or a
    technique name). Nothing reaches the graph until an analyst accepts it."""

    __tablename__ = "technique_mappings"
    __table_args__ = (
        UniqueConstraint("document_id", "technique_id", name="uq_technique_mappings_doc_technique"),
        CheckConstraint(_in_list("status", MappingStatus), name="ck_technique_mappings_status"),
        CheckConstraint("confidence >= 0.0 AND confidence <= 1.0", name="ck_technique_mappings_conf"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    document_id: Mapped[int] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), index=True)
    technique_id: Mapped[int] = mapped_column(
        ForeignKey("attack_techniques.id", ondelete="CASCADE"), index=True
    )
    status: Mapped[str] = mapped_column(String(16), default=MappingStatus.SUGGESTED.value, index=True)
    confidence: Mapped[float] = mapped_column(Float)
    method: Mapped[str] = mapped_column(String(32))  # attack_id | name | name_ambiguous | attack_id+name
    explanation: Mapped[str] = mapped_column(Text)
    evidence_text: Mapped[str] = mapped_column(Text)
    location: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # {start, end, mentions}
    attack_version_id: Mapped[int | None] = mapped_column(
        ForeignKey("attack_versions.id", ondelete="SET NULL"), nullable=True
    )
    decided_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    technique: Mapped[AttackTechnique] = relationship()


class EnrichmentResult(Base):
    """Cached answer of one enrichment provider about one indicator value.

    This is external data: attributed to the provider, timestamped, and never used to set a verdict."""

    __tablename__ = "enrichment_results"
    __table_args__ = (
        UniqueConstraint("provider", "subtype", "value", name="uq_enrichment_provider_value"),
        CheckConstraint("status IN ('ok', 'not_found')", name="ck_enrichment_status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider: Mapped[str] = mapped_column(String(32), index=True)
    subtype: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(String(2048))
    status: Mapped[str] = mapped_column(String(16))
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    source_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    requested_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)


class AiQuery(Base):
    """One question put to the AI analyst and what came back. Stores evidence IDs, not evidence text, so
    deleting a document also removes what it contributed."""

    __tablename__ = "ai_queries"
    __table_args__ = (
        CheckConstraint("mode IN ('ai', 'extractive', 'refused')", name="ck_ai_queries_mode"),
        Index("ix_ai_queries_user_created", "user_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    user_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    question: Mapped[str] = mapped_column(Text)
    document_id: Mapped[int | None] = mapped_column(
        ForeignKey("documents.id", ondelete="SET NULL"), nullable=True
    )
    mode: Mapped[str] = mapped_column(String(16))  # ai | extractive | refused
    model: Mapped[str | None] = mapped_column(String(64), nullable=True)
    refusal_reason: Mapped[str | None] = mapped_column(String(300), nullable=True)
    answer: Mapped[str] = mapped_column(Text, default="")
    citations: Mapped[list] = mapped_column(JSON, default=list)  # evidence ids cited in the answer
    retrieved: Mapped[list] = mapped_column(JSON, default=list)  # evidence ids shown to the model
    dropped: Mapped[list] = mapped_column(JSON, default=list)  # sentences the validator removed, with reasons
    prompt_version: Mapped[str] = mapped_column(String(8), default="1")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Report(Base):
    """An analyst-assembled report over a chosen set of documents.

    A draft is rebuilt from the database on every read, so it always reflects current evidence.
    Finalizing freezes the four sections into `snapshot` so the published text cannot drift.
    `conclusions` is the only analyst-authored content; each one must cite evidence ids."""

    __tablename__ = "reports"
    __table_args__ = (CheckConstraint("status IN ('draft', 'final')", name="ck_reports_status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(300))
    status: Mapped[str] = mapped_column(String(8), default="draft", index=True)
    document_ids: Mapped[list] = mapped_column(JSON, default=list)
    conclusions: Mapped[list] = mapped_column(JSON, default=list)
    snapshot: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # set on finalize
    created_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    finalized_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    finalized_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
