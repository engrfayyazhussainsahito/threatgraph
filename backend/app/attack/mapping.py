"""Technique mapping workflow: suggest from a document, then an analyst accepts or rejects.

Only an accepted mapping reaches the graph (a `technique` node with evidence quoting the document).
Decisions are never overwritten by a later suggestion run."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.attack import MAPPER_ID
from app.attack.suggest import SuggestResult, TechniqueRef, suggest
from app.db.base import utcnow
from app.db.models import (
    AttackTechnique,
    AttackVersion,
    Document,
    Evidence,
    MappingStatus,
    Node,
    TechniqueMapping,
    User,
)

NODE_TYPE = "technique"


def has_attack_data(db: Session) -> bool:
    return db.scalar(select(func.count(AttackVersion.id)).where(AttackVersion.is_current.is_(True))) > 0


def _refs(db: Session) -> list[TechniqueRef]:
    rows = db.execute(
        select(
            AttackTechnique.id,
            AttackTechnique.attack_id,
            AttackTechnique.name,
            AttackTechnique.deprecated,
            AttackTechnique.revoked,
        ).where(AttackTechnique.is_current.is_(True))
    ).all()
    return [TechniqueRef(r.id, r.attack_id, r.name, not (r.deprecated or r.revoked)) for r in rows]


@dataclass
class SuggestSummary:
    created: int
    refreshed: int
    kept_decisions: int
    ignored: list[dict]
    truncated: bool
    attack_version: str | None


def suggest_for_document(db: Session, doc: Document) -> SuggestSummary:
    version = db.scalar(
        select(AttackVersion).where(AttackVersion.is_current.is_(True)).order_by(AttackVersion.id.desc())
    )
    refs = _refs(db)
    result: SuggestResult = suggest(doc.text or "", refs) if refs else SuggestResult()
    existing = {
        m.technique_id: m
        for m in db.scalars(select(TechniqueMapping).where(TechniqueMapping.document_id == doc.id))
    }
    created = refreshed = kept = 0
    for s in result.suggestions:
        row = existing.get(s.technique_key)
        fields = dict(
            confidence=s.confidence,
            method=s.method,
            explanation=s.explanation,
            evidence_text=s.evidence_text,
            location={"start": s.start, "end": s.end, "mentions": s.mentions},
            attack_version_id=version.id if version else None,
        )
        if row is None:
            db.add(TechniqueMapping(document_id=doc.id, technique_id=s.technique_key, **fields))
            created += 1
        elif row.status == MappingStatus.SUGGESTED.value:
            for k, v in fields.items():
                setattr(row, k, v)
            refreshed += 1
        else:
            kept += 1  # an analyst already decided; never overwrite
    db.commit()
    return SuggestSummary(
        created, refreshed, kept, result.ignored, result.truncated, version.version if version else None
    )


# ------------------------------------------------------------------ decisions
def _remove_graph_presence(db: Session, mapping: TechniqueMapping) -> None:
    """Delete the evidence this mapping contributed and the technique node if nothing else supports it."""
    technique = db.get(AttackTechnique, mapping.technique_id)
    node = db.scalar(select(Node).where(Node.type == NODE_TYPE, Node.canonical_value == technique.attack_id))
    if node is None:
        return
    for ev in db.scalars(
        select(Evidence).where(Evidence.node_id == node.id, Evidence.document_id == mapping.document_id)
    ):
        if (ev.location or {}).get("mapping_id") == mapping.id:
            db.delete(ev)
    db.flush()
    left = db.scalar(select(func.count(Evidence.id)).where(Evidence.node_id == node.id))
    if not left:
        db.delete(node)


def accept(db: Session, mapping: TechniqueMapping, user: User, note: str | None) -> None:
    technique = db.get(AttackTechnique, mapping.technique_id)
    doc = db.get(Document, mapping.document_id)
    seen_at = doc.published_at or doc.collected_at or utcnow()
    node = db.scalar(select(Node).where(Node.type == NODE_TYPE, Node.canonical_value == technique.attack_id))
    if node is None:
        node = Node(
            type=NODE_TYPE,
            subtype="attack",
            canonical_value=technique.attack_id,
            display_name=technique.name,
            attributes={"tags": [], "domain": technique.domain, "tactics": technique.tactics},
            simulated=doc.simulated,
            first_seen=seen_at,
            last_seen=seen_at,
        )
        db.add(node)
        db.flush()
    else:
        node.first_seen = min(node.first_seen or seen_at, seen_at)
        node.last_seen = max(node.last_seen or seen_at, seen_at)
        node.simulated = node.simulated and doc.simulated  # real evidence makes it non-simulated
    already = any(
        (e.location or {}).get("mapping_id") == mapping.id
        for e in db.scalars(select(Evidence).where(Evidence.node_id == node.id))
    )
    if not already:
        db.add(
            Evidence(
                node_id=node.id,
                document_id=mapping.document_id,
                location={**(mapping.location or {}), "mapping_id": mapping.id},
                evidence_text=mapping.evidence_text,
                confidence=mapping.confidence,
                extracted_by=MAPPER_ID,
            )
        )
    mapping.status = MappingStatus.ACCEPTED.value
    mapping.decided_by_email, mapping.decided_at, mapping.note = user.email, utcnow(), note
    db.commit()


def reject(db: Session, mapping: TechniqueMapping, user: User, note: str | None) -> None:
    _remove_graph_presence(db, mapping)  # rejecting a previously accepted mapping withdraws it
    mapping.status = MappingStatus.REJECTED.value
    mapping.decided_by_email, mapping.decided_at, mapping.note = user.email, utcnow(), note
    db.commit()


def reopen(db: Session, mapping: TechniqueMapping) -> None:
    _remove_graph_presence(db, mapping)
    mapping.status = MappingStatus.SUGGESTED.value
    mapping.decided_by_email = mapping.decided_at = mapping.note = None
    db.commit()
