"""Build a report's four sections from the database.

The sections are separated by provenance, and nothing moves between them:

* observed facts     - text the documents contain (quoted, with offsets), plus deterministic extractor
                       classifications and clearly-labelled heuristic correlation signals
* external data      - cached answers from enrichment providers, with provider and timestamps
* AI assessments     - stored AI analyst answers that passed the citation validator (mode 'ai' only)
* analyst conclusions- what a named analyst decided: verdicts, accepted ATT&CK mappings, free conclusions

Nothing here calls a model or an external service, and nothing here writes to the graph.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.analytics import rules, service
from app.db.models import (
    AiQuery,
    AttackTechnique,
    AttackVersion,
    Document,
    Edge,
    EnrichmentResult,
    Evidence,
    MappingStatus,
    Node,
    Report,
    TechniqueMapping,
)

MAX_DOCUMENTS = 50
MAX_INDICATORS = 500
MAX_RELATIONSHIPS = 500
EVIDENCE_PER_ITEM = 5
QUOTE_CHARS = 400
MAX_AI = 50
MAX_SIGNALS = 50
OBSERVABLE_TYPES = ("ioc", "vulnerability")

DESCRIPTIONS = {
    "observed_facts": (
        "What the selected documents say. Every item quotes the document text with its position. "
        "Classifications here come from deterministic extractor rules, not from an analyst or a model. "
        "Correlation signals are heuristic: shared infrastructure is a lead, not proof of a common operator."
    ),
    "external_data": (
        "Answers from optional enrichment providers, cached and timestamped. This is third-party data. "
        "It was not used to set any verdict and can be out of date."
    ),
    "ai_assessments": (
        "Answers from the AI analyst that passed the citation validator. A model wrote them from the stored "
        "evidence. They are leads for review, not findings, until an analyst cites them in a conclusion."
    ),
    "analyst_conclusions": (
        "Decisions made by named analysts. Each verdict and conclusion cites the evidence it rests on."
    ),
}


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.isoformat()


def _quote(ev: Evidence) -> dict:
    return {
        "id": ev.id,
        "document_id": ev.document_id,
        "location": ev.location,
        "text": ev.evidence_text[:QUOTE_CHARS],
        "confidence": ev.confidence,
        "extracted_by": ev.extracted_by,
    }


def _documents(db: Session, ids: list[int]) -> tuple[list[dict], list[int]]:
    rows = {d.id: d for d in db.scalars(select(Document).where(Document.id.in_(ids)))} if ids else {}
    docs = []
    for i in ids:
        d = rows.get(i)
        if d is None:
            continue
        docs.append(
            {
                "id": d.id,
                "title": d.title,
                "source_type": d.source_type,
                "source_ref": d.source_ref,
                "sha256": d.sha256,
                "status": d.status,
                "simulated": d.simulated,
                "published_at": _iso(d.published_at),
                "collected_at": _iso(d.collected_at),
            }
        )
    return docs, [i for i in ids if i not in rows]


def _node_evidence(db: Session, node_ids: list[int], doc_ids: list[int]) -> dict[int, list[Evidence]]:
    out: dict[int, list[Evidence]] = {n: [] for n in node_ids}
    if not node_ids:
        return out
    for ev in db.scalars(
        select(Evidence)
        .where(Evidence.node_id.in_(node_ids), Evidence.document_id.in_(doc_ids))
        .order_by(Evidence.id)
    ):
        out[ev.node_id].append(ev)
    return out


def _is_analyst(set_by: str | None) -> bool:
    """Analyst verdicts are stamped with an email address; extractor classifications are not."""
    return bool(set_by) and "@" in set_by


def build_sections(db: Session, report: Report) -> dict:
    doc_ids = [int(i) for i in report.document_ids]
    documents, missing = _documents(db, doc_ids)
    live_ids = [d["id"] for d in documents]

    # ---- indicators in scope -------------------------------------------------------------
    node_ids_all = (
        list(
            db.scalars(
                select(Evidence.node_id)
                .where(Evidence.document_id.in_(live_ids), Evidence.node_id.is_not(None))
                .distinct()
            )
        )
        if live_ids
        else []
    )
    nodes = (
        list(
            db.scalars(
                select(Node)
                .where(Node.id.in_(node_ids_all), Node.type.in_(OBSERVABLE_TYPES))
                .order_by(Node.id)
                .limit(MAX_INDICATORS)
            )
        )
        if node_ids_all
        else []
    )
    indicators_total = (
        db.scalar(
            select(func.count(Node.id)).where(Node.id.in_(node_ids_all), Node.type.in_(OBSERVABLE_TYPES))
        )
        if node_ids_all
        else 0
    ) or 0
    ev_by_node = _node_evidence(db, [n.id for n in nodes], live_ids)

    indicators = []
    for n in nodes:
        evs = ev_by_node[n.id]
        system_class = n.verdict if n.verdict != "unknown" and not _is_analyst(n.verdict_set_by) else None
        indicators.append(
            {
                "id": n.id,
                "subtype": n.subtype,
                "value": n.canonical_value,
                "simulated": n.simulated,
                "system_classification": system_class,
                "classified_by": n.verdict_set_by if system_class else None,
                "evidence_total": len(evs),
                "evidence": [_quote(e) for e in evs[:EVIDENCE_PER_ITEM]],
            }
        )

    # ---- relationships -------------------------------------------------------------------
    edge_ids = (
        list(
            db.scalars(
                select(Evidence.edge_id)
                .where(Evidence.document_id.in_(live_ids), Evidence.edge_id.is_not(None))
                .distinct()
            )
        )
        if live_ids
        else []
    )
    edges = (
        list(db.scalars(select(Edge).where(Edge.id.in_(edge_ids)).order_by(Edge.id).limit(MAX_RELATIONSHIPS)))
        if edge_ids
        else []
    )
    endpoint_ids = {e.src_node_id for e in edges} | {e.dst_node_id for e in edges}
    endpoints = (
        {n.id: n for n in db.scalars(select(Node).where(Node.id.in_(endpoint_ids)))} if endpoint_ids else {}
    )
    edge_ev: dict[int, list[Evidence]] = {e.id: [] for e in edges}
    if edges:
        for ev in db.scalars(
            select(Evidence)
            .where(Evidence.edge_id.in_(list(edge_ev)), Evidence.document_id.in_(live_ids))
            .order_by(Evidence.id)
        ):
            edge_ev[ev.edge_id].append(ev)

    def _end(n: Node | None) -> dict:
        return {"id": n.id, "type": n.type, "value": n.canonical_value} if n else {"id": None}

    relationships = [
        {
            "id": e.id,
            "relation_type": e.relation_type,
            "explanation": e.explanation,
            "confidence": e.confidence,
            "src": _end(endpoints.get(e.src_node_id)),
            "dst": _end(endpoints.get(e.dst_node_id)),
            "evidence_total": len(edge_ev[e.id]),
            "evidence": [_quote(x) for x in edge_ev[e.id][:EVIDENCE_PER_ITEM]],
        }
        for e in edges
    ]

    # ---- heuristic correlation signals (observed facts, labelled as heuristics) ----------
    signals = []
    if live_ids:
        scope = set(live_ids)
        result = rules.run(service.build_snapshot(db))
        for f in result.findings:
            if scope & set(f.document_ids):
                signals.append(
                    {
                        "id": f.id,
                        "rule_id": f.rule_id,
                        "rule_version": f.rule_version,
                        "rule_name": f.rule_name,
                        "score": f.score,
                        "cap": f.cap,
                        "explanation": f.explanation,
                        "does_not_show": f.does_not_show,
                        "subjects": [{"id": s.id, "type": s.type, "value": s.value} for s in f.subjects],
                        "factors": [asdict(x) for x in f.factors],
                        "evidence_ids": f.evidence_ids[:20],
                        "documents_outside_scope": sorted(set(f.document_ids) - scope),
                    }
                )
        signals = signals[:MAX_SIGNALS]

    observed = {
        "description": DESCRIPTIONS["observed_facts"],
        "indicators": indicators,
        "indicators_total": indicators_total,
        "relationships": relationships,
        "relationships_total": len(edge_ids),
        "correlation_signals": signals,
        "correlation_note": (
            "Heuristic, derived at build time by versioned rules. A signal says two things appear together; "
            "it does not say who operates them."
        ),
    }

    # ---- external data -------------------------------------------------------------------
    pairs = {(n.subtype, n.canonical_value) for n in nodes}
    external: list[dict] = []
    if pairs:
        values = {v for _, v in pairs}
        for r in db.scalars(
            select(EnrichmentResult).where(EnrichmentResult.value.in_(values)).order_by(EnrichmentResult.id)
        ):
            if (r.subtype, r.value) in pairs:
                external.append(
                    {
                        "provider": r.provider,
                        "subtype": r.subtype,
                        "value": r.value,
                        "status": r.status,
                        "data": r.data,
                        "source_url": r.source_url,
                        "fetched_at": _iso(r.fetched_at),
                        "expires_at": _iso(r.expires_at),
                        "requested_by": r.requested_by_email,
                    }
                )

    # ---- AI assessments (validated 'ai' answers only) --------------------------------------
    ai_items: list[dict] = []
    if live_ids:
        candidates = list(
            db.scalars(select(AiQuery).where(AiQuery.mode == "ai").order_by(AiQuery.id.desc()).limit(500))
        )
        cited = {int(c) for q in candidates for c in (q.citations or [])}
        cite_doc: dict[int, int | None] = {}
        if cited:
            cite_doc = {
                i: d
                for i, d in db.execute(
                    select(Evidence.id, Evidence.document_id).where(Evidence.id.in_(cited))
                )
            }
        scope = set(live_ids)
        for q in reversed(candidates):
            in_scope = q.document_id in scope or any(
                cite_doc.get(int(c)) in scope for c in (q.citations or [])
            )
            if in_scope:
                ai_items.append(
                    {
                        "query_id": q.id,
                        "question": q.question,
                        "answer": q.answer,
                        "model": q.model,
                        "citations": list(q.citations or []),
                        "asked_by": q.user_email,
                        "created_at": _iso(q.created_at),
                        "prompt_version": q.prompt_version,
                    }
                )
        ai_items = ai_items[-MAX_AI:]

    # ---- analyst conclusions -------------------------------------------------------------
    verdicts = [
        {
            "node_id": n.id,
            "subtype": n.subtype,
            "value": n.canonical_value,
            "verdict": n.verdict,
            "reason": n.verdict_reason,
            "evidence_ids": list(n.verdict_evidence_ids or []),
            "set_by": n.verdict_set_by,
            "set_at": _iso(n.verdict_set_at),
        }
        for n in nodes
        if n.verdict != "unknown" and _is_analyst(n.verdict_set_by)
    ]
    techniques: list[dict] = []
    if live_ids:
        rows = db.execute(
            select(TechniqueMapping, AttackTechnique, AttackVersion)
            .join(AttackTechnique, AttackTechnique.id == TechniqueMapping.technique_id)
            .outerjoin(AttackVersion, AttackVersion.id == TechniqueMapping.attack_version_id)
            .where(
                TechniqueMapping.document_id.in_(live_ids),
                TechniqueMapping.status == MappingStatus.ACCEPTED.value,
            )
            .order_by(TechniqueMapping.id)
        ).all()
        for m, t, v in rows:
            techniques.append(
                {
                    "mapping_id": m.id,
                    "document_id": m.document_id,
                    "attack_id": t.attack_id,
                    "name": t.name,
                    "method": m.method,
                    "confidence": m.confidence,
                    "quote": m.evidence_text[:QUOTE_CHARS],
                    "attack_version": f"{v.domain} {v.version}" if v else None,
                    "decided_by": m.decided_by_email,
                    "decided_at": _iso(m.decided_at),
                }
            )
    analyst = {
        "description": DESCRIPTIONS["analyst_conclusions"],
        "verdicts": verdicts,
        "accepted_techniques": techniques,
        "conclusions": list(report.conclusions or []),
    }

    return {
        "generated_at": _iso(datetime.now(UTC)),
        "scope": {"documents": documents, "missing_document_ids": missing},
        "observed_facts": observed,
        "external_data": {"description": DESCRIPTIONS["external_data"], "results": external},
        "ai_assessments": {"description": DESCRIPTIONS["ai_assessments"], "items": ai_items},
        "analyst_conclusions": analyst,
    }
