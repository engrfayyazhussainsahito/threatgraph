"""Apply a link plan to the database: edges, their evidence, confidence, explanation, timestamps.

Edge confidence is recomputed from the edge's evidence rows every time they change (new document,
deleted document), so it can never drift from the evidence behind it.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Document, Edge, Evidence, Node
from app.graph import GRAPH_VERSION
from app.graph.planner import CO_OCCURS, MAX_GAP, Plan, plan_links

EXTRACTOR_ID = f"graph:v{GRAPH_VERSION}"
MULTI_DOCUMENT_BONUS = 0.15  # same relationship seen in 2+ independent documents
CONFIDENCE_CAP = {"url_host": 0.99, "email_domain": 0.99, CO_OCCURS: 0.60}

# Shown to users with every relationship so the meaning and the limits are never implicit.
RELATION_INFO = {
    "url_host": {
        "label": "URL contains host",
        "kind": "structural",
        "rule": "Read directly from the URL text. Confidence is the lower of the two scores.",
    },
    "email_domain": {
        "label": "E-mail uses domain",
        "kind": "structural",
        "rule": "Read directly from the e-mail address. Confidence is the lower of the two scores.",
    },
    CO_OCCURS: {
        "label": "Appear together",
        "kind": "correlation",
        "rule": (
            f"Two indicators within {MAX_GAP} characters of each other in the same paragraph. Each passage "
            "scores 0.40 (same line) or 0.25 (same paragraph) times the lower extraction confidence; "
            f"the edge takes its best passage, +{MULTI_DOCUMENT_BONUS:.2f} if seen in 2+ documents, "
            "never above 0.60. "
            "This is a correlation signal only."
        ),
    },
}


def _short(value: str, limit: int = 90) -> str:
    return value if len(value) <= limit else value[: limit - 1] + "…"


def explain(relation: str, src: str, dst: str, documents: int, passages: int) -> str:
    seen = f"{documents} document{'s' * (documents != 1)}, {passages} passage{'s' * (passages != 1)}"
    s, d = _short(src), _short(dst)
    if relation == "url_host":
        return (
            f"The URL {s} contains the host {d} ({seen}). This describes how the URL is written; "
            "it does not say whether either is malicious."
        )
    if relation == "email_domain":
        return (
            f"The e-mail address {s} uses the domain {d} ({seen}). This describes how the address is "
            "written; it does not say whether either is malicious."
        )
    return (
        f"{s} and {d} appeared close together in the text ({seen}). Appearing together is a correlation "
        "signal only: it does not show that they are related, that they belong to the same infrastructure, "
        "or that the same actor is behind them."
    )


def refresh_edge(db: Session, edge: Edge) -> bool:
    """Recompute confidence, explanation and timestamps from the edge's evidence; False if none left."""
    rows = db.execute(
        select(Evidence.confidence, Evidence.document_id, Document.published_at, Document.collected_at)
        .join(Document, Document.id == Evidence.document_id, isouter=True)
        .where(Evidence.edge_id == edge.id)
    ).all()
    if not rows:
        return False
    docs = {r.document_id for r in rows if r.document_id is not None}
    best = max(r.confidence for r in rows)
    bonus = MULTI_DOCUMENT_BONUS if edge.relation_type == CO_OCCURS and len(docs) >= 2 else 0.0
    edge.confidence = round(min(best + bonus, CONFIDENCE_CAP.get(edge.relation_type, 0.6)), 3)
    dates = [d for r in rows if (d := r.published_at or r.collected_at) is not None]
    edge.first_seen, edge.last_seen = (min(dates), max(dates)) if dates else (None, None)
    src, dst = db.get(Node, edge.src_node_id), db.get(Node, edge.dst_node_id)
    edge.explanation = explain(
        edge.relation_type, src.canonical_value, dst.canonical_value, len(docs), len(rows)
    )
    return True


def reconcile_edges(db: Session, edge_ids: set[int]) -> tuple[int, int]:
    """After evidence was removed: refresh surviving edges, delete edges left without evidence."""
    deleted = updated = 0
    for edge in db.scalars(select(Edge).where(Edge.id.in_(edge_ids))) if edge_ids else []:
        if refresh_edge(db, edge):
            updated += 1
        else:
            db.delete(edge)
            deleted += 1
    db.flush()
    return deleted, updated


def build_edges(
    db: Session,
    doc: Document,
    text: str,
    indicators,  # noqa: ANN001 - Sequence[Indicator]
    nodes: dict[tuple[str, str], Node],
    *,
    radius: int,
    page_of=None,  # noqa: ANN001 - callable(offset) -> page number or None
) -> tuple[Plan, int, int]:
    """Create or extend edges for one document. Returns (plan, edges_created, evidence_rows_added)."""
    plan = plan_links(text, indicators)
    cache: dict[tuple[int, int, str], Edge] = {}
    created = added = 0
    touched: list[Edge] = []

    for link in plan.links:
        src, dst = nodes.get(link.src), nodes.get(link.dst)
        if src is None or dst is None or src.id == dst.id:
            continue
        key = (src.id, dst.id, link.relation)
        edge = cache.get(key)
        if edge is None:
            edge = db.scalar(
                select(Edge).where(
                    Edge.src_node_id == src.id,
                    Edge.dst_node_id == dst.id,
                    Edge.relation_type == link.relation,
                )
            )
            if edge is None:
                edge = Edge(
                    src_node_id=src.id, dst_node_id=dst.id, relation_type=link.relation, confidence=0.0
                )
                db.add(edge)
                db.flush()
                created += 1
            cache[key] = edge
            touched.append(edge)
        lo, hi = min(link.src_span.start, link.dst_span.start), max(link.src_span.end, link.dst_span.end)
        location: dict = {
            "src": {"start": link.src_span.start, "end": link.src_span.end, "raw": link.src_span.raw},
            "dst": {"start": link.dst_span.start, "end": link.dst_span.end, "raw": link.dst_span.raw},
        }
        if link.relation == CO_OCCURS:
            location["same_line"] = link.same_line
        if page_of:
            page = page_of(lo)
            if page is not None:
                location["page"] = page
        snippet = text[max(0, lo - radius) : min(len(text), hi + radius)].replace("\f", "\n")[:1000]
        db.add(
            Evidence(
                edge_id=edge.id,
                document_id=doc.id,
                location=location,
                evidence_text=snippet,
                confidence=link.confidence,
                extracted_by=EXTRACTOR_ID,
            )
        )
        added += 1
    db.flush()
    for edge in touched:
        refresh_edge(db, edge)
    db.flush()
    return plan, created, added
