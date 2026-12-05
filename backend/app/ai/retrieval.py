"""Deterministic retrieval of evidence for a question. Only this application's database is read."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import Document, Edge, Evidence, Node
from app.extraction.extractor import extract
from app.graph.builder import RELATION_INFO
from app.ingestion.pipeline import node_identity

MAX_ITEMS = 16
MAX_TEXT = 400
PER_NODE = 6
EDGES_PER_NODE = 5
EDGE_EVIDENCE = 2
KEYWORD_CANDIDATES = 300
MAX_TOKENS = 8
TECHNIQUE_RE = re.compile(r"(?<![A-Za-z0-9.])T\d{4}(?:\.\d{3})?(?![A-Za-z0-9])")
TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._-]{2,}")
STOPWORDS = frozenset(
    """the and for are was were what which who whom whose when where why how this that these those with from
    into about have has had does did not any all can could would should will shall there their them they its
    our you your yours been being than then also very more most some such only over under between after before
    report reports document documents indicator indicators tell show list give find explain summarize summary
    please know seen mentioned mention say says said""".split()
)


@dataclass
class ContextItem:
    ref: str  # "E12": what the model and the answer cite
    evidence_id: int
    kind: str  # indicator | relationship | technique
    subject: str
    text: str
    node_id: int | None
    edge_id: int | None
    document_id: int | None
    document_title: str | None
    simulated: bool
    confidence: float
    verdict: str | None = None  # the analyst verdict of the node, when the item belongs to a node
    note: str | None = None  # app-generated explanation (relationships)
    score: float = 0.0


@dataclass
class Retrieval:
    items: list[ContextItem] = field(default_factory=list)
    matched: list[str] = field(default_factory=list)  # indicators and techniques recognised in the question
    keywords: list[str] = field(default_factory=list)


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def keywords(question: str) -> list[str]:
    seen: list[str] = []
    for tok in TOKEN_RE.findall(question.lower()):
        tok = tok.strip("._-")
        if len(tok) >= 3 and tok not in STOPWORDS and tok not in seen:
            seen.append(tok)
    return seen[:MAX_TOKENS]


def _node_subject(n: Node) -> str:
    if n.type == "technique":
        return f"{n.canonical_value} {n.display_name or ''}".strip()
    return f"{n.subtype or n.type} {n.canonical_value}"


def describe(db: Session, ev: Evidence) -> tuple[str, str, Node | None, str | None]:
    """(kind, subject, node, note) for an evidence row, whether it supports a node or a relationship."""
    if ev.node_id is not None:
        node = db.get(Node, ev.node_id)
        return ("technique" if node.type == "technique" else "indicator"), _node_subject(node), node, None
    edge = db.get(Edge, ev.edge_id)
    a, b = db.get(Node, edge.src_node_id), db.get(Node, edge.dst_node_id)
    label = RELATION_INFO.get(edge.relation_type, {}).get("label", edge.relation_type)
    return "relationship", f"{_node_subject(a)} — {label} — {_node_subject(b)}", None, edge.explanation


def _item(db: Session, ev: Evidence, score: float = 0.0) -> ContextItem:
    kind, subject, node, note = describe(db, ev)
    doc = db.get(Document, ev.document_id) if ev.document_id is not None else None
    return ContextItem(
        ref=f"E{ev.id}",
        evidence_id=ev.id,
        kind=kind,
        subject=subject,
        text=ev.evidence_text[:MAX_TEXT],
        node_id=ev.node_id,
        edge_id=ev.edge_id,
        document_id=ev.document_id,
        document_title=doc.title if doc else None,
        simulated=bool((doc and doc.simulated) or (node and node.simulated)),
        confidence=ev.confidence,
        verdict=node.verdict if node else None,
        note=note,
        score=score,
    )


def items_for_ids(db: Session, ids: list[int]) -> list[ContextItem]:
    """Rebuild context items for stored evidence ids; ids whose evidence was deleted are skipped."""
    out = []
    for eid in ids:
        ev = db.get(Evidence, eid)
        if ev is not None:
            out.append(_item(db, ev))
    return out


def retrieve_document(db: Session, document_id: int) -> Retrieval:
    """Everything stored for one document, best first (used for summaries)."""
    rows = db.scalars(
        select(Evidence)
        .where(Evidence.document_id == document_id)
        .order_by(Evidence.confidence.desc(), Evidence.id)
        .limit(MAX_ITEMS)
    )
    return Retrieval(items=[_item(db, ev, ev.confidence) for ev in rows])


def retrieve(db: Session, question: str, document_id: int | None = None) -> Retrieval:
    result = Retrieval()
    chosen: dict[int, ContextItem] = {}

    def doc_filter():  # noqa: ANN202
        return Evidence.document_id == document_id if document_id is not None else True

    def add(
        ev: Evidence,
        kind: str,
        subject: str,
        node: Node | None,
        doc: Document | None,
        score: float,
        note: str | None = None,
    ) -> None:
        if ev.id in chosen:
            chosen[ev.id].score = max(chosen[ev.id].score, score)
            return
        chosen[ev.id] = ContextItem(
            ref=f"E{ev.id}",
            evidence_id=ev.id,
            kind=kind,
            subject=subject,
            text=ev.evidence_text[:MAX_TEXT],
            node_id=ev.node_id,
            edge_id=ev.edge_id,
            document_id=ev.document_id,
            document_title=doc.title if doc else None,
            simulated=bool((doc and doc.simulated) or (node and node.simulated)),
            confidence=ev.confidence,
            verdict=node.verdict if node else None,
            note=note,
            score=score,
        )

    def doc_of(ev: Evidence) -> Document | None:
        return db.get(Document, ev.document_id) if ev.document_id is not None else None

    # 1. indicators and technique IDs written in the question -> their nodes
    wanted: dict[tuple[str, str, str], None] = {}
    for itype, value in extract(question).unique():
        ntype, subtype = node_identity(itype)
        wanted[(ntype, subtype, value)] = None
    for m in TECHNIQUE_RE.finditer(question):
        wanted[("technique", "attack", m.group())] = None
    nodes: list[Node] = []
    for ntype, subtype, value in wanted:
        node = db.scalar(
            select(Node).where(Node.type == ntype, Node.subtype == subtype, Node.canonical_value == value)
        )
        if node is not None:
            nodes.append(node)
            result.matched.append(_node_subject(node))
    for node in nodes:
        for ev in db.scalars(
            select(Evidence)
            .where(Evidence.node_id == node.id, doc_filter())
            .order_by(Evidence.confidence.desc(), Evidence.id)
            .limit(PER_NODE)
        ):
            kind = "technique" if node.type == "technique" else "indicator"
            add(ev, kind, _node_subject(node), node, doc_of(ev), 100.0)
        edges = db.scalars(
            select(Edge)
            .where(or_(Edge.src_node_id == node.id, Edge.dst_node_id == node.id))
            .order_by(Edge.confidence.desc(), Edge.id)
            .limit(EDGES_PER_NODE)
        ).all()
        for edge in edges:
            a, b = db.get(Node, edge.src_node_id), db.get(Node, edge.dst_node_id)
            label = RELATION_INFO.get(edge.relation_type, {}).get("label", edge.relation_type)
            subject = f"{_node_subject(a)} — {label} — {_node_subject(b)}"
            for ev in db.scalars(
                select(Evidence)
                .where(Evidence.edge_id == edge.id, doc_filter())
                .order_by(Evidence.confidence.desc(), Evidence.id)
                .limit(EDGE_EVIDENCE)
            ):
                add(
                    ev,
                    "relationship",
                    subject,
                    None,
                    doc_of(ev),
                    60.0 + edge.confidence,
                    note=edge.explanation,
                )

    # 2. keywords against the stored evidence text
    result.keywords = keywords(question)
    if result.keywords:
        likes = [Evidence.evidence_text.ilike(f"%{_escape_like(k)}%", escape="\\") for k in result.keywords]
        rows = db.scalars(
            select(Evidence)
            .where(or_(*likes), doc_filter())
            .order_by(Evidence.confidence.desc(), Evidence.id)
            .limit(KEYWORD_CANDIDATES)
        ).all()
        for ev in rows:
            low = ev.evidence_text.lower()
            hits = sum(1 for k in result.keywords if k in low)
            kind, subject, node, note = describe(db, ev)
            add(ev, kind, subject, node, doc_of(ev), hits + ev.confidence / 10, note=note)

    ranked = sorted(chosen.values(), key=lambda i: (-i.score, i.evidence_id))
    result.items = ranked[:MAX_ITEMS]
    return result
