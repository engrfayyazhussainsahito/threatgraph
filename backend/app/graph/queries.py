"""Read-side graph queries. Everything returned is computed from stored rows; nothing is inferred.

Limits are enforced here (not only in the API) so no caller can ask for an unbounded expansion.
"""

from __future__ import annotations

import csv
import io
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field

from sqlalchemy import func, select, union_all
from sqlalchemy.orm import Session

from app.db.models import Document, Edge, Evidence, Node
from app.graph.builder import RELATION_INFO

MAX_DEPTH = 2
MAX_NODES = 300
CHUNK = 400
NON_PUBLIC_TAG = "non-routable"
PIVOT_SUBTYPES = ("ipv4", "ipv6", "domain")
EXPORT_MAX_NODES = 5000
EXPORT_MAX_EDGES = 20000
EXPORT_EVIDENCE_PER_EDGE = 10


@dataclass
class Filters:
    relation_types: list[str] = field(default_factory=list)
    min_confidence: float = 0.0
    subtypes: list[str] = field(default_factory=list)
    verdicts: list[str] = field(default_factory=list)
    simulated: bool | None = None


# ------------------------------------------------------------------ shaping
def node_dicts(db: Session, nodes: Iterable[Node]) -> list[dict]:
    nodes = list(nodes)
    ids = [n.id for n in nodes]
    degree: dict[int, int] = {}
    evidence: dict[int, int] = {}
    for i in range(0, len(ids), CHUNK):
        part = ids[i : i + CHUNK]
        ends = union_all(
            select(Edge.src_node_id.label("nid"), Edge.id.label("eid")).where(Edge.src_node_id.in_(part)),
            select(Edge.dst_node_id.label("nid"), Edge.id.label("eid")).where(Edge.dst_node_id.in_(part)),
        ).subquery()
        degree.update(dict(db.execute(select(ends.c.nid, func.count(ends.c.eid)).group_by(ends.c.nid)).all()))
        evidence.update(
            dict(
                db.execute(
                    select(Evidence.node_id, func.count(Evidence.id))
                    .where(Evidence.node_id.in_(part))
                    .group_by(Evidence.node_id)
                ).all()
            )
        )
    return [
        {
            "id": n.id,
            "type": n.type,
            "subtype": n.subtype,
            "value": n.canonical_value,
            "verdict": n.verdict,
            "tags": list((n.attributes or {}).get("tags", [])),
            "simulated": n.simulated,
            "first_seen": n.first_seen,
            "last_seen": n.last_seen,
            "degree": int(degree.get(n.id, 0)),
            "evidence_count": int(evidence.get(n.id, 0)),
        }
        for n in nodes
    ]


def edge_dicts(db: Session, edges: Iterable[Edge]) -> list[dict]:
    edges = list(edges)
    ids = [e.id for e in edges]
    counts: dict[int, tuple[int, int]] = {}
    for i in range(0, len(ids), CHUNK):
        part = ids[i : i + CHUNK]
        for eid, n, docs in db.execute(
            select(Evidence.edge_id, func.count(Evidence.id), func.count(func.distinct(Evidence.document_id)))
            .where(Evidence.edge_id.in_(part))
            .group_by(Evidence.edge_id)
        ):
            counts[eid] = (n, docs)
    node_ids = {e.src_node_id for e in edges} | {e.dst_node_id for e in edges}
    sim: dict[int, bool] = {}
    node_list = list(node_ids)
    for i in range(0, len(node_list), CHUNK):
        part = node_list[i : i + CHUNK]
        sim.update(dict(db.execute(select(Node.id, Node.simulated).where(Node.id.in_(part))).all()))
    out = []
    for e in edges:
        info = RELATION_INFO.get(e.relation_type, {})
        n, docs = counts.get(e.id, (0, 0))
        out.append(
            {
                "id": e.id,
                "source": e.src_node_id,
                "target": e.dst_node_id,
                "relation_type": e.relation_type,
                "relation_label": info.get("label", e.relation_type),
                "kind": info.get("kind", "other"),
                "confidence": e.confidence,
                "explanation": e.explanation or "",
                "first_seen": e.first_seen,
                "last_seen": e.last_seen,
                "evidence_count": n,
                "document_count": docs,
                "simulated": bool(sim.get(e.src_node_id) and sim.get(e.dst_node_id)),
            }
        )
    return out


def _edge_filter(f: Filters) -> list:
    conds = []
    if f.relation_types:
        conds.append(Edge.relation_type.in_(f.relation_types))
    if f.min_confidence > 0:
        conds.append(Edge.confidence >= f.min_confidence)
    return conds


def _node_filter(f: Filters) -> list:
    conds = []
    if f.subtypes:
        conds.append(Node.subtype.in_(f.subtypes))
    if f.verdicts:
        conds.append(Node.verdict.in_(f.verdicts))
    if f.simulated is not None:
        conds.append(Node.simulated.is_(f.simulated))
    return conds


# ------------------------------------------------------------------ neighbors
@dataclass
class Subgraph:
    nodes: list[Node]
    edges: list[Edge]
    truncated: bool = False
    notes: list[str] = field(default_factory=list)


def induced_edges(db: Session, node_ids: set[int], f: Filters) -> list[Edge]:
    ids = list(node_ids)
    found: dict[int, Edge] = {}
    for i in range(0, len(ids), CHUNK):
        part = ids[i : i + CHUNK]
        for e in db.scalars(select(Edge).where(Edge.src_node_id.in_(part), *_edge_filter(f))):
            if e.dst_node_id in node_ids:
                found[e.id] = e
    return sorted(found.values(), key=lambda e: (-e.confidence, e.id))


def expand(db: Session, center_id: int, depth: int, limit: int, f: Filters) -> Subgraph | None:
    """Breadth-first neighbors of one node, at most `depth` hops (max 2) and `limit` nodes.

    Edge filters decide which relationships are followed; node filters decide which neighbors are kept.
    The centre is always returned. Relationships between returned nodes are included even when they
    do not touch the centre, so shared neighbors are visible.
    """
    center = db.get(Node, center_id)
    if center is None:
        return None
    depth, limit = max(1, min(depth, MAX_DEPTH)), max(1, min(limit, MAX_NODES))
    kept: dict[int, Node] = {center.id: center}
    frontier = {center.id}
    truncated = False
    notes: list[str] = []
    for _ in range(depth):
        if not frontier or truncated:
            break
        ids = list(frontier)
        candidates: dict[int, float] = {}
        fetched = 0
        for i in range(0, len(ids), CHUNK):
            part = ids[i : i + CHUNK]
            rows = db.execute(
                select(Edge.src_node_id, Edge.dst_node_id, Edge.confidence)
                .where((Edge.src_node_id.in_(part)) | (Edge.dst_node_id.in_(part)), *_edge_filter(f))
                .order_by(Edge.confidence.desc(), Edge.id)
                .limit(limit * 5 + 1)
            ).all()
            fetched += len(rows)
            if len(rows) > limit * 5:
                truncated = True
            for src, dst, conf in rows:
                other = dst if src in frontier else src
                if other not in kept:
                    candidates[other] = max(candidates.get(other, 0.0), conf)
        order = sorted(candidates, key=lambda n: (-candidates[n], n))
        new: set[int] = set()
        for i in range(0, len(order), CHUNK):
            chunk = order[i : i + CHUNK]
            by_id = {n.id: n for n in db.scalars(select(Node).where(Node.id.in_(chunk), *_node_filter(f)))}
            for nid in chunk:
                node = by_id.get(nid)
                if node is None:
                    continue
                if len(kept) - 1 >= limit:
                    truncated = True
                    break
                kept[nid] = node
                new.add(nid)
        frontier = new
    if truncated:
        notes.append(f"Showing at most {limit} neighbors; more exist. Narrow the filters or raise the limit.")
    edges = induced_edges(db, set(kept), f)
    return Subgraph(list(kept.values()), edges, truncated, notes)


def subgraph_for(db: Session, node_ids: list[int], f: Filters | None = None) -> Subgraph:
    """The given nodes (those that still exist) and every relationship between them."""
    f = f or Filters()
    ids = list(dict.fromkeys(node_ids))[:EXPORT_MAX_NODES]
    nodes: list[Node] = []
    for i in range(0, len(ids), CHUNK):
        nodes.extend(db.scalars(select(Node).where(Node.id.in_(ids[i : i + CHUNK]))))
    by_id = {n.id: n for n in nodes}
    ordered = [by_id[i] for i in ids if i in by_id]
    return Subgraph(ordered, induced_edges(db, set(by_id), f))


# ------------------------------------------------------------------ shared infrastructure
def _score(documents: int) -> float:
    return round(min(0.6, 0.2 + 0.1 * (documents - 1)), 3)


def shared_infrastructure(db: Session, min_documents: int, subtypes: list[str], limit: int) -> dict:
    """Addresses and domains that appear in several different documents, with what surrounds them.

    This is a correlation signal. The same value in two reports can mean related activity, shared
    hosting, a CDN or resolver, or coincidence. Non-routable addresses are left out because sharing
    them says nothing.
    """
    subtypes = [s for s in subtypes if s in PIVOT_SUBTYPES] or list(PIVOT_SUBTYPES)
    docs_per_node = (
        select(Evidence.node_id, func.count(func.distinct(Evidence.document_id)).label("docs"))
        .join(Node, Node.id == Evidence.node_id)
        .where(Evidence.document_id.is_not(None), Node.subtype.in_(subtypes))
        .group_by(Evidence.node_id)
        .having(func.count(func.distinct(Evidence.document_id)) >= min_documents)
        .order_by(func.count(func.distinct(Evidence.document_id)).desc(), Evidence.node_id)
        .limit(limit * 4)
    )
    candidates = db.execute(docs_per_node).all()
    nodes = {n.id: n for n in db.scalars(select(Node).where(Node.id.in_([c[0] for c in candidates] or [0])))}
    excluded = 0
    pivots: list[tuple[Node, int]] = []
    for node_id, docs in candidates:
        node = nodes[node_id]
        if NON_PUBLIC_TAG in (node.attributes or {}).get("tags", []):
            excluded += 1
            continue
        if len(pivots) < limit:
            pivots.append((node, docs))

    results = []
    for node, ndocs in pivots:
        doc_rows = db.execute(
            select(
                Document.id, Document.title, Document.published_at, Document.collected_at, Document.simulated
            )
            .join(Evidence, Evidence.document_id == Document.id)
            .where(Evidence.node_id == node.id)
            .group_by(Document.id)
            .order_by(Document.id)
        ).all()
        neighbors: dict[int, dict[int, set[str]]] = defaultdict(lambda: defaultdict(set))
        edge_rows = db.execute(
            select(Edge.src_node_id, Edge.dst_node_id, Edge.relation_type, Evidence.document_id)
            .join(Evidence, Evidence.edge_id == Edge.id)
            .where((Edge.src_node_id == node.id) | (Edge.dst_node_id == node.id))
        ).all()
        other_ids = set()
        for src, dst, rel, doc_id in edge_rows:
            other = dst if src == node.id else src
            neighbors[doc_id][other].add(rel)
            other_ids.add(other)
        others = {n.id: n for n in db.scalars(select(Node).where(Node.id.in_(list(other_ids) or [0])))}
        documents = []
        for did, title, published, collected, simulated in doc_rows:
            documents.append(
                {
                    "id": did,
                    "title": title,
                    "published_at": published,
                    "collected_at": collected,
                    "simulated": simulated,
                    "neighbors": [
                        {
                            "id": oid,
                            "value": others[oid].canonical_value,
                            "subtype": others[oid].subtype,
                            "verdict": others[oid].verdict,
                            "relation_types": sorted(rels),
                        }
                        for oid, rels in sorted(neighbors.get(did, {}).items())[:25]
                        if oid in others
                    ],
                }
            )
        titles = ", ".join(f"“{d['title'][:60]}”" for d in documents[:4])
        results.append(
            {
                "node": node_dicts(db, [node])[0],
                "document_count": ndocs,
                "documents": documents,
                "neighbor_total": len(other_ids),
                "score": _score(ndocs),
                "explanation": (
                    f"{node.canonical_value} appears in {ndocs} different documents ({titles}"
                    f"{', …' if len(documents) > 4 else ''}). This is a correlation signal only: "
                    "the reports may describe related activity, but the same address or domain can also be "
                    "shared hosting, a CDN, a public service or coincidence. "
                    "It does not show a common operator."
                ),
            }
        )
    return {
        "min_documents": min_documents,
        "pivots": results,
        "excluded_non_public": excluded,
        "note": (
            "Shared infrastructure is a correlation signal, not proof of the same operator. "
            "Non-routable addresses (private, loopback, link-local) are excluded."
        ),
    }


# ------------------------------------------------------------------ export
def _csv_safe(value: object) -> str:
    """Neutralise spreadsheet formulas: cells starting with = + - @ tab or CR are prefixed with a quote."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def edges_csv(db: Session, sub: Subgraph) -> str:
    names = {n.id: n for n in sub.nodes}
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(
        [
            "source_type",
            "source",
            "relation",
            "target_type",
            "target",
            "confidence",
            "evidence_count",
            "document_count",
            "first_seen",
            "last_seen",
            "simulated",
            "explanation",
        ]
    )
    for e in edge_dicts(db, sub.edges):
        s, t = names[e["source"]], names[e["target"]]
        w.writerow(
            [
                _csv_safe(x)
                for x in [
                    s.subtype or s.type,
                    s.canonical_value,
                    e["relation_type"],
                    t.subtype or t.type,
                    t.canonical_value,
                    e["confidence"],
                    e["evidence_count"],
                    e["document_count"],
                    e["first_seen"].isoformat() if e["first_seen"] else "",
                    e["last_seen"].isoformat() if e["last_seen"] else "",
                    "SIMULATED" if e["simulated"] else "",
                    e["explanation"],
                ]
            ]
        )
    return buf.getvalue()


def export_json(db: Session, sub: Subgraph, generated_at, generated_by: str) -> dict:  # noqa: ANN001
    edges = edge_dicts(db, sub.edges)
    ev_by_edge: dict[int, list[dict]] = defaultdict(list)
    ids = [e["id"] for e in edges]
    for i in range(0, len(ids), CHUNK):
        for ev, title in db.execute(
            select(Evidence, Document.title)
            .join(Document, Document.id == Evidence.document_id, isouter=True)
            .where(Evidence.edge_id.in_(ids[i : i + CHUNK]))
            .order_by(Evidence.id)
        ):
            if len(ev_by_edge[ev.edge_id]) < EXPORT_EVIDENCE_PER_EDGE:
                ev_by_edge[ev.edge_id].append(
                    {
                        "id": ev.id,
                        "document_id": ev.document_id,
                        "document_title": title,
                        "location": ev.location,
                        "evidence_text": ev.evidence_text,
                        "confidence": ev.confidence,
                        "extracted_by": ev.extracted_by,
                    }
                )
    for e in edges:
        e["evidence"] = ev_by_edge.get(e["id"], [])
        e["evidence_truncated"] = e["evidence_count"] > len(e["evidence"])
    return {
        "generator": "ThreatGraph AI",
        "generated_at": generated_at.isoformat(),
        "generated_by": generated_by,
        "notice": (
            "Relationships labeled co_occurs_with are correlation signals, not proof of a connection. "
            "Items with simulated=true are synthetic."
        ),
        "truncated": sub.truncated,
        "nodes": node_dicts(db, sub.nodes),
        "edges": edges,
    }
