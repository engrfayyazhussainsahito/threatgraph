"""Database side of analytics: build the snapshot for the rules, and the timeline.

Read-only. Nothing here writes to the database."""

from __future__ import annotations

from dataclasses import asdict
from datetime import UTC, date, datetime
from functools import lru_cache

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.analytics import rules
from app.analytics.dates import DateScan, find_dates
from app.db.models import Document, Edge, Evidence, Node

QUOTE_CHARS = 300
QUOTES_PER_FINDING = 5
MAX_SCAN = 20000  # evidence rows read for one timeline request
STRUCTURAL = ("url_host", "email_domain")

AXES = {
    "event": {
        "label": "Event date",
        "meaning": "A date the report itself writes in the passage that mentions the indicator.",
        "source": "Read from the quoted text. Not verified, and not necessarily when the activity happened.",
        "caveat": (
            "Only unambiguous forms are read (2026-03-01, 1 March 2026, March 1, 2026, March 2026). "
            "Numeric day-first or month-first dates are not guessed. If a passage has several dates, the "
            "earliest places the sighting and all of them are listed. A month-only date sorts at the 1st."
        ),
    },
    "published": {
        "label": "Publication date",
        "meaning": "When the document was published, as entered when it was added.",
        "source": "Supplied by the person who added the document. Often missing.",
        "caveat": "Never filled in from another date. A document without one is left out of this view.",
    },
    "collected": {
        "label": "Collection date",
        "meaning": "When this application stored the document.",
        "source": "Recorded automatically by this application.",
        "caveat": "Says when we saw the report, not when anything happened.",
    },
}


def _as_date(value: datetime | None) -> date | None:
    if value is None:
        return None
    if value.tzinfo is not None:
        value = value.astimezone(UTC)
    return value.date()


# ------------------------------------------------------------------ correlations
def build_snapshot(db: Session) -> rules.Snapshot:
    """Load only what the rules can use: nodes in two or more documents, repeated pairs, and host groups."""
    snap = rules.Snapshot()
    multi_nodes = (
        select(Evidence.node_id)
        .where(Evidence.node_id.is_not(None), Evidence.document_id.is_not(None))
        .group_by(Evidence.node_id)
        .having(func.count(func.distinct(Evidence.document_id)) >= rules.MIN_DOCUMENTS)
    )
    for ev_id, node_id, doc_id in db.execute(
        select(Evidence.id, Evidence.node_id, Evidence.document_id)
        .where(Evidence.node_id.in_(multi_nodes), Evidence.document_id.is_not(None))
        .order_by(Evidence.id)
    ):
        snap.sightings.append(rules.Sighting(node_id, doc_id, ev_id))

    repeated_pairs = (
        select(Edge.id)
        .join(Evidence, Evidence.edge_id == Edge.id)
        .where(Edge.relation_type == "co_occurs_with", Evidence.document_id.is_not(None))
        .group_by(Edge.id)
        .having(func.count(func.distinct(Evidence.document_id)) >= rules.MIN_DOCUMENTS)
    )
    busy_hosts = (
        select(Edge.dst_node_id)
        .where(Edge.relation_type.in_(STRUCTURAL))
        .group_by(Edge.dst_node_id)
        .having(func.count(func.distinct(Edge.src_node_id)) >= 2)
    )
    # Columns, not entities: building thousands of ORM objects was most of the cost on large databases.
    edges = db.execute(
        select(Edge.id, Edge.relation_type, Edge.src_node_id, Edge.dst_node_id, Edge.confidence).where(
            or_(
                Edge.id.in_(repeated_pairs),
                and_(Edge.relation_type.in_(STRUCTURAL), Edge.dst_node_id.in_(busy_hosts)),
            )
        )
    ).all()
    docs_of: dict[int, set[int]] = {}
    ev_of: dict[int, list[int]] = {}
    if edges:
        for ev_id, edge_id, doc_id in db.execute(
            select(Evidence.id, Evidence.edge_id, Evidence.document_id)
            .where(Evidence.edge_id.in_([e.id for e in edges]))
            .order_by(Evidence.id)
        ):
            ev_of.setdefault(edge_id, []).append(ev_id)
            if doc_id is not None:
                docs_of.setdefault(edge_id, set()).add(doc_id)
    for e in edges:
        snap.links.append(
            rules.Link(
                edge_id=e.id,
                relation=e.relation_type,
                src=e.src_node_id,
                dst=e.dst_node_id,
                confidence=e.confidence,
                document_ids=tuple(sorted(docs_of.get(e.id, ()))),
                evidence_ids=tuple(ev_of.get(e.id, ())),
            )
        )

    node_ids = {s.node_id for s in snap.sightings} | {x for lk in snap.links for x in (lk.src, lk.dst)}
    doc_ids = {s.document_id for s in snap.sightings} | {d for lk in snap.links for d in lk.document_ids}
    for n in db.execute(
        select(
            Node.id,
            Node.type,
            Node.subtype,
            Node.canonical_value,
            Node.verdict,
            Node.simulated,
            Node.attributes,
        ).where(Node.id.in_(node_ids or {0}))
    ):
        snap.nodes[n.id] = rules.NodeRef(
            n.id, n.type, n.subtype, n.canonical_value, n.verdict, n.simulated,
            tuple((n.attributes or {}).get("tags", [])),
        )  # fmt: skip
    for d in db.execute(
        select(Document.id, Document.title, Document.simulated).where(Document.id.in_(doc_ids or {0}))
    ):
        snap.docs[d.id] = rules.DocRef(d.id, d.title, d.simulated)
    return snap


def rule_catalog() -> list[dict]:
    return [asdict(r) for r in rules.RULES.values()]


def correlations(
    db: Session,
    rule_ids: list[str] | None,
    min_score: float,
    include_simulated: bool,
    limit: int,
    offset: int,
) -> dict:
    snap = build_snapshot(db)
    result = rules.run(snap, rule_ids)
    found = [f for f in result.findings if f.score >= min_score and (include_simulated or not f.simulated)]
    page = found[offset : offset + limit]

    ev_ids = {i for f in page for i in f.evidence_ids[:QUOTES_PER_FINDING]}
    quotes: dict[int, dict] = {}
    if ev_ids:
        for ev in db.scalars(select(Evidence).where(Evidence.id.in_(ev_ids))):
            quotes[ev.id] = {
                "evidence_id": ev.id,
                "document_id": ev.document_id,
                "node_id": ev.node_id,
                "edge_id": ev.edge_id,
                "text": ev.evidence_text[:QUOTE_CHARS],
            }
    items = []
    for f in page:
        items.append(
            {
                "id": f.id,
                "rule_id": f.rule_id,
                "rule_version": f.rule_version,
                "rule_name": f.rule_name,
                "score": f.score,
                "raw_score": f.raw_score,
                "cap": f.cap,
                "capped": f.raw_score > f.score,
                "factors": [asdict(x) for x in f.factors],
                "explanation": f.explanation,
                "does_not_show": f.does_not_show,
                "subjects": [
                    {
                        "id": n.id,
                        "type": n.type,
                        "subtype": n.subtype,
                        "value": n.value,
                        "verdict": n.verdict,
                        "simulated": n.simulated,
                    }
                    for n in f.subjects
                ],  # fmt: skip
                "documents": [
                    {"id": d, "title": snap.docs[d].title, "simulated": snap.docs[d].simulated}
                    for d in f.document_ids
                    if d in snap.docs
                ],
                "evidence_ids": f.evidence_ids,
                "evidence": [quotes[i] for i in f.evidence_ids[:QUOTES_PER_FINDING] if i in quotes],
                "simulated": f.simulated,
            }
        )
    return {
        "total": len(found),
        "limit": limit,
        "offset": offset,
        "items": items,
        "rules_run": [rid for rid in rules.RULES if rule_ids is None or rid in rule_ids],
        "excluded": result.excluded,
        "cap": rules.CORRELATION_CAP,
        "note": (
            "Correlations are signals for an analyst to look at. They are not proof that indicators or "
            "reports share an operator, and they never set a verdict."
        ),
    }


# ------------------------------------------------------------------ timeline
def _flags(event_dates: list[date], published: date | None, collected: date | None) -> list[str]:
    flags = set()
    if event_dates and collected and max(event_dates) > collected:
        flags.add("event_after_collection")
    if event_dates and published and max(event_dates) > published:
        flags.add("event_after_publication")
    if published and collected and published > collected:
        flags.add("published_after_collection")
    return sorted(flags)


@lru_cache(maxsize=20_000)
def _scan(text: str) -> DateScan:
    """Evidence text never changes, so its dates are read once per process. The result is shared between
    requests: callers must treat it as read-only. (Measured: date reading was about 40% of a timeline
    request on 16,000 evidence rows.)"""
    return find_dates(text)


def timeline(
    db: Session,
    *,
    axis: str,
    date_from: date | None,
    date_to: date | None,
    node_id: int | None,
    document_id: int | None,
    subtype: str | None,
    descending: bool,
    limit: int,
    offset: int,
) -> dict:
    """Sightings of indicators placed on ONE chosen date axis. A sighting without that date is left out and
    counted; it is never placed using a different date."""
    # Only the columns needed to place a sighting are read for the whole scan; full rows load for the page.
    stmt = (
        select(
            Evidence.id,
            Evidence.evidence_text,
            Evidence.node_id,
            Evidence.document_id,
            Document.published_at,
            Document.collected_at,
        )
        .join(Node, Node.id == Evidence.node_id)
        .join(Document, Document.id == Evidence.document_id)
        .order_by(Evidence.id)
        .limit(MAX_SCAN + 1)
    )
    if node_id is not None:
        stmt = stmt.where(Evidence.node_id == node_id)
    if document_id is not None:
        stmt = stmt.where(Evidence.document_id == document_id)
    if subtype:
        stmt = stmt.where(Node.subtype == subtype)
    rows = db.execute(stmt).all()
    truncated = len(rows) > MAX_SCAN
    rows = rows[:MAX_SCAN]

    sightings = []
    ambiguous = 0
    for ev_id, ev_text, node_ref, doc_ref, doc_published, doc_collected in rows:
        scan = _scan(ev_text)
        ambiguous += 1 if scan.ambiguous else 0
        published, collected = _as_date(doc_published), _as_date(doc_collected)
        event_dates = sorted({m.date for m in scan.mentions})
        axis_date = {
            "event": event_dates[0] if event_dates else None,
            "published": published,
            "collected": collected,
        }[axis]
        precision = "day"
        if axis == "event" and event_dates:
            # a month-only mention is "month" unless the same date is also written as a full day
            same = [m for m in scan.mentions if m.date == event_dates[0]]
            precision = "day" if any(m.precision == "day" for m in same) else "month"
        sightings.append(
            (ev_id, node_ref, doc_ref, scan, event_dates, published, collected, axis_date, precision)
        )

    dated = [s for s in sightings if s[7] is not None]
    in_range = [
        s for s in dated if (date_from is None or s[7] >= date_from) and (date_to is None or s[7] <= date_to)
    ]
    in_range.sort(key=lambda s: (s[7], s[0]), reverse=descending)
    page = in_range[offset : offset + limit]

    def span(values: list[date]) -> dict:
        return {
            "first": min(values).isoformat() if values else None,
            "last": max(values).isoformat() if values else None,
        }

    evs = {e.id: e for e in db.scalars(select(Evidence).where(Evidence.id.in_([s[0] for s in page])))}
    nodes = {n.id: n for n in db.scalars(select(Node).where(Node.id.in_([s[1] for s in page])))}
    docs = {d.id: d for d in db.scalars(select(Document).where(Document.id.in_([s[2] for s in page])))}
    items = []
    for ev_id, node_ref, doc_ref, scan, event_dates, published, collected, axis_date, precision in page:
        ev, node, doc = evs[ev_id], nodes[node_ref], docs[doc_ref]
        items.append(
            {
                "evidence_id": ev.id,
                "node": {
                    "id": node.id,
                    "type": node.type,
                    "subtype": node.subtype,
                    "value": node.canonical_value,
                    "verdict": node.verdict,
                    "simulated": node.simulated,
                },  # fmt: skip
                "document": {"id": doc.id, "title": doc.title, "simulated": doc.simulated},
                "quote": ev.evidence_text[:QUOTE_CHARS],
                "event_dates": [
                    {"date": m.date.isoformat(), "precision": m.precision, "text": m.text}
                    for m in scan.mentions
                ],
                "published_at": doc.published_at,
                "collected_at": doc.collected_at,
                "axis_date": axis_date.isoformat(),
                "axis_precision": precision,
                "flags": _flags(event_dates, published, collected),
            }
        )
    return {
        "axis": axis,
        "axes": [{"id": k, **v} for k, v in AXES.items()],
        "total": len(in_range),
        "limit": limit,
        "offset": offset,
        "items": items,
        "summary": {
            "sightings": len(sightings),
            "with_event_date": sum(1 for s in sightings if s[4]),
            "with_published_date": sum(1 for s in sightings if s[5]),
            "with_collected_date": sum(1 for s in sightings if s[6]),
            "left_out_no_date": len(sightings) - len(dated),
            "sightings_with_unread_numeric_dates": ambiguous,
            "truncated": truncated,
        },
        "spans": {
            "event": span([d for s in sightings for d in s[4]]),
            "published": span([s[5] for s in sightings if s[5]]),
            "collected": span([s[6] for s in sightings if s[6]]),
        },
        "note": (
            "The three dates are kept apart and are never substituted for each other. "
            "A sighting without a date for the chosen view is left out and counted."
        ),
    }
