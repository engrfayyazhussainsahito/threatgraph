"""Ingestion pipeline: load/fetch -> validate -> extract text -> extract indicators -> store.

Runs in a FastAPI background task. Every stage writes an IngestionLog row so the UI can show
what happened, and any failure ends in status "failed" with a safe, human-readable reason
(unexpected errors are logged server-side with the traceback, never shown to the user).

Provenance: every occurrence of an indicator becomes an Evidence row holding the document, the
character offsets into Document.text, the surrounding text, the extraction confidence and who
extracted it. Re-seeing a known indicator in another document adds evidence; it never overwrites
an analyst's verdict.
"""

from __future__ import annotations

import logging
from bisect import bisect_right
from collections import Counter
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.db.base import utcnow
from app.db.models import Document, Evidence, IngestionLog, Node
from app.extraction import EXTRACTOR_VERSION, Indicator, classify, extract
from app.graph.builder import build_edges
from app.ingestion.fetch import Fetcher, FetchError, filename_for
from app.ingestion.text import TextExtractionError, extract_text
from app.ingestion.upload import UploadRejected, store_original, validate_upload

log = logging.getLogger("threatgraph.ingestion")

MAX_STORED_SUPPRESSED = 200
CHUNK = 500


class PipelineError(Exception):
    def __init__(self, stage: str, message: str) -> None:
        super().__init__(message)
        self.stage = stage


def node_identity(indicator_type: str) -> tuple[str, str]:
    """Map an extractor type to (Node.type, Node.subtype). CVEs are vulnerabilities, not IOCs."""
    return ("vulnerability", "cve") if indicator_type == "cve" else ("ioc", indicator_type)


def default_fetcher(settings: Settings) -> Fetcher:
    return Fetcher(
        max_bytes=settings.max_upload_bytes,
        total_timeout=settings.fetch_timeout_seconds,
        max_redirects=settings.fetch_max_redirects,
        allowed_ports=settings.fetch_ports,
    )


def add_log(db: Session, document_id: int, stage: str, outcome: str, detail: str | None = None) -> None:
    db.add(IngestionLog(document_id=document_id, stage=stage, outcome=outcome, detail=detail))
    db.commit()


def _fail(db: Session, document_id: int, stage: str, message: str) -> None:
    db.rollback()
    doc = db.get(Document, document_id)
    if doc is not None:
        doc.status = "failed"
        doc.error = message[:500]
        db.add(IngestionLog(document_id=document_id, stage=stage, outcome="error", detail=message[:2000]))
        db.commit()


def process_document(
    session_factory: sessionmaker[Session],
    document_id: int,
    settings: Settings,
    fetcher_factory: Callable[[], Fetcher] | None = None,
) -> None:
    with session_factory() as db:
        doc = db.get(Document, document_id)
        if doc is None or doc.status != "pending":
            return
        doc.status = "processing"
        db.commit()
        try:
            _run(db, doc, settings, fetcher_factory or (lambda: default_fetcher(settings)))
        except PipelineError as exc:
            _fail(db, document_id, exc.stage, str(exc))
        except Exception:  # noqa: BLE001 - last line of defence; details stay in the server log
            log.exception("ingestion of document %s failed unexpectedly", document_id)
            _fail(db, document_id, "internal", "unexpected error while processing; see the server log")


def _load_bytes(db: Session, doc: Document, settings: Settings, fetcher_factory) -> bytes:  # noqa: ANN001
    if doc.source_type == "url":
        try:
            result = fetcher_factory().fetch(doc.source_ref or "")
            filename = filename_for(result.final_url, result.content_type)
            validated = validate_upload(filename, result.data, max_bytes=settings.max_upload_bytes)
        except FetchError as exc:
            raise PipelineError("fetch", str(exc)) from exc
        except UploadRejected as exc:
            raise PipelineError("validate", exc.message) from exc
        other = db.scalar(
            select(Document.id).where(Document.sha256 == validated.sha256, Document.id != doc.id)
        )
        if other is not None:
            raise PipelineError("fetch", f"the same content was already ingested as document #{other}")
        store_original(result.data, validated.sha256, settings.data_dir)
        doc.sha256, doc.mime, doc.size = validated.sha256, validated.mime, validated.size
        doc.kind = validated.kind
        db.commit()
        add_log(db, doc.id, "fetch", "ok", f"{validated.size} bytes, {result.content_type or 'unknown type'}")
        return result.data
    path = Path(settings.data_dir) / "uploads" / (doc.sha256 or "missing")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise PipelineError("load", "the stored upload could not be read") from exc
    add_log(db, doc.id, "load", "ok", f"{len(data)} bytes")
    return data


def _context(text: str, start: int, end: int, radius: int) -> str:
    snippet = text[max(0, start - radius) : min(len(text), end + radius)].replace("\f", "\n")
    return snippet[:1000]


def _run(db: Session, doc: Document, settings: Settings, fetcher_factory) -> None:  # noqa: ANN001
    data = _load_bytes(db, doc, settings, fetcher_factory)

    try:
        extracted = extract_text(
            doc.kind or "text",
            data,
            max_chars=settings.max_text_chars,
            max_pages=settings.pdf_max_pages,
            pdf_timeout=settings.pdf_timeout_seconds,
        )
    except TextExtractionError as exc:
        raise PipelineError("extract_text", str(exc)) from exc
    doc.text = extracted.text
    db.commit()
    for note in extracted.notes:
        add_log(db, doc.id, "extract_text", "warn", note)
    add_log(db, doc.id, "extract_text", "ok", f"{len(extracted.text)} characters")

    result = extract(extracted.text)
    groups = result.unique()
    occurrences = Counter(i.type for i in result.indicators)
    unique_counts = Counter(t for t, _ in groups)
    reasons = Counter(s.reason for s in result.suppressed)
    add_log(
        db, doc.id, "extract_iocs", "ok",
        f"{len(result.indicators)} occurrences, {len(groups)} unique indicators, "
        f"{len(result.suppressed)} suppressed candidates (extractor v{EXTRACTOR_VERSION})",
    )

    skipped, nodes = _store(db, doc, extracted.text, groups, settings)
    page_breaks = [i for i, ch in enumerate(extracted.text) if ch == "\f"] if "\f" in extracted.text else []
    plan, edges_created, edge_evidence = build_edges(
        db, doc, extracted.text, result.indicators, nodes, radius=settings.evidence_context_chars,
        page_of=(lambda off: bisect_right(page_breaks, off) + 1) if page_breaks else None,
    )
    doc.extraction = {
        "extractor_version": EXTRACTOR_VERSION,
        "occurrences_by_type": dict(occurrences),
        "unique_by_type": dict(unique_counts),
        "suppressed_by_reason": dict(reasons),
        "suppressed_total": len(result.suppressed),
        "suppressed": [
            {"raw": s.raw[:200], "start": s.start, "end": s.end, "reason": s.reason, "type": s.type_guess}
            for s in result.suppressed[:MAX_STORED_SUPPRESSED]
        ],
        "evidence_not_stored": skipped,
        "graph": {
            "edges_created": edges_created,
            "edge_evidence_rows": edge_evidence,
            "dense_paragraphs_skipped": plan.dense_paragraphs_skipped,
            "cooccurrence_edges_not_created": plan.edges_not_created,
            "repeat_passages_not_stored": plan.passages_not_stored,
        },
    }
    doc.status = "processed"
    doc.error = None
    db.commit()
    detail = f"{len(groups)} unique indicators stored"
    if skipped:
        detail += f"; {skipped} repeat occurrences beyond the per-indicator limit were counted but not stored"
    add_log(db, doc.id, "store", "ok", detail)
    graph_detail = f"{edges_created} new relationships, {edge_evidence} evidence passages"
    notes = []
    if plan.dense_paragraphs_skipped:
        notes.append(f"{plan.dense_paragraphs_skipped} indicator-list paragraphs not linked")
    if plan.edges_not_created:
        notes.append(f"{plan.edges_not_created} proximity pairs beyond the per-document limit")
    add_log(db, doc.id, "build_graph", "warn" if notes else "ok", "; ".join([graph_detail, *notes]))
    _suggest_attack(db, doc)


def _suggest_attack(db: Session, doc: Document) -> None:
    """Suggest ATT&CK techniques for analysts to review. Only runs once a release has been imported,
    and a failure here never fails the document."""
    from app.attack import mapping  # local import: keeps ingestion usable without the attack package loaded

    try:
        if not mapping.has_attack_data(db):
            return
        summary = mapping.suggest_for_document(db, doc)
        add_log(
            db, doc.id, "map_attack", "ok",
            f"{summary.created} suggestions for review (ATT&CK {summary.attack_version}); "
            f"{len(summary.ignored)} cited IDs ignored",
        )
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        add_log(db, doc.id, "map_attack", "warn", f"technique suggestions failed: {type(exc).__name__}")


def _store(
    db: Session,
    doc: Document,
    text: str,
    groups: dict[tuple[str, str], list[Indicator]],
    settings: Settings,
) -> tuple[int, dict[tuple[str, str], Node]]:
    """Create/update nodes and add evidence.

    Returns (occurrences not stored because of the cap, {(indicator type, value): Node}).
    """
    seen_at: datetime = doc.published_at or doc.collected_at or utcnow()
    keys = {node_identity(t) + (value,): (t, value) for (t, value) in groups}
    existing: dict[tuple[str, str], Node] = {}
    values = [k[2] for k in keys]
    for i in range(0, len(values), CHUNK):
        for node in db.scalars(select(Node).where(Node.canonical_value.in_(values[i : i + CHUNK]))):
            existing[(node.type, node.canonical_value)] = node

    page_breaks = [i for i, ch in enumerate(text) if ch == "\f"] if "\f" in text else []
    cap = settings.max_evidence_per_node_per_document
    radius = settings.evidence_context_chars
    extractor_id = f"extractor:v{EXTRACTOR_VERSION}"
    skipped = 0
    by_indicator: dict[tuple[str, str], Node] = {}

    for (itype, value), occurrences in groups.items():
        node_type, subtype = node_identity(itype)
        node = existing.get((node_type, value))
        cls = classify(itype, value)
        if node is None:
            node = Node(
                type=node_type, subtype=subtype, canonical_value=value, verdict=cls.verdict,
                verdict_reason=cls.reason, verdict_set_by=extractor_id if cls.reason else None,
                verdict_set_at=utcnow() if cls.reason else None,
                attributes={"tags": cls.tags}, simulated=doc.simulated, first_seen=seen_at, last_seen=seen_at,
            )
            db.add(node)
            existing[(node_type, value)] = node
        else:
            node.simulated = bool(node.simulated and doc.simulated)
            tags = sorted(set((node.attributes or {}).get("tags", [])) | set(cls.tags))
            node.attributes = {**(node.attributes or {}), "tags": tags}
            node.first_seen = min(node.first_seen or seen_at, seen_at)
            node.last_seen = max(node.last_seen or seen_at, seen_at)
        db.flush()
        by_indicator[(itype, value)] = node

        for occ in occurrences[:cap]:
            location = {"start": occ.start, "end": occ.end, "raw": occ.raw, "defanged": occ.defanged}
            if occ.derived_from:
                location["derived_from"] = occ.derived_from
            if page_breaks:
                location["page"] = bisect_right(page_breaks, occ.start) + 1
            db.add(
                Evidence(
                    node_id=node.id, document_id=doc.id, location=location,
                    evidence_text=_context(text, occ.start, occ.end, radius),
                    confidence=occ.confidence, extracted_by=extractor_id,
                )
            )
        skipped += max(0, len(occurrences) - cap)
    db.flush()
    return skipped, by_indicator
