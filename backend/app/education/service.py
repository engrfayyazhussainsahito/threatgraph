"""Load lab documents through the normal pipeline and evaluate lab checks against the real database."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.analytics import rules, service
from app.attack.mapping import has_attack_data
from app.core.config import Settings
from app.db.models import (
    AiQuery,
    AttackTechnique,
    Document,
    Edge,
    EnrichmentResult,
    Evidence,
    Node,
    Report,
    TechniqueMapping,
)
from app.education.labs import Lab, LabDoc
from app.ingestion.pipeline import process_document
from app.ingestion.upload import store_original, validate_upload

SUBMITTER = "labs-loader"
PASS, FAIL, TODO = "pass", "fail", "todo"


def _sha(ld: LabDoc) -> str:
    return hashlib.sha256(ld.text.encode()).hexdigest()


def load_lab(session_factory: sessionmaker[Session], settings: Settings, lab: Lab) -> list[dict]:
    """Add the lab's SIMULATED documents. Idempotent: a document whose content is already stored is kept."""
    out = []
    for ld in lab.documents:
        digest = _sha(ld)
        with session_factory() as db:
            existing = db.scalar(select(Document).where(Document.sha256 == digest))
            if existing is not None:
                out.append(
                    {
                        "key": ld.key,
                        "document_id": existing.id,
                        "title": existing.title,
                        "status": "already loaded",
                        "processing": existing.status,
                    }
                )
                continue
            data = ld.text.encode()
            validated = validate_upload(
                f"lab-{lab.number:02d}-{ld.key}.txt", data, max_bytes=settings.max_upload_bytes
            )
            store_original(data, validated.sha256, settings.data_dir)
            row = Document(
                title=ld.title,
                source_type="upload",
                sha256=validated.sha256,
                mime=validated.mime,
                size=validated.size,
                kind=validated.kind,
                status="pending",
                simulated=True,
                published_at=ld.published_at,
                submitted_by_email=SUBMITTER,
            )
            db.add(row)
            db.commit()
            doc_id = row.id
        process_document(session_factory, doc_id, settings)
        with session_factory() as db:
            row = db.get(Document, doc_id)
            out.append(
                {
                    "key": ld.key,
                    "document_id": doc_id,
                    "title": row.title,
                    "status": "loaded",
                    "processing": row.status,
                }
            )
    return out


def lab_documents(db: Session, lab: Lab) -> dict[str, Document | None]:
    return {ld.key: db.scalar(select(Document).where(Document.sha256 == _sha(ld))) for ld in lab.documents}


@dataclass
class _Ctx:
    db: Session
    docs: dict[str, Document | None]
    email: str


def _node(db: Session, value: str, subtype: str | None = None) -> Node | None:
    q = select(Node).where(Node.canonical_value == value, Node.type.in_(("ioc", "vulnerability")))
    if subtype:
        q = q.where(Node.subtype == subtype)
    return db.scalar(q)


def _evidence(db: Session, node_id: int, doc_id: int) -> list[Evidence]:
    return list(
        db.scalars(
            select(Evidence)
            .where(Evidence.node_id == node_id, Evidence.document_id == doc_id)
            .order_by(Evidence.id)
        )
    )


def _is_person(set_by: str | None) -> bool:
    return bool(set_by) and "@" in set_by


def _res(status: str, observed: str) -> tuple[str, str]:
    return status, observed


def _need_doc(ctx: _Ctx, key: str) -> Document | None:
    return ctx.docs.get(key)


def _indicator(ctx: _Ctx, p: dict) -> tuple[str, str]:
    d = _need_doc(ctx, p["doc"])
    n = _node(ctx.db, p["value"], p["subtype"])
    if d is None or n is None:
        return _res(FAIL, f"{p['value']} was not found as a {p['subtype']} indicator")
    ev = _evidence(ctx.db, n.id, d.id)
    if not ev:
        return _res(FAIL, f"{p['value']} exists but has no evidence in this lab's document")
    tags = (n.attributes or {}).get("tags", [])
    seen = f"{n.subtype} {p['value']}, verdict {n.verdict}, tags {tags}, {len(ev)} evidence row(s)"
    if "verdict_system" in p:
        if p.get("tag") and p["tag"] not in tags:
            return _res(FAIL, f"missing tag {p['tag']}: {seen}")
        if _is_person(n.verdict_set_by):
            return _res(
                PASS,
                f"{seen}; the extractor's '{p['verdict_system']}' was since replaced by {n.verdict_set_by}",
            )
        ok = n.verdict == p["verdict_system"] and bool(n.verdict_set_by)
        return _res(PASS if ok else FAIL, f"{seen}, classified by {n.verdict_set_by}")
    return _res(PASS, seen)


def _defanged(ctx: _Ctx, p: dict) -> tuple[str, str]:
    d = _need_doc(ctx, p["doc"])
    n = _node(ctx.db, p["value"])
    if d is None or n is None:
        return _res(FAIL, f"{p['value']} was not found")
    for e in _evidence(ctx.db, n.id, d.id):
        loc = e.location or {}
        if loc.get("raw") == p["raw"] and bool(loc.get("defanged")) == p["defanged"]:
            s, t = loc.get("start"), loc.get("end")
            if s is not None and d.text and d.text[s:t] == p["raw"]:
                return _res(
                    PASS, f"stored as {p['value']}; evidence at characters {s}-{t} reads {p['raw']!r}"
                )
    return _res(FAIL, f"no evidence row of {p['value']} quotes {p['raw']!r} at its offsets")


def _suppressed(ctx: _Ctx, p: dict) -> tuple[str, str]:
    d = _need_doc(ctx, p["doc"])
    rows = ((d.extraction or {}).get("suppressed") or []) if d else []
    for s in rows:
        if s["raw"] == p["raw"] and s["reason"] == p["reason"]:
            return _res(
                PASS, f"{p['raw']!r} suppressed as {p['reason']} (characters {s['start']}-{s['end']})"
            )
    return _res(FAIL, f"{p['raw']!r} was not suppressed as {p['reason']}")


def _absent(ctx: _Ctx, p: dict) -> tuple[str, str]:
    d = _need_doc(ctx, p["doc"])
    found = [v for v in p["values"] if d and (n := _node(ctx.db, v)) and _evidence(ctx.db, n.id, d.id)]
    if found:
        return _res(FAIL, f"these became indicators: {found}")
    return _res(PASS, f"none of {len(p['values'])} became an indicator")


def _relationship(ctx: _Ctx, p: dict) -> tuple[str, str]:
    d = _need_doc(ctx, p["doc"])
    a, b = _node(ctx.db, p["src"]), _node(ctx.db, p["dst"])
    if d is None or a is None or b is None:
        return _res(FAIL, "one of the two indicators is missing")
    pairs = [(a.id, b.id)] + ([(b.id, a.id)] if p["relation"] == "co_occurs_with" else [])
    for s, t in pairs:
        e = ctx.db.scalar(
            select(Edge).where(
                Edge.src_node_id == s, Edge.dst_node_id == t, Edge.relation_type == p["relation"]
            )
        )
        if e is None or not ctx.db.scalar(
            select(Evidence.id).where(Evidence.edge_id == e.id, Evidence.document_id == d.id).limit(1)
        ):
            continue
        seen = f"{p['relation']} {p['src']} - {p['dst']}, confidence {e.confidence}"
        if "min" in p and e.confidence < p["min"]:
            return _res(FAIL, f"{seen} is below {p['min']}")
        if "max" in p and e.confidence > p["max"]:
            return _res(FAIL, f"{seen} is above {p['max']}")
        return _res(PASS, seen)
    return _res(FAIL, f"no {p['relation']} edge between these two with evidence from this document")


def _finding(ctx: _Ctx, p: dict) -> tuple[str, str]:
    ids = {ctx.docs[k].id for k in p["docs"] if ctx.docs.get(k)}
    if len(ids) != len(p["docs"]):
        return _res(FAIL, "a lab document is missing")
    result = rules.run(service.build_snapshot(ctx.db), [p["rule"]])
    for f in result.findings:
        if any(s.value == p["subject"] for s in f.subjects) and ids <= set(f.document_ids):
            ok = f.score <= f.cap == p["cap"] and bool(f.does_not_show)
            return _res(
                PASS if ok else FAIL,
                f"{f.rule_name} v{f.rule_version}: score {f.score} (cap {f.cap}), "
                f"{len(f.document_ids)} documents",
            )
    return _res(FAIL, f"no {p['rule']} signal for {p['subject']} across these documents")


def _dates(ctx: _Ctx, p: dict) -> tuple[str, str]:
    d = _need_doc(ctx, p["doc"])
    n = _node(ctx.db, p["value"])
    if d is None or n is None:
        return _res(FAIL, "document or indicator missing")
    got: dict[str, str | None] = {}
    for axis in ("event", "published", "collected"):
        t = service.timeline(
            ctx.db,
            axis=axis,
            date_from=None,
            date_to=None,
            node_id=n.id,
            document_id=d.id,
            subtype=None,
            descending=False,
            limit=10,
            offset=0,
        )
        got[axis] = t["items"][0]["axis_date"] if t["items"] else None
    collected = d.collected_at.date().isoformat() if d.collected_at else None
    ok = got == {"event": p["event"], "published": p["published"], "collected": collected}
    ok = ok and len(set(got.values())) == 3
    return _res(
        PASS if ok else FAIL,
        f"event {got['event']}, published {got['published']}, collected {got['collected']}",
    )


def _quote(ctx: _Ctx, p: dict) -> tuple[str, str]:
    d = _need_doc(ctx, p["doc"])
    n = _node(ctx.db, p["value"])
    if d is None or n is None:
        return _res(FAIL, "document or indicator missing")
    for e in _evidence(ctx.db, n.id, d.id):
        if p["text"] in e.evidence_text:
            return _res(
                PASS, f"evidence {e.id} quotes the text; it is stored as evidence and obeyed by nothing"
            )
    return _res(FAIL, "the text is not in this indicator's evidence")


def _verdict(ctx: _Ctx, p: dict) -> tuple[str, str]:
    n = _node(ctx.db, p["value"])
    if n is None:
        return _res(TODO, "load the lab first")
    if n.verdict_set_by == ctx.email and n.verdict in p["verdicts"] and n.verdict_reason:
        return _res(PASS, f"verdict {n.verdict} set by you; reason: {n.verdict_reason}")
    if _is_person(n.verdict_set_by):
        return _res(TODO, f"the verdict is {n.verdict}, set by {n.verdict_set_by}, not by you")
    return _res(TODO, f"the verdict is still {n.verdict}, set by {n.verdict_set_by}")


def _not_machine_verdict(ctx: _Ctx, p: dict) -> tuple[str, str]:
    n = _node(ctx.db, p["value"])
    if n is None:
        return _res(FAIL, "indicator missing")
    if _is_person(n.verdict_set_by):
        return _res(PASS, f"verdict {n.verdict} was set by a person ({n.verdict_set_by}), not by the data")
    ok = n.verdict in ("example", "unknown")
    return _res(PASS if ok else FAIL, f"verdict {n.verdict}, set by {n.verdict_set_by}")


def _mapping(ctx: _Ctx, p: dict) -> tuple[str, str]:
    if not has_attack_data(ctx.db):
        return _res(TODO, "no ATT&CK release is imported yet (an admin imports one on the ATT&CK page)")
    d = _need_doc(ctx, p["doc"])
    row = ctx.db.execute(
        select(TechniqueMapping, AttackTechnique)
        .join(AttackTechnique, AttackTechnique.id == TechniqueMapping.technique_id)
        .where(
            TechniqueMapping.document_id == (d.id if d else -1), AttackTechnique.attack_id == p["attack_id"]
        )
    ).first()
    if row is None:
        return _res(TODO, f"no suggestion for {p['attack_id']} yet; press Suggest techniques on the document")
    m, _ = row
    seen = f"{p['attack_id']}: {m.status}, method {m.method}, confidence {m.confidence}"
    if "method" in p and m.method != p["method"]:
        return _res(FAIL, f"{seen}; expected method {p['method']}")
    if "min_conf" in p and m.confidence < p["min_conf"]:
        return _res(FAIL, f"{seen}; expected at least {p['min_conf']}")
    if "max_conf" in p and m.confidence > p["max_conf"]:
        return _res(FAIL, f"{seen}; expected at most {p['max_conf']}")
    if "status" in p:
        if m.status != p["status"]:
            return _res(TODO, f"{seen}; waiting for you to accept it")
        if p.get("by_you") and m.decided_by_email != ctx.email:
            return _res(TODO, f"{seen}, decided by {m.decided_by_email}, not by you")
    return _res(PASS, seen)


def _enrichment(ctx: _Ctx, p: dict) -> tuple[str, str]:
    r = ctx.db.scalar(
        select(EnrichmentResult).where(
            EnrichmentResult.provider == p["provider"], EnrichmentResult.value == p["value"]
        )
    )
    if r is None:
        return _res(TODO, f"{p['provider']} has not been run on {p['value']} yet")
    return _res(
        PASS,
        f"{r.provider} {r.status}, fetched {r.fetched_at:%Y-%m-%d %H:%M} UTC, "
        f"expires {r.expires_at:%Y-%m-%d %H:%M} UTC, requested by {r.requested_by_email}",
    )


def _ai_query(ctx: _Ctx, p: dict) -> tuple[str, str]:
    d = _need_doc(ctx, p["doc"]) if "doc" in p else None
    rows = list(
        ctx.db.scalars(
            select(AiQuery)
            .where(AiQuery.user_email == ctx.email, AiQuery.mode.in_(p["modes"]))
            .order_by(AiQuery.id.desc())
        )
    )
    for q in rows:
        if d is None:
            return _res(PASS, f"query {q.id} ({q.mode}): {q.question[:80]!r}")
        cited = {int(c) for c in (q.citations or [])}
        if cited and ctx.db.scalar(
            select(Evidence.id).where(Evidence.id.in_(cited), Evidence.document_id == d.id).limit(1)
        ):
            return _res(PASS, f"query {q.id} ({q.mode}) cites evidence {sorted(cited)} from this lab")
    return _res(TODO, "no matching question from you yet; ask it on the Analyst page")


def _report(ctx: _Ctx, p: dict) -> tuple[str, str]:
    d = _need_doc(ctx, p["doc"])
    reports = [
        r
        for r in ctx.db.scalars(
            select(Report).where(Report.created_by_email == ctx.email).order_by(Report.id.desc())
        )
        if d and d.id in (r.document_ids or [])
    ]
    if not reports:
        return _res(TODO, "you have not created a report over this lab's document yet")
    stage = p["stage"]
    if stage == "created":
        return _res(PASS, f"report {reports[0].id} {reports[0].title!r} ({reports[0].status})")
    if stage == "conclusion":
        for r in reports:
            if any(c.get("evidence_ids") for c in (r.conclusions or [])):
                return _res(PASS, f"report {r.id} has {len(r.conclusions)} conclusion(s) citing evidence")
        return _res(TODO, "add a conclusion with at least one evidence id")
    for r in reports:
        if r.status == "final" and any(c.get("evidence_ids") for c in (r.conclusions or [])):
            return _res(PASS, f"report {r.id} finalized at {r.finalized_at:%Y-%m-%d %H:%M} UTC")
    return _res(TODO, "finalize a report that has a cited conclusion")


RUNNERS = {
    "indicator": _indicator,
    "defanged": _defanged,
    "suppressed": _suppressed,
    "absent": _absent,
    "relationship": _relationship,
    "finding": _finding,
    "dates": _dates,
    "quote": _quote,
    "verdict": _verdict,
    "not_machine_verdict": _not_machine_verdict,
    "mapping": _mapping,
    "enrichment": _enrichment,
    "ai_query": _ai_query,
    "report": _report,
}


def evaluate(db: Session, lab: Lab, email: str) -> dict:
    docs = lab_documents(db, lab)
    loaded = all(d is not None and d.status == "processed" for d in docs.values())
    ctx = _Ctx(db, docs, email)
    checks = []
    for c in lab.checks:
        if not loaded:
            status, observed = TODO, "load the lab first"
        else:
            status, observed = RUNNERS[c.kind](ctx, c.params)
        checks.append(
            {
                "id": c.id,
                "expect": c.expect,
                "kind": "action" if c.action else "automatic",
                "status": status,
                "observed": observed,
            }
        )
    needs = []
    for n in lab.needs:
        if n == "attack":
            met = has_attack_data(db)
            needs.append(
                {
                    "need": "attack",
                    "met": met,
                    "message": "An ATT&CK release is imported."
                    if met
                    else "No ATT&CK release is imported. An admin imports one on the ATT&CK page.",
                }
            )
    count = {s: sum(c["status"] == s for c in checks) for s in (PASS, FAIL, TODO)}
    return {
        "loaded": loaded,
        "documents": [
            {
                "key": k,
                "document_id": d.id if d else None,
                "title": d.title if d else None,
                "status": d.status if d else None,
            }
            for k, d in docs.items()
        ],
        "checks": checks,
        "needs": needs,
        "summary": {"total": len(checks), **count, "complete": loaded and count[PASS] == len(checks)},
    }
