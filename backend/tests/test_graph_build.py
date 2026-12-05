from __future__ import annotations

from datetime import UTC, datetime

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.db.models import Edge, Evidence, IngestionLog, Node
from app.extraction import extract

from .conftest import client_for
from .test_ingestion_api import upload


@pytest.fixture()
def analyst(app):
    c = client_for(app, "analyst@example.com", "analyst")
    yield c
    c.close()


@pytest.fixture()
def admin(app):
    c = client_for(app, "admin@example.com", "admin")
    yield c
    c.close()


def edge_map(db) -> dict[tuple[str, str, str], Edge]:
    db.expire_all()
    names = {n.id: n.canonical_value for n in db.scalars(select(Node))}
    return {
        (e.relation_type, names[e.src_node_id], names[e.dst_node_id]): e for e in db.scalars(select(Edge))
    }


def test_ingesting_a_report_creates_structural_and_cooccurrence_edges(analyst, db):
    upload(
        analyst,
        "Loader contacts hxxp://evil[.]example[.]net/g and 203.0.113.45 daily.\n",
        published_at="2026-02-01",
    )
    got = edge_map(db)
    conf = {
        (i.type, i.value): i.confidence
        for i in extract("Loader contacts hxxp://evil[.]example[.]net/g and 203.0.113.45 daily.\n").indicators
    }
    assert set(got) == {
        ("url_host", "http://evil.example.net/g", "evil.example.net"),
        ("co_occurs_with", "203.0.113.45", "http://evil.example.net/g"),
    }
    structural = got[("url_host", "http://evil.example.net/g", "evil.example.net")]
    assert structural.confidence == min(
        conf[("url", "http://evil.example.net/g")], conf[("domain", "evil.example.net")], 0.99
    )
    assert structural.first_seen == structural.last_seen
    assert structural.first_seen == datetime(2026, 2, 1, tzinfo=UTC)
    assert "contains the host evil.example.net" in structural.explanation
    assert "does not say whether either is malicious" in structural.explanation
    co = got[("co_occurs_with", "203.0.113.45", "http://evil.example.net/g")]
    low = min(conf[("url", "http://evil.example.net/g")], conf[("ipv4", "203.0.113.45")])
    assert co.confidence == round(0.40 * low, 3) and co.confidence < 0.5
    assert "correlation signal only" in co.explanation and "same actor" in co.explanation


def test_every_edge_has_evidence_pointing_at_both_endpoints(analyst, db):
    upload(analyst, "a bob@mail-example.org wrote from 198.51.100.7 today")
    db.expire_all()
    for edge in db.scalars(select(Edge)):
        assert edge.evidence and edge.explanation and 0 < edge.confidence <= 1
        for ev in edge.evidence:
            assert ev.document_id and ev.extracted_by == "graph:v1" and ev.node_id is None
            assert {"src", "dst"} <= set(ev.location)


def test_second_document_strengthens_the_same_edge_instead_of_duplicating_it(analyst, db):
    upload(analyst, "report one: 203.0.113.45 evil.example.net", published_at="2026-01-10")
    first = next(iter(edge_map(db).values())).confidence
    upload(analyst, "report two also notes evil.example.net and 203.0.113.45", published_at="2026-03-10")
    (edge,) = edge_map(db).values()
    assert db.scalar(select(Edge.id).where(Edge.id == edge.id)) == edge.id and db.query(Edge).count() == 1
    assert edge.confidence == round(first + 0.15, 3)  # seen in two independent documents
    assert edge.first_seen == datetime(2026, 1, 10, tzinfo=UTC) and edge.last_seen == datetime(
        2026, 3, 10, tzinfo=UTC
    )
    assert "2 documents, 2 passages" in edge.explanation
    assert db.query(Evidence).filter(Evidence.edge_id == edge.id).count() == 2


def test_cooccurrence_confidence_never_exceeds_the_cap(analyst, db):
    for i in range(4):
        upload(analyst, f"doc {i}: 203.0.113.45 evil.example.net same line")
    (edge,) = edge_map(db).values()
    assert edge.confidence <= 0.6


def test_deleting_one_document_recomputes_the_edge_from_what_remains(analyst, admin, db):
    a = upload(analyst, "one: 203.0.113.45 evil.example.net", published_at="2026-01-10").json()["id"]
    upload(analyst, "two: 203.0.113.45 evil.example.net again", published_at="2026-03-10")
    assert admin.delete(f"/api/documents/{a}").json()["edges_deleted"] == 0
    (edge,) = edge_map(db).values()
    assert edge.confidence == round(0.40 * 0.85, 3)  # bonus gone with the second document
    assert edge.first_seen == edge.last_seen == datetime(2026, 3, 10, tzinfo=UTC)
    assert "1 document, 1 passage" in edge.explanation


def test_deleting_the_last_document_removes_edges_and_their_nodes(analyst, admin, db):
    a = upload(analyst, "x 203.0.113.45 evil.example.net").json()["id"]
    out = admin.delete(f"/api/documents/{a}").json()
    assert out["edges_deleted"] == 1 and out["indicators_deleted"] == 2
    assert db.query(Edge).count() == 0 and db.query(Node).count() == 0 and db.query(Evidence).count() == 0


def test_ioc_lists_do_not_become_cliques_and_the_skip_is_logged(analyst, db):
    doc = upload(analyst, "\n".join(f"198.51.100.{i}" for i in range(1, 20)) + "\n").json()["id"]
    assert db.query(Edge).count() == 0
    d = analyst.get(f"/api/documents/{doc}").json()
    assert d["extraction"]["graph"]["dense_paragraphs_skipped"] == 1
    log = next(e for e in d["log"] if e["stage"] == "build_graph")
    assert log["outcome"] == "warn" and "indicator-list paragraphs not linked" in log["detail"]


def test_graph_summary_is_recorded_on_the_document(analyst):
    doc = upload(analyst, "203.0.113.45 evil.example.net").json()["id"]
    g = analyst.get(f"/api/documents/{doc}").json()["extraction"]["graph"]
    assert g["edges_created"] == 1 and g["edge_evidence_rows"] == 1


def test_a_failure_while_building_the_graph_leaves_nothing_half_stored(analyst, db, monkeypatch):
    import app.ingestion.pipeline as pipeline

    def boom(*a, **k):
        raise RuntimeError("graph exploded at /srv/secret")

    monkeypatch.setattr(pipeline, "build_edges", boom)
    doc = upload(analyst, "203.0.113.45 evil.example.net").json()["id"]
    d = analyst.get(f"/api/documents/{doc}").json()
    assert d["status"] == "failed" and "secret" not in str(d)
    assert db.query(Node).count() == 0 and db.query(Edge).count() == 0 and db.query(Evidence).count() == 0
    assert db.query(IngestionLog).filter_by(document_id=doc, stage="build_graph").count() == 0


def test_database_refuses_self_loops_and_duplicate_edges(analyst, db):
    upload(analyst, "203.0.113.45 evil.example.net")
    edge = db.scalar(select(Edge))
    db.add(
        Edge(src_node_id=edge.src_node_id, dst_node_id=edge.src_node_id, relation_type="x", confidence=0.1)
    )
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()
    db.add(
        Edge(
            src_node_id=edge.src_node_id,
            dst_node_id=edge.dst_node_id,
            relation_type=edge.relation_type,
            confidence=0.1,
        )
    )
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_dashboard_edge_count_comes_from_real_rows(analyst):
    assert analyst.get("/api/dashboard/stats").json()["counts"]["edges"] == 0
    upload(analyst, "203.0.113.45 evil.example.net")
    assert analyst.get("/api/dashboard/stats").json()["counts"]["edges"] == 1


def test_pdf_edge_evidence_records_the_page(analyst, db):
    from .helpers import make_pdf

    upload(analyst, make_pdf(["intro", "page two: 203.0.113.45 evil.example.net"]), "r.pdf")
    ev = db.scalar(select(Evidence).where(Evidence.edge_id.is_not(None)))
    assert ev.location["page"] == 2
