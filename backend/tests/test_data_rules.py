from __future__ import annotations

from datetime import UTC, datetime

import pytest
from sqlalchemy.exc import IntegrityError

from app.core.verdicts import VerdictError, set_node_verdict
from app.db.models import Document, Edge, Evidence, Node

from .conftest import PASSWORD, login, make_user


def _node(db, value="198.51.100.7", **kw):
    n = Node(type="ioc", subtype="ipv4", canonical_value=value, **kw)
    db.add(n)
    db.commit()
    return n


def test_dashboard_is_all_zero_on_empty_database(admin_client):
    body = admin_client.get("/api/dashboard/stats").json()
    assert body["counts"] == {"documents": 0, "iocs": 0, "nodes": 0, "edges": 0, "evidence": 0}
    assert body["ioc_verdicts"] == {k: 0 for k in ["malicious", "suspicious", "benign", "example", "unknown"]}
    assert body["simulated_nodes"] == 0 and body["simulated_documents"] == 0


def test_dashboard_counts_come_from_real_rows(app, db, admin_client):
    a = _node(db, "198.51.100.7", simulated=True)
    b = _node(db, "203.0.113.9")
    db.add(Node(type="actor", canonical_value="SIM-ACTOR", simulated=True))
    doc = Document(title="SIMULATED report", source_type="upload", simulated=True)
    db.add(doc)
    db.commit()
    edge = Edge(src_node_id=a.id, dst_node_id=b.id, relation_type="communicates_with", confidence=0.4)
    db.add(edge)
    db.add(Evidence(node_id=a.id, document_id=doc.id, evidence_text="seen in report", extracted_by="test"))
    db.commit()
    set_node_verdict(db, b, "example", "documentation range")
    body = admin_client.get("/api/dashboard/stats").json()
    assert body["counts"] == {"documents": 1, "iocs": 2, "nodes": 3, "edges": 1, "evidence": 1}
    assert body["ioc_verdicts"]["example"] == 1 and body["ioc_verdicts"]["unknown"] == 1
    assert body["simulated_nodes"] == 2 and body["simulated_documents"] == 1


def test_malicious_requires_reason_and_cited_evidence_of_this_node(db):
    n = _node(db)
    other = _node(db, "203.0.113.2")
    with pytest.raises(VerdictError, match="citing at least one"):
        set_node_verdict(db, n, "malicious", "looks bad")  # nothing cited
    blank = Evidence(node_id=n.id, evidence_text="", extracted_by="test")
    good = Evidence(node_id=n.id, evidence_text="C2 beacon observed in report", extracted_by="test")
    foreign = Evidence(node_id=other.id, evidence_text="belongs to another indicator", extracted_by="test")
    db.add_all([blank, good, foreign])
    db.commit()
    with pytest.raises(VerdictError, match="does not belong"):
        set_node_verdict(db, n, "malicious", "cited the wrong one", [foreign.id])
    with pytest.raises(VerdictError, match="does not belong"):
        set_node_verdict(db, n, "malicious", "blank evidence does not count", [blank.id])
    with pytest.raises(VerdictError, match="does not belong"):
        set_node_verdict(db, n, "malicious", "no such record", [99999])
    with pytest.raises(VerdictError, match="written reason"):
        set_node_verdict(db, n, "malicious", "  ", [good.id])
    set_node_verdict(db, n, "malicious", "Report states this IP served the payload", [good.id], set_by="a@example.com")
    assert n.verdict == "malicious" and n.verdict_evidence_ids == [good.id]
    assert n.verdict_set_by == "a@example.com" and n.verdict_set_at is not None


def test_suspicious_and_benign_need_a_reason_and_other_verdicts_clear_citations(db):
    n = _node(db)
    ev = Evidence(node_id=n.id, evidence_text="seen", extracted_by="test")
    db.add(ev)
    db.commit()
    for v in ("suspicious", "benign"):
        with pytest.raises(VerdictError, match="written reason"):
            set_node_verdict(db, n, v, None)
    set_node_verdict(db, n, "malicious", "why", [ev.id])
    set_node_verdict(db, n, "unknown", None)
    assert n.verdict == "unknown" and n.verdict_evidence_ids is None and n.verdict_reason is None
    set_node_verdict(db, n, "example", None)
    assert n.verdict == "example"


def test_verdict_vocabulary_is_enforced(db):
    n = _node(db)
    with pytest.raises(ValueError):
        set_node_verdict(db, n, "evil", "x")
    n.verdict = "evil"  # bypassing the service is still stopped by the DB constraint
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_new_nodes_default_to_unknown(db):
    assert _node(db).verdict == "unknown"


def test_evidence_must_have_exactly_one_subject(db):
    n = _node(db)
    with pytest.raises(IntegrityError):
        db.add(Evidence(evidence_text="orphan", extracted_by="t"))
        db.commit()
    db.rollback()
    m = _node(db, "203.0.113.1")
    e = Edge(src_node_id=n.id, dst_node_id=m.id, relation_type="related")
    db.add(e)
    db.commit()
    with pytest.raises(IntegrityError):
        db.add(Evidence(node_id=n.id, edge_id=e.id, evidence_text="both", extracted_by="t"))
        db.commit()
    db.rollback()


def test_confidence_must_be_between_zero_and_one(db):
    n = _node(db)
    with pytest.raises(IntegrityError):
        db.add(Evidence(node_id=n.id, evidence_text="x", extracted_by="t", confidence=1.5))
        db.commit()
    db.rollback()


def test_duplicate_node_type_and_value_rejected(db):
    _node(db, "198.51.100.7")
    with pytest.raises(IntegrityError):
        _node(db, "198.51.100.7")
    db.rollback()


def test_datetimes_roundtrip_as_utc_and_naive_is_rejected(db):
    d = Document(title="t", source_type="upload", published_at=datetime(2026, 1, 2, 3, 4, tzinfo=UTC))
    db.add(d)
    db.commit()
    db.expire_all()
    got = db.get(Document, d.id)
    assert got.published_at == datetime(2026, 1, 2, 3, 4, tzinfo=UTC)
    assert got.collected_at.tzinfo is not None
    db.add(Document(title="bad", source_type="upload", published_at=datetime(2026, 1, 1)))
    with pytest.raises(Exception):  # noqa: B017 - SQLAlchemy wraps the ValueError
        db.commit()
    db.rollback()


def test_deleting_a_node_removes_its_evidence(db):
    n = _node(db)
    db.add(Evidence(node_id=n.id, evidence_text="x", extracted_by="t"))
    db.commit()
    db.delete(n)
    db.commit()
    assert db.query(Evidence).count() == 0


def test_viewer_sees_dashboard(app, client):
    make_user(app, "v@example.com", "viewer")
    login(client, "v@example.com", PASSWORD)
    assert client.get("/api/dashboard/stats").status_code == 200
