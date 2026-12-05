from __future__ import annotations

import pytest
from sqlalchemy import select

from app.db.models import AuditLog, Document, Evidence, Node, TechniqueMapping

from .attack_fixture import TECHNIQUES, make_bundle
from .conftest import client_for, make_settings
from .test_ingestion_api import REPORT, upload

BUNDLE = make_bundle("1.0")
TEXT = (
    "SIMULATED write-up. Initial access used Spearphishing Attachment (T1566.001). "
    "The lure ran PowerShell and cited T1059.001. T9999 is not real. Also Duplicate Name Example."
)


@pytest.fixture()
def admin(app):
    c = client_for(app, "admin@example.com", "admin")
    yield c
    c.close()


@pytest.fixture()
def analyst(app):
    c = client_for(app, "analyst@example.com", "analyst")
    yield c
    c.close()


@pytest.fixture()
def viewer(app):
    c = client_for(app, "viewer@example.com", "viewer")
    yield c
    c.close()


def load(c, raw=BUNDLE, name="enterprise-attack.json", **params):
    return c.post("/api/attack/import", files={"file": (name, raw)}, params=params)


def make_doc(db, text=TEXT, simulated=True) -> int:
    doc = Document(title="Doc", source_type="upload", status="processed", text=text, simulated=simulated)
    db.add(doc)
    db.commit()
    return doc.id


# ------------------------------------------------------------------ import and reference data
def test_status_before_and_after_import(admin, viewer):
    s = viewer.get("/api/attack/status").json()
    assert s["loaded"] is False and s["techniques"] == 0 and s["current"] == []
    assert load(admin).status_code == 200
    s = viewer.get("/api/attack/status").json()
    assert s["loaded"] and s["current"][0]["version"] == "1.0"
    assert (s["techniques"], s["subtechniques"], s["inactive"], s["tactics"]) == (4, 5, 2, 2)
    assert "MITRE ATT&CK" in s["attribution"]


def test_only_admins_import_and_csrf_is_required(app, analyst, viewer, raw_client, admin):
    assert load(analyst).status_code == 403
    assert load(viewer).status_code == 403
    assert raw_client.post("/api/attack/import", files={"file": ("x.json", BUNDLE)}).status_code in (401, 403)
    assert load(admin).status_code == 200


def test_import_response_duplicate_and_audit(admin, db):
    first = load(admin).json()
    assert first["created"] and first["version"]["imported_by_email"] == "admin@example.com"
    assert first["version"]["stats"]["added"] == len(TECHNIQUES)
    again = load(admin).json()
    assert not again["created"] and again["version"]["id"] == first["version"]["id"]
    db.expire_all()
    actions = [a.action for a in db.scalars(select(AuditLog).order_by(AuditLog.id))]
    assert "attack.import" in actions and "attack.import_duplicate" in actions
    assert len(admin.get("/api/attack/versions").json()) == 1


def test_bad_files_and_older_releases(admin, db):
    r = load(admin, b"not json")
    assert r.status_code == 422 and "not valid JSON" in r.json()["detail"]
    assert load(admin, make_bundle("2.0")).status_code == 200
    r = load(admin, make_bundle("1.0"))
    assert r.status_code == 409 and "2.0 is already loaded" in r.json()["detail"]
    assert load(admin, make_bundle("1.0"), allow_older="true").status_code == 200
    db.expire_all()
    assert "attack.import_rejected" in [a.action for a in db.scalars(select(AuditLog))]


def test_oversize_import_is_refused(tmp_path):
    from fastapi.testclient import TestClient

    from app.db.base import Base
    from app.main import create_app

    app = create_app(make_settings(data_dir=str(tmp_path), attack_max_bytes=1000))
    Base.metadata.create_all(app.state.engine)
    c = client_for(app, "admin@example.com", "admin")
    assert isinstance(c, TestClient)
    assert load(c).status_code == 413


def test_technique_listing_filters_paging_and_search(admin, viewer):
    load(admin)
    page = viewer.get("/api/attack/techniques", params={"limit": 3}).json()
    assert page["total"] == 7 and len(page["items"]) == 3  # deprecated/revoked hidden by default
    ids = lambda **p: [t["attack_id"] for t in viewer.get("/api/attack/techniques", params=p).json()["items"]]  # noqa: E731
    assert ids(subtechniques="false") == ["T1059", "T1566"]
    assert ids(tactic="initial-access") == ["T1566", "T1566.001"]
    assert ids(platform="Windows", tactic="execution") == [
        "T1053.002",
        "T1059",
        "T1059.001",
        "T9001.001",
        "T9002.001",
    ]
    assert ids(platform="macOS") == []
    assert ids(q="power") == ["T1059.001"]
    assert ids(q="t1566.0") == ["T1566.001"]
    assert ids(include_inactive="true", q="Indicator") == ["T1070"]
    assert ids(q="%") == []  # LIKE wildcards are escaped
    assert ids(q="_") == []
    assert viewer.get("/api/attack/techniques", params={"limit": 0}).status_code == 422


def test_technique_detail_and_tactics(admin, viewer):
    load(admin)
    d = viewer.get("/api/attack/techniques/t1566.001").json()
    assert d["name"] == "Spearphishing Attachment" and d["parent_attack_id"] == "T1566"
    assert "Citation" not in d["description"] and d["accepted_documents"] == 0
    assert viewer.get("/api/attack/techniques/T0000").status_code == 404
    assert [t["attack_id"] for t in viewer.get("/api/attack/tactics").json()] == ["TA0001", "TA0002"]


def test_anonymous_users_cannot_read_attack_data(raw_client):
    for path in ("/api/attack/status", "/api/attack/techniques", "/api/attack/mappings"):
        assert raw_client.get(path).status_code == 401


# ------------------------------------------------------------------ mapping workflow
def suggestions(c, **params):
    return {m["attack_id"]: m for m in c.get("/api/attack/mappings", params=params).json()["items"]}


def test_suggesting_requires_loaded_data_and_a_processed_document(admin, analyst, viewer, db):
    doc_id = make_doc(db)
    assert analyst.post(f"/api/attack/documents/{doc_id}/suggest").status_code == 409  # nothing loaded
    load(admin)
    assert viewer.post(f"/api/attack/documents/{doc_id}/suggest").status_code == 403
    assert analyst.post("/api/attack/documents/999/suggest").status_code == 404
    pending = Document(title="p", source_type="upload", status="pending")
    db.add(pending)
    db.commit()
    assert analyst.post(f"/api/attack/documents/{pending.id}/suggest").status_code == 409


def test_suggestions_have_exact_confidence_method_and_quoted_evidence(admin, analyst, viewer, db):
    doc_id = make_doc(db)
    load(admin)
    out = analyst.post(f"/api/attack/documents/{doc_id}/suggest").json()
    assert (out["created"], out["refreshed"], out["kept_decisions"], out["attack_version"]) == (
        4,
        0,
        0,
        "1.0",
    )
    assert out["ignored"] == [{"what": "T9999", "reason": "not an ATT&CK ID in the loaded release"}]
    got = suggestions(viewer, document_id=doc_id)
    assert {k: (v["method"], v["confidence"], v["status"]) for k, v in got.items()} == {
        "T1566.001": ("attack_id+name", 0.95, "suggested"),
        "T1059.001": ("attack_id+name", 0.95, "suggested"),
        "T9001.001": ("name_ambiguous", 0.20, "suggested"),
        "T9002.001": ("name_ambiguous", 0.20, "suggested"),
    }
    m = got["T1566.001"]
    assert m["technique_name"] == "Spearphishing Attachment" and m["attack_version"] == "1.0"
    assert m["document_title"] == "Doc" and m["document_simulated"] is True
    assert m["location"] == {"start": 40, "end": 64, "mentions": 2}
    assert TEXT[40:64] == "Spearphishing Attachment"
    assert "Spearphishing Attachment (T1566.001)" in m["evidence_text"]
    assert "not proof" in m["explanation"]
    # ordered by confidence, so the strongest suggestions come first
    order = [i["attack_id"] for i in viewer.get("/api/attack/mappings").json()["items"]]
    assert order[-2:] == ["T9001.001", "T9002.001"]


def test_decisions_need_analyst_role_and_are_audited(admin, analyst, viewer, db):
    doc_id = make_doc(db)
    load(admin)
    analyst.post(f"/api/attack/documents/{doc_id}/suggest")
    mid = suggestions(viewer)["T1566.001"]["id"]
    assert viewer.post(f"/api/attack/mappings/{mid}/decision", json={"decision": "accept"}).status_code == 403
    assert analyst.post("/api/attack/mappings/9999/decision", json={"decision": "accept"}).status_code == 404
    assert analyst.post(f"/api/attack/mappings/{mid}/decision", json={"decision": "maybe"}).status_code == 422
    assert (
        analyst.post(
            f"/api/attack/mappings/{mid}/decision", json={"decision": "accept", "note": "x" * 1001}
        ).status_code
        == 422
    )
    r = analyst.post(
        f"/api/attack/mappings/{mid}/decision", json={"decision": "accept", "note": "matches section 2"}
    )
    assert r.status_code == 200
    body = r.json()
    assert (body["status"], body["decided_by_email"], body["note"]) == (
        "accepted",
        "analyst@example.com",
        "matches section 2",
    )
    assert body["decided_at"]
    db.expire_all()
    log = [a for a in db.scalars(select(AuditLog)) if a.action == "attack.mapping_accept"]
    assert len(log) == 1 and log[0].target == f"mapping:{mid}" and "T1566.001" in log[0].detail


def test_accepting_creates_a_technique_node_with_quoted_evidence(admin, analyst, db):
    doc_id = make_doc(db)
    load(admin)
    analyst.post(f"/api/attack/documents/{doc_id}/suggest")
    assert db.scalar(select(Node).where(Node.type == "technique")) is None  # suggestions alone add nothing
    mid = suggestions(analyst)["T1566.001"]["id"]
    analyst.post(f"/api/attack/mappings/{mid}/decision", json={"decision": "accept"})
    db.expire_all()
    node = db.scalar(select(Node).where(Node.type == "technique"))
    assert (node.canonical_value, node.display_name, node.subtype, node.verdict) == (
        "T1566.001",
        "Spearphishing Attachment",
        "attack",
        "unknown",
    )
    assert node.simulated is True  # derived only from a SIMULATED document
    ev = db.scalars(select(Evidence).where(Evidence.node_id == node.id)).all()
    assert len(ev) == 1 and ev[0].document_id == doc_id and ev[0].extracted_by == "attack-map:v1"
    assert ev[0].confidence == 0.95 and ev[0].location["mapping_id"] == mid
    assert "Spearphishing Attachment (T1566.001)" in ev[0].evidence_text
    # accepting twice does not duplicate evidence
    analyst.post(f"/api/attack/mappings/{mid}/decision", json={"decision": "accept"})
    assert len(db.scalars(select(Evidence).where(Evidence.node_id == node.id)).all()) == 1
    assert analyst.get("/api/attack/techniques/T1566.001").json()["accepted_documents"] == 1


def test_technique_node_appears_in_the_graph_api(admin, analyst, db):
    doc_id = make_doc(db)
    load(admin)
    analyst.post(f"/api/attack/documents/{doc_id}/suggest")
    analyst.post(
        f"/api/attack/mappings/{suggestions(analyst)['T1059.001']['id']}/decision",
        json={"decision": "accept"},
    )
    nodes = analyst.get("/api/graph/nodes").json()["items"]
    assert [
        (n["type"], n["subtype"], n["value"], n["degree"]) for n in nodes if n["type"] == "technique"
    ] == [("technique", "attack", "T1059.001", 0)]


def test_rejecting_and_reopening_withdraw_the_node(admin, analyst, db):
    doc_id = make_doc(db)
    load(admin)
    analyst.post(f"/api/attack/documents/{doc_id}/suggest")
    mid = suggestions(analyst)["T1566.001"]["id"]
    analyst.post(f"/api/attack/mappings/{mid}/decision", json={"decision": "accept"})
    r = analyst.post(
        f"/api/attack/mappings/{mid}/decision", json={"decision": "reject", "note": "negated in text"}
    )
    assert r.json()["status"] == "rejected" and r.json()["note"] == "negated in text"
    db.expire_all()
    assert db.scalar(select(Node).where(Node.type == "technique")) is None
    assert db.scalar(select(Evidence).where(Evidence.extracted_by == "attack-map:v1")) is None
    analyst.post(f"/api/attack/mappings/{mid}/decision", json={"decision": "accept"})
    r = analyst.post(f"/api/attack/mappings/{mid}/decision", json={"decision": "reopen"})
    body = r.json()
    assert (body["status"], body["decided_by_email"], body["decided_at"], body["note"]) == (
        "suggested",
        None,
        None,
        None,
    )
    db.expire_all()
    assert db.scalar(select(Node).where(Node.type == "technique")) is None


def test_two_documents_share_one_node_until_both_are_withdrawn(admin, analyst, db):
    d1, d2 = make_doc(db), make_doc(db)
    load(admin)
    for d in (d1, d2):
        analyst.post(f"/api/attack/documents/{d}/suggest")
    ids = [
        m["id"]
        for m in analyst.get("/api/attack/mappings", params={"attack_id": "t1566.001"}).json()["items"]
    ]
    assert len(ids) == 2
    for mid in ids:
        analyst.post(f"/api/attack/mappings/{mid}/decision", json={"decision": "accept"})
    db.expire_all()
    node = db.scalar(select(Node).where(Node.type == "technique"))
    assert len(db.scalars(select(Evidence).where(Evidence.node_id == node.id)).all()) == 2
    analyst.post(f"/api/attack/mappings/{ids[0]}/decision", json={"decision": "reject"})
    db.expire_all()
    assert len(db.scalars(select(Evidence).where(Evidence.node_id == node.id)).all()) == 1
    analyst.post(f"/api/attack/mappings/{ids[1]}/decision", json={"decision": "reject"})
    db.expire_all()
    assert db.scalar(select(Node).where(Node.type == "technique")) is None


def test_running_suggestions_again_never_overwrites_an_analyst_decision(admin, analyst, db):
    doc_id = make_doc(db)
    load(admin)
    analyst.post(f"/api/attack/documents/{doc_id}/suggest")
    got = suggestions(analyst)
    analyst.post(f"/api/attack/mappings/{got['T1566.001']['id']}/decision", json={"decision": "accept"})
    analyst.post(f"/api/attack/mappings/{got['T1059.001']['id']}/decision", json={"decision": "reject"})
    again = analyst.post(f"/api/attack/documents/{doc_id}/suggest").json()
    assert (again["created"], again["refreshed"], again["kept_decisions"]) == (0, 2, 2)
    after = suggestions(analyst)
    assert after["T1566.001"]["status"] == "accepted" and after["T1059.001"]["status"] == "rejected"
    assert {m["status"] for m in suggestions(analyst, status="suggested").values()} == {"suggested"}
    assert set(suggestions(analyst, status="rejected")) == {"T1059.001"}


def test_deleting_a_document_removes_its_mappings_and_technique_nodes(admin, analyst, db):
    doc_id = make_doc(db)
    load(admin)
    analyst.post(f"/api/attack/documents/{doc_id}/suggest")
    analyst.post(
        f"/api/attack/mappings/{suggestions(analyst)['T1566.001']['id']}/decision",
        json={"decision": "accept"},
    )
    assert admin.delete(f"/api/documents/{doc_id}").status_code == 200
    db.expire_all()
    assert db.scalar(select(Node).where(Node.type == "technique")) is None
    assert db.scalars(select(TechniqueMapping)).all() == []


def test_a_newer_release_that_deprecates_a_technique_stops_suggesting_it(admin, analyst, db):
    doc_id = make_doc(db)
    load(admin)
    newer = [
        (*t[:3], {**t[3], "deprecated": True} if t[0] == "T1059.001" else t[3], "2026-01-01T00:00:00.000Z")
        for t in TECHNIQUES
    ]
    assert load(admin, make_bundle("2.0", techniques=newer)).status_code == 200
    out = analyst.post(f"/api/attack/documents/{doc_id}/suggest").json()
    assert out["attack_version"] == "2.0"
    assert "T1059.001" not in suggestions(analyst)
    assert {"what": "T1059.001", "reason": "technique is deprecated or revoked"} in out["ignored"]


# ------------------------------------------------------------------ ingestion integration
def test_ingestion_suggests_techniques_when_a_release_is_loaded(admin, analyst, db):
    load(admin)
    doc = upload(analyst, TEXT + "\n" + REPORT).json()
    stages = {entry["stage"]: entry for entry in analyst.get(f"/api/documents/{doc['id']}").json()["log"]}
    assert (
        stages["map_attack"]["outcome"] == "ok"
        and "4 suggestions for review" in stages["map_attack"]["detail"]
    )
    assert set(suggestions(analyst, document_id=doc["id"])) == {
        "T1566.001",
        "T1059.001",
        "T9001.001",
        "T9002.001",
    }
    assert db.scalar(select(Node).where(Node.type == "technique")) is None  # still needs an analyst


def test_ingestion_without_a_release_adds_no_stage(analyst):
    doc = upload(analyst, TEXT).json()
    stages = [entry["stage"] for entry in analyst.get(f"/api/documents/{doc['id']}").json()["log"]]
    assert "map_attack" not in stages and "build_graph" in stages


def test_a_failing_suggester_never_fails_the_document(admin, analyst, monkeypatch):
    load(admin)

    def boom(*a, **k):
        raise RuntimeError("secret internal detail")

    monkeypatch.setattr("app.attack.mapping.suggest_for_document", boom)
    doc = upload(analyst, TEXT).json()
    detail = analyst.get(f"/api/documents/{doc['id']}").json()
    assert detail["status"] == "processed"
    stage = next(entry for entry in detail["log"] if entry["stage"] == "map_attack")
    assert stage["outcome"] == "warn" and stage["detail"] == "technique suggestions failed: RuntimeError"
