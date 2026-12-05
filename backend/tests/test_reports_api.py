from __future__ import annotations

import pytest
from sqlalchemy import select

from app.db.models import AuditLog, Document, Edge, Evidence, Node, Report

from .ai_fakes import ScriptedLLM, answer, refs_in
from .conftest import client_for
from .test_ai_api import REPORT, ask, make_app
from .test_enrichment import post as enrich

SECTION_KEYS = {"observed_facts", "external_data", "ai_assessments", "analyst_conclusions"}


@pytest.fixture()
def llm():
    return ScriptedLLM()


@pytest.fixture()
def rapp(tmp_path, llm):
    return make_app(tmp_path, llm)


def _client(rapp, email, role):
    return client_for(rapp, email, role)


@pytest.fixture()
def analyst(rapp):
    c = _client(rapp, "analyst@example.com", "analyst")
    yield c
    c.close()


@pytest.fixture()
def viewer(rapp):
    c = _client(rapp, "viewer@example.com", "viewer")
    yield c
    c.close()


@pytest.fixture()
def admin(rapp):
    c = _client(rapp, "admin@example.com", "admin")
    yield c
    c.close()


@pytest.fixture()
def db(rapp):
    with rapp.state.session_factory() as s:
        yield s


def doc(c, text=REPORT, name="r.txt", **form):
    r = c.post("/api/documents", files={"file": (name, text.encode())}, data=form)
    assert r.status_code == 202, r.text
    return r.json()["id"]


def mk(c, ids, title="Weekly report"):
    r = c.post("/api/reports", json={"title": title, "document_ids": ids})
    assert r.status_code == 201, r.text
    return r.json()


def evidence_id(db, value):
    node = db.scalar(select(Node).where(Node.canonical_value == value))
    return db.scalar(select(Evidence.id).where(Evidence.node_id == node.id).order_by(Evidence.id))


def node_id(db, value):
    return db.scalar(select(Node.id).where(Node.canonical_value == value))


# ------------------------------------------------------------------ access control
def test_only_analysts_and_admins_may_create_and_change_reports(analyst, viewer, raw_client):
    d = doc(analyst)
    assert viewer.post("/api/reports", json={"title": "x", "document_ids": [d]}).status_code == 403
    rid = mk(analyst, [d])["id"]
    assert viewer.post(f"/api/reports/{rid}/finalize").status_code == 403
    assert (
        viewer.post(f"/api/reports/{rid}/conclusions", json={"text": "t", "evidence_ids": [1]}).status_code
        == 403
    )
    assert viewer.delete(f"/api/reports/{rid}/conclusions/1").status_code == 403
    assert viewer.delete(f"/api/reports/{rid}").status_code == 403
    assert raw_client.get("/api/reports").status_code == 401


def test_viewers_can_read_list_and_export(analyst, viewer):
    rid = mk(analyst, [doc(analyst)])["id"]
    assert viewer.get("/api/reports").json()["total"] == 1
    assert viewer.get(f"/api/reports/{rid}").status_code == 200
    assert viewer.get(f"/api/reports/{rid}/export?format=md").status_code == 200


def test_only_admin_deletes_and_it_is_audited(analyst, admin, db):
    rid = mk(analyst, [doc(analyst)])["id"]
    assert analyst.delete(f"/api/reports/{rid}").status_code == 403
    assert admin.delete(f"/api/reports/{rid}").status_code == 204
    assert admin.get(f"/api/reports/{rid}").status_code == 404
    assert "report.delete" in [a.action for a in db.scalars(select(AuditLog))]


# ------------------------------------------------------------------ creation
def test_create_validates_documents_and_title(analyst):
    d = doc(analyst)
    assert analyst.post("/api/reports", json={"title": "x", "document_ids": [d, 9999]}).status_code == 422
    assert analyst.post("/api/reports", json={"title": "", "document_ids": [d]}).status_code == 422
    assert analyst.post("/api/reports", json={"title": "x", "document_ids": []}).status_code == 422
    assert (
        analyst.post("/api/reports", json={"title": "x", "document_ids": list(range(1, 60))}).status_code
        == 422
    )


def test_duplicate_document_ids_are_collapsed_and_a_new_report_is_a_draft(analyst):
    d = doc(analyst)
    r = mk(analyst, [d, d])
    assert r["document_ids"] == [d] and r["status"] == "draft" and r["frozen"] is False
    assert r["created_by"] == "analyst@example.com"


def test_report_has_exactly_the_four_sections_and_scope(analyst):
    d = doc(analyst, title="Loader report")
    s = mk(analyst, [d])["sections"]
    assert SECTION_KEYS <= set(s)
    assert [x["id"] for x in s["scope"]["documents"]] == [d]
    assert s["scope"]["documents"][0]["title"] == "Loader report"
    assert s["scope"]["documents"][0]["sha256"]
    assert s["scope"]["missing_document_ids"] == []
    for k in SECTION_KEYS:
        assert s[k]["description"]


# ------------------------------------------------------------------ observed facts
def test_observed_facts_quote_the_document_with_offsets_and_only_this_scope(analyst, db):
    d1 = doc(analyst)
    doc(analyst, "Other report mentions 192.0.2.77 only.\n", name="o.txt")
    obs = mk(analyst, [d1])["sections"]["observed_facts"]
    values = {i["value"] for i in obs["indicators"]}
    assert {"203.0.113.45", "198.51.100.7", "update.example.org"} <= values
    assert "192.0.2.77" not in values
    ip = next(i for i in obs["indicators"] if i["value"] == "203.0.113.45")
    ev = ip["evidence"][0]
    assert ev["document_id"] == d1 and "203.0.113.45" in ev["text"]
    assert ev["location"]["start"] < ev["location"]["end"] and ev["extracted_by"]
    assert ip["evidence_total"] == len(ip["evidence"]) >= 1
    assert obs["indicators_total"] == len(obs["indicators"])


def test_extractor_classification_is_observed_but_never_an_analyst_verdict(analyst, db):
    d = doc(analyst, "Contact admin@example.com and see 203.0.113.9.\n")
    s = mk(analyst, [d])["sections"]
    ex = next(i for i in s["observed_facts"]["indicators"] if i["value"] == "admin@example.com")
    assert ex["system_classification"] == "example" and ex["classified_by"]
    assert s["analyst_conclusions"]["verdicts"] == []


def test_relationships_carry_evidence_text(analyst, db):
    d = doc(analyst)
    rels = mk(analyst, [d])["sections"]["observed_facts"]["relationships"]
    assert db.query(Edge).count() == len(rels) > 0
    for r in rels:
        assert r["evidence"] and r["src"]["value"] and r["dst"]["value"]


def test_correlation_signals_are_labelled_heuristic_and_say_what_they_do_not_show(analyst):
    a = doc(analyst, "Report A saw 203.0.113.45 beacon.\n", name="a.txt")
    b = doc(analyst, "Report B also saw 203.0.113.45 scanning.\n", name="b.txt")
    obs = mk(analyst, [a, b])["sections"]["observed_facts"]
    assert "does not say who operates" in obs["correlation_note"]
    sig = obs["correlation_signals"]
    assert sig and all(f["does_not_show"] and f["score"] <= f["cap"] <= 0.60 for f in sig)
    assert any("203.0.113.45" in str(f["subjects"]) for f in sig)


def test_signal_that_reaches_outside_the_scope_says_so(analyst):
    a = doc(analyst, "Report A saw 203.0.113.45 beacon.\n", name="a.txt")
    b = doc(analyst, "Report B also saw 203.0.113.45 scanning.\n", name="b.txt")
    sig = mk(analyst, [a])["sections"]["observed_facts"]["correlation_signals"]
    assert sig and sig[0]["documents_outside_scope"] == [b]


# ------------------------------------------------------------------ external data
def test_external_data_is_separate_attributed_and_timestamped(analyst, db):
    d = doc(analyst)
    nid = node_id(db, "203.0.113.45")
    assert enrich(analyst, nid, "local-facts").status_code == 200
    s = mk(analyst, [d])["sections"]
    res = s["external_data"]["results"]
    assert [r["provider"] for r in res] == ["local-facts"]
    r = res[0]
    assert r["value"] == "203.0.113.45" and r["fetched_at"] and r["expires_at"] and r["status"] == "ok"
    assert "203.0.113.45" not in str(s["analyst_conclusions"]) and "local-facts" not in str(
        s["observed_facts"]
    )


def test_enrichment_for_values_outside_the_scope_is_left_out(analyst, db):
    d1 = doc(analyst, "Just 198.51.100.7 here.\n", name="a.txt")
    doc(analyst, "Just 203.0.113.45 here.\n", name="b.txt")
    enrich(analyst, node_id(db, "203.0.113.45"), "local-facts")
    assert mk(analyst, [d1])["sections"]["external_data"]["results"] == []


# ------------------------------------------------------------------ AI assessments
def _ai_answer(analyst, llm):
    llm.script = lambda s, u: answer(f"The loader beacons to 203.0.113.45 [{refs_in(u)[0]}].")
    r = ask(analyst, "what is 203.0.113.45").json()
    assert r["mode"] == "ai"
    return r


def test_only_validated_ai_answers_appear_and_they_are_labelled(analyst, llm):
    d = doc(analyst)
    ask(analyst, "what is 198.51.100.7", use_ai=False)  # extractive: must not appear
    llm.script = lambda s, u: answer("", insufficient=True)
    ask(analyst, "what is 203.0.113.45")  # refused: must not appear
    ai = _ai_answer(analyst, llm)
    s = mk(analyst, [d])["sections"]
    items = s["ai_assessments"]["items"]
    assert len(items) == 1
    it = items[0]
    assert it["query_id"] == ai["id"] and it["model"] == "test-model-1" and it["created_at"]
    assert it["answer"].startswith("The loader beacons to 203.0.113.45 [E") and it["citations"]
    assert it["citations"] == ai["citations"]  # the very evidence ids the validator accepted
    assert s["analyst_conclusions"]["conclusions"] == []  # an AI answer is never promoted to a conclusion
    assert ai["answer"] not in str(s["observed_facts"])  # and never mixed into observed facts


def test_ai_answers_about_other_documents_are_left_out(analyst, llm):
    d1 = doc(analyst, "Just 198.51.100.7 here.\n", name="a.txt")
    doc(analyst, REPORT, name="b.txt")
    _ai_answer(analyst, llm)
    assert mk(analyst, [d1])["sections"]["ai_assessments"]["items"] == []


# ------------------------------------------------------------------ analyst verdicts and techniques
def test_analyst_verdict_goes_to_analyst_section_with_its_citation(analyst, db):
    d = doc(analyst)
    nid, eid = node_id(db, "203.0.113.45"), evidence_id(db, "203.0.113.45")
    r = analyst.patch(
        f"/api/iocs/{nid}/verdict",
        json={"verdict": "malicious", "reason": "Beacons hourly.", "evidence_ids": [eid]},
    )
    assert r.status_code == 200, r.text
    s = mk(analyst, [d])["sections"]
    v = s["analyst_conclusions"]["verdicts"]
    assert len(v) == 1 and v[0]["verdict"] == "malicious" and v[0]["evidence_ids"] == [eid]
    assert v[0]["set_by"] == "analyst@example.com" and v[0]["reason"] == "Beacons hourly."
    ip = next(i for i in s["observed_facts"]["indicators"] if i["value"] == "203.0.113.45")
    assert ip["system_classification"] is None  # the analyst's call is not an observed fact


# ------------------------------------------------------------------ conclusions
def test_conclusion_needs_evidence_from_this_reports_documents(analyst, db):
    d1 = doc(analyst, "Just 198.51.100.7 here.\n", name="a.txt")
    doc(analyst, "Just 203.0.113.45 here.\n", name="b.txt")
    rid = mk(analyst, [d1])["id"]
    url = f"/api/reports/{rid}/conclusions"
    good, other = evidence_id(db, "198.51.100.7"), evidence_id(db, "203.0.113.45")
    assert analyst.post(url, json={"text": "ok", "evidence_ids": []}).status_code == 422
    assert analyst.post(url, json={"text": "ok", "evidence_ids": [999999]}).status_code == 422
    r = analyst.post(url, json={"text": "ok", "evidence_ids": [other]})
    assert r.status_code == 422 and "do not belong" in r.json()["detail"]
    assert analyst.post(url, json={"text": "   ", "evidence_ids": [good]}).status_code == 422
    assert analyst.post(url, json={"text": "x" * 2001, "evidence_ids": [good]}).status_code == 422
    r = analyst.post(url, json={"text": "Staging host seen.", "evidence_ids": [good, good]})
    assert r.status_code == 201
    c = r.json()["sections"]["analyst_conclusions"]["conclusions"]
    assert c == [
        {
            "id": 1,
            "text": "Staging host seen.",
            "evidence_ids": [good],
            "author": "analyst@example.com",
            "created_at": c[0]["created_at"],
        }
    ]


def test_conclusions_get_increasing_ids_and_can_be_deleted(analyst, db):
    d = doc(analyst)
    rid = mk(analyst, [d])["id"]
    e = evidence_id(db, "203.0.113.45")
    for t in ("one", "two", "three"):
        analyst.post(f"/api/reports/{rid}/conclusions", json={"text": t, "evidence_ids": [e]})
    assert analyst.delete(f"/api/reports/{rid}/conclusions/2").status_code == 200
    assert analyst.delete(f"/api/reports/{rid}/conclusions/2").status_code == 404
    got = analyst.get(f"/api/reports/{rid}").json()["sections"]["analyst_conclusions"]["conclusions"]
    assert [c["id"] for c in got] == [1, 3]
    analyst.post(f"/api/reports/{rid}/conclusions", json={"text": "four", "evidence_ids": [e]})
    got = analyst.get(f"/api/reports/{rid}").json()["sections"]["analyst_conclusions"]["conclusions"]
    assert [c["id"] for c in got] == [1, 3, 4]


def test_conclusion_text_is_stored_verbatim_not_interpreted(analyst, db):
    d = doc(analyst)
    rid = mk(analyst, [d])["id"]
    t = "<script>alert(1)</script> & **bold**"
    r = analyst.post(
        f"/api/reports/{rid}/conclusions", json={"text": t, "evidence_ids": [evidence_id(db, "203.0.113.45")]}
    )
    assert r.json()["sections"]["analyst_conclusions"]["conclusions"][0]["text"] == t


# ------------------------------------------------------------------ finalize
def test_finalize_freezes_every_section_and_blocks_edits(analyst, admin, db):
    d = doc(analyst)
    rid = mk(analyst, [d])["id"]
    e = evidence_id(db, "203.0.113.45")
    analyst.post(f"/api/reports/{rid}/conclusions", json={"text": "kept", "evidence_ids": [e]})
    fin = analyst.post(f"/api/reports/{rid}/finalize")
    assert fin.status_code == 200
    body = fin.json()
    assert body["status"] == "final" and body["frozen"] and body["finalized_by"] == "analyst@example.com"
    assert body["finalized_at"]
    # later changes to the data do not change the frozen report
    analyst.patch(
        f"/api/iocs/{node_id(db, '203.0.113.45')}/verdict",
        json={"verdict": "suspicious", "reason": "Changed later."},
    )
    doc(analyst, "More about 203.0.113.45.\n", name="m.txt")
    again = analyst.get(f"/api/reports/{rid}").json()
    assert (
        again["sections"] == body["sections"] and again["sections"]["analyst_conclusions"]["verdicts"] == []
    )
    # and the report cannot be edited
    assert (
        analyst.post(f"/api/reports/{rid}/conclusions", json={"text": "x", "evidence_ids": [e]}).status_code
        == 409
    )
    assert analyst.delete(f"/api/reports/{rid}/conclusions/1").status_code == 409
    assert analyst.post(f"/api/reports/{rid}/finalize").status_code == 409


def test_finalize_refuses_when_every_document_is_gone(analyst, admin):
    d = doc(analyst)
    rid = mk(analyst, [d])["id"]
    assert admin.delete(f"/api/documents/{d}").status_code in (200, 204)
    r = analyst.post(f"/api/reports/{rid}/finalize")
    assert r.status_code == 409


def test_a_draft_reports_deleted_documents_as_missing(analyst, admin):
    d1, d2 = doc(analyst, "A 198.51.100.7\n", name="a.txt"), doc(analyst, "B 203.0.113.45\n", name="b.txt")
    rid = mk(analyst, [d1, d2])["id"]
    admin.delete(f"/api/documents/{d2}")
    s = analyst.get(f"/api/reports/{rid}").json()["sections"]
    assert [x["id"] for x in s["scope"]["documents"]] == [d1] and s["scope"]["missing_document_ids"] == [d2]


def test_simulated_documents_are_labelled_in_the_report(admin, rapp):
    r = admin.post("/api/samples/load")
    ids = [x["document_id"] for x in r.json()]
    docs = mk(admin, ids)["sections"]["scope"]["documents"]
    assert docs and all(d["simulated"] and d["title"].startswith("[SIMULATED]") for d in docs)
    inds = mk(admin, ids)["sections"]["observed_facts"]["indicators"]
    assert inds and all(i["simulated"] for i in inds)


# ------------------------------------------------------------------ list
def test_list_filters_by_status_and_pages(analyst):
    d = doc(analyst)
    a, b, c = (mk(analyst, [d], title=f"R{i}")["id"] for i in range(3))
    analyst.post(f"/api/reports/{b}/finalize")
    lst = analyst.get("/api/reports").json()
    assert [i["id"] for i in lst["items"]] == [c, b, a] and lst["total"] == 3
    assert [i["id"] for i in analyst.get("/api/reports?status=final").json()["items"]] == [b]
    assert [i["id"] for i in analyst.get("/api/reports?limit=1&offset=1").json()["items"]] == [b]
    assert analyst.get("/api/reports?status=bogus").status_code == 422
    assert analyst.get("/api/reports/9999").status_code == 404


# ------------------------------------------------------------------ export
def test_markdown_export_keeps_the_four_sections_in_order_and_quotes_are_neutralised(analyst, db):
    d = doc(analyst, "Beacon to 203.0.113.45 <script>alert(1)</script> `x`\n")
    rid = mk(analyst, [d], title="T <b>1</b>")["id"]
    analyst.post(
        f"/api/reports/{rid}/conclusions",
        json={"text": "Seen <img src=x>.", "evidence_ids": [evidence_id(db, "203.0.113.45")]},
    )
    r = analyst.get(f"/api/reports/{rid}/export?format=md")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert r.headers["content-disposition"] == f'attachment; filename="threatgraph-report-{rid}.md"'
    md = r.text
    heads = [
        md.index(h)
        for h in (
            "## 1. Observed facts",
            "## 2. External data",
            "## 3. AI assessments",
            "## 4. Analyst conclusions",
        )
    ]
    assert heads == sorted(heads)
    assert "<script>" not in md and "<img" not in md and "<b>" not in md
    assert "&lt;script&gt;" in md and "`x`" not in md
    assert "203.0.113.45" in md and "Seen &lt;img src=x&gt;." in md


def test_json_export_is_the_same_report(analyst):
    d = doc(analyst)
    rid = mk(analyst, [d])["id"]
    r = analyst.get(f"/api/reports/{rid}/export?format=json")
    assert r.status_code == 200 and r.headers["content-type"] == "application/json"
    body = r.json()
    assert body["export_format"] == "threatgraph-report-v1" and SECTION_KEYS <= set(body["sections"])
    assert analyst.get(f"/api/reports/{rid}/export?format=pdf").status_code == 422


def test_exports_and_changes_are_audited(analyst, db):
    d = doc(analyst)
    rid = mk(analyst, [d])["id"]
    analyst.post(
        f"/api/reports/{rid}/conclusions",
        json={"text": "c", "evidence_ids": [evidence_id(db, "203.0.113.45")]},
    )
    analyst.get(f"/api/reports/{rid}/export?format=md")
    analyst.post(f"/api/reports/{rid}/finalize")
    db.expire_all()
    actions = [a.action for a in db.scalars(select(AuditLog).order_by(AuditLog.id))]
    for a in ("report.create", "report.conclusion.add", "report.export", "report.finalize"):
        assert a in actions


def test_report_row_and_document_deletion_keep_the_snapshot_quote(analyst, admin, db):
    """Known limit: a finalized report keeps its quotes after the document is deleted."""
    d = doc(analyst)
    rid = mk(analyst, [d])["id"]
    analyst.post(f"/api/reports/{rid}/finalize")
    admin.delete(f"/api/documents/{d}")
    db.expire_all()
    assert db.get(Document, d) is None
    rep = analyst.get(f"/api/reports/{rid}").json()
    assert rep["frozen"] and "203.0.113.45" in str(rep["sections"]["observed_facts"])
    assert db.get(Report, rid).snapshot is not None


# ------------------------------------------------------------------ ATT&CK decisions
def test_only_accepted_attack_mappings_appear_and_under_analyst_conclusions(analyst, admin):
    from .attack_fixture import make_bundle

    assert admin.post("/api/attack/import", files={"file": ("a.json", make_bundle("1.0"))}).status_code == 200
    d = doc(analyst, "The actor used T1566.001 for delivery and T1059.001 for execution.\n", name="t.txt")
    assert analyst.post(f"/api/attack/documents/{d}/suggest").status_code == 200
    items = {m["attack_id"]: m for m in analyst.get("/api/attack/mappings").json()["items"]}
    assert set(items) == {"T1566.001", "T1059.001"}
    assert (
        analyst.post(
            f"/api/attack/mappings/{items['T1566.001']['id']}/decision", json={"decision": "accept"}
        ).status_code
        == 200
    )
    s = mk(analyst, [d])["sections"]
    tech = s["analyst_conclusions"]["accepted_techniques"]
    assert [t["attack_id"] for t in tech] == ["T1566.001"]  # the suggestion nobody accepted is absent
    assert tech[0]["decided_by"] == "analyst@example.com" and "T1566.001" in tech[0]["quote"]
    assert tech[0]["attack_version"] == "enterprise-att-ck 1.0"
    assert "T1566.001" not in str(s["external_data"]) + str(s["ai_assessments"])
