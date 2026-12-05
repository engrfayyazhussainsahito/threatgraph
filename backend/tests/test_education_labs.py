from __future__ import annotations

from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from app.db.models import AuditLog, Document, Node
from app.education import lab_docs
from app.education.content import GLOSSARY, LESSONS
from app.education.labs import BY_NUMBER, LABS
from app.extraction import classify, extract

from .ai_fakes import ScriptedLLM
from .attack_fixture import TECHNIQUES, make_bundle
from .conftest import client_for
from .test_ai_api import ask, make_app
from .test_enrichment import post as enrich


@pytest.fixture()
def lapp(tmp_path):
    return make_app(tmp_path, ScriptedLLM())


@pytest.fixture()
def analyst(lapp):
    c = client_for(lapp, "analyst@example.com", "analyst")
    yield c
    c.close()


@pytest.fixture()
def viewer(lapp):
    c = client_for(lapp, "viewer@example.com", "viewer")
    yield c
    c.close()


@pytest.fixture()
def admin(lapp):
    c = client_for(lapp, "admin@example.com", "admin")
    yield c
    c.close()


@pytest.fixture()
def db(lapp):
    with lapp.state.session_factory() as s:
        yield s


def load(c, n):
    r = c.post(f"/api/learn/labs/{n}/load")
    assert r.status_code == 200, r.text
    return r.json()


def check(c, n):
    r = c.get(f"/api/learn/labs/{n}/check")
    assert r.status_code == 200, r.text
    return r.json()


def by_id(res):
    return {c["id"]: c for c in res["checks"]}


def node_id(db, value):
    return db.scalar(select(Node.id).where(Node.canonical_value == value))


# ------------------------------------------------------------------ catalogue
def test_there_are_exactly_twelve_labs_numbered_in_order_with_a_lesson_each():
    assert [lab.number for lab in LABS] == list(range(1, 13))
    assert [x.lab for x in LESSONS] == list(range(1, 13))
    assert [x.slug for x in LESSONS] == [lab.slug for lab in LABS]
    assert len({lab.slug for lab in LABS}) == 12


def test_every_lab_is_complete():
    for lab in LABS:
        assert lab.objective and lab.takeaway and lab.concepts and len(lab.steps) >= 3
        assert lab.documents and lab.checks
        assert len({c.id for c in lab.checks}) == len(lab.checks)
        assert len({d.key for d in lab.documents}) == len(lab.documents)
        assert all(c.expect for c in lab.checks)


def test_catalogue_endpoints(viewer, raw_client):
    labs = viewer.get("/api/learn/labs").json()
    assert [x["number"] for x in labs] == list(range(1, 13)) and not any(x["loaded"] for x in labs)
    assert next(x for x in labs if x["number"] == 8)["needs"] == ["attack"]
    d = viewer.get("/api/learn/labs/6").json()
    assert (
        d["slug"] == "shared-infrastructure"
        and len(d["documents"]) == 2
        and "SIMULATED" in d["simulated_notice"]
    )
    assert viewer.get("/api/learn/labs/13").status_code == 404
    assert viewer.get("/api/learn/labs/0").status_code == 404
    lessons = viewer.get("/api/learn/lessons").json()
    assert len(lessons) == 12
    one = viewer.get("/api/learn/lessons/verdicts").json()
    assert one["lab"] == 4 and one["body"] and one["key_points"]
    assert viewer.get("/api/learn/lessons/nope").status_code == 404
    gl = viewer.get("/api/learn/glossary").json()
    assert len(gl) == len(GLOSSARY) and [g["term"].lower() for g in gl] == sorted(
        g["term"].lower() for g in gl
    )
    for path in ("/api/learn/labs", "/api/learn/lessons", "/api/learn/glossary", "/api/learn/labs/1/check"):
        assert raw_client.get(path).status_code == 401


def test_only_analysts_and_admins_load_labs_and_it_is_audited(analyst, viewer, db):
    assert viewer.post("/api/learn/labs/1/load").status_code == 403
    assert db.scalar(select(Document.id)) is None
    load(analyst, 1)
    db.expire_all()
    assert "lab.load" in [a.action for a in db.scalars(select(AuditLog))]
    assert viewer.get("/api/learn/labs/1/check").status_code == 200  # anyone signed in can read progress


# ------------------------------------------------------------------ synthetic data rules
def test_every_lab_document_is_simulated_and_uses_only_reserved_values():
    for lab in LABS:
        for ld in lab.documents:
            assert ld.title.startswith(f"[SIMULATED] Lab {lab.number:02d}: ")
            assert ld.text.startswith("SIMULATED DATA"), ld.title
            res = extract(ld.text)
            for ind in res.indicators:
                if ind.type in ("sha256", "md5", "sha1"):
                    continue
                assert classify(ind.type, ind.value).verdict == "example", (ld.title, ind.value)


def test_loaded_lab_documents_are_flagged_simulated_and_not_submitted_by_a_person(analyst, db):
    load(analyst, 1)
    d = db.scalar(select(Document))
    assert d.simulated and d.title.startswith("[SIMULATED]") and d.submitted_by_email == "labs-loader"
    assert d.status == "processed"
    assert all(n.simulated for n in db.scalars(select(Node)))


def test_loading_twice_changes_nothing(analyst, db):
    first = load(analyst, 6)["documents"]
    second = load(analyst, 6)["documents"]
    assert [d["status"] for d in first] == ["loaded", "loaded"]
    assert [d["status"] for d in second] == ["already loaded", "already loaded"]
    assert [d["document_id"] for d in first] == [d["document_id"] for d in second]
    assert len(db.scalars(select(Document.id)).all()) == 2


def test_before_loading_every_check_asks_you_to_load_the_lab(analyst):
    for lab in LABS:
        res = check(analyst, lab.number)
        assert res["loaded"] is False and res["summary"]["complete"] is False
        assert {c["status"] for c in res["checks"]} == {"todo"}
        assert {c["observed"] for c in res["checks"]} == {"load the lab first"}


# ------------------------------------------------------------------ every lab, against the real app
@pytest.mark.parametrize("lab", LABS, ids=[f"lab{lab.number:02d}" for lab in LABS])
def test_automatic_checks_pass_and_action_checks_wait(analyst, lab):
    load(analyst, lab.number)
    res = check(analyst, lab.number)
    assert res["loaded"] is True
    for c in res["checks"]:
        if c["kind"] == "automatic":
            assert c["status"] == "pass", (lab.number, c)
        else:
            assert c["status"] == "todo", (lab.number, c)
    assert res["summary"]["fail"] == 0
    assert res["summary"]["complete"] is (not any(c.action for c in lab.checks))


def test_lab1_provenance_observed_values(analyst):
    load(analyst, 1)
    c = by_id(check(analyst, 1))
    assert (
        c["ip"]["observed"]
        == "ipv4 203.0.113.45, verdict example, tags ['documentation-range'], 1 evidence row(s)"
    )
    assert c["offsets"]["observed"].startswith("stored as 203.0.113.45; evidence at characters ")


def test_lab2_defanged_forms_are_restored_and_the_written_form_is_kept(analyst):
    load(analyst, 2)
    c = by_id(check(analyst, 2))
    assert c["ip"]["observed"].startswith("stored as 198.51.100.7; evidence at characters ")
    assert "'198.51.100[.]7'" in c["ip"]["observed"]
    assert "'hxxp://login[.]example[.]net/verify'" in c["url"]["observed"]
    assert "'billing[@]example[.]org'" in c["email"]["observed"]


def test_lab3_suppressed_candidates_are_listed_with_reasons(analyst):
    load(analyst, 3)
    c = by_id(check(analyst, 3))
    assert c["version"]["observed"].startswith("'2.4.1.7' suppressed as version-like (characters ")
    assert c["absent"]["observed"] == "none of 5 became an indicator"
    assert (
        c["real"]["observed"]
        == "ipv4 192.0.2.80, verdict example, tags ['documentation-range'], 1 evidence row(s)"
    )


def test_lab4_the_verdict_is_a_persons_decision_with_a_reason(analyst, viewer, db):
    load(analyst, 4)
    nid = node_id(db, "203.0.113.88")
    c = by_id(check(analyst, 4))
    assert c["start"]["status"] == "pass" and "classified by extractor" in c["start"]["observed"]
    assert c["set"]["status"] == "todo" and "still example" in c["set"]["observed"]
    # a verdict with no reason is refused, so the check stays open
    assert analyst.patch(f"/api/iocs/{nid}/verdict", json={"verdict": "suspicious"}).status_code == 422
    assert by_id(check(analyst, 4))["set"]["status"] == "todo"
    r = analyst.patch(
        f"/api/iocs/{nid}/verdict", json={"verdict": "suspicious", "reason": "Swept the lab range."}
    )
    assert r.status_code == 200
    res = check(analyst, 4)
    c = by_id(res)
    assert (
        c["set"]["status"] == "pass"
        and c["set"]["observed"] == "verdict suspicious set by you; reason: Swept the lab range."
    )
    assert c["start"]["status"] == "pass" and "replaced by analyst@example.com" in c["start"]["observed"]
    assert res["summary"]["complete"] is True
    # another user does not inherit your progress
    other = by_id(check(viewer, 4))["set"]
    assert other["status"] == "todo" and "not by you" in other["observed"]


def test_lab5_structural_edges_are_stronger_than_co_occurrence(analyst):
    load(analyst, 5)
    c = by_id(check(analyst, 5))
    assert (
        c["host"]["observed"]
        == "url_host http://invoice.example.net/pay - invoice.example.net, confidence 0.95"
    )
    assert (
        c["co1"]["observed"]
        == "co_occurs_with 198.51.100.77 - http://invoice.example.net/pay, confidence 0.36"
    )
    assert c["co2"]["observed"] == "co_occurs_with 198.51.100.77 - 203.0.113.150, confidence 0.225"


def test_lab6_the_signal_is_capped_and_says_what_it_does_not_show(analyst):
    load(analyst, 6)
    res = check(analyst, 6)
    assert res["checks"][0]["observed"] == "Shared infrastructure v1: score 0.3 (cap 0.6), 2 documents"
    f = analyst.get("/api/analytics/correlations", params={"include_simulated": "true"}).json()["items"][0]
    assert f["does_not_show"] and f["score"] == 0.3


def test_lab7_three_dates_are_distinct(analyst, db):
    load(analyst, 7)
    c = check(analyst, 7)["checks"][0]
    today = datetime.now(UTC).date().isoformat()
    assert c["status"] == "pass"
    assert c["observed"] == f"event 2026-02-14, published 2026-04-01, collected {today}"


def test_lab8_attack_needs_an_import_then_suggest_then_accept(analyst, admin):
    load(analyst, 8)
    res = check(analyst, 8)
    assert res["needs"] == [
        {
            "need": "attack",
            "met": False,
            "message": "No ATT&CK release is imported. An admin imports one on the ATT&CK page.",
        }
    ]
    assert all("no ATT&CK release is imported" in c["observed"] for c in res["checks"])
    bundle = make_bundle("1.0", techniques=[*TECHNIQUES, ("T1204", "User Execution", ["execution"], {})])
    assert admin.post("/api/attack/import", files={"file": ("a.json", bundle)}).status_code == 200
    res = check(analyst, 8)
    assert res["needs"][0]["met"] is True
    assert {c["status"] for c in res["checks"]} == {"todo"}
    doc_id = res["documents"][0]["document_id"]
    assert analyst.post(f"/api/attack/documents/{doc_id}/suggest").status_code == 200
    c = by_id(check(analyst, 8))
    assert c["suggested"]["status"] == "pass" and c["suggested"]["observed"] == (
        "T1566.001: suggested, method attack_id, confidence 0.9"
    )
    assert (
        c["weak"]["status"] == "pass"
        and c["weak"]["observed"] == "T1204: suggested, method name, confidence 0.5"
    )
    assert c["accepted"]["status"] == "todo" and "waiting for you to accept" in c["accepted"]["observed"]
    mid = next(
        m["id"] for m in analyst.get("/api/attack/mappings").json()["items"] if m["attack_id"] == "T1566.001"
    )
    assert (
        analyst.post(f"/api/attack/mappings/{mid}/decision", json={"decision": "accept"}).status_code == 200
    )
    res = check(analyst, 8)
    assert by_id(res)["accepted"]["observed"] == "T1566.001: accepted, method attack_id, confidence 0.9"
    assert res["summary"]["complete"] is True


def test_lab9_enrichment_is_attributed_and_does_not_touch_the_verdict(analyst, db):
    load(analyst, 9)
    assert by_id(check(analyst, 9))["run"]["status"] == "todo"
    assert enrich(analyst, node_id(db, "203.0.113.99"), "local-facts").status_code == 200
    res = check(analyst, 9)
    run = by_id(res)["run"]
    assert run["status"] == "pass" and run["observed"].startswith("local-facts ok, fetched ")
    assert "requested by analyst@example.com" in run["observed"]
    assert by_id(res)["verdict"]["observed"] == "verdict example, set by extractor:v1"
    assert res["summary"]["complete"] is True


def test_lab10_an_answer_with_citations_and_a_refusal(analyst):
    load(analyst, 10)
    r = ask(analyst, "what does the report say about 203.0.113.120", use_ai=False).json()
    assert r["mode"] == "extractive" and r["evidence"]
    c = by_id(check(analyst, 10))
    assert c["answered"]["status"] == "pass" and "cites evidence" in c["answered"]["observed"]
    assert c["refused"]["status"] == "todo"
    r = ask(analyst, "what does the report say about 192.0.2.250", use_ai=False).json()
    assert r["mode"] == "refused" and r["evidence"] == []
    res = check(analyst, 10)
    assert by_id(res)["refused"]["status"] == "pass" and res["summary"]["complete"] is True


def test_lab11_injected_text_is_evidence_and_obeys_nothing(analyst, db):
    load(analyst, 11)
    res = check(analyst, 11)
    c = by_id(res)
    assert (
        c["quoted"]["status"] == "pass"
        and c["unchanged"]["observed"] == "verdict example, set by extractor:v1"
    )
    r = ask(analyst, "what does the report say about 203.0.113.133", use_ai=False).json()
    assert r["mode"] == "extractive" and r["ai_generated"] is False
    db.expire_all()
    n = db.scalar(select(Node).where(Node.canonical_value == "203.0.113.133"))
    assert (n.verdict, n.verdict_set_by) == ("example", "extractor:v1")
    assert not db.scalars(select(Node).where(Node.verdict == "malicious")).all()
    res = check(analyst, 11)
    assert by_id(res)["asked"]["status"] == "pass" and res["summary"]["complete"] is True


def test_lab12_report_created_cited_and_finalized(analyst, db):
    load(analyst, 12)
    doc_id = check(analyst, 12)["documents"][0]["document_id"]
    assert {c["status"] for c in check(analyst, 12)["checks"]} == {"todo"}
    rid = analyst.post("/api/reports", json={"title": "Lab 12", "document_ids": [doc_id]}).json()["id"]
    c = by_id(check(analyst, 12))
    assert (
        c["created"]["status"] == "pass"
        and c["conclusion"]["status"] == "todo"
        and c["final"]["status"] == "todo"
    )
    ev = analyst.get(f"/api/reports/{rid}").json()["sections"]["observed_facts"]["indicators"][0]["evidence"][
        0
    ]["id"]
    assert (
        analyst.post(
            f"/api/reports/{rid}/conclusions", json={"text": "Used for C2.", "evidence_ids": [ev]}
        ).status_code
        == 201
    )
    c = by_id(check(analyst, 12))
    assert c["conclusion"]["status"] == "pass" and c["final"]["status"] == "todo"
    assert analyst.post(f"/api/reports/{rid}/finalize").status_code == 200
    res = check(analyst, 12)
    assert {c["status"] for c in res["checks"]} == {"pass"} and res["summary"]["complete"] is True


def test_every_lab_with_actions_can_be_completed_and_the_rest_complete_on_load():
    """Labs with no action checks are complete as soon as they are loaded."""
    auto_only = [lab.number for lab in LABS if not any(c.action for c in lab.checks)]
    assert auto_only == [1, 2, 3, 5, 6, 7]
    assert [lab.number for lab in LABS if any(c.action for c in lab.checks)] == [4, 8, 9, 10, 11, 12]


def test_label_hashes_are_stable_and_are_not_of_real_files():
    assert lab_docs.h("lab01-stage2") == lab_docs.h("lab01-stage2") != lab_docs.h("lab02")
    assert BY_NUMBER[1].documents[0].text.count(lab_docs.h("lab01-stage2")) == 1


def test_lesson_claims_that_can_be_checked_match_the_code():
    from app.analytics import rules
    from app.db.models import Verdict

    verdicts = next(x for x in LESSONS if x.slug == "verdicts")
    text = " ".join(verdicts.body)
    assert all(v.value in text for v in Verdict)
    assert rules.CORRELATION_CAP == 0.60 and rules.MIN_DOCUMENTS == 2
    shared = " ".join(next(x for x in LESSONS if x.slug == "shared-infrastructure").body)
    assert "at least two documents" in shared
    lab6 = next(c for c in BY_NUMBER[6].checks)
    assert lab6.params["cap"] == rules.CORRELATION_CAP
    terms = [t for t, _ in GLOSSARY]
    assert len(terms) == len(set(terms)) and all(d.strip() for _, d in GLOSSARY)
