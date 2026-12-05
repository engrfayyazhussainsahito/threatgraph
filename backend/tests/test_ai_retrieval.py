# ruff: noqa: F811
"""Retrieval reads only this application's stored evidence, deterministically, and never invents anything."""

from __future__ import annotations

import pytest

from app.ai.retrieval import (
    EDGE_EVIDENCE,
    EDGES_PER_NODE,
    KEYWORD_CANDIDATES,
    MAX_ITEMS,
    MAX_TEXT,
    MAX_TOKENS,
    PER_NODE,
    _escape_like,
    items_for_ids,
    keywords,
    retrieve,
    retrieve_document,
)

from .attack_fixture import make_bundle
from .test_ai_api import REPORT, admin, ai_app, analyst, db, llm, make_app  # noqa: F401
from .test_ingestion_api import upload

OTHER = "SIMULATED second report. The dropper contacted 192.0.2.50 and fetched a file from files.example.net."
ATTACK_TEXT = "SIMULATED write-up. Initial access used Spearphishing Attachment (T1566.001) in a lure."


def doc_id(r):
    assert r.status_code == 202, r.text
    return r.json()["id"]


# ------------------------------------------------------------------ keyword extraction
def test_keywords_drop_stopwords_short_tokens_and_duplicates():
    assert keywords("What does the report say about the loader beacon? Loader!") == ["loader", "beacon"]
    assert keywords("is it ok?") == []
    assert keywords("") == []


def test_keywords_keep_dotted_and_dashed_tokens_and_cap_the_count():
    assert keywords("update.example.org and evil-update.example.org") == [
        "update.example.org",
        "evil-update.example.org",
    ]
    many = " ".join(f"word{i}" for i in range(20))
    assert keywords(many) == [f"word{i}" for i in range(MAX_TOKENS)]


def test_like_wildcards_are_escaped():
    assert _escape_like("50%_off\\") == "50\\%\\_off\\\\"


# ------------------------------------------------------------------ indicator questions
def test_an_indicator_in_the_question_returns_its_evidence_and_related_relationships(analyst, db):
    doc_id(upload(analyst, REPORT, title="Loader report"))
    r = retrieve(db, "what is 203.0.113.45")
    assert r.matched == ["ipv4 203.0.113.45"] and r.keywords == ["203.0.113.45"]
    assert [(i.ref, i.kind) for i in r.items] == [
        ("E1", "indicator"),
        ("E4", "relationship"),
        ("E2", "indicator"),
    ]
    first = r.items[0]
    assert (first.subject, first.verdict, first.score, first.document_title) == (
        "ipv4 203.0.113.45",
        "example",
        100.0,
        "Loader report",
    )
    assert "203.0.113.45" in first.text and first.node_id and first.edge_id is None
    rel = r.items[1]
    assert rel.subject == "domain update.example.org — Appear together — ipv4 203.0.113.45"
    assert rel.edge_id and rel.node_id is None and rel.verdict is None
    assert "correlation signal only" in rel.note and "not show that they are related" in rel.note


def test_a_defanged_indicator_in_the_question_still_matches(analyst, db):
    doc_id(upload(analyst, REPORT, title="Loader report"))
    assert retrieve(db, "what is 203[.]0[.]113[.]45").matched == ["ipv4 203.0.113.45"]


def test_nothing_is_returned_when_nothing_is_stored(analyst, db):
    r = retrieve(db, "what is 203.0.113.45 and T1059")
    assert (r.items, r.matched) == ([], [])


def test_an_unknown_indicator_returns_nothing_rather_than_a_guess(analyst, db):
    doc_id(upload(analyst, REPORT, title="Loader report"))
    r = retrieve(db, "what is 192.0.2.250")
    assert r.items == [] and r.matched == []


@pytest.mark.parametrize("question", ["what is the report about?", "tell me about it", "please summarize"])
def test_questions_with_only_stopwords_return_nothing(analyst, db, question):
    doc_id(upload(analyst, REPORT, title="Loader report"))
    assert retrieve(db, question).items == []


# ------------------------------------------------------------------ keyword search
def test_keywords_search_the_stored_evidence_text(analyst, db):
    doc_id(upload(analyst, REPORT, title="Loader report"))
    r = retrieve(db, "beacons hourly staging")
    assert r.matched == [] and r.keywords == ["beacons", "hourly", "staging"]
    assert [i.ref for i in r.items] == ["E1", "E3", "E2", "E4"]
    assert all(i.score < 2 for i in r.items)  # keyword hits rank below direct matches


def test_underscore_in_a_question_is_literal_not_a_wildcard(analyst, db):
    doc_id(upload(analyst, REPORT, title="Loader report"))  # contains "beacons to", with a space
    assert retrieve(db, "beacons").items  # control: the word is there
    assert retrieve(db, "beacons_to").items == []  # an unescaped "_" would match the space


def test_results_are_stable_across_calls(analyst, db):
    doc_id(upload(analyst, REPORT, title="Loader report"))
    first = [(i.ref, i.score) for i in retrieve(db, "beacons hourly staging").items]
    assert first == [(i.ref, i.score) for i in retrieve(db, "beacons hourly staging").items]


# ------------------------------------------------------------------ scoping
def test_document_scope_limits_results_to_that_document(analyst, db):
    a = doc_id(upload(analyst, REPORT, name="a.txt", title="Loader report"))
    b = doc_id(upload(analyst, OTHER, name="b.txt", title="Second report"))
    both = retrieve(db, "contacted fetched beacons")
    assert {i.document_id for i in both.items} == {a, b}
    only_b = retrieve(db, "contacted fetched beacons", document_id=b)
    assert {i.document_id for i in only_b.items} == {b} and only_b.items
    assert retrieve(db, "beacons hourly", document_id=b).items == []


def test_retrieve_document_returns_that_documents_evidence_only(analyst, db):
    a = doc_id(upload(analyst, REPORT, name="a.txt", title="Loader report"))
    b = doc_id(upload(analyst, OTHER, name="b.txt", title="Second report"))
    got = retrieve_document(db, b)
    assert got.items and {i.document_id for i in got.items} == {b}
    assert {i.document_id for i in retrieve_document(db, a).items} == {a}
    assert retrieve_document(db, 99999).items == []


# ------------------------------------------------------------------ techniques
def test_only_accepted_techniques_exist_as_nodes_so_suggestions_are_not_evidence(admin, analyst, db):
    admin.post("/api/attack/import", files={"file": ("e.json", make_bundle("1.0"))})
    d = doc_id(upload(analyst, ATTACK_TEXT, title="ATT&CK write-up"))
    analyst.post(f"/api/attack/documents/{d}/suggest")
    assert retrieve(db, "what is T1566.001").matched == []  # suggested only: not in the knowledge base
    mid = next(
        m["id"] for m in analyst.get("/api/attack/mappings").json()["items"] if m["attack_id"] == "T1566.001"
    )
    analyst.post(f"/api/attack/mappings/{mid}/decision", json={"decision": "accept"})
    r = retrieve(db, "what is T1566.001")
    assert r.matched == ["T1566.001 Spearphishing Attachment"]
    tech = [i for i in r.items if i.kind == "technique"]
    assert [(i.subject, i.verdict, i.confidence) for i in tech] == [
        ("T1566.001 Spearphishing Attachment", "unknown", 0.95)
    ]
    assert "Spearphishing Attachment (T1566.001)" in tech[0].text
    analyst.post(f"/api/attack/mappings/{mid}/decision", json={"decision": "reject"})
    assert retrieve(db, "what is T1566.001").items == []  # a rejected mapping is withdrawn


# ------------------------------------------------------------------ caps and text limits
def test_the_result_is_capped_and_ordered_best_first(analyst, db):
    lines = [f"Observed callback to host{i}.example.com during the test window. " for i in range(40)]
    doc_id(upload(analyst, "SIMULATED " + "".join(lines), title="Many hosts"))
    r = retrieve(db, "callback observed window")
    assert len(r.items) == MAX_ITEMS
    assert [i.score for i in r.items] == sorted((i.score for i in r.items), reverse=True)
    assert len({i.evidence_id for i in r.items}) == MAX_ITEMS  # no duplicates


def test_per_node_and_per_edge_caps_hold(analyst, db):
    # the same address in many documents: at most PER_NODE of its own evidence rows are taken
    for n in range(PER_NODE + 4):
        doc_id(
            upload(analyst, f"SIMULATED sighting {n}: callback to 203.0.113.45 recorded.", name=f"s{n}.txt")
        )
    r = retrieve(db, "what is 203.0.113.45")
    own = [
        i for i in r.items if i.kind == "indicator" and i.subject == "ipv4 203.0.113.45" and i.score == 100.0
    ]
    assert len(own) == PER_NODE
    assert EDGES_PER_NODE >= 1 and EDGE_EVIDENCE >= 1 and KEYWORD_CANDIDATES >= MAX_ITEMS


def test_item_text_is_truncated(analyst, db):
    long_text = "SIMULATED " + "filler " * 300 + "callback to 203.0.113.45 " + "more " * 300
    doc_id(upload(analyst, long_text, title="Long"))
    items = retrieve(db, "what is 203.0.113.45").items
    assert items and all(len(i.text) <= MAX_TEXT for i in items)


# ------------------------------------------------------------------ rebuilding items from ids
def test_items_for_ids_rebuilds_in_order_and_skips_deleted_evidence(analyst, admin, db):
    d = doc_id(upload(analyst, REPORT, title="Loader report"))
    ids = [i.evidence_id for i in retrieve(db, "what is 203.0.113.45").items]
    again = items_for_ids(db, ids)
    assert [i.evidence_id for i in again] == ids and again[0].document_title == "Loader report"
    assert admin.delete(f"/api/documents/{d}").status_code in (200, 204)
    db.expire_all()
    assert items_for_ids(db, ids) == []
    assert items_for_ids(db, [999999]) == []
