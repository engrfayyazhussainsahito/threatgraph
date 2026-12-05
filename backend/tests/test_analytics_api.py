from __future__ import annotations

import pytest

from .conftest import client_for
from .test_ingestion_api import upload

A = (
    "SIMULATED report A.\n"
    "On 2026-03-01 the loader beaconed to 203.0.113.45 and fetched http://files.example.net/a.bin.\n"
)
B = "SIMULATED report B.\nThe dropper contacted 203.0.113.45 on 5 February 2026 and 192.0.2.50.\n"
C = "SIMULATED report C.\nAlso http://files.example.net/c.bin was fetched. Logged 03/04/2026.\n"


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


@pytest.fixture()
def seeded(analyst):
    upload(analyst, A, name="a.txt", title="Report A", published_at="2026-03-10")
    upload(analyst, B, name="b.txt", title="Report B")
    upload(analyst, C, name="c.txt", title="Report C", published_at="2026-01-02")
    return analyst


def correlations(c, **params):
    r = c.get("/api/analytics/correlations", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def timeline(c, **params):
    r = c.get("/api/analytics/timeline", params=params)
    assert r.status_code == 200, r.text
    return r.json()


# ------------------------------------------------------------------ access
def test_endpoints_need_a_session(app):
    from fastapi.testclient import TestClient

    with TestClient(app) as anon:
        for path in ("/rules", "/correlations", "/timeline"):
            assert anon.get(f"/api/analytics{path}").status_code == 401


def test_any_signed_in_role_can_read(viewer, seeded):
    assert viewer.get("/api/analytics/rules").status_code == 200
    assert correlations(viewer)["total"] >= 1
    assert timeline(viewer)["total"] >= 1


# ------------------------------------------------------------------ rule catalog
def test_the_catalog_lists_every_rule_with_its_scoring_and_limits(viewer):
    rules = viewer.get("/api/analytics/rules").json()
    assert [r["id"] for r in rules] == [
        "shared-infrastructure",
        "shared-file-hash",
        "repeated-co-occurrence",
        "shared-host-cluster",
        "shared-technique",
    ]
    infra = rules[0]
    assert (
        infra["scoring"] == "0.30 for two documents, plus 0.10 for each further document, never above 0.60."
    )
    assert infra["cap"] == 0.6 and "common operator" in infra["does_not_show"]


# ------------------------------------------------------------------ correlations
def test_a_shared_address_becomes_a_scored_finding_that_cites_its_evidence(seeded):
    out = correlations(seeded, rule="shared-infrastructure")
    assert out["rules_run"] == ["shared-infrastructure"]
    # the address (Reports A, B) and the domain files.example.net (Reports A, C) are both shared
    assert [f["subjects"][0]["value"] for f in out["items"]] == ["203.0.113.45", "files.example.net"]
    f = out["items"][0]
    assert (f["rule_id"], f["score"], f["raw_score"], f["cap"], f["capped"]) == (
        "shared-infrastructure",
        0.3,
        0.3,
        0.6,
        False,
    )
    assert f["factors"] == [
        {"name": "Seen in 2 documents", "points": 0.3, "detail": "2 documents contain it"}
    ]
    assert [s["value"] for s in f["subjects"]] == ["203.0.113.45"]
    assert [d["title"] for d in f["documents"]] == ["Report A", "Report B"]
    assert len(f["evidence_ids"]) == 2 and [e["evidence_id"] for e in f["evidence"]] == f["evidence_ids"]
    assert all("203.0.113.45" in e["text"] for e in f["evidence"])
    assert f["explanation"].startswith(
        "The 203.0.113.45 appears in 2 different documents (“Report A”, “Report B”)."
    )
    assert "does not show a common operator" in f["explanation"]
    assert f["subjects"][0]["verdict"] == "example" and f["simulated"] is False


def test_a_host_with_several_urls_is_a_cluster(seeded):
    out = correlations(seeded, rule="shared-host-cluster")
    f = out["items"][0]
    assert (f["subjects"][0]["value"], f["score"]) == (
        "files.example.net",
        0.25,
    )  # 0.15 + 0.10 for two documents
    assert [x["name"] for x in f["factors"]] == [
        "Two members on the host",
        "Members come from several documents",
    ]
    assert {s["value"] for s in f["subjects"][1:]} == {
        "http://files.example.net/a.bin",
        "http://files.example.net/c.bin",
    }


def test_findings_are_ordered_by_score_and_filterable(seeded):
    allf = correlations(seeded)
    assert [(f["rule_id"], f["score"]) for f in allf["items"]] == [
        ("shared-infrastructure", 0.3),
        ("shared-infrastructure", 0.3),
        ("shared-host-cluster", 0.25),
    ] and allf["total"] == 3
    assert [f["score"] for f in correlations(seeded, min_score=0.26)["items"]] == [0.3, 0.3]
    assert correlations(seeded, min_score=0.9)["items"] == []
    assert len(correlations(seeded, limit=1)["items"]) == 1
    second = correlations(seeded, limit=1, offset=1)
    assert second["items"][0]["id"] == allf["items"][1]["id"] and second["total"] == 3


def test_input_is_validated(seeded):
    assert seeded.get("/api/analytics/correlations", params={"rule": "made-up"}).status_code == 422
    assert seeded.get("/api/analytics/correlations", params={"min_score": 2}).status_code == 422
    assert seeded.get("/api/analytics/correlations", params={"limit": 0}).status_code == 422
    assert seeded.get("/api/analytics/timeline", params={"axis": "created"}).status_code == 422
    assert seeded.get("/api/analytics/timeline", params={"from": "not-a-date"}).status_code == 422


def test_findings_from_the_simulated_samples_are_marked_and_can_be_hidden(app, analyst):
    admin = client_for(app, "admin@example.com", "admin")
    assert admin.post("/api/samples/load").status_code == 200
    shown = correlations(analyst)
    assert shown["total"] > 0 and all(f["simulated"] for f in shown["items"])
    assert all(d["simulated"] for f in shown["items"] for d in f["documents"])
    hidden = correlations(analyst, include_simulated="false")
    assert hidden["total"] == 0 and hidden["items"] == []
    upload(analyst, A, name="a.txt", title="Real A")
    upload(analyst, B, name="b.txt", title="Real B")  # a real (non-simulated) pair shares 203.0.113.45
    mixed = correlations(analyst, include_simulated="false")
    assert [f["subjects"][0]["value"] for f in mixed["items"]] == ["203.0.113.45"]
    assert mixed["items"][0]["simulated"] is False
    admin.close()


def test_nothing_is_reported_on_an_empty_database(analyst):
    out = correlations(analyst)
    assert (out["total"], out["items"], out["excluded"]) == (0, [], {})
    t = timeline(analyst)
    assert t["total"] == 0 and t["spans"]["event"] == {"first": None, "last": None}


def test_non_routable_shared_addresses_are_excluded_and_counted(analyst):
    upload(analyst, "SIMULATED a. Host 10.0.0.5 again.\n", name="a.txt", title="P1")
    upload(analyst, "SIMULATED b. Host 10.0.0.5 once more.\n", name="b.txt", title="P2")
    out = correlations(analyst, rule="shared-infrastructure")
    assert out["items"] == [] and out["excluded"] == {"non-routable address": 1}


def test_computing_findings_changes_no_stored_data(seeded, db):
    from sqlalchemy import func, select

    from app.db.models import Edge, Evidence, Node

    def counts():
        db.expire_all()
        return tuple(db.scalar(select(func.count()).select_from(m)) for m in (Node, Edge, Evidence)), sorted(
            n.verdict for n in db.scalars(select(Node))
        )

    before = counts()
    correlations(seeded)
    timeline(seeded)
    assert counts() == before


# ------------------------------------------------------------------ timeline: three dates kept apart
def test_the_event_axis_uses_dates_written_in_the_text_and_shows_all_three_dates(seeded):
    t = timeline(seeded, axis="event")
    assert t["axis"] == "event" and [a["id"] for a in t["axes"]] == ["event", "published", "collected"]
    dates = {(i["document"]["title"], i["node"]["value"]): i for i in t["items"]}
    a = dates[("Report A", "203.0.113.45")]
    assert a["axis_date"] == "2026-03-01"
    assert [(e["date"], e["precision"], e["text"]) for e in a["event_dates"]] == [
        ("2026-03-01", "day", "2026-03-01")
    ]
    assert a["published_at"].startswith("2026-03-10") and a["collected_at"]
    b = dates[("Report B", "203.0.113.45")]
    assert b["axis_date"] == "2026-02-05" and b["published_at"] is None  # not filled in from anything else
    assert b["event_dates"][0]["text"] == "5 February 2026"
    assert [i["axis_date"] for i in t["items"]] == sorted(i["axis_date"] for i in t["items"])


def test_a_sighting_without_the_chosen_date_is_left_out_and_counted_not_moved_to_another_date(seeded):
    ev = timeline(seeded, axis="event")
    assert (
        ev["summary"]["left_out_no_date"] == 2
    )  # report C has no date written in its text near any indicator
    assert {i["document"]["title"] for i in ev["items"]} == {"Report A", "Report B"}
    pub = timeline(seeded, axis="published")
    assert {i["document"]["title"] for i in pub["items"]} == {
        "Report A",
        "Report C",
    }  # B has no publication date
    assert pub["summary"]["left_out_no_date"] == 2
    assert {i["axis_date"] for i in pub["items"]} == {"2026-03-10", "2026-01-02"}
    col = timeline(seeded, axis="collected")
    assert {i["document"]["title"] for i in col["items"]} == {"Report A", "Report B", "Report C"}
    assert col["summary"]["left_out_no_date"] == 0
    assert len({i["axis_date"] for i in col["items"]}) == 1  # all collected today (one UTC day)


def test_the_same_data_lands_on_different_dates_depending_on_the_axis(seeded):
    def where(axis):
        return sorted(
            {
                i["axis_date"]
                for i in timeline(seeded, axis=axis)["items"]
                if i["document"]["title"] == "Report A"
            }
        )

    assert where("event") == ["2026-03-01"] and where("published") == ["2026-03-10"]
    assert where("collected") not in (["2026-03-01"], ["2026-03-10"])


def test_summary_counts_and_spans_are_per_axis_and_honest(seeded):
    s = timeline(seeded)
    assert s["summary"]["sightings"] == 7 and s["summary"]["truncated"] is False
    assert s["summary"]["with_event_date"] == 5 and s["summary"]["with_published_date"] == 5
    assert s["summary"]["with_collected_date"] == 7
    assert (
        s["summary"]["sightings_with_unread_numeric_dates"] == 2
    )  # report C's 03/04/2026, near two sightings
    assert s["spans"]["event"] == {"first": "2026-02-05", "last": "2026-03-01"}
    assert s["spans"]["published"] == {"first": "2026-01-02", "last": "2026-03-10"}


def test_numeric_dates_are_never_guessed_into_the_event_axis(seeded):
    assert all(i["document"]["title"] != "Report C" for i in timeline(seeded, axis="event")["items"])


def test_filters_by_range_node_document_subtype_order_and_paging(seeded):
    assert [i["axis_date"] for i in timeline(seeded, axis="event", **{"from": "2026-03-01"})["items"]] == [
        "2026-03-01"
    ] * 3
    assert {i["axis_date"] for i in timeline(seeded, axis="event", to="2026-02-28")["items"]} == {
        "2026-02-05"
    }
    assert timeline(seeded, axis="event", **{"from": "2027-01-01"})["items"] == []
    ip = next(i for i in timeline(seeded)["items"] if i["node"]["value"] == "203.0.113.45")["node"]["id"]
    by_node = timeline(seeded, axis="event", node_id=ip)
    assert [i["axis_date"] for i in by_node["items"]] == ["2026-02-05", "2026-03-01"]
    assert by_node["spans"]["event"] == {"first": "2026-02-05", "last": "2026-03-01"}
    desc = timeline(seeded, axis="event", node_id=ip, order="desc")
    assert [i["axis_date"] for i in desc["items"]] == ["2026-03-01", "2026-02-05"]
    doc = next(i for i in timeline(seeded)["items"] if i["document"]["title"] == "Report B")["document"]["id"]
    assert {i["document"]["id"] for i in timeline(seeded, document_id=doc)["items"]} == {doc}
    assert {i["node"]["subtype"] for i in timeline(seeded, subtype="ipv4")["items"]} == {"ipv4"}
    page = timeline(seeded, axis="collected", limit=2, offset=2)
    assert len(page["items"]) == 2 and page["total"] == 7 and page["offset"] == 2


def test_clock_inconsistencies_are_flagged_not_corrected(analyst):
    upload(
        analyst,
        "SIMULATED report. On 2030-01-01 the loader contacted 203.0.113.45 and again later.\n",
        title="Odd dates", published_at="2026-03-10",
    )  # fmt: skip
    item = timeline(analyst, axis="event")["items"][0]
    assert item["axis_date"] == "2030-01-01"  # reported as written
    assert item["flags"] == ["event_after_collection", "event_after_publication"]
    assert timeline(analyst, axis="published")["items"][0]["axis_date"] == "2026-03-10"


def test_a_publication_date_after_collection_is_flagged(analyst):
    upload(analyst, "SIMULATED report with 203.0.113.45.\n", title="Future", published_at="2099-01-01")
    assert timeline(analyst, axis="published")["items"][0]["flags"] == ["published_after_collection"]


def test_quotes_are_returned_as_plain_text_and_bounded(analyst):
    upload(analyst, "SIMULATED <img src=x onerror=1> 2026-03-01 203.0.113.45 " + "x " * 400, title="T")
    item = timeline(analyst)["items"][0]
    assert "<img" in item["quote"] and len(item["quote"]) <= 300


def test_deleting_a_document_removes_its_sightings_and_findings(seeded, app):
    admin = client_for(app, "admin@example.com", "admin")
    docs = {i["title"]: i["id"] for i in seeded.get("/api/documents").json()["items"]}
    assert admin.delete(f"/api/documents/{docs['Report B']}").status_code in (200, 204)
    left = correlations(seeded)["items"]
    # only the finding that needed Report B goes; the domain shared by Reports A and C stays
    assert [f["subjects"][0]["value"] for f in left if f["rule_id"] == "shared-infrastructure"] == [
        "files.example.net"
    ]
    assert all(d["title"] != "Report B" for f in left for d in f["documents"])
    assert all(i["document"]["title"] != "Report B" for i in timeline(seeded, axis="collected")["items"])
    admin.close()


# ------------------------------------------------------------------ the remaining rules, through the real queries
def test_the_same_hash_in_two_reports_is_found(analyst):
    h = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
    upload(analyst, f"SIMULATED one. Dropper sha256 {h} observed.\n", name="a.txt", title="H1")
    upload(analyst, f"SIMULATED two. The file {h} reappeared.\n", name="b.txt", title="H2")
    out = correlations(analyst, rule="shared-file-hash")
    assert [(f["subjects"][0]["subtype"], f["subjects"][0]["value"], f["score"]) for f in out["items"]] == [
        ("sha256", h, 0.4)
    ]
    assert out["items"][0]["explanation"].endswith("that does not show a common operator.")


def test_a_pair_written_together_in_two_reports_is_found_with_the_graph_confidence(analyst):
    upload(
        analyst,
        "SIMULATED one.\nThe loader at 203.0.113.45 used update.example.org today.\n",
        name="a.txt",
        title="P1",
    )
    upload(
        analyst,
        "SIMULATED two.\nBeacons to 203.0.113.45 resolved update.example.org again.\n",
        name="b.txt",
        title="P2",
    )
    out = correlations(analyst, rule="repeated-co-occurrence")
    assert len(out["items"]) == 1
    f = out["items"][0]
    assert {s["value"] for s in f["subjects"]} == {"203.0.113.45", "update.example.org"}
    assert f["factors"][0]["name"] == "Relationship confidence" and f["score"] == f["factors"][0]["points"]
    assert 0 < f["score"] <= 0.6 and [d["title"] for d in f["documents"]] == ["P1", "P2"]
    assert len(f["evidence"]) == len(f["evidence_ids"]) >= 2
    assert all(
        e["edge_id"] is not None and e["node_id"] is None for e in f["evidence"]
    )  # relationship evidence


def test_an_accepted_technique_in_two_reports_is_a_weak_finding_and_suggestions_do_not_count(app, analyst):
    from .attack_fixture import make_bundle

    admin = client_for(app, "admin@example.com", "admin")
    admin.post("/api/attack/import", files={"file": ("e.json", make_bundle("1.0"))})
    # different text for each report: identical content would be rejected as a duplicate of the first
    ids = [
        upload(
            analyst,
            f"SIMULATED write-up {n}. Initial access used Spearphishing Attachment (T1566.001) in a lure.\n",
            name=f"{n}.txt",
            title=n,
        ).json()["id"]
        for n in ("W1", "W2")
    ]
    assert ids[0] != ids[1]
    for d in ids:
        analyst.post(f"/api/attack/documents/{d}/suggest")
    assert correlations(analyst, rule="shared-technique")["items"] == []  # suggested only
    for m in analyst.get("/api/attack/mappings").json()["items"]:
        if m["attack_id"] == "T1566.001":
            analyst.post(f"/api/attack/mappings/{m['id']}/decision", json={"decision": "accept"})
    f = correlations(analyst, rule="shared-technique")["items"][0]
    assert (f["subjects"][0]["value"], f["score"], f["cap"]) == ("T1566.001", 0.1, 0.3)
    assert [d["title"] for d in f["documents"]] == ["W1", "W2"]
    admin.close()


def test_a_month_only_date_is_marked_as_month_precision_and_a_full_day_wins_on_the_same_date(analyst):
    upload(analyst, "SIMULATED a. The loader reached 203.0.113.45 in March 2026.\n", name="a.txt", title="M")
    upload(
        analyst,
        "SIMULATED b. On 2026-03-01 and in March 2026 it reached 192.0.2.50.\n",
        name="b.txt",
        title="D",
    )
    got = {i["node"]["value"]: i for i in timeline(analyst, axis="event")["items"]}
    month, day = got["203.0.113.45"], got["192.0.2.50"]
    assert (month["axis_date"], month["axis_precision"]) == ("2026-03-01", "month")
    assert (day["axis_date"], day["axis_precision"]) == ("2026-03-01", "day")
    assert {i["axis_precision"] for i in timeline(analyst, axis="published")["items"]} <= {"day"}
