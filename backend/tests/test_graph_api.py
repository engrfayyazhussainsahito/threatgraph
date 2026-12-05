from __future__ import annotations

import csv
import io
import json

import pytest

from app.db.models import AuditLog
from app.graph.queries import _csv_safe

from .conftest import client_for
from .test_ingestion_api import upload

DOC1 = "Loader contacts hxxp://evil[.]example[.]net/g and 203.0.113.45 daily.\n"
DOC2 = "Second report: 203.0.113.45 also served relay.example.org, plus 198.51.100.9. Lab host 10.0.0.5.\n"
DOC3 = "Third report: 203.0.113.45 and evil.example.net seen again, with lab host 10.0.0.5 too.\n"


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
def admin(app):
    c = client_for(app, "admin@example.com", "admin")
    yield c
    c.close()


@pytest.fixture()
def seeded(analyst):
    upload(analyst, DOC1, "d1.txt", title="Report one", published_at="2026-01-10")
    upload(analyst, DOC2, "d2.txt", title="Report two", published_at="2026-02-10")
    upload(analyst, DOC3, "d3.txt", title="Report three", published_at="2026-03-10")
    return analyst


def nodes_by_value(c, **params):
    page = c.get("/api/graph/nodes", params={"limit": 200, **params}).json()
    return {n["value"]: n for n in page["items"]}


def edge_keys(graph, nodes=None):
    names = {n["id"]: n["value"] for n in graph["nodes"]}
    return {(e["relation_type"], names[e["source"]], names[e["target"]]) for e in graph["edges"]}


# ------------------------------------------------------------------ nodes
def test_node_listing_has_degree_and_sorts_by_connectivity(seeded):
    page = seeded.get("/api/graph/nodes").json()
    assert page["total"] == 6
    top = page["items"][0]
    assert top["value"] == "203.0.113.45" and top["degree"] == 5
    assert [n["degree"] for n in page["items"]] == sorted((n["degree"] for n in page["items"]), reverse=True)
    assert all(n["evidence_count"] >= 1 for n in page["items"])


def test_node_filters_and_wildcards_are_literal(seeded):
    assert set(nodes_by_value(seeded, subtype="ipv4")) == {"203.0.113.45", "198.51.100.9", "10.0.0.5"}
    assert set(nodes_by_value(seeded, verdict="example")) == {
        "203.0.113.45",
        "198.51.100.9",
        "relay.example.org",
        "evil.example.net",
        "http://evil.example.net/g",
    }  # documentation ranges and RFC 2606 names; 10.0.0.5 is merely unknown
    assert set(nodes_by_value(seeded, q="EVIL")) == {"http://evil.example.net/g", "evil.example.net"}
    assert seeded.get("/api/graph/nodes", params={"q": "%"}).json()["total"] == 0
    assert seeded.get("/api/graph/nodes", params={"q": "_"}).json()["total"] == 0
    only_doc2 = nodes_by_value(seeded, document_id=2)
    assert (
        set(only_doc2) >= {"relay.example.org", "198.51.100.9"}
        and "http://evil.example.net/g" not in only_doc2
    )
    assert all(n["degree"] >= 3 for n in nodes_by_value(seeded, min_degree=3).values())
    assert nodes_by_value(seeded, simulated="true") == {}
    for bad in ({"subtype": "ip"}, {"sort": "x"}, {"limit": 0}, {"verdict": "evil"}):
        assert seeded.get("/api/graph/nodes", params=bad).status_code == 422


def test_get_single_node_and_404(seeded):
    nid = nodes_by_value(seeded)["203.0.113.45"]["id"]
    assert seeded.get(f"/api/graph/nodes/{nid}").json()["value"] == "203.0.113.45"
    assert seeded.get("/api/graph/nodes/99999").status_code == 404


# ------------------------------------------------------------------ neighbors
def test_depth_one_returns_direct_neighbors_and_the_edges_among_them(seeded):
    nid = nodes_by_value(seeded)["203.0.113.45"]["id"]
    g = seeded.get(f"/api/graph/nodes/{nid}/neighbors").json()
    assert {n["value"] for n in g["nodes"]} == {
        "203.0.113.45",
        "http://evil.example.net/g",
        "relay.example.org",
        "198.51.100.9",
        "evil.example.net",
        "10.0.0.5",
    }
    assert g["truncated"] is False
    co = "co_occurs_with"
    assert edge_keys(g) == {
        (co, "10.0.0.5", "198.51.100.9"),
        (co, "10.0.0.5", "203.0.113.45"),
        (co, "198.51.100.9", "203.0.113.45"),
        (co, "203.0.113.45", "http://evil.example.net/g"),
        (co, "evil.example.net", "10.0.0.5"),
        (co, "evil.example.net", "203.0.113.45"),
        (co, "relay.example.org", "10.0.0.5"),
        (co, "relay.example.org", "198.51.100.9"),
        (co, "relay.example.org", "203.0.113.45"),
        # both ends are neighbors of the centre, so the structural link between them is shown too
        ("url_host", "http://evil.example.net/g", "evil.example.net"),
    }
    for e in g["edges"]:
        assert e["explanation"] and 0 < e["confidence"] <= 1 and e["evidence_count"] >= 1


def test_depth_two_reaches_the_host_through_the_url(analyst):
    upload(analyst, "see 203.0.113.45 and hxxp://evil[.]example[.]net/g now\n")
    nid = nodes_by_value(analyst)["203.0.113.45"]["id"]
    d1 = analyst.get(f"/api/graph/nodes/{nid}/neighbors", params={"depth": 1}).json()
    d2 = analyst.get(f"/api/graph/nodes/{nid}/neighbors", params={"depth": 2}).json()
    assert {n["value"] for n in d1["nodes"]} == {"203.0.113.45", "http://evil.example.net/g"}
    assert {n["value"] for n in d2["nodes"]} == {
        "203.0.113.45",
        "http://evil.example.net/g",
        "evil.example.net",
    }
    assert ("url_host", "http://evil.example.net/g", "evil.example.net") in edge_keys(d2)


def test_edge_and_node_filters_shape_the_result(seeded):
    url_id = nodes_by_value(seeded)["http://evil.example.net/g"]["id"]
    only_structural = seeded.get(
        f"/api/graph/nodes/{url_id}/neighbors", params={"relation_type": "url_host"}
    ).json()
    assert {e["relation_type"] for e in only_structural["edges"]} == {"url_host"}
    assert {n["value"] for n in only_structural["nodes"]} == {"http://evil.example.net/g", "evil.example.net"}
    strong = seeded.get(f"/api/graph/nodes/{url_id}/neighbors", params={"min_confidence": 0.9}).json()
    assert {e["kind"] for e in strong["edges"]} == {"structural"}
    ip_only = seeded.get(f"/api/graph/nodes/{url_id}/neighbors", params={"subtype": "ipv4"}).json()
    assert {n["subtype"] for n in ip_only["nodes"] if n["id"] != url_id} <= {"ipv4"}
    center = seeded.get(f"/api/graph/nodes/{url_id}/neighbors", params={"verdict": "benign"}).json()
    assert [n["id"] for n in center["nodes"]] == [url_id]  # the centre always stays


def test_expansion_is_capped_and_says_so(analyst):
    upload(analyst, "hub 203.0.113.45 with " + " ".join(f"198.51.100.{i}" for i in range(1, 11)) + "\n")
    nid = nodes_by_value(analyst)["203.0.113.45"]["id"]
    g = analyst.get(f"/api/graph/nodes/{nid}/neighbors", params={"limit": 3}).json()
    assert len(g["nodes"]) == 4 and g["truncated"] is True and "at most 3 neighbors" in g["notes"][0]


def test_neighbor_parameter_validation(seeded):
    nid = nodes_by_value(seeded)["203.0.113.45"]["id"]
    for params in (
        {"depth": 3},
        {"depth": 0},
        {"limit": 0},
        {"limit": 301},
        {"min_confidence": 2},
        {"relation_type": "owns"},
        {"subtype": "ip"},
        {"verdict": "evil"},
    ):
        assert seeded.get(f"/api/graph/nodes/{nid}/neighbors", params=params).status_code == 422, params
    assert seeded.get("/api/graph/nodes/99999/neighbors").status_code == 404


# ------------------------------------------------------------------ relationship detail
def test_relationship_detail_explains_itself_and_cites_both_ends(seeded):
    nid = nodes_by_value(seeded)["203.0.113.45"]["id"]
    g = seeded.get(f"/api/graph/nodes/{nid}/neighbors").json()
    edge = next(e for e in g["edges"] if e["relation_type"] == "co_occurs_with" and e["document_count"] >= 1)
    d = seeded.get(f"/api/graph/edges/{edge['id']}").json()
    assert "correlation signal only" in d["explanation"] and "same actor" in d["explanation"]
    assert (
        d["kind"] == "correlation" and "0.60" in d["rule"] and d["evidence_shown"] == len(d["evidence"]) >= 1
    )
    ev = d["evidence"][0]
    assert ev["document_title"].startswith("Report") and ev["extracted_by"] == "graph:v1"
    assert (
        ev["location"]["src"]["raw"] in ev["evidence_text"]
        and ev["location"]["dst"]["raw"] in ev["evidence_text"]
    )
    assert d["source_node"]["id"] == d["source"] and d["target_node"]["id"] == d["target"]
    assert seeded.get("/api/graph/edges/99999").status_code == 404


def test_confidence_reflects_independent_documents(seeded):
    nid = nodes_by_value(seeded)["203.0.113.45"]["id"]
    g = seeded.get(f"/api/graph/nodes/{nid}/neighbors", params={"limit": 300}).json()
    names = {n["id"]: n["value"] for n in g["nodes"]}
    by = {(names[e["source"]], names[e["target"]], e["relation_type"]): e for e in g["edges"]}
    single = by[("203.0.113.45", "http://evil.example.net/g", "co_occurs_with")]
    assert single["document_count"] == 1 and single["confidence"] < 0.4
    assert all(e["confidence"] <= 0.6 for e in g["edges"] if e["kind"] == "correlation")


def test_relation_types_catalogue(seeded):
    r = seeded.get("/api/graph/relation-types").json()
    assert {x["relation_type"] for x in r} == {"url_host", "email_domain", "co_occurs_with"}
    assert {x["kind"] for x in r} == {"structural", "correlation"} and all(x["rule"] for x in r)


# ------------------------------------------------------------------ shared infrastructure
def test_shared_infrastructure_lists_repeated_values_with_caveats(seeded):
    r = seeded.get("/api/graph/shared-infrastructure").json()
    pivots = {p["node"]["value"]: p for p in r["pivots"]}
    assert set(pivots) == {"203.0.113.45", "evil.example.net"}
    top = pivots["203.0.113.45"]
    assert top["document_count"] == 3 and [d["title"] for d in top["documents"]] == [
        "Report one",
        "Report two",
        "Report three",
    ]
    assert top["score"] == 0.4 and top["score"] <= 0.6
    assert (
        "correlation signal only" in top["explanation"]
        and "does not show a common operator" in top["explanation"]
    )
    assert "not proof of the same operator" in r["note"]
    d2 = next(d for d in top["documents"] if d["title"] == "Report two")
    assert {n["value"] for n in d2["neighbors"]} >= {"relay.example.org", "198.51.100.9"}
    assert (
        r["excluded_non_public"] == 1
    )  # 10.0.0.5 is in two reports but sharing a private address means nothing
    assert "10.0.0.5" not in pivots


def test_shared_infrastructure_parameters(seeded):
    assert {
        p["node"]["value"]
        for p in seeded.get("/api/graph/shared-infrastructure", params={"min_documents": 3}).json()["pivots"]
    } == {"203.0.113.45"}
    assert [
        p["node"]["value"]
        for p in seeded.get("/api/graph/shared-infrastructure", params={"subtype": "domain"}).json()["pivots"]
    ] == ["evil.example.net"]
    assert seeded.get("/api/graph/shared-infrastructure", params={"subtype": "url"}).status_code == 422
    assert seeded.get("/api/graph/shared-infrastructure", params={"min_documents": 1}).status_code == 422
    assert (
        seeded.get("/api/graph/shared-infrastructure", params={"limit": 1}).json()["pivots"][0]["node"][
            "value"
        ]
        == "203.0.113.45"
    )


def test_shared_infrastructure_is_empty_with_no_data_and_with_one_document(analyst):
    assert analyst.get("/api/graph/shared-infrastructure").json()["pivots"] == []
    upload(analyst, DOC1)
    assert analyst.get("/api/graph/shared-infrastructure").json()["pivots"] == []


# ------------------------------------------------------------------ saved views
def make_view(c, name="My view", ids=(1, 2), **extra):
    body = {
        "name": name,
        "filters": {"min_confidence": 0.2},
        "layout": {"node_ids": list(ids), "positions": {str(i): {"x": i * 10.5, "y": -i} for i in ids}},
        **extra,
    }
    return c.post("/api/graph/views", json=body)


def test_views_roundtrip_and_graph_is_rebuilt_from_current_data(seeded):
    ids = [n["id"] for n in nodes_by_value(seeded).values()][:3]
    saved = make_view(seeded, "Investigation A", ids)
    assert saved.status_code == 201 and saved.json()["layout"]["positions"][str(ids[0])] == {
        "x": ids[0] * 10.5,
        "y": -ids[0],
    }
    assert [v["name"] for v in seeded.get("/api/graph/views").json()] == ["Investigation A"]
    loaded = seeded.get(f"/api/graph/views/{saved.json()['id']}").json()
    assert {n["id"] for n in loaded["graph"]["nodes"]} == set(ids) and loaded["missing_node_ids"] == []
    assert loaded["filters"]["min_confidence"] == 0.2


def test_view_names_are_unique_per_user_unless_overwritten(seeded, admin):
    assert make_view(seeded, "dup").status_code == 201
    assert make_view(seeded, "dup").status_code == 409
    assert make_view(seeded, "dup", ids=(3,), overwrite=True).status_code == 201
    assert seeded.get("/api/graph/views").json()[0]["layout"]["node_ids"] == [3]
    assert make_view(admin, "dup").status_code == 201  # another user may reuse the name


def test_views_are_private_to_their_owner_but_admins_can_open_them(seeded, viewer, admin):
    vid = make_view(seeded, "private").json()["id"]
    assert viewer.get(f"/api/graph/views/{vid}").status_code == 404
    assert viewer.delete(f"/api/graph/views/{vid}").status_code == 404
    assert viewer.get("/api/graph/views").json() == []
    assert admin.get(f"/api/graph/views/{vid}").status_code == 200
    assert make_view(viewer, "mine").status_code == 201  # viewers keep personal views too


def test_deleting_a_view_and_missing_nodes_after_document_removal(seeded, admin):
    nid = nodes_by_value(seeded)["198.51.100.9"]["id"]  # only in report two
    vid = make_view(seeded, "v", ids=(nid,)).json()["id"]
    admin.delete("/api/documents/2")
    loaded = seeded.get(f"/api/graph/views/{vid}").json()
    assert loaded["missing_node_ids"] == [nid] and loaded["graph"]["nodes"] == []
    assert seeded.delete(f"/api/graph/views/{vid}").status_code == 204
    assert seeded.get(f"/api/graph/views/{vid}").status_code == 404


def test_view_input_is_validated(seeded):
    bad = [
        {"name": "  ", "layout": {}},
        {"name": "x", "filters": {"relation_type": ["owns"]}},
        {"name": "x", "filters": {"subtype": ["ip"]}},
        {"name": "x", "filters": {"verdict": ["evil"]}},
        {"name": "x", "filters": {"min_confidence": 5}},
        {"name": "x", "filters": {"extra": 1}},
        {"name": "x", "layout": {"node_ids": list(range(1, 400))}},
        {"name": "x", "layout": {"node_ids": [0]}},
        {"name": "x", "layout": {"positions": {"abc": {"x": 1, "y": 1}}}},
        {"name": "x", "layout": {"positions": {"1": {"x": 1e12, "y": 1}}}},
        {"name": "n" * 101},
    ]
    for body in bad:
        assert seeded.post("/api/graph/views", json=body).status_code == 422, body


def test_view_count_is_limited_per_user(seeded):
    for i in range(50):
        assert make_view(seeded, f"v{i}").status_code == 201
    assert make_view(seeded, "one too many").status_code == 409


def test_view_writes_need_csrf_header_and_login(app, seeded, client):
    from fastapi.testclient import TestClient

    with TestClient(app) as raw:
        raw.cookies.update(seeded.cookies)
        assert raw.post("/api/graph/views", json={"name": "x"}).status_code == 403
    assert client.get("/api/graph/views").status_code == 401


# ------------------------------------------------------------------ export
def test_json_export_carries_provenance_and_labels(seeded):
    r = seeded.get("/api/graph/export")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert 'attachment; filename="threatgraph-export-' in r.headers["content-disposition"]
    data = json.loads(r.text)
    assert data["generated_by"] == "analyst@example.com" and "correlation signals" in data["notice"]
    assert len(data["nodes"]) == 6 and len(data["edges"]) == 10
    edge = next(e for e in data["edges"] if e["relation_type"] == "co_occurs_with")
    assert (
        edge["explanation"]
        and edge["evidence"][0]["evidence_text"]
        and "src" in edge["evidence"][0]["location"]
    )
    assert all("simulated" in n for n in data["nodes"])


def test_export_subset_by_nodes_and_by_view(seeded):
    names = nodes_by_value(seeded)
    ids = [names["203.0.113.45"]["id"], names["http://evil.example.net/g"]["id"]]
    sub = json.loads(seeded.get("/api/graph/export", params={"node_ids": ",".join(map(str, ids))}).text)
    assert {n["id"] for n in sub["nodes"]} == set(ids) and len(sub["edges"]) == 1
    vid = make_view(seeded, "exp", ids=tuple(ids)).json()["id"]
    via = json.loads(seeded.get("/api/graph/export", params={"view_id": vid}).text)
    assert {n["id"] for n in via["nodes"]} == set(ids)
    strong = json.loads(seeded.get("/api/graph/export", params={"min_confidence": 0.9}).text)
    assert {e["relation_type"] for e in strong["edges"]} == {"url_host"}


def test_csv_export_has_one_row_per_relationship(seeded):
    r = seeded.get("/api/graph/export", params={"format": "csv"})
    assert r.headers["content-type"].startswith("text/csv") and r.headers["content-disposition"].endswith(
        '.csv"'
    )
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert rows and {"source", "relation", "target", "confidence", "explanation", "simulated"} <= set(rows[0])
    assert any(x["relation"] == "url_host" and x["source"] == "http://evil.example.net/g" for x in rows)


def test_csv_cells_cannot_become_spreadsheet_formulas():
    for evil in ('=HYPERLINK("http://x")', "+1+1", "-2+3", "@SUM(A1)", "\tcmd", "\rcmd"):
        assert _csv_safe(evil).startswith("'")
    assert _csv_safe("plain") == "plain" and _csv_safe(None) == "" and _csv_safe(0.5) == "0.5"


def test_export_validation_audit_and_auth(seeded, client, db):
    assert seeded.get("/api/graph/export", params={"format": "xml"}).status_code == 422
    assert seeded.get("/api/graph/export", params={"node_ids": "1,abc"}).status_code == 422
    assert seeded.get("/api/graph/export", params={"node_ids": "0"}).status_code == 422
    assert seeded.get("/api/graph/export", params={"relation_type": "owns"}).status_code == 422
    assert seeded.get("/api/graph/export", params={"view_id": 999}).status_code == 404
    seeded.get("/api/graph/export", params={"format": "csv"})
    db.expire_all()
    exports = [a for a in db.query(AuditLog).all() if a.action == "graph.export"]
    assert exports and "format=csv" in exports[-1].detail and "scope=entire graph" in exports[-1].detail
    assert client.get("/api/graph/export").status_code == 401


def test_empty_database_graph_endpoints_return_empty_results(analyst):
    assert analyst.get("/api/graph/nodes").json() == {"total": 0, "limit": 25, "offset": 0, "items": []}
    exp = json.loads(analyst.get("/api/graph/export").text)
    assert exp["nodes"] == [] and exp["edges"] == []


def test_all_graph_read_endpoints_require_login(client):
    for path in (
        "/graph/nodes",
        "/graph/nodes/1",
        "/graph/nodes/1/neighbors",
        "/graph/edges/1",
        "/graph/shared-infrastructure",
        "/graph/relation-types",
        "/graph/views",
        "/graph/export",
    ):
        assert client.get(f"/api{path}").status_code == 401, path


def test_subgraph_returns_requested_nodes_and_the_edges_between_them(seeded):
    names = nodes_by_value(seeded)
    ids = [
        names["203.0.113.45"]["id"],
        names["http://evil.example.net/g"]["id"],
        names["evil.example.net"]["id"],
    ]
    g = seeded.get("/api/graph/subgraph", params={"node_ids": ",".join(map(str, ids))}).json()
    assert {n["id"] for n in g["nodes"]} == set(ids)
    assert edge_keys(g) == {
        ("co_occurs_with", "203.0.113.45", "http://evil.example.net/g"),
        ("co_occurs_with", "evil.example.net", "203.0.113.45"),
        ("url_host", "http://evil.example.net/g", "evil.example.net"),
    }
    strong = seeded.get(
        "/api/graph/subgraph", params={"node_ids": ",".join(map(str, ids)), "relation_type": "url_host"}
    ).json()
    assert edge_keys(strong) == {("url_host", "http://evil.example.net/g", "evil.example.net")}
    ghost = seeded.get("/api/graph/subgraph", params={"node_ids": f"{ids[0]},99999"}).json()
    assert [n["id"] for n in ghost["nodes"]] == [ids[0]]  # unknown ids are simply absent


def test_subgraph_validation_and_auth(seeded, client):
    assert seeded.get("/api/graph/subgraph").status_code == 422
    assert seeded.get("/api/graph/subgraph", params={"node_ids": "1,x"}).status_code == 422
    assert seeded.get("/api/graph/subgraph", params={"node_ids": "0"}).status_code == 422
    assert (
        seeded.get("/api/graph/subgraph", params={"node_ids": ",".join(map(str, range(1, 302)))}).status_code
        == 422
    )
    assert (
        seeded.get("/api/graph/subgraph", params={"node_ids": "1", "relation_type": "owns"}).status_code
        == 422
    )
    assert client.get("/api/graph/subgraph", params={"node_ids": "1"}).status_code == 401
