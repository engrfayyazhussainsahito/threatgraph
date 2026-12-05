from __future__ import annotations

import pytest
from sqlalchemy import select

from app.db.models import AuditLog, Document, Evidence, IngestionLog, Node
from app.ingestion.fetch import Fetcher, is_public_ip

from .conftest import client_for, make_settings
from .helpers import local_server, make_pdf

H256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
REPORT = (
    "SIMULATED test report.\n"
    "The loader beacons to hxxps://update[.]cdn-sync[.]net/gate.php and 203.0.113.45.\n"
    "Operator mail: bad.guy@mail-relay.org. See CVE-2024-3094.\n"
    f"Sample hash {H256}.\n"
    "Internal host 10.0.0.5 was also seen. Version 2.4.1.7 of the tool.\n"
)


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


def upload(c, content: bytes | str, name="report.txt", **form):
    data = content.encode() if isinstance(content, str) else content
    return c.post("/api/documents", files={"file": (name, data)}, data=form)


def ioc_values(c, **params) -> dict[tuple[str, str], dict]:
    page = c.get("/api/iocs", params={"limit": 200, **params}).json()
    return {(i["subtype"], i["value"]): i for i in page["items"]}


# ------------------------------------------------------------------ happy path and provenance
def test_upload_processes_document_and_stores_indicators_with_provenance(analyst):
    r = upload(analyst, REPORT, published_at="2026-03-01")
    assert r.status_code == 202
    created = r.json()
    assert created["status"] == "pending" and created["duplicate"] is False and created["kind"] == "text"

    detail = analyst.get(f"/api/documents/{created['id']}").json()
    assert detail["status"] == "processed" and detail["error"] is None
    assert detail["submitted_by_email"] == "analyst@example.com" and detail["indicator_count"] == 8
    assert [(e["stage"], e["outcome"]) for e in detail["log"]] == [
        ("load", "ok"), ("extract_text", "ok"), ("extract_iocs", "ok"), ("store", "ok"), ("build_graph", "ok"),
    ]
    assert detail["extraction"]["unique_by_type"] == {
        "url": 1, "domain": 2, "ipv4": 2, "email": 1, "cve": 1, "sha256": 1,
    }
    assert detail["extraction"]["suppressed_by_reason"] == {"version-like": 1}
    assert detail["text_length"] == len(REPORT) and detail["text_preview"].startswith("SIMULATED")

    iocs = ioc_values(analyst)
    assert set(iocs) == {
        ("url", "https://update.cdn-sync.net/gate.php"), ("domain", "update.cdn-sync.net"),
        ("ipv4", "203.0.113.45"), ("ipv4", "10.0.0.5"), ("email", "bad.guy@mail-relay.org"),
        ("domain", "mail-relay.org"), ("cve", "CVE-2024-3094"), ("sha256", H256),
    }
    assert iocs[("cve", "CVE-2024-3094")]["type"] == "vulnerability"
    assert iocs[("ipv4", "203.0.113.45")]["verdict"] == "example"  # RFC 5737 range
    assert "private-address" in iocs[("ipv4", "10.0.0.5")]["tags"]
    assert iocs[("ipv4", "10.0.0.5")]["verdict"] == "unknown"
    assert all(i["verdict"] != "malicious" for i in iocs.values())


def test_every_evidence_row_points_at_the_exact_text_in_the_document(app, analyst, db):
    doc_id = upload(analyst, REPORT).json()["id"]
    db.expire_all()
    doc = db.get(Document, doc_id)
    rows = list(db.scalars(select(Evidence).where(Evidence.document_id == doc_id, Evidence.node_id.is_not(None))))
    assert len(rows) >= 8
    for ev in db.scalars(select(Evidence).where(Evidence.document_id == doc_id, Evidence.edge_id.is_not(None))):
        for side in ("src", "dst"):  # relationship evidence cites BOTH ends at their exact offsets
            span = ev.location[side]
            assert doc.text[span["start"] : span["end"]] == span["raw"] and span["raw"] in ev.evidence_text
        assert ev.extracted_by == "graph:v1"
    for ev in rows:
        loc = ev.location
        assert doc.text[loc["start"] : loc["end"]] == loc["raw"]
        assert loc["raw"] in ev.evidence_text
        assert ev.extracted_by == "extractor:v1" and 0 < ev.confidence <= 1
    by_raw = {e.location["raw"]: e for e in rows}
    assert by_raw["hxxps://update[.]cdn-sync[.]net/gate.php"].location["defanged"] is True
    assert by_raw["203.0.113.45"].location["defanged"] is False
    assert by_raw["update[.]cdn-sync[.]net"].location["derived_from"] == "url"


def test_detail_endpoint_shows_evidence_and_document_title(analyst):
    upload(analyst, REPORT, title="Loader write-up")
    ioc = ioc_values(analyst)[("sha256", H256)]
    d = analyst.get(f"/api/iocs/{ioc['id']}").json()
    assert d["evidence_total"] == 1 and d["evidence"][0]["document_title"] == "Loader write-up"
    assert H256 in d["evidence"][0]["evidence_text"] and d["verdict"] == "unknown"
    assert d["document_count"] == 1 and d["verdict_evidence_ids"] == []


def test_published_date_drives_first_and_last_seen(analyst):
    upload(analyst, "seen 198.51.100.9", published_at="2026-03-01")
    item = ioc_values(analyst)[("ipv4", "198.51.100.9")]
    assert item["first_seen"].startswith("2026-03-01") and item["last_seen"].startswith("2026-03-01")
    assert upload(analyst, "x 198.51.100.10", published_at="not-a-date").status_code == 422
    assert upload(analyst, "y 198.51.100.11", published_at="2026-03-05T10:00:00+05:00").status_code == 202


def test_dashboard_reflects_ingested_data(analyst):
    assert analyst.get("/api/dashboard/stats").json()["counts"]["documents"] == 0
    upload(analyst, REPORT)
    stats = analyst.get("/api/dashboard/stats").json()
    assert stats["counts"]["documents"] == 1 and stats["counts"]["iocs"] == 7 and stats["counts"]["nodes"] == 8
    assert stats["counts"]["evidence"] >= 8 and stats["ioc_verdicts"]["example"] == 1  # only 203.0.113.45 is a documentation range
    assert stats["simulated_nodes"] == 0  # uploads are never SIMULATED


# ------------------------------------------------------------------ dedup, re-seen indicators
def test_same_file_twice_is_reported_as_duplicate_and_not_reprocessed(analyst):
    first = upload(analyst, REPORT).json()
    again = upload(analyst, REPORT, name="renamed.txt")
    assert again.status_code == 202 and again.json()["duplicate"] is True and again.json()["id"] == first["id"]
    assert analyst.get("/api/documents").json()["total"] == 1
    assert analyst.get("/api/dashboard/stats").json()["counts"]["evidence"] == analyst.get(
        "/api/dashboard/stats"
    ).json()["counts"]["evidence"]


def test_indicator_seen_in_two_documents_is_one_node_with_two_documents_of_evidence(analyst):
    upload(analyst, "first report mentions 198.51.100.77", published_at="2026-01-10")
    upload(analyst, "second report also mentions 198.51.100.77", published_at="2026-02-20")
    item = ioc_values(analyst)[("ipv4", "198.51.100.77")]
    assert item["document_count"] == 2 and item["evidence_count"] == 2
    assert item["first_seen"].startswith("2026-01-10") and item["last_seen"].startswith("2026-02-20")
    assert analyst.get("/api/iocs", params={"q": "198.51.100.77"}).json()["total"] == 1


def test_reingesting_an_indicator_never_overrides_an_analyst_verdict(analyst):
    upload(analyst, "seen 8.8.4.4 in the wild")
    ioc = ioc_values(analyst)[("ipv4", "8.8.4.4")]
    r = analyst.patch(f"/api/iocs/{ioc['id']}/verdict", json={"verdict": "benign", "reason": "public resolver"})
    assert r.status_code == 200
    upload(analyst, "another report: 8.8.4.4 again")
    after = analyst.get(f"/api/iocs/{ioc['id']}").json()
    assert after["verdict"] == "benign" and after["verdict_reason"] == "public resolver"
    assert after["evidence_total"] == 2 and after["verdict_set_by"] == "analyst@example.com"


def test_repeat_occurrences_beyond_the_cap_are_counted_but_not_stored(analyst):
    doc = upload(analyst, "hit 198.51.100.5\n" * 40).json()
    d = analyst.get(f"/api/documents/{doc['id']}").json()
    assert d["extraction"]["evidence_not_stored"] == 15
    assert ioc_values(analyst)[("ipv4", "198.51.100.5")]["evidence_count"] == 25
    assert any("15 repeat occurrences" in (e["detail"] or "") for e in d["log"])


# ------------------------------------------------------------------ other formats
def test_pdf_upload_records_page_numbers(analyst, db):
    doc_id = upload(analyst, make_pdf(["page one 203.0.113.1", "page two evil[.]example[.]net"]), "r.pdf").json()["id"]
    assert analyst.get(f"/api/documents/{doc_id}").json()["status"] == "processed"
    pages = {e.location["raw"]: e.location["page"] for e in db.scalars(select(Evidence))}
    assert pages["203.0.113.1"] == 1 and pages["evil[.]example[.]net"] == 2


def test_html_upload_ignores_hidden_markup(analyst):
    html = (
        "<html><head><script>var x='198.51.100.1'</script></head><body><!-- 198.51.100.2 -->"
        "<p>Real indicator 198.51.100.3</p><a href='http://198.51.100.4/nav'>menu</a></body></html>"
    )
    upload(analyst, html, "page.html")
    assert {v for (_, v) in ioc_values(analyst)} == {"198.51.100.3"}


def test_scanned_pdf_is_processed_with_a_warning(analyst):
    doc_id = upload(analyst, make_pdf([""]), "scan.pdf").json()["id"]
    d = analyst.get(f"/api/documents/{doc_id}").json()
    assert d["status"] == "processed" and d["indicator_count"] == 0
    assert any(e["outcome"] == "warn" and "no extractable text" in e["detail"] for e in d["log"])


def test_unreadable_pdf_fails_with_a_clear_reason(analyst):
    doc_id = upload(analyst, b"%PDF-1.4\nnot really a pdf \x00 garbage", "bad.pdf").json()["id"]
    d = analyst.get(f"/api/documents/{doc_id}").json()
    assert d["status"] == "failed" and d["error"] == "PDF could not be read"
    assert d["log"][-1]["stage"] == "extract_text" and d["log"][-1]["outcome"] == "error"


# ------------------------------------------------------------------ rejection and access control
def test_disallowed_and_disguised_files_are_rejected_before_anything_is_stored(app, analyst, db, admin):
    assert upload(analyst, b"MZ\x90\x00" + b"\x00" * 64, "evil.txt").status_code == 415
    assert upload(analyst, b"hello", "evil.exe").status_code == 415
    assert upload(analyst, b"", "empty.txt").status_code == 400
    assert analyst.post("/api/documents", data={}).status_code == 422  # no file at all
    assert db.query(Document).count() == 0
    actions = [a.action for a in db.scalars(select(AuditLog))]
    assert actions.count("document.upload_rejected") == 3
    assert not (app.state.settings.data_dir and list((__import__("pathlib").Path(app.state.settings.data_dir) / "uploads").glob("*"))
                if (__import__("pathlib").Path(app.state.settings.data_dir) / "uploads").exists() else False)


def test_oversized_upload_is_rejected(tmp_path):
    from fastapi.testclient import TestClient

    from app.core.security import hash_password
    from app.db.base import Base
    from app.db.models import User
    from app.main import create_app

    small = create_app(make_settings(data_dir=str(tmp_path), max_upload_bytes=1000))
    Base.metadata.create_all(small.state.engine)
    with small.state.session_factory() as s:
        s.add(User(email="a@example.com", password_hash=hash_password("correct-horse-battery"), role="analyst"))
        s.commit()
    with TestClient(small, headers={"X-TG-CSRF": "1"}) as c:
        c.post("/api/auth/login", json={"email": "a@example.com", "password": "correct-horse-battery"})
        assert upload(c, "a" * 1001).status_code == 413
        assert upload(c, "a" * 1000).status_code == 202


def test_roles_and_authentication(app, analyst, viewer, client):
    assert upload(viewer, "x 198.51.100.1").status_code == 403
    assert viewer.post("/api/documents/url", json={"url": "http://example.com/"}).status_code == 403
    assert upload(client, "x 198.51.100.1").status_code == 401
    upload(analyst, "x 198.51.100.1")
    assert viewer.get("/api/documents").status_code == 200 and viewer.get("/api/iocs").status_code == 200
    assert client.get("/api/documents").status_code == 401 and client.get("/api/iocs").status_code == 401
    assert viewer.delete("/api/documents/1").status_code == 403
    assert analyst.delete("/api/documents/1").status_code == 403


def test_csrf_header_required_on_upload(app, analyst):
    from fastapi.testclient import TestClient

    with TestClient(app) as raw:
        raw.cookies.update(analyst.cookies)
        r = raw.post("/api/documents", files={"file": ("a.txt", b"x")})
        assert r.status_code == 403


def test_ingestion_rate_limit(tmp_path):
    from fastapi.testclient import TestClient

    from app.core.security import hash_password
    from app.db.base import Base
    from app.db.models import User
    from app.main import create_app

    limited = create_app(make_settings(data_dir=str(tmp_path), ingest_rate_limit=3))
    Base.metadata.create_all(limited.state.engine)
    with limited.state.session_factory() as s:
        s.add(User(email="a@example.com", password_hash=hash_password("correct-horse-battery"), role="analyst"))
        s.commit()
    with TestClient(limited, headers={"X-TG-CSRF": "1"}) as c:
        c.post("/api/auth/login", json={"email": "a@example.com", "password": "correct-horse-battery"})
        codes = [upload(c, f"doc {i} 198.51.100.{i}").status_code for i in range(5)]
    assert codes == [202, 202, 202, 429, 429]


# ------------------------------------------------------------------ failure handling
def test_unexpected_errors_are_hidden_from_users_and_marked_failed(analyst, monkeypatch):
    import app.ingestion.pipeline as pipeline

    def boom(_text):
        raise RuntimeError("secret internal path /srv/app/db.sqlite exploded")

    monkeypatch.setattr(pipeline, "extract", boom)
    doc_id = upload(analyst, "198.51.100.1").json()["id"]
    d = analyst.get(f"/api/documents/{doc_id}").json()
    assert d["status"] == "failed" and "secret" not in str(d) and "exploded" not in str(d)
    assert d["error"] == "unexpected error while processing; see the server log"
    assert d["log"][-1]["stage"] == "internal"
    assert analyst.get("/api/dashboard/stats").json()["counts"]["nodes"] == 0  # nothing half-stored


# ------------------------------------------------------------------ URL ingestion
def test_url_ingestion_syntax_is_checked_immediately(analyst):
    for url, frag in [
        ("ftp://example.com/x", "only http"), ("http://example.com:22/", "port 22"),
        ("http://user:pw@example.com/", "credentials"), ("file:///etc/passwd", "only http"),
    ]:
        r = analyst.post("/api/documents/url", json={"url": url})
        assert r.status_code == 422 and frag in r.json()["detail"], url
    assert analyst.get("/api/documents").json()["total"] == 0


def test_url_pointing_at_a_private_address_is_refused_by_the_default_fetcher(analyst):
    r = analyst.post("/api/documents/url", json={"url": "http://127.0.0.1:8080/secret"})
    assert r.status_code == 202
    d = analyst.get(f"/api/documents/{r.json()['id']}").json()
    assert d["status"] == "failed" and "non-public" in d["error"] and d["log"][-1]["stage"] == "fetch"
    cloud = analyst.post("/api/documents/url", json={"url": "http://169.254.169.254/latest/meta-data/"})
    assert analyst.get(f"/api/documents/{cloud.json()['id']}").json()["status"] == "failed"


def test_url_ingestion_end_to_end_against_a_local_server(app, analyst):
    html = b"<html><body><p>C2 at 198.51.100.66 via hxxp://bad[.]example[.]org/x</p></body></html>"
    routes = {
        "/report": lambda h: h.reply(200, html, "text/html; charset=utf-8"),
        "/bin": lambda h: h.reply(200, b"MZ\x90\x00" + b"\x00" * 64, "text/plain"),
        "/zip": lambda h: h.reply(200, b"PK", "application/zip"),
    }
    with local_server(routes) as (host, port):
        app.state.settings.fetch_allowed_ports = str(port)
        app.state.fetcher_factory = lambda: Fetcher(
            max_bytes=1_000_000, allowed_ports=None, ip_ok=lambda ip: ip == "127.0.0.1" or is_public_ip(ip)
        )
        ok = analyst.post("/api/documents/url", json={"url": f"http://{host}:{port}/report", "title": "Web report"})
        disguised = analyst.post("/api/documents/url", json={"url": f"http://{host}:{port}/bin"})
        zipped = analyst.post("/api/documents/url", json={"url": f"http://{host}:{port}/zip"})
        again = analyst.post("/api/documents/url", json={"url": f"http://{host}:{port}/report"})
    d = analyst.get(f"/api/documents/{ok.json()['id']}").json()
    assert d["status"] == "processed" and d["title"] == "Web report" and d["source_type"] == "url"
    assert d["sha256"] and d["kind"] == "html" and d["log"][0]["stage"] == "fetch"
    assert {v for (_, v) in ioc_values(analyst)} == {"198.51.100.66", "bad.example.org", "http://bad.example.org/x"}
    bad = analyst.get(f"/api/documents/{disguised.json()['id']}").json()
    assert bad["status"] == "failed" and "not a text document" in bad["error"] and bad["log"][-1]["stage"] == "validate"
    assert analyst.get(f"/api/documents/{zipped.json()['id']}").json()["error"].startswith("content type")
    dup = analyst.get(f"/api/documents/{again.json()['id']}").json()
    assert dup["status"] == "failed" and "already ingested" in dup["error"]


# ------------------------------------------------------------------ deleting documents
def test_delete_removes_orphaned_indicators_but_keeps_shared_ones(analyst, admin, db):
    a = upload(analyst, "only here 198.51.100.1 and shared 198.51.100.2").json()["id"]
    b = upload(analyst, "other doc with shared 198.51.100.2").json()["id"]
    r = admin.delete(f"/api/documents/{a}")
    assert r.status_code == 200
    assert r.json() == {
        "document_id": a, "evidence_deleted": 3, "indicators_deleted": 1, "edges_deleted": 1, "verdicts_reset": 0,
    }  # 2 indicator occurrences + the 1 co-occurrence passage; the relationship went with its only evidence
    left = ioc_values(admin)
    assert set(left) == {("ipv4", "198.51.100.2")} and left[("ipv4", "198.51.100.2")]["evidence_count"] == 1
    assert admin.get(f"/api/documents/{a}").status_code == 404 and admin.get(f"/api/documents/{b}").status_code == 200
    assert db.query(IngestionLog).filter_by(document_id=a).count() == 0
    assert any(x.action == "document.delete" for x in db.scalars(select(AuditLog)))
    assert admin.delete("/api/documents/9999").status_code == 404


def test_a_malicious_verdict_does_not_outlive_its_evidence(analyst, admin):
    a = upload(analyst, "report A says 198.51.100.8 is the C2").json()["id"]
    upload(analyst, "report B also lists 198.51.100.8")
    ioc = ioc_values(analyst)[("ipv4", "198.51.100.8")]
    ev = analyst.get(f"/api/iocs/{ioc['id']}").json()["evidence"]
    cited = next(e["id"] for e in ev if e["document_title"] == "report.txt" and "report A" in e["evidence_text"])
    assert analyst.patch(
        f"/api/iocs/{ioc['id']}/verdict", json={"verdict": "malicious", "reason": "named as C2", "evidence_ids": [cited]}
    ).status_code == 200
    r = admin.delete(f"/api/documents/{a}")
    assert r.json()["verdicts_reset"] == 1 and r.json()["indicators_deleted"] == 0
    after = analyst.get(f"/api/iocs/{ioc['id']}").json()
    assert after["verdict"] == "unknown" and after["verdict_evidence_ids"] == [] and "deleted" in after["verdict_reason"]


# ------------------------------------------------------------------ listing, filtering, verdicts
def seed(analyst):
    upload(analyst, "doc one: 198.51.100.1 evil-one.net 100%_real.example.org h@evil-one.net " + H256)
    upload(analyst, "doc two: 198.51.100.1 and 198.51.100.1 again, 203.0.113.9 plus 8.8.8.8 and example.com")


def test_filters_sorting_and_pagination(analyst):
    seed(analyst)
    assert set(ioc_values(analyst, subtype="ipv4")) == {
        ("ipv4", "198.51.100.1"), ("ipv4", "203.0.113.9"), ("ipv4", "8.8.8.8"),
    }
    assert {k[1] for k in ioc_values(analyst, verdict="example")} == {
        "198.51.100.1", "203.0.113.9", "example.com",
    }
    assert {k[1] for k in ioc_values(analyst, q="EVIL-ONE")} == {"evil-one.net", "h@evil-one.net"}
    assert analyst.get("/api/iocs", params={"q": "%"}).json()["total"] == 0  # LIKE wildcards are literal
    assert analyst.get("/api/iocs", params={"q": "_"}).json()["total"] == 0
    assert {k[1] for k in ioc_values(analyst, document_id=2)} == {"198.51.100.1", "203.0.113.9", "8.8.8.8", "example.com"}
    assert ioc_values(analyst, simulated="true") == {}
    top = analyst.get("/api/iocs", params={"sort": "evidence", "limit": 1}).json()
    assert top["items"][0]["value"] == "198.51.100.1" and top["items"][0]["document_count"] == 2 and top["items"][0]["evidence_count"] == 3
    page1 = analyst.get("/api/iocs", params={"sort": "value", "limit": 3}).json()
    page2 = analyst.get("/api/iocs", params={"sort": "value", "limit": 3, "offset": 3}).json()
    assert page1["total"] == page2["total"] and not {i["id"] for i in page1["items"]} & {i["id"] for i in page2["items"]}
    values = [i["value"] for i in analyst.get("/api/iocs", params={"sort": "value", "limit": 200}).json()["items"]]
    assert values == sorted(values)
    for bad in ({"subtype": "ip"}, {"sort": "random"}, {"limit": 0}, {"limit": 999}, {"verdict": "evil"}):
        assert analyst.get("/api/iocs", params=bad).status_code == 422


def test_documents_listing_status_filter_and_pagination(analyst):
    upload(analyst, "one 198.51.100.1")
    upload(analyst, b"%PDF-1.4 garbage \x00", "bad.pdf")
    assert analyst.get("/api/documents", params={"status": "failed"}).json()["total"] == 1
    assert analyst.get("/api/documents", params={"status": "processed"}).json()["items"][0]["indicator_count"] == 1
    page = analyst.get("/api/documents", params={"limit": 1}).json()
    assert page["total"] == 2 and len(page["items"]) == 1 and page["items"][0]["id"] == 2  # newest first
    assert analyst.get("/api/documents", params={"status": "bogus"}).status_code == 422
    assert analyst.get("/api/documents/12345").status_code == 404


def test_verdict_endpoint_enforces_the_evidence_rule(analyst, viewer, admin, db):
    upload(analyst, "report says 45.67.89.50 served the second stage")
    other = upload(analyst, "unrelated 45.67.89.51").json()
    iocs = ioc_values(analyst)
    target, stranger = iocs[("ipv4", "45.67.89.50")], iocs[("ipv4", "45.67.89.51")]
    ev_id = analyst.get(f"/api/iocs/{target['id']}").json()["evidence"][0]["id"]
    foreign = analyst.get(f"/api/iocs/{stranger['id']}").json()["evidence"][0]["id"]
    url = f"/api/iocs/{target['id']}/verdict"

    assert analyst.patch(url, json={"verdict": "malicious", "reason": "bad"}).status_code == 422
    assert analyst.patch(url, json={"verdict": "malicious", "reason": "bad", "evidence_ids": [foreign]}).status_code == 422
    assert analyst.patch(url, json={"verdict": "malicious", "evidence_ids": [ev_id]}).status_code == 422  # no reason
    assert analyst.patch(url, json={"verdict": "suspicious"}).status_code == 422
    assert analyst.patch(url, json={"verdict": "evil", "reason": "x"}).status_code == 422
    assert viewer.patch(url, json={"verdict": "benign", "reason": "x"}).status_code == 403
    assert analyst.get(f"/api/iocs/{target['id']}").json()["verdict"] == "unknown"  # nothing changed

    ok = analyst.patch(url, json={"verdict": "malicious", "reason": "Report names it as the stage-2 host", "evidence_ids": [ev_id]})
    assert ok.status_code == 200
    body = ok.json()
    assert body["verdict"] == "malicious" and body["verdict_evidence_ids"] == [ev_id]
    assert body["verdict_set_by"] == "analyst@example.com" and body["verdict_set_at"]
    assert analyst.patch(url, json={"verdict": "unknown"}).json()["verdict_evidence_ids"] == []
    assert analyst.patch("/api/iocs/99999/verdict", json={"verdict": "unknown"}).status_code == 404
    actions = [(a.action, a.detail) for a in db.scalars(select(AuditLog)) if a.action == "ioc.verdict"]
    assert len(actions) == 2 and "unknown->malicious" in actions[0][1]
    assert other["id"]


def test_non_observable_nodes_are_not_exposed_as_indicators(analyst, db):
    actor = Node(type="actor", canonical_value="SIM-ACTOR")
    db.add(actor)
    db.commit()
    assert analyst.get(f"/api/iocs/{actor.id}").status_code == 404
    assert analyst.patch(f"/api/iocs/{actor.id}/verdict", json={"verdict": "unknown"}).status_code == 404
    assert analyst.get("/api/iocs").json()["total"] == 0
