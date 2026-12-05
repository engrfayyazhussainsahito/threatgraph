from __future__ import annotations

from sqlalchemy import select

from app.cli import main as cli_main
from app.db.models import AuditLog, Document, Edge, Node
from app.samples.loader import SAMPLES, load_samples

from .conftest import client_for

A = "77e0fa76ba904f151a4492df3a6b7cb61b5bde0006ab6f5102220e4cd78b92cd"
B = "6361fd1b8baef17dbf383bf0ef7b963a9a91becf193480416eef905e3a6f5d86"
C = "5d1f9ee0095a92e397a30b5c072ca1357372fe8e2624d3487d1887ec08e1b650"

EXPECTED = {
    ("email", "billing@invoices-example.com"),
    ("domain", "invoices-example.com"),
    ("url", "https://update.cdn-sync.example.net/gate.php"),
    ("domain", "update.cdn-sync.example.net"),
    ("ipv4", "203.0.113.45"),
    ("ipv4", "198.51.100.23"),
    ("domain", "staging.example.org"),
    ("sha256", A),
    ("sha256", B),
    ("cve", "CVE-2024-3094"),
    ("ipv4", "10.0.0.5"),
    ("domain", "relay.example.com"),
    ("ipv4", "192.0.2.77"),
    ("email", "soc@victim-example.org"),
    ("domain", "victim-example.org"),
    ("ipv6", "2001:db8::1f"),
    ("md5", "fcf06c6f8099d748de08fdf84a8f7588"),
    ("sha1", "d4c6f5a68de4a24b884d7ea1a6d9cc15cb099cef"),
    ("sha256", C),
    ("url", "http://exfil.stealer-example.org:8080/upload?id=42"),
    ("domain", "exfil.stealer-example.org"),
    ("domain", "stealer-example.org"),
    ("cve", "CVE-2023-4863"),
    ("ipv4", "127.0.0.1"),
    ("domain", "example.com"),
}


def test_samples_load_and_produce_exactly_the_expected_indicators(app, db):
    results = load_samples(app.state.session_factory, app.state.settings)
    assert [r.status for r in results] == ["processed"] * len(SAMPLES)
    db.expire_all()
    nodes = list(db.scalars(select(Node)))
    assert {(n.subtype, n.canonical_value) for n in nodes} == EXPECTED
    # the hidden script, style and comment content in the HTML sample must not leak in
    assert not {n.canonical_value for n in nodes} & {"203.0.113.250", "203.0.113.251", "198.51.100.200"}


def test_everything_derived_from_samples_is_labeled_simulated_and_never_malicious(app, db):
    load_samples(app.state.session_factory, app.state.settings)
    db.expire_all()
    docs = list(db.scalars(select(Document)))
    assert docs and all(d.simulated and d.title.startswith("[SIMULATED]") for d in docs)
    nodes = list(db.scalars(select(Node)))
    assert all(n.simulated for n in nodes)
    assert all(n.verdict in {"example", "unknown"} for n in nodes)


def test_documentation_ranges_are_example_and_real_looking_values_are_not_judged(app, db):
    load_samples(app.state.session_factory, app.state.settings)
    v = {n.canonical_value: n.verdict for n in db.scalars(select(Node))}
    assert v["203.0.113.45"] == v["192.0.2.77"] == v["example.com"] == v["staging.example.org"] == "example"
    assert v["10.0.0.5"] == "unknown" and v["stealer-example.org"] == "unknown"  # not reserved: no claim


def test_shared_indicators_are_one_node_with_evidence_from_each_document(app, db):
    load_samples(app.state.session_factory, app.state.settings)
    from app.db.models import Evidence

    def docs_for(value):
        node = db.scalar(select(Node).where(Node.canonical_value == value))
        return {e.document_id for e in db.scalars(select(Evidence).where(Evidence.node_id == node.id))}

    assert len(docs_for("203.0.113.45")) == 2 and len(docs_for(B)) == 2 and len(docs_for("192.0.2.77")) == 2
    assert len(docs_for(A)) == 1


def test_loading_twice_is_idempotent(app, db):
    load_samples(app.state.session_factory, app.state.settings)
    again = load_samples(app.state.session_factory, app.state.settings)
    assert [r.status for r in again] == ["skipped"] * len(SAMPLES)
    assert db.query(Document).count() == len(SAMPLES) and db.query(Node).count() == len(EXPECTED)


def test_samples_endpoint_is_admin_only_and_audited(app, db):
    analyst = client_for(app, "an@example.com", "analyst")
    admin = client_for(app, "ad@example.com", "admin")
    assert analyst.post("/api/samples/load").status_code == 403
    r = admin.post("/api/samples/load")
    assert r.status_code == 200 and [x["status"] for x in r.json()] == ["processed"] * len(SAMPLES)
    assert admin.get("/api/dashboard/stats").json()["simulated_documents"] == len(SAMPLES)
    assert admin.post("/api/samples/load").json()[0]["status"] == "skipped"
    assert [a.action for a in db.scalars(select(AuditLog)) if a.action == "samples.load"] == [
        "samples.load"
    ] * 2


def test_cli_load_samples(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("TG_DATABASE_URL", f"sqlite:///{tmp_path}/t.db")
    monkeypatch.setenv("TG_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_SECRET_KEY", "x" * 40)
    from alembic.config import Config

    from alembic import command

    cfg = Config("alembic.ini")
    command.upgrade(cfg, "head")
    assert cli_main(["load-samples"]) == 0
    out = capsys.readouterr().out
    assert out.count("processed") == len(SAMPLES) and "[SIMULATED]" in out


# Exactly the relationships the three SIMULATED reports must produce: (relation, source, target) -> confidence.
# If edge derivation changes on purpose, regenerate this table and review every difference.
EXPECTED_EDGES = {
    (
        "co_occurs_with",
        "192.0.2.77",
        "5d1f9ee0095a92e397a30b5c072ca1357372fe8e2624d3487d1887ec08e1b650",
    ): 0.225,
    ("co_occurs_with", "192.0.2.77", "d4c6f5a68de4a24b884d7ea1a6d9cc15cb099cef"): 0.225,
    ("co_occurs_with", "192.0.2.77", "http://exfil.stealer-example.org:8080/upload?id=42"): 0.225,
    ("co_occurs_with", "198.51.100.23", "203.0.113.45"): 0.225,
    ("co_occurs_with", "198.51.100.23", "https://update.cdn-sync.example.net/gate.php"): 0.237,
    ("co_occurs_with", "203.0.113.45", "https://update.cdn-sync.example.net/gate.php"): 0.36,
    (
        "co_occurs_with",
        "5d1f9ee0095a92e397a30b5c072ca1357372fe8e2624d3487d1887ec08e1b650",
        "http://exfil.stealer-example.org:8080/upload?id=42",
    ): 0.237,
    (
        "co_occurs_with",
        "6361fd1b8baef17dbf383bf0ef7b963a9a91becf193480416eef905e3a6f5d86",
        "77e0fa76ba904f151a4492df3a6b7cb61b5bde0006ab6f5102220e4cd78b92cd",
    ): 0.237,
    ("co_occurs_with", "CVE-2023-4863", "192.0.2.77"): 0.225,
    (
        "co_occurs_with",
        "CVE-2023-4863",
        "5d1f9ee0095a92e397a30b5c072ca1357372fe8e2624d3487d1887ec08e1b650",
    ): 0.237,
    ("co_occurs_with", "CVE-2023-4863", "http://exfil.stealer-example.org:8080/upload?id=42"): 0.245,
    ("co_occurs_with", "CVE-2023-4863", "stealer-example.org"): 0.212,
    ("co_occurs_with", "billing@invoices-example.com", "198.51.100.23"): 0.225,
    ("co_occurs_with", "billing@invoices-example.com", "203.0.113.45"): 0.225,
    ("co_occurs_with", "billing@invoices-example.com", "https://update.cdn-sync.example.net/gate.php"): 0.225,
    (
        "co_occurs_with",
        "d4c6f5a68de4a24b884d7ea1a6d9cc15cb099cef",
        "5d1f9ee0095a92e397a30b5c072ca1357372fe8e2624d3487d1887ec08e1b650",
    ): 0.225,
    (
        "co_occurs_with",
        "d4c6f5a68de4a24b884d7ea1a6d9cc15cb099cef",
        "http://exfil.stealer-example.org:8080/upload?id=42",
    ): 0.225,
    ("co_occurs_with", "example.com", "127.0.0.1"): 0.34,
    (
        "co_occurs_with",
        "fcf06c6f8099d748de08fdf84a8f7588",
        "5d1f9ee0095a92e397a30b5c072ca1357372fe8e2624d3487d1887ec08e1b650",
    ): 0.212,
    ("co_occurs_with", "fcf06c6f8099d748de08fdf84a8f7588", "d4c6f5a68de4a24b884d7ea1a6d9cc15cb099cef"): 0.212,
    (
        "co_occurs_with",
        "fcf06c6f8099d748de08fdf84a8f7588",
        "http://exfil.stealer-example.org:8080/upload?id=42",
    ): 0.212,
    ("co_occurs_with", "relay.example.com", "192.0.2.77"): 0.36,
    ("co_occurs_with", "relay.example.com", "soc@victim-example.org"): 0.225,
    ("co_occurs_with", "soc@victim-example.org", "192.0.2.77"): 0.225,
    ("co_occurs_with", "staging.example.org", "198.51.100.23"): 0.212,
    ("co_occurs_with", "staging.example.org", "203.0.113.45"): 0.212,
    ("co_occurs_with", "staging.example.org", "https://update.cdn-sync.example.net/gate.php"): 0.212,
    ("co_occurs_with", "stealer-example.org", "192.0.2.77"): 0.212,
    (
        "co_occurs_with",
        "stealer-example.org",
        "5d1f9ee0095a92e397a30b5c072ca1357372fe8e2624d3487d1887ec08e1b650",
    ): 0.212,
    ("co_occurs_with", "stealer-example.org", "d4c6f5a68de4a24b884d7ea1a6d9cc15cb099cef"): 0.212,
    ("co_occurs_with", "stealer-example.org", "http://exfil.stealer-example.org:8080/upload?id=42"): 0.212,
    ("email_domain", "billing@invoices-example.com", "invoices-example.com"): 0.9,
    ("email_domain", "soc@victim-example.org", "victim-example.org"): 0.9,
    ("url_host", "http://exfil.stealer-example.org:8080/upload?id=42", "exfil.stealer-example.org"): 0.99,
    ("url_host", "https://update.cdn-sync.example.net/gate.php", "update.cdn-sync.example.net"): 0.99,
}


def _edges(db):
    names = {n.id: n.canonical_value for n in db.scalars(select(Node))}
    return {
        (e.relation_type, names[e.src_node_id], names[e.dst_node_id]): e.confidence
        for e in db.scalars(select(Edge))
    }


def test_samples_produce_exactly_the_expected_relationships(app, db):
    load_samples(app.state.session_factory, app.state.settings)
    db.expire_all()
    got = _edges(db)
    assert set(got) == set(EXPECTED_EDGES)
    assert got == EXPECTED_EDGES  # confidences too: they must come from the documented rule, not drift
    assert len(got) == 35
    by_relation = {r: sum(1 for k in got if k[0] == r) for r in {k[0] for k in got}}
    assert by_relation == {"co_occurs_with": 31, "email_domain": 2, "url_host": 2}
    assert (
        max(c for k, c in got.items() if k[0] == "co_occurs_with") <= 0.4
    )  # single-document proximity is weak


def test_every_sample_relationship_is_backed_by_evidence_and_labeled_simulated(app, db):
    load_samples(app.state.session_factory, app.state.settings)
    db.expire_all()
    for edge in db.scalars(select(Edge)):
        assert edge.evidence and edge.explanation
        assert all(ev.document_id and ev.extracted_by == "graph:v1" for ev in edge.evidence)
        assert db.get(Node, edge.src_node_id).simulated and db.get(Node, edge.dst_node_id).simulated


def test_samples_shared_infrastructure_is_the_two_values_repeated_across_reports(app):
    admin = client_for(app, "ad@example.com", "admin")
    admin.post("/api/samples/load")
    r = admin.get("/api/graph/shared-infrastructure").json()
    assert {p["node"]["value"]: p["document_count"] for p in r["pivots"]} == {
        "203.0.113.45": 2,
        "192.0.2.77": 2,
    }
    assert all(p["node"]["simulated"] and p["score"] == 0.3 for p in r["pivots"])
    assert admin.get("/api/dashboard/stats").json()["counts"]["edges"] == 35
