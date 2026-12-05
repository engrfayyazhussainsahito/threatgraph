from __future__ import annotations

import json
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.db.base import utcnow
from app.db.models import AuditLog, EnrichmentResult, Node
from app.enrichment.service import EnrichmentService
from app.ingestion.fetch import FetchError, FetchResult

from .conftest import client_for, make_settings

KEY = "vt-secret-key-0123456789abcdef"
SHA = "a" * 64


class FakeFetcher:
    """Stands in for the HTTPS fetcher; records what would have been sent."""

    def __init__(self, routes=None):
        self.calls: list[tuple[str, dict]] = []
        self.routes = routes or {}

    def fetch(self, url, headers=None):
        self.calls.append((url, dict(headers or {})))
        for suffix, answer in self.routes.items():
            if url.endswith(suffix):
                if isinstance(answer, Exception):
                    raise answer
                return FetchResult(data=answer, final_url=url, content_type="application/json")
        raise FetchError("server answered HTTP 404", status=404)


def vt_body(malicious=3, harmless=60, reputation=-4, date=1_700_000_000, tags=("tag-a",)):
    return json.dumps(
        {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": malicious, "harmless": harmless, "undetected": 7},
                    "reputation": reputation,
                    "last_analysis_date": date,
                    "tags": list(tags),
                    "irrelevant_field": "dropped",
                }
            }
        }
    ).encode()


@pytest.fixture()
def fake():
    return FakeFetcher()


@pytest.fixture()
def vt_app(tmp_path, fake):
    from app.db.base import Base
    from app.main import create_app

    settings = make_settings(data_dir=str(tmp_path), virustotal_api_key=KEY, virustotal_per_minute=3)
    app = create_app(settings)
    app.state.enrichment = EnrichmentService(settings, fetcher_factory=lambda: fake)
    Base.metadata.create_all(app.state.engine)
    return app


@pytest.fixture()
def analyst(vt_app):
    c = client_for(vt_app, "analyst@example.com", "analyst")
    yield c
    c.close()


@pytest.fixture()
def viewer(vt_app):
    c = client_for(vt_app, "viewer@example.com", "viewer")
    yield c
    c.close()


@pytest.fixture()
def db(vt_app):
    with vt_app.state.session_factory() as s:
        yield s


def ioc(db, subtype, value, *, tags=(), simulated=False, verdict="unknown") -> int:
    n = Node(
        type="ioc",
        subtype=subtype,
        canonical_value=value,
        verdict=verdict,
        simulated=simulated,
        attributes={"tags": list(tags)},
    )
    db.add(n)
    db.commit()
    return n.id


def post(c, node_id, provider, **extra):
    return c.post(f"/api/enrichment/iocs/{node_id}", json={"provider": provider, **extra})


# ------------------------------------------------------------------ provider list
def test_provider_list_states_cost_and_data_sharing(viewer):
    got = {p["name"]: p for p in viewer.get("/api/enrichment/providers").json()}
    assert set(got) == {"local-facts", "virustotal"}
    assert got["local-facts"]["sends_data_to_third_party"] is False and got["local-facts"]["available"]
    vt = got["virustotal"]
    assert vt["sends_data_to_third_party"] is True and vt["available"] is True
    assert (vt["rate_per_minute"], vt["cache_hours"]) == (3, 24.0)
    assert "virustotal.com" in vt["attribution"]
    assert KEY not in json.dumps(got)


def test_without_a_key_virustotal_is_unavailable_and_says_how_to_enable_it(app, client):
    from .conftest import login, make_user

    make_user(app, "a@example.com", "analyst")
    login(client, "a@example.com")
    vt = next(p for p in client.get("/api/enrichment/providers").json() if p["name"] == "virustotal")
    assert vt["available"] is False and "TG_VIRUSTOTAL_API_KEY" in vt["unavailable_reason"]
    with app.state.session_factory() as s:
        nid = ioc(s, "ipv4", "45.67.89.10")
    r = post(client, nid, "virustotal")
    assert r.status_code == 409 and "TG_VIRUSTOTAL_API_KEY" in r.json()["detail"]


# ------------------------------------------------------------------ local provider
def test_local_facts_for_an_ip_and_domain_are_exact_and_labelled_local(analyst, db):
    nid = ioc(db, "ipv4", "45.67.89.10")
    r = post(analyst, nid, "local-facts")
    assert r.status_code == 200
    body = r.json()
    assert body["kind"] == "computed locally" and body["cached"] is False and body["status"] == "ok"
    assert body["data"] == {
        "version": 4,
        "is_global": True,
        "is_private": False,
        "is_loopback": False,
        "is_multicast": False,
        "is_link_local": False,
        "is_reserved": False,
        "reverse_pointer": "10.89.67.45.in-addr.arpa",
    }
    assert "No outside service" in body["attribution"] or "no outside service" in body["attribution"]
    d = post(analyst, ioc(db, "domain", "xn--80ak6aa92e.com"), "local-facts").json()["data"]
    assert d["contains_punycode"] is True and d["tld"] == "com" and d["labels"] == 2
    assert d["unicode_form"] == "аррӏе.com"


def test_second_lookup_is_served_from_cache_and_refresh_goes_again(analyst, db):
    nid = ioc(db, "ipv4", "45.67.89.11")
    first = post(analyst, nid, "local-facts").json()
    second = post(analyst, nid, "local-facts").json()
    assert (first["cached"], second["cached"]) == (False, True)
    assert second["fetched_at"] == first["fetched_at"]
    third = post(analyst, nid, "local-facts", refresh=True).json()
    assert third["cached"] is False and third["fetched_at"] > first["fetched_at"]
    assert len(db.scalars(select(EnrichmentResult)).all()) == 1  # one row per provider and value


def test_expired_cache_entries_are_looked_up_again_and_listed_as_stale(analyst, db):
    nid = ioc(db, "ipv4", "45.67.89.12")
    post(analyst, nid, "local-facts")
    row = db.scalar(select(EnrichmentResult))
    row.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert analyst.get(f"/api/enrichment/iocs/{nid}").json()[0]["stale"] is True
    assert post(analyst, nid, "local-facts").json()["cached"] is False
    assert analyst.get(f"/api/enrichment/iocs/{nid}").json()[0]["stale"] is False


def test_unsupported_types_unknown_providers_and_non_indicators(analyst, viewer, db):
    h = ioc(db, "sha256", SHA)
    r = post(analyst, h, "local-facts")
    assert r.status_code == 422 and "does not support sha256" in r.json()["detail"]
    assert post(analyst, h, "nope").status_code == 404
    tech = Node(type="technique", subtype="attack", canonical_value="T1566")
    db.add(tech)
    db.commit()
    assert analyst.get(f"/api/enrichment/iocs/{tech.id}").status_code == 404
    assert post(analyst, 9999, "local-facts").status_code == 404
    assert viewer.get(f"/api/enrichment/iocs/{h}").json() == []


def test_only_analysts_and_admins_can_look_things_up(viewer, raw_client, db):
    nid = ioc(db, "ipv4", "45.67.89.13")
    assert post(viewer, nid, "local-facts").status_code == 403
    assert raw_client.get("/api/enrichment/providers").status_code == 401


# ------------------------------------------------------------------ VirusTotal
def test_virustotal_lookup_sends_key_only_as_a_header_and_keeps_reduced_fields(analyst, db, fake):
    fake.routes["/ip_addresses/45.67.89.10"] = vt_body()
    r = post(analyst, ioc(db, "ipv4", "45.67.89.10"), "virustotal")
    assert r.status_code == 200
    url, headers = fake.calls[0]
    assert url == "https://www.virustotal.com/api/v3/ip_addresses/45.67.89.10"
    assert headers["x-apikey"] == KEY and KEY not in url
    body = r.json()
    assert body["kind"] == "external data" and body["status"] == "ok"
    assert body["data"] == {
        "analysis_stats": {"malicious": 3, "harmless": 60, "undetected": 7},
        "reputation": -4,
        "last_analysis_date": "2023-11-14T22:13:20+00:00",
        "tags": ["tag-a"],
    }
    assert body["source_url"] == "https://www.virustotal.com/gui/ip-address/45.67.89.10"
    assert "VirusTotal" in body["attribution"] and "verdict" in body["note"]
    assert KEY not in json.dumps(body)


def test_enrichment_never_changes_the_verdict(analyst, db, fake):
    fake.routes["/files/" + SHA] = vt_body(malicious=60, harmless=0)
    nid = ioc(db, "sha256", SHA)
    post(analyst, nid, "virustotal")
    db.expire_all()
    assert db.get(Node, nid).verdict == "unknown"


@pytest.mark.parametrize(
    ("subtype", "value", "path"),
    [
        ("domain", "bad.example.net", "/domains/bad.example.net"),
        ("md5", "d" * 32, "/files/" + "d" * 32),
        ("ipv6", "2606:4700::1111", "/ip_addresses/2606%3A4700%3A%3A1111"),
        ("url", "http://bad.example.net/a?b=c", "/urls/aHR0cDovL2JhZC5leGFtcGxlLm5ldC9hP2I9Yw"),
    ],
)
def test_virustotal_paths_per_indicator_type(analyst, db, fake, subtype, value, path):
    fake.routes[path] = vt_body()
    # example.net names carry the 'example' tag in real data; here the node is untagged on purpose
    assert post(analyst, ioc(db, subtype, value), "virustotal").status_code == 200
    assert fake.calls[0][0] == "https://www.virustotal.com/api/v3" + path


def test_not_found_is_a_result_not_an_error_and_is_cached(analyst, db, fake):
    nid = ioc(db, "sha256", SHA)
    r = post(analyst, nid, "virustotal")
    assert r.status_code == 200 and r.json()["status"] == "not_found" and r.json()["data"] == {}
    assert post(analyst, nid, "virustotal").json()["cached"] is True
    assert len(fake.calls) == 1


@pytest.mark.parametrize(
    ("answer", "status", "fragment"),
    [
        (FetchError("server answered HTTP 403", status=403), 502, "rejected the API key"),
        (FetchError("server answered HTTP 429", status=429), 502, "quota is exhausted"),
        (FetchError("server answered HTTP 500", status=500), 502, "lookup failed"),
        (FetchError("host name could not be resolved"), 502, "lookup failed"),
        (b"not json", 502, "unexpected response"),
        (b'{"data": {"attributes": {}}}', 502, "unexpected response"),
        (b'{"data": {"attributes": {"last_analysis_stats": 5}}}', 502, "unexpected response"),
    ],
)
def test_provider_failures_are_reported_plainly_and_not_cached(analyst, db, fake, answer, status, fragment):
    fake.routes["/files/" + SHA] = answer
    r = post(analyst, ioc(db, "sha256", SHA), "virustotal")
    assert r.status_code == status and fragment in r.json()["detail"]
    assert KEY not in r.text
    assert db.scalars(select(EnrichmentResult)).all() == []


def test_rate_limit_applies_to_new_lookups_but_not_to_cached_answers(analyst, db, fake):
    ids = []
    for i in range(4):
        v = f"45.67.89.{20 + i}"
        fake.routes[f"/ip_addresses/{v}"] = vt_body()
        ids.append(ioc(db, "ipv4", v))
    assert [post(analyst, i, "virustotal").status_code for i in ids[:3]] == [200, 200, 200]
    over = post(analyst, ids[3], "virustotal")
    assert over.status_code == 429 and "3 lookups per minute" in over.json()["detail"]
    assert post(analyst, ids[0], "virustotal").json()["cached"] is True  # cache still answers
    assert post(analyst, ids[0], "virustotal", refresh=True).status_code == 429  # refresh needs quota
    assert len(fake.calls) == 3
    # the local provider has its own budget
    assert post(analyst, ids[3], "local-facts").status_code == 200


@pytest.mark.parametrize(
    ("kwargs", "fragment"),
    [
        ({"simulated": True}, "SIMULATED data is never sent"),
        ({"verdict": "example"}, "never sent"),
        ({"tags": ["documentation-range"]}, "never sent"),
        ({"tags": ["private-address"]}, "never sent"),
        ({"tags": ["non-routable"]}, "never sent"),
        ({"tags": ["contains-credentials"]}, "never sent"),
    ],
)
def test_reserved_simulated_and_credential_values_are_never_sent_to_a_third_party(
    analyst, db, fake, kwargs, fragment
):
    nid = ioc(db, "ipv4", "203.0.113.45", **kwargs)
    r = post(analyst, nid, "virustotal")
    assert r.status_code == 422 and fragment in r.json()["detail"]
    assert fake.calls == []
    # the offline provider is fine with them: nothing leaves the server
    assert post(analyst, nid, "local-facts").status_code == 200


def test_audit_records_lookups_and_refusals_without_secrets(analyst, db, fake):
    fake.routes["/files/" + SHA] = vt_body()
    post(analyst, ioc(db, "sha256", SHA), "virustotal")
    post(analyst, ioc(db, "ipv4", "203.0.113.9", simulated=True), "virustotal")
    db.expire_all()
    log = [
        (a.action, a.target, a.detail)
        for a in db.scalars(select(AuditLog))
        if a.action.startswith("enrichment")
    ]
    assert log[0][0] == "enrichment.lookup" and log[0][2] == "provider=virustotal cached=False"
    assert log[1][0] == "enrichment.refused" and "SIMULATED" in log[1][2]
    assert KEY not in json.dumps(log)


def test_registry_rejects_duplicate_provider_names(vt_app):
    reg = vt_app.state.enrichment.registry
    with pytest.raises(ValueError, match="already registered"):
        reg.register(reg.get("local-facts"))
