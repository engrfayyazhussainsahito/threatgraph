"""Guards against the slow patterns found in the Phase 8 performance check (N+1 queries, repeated date scans).
They count SQL statements instead of timing, so they do not flake on a slow machine."""

from __future__ import annotations

import pytest
from sqlalchemy import event

from app.analytics import service

from .conftest import client_for


@pytest.fixture()
def admin(app):
    c = client_for(app, "admin@example.com", "admin")
    yield c
    c.close()


def add_docs(c, n, start=0):
    ids = []
    for i in range(start, start + n):
        text = (
            f"Doc {i}: on 2026-02-{(i % 27) + 1:02d} the loader used 203.0.113.{(i % 200) + 1} and "
            f"http://h{i}.example.net/a.bin and 198.51.100.{(i % 200) + 1}.\n"
        )
        r = c.post("/api/documents", files={"file": (f"d{i}.txt", text.encode())})
        assert r.status_code == 202, r.text
        ids.append(r.json()["id"])
    return ids


class Counter:
    def __init__(self, app):
        self.engine = app.state.engine
        self.n = 0

    def __enter__(self):
        event.listen(self.engine, "before_cursor_execute", self._hit)
        return self

    def __exit__(self, *exc):
        event.remove(self.engine, "before_cursor_execute", self._hit)

    def _hit(self, *a, **k):
        self.n += 1


def statements(app, call):
    with Counter(app) as c:
        r = call()
        assert r.status_code == 200, r.text
    return c.n


def test_timeline_query_count_does_not_grow_with_the_number_of_documents(app, admin):
    add_docs(admin, 3)
    small = statements(app, lambda: admin.get("/api/analytics/timeline?axis=event&limit=25"))
    add_docs(admin, 22, start=3)
    large = statements(app, lambda: admin.get("/api/analytics/timeline?axis=event&limit=25"))
    assert large == small and small <= 8


def test_timeline_paging_uses_a_fixed_number_of_queries(app, admin):
    add_docs(admin, 30)
    a = statements(app, lambda: admin.get("/api/analytics/timeline?axis=event&limit=5"))
    b = statements(app, lambda: admin.get("/api/analytics/timeline?axis=event&limit=100"))
    assert a == b


def test_repeated_timeline_requests_reuse_the_cached_date_scan_and_agree(app, admin):
    add_docs(admin, 10)
    service._scan.cache_clear()
    first = admin.get("/api/analytics/timeline?axis=event&limit=50").json()
    hits_before = service._scan.cache_info().hits
    second = admin.get("/api/analytics/timeline?axis=event&limit=50").json()
    assert service._scan.cache_info().hits - hits_before >= 10
    assert first == second and first["total"] == 40  # four indicators per document: two IPs, a URL and its host


def test_timeline_order_and_paging_still_agree_with_the_full_list(app, admin):
    add_docs(admin, 12)
    full = admin.get("/api/analytics/timeline?axis=event&limit=500").json()["items"]
    dates = [i["axis_date"] for i in full]
    assert dates == sorted(dates)
    paged = []
    for off in range(0, len(full), 7):
        paged += admin.get(f"/api/analytics/timeline?axis=event&limit=7&offset={off}").json()["items"]
    assert [i["evidence_id"] for i in paged] == [i["evidence_id"] for i in full]
    desc = admin.get("/api/analytics/timeline?axis=event&limit=500&order=desc").json()["items"]
    assert [i["axis_date"] for i in desc] == sorted(dates, reverse=True)


def test_report_building_query_count_does_not_grow_with_the_number_of_documents(app, admin):
    ids = add_docs(admin, 30)

    def build(k):
        rid = admin.post("/api/reports", json={"title": "t", "document_ids": ids[:k]}).json()["id"]
        return statements(app, lambda: admin.get(f"/api/reports/{rid}"))

    assert build(25) <= build(2) + 2


def test_listing_indicators_is_one_page_query_plus_a_count(app, admin):
    add_docs(admin, 30)
    assert statements(app, lambda: admin.get("/api/iocs?limit=25")) <= 4
