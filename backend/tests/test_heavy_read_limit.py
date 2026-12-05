"""Heavy read endpoints are throttled per user; ordinary reads are not."""

from __future__ import annotations

import pytest

from app.db.base import Base
from app.main import create_app

from .conftest import client_for, make_settings


@pytest.fixture()
def limited(tmp_path):
    app = create_app(make_settings(data_dir=str(tmp_path / "d"), heavy_read_rate_limit=3))
    Base.metadata.create_all(app.state.engine)
    return app


def hit(c, path, n):
    return [c.get(path).status_code for _ in range(n)]


def test_correlations_and_timeline_share_the_budget(limited):
    c = client_for(limited, "a@example.com", "analyst")
    assert hit(c, "/api/analytics/correlations", 2) == [200, 200]
    assert c.get("/api/analytics/timeline").status_code == 200
    r = c.get("/api/analytics/timeline")
    assert r.status_code == 429
    assert "wait a minute" in r.json()["detail"]
    assert c.get("/api/analytics/correlations").status_code == 429


def test_budget_is_per_user(limited):
    a = client_for(limited, "a@example.com", "analyst")
    b = client_for(limited, "b@example.com", "analyst")
    assert hit(a, "/api/analytics/correlations", 4)[-1] == 429
    assert b.get("/api/analytics/correlations").status_code == 200


def test_reports_and_lab_checks_are_throttled(limited):
    c = client_for(limited, "a@example.com", "analyst")
    up = c.post("/api/documents", files={"file": ("a.txt", b"beacon 203.0.113.9\n")})
    assert up.status_code == 202, up.text
    r = c.post("/api/reports", json={"title": "t", "document_ids": [up.json()["id"]]})
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    codes = [
        c.get(f"/api/reports/{rid}").status_code,
        c.get(f"/api/reports/{rid}/export?format=json").status_code,
        c.get("/api/learn/labs/1/check").status_code,
        c.get(f"/api/reports/{rid}").status_code,
    ]
    assert codes[-1] == 429
    assert 429 not in codes[:3]


def test_cheap_reads_are_not_throttled(limited):
    c = client_for(limited, "a@example.com", "analyst")
    assert set(hit(c, "/api/documents", 10)) == {200}
    assert set(hit(c, "/api/analytics/rules", 10)) == {200}
    assert set(hit(c, "/api/learn/lessons", 10)) == {200}


def test_unauthenticated_is_401_not_429(limited):
    from fastapi.testclient import TestClient

    anon = TestClient(limited)
    assert set(hit(anon, "/api/analytics/correlations", 6)) == {401}


def test_default_allows_normal_use(app):
    c = client_for(app, "a@example.com", "analyst")
    assert app.state.settings.heavy_read_rate_limit == 60
    assert set(hit(c, "/api/analytics/correlations", 30)) == {200}
