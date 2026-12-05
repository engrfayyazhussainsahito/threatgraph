"""Phase 8 security review, kept as tests so a new route cannot quietly skip authentication, CSRF or RBAC."""

from __future__ import annotations

import logging
import re

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings

from .conftest import client_for

PUBLIC = {("GET", "/api/health"), ("POST", "/api/auth/login")}
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}
# Mutating routes a viewer may call: ending their own session and managing their own saved graph views.
VIEWER_MAY_WRITE = {
    ("POST", "/api/auth/logout"),
    ("POST", "/api/graph/views"),
    ("DELETE", "/api/graph/views/{view_id}"),
}


def operations(app):
    spec = app.openapi()["paths"]
    return sorted((m.upper(), path) for path, ms in spec.items() for m in ms if m.upper() != "HEAD")


def fill(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "1", path)


@pytest.fixture()
def anon(app):
    c = TestClient(app, headers={"X-TG-CSRF": "1"})
    yield c
    c.close()


def test_the_route_inventory_is_what_we_reviewed(app):
    ops = operations(app)
    assert len(ops) == 65  # a new route must be added to this review on purpose
    assert {o for o in ops if o in PUBLIC} == PUBLIC


def test_every_route_but_health_and_login_rejects_anonymous_callers(app, anon):
    open_routes = []
    for method, path in operations(app):
        if (method, path) in PUBLIC:
            continue
        if anon.request(method, fill(path)).status_code != 401:
            open_routes.append((method, path))
    assert open_routes == []


def test_every_state_changing_route_needs_the_csrf_header(app):
    c = client_for(app, "analyst@example.com", "admin")
    c.headers.pop("x-tg-csrf")
    missing = []
    for method, path in operations(app):
        if method in UNSAFE and (method, path) != ("POST", "/api/auth/login"):
            r = c.request(method, fill(path))
            if r.status_code != 403 or r.json()["detail"] != "missing CSRF header":
                missing.append((method, path, r.status_code))
    assert missing == []
    c.close()


def test_login_itself_does_not_depend_on_a_session_but_still_needs_the_csrf_header(app):
    c = TestClient(app)
    r = c.post("/api/auth/login", json={"email": "x@example.com", "password": "nope-nope-nope"})
    assert r.status_code == 403 and r.json()["detail"] == "missing CSRF header"


def test_viewers_cannot_write_anything_except_their_own_session_and_saved_views(app):
    c = client_for(app, "viewer@example.com", "viewer")
    escaped = []
    for method, path in operations(app):
        if method in UNSAFE and (method, path) not in VIEWER_MAY_WRITE and path != "/api/auth/login":
            if c.request(method, fill(path)).status_code != 403:
                escaped.append((method, path))
    assert escaped == []
    c.close()


def test_only_admins_reach_the_admin_surface(app):
    analyst = client_for(app, "analyst@example.com", "analyst")
    for method, path in [
        ("GET", "/api/users"),
        ("POST", "/api/users"),
        ("PATCH", "/api/users/1"),
        ("GET", "/api/audit"),
        ("POST", "/api/samples/load"),
        ("POST", "/api/attack/import"),
        ("DELETE", "/api/documents/1"),
        ("DELETE", "/api/reports/1"),
    ]:
        assert analyst.request(method, path).status_code == 403, (method, path)
    analyst.close()


def test_security_headers_are_on_api_responses(app, anon):
    r = anon.get("/api/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["referrer-policy"] == "same-origin"
    assert r.headers["cache-control"] == "no-store"
    csp = r.headers["content-security-policy"]
    assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp and "script-src 'self'" in csp
    assert "unsafe-eval" not in csp and "script-src 'self' 'unsafe-inline'" not in csp


def test_session_cookie_is_httponly_and_samesite(app):
    from .conftest import make_user

    make_user(app, "a@example.com", "analyst")
    c = TestClient(app, headers={"X-TG-CSRF": "1"})
    r = c.post("/api/auth/login", json={"email": "a@example.com", "password": "correct-horse-battery"})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie and "path=/" in cookie


def test_production_refuses_to_start_without_a_strong_secret():
    with pytest.raises(ValueError, match="TG_SECRET_KEY"):
        Settings(env="production", secret_key=None)
    with pytest.raises(ValueError, match="at least 32"):
        Settings(env="production", secret_key="short")


def test_production_over_plain_http_cookies_is_warned_about(caplog):
    with caplog.at_level(logging.WARNING):
        Settings(env="production", secret_key="x" * 40, cookie_secure=False)
    assert any("TG_COOKIE_SECURE is false in production" in r.message for r in caplog.records)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        Settings(env="production", secret_key="x" * 40, cookie_secure=True)
    assert not caplog.records


def test_secrets_never_appear_in_settings_repr():
    s = Settings(
        env="development",
        secret_key="s" * 40,
        anthropic_api_key="sk-ant-visible-check-0123456789",
        virustotal_api_key="vt-visible-check-0123456789",
    )
    text = repr(s) + str(s)
    assert "sk-ant-visible" not in text and "vt-visible" not in text and "s" * 40 not in text


def test_unknown_error_does_not_leak_internals(app, anon):
    r = anon.get("/api/definitely-not-a-route")
    assert r.status_code == 404 and "Traceback" not in r.text and "site-packages" not in r.text
