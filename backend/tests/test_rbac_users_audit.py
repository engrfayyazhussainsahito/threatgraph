from __future__ import annotations

import pytest

from .conftest import PASSWORD, audit_actions, login, make_user


@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_non_admins_are_forbidden_and_denial_is_audited(app, client, db, role):
    make_user(app, f"{role}@example.com", role)
    login(client, f"{role}@example.com")
    assert client.get("/api/users").status_code == 403
    assert client.get("/api/audit").status_code == 403
    assert client.post("/api/users", json={"email": "x@example.com", "password": PASSWORD}).status_code == 403
    assert audit_actions(db).count("authz.denied") == 3
    assert client.get("/api/dashboard/stats").status_code == 200  # but any signed-in user can see stats


def test_admin_creates_lists_and_updates_users(admin_client, db):
    r = admin_client.post(
        "/api/users", json={"email": "New@Example.com", "password": PASSWORD, "role": "analyst"}
    )
    assert r.status_code == 201 and r.json()["email"] == "new@example.com"
    uid = r.json()["id"]
    emails = [u["email"] for u in admin_client.get("/api/users").json()]
    assert "new@example.com" in emails
    assert "password_hash" not in admin_client.get("/api/users").text

    r = admin_client.patch(f"/api/users/{uid}", json={"role": "viewer", "is_active": False})
    assert r.status_code == 200 and r.json()["role"] == "viewer" and r.json()["is_active"] is False
    actions = audit_actions(db)
    assert "user.create" in actions and "user.update" in actions


def test_user_creation_validation(admin_client):
    short = admin_client.post("/api/users", json={"email": "s@example.com", "password": "short"})
    assert short.status_code == 422
    bad_role = admin_client.post(
        "/api/users", json={"email": "r@example.com", "password": PASSWORD, "role": "root"}
    )
    assert bad_role.status_code == 422
    assert admin_client.post("/api/users", json={"email": "d@example.com", "password": PASSWORD}).status_code == 201
    assert admin_client.post("/api/users", json={"email": "D@example.com", "password": PASSWORD}).status_code == 409
    assert admin_client.patch("/api/users/9999", json={"role": "viewer"}).status_code == 404


def test_admin_cannot_demote_or_deactivate_self(admin_client):
    me = admin_client.get("/api/me").json()["id"]
    assert admin_client.patch(f"/api/users/{me}", json={"role": "viewer"}).status_code == 400
    assert admin_client.patch(f"/api/users/{me}", json={"is_active": False}).status_code == 400
    assert admin_client.patch(f"/api/users/{me}", json={"role": "admin"}).status_code == 200


def test_audit_pagination_and_filter(admin_client):
    for i in range(4):
        admin_client.post("/api/users", json={"email": f"u{i}@example.com", "password": PASSWORD})
    page = admin_client.get("/api/audit", params={"limit": 2}).json()
    assert page["limit"] == 2 and len(page["items"]) == 2 and page["total"] >= 5
    assert page["items"][0]["id"] > page["items"][1]["id"]  # newest first
    only = admin_client.get("/api/audit", params={"action": "user.create"}).json()
    assert only["total"] == 4 and all(i["action"] == "user.create" for i in only["items"])
    assert admin_client.get("/api/audit", params={"limit": 1000}).status_code == 422
