from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.security import create_access_token, decode_access_token, hash_password, verify_password

from .conftest import PASSWORD, audit_actions, login, make_user


def test_hashing_is_argon2_and_verifies():
    h = hash_password(PASSWORD)
    assert h.startswith("$argon2") and PASSWORD not in h
    assert verify_password(h, PASSWORD)
    assert not verify_password(h, "wrong")
    assert not verify_password("not-a-hash", PASSWORD)


def test_token_roundtrip_and_rejection():
    secret = "s" * 40
    assert decode_access_token(create_access_token(7, secret, 5), secret) == 7
    assert decode_access_token(create_access_token(7, secret, -1), secret) is None  # expired
    assert decode_access_token(create_access_token(7, secret, 5), "other" * 10) is None  # wrong key
    assert decode_access_token("garbage", secret) is None


def test_login_sets_httponly_cookie_and_me_works(app, client):
    make_user(app, "a@example.com", "analyst")
    r = login(client, "A@Example.com")  # email is case-insensitive
    assert r.status_code == 200
    assert r.json()["role"] == "analyst" and "password" not in r.text
    set_cookie = r.headers["set-cookie"].lower()
    assert "httponly" in set_cookie and "samesite=lax" in set_cookie
    me = client.get("/api/me")
    assert me.status_code == 200 and me.json()["email"] == "a@example.com"


def test_wrong_password_and_unknown_user_look_identical(app, client):
    make_user(app, "a@example.com")
    r1 = login(client, "a@example.com", "wrong-password-123")
    r2 = login(client, "nobody@example.com", "wrong-password-123")
    assert r1.status_code == r2.status_code == 401
    assert r1.json() == r2.json()


def test_inactive_user_cannot_login(app, client):
    make_user(app, "off@example.com", active=False)
    assert login(client, "off@example.com").status_code == 401


def test_deactivated_user_session_stops_working(app, client, db):
    user = make_user(app, "a@example.com")
    assert login(client, "a@example.com").status_code == 200
    u = db.get(type(user), user.id)
    u.is_active = False
    db.commit()
    assert client.get("/api/me").status_code == 401


def test_logout_clears_session(app, client):
    make_user(app, "a@example.com")
    login(client, "a@example.com")
    assert client.post("/api/auth/logout").status_code == 204
    assert client.get("/api/me").status_code == 401


def test_unauthenticated_and_bad_tokens_get_401(app, client):
    assert client.get("/api/me").status_code == 401
    assert client.get("/api/dashboard/stats").status_code == 401
    name = app.state.settings.cookie_name
    client.cookies.set(name, "tampered.token.value")
    assert client.get("/api/me").status_code == 401
    expired = create_access_token(1, app.state.settings.secret_key, -1)
    client.cookies.set(name, expired)
    assert client.get("/api/me").status_code == 401


def test_csrf_header_required_for_state_changes(app, raw_client: TestClient):
    make_user(app, "a@example.com")
    r = raw_client.post("/api/auth/login", json={"email": "a@example.com", "password": PASSWORD})
    assert r.status_code == 403
    r = raw_client.post(
        "/api/auth/login",
        json={"email": "a@example.com", "password": PASSWORD},
        headers={"X-TG-CSRF": "1"},
    )
    assert r.status_code == 200
    assert raw_client.get("/api/me").status_code == 200  # GET needs no header


def test_login_rate_limit_blocks_even_correct_password(app, client, db):
    make_user(app, "a@example.com")
    for _ in range(3):
        assert login(client, "a@example.com", "bad-password-123").status_code == 401
    assert login(client, "a@example.com").status_code == 429  # correct password, still blocked
    actions = audit_actions(db)
    assert actions.count("auth.login_failed") == 3 and "auth.login_blocked" in actions


def test_successful_login_clears_account_failures(app, client):
    make_user(app, "a@example.com")
    for _ in range(2):
        login(client, "a@example.com", "bad-password-123")
    assert login(client, "a@example.com").status_code == 200
    app.state.login_limiter.reset("ip:testclient")
    for _ in range(2):  # counter restarted, so two more failures are still under the limit
        assert login(client, "a@example.com", "bad-password-123").status_code == 401


def test_auth_events_are_audited_without_secrets(app, client, db):
    make_user(app, "a@example.com")
    login(client, "a@example.com", "bad-password-123")
    login(client, "a@example.com")
    client.post("/api/auth/logout")
    assert audit_actions(db) == ["auth.login_failed", "auth.login", "auth.logout"]
    from sqlalchemy import select

    from app.db.models import AuditLog

    blob = " ".join(f"{a.detail} {a.target}" for a in db.scalars(select(AuditLog)))
    assert PASSWORD not in blob and "bad-password-123" not in blob
