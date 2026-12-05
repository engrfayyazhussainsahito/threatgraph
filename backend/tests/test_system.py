from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import __version__
from app.cli import create_user, main
from app.core.config import Settings
from app.db.base import Base
from app.db.models import AuditLog, User
from app.db.session import make_engine, make_session_factory
from app.main import create_app

from .conftest import PASSWORD, make_settings


def test_health_needs_no_auth(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "version": __version__, "database": "ok"}


def test_security_headers_present(client):
    r = client.get("/api/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store"


def test_production_requires_a_strong_secret():
    with pytest.raises(ValueError):
        Settings(env="production", secret_key=None, _env_file=None)
    with pytest.raises(ValueError):
        Settings(env="production", secret_key="short", _env_file=None)
    assert Settings(env="production", secret_key="k" * 40, _env_file=None).secret_key == "k" * 40


def test_development_without_secret_gets_ephemeral_key():
    a = Settings(secret_key=None, _env_file=None).secret_key
    b = Settings(secret_key=None, _env_file=None).secret_key
    assert a and b and a != b


def test_cli_create_user_hashes_and_audits(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path}/cli.db"
    settings = make_settings(database_url=url)
    engine = make_engine(url)
    Base.metadata.create_all(engine)
    user = create_user("Boss@Example.com", "admin", PASSWORD, settings)
    assert user.email == "boss@example.com" and user.role == "admin"
    with make_session_factory(engine)() as s:
        stored = s.scalar(select(User))
        assert stored.password_hash.startswith("$argon2") and PASSWORD not in stored.password_hash
        assert s.scalar(select(AuditLog.action)) == "user.create"
    with pytest.raises(SystemExit):
        create_user("boss@example.com", "admin", PASSWORD, settings)  # duplicate
    with pytest.raises(SystemExit):
        create_user("x@example.com", "admin", "short", settings)

    monkeypatch.setenv("TG_DATABASE_URL", url)
    monkeypatch.setenv("TG_NEW_USER_PASSWORD", PASSWORD)
    monkeypatch.setenv("TG_SECRET_KEY", "k" * 40)
    assert main(["create-user", "second@example.com", "--role", "analyst"]) == 0


def test_frontend_served_with_spa_fallback_and_no_path_traversal(tmp_path):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<html>SPA</html>")
    (dist / "assets" / "app.js").write_text("console.log(1)")
    (tmp_path / "secret.txt").write_text("TOP SECRET")
    app = create_app(make_settings(frontend_dist=str(dist)))
    with TestClient(app) as c:
        assert "SPA" in c.get("/").text
        assert "SPA" in c.get("/dashboard").text  # client-side route falls back to index
        assert c.get("/assets/app.js").status_code == 200
        assert c.get("/api/nope").status_code == 404
        assert "TOP SECRET" not in c.get("/..%2fsecret.txt").text
        assert "TOP SECRET" not in c.get("/%2e%2e/secret.txt").text
        assert c.get("/api/health").json()["status"] == "ok"  # API routes still win over fallback
