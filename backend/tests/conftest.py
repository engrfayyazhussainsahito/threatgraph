from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.config import Settings
from app.core.security import hash_password
from app.db.base import Base
from app.db.models import AuditLog, User
from app.main import create_app

PASSWORD = "correct-horse-battery"


def make_settings(**overrides) -> Settings:
    base = dict(
        database_url="sqlite://",
        secret_key="test-secret-key-that-is-long-enough-0123456789",
        login_rate_limit=3,
        login_rate_window_seconds=60,
        _env_file=None,
    )
    base.update(overrides)
    return Settings(**base)


@pytest.fixture()
def app(tmp_path):
    application = create_app(make_settings(data_dir=str(tmp_path / "data")))
    Base.metadata.create_all(application.state.engine)
    return application


@pytest.fixture()
def db(app):
    with app.state.session_factory() as session:
        yield session


@pytest.fixture()
def client(app):
    with TestClient(app, headers={"X-TG-CSRF": "1"}) as c:
        yield c


@pytest.fixture()
def raw_client(app):
    """Client that does NOT send the CSRF header."""
    with TestClient(app) as c:
        yield c


def make_user(app, email: str, role: str = "viewer", password: str = PASSWORD, active: bool = True) -> User:
    with app.state.session_factory() as s:
        user = User(email=email, password_hash=hash_password(password), role=role, is_active=active)
        s.add(user)
        s.commit()
        return user


def login(client: TestClient, email: str, password: str = PASSWORD):
    return client.post("/api/auth/login", json={"email": email, "password": password})


@pytest.fixture()
def admin_client(app, client):
    make_user(app, "admin@example.com", "admin")
    assert login(client, "admin@example.com").status_code == 200
    return client


def audit_actions(db) -> list[str]:
    db.expire_all()
    return [a.action for a in db.scalars(select(AuditLog).order_by(AuditLog.id))]


def client_for(app, email: str, role: str) -> TestClient:
    """A separate, already signed-in client (own cookie jar) for the given role."""
    make_user(app, email, role)
    c = TestClient(app, headers={"X-TG-CSRF": "1"})
    assert login(c, email).status_code == 200
    return c
