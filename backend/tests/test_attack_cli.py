from __future__ import annotations

import pytest
from sqlalchemy import select

from app import cli
from app.db.base import Base
from app.db.models import AttackTechnique, AuditLog
from app.db.session import make_engine, make_session_factory

from .attack_fixture import TECHNIQUES, make_bundle
from .conftest import make_settings


@pytest.fixture()
def cli_env(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'cli.db'}"
    Base.metadata.create_all(make_engine(url))
    monkeypatch.setenv("TG_DATABASE_URL", url)
    monkeypatch.setenv("TG_SECRET_KEY", "test-secret-key-that-is-long-enough-0123456789")
    return make_session_factory(make_engine(url)), tmp_path


def run(tmp_path, raw: bytes, *extra: str, name="bundle.json"):
    path = tmp_path / name
    path.write_bytes(raw)
    return cli.main(["import-attack", str(path), *extra])


def test_cli_imports_reports_and_audits(cli_env, capsys):
    factory, tmp = cli_env
    assert run(tmp, make_bundle("1.0")) == 0
    assert (
        capsys.readouterr().out.strip()
        == f"imported enterprise-att-ck 1.0: {len(TECHNIQUES)} added, 0 changed, 0 unchanged"
    )
    assert run(tmp, make_bundle("1.0")) == 0
    assert "already loaded; nothing changed" in capsys.readouterr().out
    with factory() as db:
        assert len(db.scalars(select(AttackTechnique)).all()) == len(TECHNIQUES)
        log = [(a.action, a.actor_email) for a in db.scalars(select(AuditLog).order_by(AuditLog.id))]
    assert log == [("attack.import", "cli"), ("attack.import_duplicate", "cli")]


def test_cli_refuses_bad_files_and_older_releases_with_exit_code_1(cli_env, capsys):
    _, tmp = cli_env
    assert run(tmp, b"nope") == 1
    assert "not valid JSON" in capsys.readouterr().err
    assert run(tmp, make_bundle("2.0")) == 0
    capsys.readouterr()
    assert run(tmp, make_bundle("1.0")) == 1
    assert "2.0 is already loaded" in capsys.readouterr().err
    assert run(tmp, make_bundle("1.0"), "--allow-older") == 0


def test_cli_refuses_oversized_files(tmp_path, capsys):
    path = tmp_path / "big.json"
    path.write_bytes(b"x" * 2000)
    assert cli.import_attack(str(path), False, make_settings(attack_max_bytes=1000)) == 1
    assert "larger than" in capsys.readouterr().err
