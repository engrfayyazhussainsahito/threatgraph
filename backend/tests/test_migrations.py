from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory

from alembic import command

BACKEND = Path(__file__).resolve().parents[1]


def alembic_config(url: str) -> Config:
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "alembic"))
    cfg.set_main_option("sqlalchemy.url", url)
    return cfg


@pytest.fixture()
def db_path(tmp_path):
    return tmp_path / "migrate.db"


def test_single_linear_history():
    script = ScriptDirectory(str(BACKEND / "alembic"))
    assert len(script.get_heads()) == 1
    assert [r.revision for r in script.walk_revisions()][::-1][:2] == ["0001", "0002"]


def test_upgrade_keeps_existing_rows_and_matches_models(db_path):
    cfg = alembic_config(f"sqlite:///{db_path}")
    command.upgrade(cfg, "0001")
    con = sqlite3.connect(db_path)
    con.execute("INSERT INTO users (email, password_hash, role, is_active, created_at) "
                "VALUES ('a@example.com', 'x', 'admin', 1, '2026-01-01 00:00:00')")
    con.execute("INSERT INTO documents (title, source_type, status, simulated, collected_at) "
                "VALUES ('old doc', 'upload', 'pending', 0, '2026-01-01 00:00:00')")
    con.execute("INSERT INTO nodes (type, subtype, canonical_value, verdict, simulated, created_at) "
                "VALUES ('ioc', 'ipv4', '198.51.100.1', 'unknown', 0, '2026-01-01 00:00:00')")
    con.commit()
    con.close()

    command.upgrade(cfg, "head")
    con = sqlite3.connect(db_path)
    assert con.execute("SELECT email FROM users").fetchall() == [("a@example.com",)]
    assert con.execute("SELECT title, text, kind, error FROM documents").fetchall() == [("old doc", None, None, None)]
    assert con.execute("SELECT canonical_value, attributes, verdict_evidence_ids FROM nodes").fetchall() == [
        ("198.51.100.1", None, None)
    ]
    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "ingestion_log" in tables
    con.close()
    command.check(cfg)  # models and migrations agree: no pending changes


def test_downgrade_then_upgrade_again(db_path):
    cfg = alembic_config(f"sqlite:///{db_path}")
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "0001")
    con = sqlite3.connect(db_path)
    assert "ingestion_log" not in {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    con.close()
    command.upgrade(cfg, "head")
    command.check(cfg)
