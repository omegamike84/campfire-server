"""Regression tests for Alembic version_num width and Compose domain forwarding."""

from __future__ import annotations

import io
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from sqlalchemy import String, create_engine, inspect

_SERVER_ROOT = Path(__file__).resolve().parent.parent


def test_alembic_pg_offline_uses_wide_version_num_and_all_revisions_fit() -> None:
    cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    cfg.set_main_option(
        "sqlalchemy.url",
        "postgresql+psycopg://campfire:campfire@localhost:5432/campfire",
    )

    script = ScriptDirectory.from_config(cfg)
    for rev in script.walk_revisions():
        assert len(rev.revision) <= 128, f"Revision ID exceeds 128 chars: {rev.revision}"

    buf = io.StringIO()
    with redirect_stdout(buf):
        command.upgrade(cfg, "head", sql=True)
    sql_out = buf.getvalue()

    assert "CREATE TABLE alembic_version" in sql_out
    assert "version_num VARCHAR(128) NOT NULL" in sql_out
    assert "version_num VARCHAR(32)" not in sql_out
    assert "'0014_phase6_rooms_jukebox_group_dms'" in sql_out


def test_alembic_online_sqlite_creates_wide_version_num(tmp_path: Path) -> None:
    db_path = tmp_path / "alembic_wide.db"
    db_url = f"sqlite:///{db_path}"

    cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    eng = create_engine(db_url)
    try:
        cols = {c["name"]: c for c in inspect(eng).get_columns("alembic_version")}
        assert "version_num" in cols
        assert getattr(cols["version_num"]["type"], "length", None) == 128
    finally:
        eng.dispose()


def test_widen_existing_version_column_alters_narrow_postgresql_table() -> None:
    import importlib.util

    env_path = _SERVER_ROOT / "alembic" / "env.py"
    spec = importlib.util.spec_from_file_location("_test_alembic_env", env_path)
    assert spec is not None and spec.loader is not None
    env_mod = importlib.util.module_from_spec(spec)

    fake_ctx = MagicMock()
    fake_ctx.config.config_file_name = None
    fake_ctx.is_offline_mode.return_value = True
    with patch("alembic.context", fake_ctx):
        spec.loader.exec_module(env_mod)

    fake_conn = MagicMock()
    fake_conn.dialect.name = "postgresql"
    fake_insp = MagicMock()
    fake_insp.has_table.return_value = True
    fake_insp.get_columns.return_value = [{"name": "version_num", "type": String(32)}]

    with patch.object(env_mod, "inspect", return_value=fake_insp):
        env_mod._widen_existing_version_column(fake_conn)

    assert fake_conn.execute.call_count == 1
    executed_sql = str(fake_conn.execute.call_args.args[0])
    assert "ALTER TABLE alembic_version ALTER COLUMN version_num TYPE VARCHAR(128)" in executed_sql

    # Already-wide column should be a no-op.
    fake_conn.execute.reset_mock()
    fake_insp.get_columns.return_value = [{"name": "version_num", "type": String(128)}]
    with patch.object(env_mod, "inspect", return_value=fake_insp):
        env_mod._widen_existing_version_column(fake_conn)
    assert fake_conn.execute.call_count == 0


def test_compose_files_forward_home_domain_and_public_base_url() -> None:
    for name in ("docker-compose.yml", "docker-compose.dev.yml"):
        raw = (_SERVER_ROOT / name).read_text(encoding="utf-8")
        assert "CAMPFIRE_HOME_DOMAIN:" in raw, f"{name} missing CAMPFIRE_HOME_DOMAIN"
        assert "CAMPFIRE_PUBLIC_BASE_URL:" in raw, f"{name} missing CAMPFIRE_PUBLIC_BASE_URL"
