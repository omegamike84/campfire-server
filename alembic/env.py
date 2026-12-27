"""Alembic migration environment for campfire-server."""

from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import Connection, String, engine_from_config, inspect, pool, text

from campfire_server.db import Base

ALEMBIC_VERSION_NUM_LENGTH = 128

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

env_db_url = os.environ.get("CAMPFIRE_DATABASE_URL")
if env_db_url:
    config.set_main_option("sqlalchemy.url", env_db_url)

target_metadata = Base.metadata


def _configure_wide_version_column() -> None:
    """Widen Alembic's default VARCHAR(32) version_num to fit descriptive revision IDs."""
    mig_ctx = context.get_context()
    mig_ctx._version.c.version_num.type = String(ALEMBIC_VERSION_NUM_LENGTH)


def _widen_existing_version_column(connection: Connection) -> None:
    """Widen pre-existing PostgreSQL alembic_version.version_num (< 128) in place."""
    if connection.dialect.name != "postgresql":
        return
    inspector = inspect(connection)
    if not inspector.has_table("alembic_version"):
        return
    for col in inspector.get_columns("alembic_version"):
        if col["name"] == "version_num":
            col_len = getattr(col.get("type"), "length", None)
            if col_len is not None and col_len < ALEMBIC_VERSION_NUM_LENGTH:
                connection.execute(
                    text(
                        "ALTER TABLE alembic_version "
                        f"ALTER COLUMN version_num TYPE VARCHAR({ALEMBIC_VERSION_NUM_LENGTH})"
                    )
                )
            break


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode (emit SQL without DB connection)."""
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    _configure_wide_version_column()
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode using psycopg v3 (sync) or configured driver."""
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )
        _configure_wide_version_column()
        with context.begin_transaction():
            _widen_existing_version_column(connection)
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
