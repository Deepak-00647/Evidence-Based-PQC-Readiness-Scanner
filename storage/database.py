"""SQLAlchemy engine, session management, SQLite FK enforcement, and idempotent schema upgrades."""

from __future__ import annotations

import logging
from pathlib import Path

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, scoped_session, sessionmaker

logger = logging.getLogger("quantumaudit.database")

CURRENT_SCHEMA_VERSION = "8"


class Base(DeclarativeBase):
    """Base ORM class."""


_engine = None
SessionLocal = scoped_session(
    sessionmaker(autocommit=False, autoflush=False, expire_on_commit=False)
)


def _enable_sqlite_foreign_keys(dbapi_connection, connection_record) -> None:
    """Enforce foreign key constraints on every SQLite connection."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


def _apply_schema_migrations(engine) -> None:
    """Safely add missing Phase 1 columns to existing tables without losing stored records."""
    inspector = inspect(engine)
    if "scan_results" not in inspector.get_table_names():
        return

    existing_cols = {col["name"] for col in inspector.get_columns("scan_results")}
    phase1_columns = [
        ("cert_chain_verified", "BOOLEAN"),
        ("cert_chain_error", "TEXT"),
        ("cert_hostname_verified", "BOOLEAN"),
        ("cert_hostname_error", "TEXT"),
        ("cert_parse_error", "TEXT"),
        ("kex_source", "VARCHAR(64)"),
        ("resolved_ip", "VARCHAR(64)"),
    ]

    asset_cols = (
        {col["name"] for col in inspector.get_columns("assets")}
        if "assets" in inspector.get_table_names()
        else set()
    )
    pcap_cols = (
        {col["name"] for col in inspector.get_columns("pcap_analyses")}
        if "pcap_analyses" in inspector.get_table_names()
        else set()
    )
    risk_cols = (
        {col["name"] for col in inspector.get_columns("risk_assessments")}
        if "risk_assessments" in inspector.get_table_names()
        else set()
    )

    with engine.begin() as conn:
        added_cols: list[str] = []
        for col_name, col_type in phase1_columns:
            if col_name not in existing_cols:
                conn.execute(text(f"ALTER TABLE scan_results ADD COLUMN {col_name} {col_type}"))
                added_cols.append(f"scan_results.{col_name}")

        if "assets" in inspector.get_table_names() and "created_by_user_id" not in asset_cols:
            conn.execute(text("ALTER TABLE assets ADD COLUMN created_by_user_id INTEGER"))
            added_cols.append("assets.created_by_user_id")

        if "pcap_analyses" in inspector.get_table_names() and "uploaded_by_user_id" not in pcap_cols:
            conn.execute(text("ALTER TABLE pcap_analyses ADD COLUMN uploaded_by_user_id INTEGER"))
            added_cols.append("pcap_analyses.uploaded_by_user_id")

        added_risk_methodology = False
        if "risk_assessments" in inspector.get_table_names() and "methodology_version" not in risk_cols:
            conn.execute(text("ALTER TABLE risk_assessments ADD COLUMN methodology_version VARCHAR(32)"))
            added_cols.append("risk_assessments.methodology_version")
            added_risk_methodology = True

        if added_cols:
            logger.info("Upgraded database schema with columns: %s", ", ".join(added_cols))
            # Backfill legacy rows conservatively without fabricating hostname verification on IP literals.
            conn.execute(
                text(
                    "UPDATE scan_results "
                    "SET cert_chain_verified = 1, cert_hostname_verified = 1 "
                    "WHERE cert_verified = 1 AND sni_used IS NOT NULL AND cert_chain_verified IS NULL"
                )
            )
            conn.execute(
                text(
                    "UPDATE scan_results "
                    "SET cert_chain_verified = 1, "
                    "    cert_hostname_verified = 0, "
                    "    cert_hostname_error = 'Legacy scan skipped hostname check on IP literal', "
                    "    cert_verified = 0 "
                    "WHERE cert_verified = 1 AND sni_used IS NULL AND cert_chain_verified IS NULL"
                )
            )
            conn.execute(
                text(
                    "UPDATE scan_results "
                    "SET cert_chain_verified = 0, cert_hostname_verified = 0 "
                    "WHERE cert_verified = 0 AND cert_chain_verified IS NULL"
                )
            )

        # Preserve historical RiskAssessment values while identifying pre-v2 records as legacy
        if "risk_assessments" in inspector.get_table_names() and (
            added_risk_methodology or "methodology_version" in risk_cols
        ):
            conn.execute(
                text(
                    "UPDATE risk_assessments "
                    "SET methodology_version = COALESCE(NULLIF(TRIM(formula_version), ''), 'Phase4-v1') "
                    "WHERE methodology_version IS NULL OR TRIM(methodology_version) = ''"
                )
            )

        # Clear stale in-flight locks from any previous unclean shutdown
        if "monitoring_schedules" in inspector.get_table_names():
            conn.execute(
                text("UPDATE monitoring_schedules SET is_running = 0 WHERE is_running = 1")
            )

        # Record schema version in schema_meta table
        conn.execute(
            text(
                "INSERT INTO schema_meta (key, value) VALUES ('schema_version', :ver) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value"
            ),
            {"ver": CURRENT_SCHEMA_VERSION},
        )


def init_db(database_url: str) -> None:
    """Initialize SQLAlchemy engine, enable SQLite FKs, create tables, and run safe upgrades."""
    global _engine
    if database_url.startswith("sqlite:///"):
        db_path_str = database_url.replace("sqlite:///", "", 1)
        if db_path_str != ":memory:":
            Path(db_path_str).parent.mkdir(parents=True, exist_ok=True)

    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    _engine = create_engine(database_url, connect_args=connect_args, future=True)

    if database_url.startswith("sqlite"):
        event.listen(_engine, "connect", _enable_sqlite_foreign_keys)

    SessionLocal.remove()
    SessionLocal.configure(bind=_engine)

    # Import models so metadata knows about all tables before create_all
    from storage import models  # noqa: F401

    Base.metadata.create_all(bind=_engine)
    _apply_schema_migrations(_engine)


def get_session():
    """Return the current scoped database session."""
    return SessionLocal()


def commit_with_rollback(db) -> None:
    """Commit the current transaction or roll back cleanly on SQLAlchemy errors."""
    try:
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        raise


def shutdown_session(exception=None) -> None:
    """Close scoped session at end of request/context."""
    SessionLocal.remove()
