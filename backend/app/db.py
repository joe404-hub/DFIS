"""Database engine, connection lifecycle, and secure storage management.

SQLite Concurrency & Multi-Worker Architecture Notes:
------------------------------------------------------
SQLite operates under a single-writer concurrency model. While Write-Ahead Logging
(PRAGMA journal_mode=WAL) allows non-blocking concurrent readers simultaneously with
an active writer, write operations (INSERT, UPDATE, DELETE, DDL migrations) serialize
behind an exclusive database write lock.

In multi-worker deployments (e.g. Gunicorn/Uvicorn ASGI workers):
1. PRAGMA foreign_keys=ON ensures strict referential integrity across all connections.
2. PRAGMA busy_timeout=<ms> ensures workers encountering concurrent writes wait for
   active locks to release (up to DFIS_SQLITE_BUSY_TIMEOUT_MS, default 10,000 ms) rather
   than failing immediately with "database is locked".
3. PRAGMA synchronous=NORMAL in WAL mode provides full durability against application
   crashes and power loss while minimizing write amplification and checkpoint sync latency.
4. Write transactions in DFIS are scoped to be short and atomic to avoid starvation.
"""

from __future__ import annotations

import os
import stat
import sqlite3
from pathlib import Path
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker


def ensure_secure_dir(path: Path | str, mode: int = 0o700) -> Path:
    """Ensure directory exists with secure restrictive permissions (0700 by default).

    Guarantees:
    - Verifies path is not a symlink pointing to an external directory.
    - Creates parent directories as needed.
    - Sets mode 0o700 on POSIX platforms.
    - Preserves existing directory contents without modifying external paths.
    - Refuses to follow symlinks.
    """
    p = Path(path)
    if p.is_symlink():
        raise RuntimeError(f"SECURITY ERROR: Path '{p}' is a symbolic link, which is disallowed for security-critical directories.")

    p.mkdir(parents=True, exist_ok=True)

    if os.name == "posix":
        try:
            st = p.lstat()
            current_mode = stat.S_IMODE(st.st_mode)
            if current_mode != mode:
                p.chmod(mode)
        except OSError:
            pass

    return p


def secure_file_permissions(path: Path | str, mode: int = 0o600) -> None:
    """Set restrictive file permissions (0600 by default) on POSIX platforms without following symlinks."""
    p = Path(path)
    if os.name == "posix" and p.exists():
        if p.is_symlink():
            raise RuntimeError(f"SECURITY ERROR: Refusing to set permissions on symlinked file '{p}'.")
        try:
            p.chmod(mode)
        except OSError:
            pass


def get_busy_timeout_ms() -> int:
    """Return configured SQLite busy_timeout in milliseconds.

    Defaults to 10,000 ms (10 seconds).
    Configurable via DFIS_SQLITE_BUSY_TIMEOUT_MS or DFIS_BUSY_TIMEOUT_MS with positive bounds validation.
    """
    raw = (
        os.environ.get("DFIS_SQLITE_BUSY_TIMEOUT_MS", "").strip()
        or os.environ.get("DFIS_BUSY_TIMEOUT_MS", "").strip()
    )
    default_ms = 10000
    if not raw:
        return default_ms
    try:
        val = int(raw)
        return val if val > 0 else default_ms
    except ValueError:
        return default_ms


DATA_DIR = Path(__file__).resolve().parents[1] / "data"
ensure_secure_dir(DATA_DIR, mode=0o700)
EVIDENCE_DIR = DATA_DIR / "evidence"
ensure_secure_dir(EVIDENCE_DIR, mode=0o700)
REPORT_DIR = DATA_DIR / "reports"
ensure_secure_dir(REPORT_DIR, mode=0o700)
CHROMA_DIR = str(DATA_DIR / "chroma")

DATABASE_URL = f"sqlite:///{DATA_DIR / 'dfis.db'}"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


@event.listens_for(Engine, "connect")
def configure_sqlite_connection(dbapi_connection, connection_record):
    """Apply hardened SQLite PRAGMAs to every pooled or new SQLite connection.

    Settings:
    1. PRAGMA foreign_keys=ON:
       Strictly enforces referential integrity on all INSERT, UPDATE, and DELETE operations.
    2. PRAGMA busy_timeout=<ms>:
       Prevents immediate 'database is locked' errors under concurrent load by waiting up to
       the configured busy timeout for active transactions/locks to release.
    3. File-backed WAL & Synchronous Configuration:
       For disk-backed databases (not in-memory ':memory:'), sets:
       - PRAGMA journal_mode=WAL: Enables Write-Ahead Logging for non-blocking concurrent readers
         alongside a single writer.
       - PRAGMA synchronous=NORMAL: Safe, crash-resilient durability recommended for WAL mode.
    """
    if isinstance(dbapi_connection, sqlite3.Connection):
        cursor = dbapi_connection.cursor()
        try:
            # 1. Enable Foreign Key Constraints
            cursor.execute("PRAGMA foreign_keys=ON;")

            # 2. Configure Bounded Busy Timeout
            busy_timeout_ms = get_busy_timeout_ms()
            cursor.execute(f"PRAGMA busy_timeout={busy_timeout_ms};")

            # 3. Check if database is file-backed before configuring WAL
            cursor.execute("PRAGMA database_list;")
            db_list = cursor.fetchall()
            main_file = next((row[2] for row in db_list if row[1] == "main"), "")

            if main_file and main_file != "" and main_file != ":memory:":
                cursor.execute("PRAGMA journal_mode=WAL;")
                cursor.execute("PRAGMA synchronous=NORMAL;")
        finally:
            cursor.close()


def validate_startup_paths() -> None:
    """Verify that sensitive directories and database paths exist, are secure, and are not symlinks.

    Guarantees:
    - DATA_DIR, EVIDENCE_DIR, REPORT_DIR are directories and not symlinks.
    - Permissions on POSIX are set to 0700 for directories and 0600 for database files.
    - If database file exists, verifies it is a regular file and not a directory or symlink.
    """
    for d in [DATA_DIR, EVIDENCE_DIR, REPORT_DIR]:
        if d.is_symlink():
            raise RuntimeError(f"FATAL STARTUP SECURITY ERROR: Configured directory '{d}' is a symbolic link.")
        if d.exists() and not d.is_dir():
            raise RuntimeError(f"FATAL STARTUP SECURITY ERROR: Configured path '{d}' exists but is not a directory.")
        ensure_secure_dir(d, mode=0o700)

    db_file = DATA_DIR / "dfis.db"
    if db_file.exists():
        if db_file.is_symlink():
            raise RuntimeError(f"FATAL STARTUP SECURITY ERROR: Database file '{db_file}' is a symbolic link.")
        if not db_file.is_file():
            raise RuntimeError(f"FATAL STARTUP SECURITY ERROR: Database file '{db_file}' is not a regular file.")
        secure_file_permissions(db_file, mode=0o600)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def migrate():
    """Add columns and tables introduced after initial SQLite schema creation."""
    validate_startup_paths()
    Base.metadata.create_all(bind=engine)
    db_file = DATA_DIR / "dfis.db"
    if db_file.exists():
        secure_file_permissions(db_file, mode=0o600)
    artifact_cols = {
        "event_id": "VARCHAR(64) DEFAULT ''",
        "timestamp_utc": "VARCHAR(64) DEFAULT ''",
        "source": "VARCHAR(255) DEFAULT ''",
        "artifact_type": "VARCHAR(128) DEFAULT ''",
        "user": "VARCHAR(255) DEFAULT ''",
        "host": "VARCHAR(128) DEFAULT ''",
        "action": "VARCHAR(128) DEFAULT ''",
        "object": "VARCHAR(512) DEFAULT ''",
        "path": "VARCHAR(512) DEFAULT ''",
        "evidence_hash": "VARCHAR(64) DEFAULT ''",
        "parser_name": "VARCHAR(64) DEFAULT ''",
        "source_file": "VARCHAR(255) DEFAULT ''",
        "correlation_id": "VARCHAR(64) DEFAULT ''",
        "process": "VARCHAR(255) DEFAULT ''",
        "pid": "VARCHAR(32) DEFAULT ''",
        "source_path": "VARCHAR(512) DEFAULT ''",
        "destination_path": "VARCHAR(512) DEFAULT ''",
        "source_ip": "VARCHAR(64) DEFAULT ''",
        "source_port": "VARCHAR(16) DEFAULT ''",
        "destination_ip": "VARCHAR(64) DEFAULT ''",
        "destination_port": "VARCHAR(16) DEFAULT ''",
        "time_kind": "VARCHAR(32) DEFAULT 'event'",
        "observation_time": "VARCHAR(64) DEFAULT ''",
    }
    evidence_cols = {
        "detected_type": "VARCHAR(64) DEFAULT ''",
        "magic_signature": "VARCHAR(128) DEFAULT ''",
        "mime_type": "VARCHAR(128) DEFAULT ''",
        "artifact_count": "INTEGER DEFAULT 0",
        "status": "VARCHAR(32) DEFAULT 'processed'",
    }
    rec_cols = {
        "question": "VARCHAR(255) DEFAULT ''",
    }
    with engine.begin() as conn:
        existing_art = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(artifacts)")}
        for name, ddl in artifact_cols.items():
            if name not in existing_art:
                conn.exec_driver_sql(f"ALTER TABLE artifacts ADD COLUMN {name} {ddl}")
                
        existing_ev = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(evidence)")}
        for name, ddl in evidence_cols.items():
            if name not in existing_ev:
                conn.exec_driver_sql(f"ALTER TABLE evidence ADD COLUMN {name} {ddl}")

        existing_rec = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(recommendations)")}
        for name, ddl in rec_cols.items():
            if name not in existing_rec:
                conn.exec_driver_sql(f"ALTER TABLE recommendations ADD COLUMN {name} {ddl}")

        det_cols = {
            "rule_hash": "VARCHAR(64) DEFAULT ''",
        }
        existing_det = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(detection_results)")}
        for name, ddl in det_cols.items():
            if name not in existing_det:
                conn.exec_driver_sql(f"ALTER TABLE detection_results ADD COLUMN {name} {ddl}")

        user_cols = {
            "email": "VARCHAR(255) DEFAULT ''",
            "full_name": "VARCHAR(255) DEFAULT ''",
            "is_active": "BOOLEAN DEFAULT 1",
        }
        existing_users = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(users)")}
        for name, ddl in user_cols.items():
            if name not in existing_users:
                conn.exec_driver_sql(f"ALTER TABLE users ADD COLUMN {name} {ddl}")

        session_cols = {
            "ip_address": "VARCHAR(64) DEFAULT ''",
            "user_agent": "VARCHAR(512) DEFAULT ''",
            "last_accessed_at": "DATETIME",
            "revoked_at": "DATETIME",
        }
        existing_sessions = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(user_sessions)")}
        for name, ddl in session_cols.items():
            if name not in existing_sessions:
                conn.exec_driver_sql(f"ALTER TABLE user_sessions ADD COLUMN {name} {ddl}")

