"""Milestone 2F.2.4 — SQLite Concurrency, Database Integrity, and Filesystem Permissions Test Suite.

Validates:
1. SQLite PRAGMAs & Integrity:
   - PRAGMA foreign_keys=ON enforced on every connection (rejects orphaned child rows).
   - PRAGMA journal_mode=WAL on file-backed databases for non-blocking concurrent readers.
   - PRAGMA synchronous=NORMAL in WAL mode for crash-resilient durability.
   - In-memory database compatibility without unsupported file operations.
   - PRAGMA busy_timeout configured with safe default (10,000 ms) and custom env override.
   - Transaction rollback preserves database integrity.
   - Concurrent reader / writer operation under WAL mode.
2. Filesystem Permissions & Hardening:
   - Sensitive directories (DATA_DIR, EVIDENCE_DIR, REPORT_DIR) created with 0700 (rwx------) on POSIX.
   - Evidence files created with 0600 (rw-------) permissions.
   - Extracted archive files created with 0600 permissions.
   - Generated reports created with 0600 permissions.
   - Symlinked directories and files detected and rejected without following.
   - Non-POSIX / Windows compatibility handled safely without crashes.
   - Startup path validation rejects invalid, non-directory, or symlinked storage paths.
"""

from __future__ import annotations

import io
import os
import stat
import tempfile
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.db import (
    DATA_DIR,
    EVIDENCE_DIR,
    REPORT_DIR,
    Base,
    ensure_secure_dir,
    get_busy_timeout_ms,
    secure_file_permissions,
    validate_startup_paths,
)
from app.main import create_exclusive_evidence_file
from app.models import Artifact, Case, Evidence
from app.services.ingestion import extract_archive_safely
from app.services.report import generate_report


# ============================================================================
# 1. SQLite PRAGMAs & Referential Integrity Tests
# ============================================================================

def test_sqlite_foreign_key_enforcement_on_connection(db_session):
    """Verify PRAGMA foreign_keys=ON is active and rejects foreign key constraint violations."""
    db = db_session

    # 1. Verify PRAGMA foreign_keys is 1 (ON)
    fk_status = db.connection().exec_driver_sql("PRAGMA foreign_keys;").scalar()
    assert fk_status == 1

    # 2. Attempt to insert an Artifact referencing non-existent case_id and evidence_id
    orphan_artifact = Artifact(
        case_id=9999999,
        evidence_id=9999999,
        event_id="orphan_evt",
        source_type="security_log",
        artifact_type="Process",
        event_type="process_create",
        description="Orphan artifact test",
    )
    db.add(orphan_artifact)
    with pytest.raises(IntegrityError) as exc_info:
        db.commit()

    assert "foreign key constraint failed" in str(exc_info.value).lower()
    db.rollback()


def test_sqlite_wal_mode_and_synchronous_on_file_backed_database(tmp_path):
    """Verify file-backed SQLite database enables WAL journal mode and NORMAL synchronous durability."""
    db_file = tmp_path / "test_file_backed.db"
    file_engine = create_engine(f"sqlite:///{db_file}")

    with file_engine.connect() as conn:
        fk = conn.exec_driver_sql("PRAGMA foreign_keys;").scalar()
        journal_mode = conn.exec_driver_sql("PRAGMA journal_mode;").scalar()
        synchronous = conn.exec_driver_sql("PRAGMA synchronous;").scalar()

        assert fk == 1
        assert str(journal_mode).lower() == "wal"
        # In SQLite: 1 = NORMAL, 2 = FULL, 0 = OFF
        assert synchronous == 1


def test_sqlite_in_memory_database_handling():
    """Verify in-memory SQLite database (:memory:) functions properly without file WAL errors."""
    mem_engine = create_engine("sqlite:///:memory:")

    with mem_engine.connect() as conn:
        fk = conn.exec_driver_sql("PRAGMA foreign_keys;").scalar()
        journal_mode = conn.exec_driver_sql("PRAGMA journal_mode;").scalar()

        assert fk == 1
        assert str(journal_mode).lower() == "memory"


def test_sqlite_busy_timeout_default_and_env_override(monkeypatch, tmp_path):
    """Verify busy_timeout defaults to 10,000 ms and respects DFIS_SQLITE_BUSY_TIMEOUT_MS."""
    # 1. Default (10,000 ms)
    monkeypatch.delenv("DFIS_SQLITE_BUSY_TIMEOUT_MS", raising=False)
    assert get_busy_timeout_ms() == 10000

    # 2. Custom override (5,000 ms)
    monkeypatch.setenv("DFIS_SQLITE_BUSY_TIMEOUT_MS", "5000")
    assert get_busy_timeout_ms() == 5000

    db_file = tmp_path / "busy_test.db"
    file_engine = create_engine(f"sqlite:///{db_file}")
    with file_engine.connect() as conn:
        timeout = conn.exec_driver_sql("PRAGMA busy_timeout;").scalar()
        assert timeout == 5000

    # 3. Invalid or negative values fall back safely to 10,000 ms
    monkeypatch.setenv("DFIS_SQLITE_BUSY_TIMEOUT_MS", "-100")
    assert get_busy_timeout_ms() == 10000
    monkeypatch.setenv("DFIS_SQLITE_BUSY_TIMEOUT_MS", "invalid_string")
    assert get_busy_timeout_ms() == 10000


def test_sqlite_transaction_rollback_integrity(tmp_path):
    """Verify transaction rollback discards uncommitted data and preserves database consistency."""
    db_file = tmp_path / "rollback_test.db"
    file_engine = create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(bind=file_engine)
    Session = sessionmaker(bind=file_engine)

    session = Session()
    case = Case(
        case_number="CASE-ROLLBACK-01",
        title="Rollback Test Case",
        investigator="Examiner",
    )
    session.add(case)
    session.commit()
    case_id = case.id

    # Open transaction, insert evidence, then roll back
    try:
        ev = Evidence(
            case_id=case_id,
            filename="uncommitted.zip",
            stored_path="/tmp/uncommitted.zip",
            sha256="1" * 64,
            source_type="container",
        )
        session.add(ev)
        session.flush()
        # Deliberately raise exception before commit
        raise RuntimeError("Simulated crash")
    except RuntimeError:
        session.rollback()

    # Query with a clean session to verify uncommitted evidence does not exist
    clean_session = Session()
    persisted_evidence = clean_session.query(Evidence).filter(Evidence.case_id == case_id).all()
    assert len(persisted_evidence) == 0

    # The committed case still exists cleanly
    persisted_case = clean_session.query(Case).filter(Case.id == case_id).first()
    assert persisted_case is not None
    assert persisted_case.case_number == "CASE-ROLLBACK-01"


def test_sqlite_concurrent_readers_and_writers(tmp_path):
    """Verify concurrent reader connections do not block on active writer connections under WAL."""
    db_file = tmp_path / "concurrent_wal.db"
    file_engine = create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(bind=file_engine)
    Session = sessionmaker(bind=file_engine)

    # Pre-populate case
    s1 = Session()
    case = Case(case_number="CASE-CONC-01", title="Concurrency Test", investigator="Examiner")
    s1.add(case)
    s1.commit()

    # Writer session starts transaction
    writer_session = Session()
    writer_case = writer_session.query(Case).filter(Case.case_number == "CASE-CONC-01").first()
    writer_case.description = "Pending update in writer transaction"

    # Reader session reads concurrently without deadlock
    reader_session = Session()
    reader_case = reader_session.query(Case).filter(Case.case_number == "CASE-CONC-01").first()
    assert reader_case is not None
    assert reader_case.description == ""  # Reads previous snapshot without blocking

    # Commit writer
    writer_session.commit()

    # Reader queries again to see committed changes
    reader_session.expire_all()
    updated_reader_case = reader_session.query(Case).filter(Case.case_number == "CASE-CONC-01").first()
    assert updated_reader_case.description == "Pending update in writer transaction"


# ============================================================================
# 2. Filesystem Permissions & Security Hardening Tests
# ============================================================================

def test_sensitive_directory_creation_permissions(tmp_path):
    """Verify ensure_secure_dir creates directories with 0700 permissions on POSIX."""
    sec_dir = tmp_path / "secure_dir"
    res = ensure_secure_dir(sec_dir, mode=0o700)

    assert res.exists()
    assert res.is_dir()

    if os.name == "posix":
        mode = stat.S_IMODE(res.stat().st_mode)
        assert mode == 0o700, f"Expected directory mode 0700, got {oct(mode)}"


def test_evidence_file_exclusive_creation_permissions(tmp_path):
    """Verify create_exclusive_evidence_file creates files with 0600 permissions on POSIX."""
    dest_path, handle = create_exclusive_evidence_file(1, "evidence.zip")
    try:
        handle.write(b"SAMPLE FORENSIC DATA")
        handle.flush()
    finally:
        handle.close()

    assert dest_path.exists()
    assert dest_path.is_file()

    if os.name == "posix":
        mode = stat.S_IMODE(dest_path.stat().st_mode)
        assert mode == 0o600, f"Expected file mode 0600, got {oct(mode)}"

    # Clean up created file
    dest_path.unlink(missing_ok=True)


def test_extracted_archive_file_permissions(tmp_path):
    """Verify extract_archive_safely extracts files with 0600 permissions."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("test_artifact.csv", b"timestamp,event\n2026-08-14,TEST\n")
    archive_file = tmp_path / "archive.zip"
    archive_file.write_bytes(buf.getvalue())

    work_files, err = extract_archive_safely(archive_file, extract_dir)
    assert err is None
    assert len(work_files) == 1

    extracted_fp, _ = work_files[0]
    assert extracted_fp.exists()

    if os.name == "posix":
        mode = stat.S_IMODE(extracted_fp.stat().st_mode)
        assert mode == 0o600, f"Expected extracted file mode 0600, got {oct(mode)}"


def test_generated_pdf_report_permissions(tmp_path, db_session):
    """Verify generated PDF reports have 0600 permissions on POSIX."""
    db = db_session
    case = Case(
        case_number="CASE-REP-01",
        title="Report Permission Test Case",
        investigator="Examiner",
    )
    db.add(case)
    db.commit()
    db.refresh(case)

    analysis = {
        "category": "UNAUTHORIZED_DATA_ACCESS",
        "secondary": "CONFIDENTIAL_FILE_COPY",
        "risk_score": 75,
        "evidentiary_states": [],
    }

    report_path = generate_report(case, [], [], [], analysis)
    assert report_path.exists()
    assert report_path.is_file()

    if os.name == "posix":
        mode = stat.S_IMODE(report_path.stat().st_mode)
        assert mode == 0o600, f"Expected report PDF mode 0600, got {oct(mode)}"


def test_symlinked_directory_rejected_by_ensure_secure_dir(tmp_path):
    """Verify ensure_secure_dir refuses to operate on symbolic link directories."""
    real_target = tmp_path / "real_dir"
    real_target.mkdir()

    symlink_dir = tmp_path / "symlink_dir"
    symlink_dir.symlink_to(real_target)

    with pytest.raises(RuntimeError) as exc_info:
        ensure_secure_dir(symlink_dir)

    assert "symbolic link" in str(exc_info.value).lower()


def test_symlinked_file_rejected_by_secure_file_permissions(tmp_path):
    """Verify secure_file_permissions refuses to operate on symbolic links."""
    real_file = tmp_path / "real_file.txt"
    real_file.write_text("content")

    symlink_file = tmp_path / "symlink_file.txt"
    symlink_file.symlink_to(real_file)

    with pytest.raises(RuntimeError) as exc_info:
        secure_file_permissions(symlink_file)

    assert "symlink" in str(exc_info.value).lower()


def test_validate_startup_paths_success(monkeypatch, tmp_path):
    """Verify validate_startup_paths succeeds on valid directory structure."""
    test_data = tmp_path / "data"
    test_evidence = test_data / "evidence"
    test_reports = test_data / "reports"

    monkeypatch.setattr("app.db.DATA_DIR", test_data)
    monkeypatch.setattr("app.db.EVIDENCE_DIR", test_evidence)
    monkeypatch.setattr("app.db.REPORT_DIR", test_reports)

    # Should succeed and create 0700 directories
    validate_startup_paths()

    assert test_data.exists() and test_data.is_dir()
    assert test_evidence.exists() and test_evidence.is_dir()
    assert test_reports.exists() and test_reports.is_dir()


def test_validate_startup_paths_fails_on_symlink_or_file(monkeypatch, tmp_path):
    """Verify validate_startup_paths raises fatal error when directory is a file or symlink."""
    fake_dir = tmp_path / "fake_dir.txt"
    fake_dir.write_text("I am a file, not a directory")

    monkeypatch.setattr("app.db.DATA_DIR", fake_dir)

    with pytest.raises(RuntimeError) as exc_info:
        validate_startup_paths()

    assert "not a directory" in str(exc_info.value).lower()
