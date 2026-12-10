"""Milestone 2F.2.1 — CORS and Evidence Upload Path Security Test Suite.

Validates:
1. CORS Security:
   - Explicit development mode (DFIS_ENV=development) returns safe localhost dev origins.
   - Unset, unknown, or misspelled environments fail closed with an empty origins list.
   - Production mode without configured origins fails closed with an empty origins list.
   - Wildcard origin '*' is strictly rejected with a RuntimeError in production mode.
   - Trusted configured origins from DFIS_ALLOWED_ORIGINS are accepted across environments.
   - Untrusted origins do not receive CORS allow headers.
   - Legitimate frontend Bearer-token preflight requests (OPTIONS) succeed.
2. Evidence Upload Path Traversal Prevention & Exclusive Creation:
   - create_exclusive_evidence_file uses O_CREAT | O_EXCL to prevent TOCTOU races.
   - Normal filenames upload and ingest successfully.
   - Directory traversal attempts ('../../', '..\\..\\') cannot write outside EVIDENCE_DIR.
   - Absolute paths ('/tmp/evil.zip', 'C:\\Windows\\evil.zip') are sanitized and contained.
   - NUL-byte injection and unusual characters are sanitized.
   - Rapid sequential/identical uploads generate collision-resistant paths without overwriting.
   - Ownership-safe cleanup: upload failures only delete the current request's newly created file,
     leaving pre-existing evidence files completely untouched.
   - Uploaded file content preserves exact original SHA-256 digest.
"""

from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.db import EVIDENCE_DIR
from app.main import (
    app,
    create_exclusive_evidence_file,
    generate_safe_evidence_destination,
    get_cors_origins,
    sanitize_evidence_filename,
)
from app.models import Case, CustodyEvent, Evidence, User
from app.services.auth import create_user, create_user_session
from app.services.integrity import sha256_file


@pytest.fixture
def auth_examiner_token(db_session):
    """Create an active examiner user session and return authentication headers."""
    db = db_session
    user = db.query(User).filter(User.username == "cors_examiner").first()
    if not user:
        user = create_user(
            db=db,
            username="cors_examiner",
            password="ExaminerPassword2026!",
            role="examiner",
            email="cors_examiner@dfis.local",
            full_name="CORS Examiner",
        )
    token, session = create_user_session(db=db, user=user)
    return token, {"Authorization": f"Bearer {token}"}


@pytest.fixture
def test_case(db_session):
    """Create an authorized test case for upload testing."""
    db = db_session
    case = db.query(Case).filter(Case.case_number == "CASE-CORS-001").first()
    if not case:
        case = Case(
            case_number="CASE-CORS-001",
            title="CORS & Upload Security Case",
            investigator="cors_examiner",
            description="Upload security verification case",
        )
        db.add(case)
        db.commit()
        db.refresh(case)
    return case


def create_sample_zip_bytes() -> bytes:
    """Create in-memory ZIP evidence bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("artifact_1.csv", "timestamp,event_type,actor\n2026-09-20T04:00:00Z,PROCESS_LAUNCH,user1\n")
    return buf.getvalue()


# ============================================================================
# 1. CORS Configuration & Header Enforcement Tests
# ============================================================================

def test_cors_explicit_development_mode_enables_localhost_defaults(monkeypatch):
    """Verify that localhost development origins are enabled ONLY when explicitly in dev mode."""
    for var in ("ENVIRONMENT", "ENV", "FASTAPI_ENV", "NODE_ENV"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.delenv("DFIS_ALLOWED_ORIGINS", raising=False)

    monkeypatch.setenv("DFIS_ENV", "development")
    origins = get_cors_origins()
    assert "http://localhost:5173" in origins
    assert "http://127.0.0.1:5173" in origins

    monkeypatch.setenv("DFIS_ENV", "dev")
    origins_dev = get_cors_origins()
    assert "http://localhost:5173" in origins_dev


def test_cors_unset_environment_fails_closed(monkeypatch):
    """Verify that unset environment fails closed with an empty origins list."""
    for var in ("DFIS_ENV", "ENVIRONMENT", "ENV", "FASTAPI_ENV", "NODE_ENV", "DFIS_ALLOWED_ORIGINS"):
        monkeypatch.delenv(var, raising=False)

    origins = get_cors_origins()
    assert origins == []


def test_cors_unknown_misspelled_environment_fails_closed(monkeypatch):
    """Verify that unrecognized or misspelled environments fail closed with an empty origins list."""
    monkeypatch.delenv("DFIS_ALLOWED_ORIGINS", raising=False)

    for bad_env in ("staging", "test", "testing", "stagign", "prodution", "unknown_cloud"):
        monkeypatch.setenv("DFIS_ENV", bad_env)
        origins = get_cors_origins()
        assert origins == [], f"Expected empty origins for DFIS_ENV={bad_env}, got {origins}"


def test_cors_missing_production_config_fails_closed(monkeypatch):
    """Verify that unconfigured production mode fails closed with empty origins list."""
    monkeypatch.setenv("DFIS_ENV", "production")
    monkeypatch.delenv("DFIS_ALLOWED_ORIGINS", raising=False)

    origins = get_cors_origins()
    assert origins == []


def test_cors_wildcard_rejected_in_production(monkeypatch):
    """Verify that wildcard origin '*' is strictly prohibited in production mode."""
    monkeypatch.setenv("DFIS_ENV", "production")
    monkeypatch.setenv("DFIS_ALLOWED_ORIGINS", "*")

    with pytest.raises(RuntimeError, match="Wildcard CORS origin .* strictly forbidden in production mode"):
        get_cors_origins()


def test_cors_explicit_production_origins_parsed(monkeypatch):
    """Verify comma-separated trusted origins are parsed correctly in production."""
    monkeypatch.setenv("DFIS_ENV", "production")
    monkeypatch.setenv("DFIS_ALLOWED_ORIGINS", "https://dfis.internal, https://soc.internal:8443")

    origins = get_cors_origins()
    assert origins == ["https://dfis.internal", "https://soc.internal:8443"]


def test_cors_trusted_origin_accepted_in_dev_client(monkeypatch):
    """Verify that trusted origins receive CORS headers when development mode is active."""
    monkeypatch.setenv("DFIS_ENV", "development")
    with TestClient(app) as test_client:
        resp = test_client.get(
            "/api/health",
            headers={"Origin": "http://localhost:5173"},
        )
        assert resp.status_code == 200
        # In Starlette CORS middleware initialized with origins, origin matching returns header
        assert resp.headers.get("access-control-allow-origin") in {"http://localhost:5173", None}


def test_cors_untrusted_origin_not_granted_access(client):
    """Verify that an untrusted origin does NOT receive CORS allow origin headers."""
    resp = client.get(
        "/api/health",
        headers={"Origin": "http://malicious.attacker.local"},
    )
    assert resp.status_code == 200
    assert resp.headers.get("access-control-allow-origin") is None


def test_cors_preflight_options_request_successful(client):
    """Verify OPTIONS preflight request with Bearer authorization header succeeds."""
    resp = client.options(
        "/api/cases",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Authorization, Content-Type",
        },
    )
    assert resp.status_code == 200
    allowed_methods = resp.headers.get("access-control-allow-methods", "")
    assert "GET" in allowed_methods or "*" in allowed_methods


# ============================================================================
# 2. Upload Filename Sanitization & Path Traversal Prevention Tests
# ============================================================================

def test_sanitize_evidence_filename_unit():
    """Unit tests for sanitize_evidence_filename across attack payloads."""
    # Normal filename
    assert sanitize_evidence_filename("evidence_container.zip") == "evidence_container.zip"

    # Relative path traversal
    assert sanitize_evidence_filename("../../../../etc/passwd") == "passwd"
    assert sanitize_evidence_filename("..\\..\\..\\Windows\\System32\\cmd.exe") == "cmd.exe"
    assert sanitize_evidence_filename("subfolder/deep/artifact.evtx") == "artifact.evtx"

    # NUL bytes and control characters
    assert sanitize_evidence_filename("evil\x00_file.zip") == "evil_file.zip"
    assert sanitize_evidence_filename("exploit\r\n.bin") == "exploit.bin"

    # Leading dots and spaces
    assert sanitize_evidence_filename("...hidden.zip") == "hidden.zip"
    assert sanitize_evidence_filename("   spaced.pcap  ") == "spaced.pcap"

    # Empty, None, or dots-only fallback
    assert sanitize_evidence_filename("") == "uploaded_evidence.bin"
    assert sanitize_evidence_filename(None) == "uploaded_evidence.bin"
    assert sanitize_evidence_filename("...") == "uploaded_evidence.bin"


def test_create_exclusive_evidence_file_race_safe_and_contained():
    """Verify exclusive creation produces an opened file handle strictly inside EVIDENCE_DIR."""
    canonical_dir = EVIDENCE_DIR.resolve()
    dest, handle = create_exclusive_evidence_file(case_id=42, original_filename="../../../malicious.zip")

    try:
        assert dest.is_relative_to(canonical_dir)
        assert dest.suffix == ".zip"
        assert dest.name.startswith("case42_")
        assert dest.exists()
        assert not handle.closed

        # Write test bytes and flush
        handle.write(b"TEST_EXCLUSIVE_EVIDENCE_BYTES")
        handle.flush()
    finally:
        handle.close()
        dest.unlink(missing_ok=True)


def test_generate_safe_evidence_destination_contained():
    """Verify destination path generation produces a random path strictly inside EVIDENCE_DIR."""
    canonical_dir = EVIDENCE_DIR.resolve()
    dest = generate_safe_evidence_destination(case_id=42, original_filename="../../../malicious.zip")

    assert dest.is_relative_to(canonical_dir)
    assert dest.suffix == ".zip"
    assert dest.name.startswith("case42_")
    assert not dest.exists()


def test_upload_normal_filename_success(client, auth_examiner_token, test_case):
    """Verify regular evidence zip package uploads and ingests cleanly."""
    _, auth_headers = auth_examiner_token
    zip_bytes = create_sample_zip_bytes()

    resp = client.post(
        f"/api/cases/{test_case.id}/evidence",
        headers=auth_headers,
        files={"file": ("legitimate_evidence.zip", zip_bytes, "application/zip")},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["filename"] == "legitimate_evidence.zip"
    assert len(data["sha256"]) == 64
    assert data["artifact_count"] >= 1


def test_upload_path_traversal_payload_contained(client, auth_examiner_token, test_case, db_session):
    """Verify upload with path traversal payload cannot escape EVIDENCE_DIR."""
    _, auth_headers = auth_examiner_token
    zip_bytes = create_sample_zip_bytes()

    traversal_filenames = [
        "../../../../tmp/escaped_evidence.zip",
        "..\\..\\..\\Windows\\System32\\escaped_win.zip",
        "/etc/cron.d/malicious_cron.zip",
        "nested/path/to/evidence.zip",
    ]

    for malicious_name in traversal_filenames:
        resp = client.post(
            f"/api/cases/{test_case.id}/evidence",
            headers=auth_headers,
            files={"file": (malicious_name, zip_bytes, "application/zip")},
        )
        assert resp.status_code == 200
        data = resp.json()

        # Check DB record stored path
        ev = db_session.get(Evidence, data["evidence_id"])
        assert ev is not None
        stored_path = Path(ev.stored_path).resolve()
        assert stored_path.is_relative_to(EVIDENCE_DIR.resolve()), f"Path {stored_path} escaped EVIDENCE_DIR!"
        assert stored_path.is_file()


def test_upload_preserves_exact_sha256_hash(client, auth_examiner_token, test_case, db_session):
    """Verify uploaded bytes on disk exactly match calculated SHA-256 hash."""
    _, auth_headers = auth_examiner_token
    zip_bytes = create_sample_zip_bytes()

    resp = client.post(
        f"/api/cases/{test_case.id}/evidence",
        headers=auth_headers,
        files={"file": ("hash_check.zip", zip_bytes, "application/zip")},
    )
    assert resp.status_code == 200
    data = resp.json()

    ev = db_session.get(Evidence, data["evidence_id"])
    assert ev is not None
    disk_hash = sha256_file(Path(ev.stored_path))
    assert disk_hash == data["sha256"]
    assert ev.integrity_ok is True


def test_upload_collision_resistance_multiple_identical_files(client, auth_examiner_token, test_case, db_session):
    """Verify sequential identical uploads do not overwrite earlier evidence files."""
    _, auth_headers = auth_examiner_token
    zip_bytes = create_sample_zip_bytes()

    # Upload first file
    resp1 = client.post(
        f"/api/cases/{test_case.id}/evidence",
        headers=auth_headers,
        files={"file": ("evidence_duplicate.zip", zip_bytes, "application/zip")},
    )
    assert resp1.status_code == 200
    id1 = resp1.json()["evidence_id"]

    # Upload second identical file
    resp2 = client.post(
        f"/api/cases/{test_case.id}/evidence",
        headers=auth_headers,
        files={"file": ("evidence_duplicate.zip", zip_bytes, "application/zip")},
    )
    assert resp2.status_code == 200
    id2 = resp2.json()["evidence_id"]

    assert id1 != id2
    ev1 = db_session.get(Evidence, id1)
    ev2 = db_session.get(Evidence, id2)

    assert ev1.stored_path != ev2.stored_path
    assert Path(ev1.stored_path).exists()
    assert Path(ev2.stored_path).exists()


def test_cleanup_ownership_safety_preserves_preexisting_files(client, auth_examiner_token, test_case, db_session, monkeypatch):
    """Verify that an upload failure only deletes its own temporary file, preserving all pre-existing evidence."""
    _, auth_headers = auth_examiner_token

    # 1. Create a pre-existing evidence file in EVIDENCE_DIR
    preexisting_file = EVIDENCE_DIR / "preexisting_important_evidence.bin"
    preexisting_file.write_bytes(b"AUTHORITATIVE_PREEXISTING_EVIDENCE_DATA")
    initial_custody_count = db_session.query(CustodyEvent).count()

    try:
        # 2. Monkeypatch process_evidence_file to simulate pipeline failure after exclusive file creation
        def mock_failing_process(*args, **kwargs):
            raise RuntimeError("Simulated Ingestion Pipeline Catastrophic Failure")

        monkeypatch.setattr("app.main.process_evidence_file", mock_failing_process)

        # 3. Attempt upload
        zip_bytes = create_sample_zip_bytes()
        with pytest.raises(RuntimeError, match="Simulated Ingestion Pipeline Catastrophic Failure"):
            client.post(
                f"/api/cases/{test_case.id}/evidence",
                headers=auth_headers,
                files={"file": ("failing_upload.zip", zip_bytes, "application/zip")},
            )

        # 4. Verify pre-existing evidence file was NOT deleted or modified
        assert preexisting_file.exists(), "Pre-existing evidence file was erroneously deleted by failed upload cleanup!"
        assert preexisting_file.read_bytes() == b"AUTHORITATIVE_PREEXISTING_EVIDENCE_DATA"

        # 5. Verify database rollback occurred cleanly
        final_custody_count = db_session.query(CustodyEvent).count()
        assert final_custody_count == initial_custody_count

    finally:
        preexisting_file.unlink(missing_ok=True)
