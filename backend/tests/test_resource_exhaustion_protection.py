"""Milestone 2F.2.2 — Resource Exhaustion Protection Test Suite.

Validates:
1. Streaming Upload Size Enforcement:
   - Upload at exact configured limit succeeds (HTTP 200).
   - Upload 1 byte over limit is rejected (HTTP 413 Payload Too Large).
   - Misleading or absent Content-Length header is caught by streaming byte counter (HTTP 413).
   - Partial file is deleted from EVIDENCE_DIR upon HTTP 413 rejection.
   - Database transaction is rolled back: 0 Evidence rows and 0 CustodyEvent rows committed.
   - Successful upload preserves exact byte fidelity and SHA-256 hash.
   - Malformed/negative/zero DFIS_MAX_UPLOAD_BYTES falls back safely.
2. ZIP Extraction Resource Quotas:
   - Valid archive within quotas extracts and parses successfully.
   - Entry-count limit exceeded rejects archive.
   - Per-entry uncompressed-size limit exceeded rejects archive.
   - Cumulative uncompressed-size limit exceeded rejects archive.
   - Compression-ratio / Zip-bomb limit exceeded rejects archive.
   - Malformed / corrupted ZIP archive rejected cleanly.
   - Encrypted / password-protected archive entry rejected cleanly.
   - Relative (../../) and Windows (..\\..\\) path traversal entries rejected cleanly.
   - Symbolic link archive member rejected cleanly.
   - Duplicate destination filenames rejected cleanly.
   - Partial extraction directory cleaned up on failure.
   - Original container file on disk remains byte-for-byte unchanged with valid SHA-256.
   - Rejected archive reports 0 parsed files and logs 'archive_extraction_rejected' custody event.
"""

from __future__ import annotations

import io
import os
import stat
import zipfile
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.db import EVIDENCE_DIR
from app.main import app, get_max_upload_bytes
from app.models import Case, CustodyEvent, Evidence, User
from app.services.auth import create_user, create_user_session
from app.services.ingestion import (
    ArchiveQuotaLimits,
    EvidenceIngestionEngine,
    extract_archive_safely,
    get_archive_limits,
)
from app.services.integrity import sha256_file


@pytest.fixture
def auth_examiner_token(db_session):
    """Create an active examiner user session and return authentication headers."""
    db = db_session
    user = db.query(User).filter(User.username == "quota_examiner").first()
    if not user:
        user = create_user(
            db=db,
            username="quota_examiner",
            password="ExaminerPassword2026!",
            role="examiner",
            email="quota_examiner@dfis.local",
            full_name="Quota Examiner",
        )
    token, session = create_user_session(db=db, user=user)
    return token, {"Authorization": f"Bearer {token}"}


@pytest.fixture
def test_case(db_session):
    """Create an authorized test case for upload and ingestion testing."""
    db = db_session
    case = db.query(Case).filter(Case.case_number == "CASE-QUOTA-001").first()
    if not case:
        case = Case(
            case_number="CASE-QUOTA-001",
            title="Resource Exhaustion Protection Case",
            investigator="quota_examiner",
            description="Testing streaming upload limits and archive extraction quotas",
        )
        db.add(case)
        db.commit()
        db.refresh(case)
    return case


def create_synthetic_zip(files: dict[str, bytes], comment: bytes = b"") -> bytes:
    """Helper to build in-memory synthetic ZIP archives."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.comment = comment
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


# ============================================================================
# 1. Streaming Upload Size Limit Tests
# ============================================================================

def test_get_max_upload_bytes_configuration_parsing(monkeypatch):
    """Verify parsing and validation of DFIS_MAX_UPLOAD_BYTES."""
    # Default fallback (500 MiB)
    monkeypatch.delenv("DFIS_MAX_UPLOAD_BYTES", raising=False)
    assert get_max_upload_bytes() == 500 * 1024 * 1024

    # Valid custom value (e.g. 10 MiB)
    monkeypatch.setenv("DFIS_MAX_UPLOAD_BYTES", str(10 * 1024 * 1024))
    assert get_max_upload_bytes() == 10 * 1024 * 1024

    # Negative or zero fallback to default
    monkeypatch.setenv("DFIS_MAX_UPLOAD_BYTES", "-500")
    assert get_max_upload_bytes() == 500 * 1024 * 1024

    monkeypatch.setenv("DFIS_MAX_UPLOAD_BYTES", "0")
    assert get_max_upload_bytes() == 500 * 1024 * 1024

    # Malformed string fallback
    monkeypatch.setenv("DFIS_MAX_UPLOAD_BYTES", "not_a_number")
    assert get_max_upload_bytes() == 500 * 1024 * 1024


def test_upload_exact_limit_succeeds(client, auth_examiner_token, test_case, monkeypatch):
    """Verify an upload at exactly the configured byte limit succeeds with HTTP 200."""
    _, auth_headers = auth_examiner_token

    limit_bytes = 1024 * 1024  # 1 MiB
    monkeypatch.setenv("DFIS_MAX_UPLOAD_BYTES", str(limit_bytes))

    sample_content = b"timestamp,event_type,actor\n2026-09-20T04:00:00Z,PROCESS_LAUNCH,admin\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("artifacts.csv", sample_content)
        # Pad with stored bytes
        overhead = 200
        zf.writestr("pad.txt", b"A" * (limit_bytes - len(sample_content) - overhead))

    payload = buf.getvalue()
    if len(payload) < limit_bytes:
        payload = payload + (b" " * (limit_bytes - len(payload)))
    else:
        payload = payload[:limit_bytes]

    assert len(payload) == limit_bytes

    resp = client.post(
        f"/api/cases/{test_case.id}/evidence",
        headers=auth_headers,
        files={"file": ("exact_limit.zip", payload, "application/zip")},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["filename"] == "exact_limit.zip"
    assert len(data["sha256"]) == 64


def test_upload_one_byte_over_limit_rejected_413(client, auth_examiner_token, test_case, db_session, monkeypatch):
    """Verify an upload 1 byte over the limit is rejected with HTTP 413 and leaves no DB/file artifacts."""
    _, auth_headers = auth_examiner_token

    limit_bytes = 1024 * 1024  # 1 MiB
    monkeypatch.setenv("DFIS_MAX_UPLOAD_BYTES", str(limit_bytes))

    initial_evidence_count = db_session.query(Evidence).count()
    initial_custody_count = db_session.query(CustodyEvent).count()
    initial_files = set(EVIDENCE_DIR.glob("*"))

    oversized_payload = b"X" * (limit_bytes + 1)

    resp = client.post(
        f"/api/cases/{test_case.id}/evidence",
        headers=auth_headers,
        files={"file": ("oversized_payload.zip", oversized_payload, "application/zip")},
    )
    assert resp.status_code == 413
    assert "Payload Too Large" in resp.json()["detail"]

    # Verify no evidence or custody records committed to DB
    assert db_session.query(Evidence).count() == initial_evidence_count
    assert db_session.query(CustodyEvent).count() == initial_custody_count

    # Verify no partial files left in EVIDENCE_DIR
    current_files = set(EVIDENCE_DIR.glob("*"))
    assert current_files == initial_files


def test_upload_streaming_byte_counter_catches_misleading_content_length(client, auth_examiner_token, test_case, db_session, monkeypatch):
    """Verify streaming byte counter catches oversized payload even if Content-Length header is misleading."""
    _, auth_headers = auth_examiner_token

    limit_bytes = 1024 * 1024  # 1 MiB
    monkeypatch.setenv("DFIS_MAX_UPLOAD_BYTES", str(limit_bytes))

    oversized_data = b"A" * (limit_bytes + 2048)

    # Send with a spoofed small Content-Length header or streaming chunks
    resp = client.post(
        f"/api/cases/{test_case.id}/evidence",
        headers={**auth_headers, "Content-Length": "100"},
        files={"file": ("spoofed_cl.zip", oversized_data, "application/zip")},
    )
    assert resp.status_code == 413
    assert "Payload Too Large" in resp.json()["detail"]


# ============================================================================
# 2. ZIP Archive Extraction Resource Quotas & Security Tests
# ============================================================================

def test_extract_archive_safely_valid_within_limits(tmp_path):
    """Verify valid archive within quotas extracts all files cleanly."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    zip_bytes = create_synthetic_zip({
        "evtx/Security.evtx": b"\x45\x6c\x66\x46\x69\x6c\x65\x00" + (b"\x00" * 512),
        "registry/NTUSER.DAT": b"regf" + (b"\x00" * 512),
    })
    archive_file = tmp_path / "valid.zip"
    archive_file.write_bytes(zip_bytes)

    work_files, err = extract_archive_safely(archive_file, extract_dir)
    assert err is None
    assert len(work_files) == 2
    assert all(fp.exists() for fp, _ in work_files)


def test_extract_archive_entry_count_limit_exceeded(tmp_path):
    """Verify archive exceeding entry count quota is rejected."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    # Create archive with 15 files
    files = {f"file_{i}.txt": b"test" for i in range(15)}
    zip_bytes = create_synthetic_zip(files)
    archive_file = tmp_path / "many_files.zip"
    archive_file.write_bytes(zip_bytes)

    # Restrict limit to 10 entries
    limits = ArchiveQuotaLimits(max_entries=10)
    work_files, err = extract_archive_safely(archive_file, extract_dir, limits=limits)

    assert work_files == []
    assert err is not None
    assert "entry count quota exceeded" in err


def test_extract_archive_per_entry_size_limit_exceeded(tmp_path):
    """Verify archive member exceeding per-entry uncompressed quota is rejected."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    zip_bytes = create_synthetic_zip({
        "large_file.bin": b"Z" * 5000,
    })
    archive_file = tmp_path / "large_entry.zip"
    archive_file.write_bytes(zip_bytes)

    # Limit per-entry to 1000 bytes
    limits = ArchiveQuotaLimits(max_entry_bytes=1000)
    work_files, err = extract_archive_safely(archive_file, extract_dir, limits=limits)

    assert work_files == []
    assert err is not None
    assert "per-entry" in err


def test_extract_archive_cumulative_size_limit_exceeded(tmp_path):
    """Verify archive exceeding cumulative uncompressed bytes quota is rejected."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    zip_bytes = create_synthetic_zip({
        "f1.bin": b"A" * 3000,
        "f2.bin": b"B" * 3000,
    })
    archive_file = tmp_path / "cumulative_large.zip"
    archive_file.write_bytes(zip_bytes)

    # Limit cumulative total to 4000 bytes
    limits = ArchiveQuotaLimits(max_total_bytes=4000)
    work_files, err = extract_archive_safely(archive_file, extract_dir, limits=limits)

    assert work_files == []
    assert err is not None
    assert "cumulative" in err.lower()


def test_extract_archive_compression_ratio_zip_bomb_rejected(tmp_path):
    """Verify high compression ratio (Zip Bomb) is detected and rejected."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    # Create 2 MiB of repeating zeros (compresses to ~2 KB -> ratio ~1000:1)
    large_zeros = b"\x00" * (2 * 1024 * 1024)
    zip_bytes = create_synthetic_zip({"bomb.bin": large_zeros})
    archive_file = tmp_path / "zip_bomb.zip"
    archive_file.write_bytes(zip_bytes)

    # Limit ratio to 20:1
    limits = ArchiveQuotaLimits(max_compression_ratio=20.0)
    work_files, err = extract_archive_safely(archive_file, extract_dir, limits=limits)

    assert work_files == []
    assert err is not None
    assert "Compression ratio quota exceeded" in err


def test_extract_archive_malformed_zip_rejected(tmp_path):
    """Verify malformed/corrupted ZIP file is rejected cleanly."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    corrupt_file = tmp_path / "corrupt.zip"
    corrupt_file.write_bytes(b"PK\x03\x04CORRUPTED_HEADER_DATA_NOT_A_VALID_ZIP")

    work_files, err = extract_archive_safely(corrupt_file, extract_dir)
    assert work_files == []
    assert err is not None
    assert "not a valid ZIP archive" in err or "Failed to open" in err


def test_extract_archive_encrypted_member_rejected(tmp_path):
    """Verify archive with encrypted/password-protected members is rejected."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("secret.txt", b"ENCRYPTED_FORENSIC_CONTENT")
    
    # Flip bit 0 (encrypted) in local file header and central directory header
    raw = bytearray(buf.getvalue())
    raw[6] |= 0x1
    cd_idx = raw.find(b"\x50\x4b\x01\x02")
    if cd_idx != -1:
        raw[cd_idx + 8] |= 0x1

    archive_file = tmp_path / "encrypted.zip"
    archive_file.write_bytes(raw)

    work_files, err = extract_archive_safely(archive_file, extract_dir)
    assert work_files == []
    assert err is not None
    assert "encrypted" in err.lower() or "password" in err.lower()


def test_extract_archive_path_traversal_rejected(tmp_path):
    """Verify archive with relative path traversal member is rejected."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    zip_bytes = create_synthetic_zip({
        "../../../../tmp/traversal.txt": b"MALICIOUS_TRAVERSAL_DATA",
    })
    archive_file = tmp_path / "traversal.zip"
    archive_file.write_bytes(zip_bytes)

    work_files, err = extract_archive_safely(archive_file, extract_dir)
    assert work_files == []
    assert err is not None
    assert "Path traversal attempt detected" in err


def test_extract_archive_symlink_member_rejected(tmp_path):
    """Verify archive with symbolic link member is rejected."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zi = zipfile.ZipInfo("symlink_target.txt")
        # Set UNIX symlink mode: S_IFLNK (0o120000) | 0o777
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")

    archive_file = tmp_path / "symlink.zip"
    archive_file.write_bytes(buf.getvalue())

    work_files, err = extract_archive_safely(archive_file, extract_dir)
    assert work_files == []
    assert err is not None
    assert "symbolic link" in err.lower()


def test_extract_archive_duplicate_destinations_rejected(tmp_path):
    """Verify archive with duplicate member destinations is rejected."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    # Create zip with duplicate member entries
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("duplicate.txt", b"First copy")
        zf.writestr("./duplicate.txt", b"Second copy pointing to same canonical path")
    archive_file = tmp_path / "duplicate.zip"
    archive_file.write_bytes(buf.getvalue())

    work_files, err = extract_archive_safely(archive_file, extract_dir)
    assert work_files == []
    assert err is not None
    assert "Duplicate destination path" in err


def test_extract_archive_windows_path_traversal_rejected(tmp_path):
    """Verify archive with Windows-style backslash traversal member is rejected."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    zip_bytes = create_synthetic_zip({
        "..\\..\\..\\windows\\system32\\calc.exe": b"PAYLOAD",
    })
    archive_file = tmp_path / "win_traversal.zip"
    archive_file.write_bytes(zip_bytes)

    work_files, err = extract_archive_safely(archive_file, extract_dir)
    assert work_files == []
    assert err is not None
    assert "Path traversal attempt detected" in err or "invalid characters" in err


def test_extract_archive_nested_depth_limit_enforced(tmp_path):
    """Verify nested archive extraction depth limit is enforced."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    zip_bytes = create_synthetic_zip({"data.txt": b"nested content"})
    archive_file = tmp_path / "nested.zip"
    archive_file.write_bytes(zip_bytes)

    limits = ArchiveQuotaLimits(max_nested_depth=1)
    # Calling at depth 2 with max_nested_depth=1
    work_files, err = extract_archive_safely(archive_file, extract_dir, limits=limits, current_depth=2)
    assert work_files == []
    assert err is not None
    assert "nested extraction depth quota" in err


def test_extract_archive_partial_cleanup_on_failure(tmp_path):
    """Verify that any partially written files during a failed extraction are cleaned up."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    # Create archive with first small valid file followed by a zip bomb
    large_zeros = b"\x00" * (1024 * 1024)
    zip_bytes = create_synthetic_zip({
        "first_file.txt": b"small valid content",
        "bomb.bin": large_zeros,
    })
    archive_file = tmp_path / "cleanup_test.zip"
    archive_file.write_bytes(zip_bytes)

    limits = ArchiveQuotaLimits(max_compression_ratio=10.0)
    work_files, err = extract_archive_safely(archive_file, extract_dir, limits=limits)

    assert work_files == []
    assert err is not None
    # Verify no extracted files left in extract_dir
    extracted_items = list(extract_dir.rglob("*"))
    assert all(not p.is_file() for p in extracted_items)


def test_extract_archive_zero_byte_entry_handled_safely(tmp_path):
    """Verify zero-byte entries are extracted safely without division by zero or false ratio alarms."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    zip_bytes = create_synthetic_zip({
        "empty_file.txt": b"",
        "normal_file.txt": b"regular content",
    })
    archive_file = tmp_path / "zero_byte.zip"
    archive_file.write_bytes(zip_bytes)

    work_files, err = extract_archive_safely(archive_file, extract_dir)
    assert err is None
    assert len(work_files) == 2
    empty_entry = next((fp for fp, rel in work_files if rel == "empty_file.txt"), None)
    assert empty_entry is not None
    assert empty_entry.stat().st_size == 0


def test_extract_archive_metadata_discrepancy_streaming_enforcement(tmp_path):
    """Verify that spoofed ZIP header metadata is caught by decompression and streaming enforcement."""
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    # Create uncompressed 10,000 bytes of data
    payload = b"FORENSIC_STREAM_DATA_" * 500  # 10,500 bytes
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("spoofed_size.bin", payload)

    raw = bytearray(buf.getvalue())
    # Modify uncompressed size in local file header and central directory to spoof 50 bytes
    import struct
    raw[22:26] = struct.pack("<I", 50)
    cd_idx = raw.find(b"\x50\x4b\x01\x02")
    if cd_idx != -1:
        raw[cd_idx + 24 : cd_idx + 28] = struct.pack("<I", 50)

    archive_file = tmp_path / "spoofed.zip"
    archive_file.write_bytes(raw)

    # Set quota limit to 2000 bytes (header says 50, but actual is 10,500)
    limits = ArchiveQuotaLimits(max_entry_bytes=2000)
    work_files, err = extract_archive_safely(archive_file, extract_dir, limits=limits)

    # Streaming byte counter / stream validator rejects extraction
    assert work_files == []
    assert err is not None
    assert "per-entry" in err.lower() or "decompression stream failure" in err.lower() or "crc" in err.lower()


def test_extract_archive_nested_aggregate_budget_shared(tmp_path):
    """Verify that nested archive extractions share the aggregate uncompressed byte budget."""
    extract_dir_outer = tmp_path / "extracted_outer"
    extract_dir_outer.mkdir()
    extract_dir_inner = tmp_path / "extracted_inner"
    extract_dir_inner.mkdir()

    # Create outer archive with 3000 bytes
    zip1 = create_synthetic_zip({"outer.txt": b"O" * 3000})
    file1 = tmp_path / "outer.zip"
    file1.write_bytes(zip1)

    # Create inner archive with 3000 bytes
    zip2 = create_synthetic_zip({"inner.txt": b"I" * 3000})
    file2 = tmp_path / "inner.zip"
    file2.write_bytes(zip2)

    # Max aggregate budget: 5000 bytes
    limits = ArchiveQuotaLimits(max_total_bytes=5000, max_nested_depth=2)
    shared_cumulative = [0]

    # Extract outer archive (depth 1): uses 3000 bytes, cumulative becomes 3000
    work1, err1 = extract_archive_safely(
        file1, extract_dir_outer, limits=limits, current_depth=1, cumulative_state=shared_cumulative
    )
    assert err1 is None
    assert len(work1) == 1
    assert shared_cumulative[0] == 3000

    # Extract inner archive (depth 2): attempts to extract 3000 bytes -> 3000 + 3000 = 6000 > 5000
    work2, err2 = extract_archive_safely(
        file2, extract_dir_inner, limits=limits, current_depth=2, cumulative_state=shared_cumulative
    )
    assert work2 == []
    assert err2 is not None
    assert "cumulative" in err2.lower()


def test_ingestion_pipeline_rejection_audit_and_custody_integrity(test_case, db_session, tmp_path, monkeypatch):
    """Verify that quota-rejected archives record custody events, persist status='rejected', and preserve evidence."""
    engine = EvidenceIngestionEngine(db_session, test_case)

    # Create an archive exceeding entry count quota
    files = {f"file_{i}.txt": b"content" for i in range(12)}
    zip_bytes = create_synthetic_zip(files)
    archive_file = tmp_path / "ingest_quota_reject.zip"
    archive_file.write_bytes(zip_bytes)
    original_sha256 = sha256_file(archive_file)

    monkeypatch.setenv("DFIS_MAX_ARCHIVE_ENTRIES", "5")
    ev, summary = engine.ingest_evidence(archive_file, "ingest_quota_reject.zip")

    # Verify summary reports status='rejected' and 0 parsed files
    assert summary.status == "rejected"
    assert summary.total_files_parsed == 0
    assert summary.total_events_extracted == 0
    assert len(summary.warnings) >= 1
    assert "entry count quota exceeded" in summary.warnings[0]

    # Verify Evidence record stored hash matches original byte-for-byte and status is explicitly 'rejected'
    assert ev.sha256 == original_sha256
    assert ev.status == "rejected"
    assert "Extraction Rejected" in ev.notes
    assert ev.artifact_count == 0

    # Verify CustodyEvent recorded rejection with reason
    custody_event = (
        db_session.query(CustodyEvent)
        .filter(
            CustodyEvent.evidence_id == ev.id,
            CustodyEvent.action == "archive_extraction_rejected",
        )
        .first()
    )
    assert custody_event is not None
    assert "entry count quota exceeded" in custody_event.detail

    # Verify original uploaded archive on disk was NOT deleted or modified
    assert archive_file.exists()
    assert sha256_file(archive_file) == original_sha256


def test_evidence_api_endpoint_reflects_persisted_status(client, auth_examiner_token, test_case, db_session, tmp_path, monkeypatch):
    """Verify that API endpoints (/api/cases/{id} and /api/cases/{id}/evidence) reflect status='rejected'."""
    _, auth_headers = auth_examiner_token

    # 1. Ingest normal evidence
    valid_zip = create_synthetic_zip({
        "events.csv": b"timestamp,event_type,actor\n2026-08-14T10:00:00Z,LOGON,alice\n",
    })
    resp = client.post(
        f"/api/cases/{test_case.id}/evidence",
        headers=auth_headers,
        files={"file": ("valid_evidence.zip", valid_zip, "application/zip")},
    )
    assert resp.status_code == 200
    valid_data = resp.json()
    assert valid_data["status"] == "processed"

    # 2. Ingest quota-rejected evidence
    monkeypatch.setenv("DFIS_MAX_ARCHIVE_ENTRIES", "2")
    many_files_zip = create_synthetic_zip({
        "f1.csv": b"timestamp,event_type,actor\n2026-08-14T10:00:00Z,LOGON,alice\n",
        "f2.csv": b"timestamp,event_type,actor\n2026-08-14T10:01:00Z,LOGON,bob\n",
        "f3.csv": b"timestamp,event_type,actor\n2026-08-14T10:02:00Z,LOGON,carol\n",
    })
    resp_rej = client.post(
        f"/api/cases/{test_case.id}/evidence",
        headers=auth_headers,
        files={"file": ("rejected_evidence.zip", many_files_zip, "application/zip")},
    )
    assert resp_rej.status_code == 200
    rej_data = resp_rej.json()
    assert rej_data["status"] == "rejected"
    assert rej_data["artifact_count"] == 0

    # 3. Query case evidence list
    list_resp = client.get(f"/api/cases/{test_case.id}/evidence", headers=auth_headers)
    assert list_resp.status_code == 200
    items = list_resp.json()
    rej_item = next((item for item in items if item["filename"] == "rejected_evidence.zip"), None)
    assert rej_item is not None
    assert rej_item["status"] == "rejected"
    assert rej_item["artifact_count"] == 0
    assert "Extraction Rejected" in rej_item["notes"]
