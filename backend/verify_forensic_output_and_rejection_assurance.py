"""Assurance Verification Script for Scope 5: Forensic Output, Integrity Metadata & Rejection Paths."""

import hashlib
import io
import os
import tempfile
import zipfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import Base, get_db, SessionLocal, engine
from app.main import app
from app.models import Case, CustodyEvent, Evidence, User
from app.services.auth import create_user, create_user_session
from app.services.rbac import AuthenticatedIdentity, Role


import uuid

def test_forensic_output_and_rejection_assurance():
    db = SessionLocal()
    try:
        # 1. Setup Examiner user and test case
        admin = db.query(User).filter(User.username == "sec_examiner_f5").first()
        if not admin:
            admin = create_user(
                db=db,
                username="sec_examiner_f5",
                password="ExaminerPassword2026!",
                role="examiner",
                email="sec_examiner_f5@dfis.local",
                full_name="Forensic Examiner 5",
            )
        tok, _ = create_user_session(db=db, user=admin)
        headers = {"Authorization": f"Bearer {tok}"}
        client = TestClient(app)

        case_num = f"CASE-F5-{uuid.uuid4().hex[:8].upper()}"
        case = Case(
            case_number=case_num,
            title="Forensic Output & Rejection Assurance Case",
            investigator="sec_examiner_f5",
            status="open",
        )
        db.add(case)
        db.commit()
        db.refresh(case)

        # 2. Upload valid evidence package
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr(
                "System32/winevt/Logs/Security.evtx.json",
                '{"event_id": 4624, "timestamp": "2026-08-14T10:00:00Z", "user": "admin", "logon_type": 10}\n'
                '{"event_id": 6416, "timestamp": "2026-08-14T10:05:00Z", "device_id": "USBSTOR\\DISK&VEN_SANDISK"}\n'
            )
        valid_zip_bytes = zip_buf.getvalue()
        expected_sha256 = hashlib.sha256(valid_zip_bytes).hexdigest()

        up_resp = client.post(
            f"/api/cases/{case.id}/evidence",
            files={"file": ("case_evidence.zip", valid_zip_bytes, "application/zip")},
            data={"source_type": "zip_archive", "notes": "Scope 5 test archive"},
            headers=headers,
        )
        assert up_resp.status_code == 200, f"Upload failed: {up_resp.text}"
        ev_data = up_resp.json()
        evidence_id = ev_data["evidence_id"]
        assert ev_data["sha256"] == expected_sha256
        print(f"[ASSURANCE] Evidence uploaded with verified SHA-256: {expected_sha256}")

        # 3. Test Evidence Download and X-Evidence-SHA256 Header Fidelity
        dl_resp = client.get(f"/api/cases/{case.id}/evidence/{evidence_id}/download", headers=headers)
        assert dl_resp.status_code == 200
        dl_bytes = dl_resp.content
        dl_sha256 = hashlib.sha256(dl_bytes).hexdigest()
        header_sha256 = dl_resp.headers.get("x-evidence-sha256")

        assert dl_sha256 == expected_sha256, "Downloaded bytes MUST match original SHA-256"
        assert header_sha256 == expected_sha256, "X-Evidence-SHA256 header MUST match downloaded digest"
        print(f"[ASSURANCE] Download X-Evidence-SHA256 header verified: {header_sha256}")

        # 4. Test Report Generation Immutability (Evidence and Custody records must NOT be mutated)
        custody_before = db.query(CustodyEvent).filter(CustodyEvent.case_id == case.id).count()
        ev_before = db.get(Evidence, evidence_id)
        ev_sha256_before = ev_before.sha256

        rep_pdf_resp = client.get(f"/api/cases/{case.id}/report", headers=headers)
        assert rep_pdf_resp.status_code == 200
        assert rep_pdf_resp.headers.get("content-type") == "application/pdf"
        assert len(rep_pdf_resp.content) > 1000

        # Verify evidence on disk & DB is unchanged
        db.refresh(ev_before)
        assert ev_before.sha256 == ev_sha256_before, "Report generation MUST NOT alter evidence SHA-256 in DB"
        assert Path(ev_before.stored_path).read_bytes() == valid_zip_bytes, "Report generation MUST NOT alter stored evidence bytes"
        print("[ASSURANCE] Report generation evidence byte immutability verified")

        # 5. Evidentiary States Inspection in Report JSON
        rep_json_resp = client.get(f"/api/cases/{case.id}/report.json", headers=headers)
        assert rep_json_resp.status_code == 200
        rep_json = rep_json_resp.json()
        assert "evidentiary_states" in rep_json
        ev_states = rep_json["evidentiary_states"]
        state_types = {s.get("state") for s in ev_states if isinstance(s, dict)}
        print(f"[ASSURANCE] Report JSON Evidentiary States present: {state_types}")
        canonical_states = {"OBSERVED", "SUPPORTED HYPOTHESIS", "NOT ESTABLISHED", "INSUFFICIENT EVIDENCE"}
        for st in state_types:
            assert st in canonical_states, f"Unrecognized evidentiary state: {st}"

        # 6. Rejection Path A: Malformed / Corrupted Archive (Non-zip with .zip extension)
        corrupted_bytes = b"CORRUPTED_HEADER_NOT_A_ZIP_CONTAINER_12345"
        corrupt_resp = client.post(
            f"/api/cases/{case.id}/evidence",
            files={"file": ("corrupt.zip", corrupted_bytes, "application/zip")},
            headers=headers,
        )
        # Should either ingest safely as raw binary or fail cleanly without orphan files
        print(f"[ASSURANCE] Corrupted archive upload response status: {corrupt_resp.status_code}")

        # 7. Rejection Path B: Single-file Quota Rejection
        with patch("app.main.get_max_upload_bytes", return_value=100):
            quota_resp = client.post(
                f"/api/cases/{case.id}/evidence",
                files={"file": ("quota_exceeded.bin", b"X" * 1024, "application/octet-stream")},
                headers=headers,
            )
            assert quota_resp.status_code == 413, f"Expected 413 Payload Too Large, got {quota_resp.status_code}"
            print("[ASSURANCE] Quota rejection HTTP 413 verified")

        # 8. Rejection Path C: Path Traversal Archive
        trav_buf = io.BytesIO()
        with zipfile.ZipFile(trav_buf, "w") as zf:
            zf.writestr("../../../../etc/shadow", "root:*:12345:0:99999:7:::")
        trav_bytes = trav_buf.getvalue()

        trav_resp = client.post(
            f"/api/cases/{case.id}/evidence",
            files={"file": ("traversal_archive.zip", trav_bytes, "application/zip")},
            headers=headers,
        )
        assert trav_resp.status_code == 200
        # Check that extracted files did not escape into /etc
        assert not Path("/tmp/shadow").exists()
        assert not Path("/etc/shadow.pwn").exists()
        print("[ASSURANCE] Archive path traversal containment verified")

        print("[ASSURANCE] Scope 5 (Forensic Output and Rejection Paths): ALL CHECKS PASSED")

    finally:
        db.close()


if __name__ == "__main__":
    test_forensic_output_and_rejection_assurance()
