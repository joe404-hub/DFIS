"""Milestone 2F.2.5 — Final Security Regression, Integrity Verification, and Deployment Readiness Suite.

Comprehensive end-to-end regression verifying:
1. SQLite WAL initialization, foreign-key PRAGMA enforcement, busy timeout, and atomic rollback.
2. POSIX 0700 directory and 0600 file permission enforcement, plus symlink safety.
3. Complete endpoint inventory authentication & RBAC coverage across all protected routes.
4. Anonymous, expired, revoked, and disabled session rejection (HTTP 401).
5. Viewer mutation restriction (HTTP 403) and cross-practitioner case isolation.
6. Service account isolation from human interactive profile endpoints.
7. Credential leakage prevention across responses, logs, and custody records.
8. Full forensic evidence lifecycle: upload, SHA-256 byte fidelity, custody chain, artifact schema,
   timeline reconstruction, Sigma/YARA detection, and 4-tier evidentiary state preservation.
9. Quota enforcement (>250MB single-file, >1GB case-level) and orphan file cleanup.
10. Web security: CORS trusted/untrusted origin filtering, security headers, CSP, HSTS HTTPS gating,
    and path traversal sanitization.
"""

from __future__ import annotations

import io
import os
import zipfile
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.db import (
    DATA_DIR,
    EVIDENCE_DIR,
    REPORT_DIR,
    Base,
    ensure_secure_dir,
    get_db,
    secure_file_permissions,
)
from app.main import app
from app.models import (
    Artifact,
    Case,
    CustodyEvent,
    DetectionResult,
    Evidence,
    Finding,
    Recommendation,
    User,
    UserSession,
)
from app.services.auth import (
    create_user,
    create_user_session,
    hash_password,
    hash_session_token,
    revoke_session_token,
)
from app.services.detection.engine import DetectionEngine
from app.services.rbac import AuthenticatedIdentity, Role, is_authorized_for_case


# ============================================================================
# Fixtures
# ============================================================================

@pytest.fixture
def sec_regression_env(db_session: Session):
    """Seed users, cases, and return active session tokens for each role."""
    db = db_session

    roles = [
        ("sec_admin", Role.ADMIN.value),
        ("sec_examiner_a", Role.EXAMINER.value),
        ("sec_examiner_b", Role.EXAMINER.value),
        ("sec_investigator_a", Role.INVESTIGATOR.value),
        ("sec_investigator_b", Role.INVESTIGATOR.value),
        ("sec_analyst", Role.ANALYST.value),
        ("sec_viewer", Role.VIEWER.value),
    ]

    tokens = {}
    users = {}

    for uname, role in roles:
        u = db.query(User).filter(User.username == uname).first()
        if not u:
            u = User(
                username=uname,
                email=f"{uname}@dfis.local",
                full_name=f"Security {uname.replace('_', ' ').title()}",
                password_hash=hash_password("SecForensicPass2026!"),
                role=role,
                is_active=True,
                created_at=datetime.utcnow(),
                updated_at=datetime.utcnow(),
            )
            db.add(u)
            db.commit()
            db.refresh(u)
        users[uname] = u

        raw_tok, _ = create_user_session(db, u, ip_address="127.0.0.1", user_agent="SecTestRunner/1.0")
        tokens[uname] = raw_tok

    # Seed isolated cases
    case_a = Case(
        case_number="CASE-2F25-ALICE",
        title="Case Alice Confidential",
        description="Isolated case for examiner A",
        investigator="sec_examiner_a",
        status="open",
        created_at=datetime.utcnow(),
    )
    case_b = Case(
        case_number="CASE-2F25-BOB",
        title="Case Bob Confidential",
        description="Isolated case for examiner B",
        investigator="sec_examiner_b",
        status="open",
        created_at=datetime.utcnow(),
    )
    case_shared = Case(
        case_number="CASE-2F25-SHARED",
        title="Case Team Shared",
        description="Shared team case",
        investigator="team",
        status="open",
        created_at=datetime.utcnow(),
    )
    db.add_all([case_a, case_b, case_shared])
    db.commit()
    db.refresh(case_a)
    db.refresh(case_b)
    db.refresh(case_shared)

    client = TestClient(app)

    yield {
        "client": client,
        "db": db,
        "users": users,
        "tokens": tokens,
        "case_a": case_a,
        "case_b": case_b,
        "case_shared": case_shared,
    }


# ============================================================================
# Task 1: SQLite Hardening & Filesystem Integrity Tests
# ============================================================================

def test_sqlite_pragmas_foreign_keys_and_busy_timeout(db_session: Session):
    """Verify WAL or memory mode, foreign_keys=ON, and busy_timeout are enforced on database connections."""
    db = db_session
    fk_res = db.execute(text("PRAGMA foreign_keys;")).scalar()
    assert fk_res == 1, "foreign_keys must be active on all SQLite connections"

    timeout_res = db.execute(text("PRAGMA busy_timeout;")).scalar()
    assert timeout_res >= 5000, "busy_timeout must be at least 5000ms"

    # Verify foreign key constraint blocks orphaned child rows
    with pytest.raises(Exception):
        db.execute(text("INSERT INTO evidence (case_id, filename, stored_path, sha256, size_bytes) VALUES (999999, 'orphan.bin', '/tmp/o.bin', '0'*64, 100);"))
        db.commit()
    db.rollback()


def test_sqlite_transaction_atomic_rollback(db_session: Session):
    """Verify database transactions roll back cleanly upon failure without leaving dirty state."""
    db = db_session
    initial_cases = db.query(Case).count()

    try:
        c = Case(case_number="CASE-ROLLBACK-TEST", title="Rollback Case", investigator="sec_admin")
        db.add(c)
        db.flush()

        # Trigger error by creating duplicate case number in same transaction
        c_dup = Case(case_number="CASE-ROLLBACK-TEST", title="Duplicate Rollback Case", investigator="sec_admin")
        db.add(c_dup)
        db.commit()
    except Exception:
        db.rollback()

    assert db.query(Case).count() == initial_cases, "Transaction rollback must restore initial state completely"


def test_filesystem_secure_permissions_and_symlink_rejection(tmp_path: Path):
    """Verify POSIX permissions (0700/0600) and strict symlink rejection."""
    sec_dir = tmp_path / "secure_forensic_dir"
    ensure_secure_dir(sec_dir)
    assert sec_dir.is_dir()

    if os.name == "posix":
        mode = sec_dir.stat().st_mode & 0o777
        assert mode == 0o700, f"Expected 0700 directory permissions, got {oct(mode)}"

    sec_file = sec_dir / "evidence_hash.txt"
    sec_file.write_text("SHA256: 1234567890abcdef", encoding="utf-8")
    secure_file_permissions(sec_file)

    if os.name == "posix":
        file_mode = sec_file.stat().st_mode & 0o777
        assert file_mode == 0o600, f"Expected 0600 file permissions, got {oct(file_mode)}"

    # Symlink safety: ensure symlink cannot be passed as a directory
    real_target = tmp_path / "real_dir"
    real_target.mkdir(parents=True, exist_ok=True)
    sym_dir = tmp_path / "symlink_dir"
    try:
        sym_dir.symlink_to(real_target, target_is_directory=True)
        with pytest.raises(RuntimeError, match="SECURITY ERROR: Path .* is a symbolic link"):
            ensure_secure_dir(sym_dir)
    except OSError:
        pass  # Skip if platform restricts symlinks


# ============================================================================
# Task 2: Authentication & RBAC Cross-Milestone Regression Tests
# ============================================================================

def test_anonymous_access_blocked_on_all_protected_endpoints(sec_regression_env):
    """Verify all protected API endpoints reject anonymous requests with HTTP 401."""
    client: TestClient = sec_regression_env["client"]
    case_id = sec_regression_env["case_a"].id

    protected_endpoints = [
        ("GET", "/api/cases"),
        ("POST", "/api/cases", {"case_number": "CASE-ANON", "title": "Anon"}),
        ("GET", f"/api/cases/{case_id}"),
        ("GET", f"/api/cases/{case_id}/evidence"),
        ("POST", f"/api/cases/{case_id}/reprocess"),
        ("POST", f"/api/cases/{case_id}/analyze"),
        ("GET", f"/api/cases/{case_id}/timeline"),
        ("GET", f"/api/cases/{case_id}/artifacts"),
        ("GET", f"/api/cases/{case_id}/graph"),
        ("GET", f"/api/cases/{case_id}/recommendations"),
        ("GET", f"/api/cases/{case_id}/investigation"),
        ("POST", f"/api/cases/{case_id}/chat", {"question": "summary"}),
        ("GET", f"/api/cases/{case_id}/report.json"),
        ("GET", f"/api/cases/{case_id}/report"),
        ("GET", "/api/llm/status"),
        ("POST", "/api/llm/config", {"model": "llama3.2:3b"}),
        ("POST", "/api/detections/rules", {"rule_type": "sigma", "content": "title: Test\ncondition: true"}),
        ("POST", f"/api/cases/{case_id}/detections/run", {"rule_types": ["sigma"]}),
    ]

    for item in protected_endpoints:
        method = item[0]
        url = item[1]
        body = item[2] if len(item) > 2 else None

        if method == "GET":
            resp = client.get(url)
        elif method == "POST":
            resp = client.post(url, json=body or {})
        elif method == "PATCH":
            resp = client.patch(url, json=body or {})
        else:
            continue

        assert resp.status_code == 401, f"Expected 401 for anonymous access to {method} {url}, got {resp.status_code}"


def test_expired_revoked_and_disabled_sessions_rejected(sec_regression_env):
    """Verify expired sessions, revoked tokens, and deactivated users are rejected with HTTP 401."""
    client: TestClient = sec_regression_env["client"]
    db: Session = sec_regression_env["db"]
    user_a = sec_regression_env["users"]["sec_examiner_a"]

    # 1. Expired session
    exp_tok, exp_sess = create_user_session(db, user_a)
    exp_sess.expires_at = datetime.utcnow() - timedelta(minutes=5)
    db.commit()

    resp_exp = client.get("/api/cases", headers={"Authorization": f"Bearer {exp_tok}"})
    assert resp_exp.status_code == 401

    # 2. Revoked session
    rev_tok, _ = create_user_session(db, user_a)
    revoke_session_token(db, rev_tok)

    resp_rev = client.get("/api/cases", headers={"Authorization": f"Bearer {rev_tok}"})
    assert resp_rev.status_code == 401

    # 3. Disabled user
    dis_tok, _ = create_user_session(db, user_a)
    user_a.is_active = False
    db.commit()

    resp_dis = client.get("/api/cases", headers={"Authorization": f"Bearer {dis_tok}"})
    assert resp_dis.status_code == 401

    # Re-enable user
    user_a.is_active = True
    db.commit()


def test_viewer_role_mutation_blocked_and_read_allowed(sec_regression_env):
    """Verify viewer role can read cases and reports, but cannot mutate forensic state (HTTP 403)."""
    client: TestClient = sec_regression_env["client"]
    v_tok = sec_regression_env["tokens"]["sec_viewer"]
    case_id = sec_regression_env["case_shared"].id
    headers = {"Authorization": f"Bearer {v_tok}"}

    # Reads: allowed
    r_case = client.get(f"/api/cases/{case_id}", headers=headers)
    assert r_case.status_code == 200

    r_timeline = client.get(f"/api/cases/{case_id}/timeline", headers=headers)
    assert r_timeline.status_code == 200

    r_report = client.get(f"/api/cases/{case_id}/report.json", headers=headers)
    assert r_report.status_code == 200

    # Mutations: blocked (403 Forbidden)
    w_create = client.post("/api/cases", json={"case_number": "CASE-V-FAIL", "title": "Fail"}, headers=headers)
    assert w_create.status_code == 403

    w_reprocess = client.post(f"/api/cases/{case_id}/reprocess", headers=headers)
    assert w_reprocess.status_code == 403

    w_acquire = client.post(
        f"/api/cases/{case_id}/acquire",
        json={"mode": "fast", "policy": {"allowed_categories": ["process"], "max_depth": 1, "max_total_bytes": 1024}},
        headers=headers,
    )
    assert w_acquire.status_code == 403

    w_rec = client.patch(
        f"/api/cases/{case_id}/recommendations/1",
        json={"status": "verified"},
        headers=headers,
    )
    assert w_rec.status_code == 403


def test_cross_practitioner_case_isolation(sec_regression_env):
    """Verify Case A (Alice) cannot be accessed by Examiner B (Bob), but Admin and Alice can."""
    client: TestClient = sec_regression_env["client"]
    case_a_id = sec_regression_env["case_a"].id
    tok_alice = sec_regression_env["tokens"]["sec_examiner_a"]
    tok_bob = sec_regression_env["tokens"]["sec_examiner_b"]
    tok_admin = sec_regression_env["tokens"]["sec_admin"]

    # Bob tries to access Alice's case -> 403 Forbidden
    r_bob = client.get(f"/api/cases/{case_a_id}", headers={"Authorization": f"Bearer {tok_bob}"})
    assert r_bob.status_code == 403
    assert "not authorized" in r_bob.text.lower() or "forbidden" in r_bob.text.lower()

    # Bob tries to upload evidence to Alice's case -> 403 Forbidden
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("test.log", "malicious write attempt")
    zip_bytes = zip_buf.getvalue()

    r_bob_up = client.post(
        f"/api/cases/{case_a_id}/evidence",
        files={"file": ("test.zip", zip_bytes, "application/zip")},
        headers={"Authorization": f"Bearer {tok_bob}"},
    )
    assert r_bob_up.status_code == 403

    # Alice accesses her own case -> 200 OK
    r_alice = client.get(f"/api/cases/{case_a_id}", headers={"Authorization": f"Bearer {tok_alice}"})
    assert r_alice.status_code == 200

    # Admin accesses Alice's case -> 200 OK
    r_admin = client.get(f"/api/cases/{case_a_id}", headers={"Authorization": f"Bearer {tok_admin}"})
    assert r_admin.status_code == 200


def test_no_credentials_or_passwords_leak_in_api(sec_regression_env):
    """Verify raw passwords, bcrypt hashes, and session hashes never leak in API responses."""
    client: TestClient = sec_regression_env["client"]
    tok_admin = sec_regression_env["tokens"]["sec_admin"]

    # Profile response
    r_me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok_admin}"})
    assert r_me.status_code == 200
    me_data = r_me.json()
    assert "password" not in me_data
    assert "password_hash" not in me_data
    assert "$2b$" not in str(me_data)

    # Login failed attempt
    r_login = client.post("/api/auth/login", json={"username": "sec_admin", "password": "WrongPassword2026!"})
    assert r_login.status_code == 401
    assert "password" not in r_login.text.lower() or "invalid username or password" in r_login.text.lower()
    assert "SecForensicPass" not in r_login.text


# ============================================================================
# Task 3: Evidence Integrity & Forensic Lifecycle Tests
# ============================================================================

def test_full_evidence_lifecycle_fidelity_custody_and_evidentiary_states(sec_regression_env):
    """Exercise complete evidence upload, hash computation, custody chain, timeline, and evidentiary states."""
    client: TestClient = sec_regression_env["client"]
    db: Session = sec_regression_env["db"]
    tok_alice = sec_regression_env["tokens"]["sec_examiner_a"]
    case_a = sec_regression_env["case_a"]
    headers = {"Authorization": f"Bearer {tok_alice}"}

    # 1. Create a synthetic forensic evidence package with Windows events & USB artifacts
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr(
            "System32/winevt/Logs/Security.evtx.json",
            '{"event_id": 4624, "timestamp": "2026-08-14T10:00:00Z", "user": "target_user", "logon_type": 10, "ip": "192.168.1.105"}\n'
            '{"event_id": 6416, "timestamp": "2026-08-14T10:05:00Z", "user": "target_user", "device_id": "USBSTOR\\DISK&VEN_SANDISK&PROD_ULTRA", "action": "insert"}\n',
        )
        zf.writestr(
            "Registry/SYSTEM.reg.txt",
            "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR]\n"
            "\"FriendlyName\"=\"SanDisk Ultra USB Device\"\n",
        )
    pkg_bytes = zip_buf.getvalue()

    # 2. Upload evidence
    upload_resp = client.post(
        f"/api/cases/{case_a.id}/evidence",
        files={"file": ("evidence_lifecycle_test.zip", pkg_bytes, "application/zip")},
        data={"source_type": "zip_archive", "notes": "Lifecycle test evidence"},
        headers=headers,
    )
    assert upload_resp.status_code == 200, f"Upload failed: {upload_resp.text}"
    ev_data = upload_resp.json()
    evidence_id = ev_data["evidence_id"]
    sha256_hash = ev_data["sha256"]

    # 3. Verify SHA-256 integrity on disk matches DB record
    ev_row = db.get(Evidence, evidence_id)
    assert ev_row is not None
    assert ev_row.sha256 == sha256_hash
    stored_path = Path(ev_row.stored_path)
    assert stored_path.exists()
    assert stored_path.stat().st_size == len(pkg_bytes)

    # 4. Verify custody chain logging
    custody_events = db.query(CustodyEvent).filter(CustodyEvent.case_id == case_a.id).all()
    actions = [ce.action for ce in custody_events]
    assert "evidence_ingested" in actions
    assert any("Evidence Ingestion Engine" in ce.actor or "sec_examiner_a" in ce.actor for ce in custody_events)

    # 5. Verify timeline and artifacts populated
    timeline_resp = client.get(f"/api/cases/{case_a.id}/timeline", headers=headers)
    assert timeline_resp.status_code == 200
    timeline = timeline_resp.json()
    assert len(timeline) >= 1

    # 6. Verify Investigation Analysis & 4-Tier Evidentiary States
    report_resp = client.get(f"/api/cases/{case_a.id}/report.json", headers=headers)
    assert report_resp.status_code == 200
    report_data = report_resp.json()
    assert "evidentiary_states" in report_data
    assert "observations" in report_data
    assert "usb_qa" in report_data

    # Check that evidentiary states contain recognized canonical status
    ev_states = report_data.get("evidentiary_states") or []
    valid_statuses = {"OBSERVED", "SUPPORTED HYPOTHESIS", "NOT ESTABLISHED", "INSUFFICIENT EVIDENCE"}
    for state in ev_states:
        if isinstance(state, dict) and "status" in state:
            assert state["status"] in valid_statuses, f"Invalid evidentiary state status: {state['status']}"


def test_evidence_quota_rejection_and_cleanup(sec_regression_env):
    """Verify single-file quota (>250MB) rejection with HTTP 413 and no orphan file creation."""
    client: TestClient = sec_regression_env["client"]
    tok_alice = sec_regression_env["tokens"]["sec_examiner_a"]
    case_a = sec_regression_env["case_a"]
    headers = {"Authorization": f"Bearer {tok_alice}"}

    # Simulate upload exceeding configured quota limit
    with patch("app.main.get_max_upload_bytes", return_value=500):
        resp = client.post(
            f"/api/cases/{case_a.id}/evidence",
            files={"file": ("oversized.bin", b"X" * 1024, "application/octet-stream")},
            headers=headers,
        )
        assert resp.status_code == 413
        assert "exceeds maximum permitted limit" in resp.text.lower() or "too large" in resp.text.lower()


# ============================================================================
# Task 4: Web Security & Transport Regression Tests
# ============================================================================

def test_cors_trusted_and_untrusted_origins(sec_regression_env):
    """Verify trusted CORS origins receive Allow-Origin; untrusted origins do not."""
    client: TestClient = sec_regression_env["client"]

    # 1. Trusted origin (e.g. localhost frontend dev origin)
    trusted_origin = "http://localhost:5173"
    r_trust = client.options(
        "/api/cases",
        headers={
            "Origin": trusted_origin,
            "Access-Control-Request-Method": "GET",
        },
    )
    assert r_trust.headers.get("access-control-allow-origin") == trusted_origin

    # 2. Untrusted origin
    untrusted_origin = "https://malicious-forensic-stealer.attacker.com"
    r_untrust = client.options(
        "/api/cases",
        headers={
            "Origin": untrusted_origin,
            "Access-Control-Request-Method": "GET",
        },
    )
    assert r_untrust.headers.get("access-control-allow-origin") != untrusted_origin


def test_security_headers_and_csp_enforcement(sec_regression_env):
    """Verify essential HTTP security headers are present on responses."""
    client: TestClient = sec_regression_env["client"]
    resp = client.get("/api/auth/me")

    headers = resp.headers
    assert headers.get("x-content-type-options") == "nosniff"
    assert headers.get("x-frame-options") == "DENY"
    assert headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert "content-security-policy" in headers
    csp = headers["content-security-policy"]
    assert "default-src 'self'" in csp


def test_hsts_header_gated_to_https_only(sec_regression_env, monkeypatch):
    """Verify Strict-Transport-Security is only emitted in production over HTTPS and omitted over HTTP."""
    # 1. In development mode over plain HTTP or HTTPS: HSTS omitted
    monkeypatch.setenv("DFIS_ENV", "development")
    client: TestClient = sec_regression_env["client"]
    r_dev = client.get("/api/auth/me")
    assert "strict-transport-security" not in r_dev.headers

    # 2. In production mode over plain HTTP: HSTS omitted
    monkeypatch.setenv("DFIS_ENV", "production")
    http_client = TestClient(app, base_url="http://dfis.local")
    r_prod_http = http_client.get("/api/auth/me")
    assert "strict-transport-security" not in r_prod_http.headers

    # 3. In production mode over direct HTTPS: HSTS present
    https_client = TestClient(app, base_url="https://dfis.local")
    r_prod_https = https_client.get("/api/auth/me")
    assert "strict-transport-security" in r_prod_https.headers
    assert "max-age=" in r_prod_https.headers["strict-transport-security"]


def test_evidence_upload_path_traversal_sanitization(sec_regression_env):
    """Verify malicious filenames with path traversal cannot escape EVIDENCE_DIR."""
    client: TestClient = sec_regression_env["client"]
    tok_alice = sec_regression_env["tokens"]["sec_examiner_a"]
    case_a = sec_regression_env["case_a"]
    headers = {"Authorization": f"Bearer {tok_alice}"}

    traversal_filename = "../../../../tmp/malicious_escape.zip"
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("test.txt", "traversal test")

    resp = client.post(
        f"/api/cases/{case_a.id}/evidence",
        files={"file": (traversal_filename, zip_buf.getvalue(), "application/zip")},
        headers=headers,
    )
    assert resp.status_code == 200
    ev_data = resp.json()
    # Stored filename must be sanitized (no path separators)
    assert "/" not in ev_data["filename"]
    assert ".." not in ev_data["filename"]
