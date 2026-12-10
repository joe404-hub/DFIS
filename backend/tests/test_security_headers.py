"""Milestone 2F.2.3 — HTTP Security Headers and Browser Hardening Test Suite.

Validates:
1. Standard Security Headers on all HTTP status codes:
   - 200 OK responses
   - 401 Unauthorized responses
   - 403 Forbidden responses
   - 404 Not Found responses
   - 413 Payload Too Large responses
2. Exact Header Values:
   - X-Content-Type-Options: nosniff
   - X-Frame-Options: DENY
   - Referrer-Policy: strict-origin-when-cross-origin
   - Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
3. Content Security Policy (CSP):
   - Restrictive default-src 'self'
   - script-src 'self' without 'unsafe-eval' or wildcards
   - object-src 'none'
   - base-uri 'self'
   - frame-ancestors 'none'
   - style-src compatible with React Emotion/MUI ('self' 'unsafe-inline' https://fonts.googleapis.com)
   - font-src compatible with Google Fonts ('self' https://fonts.gstatic.com data:)
   - connect-src allowing local Ollama LLM endpoint ('self' http://localhost:11434 http://127.0.0.1:11434)
   - Custom CSP configuration via DFIS_CSP_POLICY
4. Strict-Transport-Security (HSTS):
   - Emitted ONLY in production when request is secure HTTPS
   - NOT emitted in development mode
   - NOT emitted on plain HTTP in production
   - Trusted reverse proxy with X-Forwarded-Proto: https emits HSTS only from trusted proxy IPs
   - Untrusted proxy cannot spoof X-Forwarded-Proto to emit HSTS
5. File download endpoints preserve security headers and custom headers without duplicates
"""

from __future__ import annotations

import io
import os
import zipfile
import pytest
from fastapi.testclient import TestClient

from app.db import EVIDENCE_DIR
from app.main import (
    app,
    apply_security_headers,
    get_csp_policy,
    get_permissions_policy,
    get_trusted_proxies,
    is_secure_https_request,
)
from app.models import Case, Evidence, User
from app.services.auth import create_user, create_user_session


@pytest.fixture
def auth_tokens(db_session):
    """Create test users across roles and return auth tokens."""
    db = db_session
    # Admin
    admin = db.query(User).filter(User.username == "sec_admin").first()
    if not admin:
        admin = create_user(
            db=db,
            username="sec_admin",
            password="AdminPassword2026!",
            role="admin",
            email="sec_admin@dfis.local",
            full_name="Security Admin",
        )
    admin_token, _ = create_user_session(db=db, user=admin)

    # Viewer
    viewer = db.query(User).filter(User.username == "sec_viewer").first()
    if not viewer:
        viewer = create_user(
            db=db,
            username="sec_viewer",
            password="ViewerPassword2026!",
            role="viewer",
            email="sec_viewer@dfis.local",
            full_name="Security Viewer",
        )
    viewer_token, _ = create_user_session(db=db, user=viewer)

    return {
        "admin": (admin_token, {"Authorization": f"Bearer {admin_token}"}),
        "viewer": (viewer_token, {"Authorization": f"Bearer {viewer_token}"}),
    }


@pytest.fixture
def test_case(db_session):
    """Create an authorized test case."""
    db = db_session
    case = db.query(Case).filter(Case.case_number == "CASE-SEC-001").first()
    if not case:
        case = Case(
            case_number="CASE-SEC-001",
            title="Security Headers Verification Case",
            investigator="sec_admin",
            description="Testing HTTP security headers middleware and CSP policies",
        )
        db.add(case)
        db.commit()
        db.refresh(case)
    return case


def assert_baseline_security_headers(headers: dict):
    """Helper asserting presence and exact values of mandatory security headers."""
    # Convert header keys to lowercase for robust lookup
    h = {k.lower(): v for k, v in headers.items()}

    assert h.get("x-content-type-options") == "nosniff"
    assert h.get("x-frame-options") == "DENY"
    assert h.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert "camera=()" in h.get("permissions-policy", "")
    assert "microphone=()" in h.get("permissions-policy", "")
    assert "geolocation=()" in h.get("permissions-policy", "")

    # Content-Security-Policy checks
    csp = h.get("content-security-policy", "")
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "base-uri 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "'unsafe-eval'" not in csp
    assert "*" not in csp.split("script-src")[1].split(";")[0]


# ============================================================================
# 1. Standard Response Header Tests across HTTP Status Codes
# ============================================================================

def test_security_headers_on_200_ok(client, auth_tokens, test_case):
    """Verify security headers are present on standard 200 OK responses."""
    _, auth_headers = auth_tokens["admin"]
    resp = client.get(f"/api/cases/{test_case.id}", headers=auth_headers)
    assert resp.status_code == 200
    assert_baseline_security_headers(resp.headers)


def test_security_headers_on_401_unauthorized(client):
    """Verify security headers are present on 401 Unauthorized responses."""
    resp = client.get("/api/auth/me")
    assert resp.status_code == 401
    assert_baseline_security_headers(resp.headers)


def test_security_headers_on_403_forbidden(client, auth_tokens, test_case):
    """Verify security headers are present on 403 Forbidden RBAC responses."""
    _, viewer_headers = auth_tokens["viewer"]
    # Viewer cannot upload evidence (requires examiner or admin)
    resp = client.post(
        f"/api/cases/{test_case.id}/evidence",
        headers=viewer_headers,
        files={"file": ("test.zip", b"PK\x03\x04test", "application/zip")},
    )
    assert resp.status_code == 403
    assert_baseline_security_headers(resp.headers)


def test_security_headers_on_404_not_found(client, auth_tokens):
    """Verify security headers are present on 404 Not Found responses."""
    _, auth_headers = auth_tokens["admin"]
    resp = client.get("/api/cases/99999999", headers=auth_headers)
    assert resp.status_code == 404
    assert_baseline_security_headers(resp.headers)


def test_security_headers_on_413_payload_too_large(client, auth_tokens, test_case, monkeypatch):
    """Verify security headers are present on 413 Payload Too Large responses."""
    _, auth_headers = auth_tokens["admin"]
    monkeypatch.setenv("DFIS_MAX_UPLOAD_BYTES", "1048576")  # 1 MiB

    oversized = b"A" * (1048576 + 1024)
    resp = client.post(
        f"/api/cases/{test_case.id}/evidence",
        headers=auth_headers,
        files={"file": ("large.zip", oversized, "application/zip")},
    )
    assert resp.status_code == 413
    assert_baseline_security_headers(resp.headers)


# ============================================================================
# 2. Content Security Policy (CSP) Policy Tests
# ============================================================================

def test_csp_policy_directives_structure():
    """Verify CSP directives provide strict isolation without breaking React / Emotion / Fonts."""
    csp = get_csp_policy()

    # Core restrictive primitives
    assert "default-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "base-uri 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "form-action 'self'" in csp

    # Script restrictions
    assert "script-src 'self'" in csp
    assert "'unsafe-eval'" not in csp

    # Style restrictions (allows Emotion MUI and Google Fonts)
    assert "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com" in csp

    # Font sources (allows Google Webfonts and data: URIs)
    assert "font-src 'self' https://fonts.gstatic.com data:" in csp

    # Connect sources (allows local Ollama LLM endpoint)
    assert "connect-src 'self' http://localhost:11434 http://127.0.0.1:11434" in csp

    # Image sources (allows canvas, avatars, SVG data URIs, and blobs)
    assert "img-src 'self' data: blob:" in csp


def test_custom_csp_override_via_environment(monkeypatch, client, auth_tokens, test_case):
    """Verify DFIS_CSP_POLICY environment variable overrides default policy when configured."""
    custom = "default-src 'self'; script-src 'self' https://trusted.cdn.com; object-src 'none';"
    monkeypatch.setenv("DFIS_CSP_POLICY", custom)

    assert get_csp_policy() == custom

    _, auth_headers = auth_tokens["admin"]
    resp = client.get(f"/api/cases/{test_case.id}", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.headers.get("content-security-policy") == custom


# ============================================================================
# 3. Strict-Transport-Security (HSTS) Policy Tests
# ============================================================================

def test_hsts_not_emitted_in_development_over_http(client, auth_tokens, test_case, monkeypatch):
    """Verify HSTS is NOT emitted in development mode over plain HTTP."""
    monkeypatch.setenv("DFIS_ENV", "development")
    _, auth_headers = auth_tokens["admin"]

    resp = client.get(f"/api/cases/{test_case.id}", headers=auth_headers)
    assert resp.status_code == 200
    assert "strict-transport-security" not in resp.headers


def test_hsts_not_emitted_in_development_over_https(monkeypatch, auth_tokens, test_case):
    """Verify HSTS is NOT emitted in development mode even if request is HTTPS."""
    monkeypatch.setenv("DFIS_ENV", "development")
    _, auth_headers = auth_tokens["admin"]

    https_client = TestClient(app, base_url="https://dfis.local")
    resp = https_client.get(f"/api/cases/{test_case.id}", headers=auth_headers)
    assert resp.status_code == 200
    assert "strict-transport-security" not in resp.headers


def test_hsts_not_emitted_in_production_over_plain_http(monkeypatch, auth_tokens, test_case):
    """Verify HSTS is NOT emitted in production when connection is plain HTTP."""
    monkeypatch.setenv("DFIS_ENV", "production")
    _, auth_headers = auth_tokens["admin"]

    http_client = TestClient(app, base_url="http://dfis.local")
    resp = http_client.get(f"/api/cases/{test_case.id}", headers=auth_headers)
    assert resp.status_code == 200
    assert "strict-transport-security" not in resp.headers


def test_hsts_emitted_in_production_over_direct_https(monkeypatch, auth_tokens, test_case):
    """Verify HSTS IS emitted in production when connection is direct HTTPS."""
    monkeypatch.setenv("DFIS_ENV", "production")
    _, auth_headers = auth_tokens["admin"]

    https_client = TestClient(app, base_url="https://dfis.local")
    resp = https_client.get(f"/api/cases/{test_case.id}", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.headers.get("strict-transport-security") == "max-age=31536000; includeSubDomains"


def test_hsts_trusted_reverse_proxy_validation(monkeypatch, auth_tokens, test_case):
    """Verify HSTS is emitted behind trusted reverse proxy with X-Forwarded-Proto: https."""
    monkeypatch.setenv("DFIS_ENV", "production")
    monkeypatch.setenv("DFIS_TRUSTED_PROXIES", "127.0.0.1,10.0.0.1,testclient")
    _, auth_headers = auth_tokens["admin"]

    client = TestClient(app, base_url="http://testclient")
    # Client sends X-Forwarded-Proto: https from trusted proxy
    resp = client.get(
        f"/api/cases/{test_case.id}",
        headers={**auth_headers, "X-Forwarded-Proto": "https"},
    )
    assert resp.status_code == 200
    assert resp.headers.get("strict-transport-security") == "max-age=31536000; includeSubDomains"


def test_hsts_untrusted_reverse_proxy_rejected(monkeypatch, auth_tokens, test_case):
    """Verify untrusted proxy cannot spoof X-Forwarded-Proto: https to enable HSTS."""
    monkeypatch.setenv("DFIS_ENV", "production")
    # Trusted proxy list does not include the client
    monkeypatch.setenv("DFIS_TRUSTED_PROXIES", "10.0.0.1,10.0.0.2")
    _, auth_headers = auth_tokens["admin"]

    client = TestClient(app, base_url="http://testclient")
    resp = client.get(
        f"/api/cases/{test_case.id}",
        headers={**auth_headers, "X-Forwarded-Proto": "https"},
    )
    assert resp.status_code == 200
    assert "strict-transport-security" not in resp.headers


# ============================================================================
# 4. Evidence File Downloads & Preserved Custom Headers
# ============================================================================

def test_security_headers_on_auth_login(client):
    """Verify security headers are present on authentication endpoints (/api/auth/login)."""
    resp = client.post(
        "/api/auth/login",
        json={"username": "invalid_user", "password": "wrong_password"},
    )
    # Auth failed returns 401
    assert resp.status_code == 401
    assert_baseline_security_headers(resp.headers)


def test_no_duplicate_security_headers(client, auth_tokens, test_case):
    """Verify security headers are not duplicated or emitted multiple times."""
    _, auth_headers = auth_tokens["admin"]
    resp = client.get(f"/api/cases/{test_case.id}", headers=auth_headers)
    assert resp.status_code == 200

    # Inspect raw header list from httpx.Response
    raw_header_names = [k.decode("latin-1").lower() for k, _ in resp.headers.raw]
    for expected_header in [
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "permissions-policy",
        "content-security-policy",
    ]:
        occurrences = raw_header_names.count(expected_header)
        assert occurrences == 1, f"Header {expected_header} occurred {occurrences} times (expected 1)"


def test_file_download_preserves_security_headers_and_content_disposition(client, auth_tokens, test_case, db_session, tmp_path):
    """Verify evidence container downloads preserve security headers and custom headers."""
    _, auth_headers = auth_tokens["admin"]

    # Create dummy evidence zip on disk
    zip_path = EVIDENCE_DIR / "sec_test_download.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("artifact.txt", b"forensic data content")

    ev = Evidence(
        case_id=test_case.id,
        filename="sec_test_download.zip",
        stored_path=str(zip_path),
        sha256="abc1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
        source_type="container",
        size_bytes=zip_path.stat().st_size,
        status="processed",
    )
    db_session.add(ev)
    db_session.commit()
    db_session.refresh(ev)

    resp = client.get(f"/api/cases/{test_case.id}/evidence/{ev.id}/download", headers=auth_headers)
    assert resp.status_code == 200
    assert_baseline_security_headers(resp.headers)
    assert "X-Evidence-SHA256" in resp.headers
    assert "attachment" in resp.headers.get("content-disposition", "")
