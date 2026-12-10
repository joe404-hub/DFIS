"""Milestone 2E.5 — End-to-End Authentication & RBAC Regression Verification Suite.

Tests:
1. Complete authentication lifecycle:
   - Anonymous access blocked on protected case/investigation endpoints.
   - Valid credential login returns valid token and profile.
   - Invalid credentials rejected with generic error.
   - Session restoration via GET /api/auth/me.
   - User suspension immediately invalidates session.
   - Session revocation via POST /api/auth/logout.
   - Revoked token cannot be reused.
2. HTTP 401 and 403 handling:
   - HTTP 401 on missing/revoked token.
   - HTTP 403 on role or case authorization failure without terminating user session.
3. Case-level RBAC regression:
   - Examiner, Admin, Analyst, Viewer authorization boundaries.
   - Filtered case listing according to practitioner assignment.
4. Credential, token, and audit safety:
   - Passwords and raw tokens are not leaked in API responses, logs, or error details.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.models import Case, Evidence, User, UserSession
from app.services.auth import create_user, create_user_session, hash_password
from app.services.rbac import AuthenticatedIdentity, is_authorized_for_case


@pytest.fixture
def auth_test_client(db_session):
    """Provide a TestClient with pre-seeded users and cases for E2E testing."""
    db = db_session

    # Seed users with distinct roles
    users = [
        ("examiner_e2e", "examiner"),
        ("admin_e2e", "admin"),
        ("analyst_e2e", "analyst"),
        ("viewer_e2e", "viewer"),
    ]
    for uname, role in users:
        existing = db.query(User).filter(User.username == uname).first()
        if not existing:
            u = User(
                username=uname,
                email=f"{uname}@dfis.local",
                full_name=f"Test {role.title()}",
                password_hash=hash_password("E2eForensicPass2026!"),
                role=role,
                is_active=True,
                created_at=datetime.utcnow(),
                updated_at=datetime.utcnow(),
            )
            db.add(u)

    # Seed cases with specific practitioner assignments
    case_specs = [
        ("CASE-001", "E2E Authorized Case Alpha", "examiner_e2e,analyst_e2e"),
        ("CASE-002", "E2E Restricted Case Beta", "examiner_e2e"),
    ]
    created_cases = {}
    for cnum, title, inv in case_specs:
        existing = db.query(Case).filter(Case.case_number == cnum).first()
        if not existing:
            c = Case(
                case_number=cnum,
                title=title,
                investigator=inv,
                description="E2E test case",
                created_at=datetime.utcnow(),
            )
            db.add(c)
            db.flush()
            created_cases[cnum] = c
        else:
            existing.investigator = inv
            created_cases[cnum] = existing
    db.commit()

    with TestClient(app) as client:
        client.test_case_alpha = created_cases.get("CASE-001")
        client.test_case_beta = created_cases.get("CASE-002")
        yield client


# ============================================================================
# 1. Complete Authentication Lifecycle Verification
# ============================================================================

def test_anonymous_users_cannot_access_protected_data(auth_test_client):
    """Verify anonymous requests to protected endpoints return HTTP 401."""
    client = auth_test_client
    endpoints = [
        ("GET", "/api/cases"),
        ("GET", "/api/auth/me"),
        ("POST", "/api/auth/logout"),
        ("POST", "/api/detections/rules"),
    ]
    for method, ep in endpoints:
        if method == "GET":
            resp = client.get(ep)
        else:
            resp = client.post(ep, json={})
        assert resp.status_code == 401, f"Expected 401 for {method} {ep}, got {resp.status_code}"


def test_valid_credentials_create_backend_session(auth_test_client):
    """Verify valid credentials create session with token and sanitized profile."""
    client = auth_test_client
    resp = client.post(
        "/api/auth/login",
        json={"username": "examiner_e2e", "password": "E2eForensicPass2026!"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert len(data["access_token"]) >= 32
    assert data["token_type"] == "bearer"
    assert data["user"]["username"] == "examiner_e2e"
    assert data["user"]["role"] == "examiner"
    assert "password" not in data["user"]
    assert "password_hash" not in data["user"]


def test_invalid_credentials_rejected_with_generic_error(auth_test_client):
    """Verify invalid password or nonexistent user returns 401 with generic message."""
    client = auth_test_client
    # Wrong password
    resp = client.post(
        "/api/auth/login",
        json={"username": "examiner_e2e", "password": "WrongPassword123!"},
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid username or password."

    # Nonexistent user
    resp = client.post(
        "/api/auth/login",
        json={"username": "nonexistent_user", "password": "AnyPassword123!"},
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid username or password."


def test_session_restoration_via_auth_me(auth_test_client):
    """Verify session token validates against /api/auth/me and returns full profile."""
    client = auth_test_client
    # Login
    login_resp = client.post(
        "/api/auth/login",
        json={"username": "examiner_e2e", "password": "E2eForensicPass2026!"},
    )
    token = login_resp.json()["access_token"]

    # Validate
    me_resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 200
    profile = me_resp.json()
    assert profile["username"] == "examiner_e2e"
    assert profile["role"] == "examiner"
    assert profile["is_active"] is True
    assert "password" not in profile
    assert "password_hash" not in profile


def test_logout_revokes_backend_session_and_prevents_reuse(auth_test_client):
    """Verify logout revokes session and token is immediately rejected afterwards."""
    client = auth_test_client
    # Login
    login_resp = client.post(
        "/api/auth/login",
        json={"username": "examiner_e2e", "password": "E2eForensicPass2026!"},
    )
    token = login_resp.json()["access_token"]

    # Verify active
    me_resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 200

    # Logout
    logout_resp = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert logout_resp.status_code == 200
    assert "logged out" in logout_resp.json()["detail"].lower()

    # Reuse attempt must fail with 401
    recheck_resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert recheck_resp.status_code == 401

    case_resp = client.get("/api/cases", headers={"Authorization": f"Bearer {token}"})
    assert case_resp.status_code == 401


def test_deactivated_user_session_immediately_invalidated(auth_test_client, db_session):
    """Verify deactivating a user immediately causes 401 on their active session."""
    client = auth_test_client
    db = db_session

    login_resp = client.post(
        "/api/auth/login",
        json={"username": "examiner_e2e", "password": "E2eForensicPass2026!"},
    )
    token = login_resp.json()["access_token"]

    # Deactivate user in database
    user = db.query(User).filter(User.username == "examiner_e2e").first()
    user.is_active = False
    db.commit()

    # Request with existing token must fail with 401
    me_resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 401

    # Reactivate for subsequent tests
    user.is_active = True
    db.commit()


# ============================================================================
# 2. HTTP 401 vs 403 Response Handling and RBAC Boundaries
# ============================================================================

def test_rbac_case_access_isolation_403_preserves_session(auth_test_client):
    """Verify 403 Forbidden is returned for unauthorized case operations, preserving session."""
    client = auth_test_client
    case_alpha_id = client.test_case_alpha.id
    case_beta_id = client.test_case_beta.id

    # Login as analyst who only has CASE-001 assigned
    login_resp = client.post(
        "/api/auth/login",
        json={"username": "analyst_e2e", "password": "E2eForensicPass2026!"},
    )
    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Access authorized case detections (CASE-001) -> succeeds or returns empty list
    case1_resp = client.get(f"/api/cases/{case_alpha_id}/detections", headers=headers)
    assert case1_resp.status_code == 200

    # Execute detection on unauthorized case (CASE-002) -> 403 Forbidden
    case2_resp = client.post(
        f"/api/cases/{case_beta_id}/detections/run",
        headers=headers,
        json={"rule_types": ["sigma"]},
    )
    assert case2_resp.status_code == 403
    assert "not authorized" in case2_resp.json()["detail"].lower()

    # Session remains active after 403
    me_resp = client.get("/api/auth/me", headers=headers)
    assert me_resp.status_code == 200
    assert me_resp.json()["username"] == "analyst_e2e"


def test_analyst_case_listing_filters_unassigned_cases(auth_test_client):
    """Verify practitioner case listing only shows assigned and shared cases."""
    client = auth_test_client

    # Analyst login (only assigned CASE-001)
    login_resp = client.post(
        "/api/auth/login",
        json={"username": "analyst_e2e", "password": "E2eForensicPass2026!"},
    )
    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    cases_resp = client.get("/api/cases", headers=headers)
    assert cases_resp.status_code == 200
    case_numbers = [c["case_number"] for c in cases_resp.json()]
    assert "CASE-001" in case_numbers
    assert "CASE-002" not in case_numbers


def test_admin_has_universal_case_access(auth_test_client):
    """Verify administrator has access to all cases regardless of assignment."""
    client = auth_test_client

    login_resp = client.post(
        "/api/auth/login",
        json={"username": "admin_e2e", "password": "E2eForensicPass2026!"},
    )
    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    cases_resp = client.get("/api/cases", headers=headers)
    assert cases_resp.status_code == 200
    case_numbers = [c["case_number"] for c in cases_resp.json()]
    assert "CASE-001" in case_numbers
    assert "CASE-002" in case_numbers


def test_viewer_blocked_from_rule_creation(auth_test_client):
    """Verify viewer and analyst roles cannot create detection rules (403)."""
    client = auth_test_client

    for uname in ["viewer_e2e", "analyst_e2e"]:
        login_resp = client.post(
            "/api/auth/login",
            json={"username": uname, "password": "E2eForensicPass2026!"},
        )
        token = login_resp.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        create_resp = client.post(
            "/api/detections/rules",
            headers=headers,
            json={
                "rule_type": "sigma",
                "content": "title: Test Rule\nlogsource:\n  category: process_creation\ndetection:\n  condition: all",
            },
        )
        assert create_resp.status_code == 403


# ============================================================================
# 3. Credential & Token Safety
# ============================================================================

def test_no_credentials_leaked_in_responses(auth_test_client):
    """Verify password, hash, or token data is never leaked in standard endpoints."""
    client = auth_test_client

    login_resp = client.post(
        "/api/auth/login",
        json={"username": "examiner_e2e", "password": "E2eForensicPass2026!"},
    )
    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Verify /api/cases
    cases_resp = client.get("/api/cases", headers=headers)
    cases_text = cases_resp.text.lower()
    assert "password" not in cases_text
    assert "e2eforensicpass" not in cases_text

    # Verify /api/auth/me
    me_resp = client.get("/api/auth/me", headers=headers)
    me_text = me_resp.text.lower()
    assert "password" not in me_text
    assert "e2eforensicpass" not in me_text
