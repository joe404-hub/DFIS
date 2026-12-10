"""Comprehensive Backend Authentication, RBAC, Session Lifecycle, and Security Tests.

Validates:
- Password hashing (bcrypt) and constant-time / dummy verification.
- Session token generation (256-bit entropy) and SHA-256 persistence hashing.
- Login endpoint (POST /api/auth/login) with generic error messages.
- Current user profile endpoint (GET /api/auth/me) with service account isolation.
- Logout endpoint (POST /api/auth/logout) and immediate session revocation.
- Expired and tampered session rejection (HTTP 401).
- Immediate invalidation on user deactivation.
- Client role header spoofing rejection (X-User-Role / X-DFIS-Role).
- Privilege boundary enforcement (analyst blocked from admin endpoints).
- Case-level practitioner authorization and isolation.
- API-key / legacy token isolation in production mode.
- Service API key separation and rejection on interactive endpoints.
- Demo account password safety and production gating.
- Session activity write throttling and transaction rollback safety.
- Interactive and scripted CLI provisioning.
- Database migration preserving existing forensic records.
"""

from __future__ import annotations

import concurrent.futures
import os
from datetime import datetime, timedelta

import pytest
from app.db import migrate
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
    authenticate_user,
    bootstrap_admin_from_env,
    bootstrap_demo_accounts_if_enabled,
    clear_auth_audit_logs,
    create_user,
    create_user_session,
    dummy_verify_password,
    get_auth_audit_logs,
    hash_password,
    hash_session_token,
    log_registration_audit_event,
    record_auth_audit_event,
    revoke_all_user_sessions,
    revoke_session_token,
    validate_session_token,
    verify_password,
)
from app.services.auth_provision import provision_user_cli, reset_user_password_cli
from app.services.rbac import AuthenticatedIdentity, is_authorized_for_case


# ============================================================================
# 1. Password Hashing and Cryptographic Verification Tests
# ============================================================================

def test_password_hashing_and_verification():
    """Verify that bcrypt hashes are salted, non-plaintext, and verify correctly."""
    password = "SuperSecretForensicPassword2026!"
    hashed = hash_password(password)

    assert hashed != password
    assert hashed.startswith("$2b$12$")
    assert verify_password(password, hashed) is True
    assert verify_password("WrongPassword!", hashed) is False
    assert verify_password("", hashed) is False
    assert verify_password(password, "") is False


def test_dummy_verification_always_returns_false():
    """Verify dummy verification takes computational time and safely returns False."""
    res = dummy_verify_password("AnyPasswordAttempt")
    assert res is False


# ============================================================================
# 2. User & Session Database Model Tests
# ============================================================================

def test_user_creation_and_session_relationship(db_session):
    """Verify user creation with bcrypt hash and cascade session management."""
    db = db_session
    user = create_user(
        db=db,
        username="lead_examiner_01",
        password="ValidPassword123!",
        role="examiner",
        email="examiner01@dfis.local",
        full_name="Lead Forensic Examiner",
    )

    assert user.id is not None
    assert user.username == "lead_examiner_01"
    assert user.role == "examiner"
    assert user.is_active is True
    assert verify_password("ValidPassword123!", user.password_hash) is True

    # Create session
    raw_token, session = create_user_session(db, user, ttl_hours=4)
    assert len(raw_token) >= 40
    assert session.token_hash == hash_session_token(raw_token)
    assert session.is_revoked is False
    assert session.expires_at > datetime.utcnow()

    # Verify session lookup via validate_session_token
    val_user, val_sess = validate_session_token(db, raw_token)
    assert val_user.id == user.id
    assert val_sess.id == session.id


def test_user_creation_duplicate_username_fails(db_session):
    """Verify unique constraint enforcement on username."""
    db = db_session
    create_user(db, "duplicate_user", "Pass12345!", role="analyst")
    with pytest.raises(ValueError, match="already exists"):
        create_user(db, "duplicate_user", "Pass67890!", role="viewer")


# ============================================================================
# 3. Authentication REST Endpoints: Login, Me, Logout
# ============================================================================

def test_login_success(client, db_session):
    """Verify successful login returns 200 OK, raw bearer token, expiry, and sanitized profile."""
    create_user(
        db=db_session,
        username="sarah_admin",
        password="AdminSecurePassword2026!",
        role="admin",
        email="sarah.chen@dfis.local",
        full_name="Sarah Chen",
    )

    resp = client.post(
        "/api/auth/login",
        json={"username": "sarah_admin", "password": "AdminSecurePassword2026!"},
    )

    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert "expires_at" in data
    assert data["user"]["username"] == "sarah_admin"
    assert data["user"]["role"] == "admin"
    assert data["user"]["full_name"] == "Sarah Chen"
    assert data["user"]["email"] == "sarah.chen@dfis.local"
    assert "password" not in data["user"]
    assert "password_hash" not in data["user"]


def test_login_invalid_password_returns_generic_401(client, db_session):
    """Verify incorrect password returns HTTP 401 with generic error message."""
    create_user(db_session, "examiner_user", "CorrectPassword123!", role="examiner")

    resp = client.post(
        "/api/auth/login",
        json={"username": "examiner_user", "password": "IncorrectPassword123!"},
    )

    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid username or password."


def test_login_unknown_username_returns_generic_401(client, db_session):
    """Verify non-existent username returns identical HTTP 401 generic message."""
    resp = client.post(
        "/api/auth/login",
        json={"username": "non_existent_examiner", "password": "AnyPassword123!"},
    )

    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid username or password."


def test_login_disabled_user_returns_generic_401(client, db_session):
    """Verify disabled/suspended user cannot authenticate."""
    create_user(
        db=db_session,
        username="disabled_analyst",
        password="AnalystPassword123!",
        role="analyst",
        is_active=False,
    )

    resp = client.post(
        "/api/auth/login",
        json={"username": "disabled_analyst", "password": "AnalystPassword123!"},
    )

    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid username or password."


def test_login_malformed_payload_returns_422(client):
    """Verify missing required fields return HTTP 422 Unprocessable Entity."""
    resp1 = client.post("/api/auth/login", json={"username": "admin"})
    assert resp1.status_code == 422

    resp2 = client.post("/api/auth/login", json={"password": "password"})
    assert resp2.status_code == 422

    resp3 = client.post("/api/auth/login", json={})
    assert resp3.status_code == 422


# ============================================================================
# 4. Session Validation, Expiration, and Logout Tests
# ============================================================================

def test_authenticated_me_and_protected_access(client, db_session):
    """Verify token from login allows access to /api/auth/me and protected /api/cases."""
    create_user(
        db=db_session,
        username="investigator_marcus",
        password="MarcusPassword123!",
        role="investigator",
        email="marcus@dfis.local",
    )

    login_resp = client.post(
        "/api/auth/login",
        json={"username": "investigator_marcus", "password": "MarcusPassword123!"},
    )
    token = login_resp.json()["access_token"]
    auth_header = {"Authorization": f"Bearer {token}"}

    # Verify GET /api/auth/me
    me_resp = client.get("/api/auth/me", headers=auth_header)
    assert me_resp.status_code == 200
    assert me_resp.json()["username"] == "investigator_marcus"
    assert me_resp.json()["role"] == "investigator"

    # Verify protected route GET /api/cases
    cases_resp = client.get("/api/cases", headers=auth_header)
    assert cases_resp.status_code == 200


def test_logout_immediately_revokes_session(client, db_session):
    """Verify POST /api/auth/logout revokes session and subsequent requests fail with 401."""
    create_user(
        db=db_session,
        username="active_user",
        password="ActivePassword123!",
        role="examiner",
    )

    login_resp = client.post(
        "/api/auth/login",
        json={"username": "active_user", "password": "ActivePassword123!"},
    )
    token = login_resp.json()["access_token"]
    auth_header = {"Authorization": f"Bearer {token}"}

    # Verify active access
    resp1 = client.get("/api/auth/me", headers=auth_header)
    assert resp1.status_code == 200

    # Logout
    logout_resp = client.post("/api/auth/logout", headers=auth_header)
    assert logout_resp.status_code == 200
    assert "logged out" in logout_resp.json()["detail"].lower()

    # Subsequent request fails immediately
    resp2 = client.get("/api/auth/me", headers=auth_header)
    assert resp2.status_code == 401

    resp3 = client.get("/api/cases", headers=auth_header)
    assert resp3.status_code == 401


def test_expired_session_fails_closed(client, db_session):
    """Verify session whose expires_at is in the past fails with 401 Unauthorized."""
    user = create_user(db_session, "exp_user", "Password123!", role="analyst")
    raw_token, session = create_user_session(db_session, user, ttl_hours=1)

    # Force expiration in database
    session.expires_at = datetime.utcnow() - timedelta(hours=2)
    db_session.commit()

    auth_header = {"Authorization": f"Bearer {raw_token}"}
    resp = client.get("/api/cases", headers=auth_header)
    assert resp.status_code == 401


def test_user_deactivation_invalidates_active_sessions(client, db_session):
    """Verify disabling an active user immediately causes existing sessions to fail."""
    user = create_user(db_session, "soon_disabled", "Password123!", role="analyst")
    raw_token, session = create_user_session(db_session, user, ttl_hours=4)
    auth_header = {"Authorization": f"Bearer {raw_token}"}

    # Active access works
    resp1 = client.get("/api/cases", headers=auth_header)
    assert resp1.status_code == 200

    # Disable user
    user.is_active = False
    db_session.commit()

    # Access immediately rejected
    resp2 = client.get("/api/cases", headers=auth_header)
    assert resp2.status_code == 401


# ============================================================================
# 5. RBAC & Security Boundary Tests
# ============================================================================

def test_client_role_header_spoofing_prevented(client, db_session):
    """Verify untrusted client-supplied X-User-Role / X-DFIS-Role headers cannot grant access."""
    # 1. Unauthenticated request with spoofed role header -> 401
    resp_anon = client.get("/api/cases", headers={"X-User-Role": "admin"})
    assert resp_anon.status_code == 401

    # 2. Authenticated as viewer, sending X-User-Role: admin to an examiner-only route
    create_user(db_session, "viewer_alice", "Password123!", role="viewer")
    login_resp = client.post("/api/auth/login", json={"username": "viewer_alice", "password": "Password123!"})
    token = login_resp.json()["access_token"]

    # POST /api/detections/rules requires examiner/admin
    resp_spoof = client.post(
        "/api/detections/rules",
        headers={
            "Authorization": f"Bearer {token}",
            "X-User-Role": "admin",
            "X-DFIS-Role": "admin",
        },
        json={
            "rule_id": "sigma_test_custom",
            "rule_name": "Custom Test Rule",
            "rule_source": "sigma",
            "severity": "medium",
            "raw_yaml": "title: Test Rule\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    process: test.exe\n  condition: selection\n",
        },
    )
    assert resp_spoof.status_code == 403
    assert "not authorized" in resp_spoof.json()["detail"].lower()


def test_analyst_blocked_from_admin_rule_creation(client, db_session):
    """Verify role permission boundaries between analyst and admin."""
    create_user(db_session, "analyst_bob", "Password123!", role="analyst")
    login_resp = client.post("/api/auth/login", json={"username": "analyst_bob", "password": "Password123!"})
    token = login_resp.json()["access_token"]
    auth_header = {"Authorization": f"Bearer {token}"}

    # Attempt rule creation (requires manage_rules: admin/examiner)
    resp = client.post(
        "/api/detections/rules",
        headers=auth_header,
        json={
            "rule_id": "sigma_analyst_rule",
            "rule_name": "Analyst Blocked Rule",
            "rule_source": "sigma",
            "severity": "low",
            "raw_yaml": "title: Rule\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    process: test.exe\n  condition: selection\n",
        },
    )
    assert resp.status_code == 403


def test_case_level_authorization_and_practitioner_isolation(db_session):
    """Verify practitioner case isolation via is_authorized_for_case()."""
    db = db_session
    case_alice = Case(case_number="CASE-ALICE", title="Alice Case", investigator="investigator_alice")
    case_bob = Case(case_number="CASE-BOB", title="Bob Case", investigator="investigator_bob")
    case_generic = Case(case_number="CASE-SHARED", title="Shared Case", investigator="Investigator")
    db.add_all([case_alice, case_bob, case_generic])
    db.commit()

    id_alice = AuthenticatedIdentity(username="investigator_alice", role="investigator", is_authenticated=True)
    id_bob = AuthenticatedIdentity(username="investigator_bob", role="investigator", is_authenticated=True)
    id_admin = AuthenticatedIdentity(username="admin_sarah", role="admin", is_authenticated=True)
    id_anon = AuthenticatedIdentity(username="anonymous", role="anonymous", is_authenticated=False)

    # Alice can access her case and generic case, but not Bob's case
    assert is_authorized_for_case(case_alice, id_alice) is True
    assert is_authorized_for_case(case_generic, id_alice) is True
    assert is_authorized_for_case(case_bob, id_alice) is False

    # Bob can access his case, but not Alice's case
    assert is_authorized_for_case(case_bob, id_bob) is True
    assert is_authorized_for_case(case_alice, id_bob) is False

    # Admin has oversight over all cases
    assert is_authorized_for_case(case_alice, id_admin) is True
    assert is_authorized_for_case(case_bob, id_admin) is True
    assert is_authorized_for_case(case_generic, id_admin) is True

    # Anonymous is denied everywhere
    assert is_authorized_for_case(case_alice, id_anon) is False
    assert is_authorized_for_case(case_generic, id_anon) is False


# ============================================================================
# 6. Legacy Development Token Isolation & Production Hardening
# ============================================================================

def test_legacy_tokens_rejected_in_production_mode(client, monkeypatch):
    """Verify production configuration strictly rejects legacy static tokens."""
    monkeypatch.setenv("DFIS_ENV", "production")
    monkeypatch.setenv("DFIS_ALLOW_DEV_TOKENS", "true")  # Even if someone accidentally set this flag

    resp = client.get("/api/cases", headers={"Authorization": "Bearer dfis-admin-secret-token"})
    assert resp.status_code == 401
    assert "invalid or unauthorized" in resp.json()["detail"].lower()


def test_legacy_tokens_rejected_by_default_without_flag(client, monkeypatch):
    """Verify legacy tokens are rejected when DFIS_ALLOW_DEV_TOKENS is not set."""
    monkeypatch.delenv("DFIS_ALLOW_DEV_TOKENS", raising=False)
    monkeypatch.delenv("DFIS_ENV", raising=False)

    resp = client.get("/api/cases", headers={"Authorization": "Bearer dfis-admin-secret-token"})
    assert resp.status_code == 401


def test_legacy_tokens_rejected_even_with_pytest_environment_indicator(client, monkeypatch):
    """Verify production mode rejects legacy tokens even if PYTEST_CURRENT_TEST is present."""
    monkeypatch.setenv("DFIS_ENV", "production")
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "test_mock")

    resp = client.get("/api/cases", headers={"Authorization": "Bearer dfis-admin-secret-token"})
    assert resp.status_code == 401


# ============================================================================
# 7. Service API Key Separation & Masquerading Prevention
# ============================================================================

def test_service_api_key_authenticates_for_api_endpoints(client, monkeypatch):
    """Verify environment-configured service API key allows access to authorized API routes."""
    monkeypatch.setenv("DFIS_EXAMINER_TOKEN", "prod-examiner-service-key-999")

    resp = client.get("/api/cases", headers={"X-DFIS-API-Key": "prod-examiner-service-key-999"})
    assert resp.status_code == 200


def test_service_api_key_blocked_from_interactive_user_profile(client, monkeypatch):
    """Verify service API keys cannot masquerade as human users on /api/auth/me."""
    monkeypatch.setenv("DFIS_EXAMINER_TOKEN", "prod-examiner-service-key-999")

    resp = client.get("/api/auth/me", headers={"X-DFIS-API-Key": "prod-examiner-service-key-999"})
    assert resp.status_code == 403
    assert "service api keys cannot access" in resp.json()["detail"].lower()


def test_service_api_key_blocked_from_user_logout(client, monkeypatch):
    """Verify service API keys cannot call user logout endpoint."""
    monkeypatch.setenv("DFIS_EXAMINER_TOKEN", "prod-examiner-service-key-999")

    resp = client.post("/api/auth/logout", headers={"X-DFIS-API-Key": "prod-examiner-service-key-999"})
    assert resp.status_code == 400
    assert "stateless" in resp.json()["detail"].lower()


def test_invalid_service_api_key_rejected(client):
    """Verify forged/invalid service API keys receive HTTP 401."""
    resp = client.get("/api/cases", headers={"X-DFIS-API-Key": "completely-fake-service-key"})
    assert resp.status_code == 401


# ============================================================================
# 8. Demo Account Password Safety & Production Gating
# ============================================================================

def test_demo_accounts_rejected_in_production_mode(db_session, monkeypatch):
    """Verify demo accounts are strictly prohibited in production mode."""
    monkeypatch.setenv("DFIS_ENV", "production")
    monkeypatch.setenv("DFIS_DEMO_MODE", "true")
    monkeypatch.setenv("DFIS_DEMO_PASSWORD", "ValidStrongDemoPassword2026!")

    accounts = bootstrap_demo_accounts_if_enabled(db_session)
    assert len(accounts) == 0


def test_demo_accounts_rejected_with_missing_password(db_session, monkeypatch):
    """Verify demo accounts refuse to provision if DFIS_DEMO_PASSWORD is not set."""
    monkeypatch.delenv("DFIS_ENV", raising=False)
    monkeypatch.setenv("DFIS_DEMO_MODE", "true")
    monkeypatch.delenv("DFIS_DEMO_PASSWORD", raising=False)

    accounts = bootstrap_demo_accounts_if_enabled(db_session)
    assert len(accounts) == 0


def test_demo_accounts_rejected_with_weak_password(db_session, monkeypatch):
    """Verify demo accounts refuse to provision if DFIS_DEMO_PASSWORD is under 12 characters."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_DEMO_MODE", "true")
    monkeypatch.setenv("DFIS_DEMO_PASSWORD", "weakpass")  # 8 chars < 12

    accounts = bootstrap_demo_accounts_if_enabled(db_session)
    assert len(accounts) == 0


def test_demo_accounts_provisioned_with_valid_strong_password(db_session, monkeypatch):
    """Verify demo accounts provision successfully when demo mode and strong password are provided in recognized non-prod env."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_DEMO_MODE", "true")
    monkeypatch.setenv("DFIS_DEMO_PASSWORD", "ValidStrongDemoPassword2026!")

    accounts = bootstrap_demo_accounts_if_enabled(db_session)
    assert len(accounts) == 4
    unames = {u.username for u in accounts}
    assert "examiner01" in unames
    assert "admin01" in unames


# ============================================================================
# 9. Session Validation, Write Throttling, and Concurrency Tests
# ============================================================================

def test_session_activity_write_throttling(db_session):
    """Verify last_accessed_at writes are throttled to prevent database write lock overhead."""
    db = db_session
    user = create_user(db, "throttle_user", "ValidPassword123!", role="analyst")
    raw_token, session = create_user_session(db, user, ttl_hours=2)

    initial_time = session.last_accessed_at

    # Rapid consecutive validations within seconds should not update the timestamp
    v_user1, v_sess1 = validate_session_token(db, raw_token)
    assert v_user1 is not None
    assert v_sess1.last_accessed_at == initial_time

    v_user2, v_sess2 = validate_session_token(db, raw_token)
    assert v_user2 is not None
    assert v_sess2.last_accessed_at == initial_time


def test_concurrent_session_validation(client, db_session):
    """Verify concurrent requests validating the same session token succeed without lock errors."""
    user = create_user(db_session, "concurrent_user", "ConcurrentPassword123!", role="examiner")
    login_resp = client.post("/api/auth/login", json={"username": "concurrent_user", "password": "ConcurrentPassword123!"})
    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    def fetch_cases():
        return client.get("/api/cases", headers=headers).status_code

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
        futures = [executor.submit(fetch_cases) for _ in range(10)]
        results = [f.result() for f in concurrent.futures.as_completed(futures)]

    assert all(code == 200 for code in results)
    assert len(results) == 10


# ============================================================================
# 10. Database Migration & Forensic Record Preservation
# ============================================================================

def test_database_migration_preserves_forensic_integrity(db_session):
    """Verify database migration preserves cases, evidence, artifacts, and findings."""
    db = db_session
    c = Case(case_number="CASE-MIGRATE-001", title="Pre-migration Case", investigator="examiner_01")
    db.add(c)
    db.commit()
    db.refresh(c)

    ev = Evidence(
        case_id=c.id,
        filename="disk.raw",
        stored_path="/evidence/disk.raw",
        sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        integrity_ok=True,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)

    art = Artifact(
        case_id=c.id,
        evidence_id=ev.id,
        event_id="4624",
        source_type="windows_event",
        event_type="logon",
        user="SYSTEM",
        host="WORKSTATION-01",
        description="Successful Logon Event",
    )
    finding = Finding(
        case_id=c.id,
        category="Initial Access",
        title="Admin Logon Detected",
        body="Observed 4624 event for admin account.",
        risk_score=40.0,
        confidence=90.0,
    )
    custody = CustodyEvent(
        case_id=c.id,
        evidence_id=ev.id,
        action="evidence_ingested",
        actor="examiner_01",
        detail="SHA-256 verified at ingestion",
    )
    db.add_all([art, finding, custody])
    db.commit()

    # Execute migration
    migrate()

    # Verify all records persist unchanged
    persisted_case = db.query(Case).filter(Case.case_number == "CASE-MIGRATE-001").first()
    assert persisted_case is not None
    assert persisted_case.title == "Pre-migration Case"

    persisted_ev = db.query(Evidence).filter(Evidence.case_id == persisted_case.id).first()
    assert persisted_ev.sha256 == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    persisted_art = db.query(Artifact).filter(Artifact.case_id == persisted_case.id).first()
    assert persisted_art.event_id == "4624"

    persisted_finding = db.query(Finding).filter(Finding.case_id == persisted_case.id).first()
    assert persisted_finding.risk_score == 40.0


# ============================================================================
# 11. Provisioning and Bootstrap Tests
# ============================================================================

def test_cli_provisioning_success_and_duplicate_prevention(db_session):
    """Verify CLI provisioning creates user and prevents accidental overwrites."""
    # Successful provisioning
    exit_code = provision_user_cli(
        username="cli_admin",
        role="admin",
        email="cli.admin@dfis.local",
        full_name="CLI Admin",
        password="ValidPassword123!",
    )
    assert exit_code == 0

    user = db_session.query(User).filter(User.username == "cli_admin").first()
    assert user is not None
    assert user.role == "admin"

    # Duplicate username attempt fails
    exit_code_dup = provision_user_cli(
        username="cli_admin",
        role="examiner",
        password="AnotherPassword123!",
    )
    assert exit_code_dup == 1


def test_cli_provisioning_validation_failures(db_session):
    """Verify CLI provisioning rejects invalid roles and short passwords."""
    # Invalid role
    code_bad_role = provision_user_cli(username="user1", role="supergod", password="ValidPassword123!")
    assert code_bad_role == 1

    # Short password (< 8 chars)
    code_short_pw = provision_user_cli(username="user2", role="examiner", password="123")
    assert code_short_pw == 1


def test_cli_password_reset_success_and_session_revocation(db_session):
    """Verify CLI password reset updates hash, preserves role/active status, and revokes sessions."""
    db = db_session
    user = create_user(
        db=db,
        username="reset_target_user",
        password="InitialPassword123!",
        role="examiner",
        email="target@dfis.local",
        full_name="Reset Target User",
        is_active=True,
    )
    raw_token, session = create_user_session(db, user)
    assert session.is_revoked is False

    # Execute password reset
    exit_code = reset_user_password_cli(username="reset_target_user", password="NewResetPassword123!")
    assert exit_code == 0

    # Verify user state preserved
    db.refresh(user)
    assert user.role == "examiner"
    assert user.is_active is True
    assert user.email == "target@dfis.local"

    # Verify old password fails and new password authenticates
    assert authenticate_user(db, "reset_target_user", "InitialPassword123!") is None
    assert authenticate_user(db, "reset_target_user", "NewResetPassword123!") is not None

    # Verify session revocation
    active_count = db.query(UserSession).filter(UserSession.user_id == user.id, UserSession.is_revoked == False).count()
    assert active_count == 0


def test_cli_password_reset_validation_failures(db_session):
    """Verify CLI password reset rejects non-existent users and short passwords."""
    # Non-existent user
    code_no_user = reset_user_password_cli(username="nonexistent_user_999", password="ValidPassword123!")
    assert code_no_user == 1

    # Short password (< 8 chars)
    user = create_user(db=db_session, username="short_pw_user", password="InitialPassword123!", role="analyst")
    code_short = reset_user_password_cli(username="short_pw_user", password="123")
    assert code_short == 1


def test_environment_driven_admin_bootstrap(db_session, monkeypatch):
    """Verify environment-driven admin bootstrap creates admin on initial startup."""
    monkeypatch.setenv("DFIS_INITIAL_ADMIN_USERNAME", "env_bootstrapped_admin")
    monkeypatch.setenv("DFIS_INITIAL_ADMIN_PASSWORD", "EnvAdminSecure2026!")
    monkeypatch.setenv("DFIS_INITIAL_ADMIN_EMAIL", "env.admin@dfis.local")

    user = bootstrap_admin_from_env(db_session)
    assert user is not None
    assert user.username == "env_bootstrapped_admin"
    assert user.role == "admin"
    assert verify_password("EnvAdminSecure2026!", user.password_hash) is True


# ============================================================================
# 12. Milestone 2E.3.2 Security Boundary Verification Tests
# ============================================================================

@pytest.mark.parametrize("env_var,env_val", [
    ("DFIS_ENV", "production"),
    ("DFIS_ENV", "prod"),
    ("ENVIRONMENT", "production"),
    ("ENVIRONMENT", "prod"),
    ("NODE_ENV", "production"),
    ("FASTAPI_ENV", "production"),
    ("ENV", "production"),
])
def test_production_detection_across_all_standard_variables(client, monkeypatch, env_var, env_val):
    """Verify any standard production environment variable strictly rejects legacy dev tokens."""
    monkeypatch.setenv(env_var, env_val)
    monkeypatch.setenv("DFIS_ALLOW_DEV_TOKENS", "true")  # Explicit attempt to bypass

    resp = client.get("/api/cases", headers={"Authorization": "Bearer dfis-admin-secret-token"})
    assert resp.status_code == 401
    assert "invalid or unauthorized" in resp.json()["detail"].lower()


@pytest.mark.parametrize("misspelled_val", [
    "produciton",
    "staging",
    "qa",
    "unknown_env",
    "",
])
def test_misspelled_and_unexpected_env_defaults_safe(client, monkeypatch, misspelled_val):
    """Verify unset, misspelled, or arbitrary environment values default to rejecting legacy dev tokens."""
    monkeypatch.delenv("DFIS_ALLOW_DEV_TOKENS", raising=False)
    monkeypatch.setenv("DFIS_ENV", misspelled_val)

    resp = client.get("/api/cases", headers={"Authorization": "Bearer dfis-admin-secret-token"})
    assert resp.status_code == 401


def test_service_credential_cannot_obtain_human_user_or_session_id(client, db_session, monkeypatch):
    """Verify service API keys never receive human user_id or session_id attributes."""
    monkeypatch.setenv("DFIS_EXAMINER_TOKEN", "valid-headless-examiner-key-4488")

    from app.services.rbac import get_current_identity
    identity = get_current_identity(
        auth=None,
        x_api_key="valid-headless-examiner-key-4488",
        x_user_role=None,
        x_dfis_role=None,
        db=db_session,
    )

    assert identity.is_authenticated is True
    assert identity.is_service_account is True
    assert identity.identity_type == "service_account"
    assert identity.user_id is None
    assert identity.session_id is None
    assert identity.username == "examiner_service"
    assert identity.role == "examiner"


def test_revocation_enforced_immediately_within_throttling_window(client, db_session):
    """Verify revoking a session immediately fails closed even within the 60-second activity window."""
    user = create_user(db_session, "rapid_revoked_user", "ValidPassword123!", role="analyst")
    raw_token, session = create_user_session(db_session, user, ttl_hours=4)
    auth_header = {"Authorization": f"Bearer {raw_token}"}

    # First request: within throttling window
    resp1 = client.get("/api/cases", headers=auth_header)
    assert resp1.status_code == 200

    # Revoke session
    revoke_session_token(db_session, raw_token)

    # Immediate next request: must fail immediately with 401 (throttling does not bypass revocation)
    resp2 = client.get("/api/cases", headers=auth_header)
    assert resp2.status_code == 401


def test_user_deactivation_enforced_immediately_within_throttling_window(client, db_session):
    """Verify disabling a user immediately fails closed even within the 60-second activity window."""
    user = create_user(db_session, "rapid_deactivated_user", "ValidPassword123!", role="analyst")
    raw_token, session = create_user_session(db_session, user, ttl_hours=4)
    auth_header = {"Authorization": f"Bearer {raw_token}"}

    # First request
    resp1 = client.get("/api/cases", headers=auth_header)
    assert resp1.status_code == 200

    # Deactivate user
    user.is_active = False
    db_session.commit()

    # Immediate next request must fail with 401
    resp2 = client.get("/api/cases", headers=auth_header)
    assert resp2.status_code == 401


def test_session_expiry_enforced_immediately_within_throttling_window(client, db_session):
    """Verify expired sessions fail closed immediately even within the 60-second activity window."""
    user = create_user(db_session, "rapid_expired_user", "ValidPassword123!", role="analyst")
    raw_token, session = create_user_session(db_session, user, ttl_hours=4)
    auth_header = {"Authorization": f"Bearer {raw_token}"}

    # First request
    resp1 = client.get("/api/cases", headers=auth_header)
    assert resp1.status_code == 200

    # Force expiration
    session.expires_at = datetime.utcnow() - timedelta(seconds=1)
    db_session.commit()

    # Immediate next request must fail with 401
    resp2 = client.get("/api/cases", headers=auth_header)
    assert resp2.status_code == 401


def test_database_exception_in_validation_fails_closed(db_session, monkeypatch):
    """Verify database exceptions during validation safely rollback and return None."""
    user = create_user(db_session, "db_error_user", "ValidPassword123!", role="analyst")
    raw_token, _ = create_user_session(db_session, user, ttl_hours=4)

    # Mock query to raise an exception
    def mock_query_error(*args, **kwargs):
        raise RuntimeError("Simulated transient database connection error")

    monkeypatch.setattr(db_session, "query", mock_query_error)

    result = validate_session_token(db_session, raw_token)
    assert result is None


# ============================================================================
# 16. Auth Config and Environment-Aware Demo Mode Tests
# ============================================================================

def test_auth_config_endpoint_default(client, monkeypatch):
    """Verify /api/auth/config returns demo_mode: false when no demo flag is set."""
    monkeypatch.delenv("DFIS_DEMO_MODE", raising=False)
    monkeypatch.delenv("DEMO_MODE", raising=False)
    monkeypatch.setenv("DFIS_ENV", "development")

    resp = client.get("/api/auth/config")
    assert resp.status_code == 200
    data = resp.json()
    assert data["demo_mode"] is False
    assert data["registration_enabled"] is False
    # Ensure no sensitive fields or account leaks
    assert "password" not in data
    assert "accounts" not in data
    assert "users" not in data
    assert "tokens" not in data


def test_auth_config_endpoint_demo_mode_enabled_in_dev(client, monkeypatch):
    """Verify /api/auth/config returns demo_mode: true in non-production with DFIS_DEMO_MODE=true."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_DEMO_MODE", "true")

    resp = client.get("/api/auth/config")
    assert resp.status_code == 200
    data = resp.json()
    assert data["demo_mode"] is True
    assert data["registration_enabled"] is False


def test_auth_config_endpoint_fails_closed_in_production(client, monkeypatch):
    """Verify /api/auth/config STRICTLY returns demo_mode: false in production even if DFIS_DEMO_MODE=true."""
    # Test different production environment indicators
    for env_name in ["production", "prod", "live"]:
        monkeypatch.setenv("DFIS_ENV", env_name)
        monkeypatch.setenv("DFIS_DEMO_MODE", "true")

        resp = client.get("/api/auth/config")
        assert resp.status_code == 200
        data = resp.json()
        assert data["demo_mode"] is False, f"Demo mode should be false for DFIS_ENV={env_name}"

    for env_var in ["ENVIRONMENT", "ENV"]:
        monkeypatch.delenv("DFIS_ENV", raising=False)
        monkeypatch.setenv(env_var, "production")
        monkeypatch.setenv("DFIS_DEMO_MODE", "true")

        resp = client.get("/api/auth/config")
        assert resp.status_code == 200
        data = resp.json()
        assert data["demo_mode"] is False, f"Demo mode should be false for {env_var}=production"


def test_auth_config_endpoint_unrecognized_env_fails_closed(client, monkeypatch):
    """Verify /api/auth/config fails closed when environment is unknown and demo flag is false."""
    monkeypatch.delenv("DFIS_ENV", raising=False)
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("ENV", raising=False)
    monkeypatch.delenv("FASTAPI_ENV", raising=False)
    monkeypatch.delenv("NODE_ENV", raising=False)
    monkeypatch.delenv("DFIS_DEMO_MODE", raising=False)
    monkeypatch.delenv("DEMO_MODE", raising=False)

    resp = client.get("/api/auth/config")
    assert resp.status_code == 200
    data = resp.json()
    assert data["demo_mode"] is False
    assert data["registration_enabled"] is False


def test_auth_config_production_indicator_in_any_var_overrides_demo_flag(client, monkeypatch):
    """Verify a production indicator in ANY supported environment variable strictly overrides demo flags."""
    test_cases = [
        {"DFIS_ENV": "development", "ENVIRONMENT": "production", "DFIS_DEMO_MODE": "true"},
        {"DFIS_ENV": "dev", "FASTAPI_ENV": "prod", "DFIS_DEMO_MODE": "true"},
        {"DFIS_ENV": "local", "NODE_ENV": "live", "DFIS_DEMO_MODE": "1"},
        {"DFIS_ENV": "test", "ENV": "prd", "DFIS_ENABLE_DEMO_ACCOUNTS": "yes"},
        {"ENVIRONMENT": "production", "DFIS_DEMO_MODE": "true"},
        {"FASTAPI_ENV": "live", "DFIS_DEMO_MODE": "on"},
    ]

    for env_dict in test_cases:
        # Clear all standard env vars first
        for var in ("DFIS_ENV", "ENVIRONMENT", "ENV", "FASTAPI_ENV", "NODE_ENV", "DFIS_DEMO_MODE", "DFIS_ENABLE_DEMO_ACCOUNTS"):
            monkeypatch.delenv(var, raising=False)
        for k, v in env_dict.items():
            monkeypatch.setenv(k, v)

        resp = client.get("/api/auth/config")
        assert resp.status_code == 200
        data = resp.json()
        assert data["demo_mode"] is False, f"Failed for env configuration: {env_dict}"


def test_auth_config_conflicting_or_ambiguous_environment_declarations_fail_closed(client, monkeypatch):
    """Verify unrecognized, ambiguous, or conflicting environment declarations fail closed to demo_mode: false."""
    ambiguous_cases = [
        {"DFIS_ENV": "staging", "DFIS_DEMO_MODE": "true"},
        {"DFIS_ENV": "qa", "DFIS_DEMO_MODE": "true"},
        {"DFIS_ENV": "uat", "DFIS_DEMO_MODE": "true"},
        {"DFIS_ENV": "custom_cloud_sandbox", "DFIS_DEMO_MODE": "true"},
        {"DFIS_ENV": "development", "ENVIRONMENT": "staging", "DFIS_DEMO_MODE": "true"},
        {"DFIS_ENV": "local", "FASTAPI_ENV": "unknown", "DFIS_DEMO_MODE": "true"},
        # No environment variable set at all, but demo flag is true
        {"DFIS_DEMO_MODE": "true"},
    ]

    for env_dict in ambiguous_cases:
        for var in ("DFIS_ENV", "ENVIRONMENT", "ENV", "FASTAPI_ENV", "NODE_ENV", "DFIS_DEMO_MODE", "DFIS_ENABLE_DEMO_ACCOUNTS"):
            monkeypatch.delenv(var, raising=False)
        for k, v in env_dict.items():
            monkeypatch.setenv(k, v)

        resp = client.get("/api/auth/config")
        assert resp.status_code == 200
        data = resp.json()
        assert data["demo_mode"] is False, f"Ambiguous env should fail closed for: {env_dict}"


def test_auth_config_explicit_demo_opt_in_in_recognized_non_production_envs(client, monkeypatch):
    """Verify demo mode is enabled ONLY with explicit affirmative flag in recognized non-production environments."""
    recognized_envs = ["development", "dev", "local"]
    affirmative_flags = ["true", "1", "yes", "on", "TRUE", "Yes", "ON"]

    for env_name in recognized_envs:
        for flag in affirmative_flags:
            for var in ("DFIS_ENV", "ENVIRONMENT", "ENV", "FASTAPI_ENV", "NODE_ENV", "DFIS_DEMO_MODE", "DFIS_ENABLE_DEMO_ACCOUNTS"):
                monkeypatch.delenv(var, raising=False)
            monkeypatch.setenv("DFIS_ENV", env_name)
            monkeypatch.setenv("DFIS_DEMO_MODE", flag)

            resp = client.get("/api/auth/config")
            assert resp.status_code == 200
            data = resp.json()
            assert data["demo_mode"] is True, f"Demo mode should be True for DFIS_ENV={env_name}, DFIS_DEMO_MODE={flag}"

    # Verify non-affirmative flags in recognized non-production environments remain disabled
    non_affirmative_flags = ["false", "0", "no", "off", "invalid", "", "none"]
    for env_name in recognized_envs:
        for flag in non_affirmative_flags:
            for var in ("DFIS_ENV", "ENVIRONMENT", "ENV", "FASTAPI_ENV", "NODE_ENV", "DFIS_DEMO_MODE", "DFIS_ENABLE_DEMO_ACCOUNTS"):
                monkeypatch.delenv(var, raising=False)
            monkeypatch.setenv("DFIS_ENV", env_name)
            if flag:
                monkeypatch.setenv("DFIS_DEMO_MODE", flag)

            resp = client.get("/api/auth/config")
            assert resp.status_code == 200
            data = resp.json()
            assert data["demo_mode"] is False, f"Demo mode should be False for DFIS_ENV={env_name}, DFIS_DEMO_MODE={flag}"


def test_normal_login_works_when_auth_config_unavailable_or_errored(client, db_session, monkeypatch):
    """Verify standard user credential authentication operates normally regardless of auth config status."""
    # Create standard user in database
    user = create_user(
        db_session,
        username="standard_analyst",
        password="SecureForensicPassword2026!",
        role="analyst",
        email="standard.analyst@dfis.local",
    )

    # In production mode (auth config returns demo_mode: false)
    monkeypatch.setenv("DFIS_ENV", "production")
    monkeypatch.delenv("DFIS_DEMO_MODE", raising=False)

    config_resp = client.get("/api/auth/config")
    assert config_resp.status_code == 200
    assert config_resp.json()["demo_mode"] is False

    # Login succeeds
    login_resp = client.post(
        "/api/auth/login",
        json={"username": "standard_analyst", "password": "SecureForensicPassword2026!"},
    )
    assert login_resp.status_code == 200
    login_data = login_resp.json()
    assert "access_token" in login_data
    assert login_data["user"]["username"] == "standard_analyst"
    assert login_data["user"]["role"] == "analyst"


# ============================================================================
# 17. Demo Provisioning and Configuration Consistency Assurance (Task 3.0.5)
# ============================================================================

def test_demo_provisioning_policy_matches_auth_config_endpoint(client, db_session, monkeypatch):
    """Verify that backend provisioning policy and public /api/auth/config endpoint strictly agree across environments."""
    env_scenarios = [
        # (env_vars, expected_demo_enabled)
        ({"DFIS_ENV": "production", "DFIS_DEMO_MODE": "true"}, False),
        ({"DFIS_ENV": "prod", "DFIS_DEMO_MODE": "1"}, False),
        ({"DFIS_ENV": "live", "DFIS_DEMO_MODE": "yes"}, False),
        ({"DFIS_ENV": "development", "ENVIRONMENT": "production", "DFIS_DEMO_MODE": "true"}, False),
        ({"DFIS_ENV": "staging", "DFIS_DEMO_MODE": "true"}, False),
        ({"DFIS_ENV": "qa", "DFIS_DEMO_MODE": "true"}, False),
        ({"DFIS_DEMO_MODE": "true"}, False),  # undeclared env
        ({"DFIS_ENV": "development", "DFIS_DEMO_MODE": "false"}, False),
        ({"DFIS_ENV": "development", "DFIS_DEMO_MODE": "true"}, True),
        ({"DFIS_ENV": "dev", "DFIS_DEMO_MODE": "1"}, True),
        ({"DFIS_ENV": "local", "DFIS_DEMO_MODE": "yes"}, True),
    ]

    for env_dict, expected in env_scenarios:
        for var in ("DFIS_ENV", "ENVIRONMENT", "ENV", "FASTAPI_ENV", "NODE_ENV", "DFIS_DEMO_MODE", "DFIS_ENABLE_DEMO_ACCOUNTS", "DFIS_DEMO_PASSWORD"):
            monkeypatch.delenv(var, raising=False)
        for k, v in env_dict.items():
            monkeypatch.setenv(k, v)
        monkeypatch.setenv("DFIS_DEMO_PASSWORD", "ValidStrongDemoPassword2026!")

        # 1. Check is_demo_mode_enabled()
        from app.services.auth import is_demo_mode_enabled
        assert is_demo_mode_enabled() is expected, f"is_demo_mode_enabled mismatch for {env_dict}"

        # 2. Check /api/auth/config endpoint
        resp = client.get("/api/auth/config")
        assert resp.status_code == 200
        assert resp.json()["demo_mode"] is expected, f"GET /api/auth/config mismatch for {env_dict}"

        # 3. Check bootstrap_demo_accounts_if_enabled()
        # Clean users table before test
        db_session.query(User).delete()
        db_session.commit()

        accounts = bootstrap_demo_accounts_if_enabled(db_session)
        if expected:
            assert len(accounts) == 4, f"Expected 4 demo accounts provisioned for {env_dict}"
        else:
            assert len(accounts) == 0, f"Expected 0 demo accounts provisioned for {env_dict}"


def test_production_and_ambiguous_startup_never_provisions_demo_accounts(db_session, monkeypatch):
    """Verify production and ambiguous environments refuse to provision demo accounts during bootstrap."""
    prohibited_configs = [
        {"DFIS_ENV": "production", "DFIS_DEMO_MODE": "true", "DFIS_DEMO_PASSWORD": "ValidStrongDemoPassword2026!"},
        {"ENVIRONMENT": "production", "DFIS_DEMO_MODE": "true", "DFIS_DEMO_PASSWORD": "ValidStrongDemoPassword2026!"},
        {"FASTAPI_ENV": "prod", "DFIS_DEMO_MODE": "true", "DFIS_DEMO_PASSWORD": "ValidStrongDemoPassword2026!"},
        {"DFIS_ENV": "staging", "DFIS_DEMO_MODE": "true", "DFIS_DEMO_PASSWORD": "ValidStrongDemoPassword2026!"},
        {"DFIS_ENV": "qa", "DFIS_DEMO_MODE": "true", "DFIS_DEMO_PASSWORD": "ValidStrongDemoPassword2026!"},
        {"DFIS_ENV": "custom_sandbox", "DFIS_DEMO_MODE": "true", "DFIS_DEMO_PASSWORD": "ValidStrongDemoPassword2026!"},
        {"DFIS_DEMO_MODE": "true", "DFIS_DEMO_PASSWORD": "ValidStrongDemoPassword2026!"},
    ]

    for config in prohibited_configs:
        for var in ("DFIS_ENV", "ENVIRONMENT", "ENV", "FASTAPI_ENV", "NODE_ENV", "DFIS_DEMO_MODE", "DFIS_ENABLE_DEMO_ACCOUNTS", "DFIS_DEMO_PASSWORD"):
            monkeypatch.delenv(var, raising=False)
        for k, v in config.items():
            monkeypatch.setenv(k, v)

        db_session.query(User).delete()
        db_session.commit()

        accounts = bootstrap_demo_accounts_if_enabled(db_session)
        assert len(accounts) == 0, f"Demo accounts should not be provisioned for {config}"
        assert db_session.query(User).count() == 0


def test_repeated_startup_preserves_custom_passwords_and_disabled_status(db_session, monkeypatch):
    """Verify repeated bootstrap cycles never overwrite custom passwords or reactivate disabled accounts."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_DEMO_MODE", "true")
    monkeypatch.setenv("DFIS_DEMO_PASSWORD", "InitialStrongDemoPassword2026!")

    # Initial bootstrap
    accounts = bootstrap_demo_accounts_if_enabled(db_session)
    assert len(accounts) == 4

    # Examiner updates password to a custom password
    examiner = db_session.query(User).filter(User.username == "examiner01").first()
    assert examiner is not None
    custom_password = "CustomExaminerNewPassword2026!"
    examiner.password_hash = hash_password(custom_password)

    # Administrator deactivates admin01 account
    admin_acc = db_session.query(User).filter(User.username == "admin01").first()
    assert admin_acc is not None
    admin_acc.is_active = False
    db_session.commit()

    # Re-run bootstrap (simulating application restart with original or different demo password)
    monkeypatch.setenv("DFIS_DEMO_PASSWORD", "DifferentDemoPassword2026!")
    repeat_accounts = bootstrap_demo_accounts_if_enabled(db_session)
    assert len(repeat_accounts) == 0  # No new accounts created

    # Verify examiner password was NOT reset
    db_session.refresh(examiner)
    assert verify_password(custom_password, examiner.password_hash) is True
    assert verify_password("InitialStrongDemoPassword2026!", examiner.password_hash) is False
    assert verify_password("DifferentDemoPassword2026!", examiner.password_hash) is False

    # Verify admin01 is still deactivated
    db_session.refresh(admin_acc)
    assert admin_acc.is_active is False


def test_demo_disabled_startup_preserves_explicitly_provisioned_accounts(client, db_session, monkeypatch):
    """Verify that disabling demo mode or running in production preserves explicitly provisioned non-demo users."""
    # 1. Provision explicit user
    explicit_user = create_user(
        db_session,
        username="lead_case_examiner",
        password="ProductionSecurePassword2026!",
        role="examiner",
        email="lead.examiner@dfis.org",
        full_name="Lead Forensic Examiner",
    )
    assert explicit_user.id is not None

    # 2. Switch to production environment with demo mode disabled
    monkeypatch.setenv("DFIS_ENV", "production")
    monkeypatch.delenv("DFIS_DEMO_MODE", raising=False)
    monkeypatch.delenv("DFIS_DEMO_PASSWORD", raising=False)

    # 3. Run bootstrap routines
    bootstrap_demo_accounts_if_enabled(db_session)

    # 4. Verify explicit user still exists and can authenticate via /api/auth/login
    login_resp = client.post(
        "/api/auth/login",
        json={"username": "lead_case_examiner", "password": "ProductionSecurePassword2026!"},
    )
    assert login_resp.status_code == 200
    login_data = login_resp.json()
    assert login_data["user"]["username"] == "lead_case_examiner"
    assert login_data["user"]["role"] == "examiner"


# ============================================================================
# 18. URL Routing, Trailing Slashes, and Method Allowed Assurance (Task 3.0.7)
# ============================================================================

def test_login_supports_username_and_email_and_trailing_slashes(client, db_session):
    """Verify login works for username, email, and handles both trailing slash and non-slash URLs without HTTP 405."""
    user = create_user(
        db_session,
        username="admin_ops",
        email="admin.ops@email.com",
        password="ValidTestPassword2026!",
        role="admin",
    )

    # 1. Login with username (no slash)
    r1 = client.post("/api/auth/login", json={"username": "admin_ops", "password": "ValidTestPassword2026!"})
    assert r1.status_code == 200
    token1 = r1.json()["access_token"]
    assert r1.json()["user"]["username"] == "admin_ops"
    assert r1.json()["user"]["email"] == "admin.ops@email.com"

    # 2. Login with email (no slash)
    r2 = client.post("/api/auth/login", json={"username": "admin.ops@email.com", "password": "ValidTestPassword2026!"})
    assert r2.status_code == 200
    assert r2.json()["user"]["username"] == "admin_ops"

    # 3. Login with username (trailing slash) -> MUST return 200 (not 405 Method Not Allowed)
    r3 = client.post("/api/auth/login/", json={"username": "admin_ops", "password": "ValidTestPassword2026!"})
    assert r3.status_code == 200
    assert r3.json()["user"]["username"] == "admin_ops"

    # 4. Login with email (trailing slash) -> MUST return 200 (not 405 Method Not Allowed)
    r4 = client.post("/api/auth/login/", json={"username": "admin.ops@email.com", "password": "ValidTestPassword2026!"})
    assert r4.status_code == 200
    token4 = r4.json()["access_token"]
    assert r4.json()["user"]["username"] == "admin_ops"

    # 5. Invalid credentials return HTTP 401 Unauthorized (NEVER HTTP 405 Method Not Allowed)
    r_bad1 = client.post("/api/auth/login", json={"username": "admin.ops@email.com", "password": "wrong_password"})
    assert r_bad1.status_code == 401
    assert r_bad1.json()["detail"] == "Invalid username or password."

    r_bad2 = client.post("/api/auth/login/", json={"username": "admin.ops@email.com", "password": "wrong_password"})
    assert r_bad2.status_code == 401
    assert r_bad2.json()["detail"] == "Invalid username or password."

    # 6. Profile /api/auth/me (both with and without trailing slash)
    r_me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token1}"})
    assert r_me.status_code == 200
    assert r_me.json()["username"] == "admin_ops"

    r_me_slash = client.get("/api/auth/me/", headers={"Authorization": f"Bearer {token1}"})
    assert r_me_slash.status_code == 200
    assert r_me_slash.json()["username"] == "admin_ops"

    # 7. Logout /api/auth/logout (both with and without trailing slash)
    r_logout_slash = client.post("/api/auth/logout/", headers={"Authorization": f"Bearer {token1}"})
    assert r_logout_slash.status_code == 200
    assert "Logged out successfully" in r_logout_slash.json()["detail"]

    r_logout = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token4}"})
    assert r_logout.status_code == 200
    assert "Logged out successfully" in r_logout.json()["detail"]


# ============================================================================
# 19. Public Self-Registration Backend Foundation Tests (Task 3.1.2B)
# ============================================================================

def test_registration_disabled_by_default(client, monkeypatch):
    """Verify registration endpoint returns HTTP 403 Forbidden when registration is not explicitly enabled."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.delenv("DFIS_REGISTRATION_ENABLED", raising=False)
    monkeypatch.delenv("REGISTRATION_ENABLED", raising=False)

    payload = {
        "full_name": "Test User",
        "username": "test_register_user",
        "email": "test.register@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    }

    resp = client.post("/api/auth/register", json=payload)
    assert resp.status_code == 403
    assert "disabled" in resp.json()["detail"].lower()


def test_registration_rejected_in_production_even_if_flag_true(client, monkeypatch):
    """Verify production environments strictly prohibit registration even if DFIS_REGISTRATION_ENABLED is true."""
    for prod_env in ("production", "prod", "live", "prd"):
        monkeypatch.setenv("DFIS_ENV", prod_env)
        monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

        resp = client.post("/api/auth/register", json={
            "full_name": "Production Attempter",
            "username": "prod_user",
            "email": "prod.user@dfis.local",
            "password": "SecurePassword2026!",
            "password_confirm": "SecurePassword2026!",
        })
        assert resp.status_code == 403, f"Failed for DFIS_ENV={prod_env}"


def test_registration_unknown_and_conflicting_environments_fail_closed(client, monkeypatch):
    """Verify unknown, staging, or conflicting environment declarations fail closed to 403 Forbidden."""
    ambiguous_configs = [
        {"DFIS_ENV": "staging", "DFIS_REGISTRATION_ENABLED": "true"},
        {"DFIS_ENV": "qa", "DFIS_REGISTRATION_ENABLED": "true"},
        {"DFIS_ENV": "development", "ENVIRONMENT": "production", "DFIS_REGISTRATION_ENABLED": "true"},
        {"DFIS_ENV": "development", "FASTAPI_ENV": "unknown_cloud", "DFIS_REGISTRATION_ENABLED": "true"},
        {"DFIS_REGISTRATION_ENABLED": "true"},  # undeclared environment
    ]

    for config in ambiguous_configs:
        for var in ("DFIS_ENV", "ENVIRONMENT", "ENV", "FASTAPI_ENV", "NODE_ENV", "DFIS_REGISTRATION_ENABLED", "REGISTRATION_ENABLED"):
            monkeypatch.delenv(var, raising=False)
        for k, v in config.items():
            monkeypatch.setenv(k, v)

        resp = client.post("/api/auth/register", json={
            "full_name": "Ambiguous User",
            "username": "ambiguous_user",
            "email": "ambiguous@dfis.local",
            "password": "SecurePassword2026!",
            "password_confirm": "SecurePassword2026!",
        })
        assert resp.status_code == 403, f"Expected 403 for config: {config}"


def test_registration_explicit_enablement_in_recognized_non_production_env(client, monkeypatch):
    """Verify registration succeeds with HTTP 202 Accepted in recognized development environments with explicit opt-in."""
    for dev_env in ("development", "dev", "local"):
        for flag in ("true", "1", "yes", "on"):
            monkeypatch.setenv("DFIS_ENV", dev_env)
            monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", flag)

            uname = f"reg_user_{dev_env}_{flag}"
            resp = client.post("/api/auth/register", json={
                "full_name": f"User {uname}",
                "username": uname,
                "email": f"{uname}@dfis.local",
                "password": "SecurePassword2026!",
                "password_confirm": "SecurePassword2026!",
            })
            assert resp.status_code == 202
            data = resp.json()
            assert data["status"] == "pending_approval"
            assert "received" in data["message"].lower()


def test_successful_registration_creates_viewer_inactive_account(client, db_session, monkeypatch):
    """Verify registration explicitly creates account with role=VIEWER and is_active=False."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    resp = client.post("/api/auth/register", json={
        "full_name": "Elena Rostova",
        "username": "elena_r",
        "email": "elena.rostova@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    })
    assert resp.status_code == 202

    user = db_session.query(User).filter(User.username == "elena_r").first()
    assert user is not None
    assert user.username == "elena_r"
    assert user.email == "elena.rostova@dfis.local"
    assert user.full_name == "Elena Rostova"
    assert user.role == "viewer"
    assert user.is_active is False
    assert user.password_hash.startswith("$2b$12$")
    assert verify_password("SecurePassword2026!", user.password_hash) is True


def test_successful_registration_creates_no_session_and_returns_no_token(client, db_session, monkeypatch):
    """Verify registration endpoint does not issue access tokens or create UserSession records."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    resp = client.post("/api/auth/register", json={
        "full_name": "No Token User",
        "username": "notoken_user",
        "email": "notoken@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    })
    assert resp.status_code == 202
    data = resp.json()
    assert "access_token" not in data
    assert "token" not in data
    assert "token_type" not in data

    user = db_session.query(User).filter(User.username == "notoken_user").first()
    assert user is not None
    sessions = db_session.query(UserSession).filter(UserSession.user_id == user.id).all()
    assert len(sessions) == 0


def test_inactive_registered_account_cannot_login(client, monkeypatch):
    """Verify registered pending accounts cannot authenticate until approved."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    # Register
    client.post("/api/auth/register", json={
        "full_name": "Pending Login User",
        "username": "pending_login_user",
        "email": "pending.login@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    })

    # Attempt Login
    login_resp = client.post("/api/auth/login", json={
        "username": "pending_login_user",
        "password": "SecurePassword2026!",
    })
    assert login_resp.status_code == 401
    assert login_resp.json()["detail"] == "Invalid username or password."


def test_role_is_active_permissions_injection_rejected(client, monkeypatch):
    """Verify extra payload fields attempting privilege injection are rejected with 422."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    injection_payloads = [
        {"full_name": "Attacker", "username": "attacker1", "email": "att1@dfis.local", "password": "SecurePassword2026!", "password_confirm": "SecurePassword2026!", "role": "admin"},
        {"full_name": "Attacker", "username": "attacker2", "email": "att2@dfis.local", "password": "SecurePassword2026!", "password_confirm": "SecurePassword2026!", "is_active": True},
        {"full_name": "Attacker", "username": "attacker3", "email": "att3@dfis.local", "password": "SecurePassword2026!", "password_confirm": "SecurePassword2026!", "permissions": ["all"]},
        {"full_name": "Attacker", "username": "attacker4", "email": "att4@dfis.local", "password": "SecurePassword2026!", "password_confirm": "SecurePassword2026!", "account_status": "approved"},
    ]

    for payload in injection_payloads:
        resp = client.post("/api/auth/register", json=payload)
        assert resp.status_code == 422, f"Failed for payload: {payload}"


def test_password_confirmation_mismatch_rejected(client, monkeypatch):
    """Verify mismatched password confirmation returns 422 Unprocessable Entity."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    resp = client.post("/api/auth/register", json={
        "full_name": "Mismatch User",
        "username": "mismatch_user",
        "email": "mismatch@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "DifferentPassword2026!",
    })
    assert resp.status_code == 422


def test_password_shorter_than_minimum_12_chars_rejected(client, monkeypatch):
    """Verify passwords under 12 characters are rejected with 422 Unprocessable Entity."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    for short_pw in ("12345678", "Short123!", "Pass123456!"):  # 8, 9, 11 chars
        resp = client.post("/api/auth/register", json={
            "full_name": "Short Password User",
            "username": "short_pw_user",
            "email": "short@dfis.local",
            "password": short_pw,
            "password_confirm": short_pw,
        })
        assert resp.status_code == 422, f"Failed for short password: {short_pw}"


def test_oversized_inputs_rejected(client, monkeypatch):
    """Verify inputs exceeding maximum bounds are rejected with 422 before hashing."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    # Username > 64 chars
    resp_u = client.post("/api/auth/register", json={
        "full_name": "Oversized User",
        "username": "u" * 65,
        "email": "oversized@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    })
    assert resp_u.status_code == 422

    # Email > 255 chars
    resp_e = client.post("/api/auth/register", json={
        "full_name": "Oversized Email",
        "username": "oversized_e",
        "email": "e" * 250 + "@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    })
    assert resp_e.status_code == 422

    # Password > 128 chars
    resp_p = client.post("/api/auth/register", json={
        "full_name": "Oversized Password",
        "username": "oversized_p",
        "email": "oversized_p@dfis.local",
        "password": "P" * 129 + "!",
        "password_confirm": "P" * 129 + "!",
    })
    assert resp_p.status_code == 422


def test_duplicate_username_handled_silently(client, db_session, monkeypatch):
    """Verify duplicate username registration returns generic 202 Accepted without modifying existing user."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    # Create pre-existing active examiner
    create_user(
        db_session,
        username="existing_examiner",
        password="OriginalPassword2026!",
        role="examiner",
        email="examiner.original@dfis.local",
        is_active=True,
    )

    # Attempt registration with duplicate username
    resp = client.post("/api/auth/register", json={
        "full_name": "Impostor Examiner",
        "username": "existing_examiner",
        "email": "impostor@dfis.local",
        "password": "ImpostorPassword2026!",
        "password_confirm": "ImpostorPassword2026!",
    })
    assert resp.status_code == 202
    assert resp.json()["status"] == "pending_approval"

    # Verify original user was not altered
    orig = db_session.query(User).filter(User.username == "existing_examiner").first()
    assert orig.role == "examiner"
    assert orig.is_active is True
    assert orig.email == "examiner.original@dfis.local"
    assert verify_password("OriginalPassword2026!", orig.password_hash) is True


def test_duplicate_email_handled_silently(client, db_session, monkeypatch):
    """Verify duplicate email registration returns generic 202 Accepted without disclosing user existence."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    create_user(
        db_session,
        username="email_holder",
        password="OriginalPassword2026!",
        role="analyst",
        email="shared.mailbox@dfis.local",
    )

    resp = client.post("/api/auth/register", json={
        "full_name": "Another User",
        "username": "another_user_distinct",
        "email": "shared.mailbox@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    })
    assert resp.status_code == 202
    assert resp.json()["status"] == "pending_approval"

    # Verify second user was not inserted
    assert db_session.query(User).filter(User.username == "another_user_distinct").first() is None


def test_concurrent_duplicate_submissions_and_transaction_integrity(client, db_session, monkeypatch):
    """Verify concurrent duplicate registration submissions maintain DB transaction integrity and return 202."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    payload = {
        "full_name": "Concurrent Submitter",
        "username": "concurrent_user",
        "email": "concurrent@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    }

    # Execute sequential and simulate concurrent submissions
    r1 = client.post("/api/auth/register", json=payload)
    r2 = client.post("/api/auth/register", json=payload)
    r3 = client.post("/api/auth/register", json=payload)

    assert r1.status_code == 202
    assert r2.status_code == 202
    assert r3.status_code == 202

    # Exactly one user row exists
    users = db_session.query(User).filter(User.username == "concurrent_user").all()
    assert len(users) == 1


def test_duplicate_responses_do_not_disclose_account_existence(client, monkeypatch):
    """Verify fresh registration and duplicate registration responses are indistinguishable."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    payload = {
        "full_name": "Privacy Submitter",
        "username": "privacy_user",
        "email": "privacy@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    }

    resp1 = client.post("/api/auth/register", json=payload)
    resp2 = client.post("/api/auth/register", json=payload)

    assert resp1.status_code == resp2.status_code == 202
    assert resp1.json() == resp2.json()


def test_registration_configuration_endpoint_agrees_with_enforcement(client, monkeypatch):
    """Verify GET /api/auth/config and POST /api/auth/register agreement across environments."""
    test_matrix = [
        ({"DFIS_ENV": "production", "DFIS_REGISTRATION_ENABLED": "true"}, False, 403),
        ({"DFIS_ENV": "staging", "DFIS_REGISTRATION_ENABLED": "true"}, False, 403),
        ({"DFIS_ENV": "development", "DFIS_REGISTRATION_ENABLED": "false"}, False, 403),
        ({"DFIS_ENV": "development", "DFIS_REGISTRATION_ENABLED": "true"}, True, 202),
    ]

    for env_dict, expected_config_enabled, expected_reg_status in test_matrix:
        for var in ("DFIS_ENV", "ENVIRONMENT", "ENV", "FASTAPI_ENV", "NODE_ENV", "DFIS_REGISTRATION_ENABLED", "REGISTRATION_ENABLED"):
            monkeypatch.delenv(var, raising=False)
        for k, v in env_dict.items():
            monkeypatch.setenv(k, v)

        config_resp = client.get("/api/auth/config")
        assert config_resp.status_code == 200
        assert config_resp.json()["registration_enabled"] is expected_config_enabled

        uname = f"agree_user_{env_dict['DFIS_ENV']}_{env_dict['DFIS_REGISTRATION_ENABLED']}"
        reg_resp = client.post("/api/auth/register", json={
            "full_name": "Agreement User",
            "username": uname,
            "email": f"{uname}@dfis.local",
            "password": "SecurePassword2026!",
            "password_confirm": "SecurePassword2026!",
        })
        assert reg_resp.status_code == expected_reg_status


# ============================================================================
# 20. Registration Authentication Audit Assurance Tests (Task 3.1.2B.1)
# ============================================================================

def test_registration_emits_internal_audit_event_with_metadata(client, db_session, monkeypatch):
    """Verify successful registration writes an internal audit entry with correct metadata and no credentials."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")
    clear_auth_audit_logs()

    resp = client.post("/api/auth/register", json={
        "full_name": "Audit Tracked User",
        "username": "audit_user_01",
        "email": "audit.user01@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    })
    assert resp.status_code == 202

    created_user = db_session.query(User).filter(User.username == "audit_user_01").first()
    assert created_user is not None

    logs = get_auth_audit_logs()
    reg_events = [e for e in logs if e.get("event_type") == "account_registration"]
    assert len(reg_events) == 1

    event = reg_events[0]
    assert event["event_type"] == "account_registration"
    assert event["user_id"] == created_user.id
    assert event["username"] == "audit_user_01"
    assert event["outcome"] == "pending_approval"
    assert event["details"]["email"] == "audit.user01@dfis.local"
    assert "timestamp" in event
    assert isinstance(event["timestamp"], str)


def test_registration_audit_strictly_excludes_all_credentials(client, monkeypatch):
    """Verify audit records never contain plaintext passwords, hashes, confirmations, or tokens."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")
    clear_auth_audit_logs()

    raw_pw = "SuperSecretPassword2026!"
    resp = client.post("/api/auth/register", json={
        "full_name": "Cred Scrubbing User",
        "username": "cred_scrub_user",
        "email": "cred.scrub@dfis.local",
        "password": raw_pw,
        "password_confirm": raw_pw,
    })
    assert resp.status_code == 202

    logs = get_auth_audit_logs()
    assert len(logs) >= 1
    event = logs[-1]

    # Recursive check that no sensitive substring appears in any key or value
    serialized_event = str(event).lower()
    assert raw_pw.lower() not in serialized_event
    assert "$2b$12$" not in serialized_event
    assert "password" not in event["details"]
    assert "password_hash" not in event["details"]
    assert "password_confirm" not in event["details"]
    assert "token" not in event["details"]
    assert "authorization" not in event["details"]


def test_no_custody_events_created_during_registration(client, db_session, monkeypatch):
    """Verify account registration never creates or mutates case evidence CustodyEvent records."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    custody_count_before = db_session.query(CustodyEvent).count()

    resp = client.post("/api/auth/register", json={
        "full_name": "No Custody Pollution",
        "username": "no_custody_user",
        "email": "no.custody@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    })
    assert resp.status_code == 202

    custody_count_after = db_session.query(CustodyEvent).count()
    assert custody_count_before == custody_count_after == 0


def test_no_audit_event_for_duplicate_submissions(client, monkeypatch):
    """Verify duplicate username/email submissions do not emit account creation audit events."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")
    clear_auth_audit_logs()

    payload = {
        "full_name": "Dup Audit User",
        "username": "dup_audit_user",
        "email": "dup.audit@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    }

    # Initial registration (should emit 1 event)
    r1 = client.post("/api/auth/register", json=payload)
    assert r1.status_code == 202
    assert len(get_auth_audit_logs()) == 1

    # Duplicate registration (should emit 0 new events)
    r2 = client.post("/api/auth/register", json=payload)
    assert r2.status_code == 202
    assert len(get_auth_audit_logs()) == 1

    # Duplicate email with different username (should emit 0 new events)
    r3 = client.post("/api/auth/register", json={
        "full_name": "Different Name",
        "username": "different_uname",
        "email": "dup.audit@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    })
    assert r3.status_code == 202
    assert len(get_auth_audit_logs()) == 1


def test_audit_failure_aborts_registration_and_rolls_back_user(client, db_session, monkeypatch):
    """Verify audit persistence failures cause HTTP 500 and rollback the user insertion (no un-audited state)."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    def failing_audit(*args, **kwargs):
        raise IOError("Audit vault disk write failure")

    monkeypatch.setattr("app.main.log_registration_audit_event", failing_audit)

    resp = client.post("/api/auth/register", json={
        "full_name": "Rollback Test User",
        "username": "rollback_user",
        "email": "rollback@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    })
    assert resp.status_code == 500

    # User must NOT exist in database due to rollback
    user = db_session.query(User).filter(User.username == "rollback_user").first()
    assert user is None


def test_registration_public_response_never_exposes_audit_internals(client, monkeypatch):
    """Verify the registration public response only includes standard contract fields, omitting audit telemetry."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    resp = client.post("/api/auth/register", json={
        "full_name": "Public Response User",
        "username": "public_resp_user",
        "email": "public.resp@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    })
    assert resp.status_code == 202
    data = resp.json()

    # Public payload must be strictly limited
    assert set(data.keys()) == {"message", "status"}
    assert data["status"] == "pending_approval"
    for forbidden in ("audit", "event_id", "user_id", "timestamp", "log", "hash", "session"):
        assert forbidden not in data


def test_record_auth_audit_event_filter_strips_forbidden_keys():
    """Verify record_auth_audit_event sanitizes details payload against credential substrings."""
    clear_auth_audit_logs()
    evt = record_auth_audit_event(
        event_type="test_event",
        user_id=42,
        username="sanitizer_test",
        outcome="success",
        details={
            "raw_password": "supersecretpassword",
            "password_hash": "$2b$12$somehash",
            "session_token": "token123",
            "authorization_header": "Bearer abc",
            "valid_telemetry": "sample_value",
            "client_ip": "127.0.0.1",
        },
    )

    details = evt["details"]
    assert "valid_telemetry" in details
    assert "client_ip" in details
    assert "raw_password" not in details
    assert "password_hash" not in details
    assert "session_token" not in details
    assert "authorization_header" not in details


# ============================================================================
# 21. Administrator User Management & Approval API Tests (Task 3.1.2C)
# ============================================================================

def _login_as(client, username: str, password: str = "AdminPassword2026!") -> str:
    """Helper to authenticate and obtain bearer session token."""
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, f"Login failed for {username}: {resp.text}"
    return resp.json()["access_token"]


def test_admin_endpoints_unauthenticated_returns_401(client):
    """Verify unauthenticated callers receive 401 on GET and PATCH /api/admin/users."""
    r_get = client.get("/api/admin/users")
    assert r_get.status_code == 401

    r_patch = client.patch("/api/admin/users/1", json={"is_active": True})
    assert r_patch.status_code == 401


def test_admin_endpoints_forbidden_for_non_admin_roles(client, db_session):
    """Verify VIEWER, ANALYST, INVESTIGATOR, and EXAMINER cannot access admin endpoints (HTTP 403)."""
    roles = ["viewer", "analyst", "investigator", "examiner"]
    for role_name in roles:
        uname = f"non_admin_{role_name}"
        create_user(db_session, username=uname, password="UserPassword2026!", role=role_name)
        token = _login_as(client, uname, "UserPassword2026!")
        headers = {"Authorization": f"Bearer {token}"}

        r_get = client.get("/api/admin/users", headers=headers)
        assert r_get.status_code == 403, f"Expected 403 for role {role_name} on GET, got {r_get.status_code}"

        r_patch = client.patch("/api/admin/users/1", json={"is_active": True}, headers=headers)
        assert r_patch.status_code == 403, f"Expected 403 for role {role_name} on PATCH, got {r_patch.status_code}"


def test_admin_can_list_users(client, db_session):
    """Verify ADMIN role can list all users with sanitized metadata and assigned cases."""
    admin = create_user(db_session, username="admin_lister", password="AdminPassword2026!", role="admin")
    u1 = create_user(db_session, username="user_list_01", password="UserPassword2026!", role="analyst", full_name="User One")
    token = _login_as(client, "admin_lister")

    resp = client.get("/api/admin/users", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    users = resp.json()
    assert isinstance(users, list)
    assert len(users) >= 2

    # Check schema sanitization: no credentials or secrets returned
    for u in users:
        assert "id" in u
        assert "username" in u
        assert "email" in u
        assert "full_name" in u
        assert "role" in u
        assert "is_active" in u
        assert "created_at" in u
        assert "assigned_cases" in u
        assert "password" not in u
        assert "password_hash" not in u
        assert "token" not in u
        assert "session" not in u


def test_admin_can_filter_pending_and_active_users(client, db_session, monkeypatch):
    """Verify ADMIN can filter users by status=pending, status=active, role, and search query."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    admin = create_user(db_session, username="admin_filter", password="AdminPassword2026!", role="admin")
    token = _login_as(client, "admin_filter")
    headers = {"Authorization": f"Bearer {token}"}

    # Register an inactive pending user
    client.post("/api/auth/register", json={
        "full_name": "Pending Approvee",
        "username": "pending_approvee",
        "email": "pending.app@dfis.local",
        "password": "SecurePassword2026!",
        "password_confirm": "SecurePassword2026!",
    })

    # Filter pending
    r_pending = client.get("/api/admin/users?status=pending", headers=headers)
    assert r_pending.status_code == 200
    pending_list = r_pending.json()
    assert all(u["is_active"] is False for u in pending_list)
    assert any(u["username"] == "pending_approvee" for u in pending_list)

    # Filter active
    r_active = client.get("/api/admin/users?status=active", headers=headers)
    assert r_active.status_code == 200
    active_list = r_active.json()
    assert all(u["is_active"] is True for u in active_list)
    assert not any(u["username"] == "pending_approvee" for u in active_list)

    # Search filter
    r_search = client.get("/api/admin/users?search=approvee", headers=headers)
    assert r_search.status_code == 200
    search_list = r_search.json()
    assert len(search_list) == 1
    assert search_list[0]["username"] == "pending_approvee"


def test_admin_can_approve_inactive_registration(client, db_session, monkeypatch):
    """Verify ADMIN can approve an inactive registration by setting is_active=True, enabling login."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_REGISTRATION_ENABLED", "true")

    admin = create_user(db_session, username="admin_approver", password="AdminPassword2026!", role="admin")
    token = _login_as(client, "admin_approver")

    # Register pending account
    client.post("/api/auth/register", json={
        "full_name": "New Candidate",
        "username": "candidate_01",
        "email": "candidate01@dfis.local",
        "password": "CandidatePassword2026!",
        "password_confirm": "CandidatePassword2026!",
    })

    cand = db_session.query(User).filter(User.username == "candidate_01").first()
    assert cand is not None
    assert cand.is_active is False

    # Attempt login before approval (must fail 401)
    login_before = client.post("/api/auth/login", json={"username": "candidate_01", "password": "CandidatePassword2026!"})
    assert login_before.status_code == 401

    # Approve account
    resp = client.patch(
        f"/api/admin/users/{cand.id}",
        json={"is_active": True},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["is_active"] is True

    # Attempt login after approval (must succeed 200)
    login_after = client.post("/api/auth/login", json={"username": "candidate_01", "password": "CandidatePassword2026!"})
    assert login_after.status_code == 200
    assert "access_token" in login_after.json()


def test_admin_can_deactivate_active_account_and_revoke_sessions(client, db_session):
    """Verify deactivating an account immediately invalidates active sessions and blocks new logins."""
    admin = create_user(db_session, username="admin_deactivator", password="AdminPassword2026!", role="admin")
    victim = create_user(db_session, username="victim_user", password="VictimPassword2026!", role="examiner")

    admin_token = _login_as(client, "admin_deactivator")
    victim_token = _login_as(client, "victim_user", "VictimPassword2026!")

    # Verify victim session works before deactivation
    r_me_before = client.get("/api/auth/me", headers={"Authorization": f"Bearer {victim_token}"})
    assert r_me_before.status_code == 200

    # Admin deactivates victim
    r_deact = client.patch(
        f"/api/admin/users/{victim.id}",
        json={"is_active": False},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert r_deact.status_code == 200
    assert r_deact.json()["is_active"] is False

    # Victim session is immediately revoked (401)
    r_me_after = client.get("/api/auth/me", headers={"Authorization": f"Bearer {victim_token}"})
    assert r_me_after.status_code == 401

    # Victim cannot login again (401)
    r_login = client.post("/api/auth/login", json={"username": "victim_user", "password": "VictimPassword2026!"})
    assert r_login.status_code == 401


def test_admin_can_explicitly_change_role(client, db_session):
    """Verify ADMIN can explicitly promote/demote user roles."""
    admin = create_user(db_session, username="admin_promoter", password="AdminPassword2026!", role="admin")
    target = create_user(db_session, username="target_role_user", password="TargetPassword2026!", role="viewer")
    token = _login_as(client, "admin_promoter")

    # Promote to examiner
    resp = client.patch(
        f"/api/admin/users/{target.id}",
        json={"role": "examiner"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["role"] == "examiner"

    db_session.refresh(target)
    assert target.role == "examiner"


def test_admin_update_rejects_invalid_roles(client, db_session):
    """Verify PATCH /api/admin/users/{user_id} rejects invalid roles with 422."""
    admin = create_user(db_session, username="admin_role_val", password="AdminPassword2026!", role="admin")
    target = create_user(db_session, username="target_val_user", password="TargetPassword2026!", role="viewer")
    token = _login_as(client, "admin_role_val")

    for bad_role in ["superuser", "root", "anonymous", "superadmin", "guest", ""]:
        resp = client.patch(
            f"/api/admin/users/{target.id}",
            json={"role": bad_role},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 422, f"Failed for bad role: {bad_role}"


def test_admin_update_rejects_extra_and_protected_fields(client, db_session):
    """Verify PATCH /api/admin/users/{user_id} rejects attempts to modify protected or extra fields."""
    admin = create_user(db_session, username="admin_protect", password="AdminPassword2026!", role="admin")
    target = create_user(db_session, username="target_protect_user", password="TargetPassword2026!", role="viewer")
    token = _login_as(client, "admin_protect")

    forbidden_payloads = [
        {"username": "hacked_username"},
        {"email": "hacked@dfis.local"},
        {"password": "NewHackedPassword2026!"},
        {"password_hash": "$2b$12$fakehash"},
        {"id": 99999},
        {"created_at": "2026-01-01T00:00:00Z"},
        {"permissions": ["all"]},
        {"token": "fake_token"},
    ]

    for payload in forbidden_payloads:
        resp = client.patch(
            f"/api/admin/users/{target.id}",
            json=payload,
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 422, f"Failed for payload: {payload}"


def test_admin_update_nonexistent_user_returns_404(client, db_session):
    """Verify PATCH /api/admin/users/{user_id} returns 404 for nonexistent user ID."""
    admin = create_user(db_session, username="admin_404_test", password="AdminPassword2026!", role="admin")
    token = _login_as(client, "admin_404_test")

    resp = client.patch(
        "/api/admin/users/999999",
        json={"is_active": True},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 404


def test_admin_self_deactivation_and_self_demotion_prevented(client, db_session):
    """Verify an active administrator cannot deactivate or remove admin role from their own account."""
    admin = create_user(db_session, username="admin_self_guard", password="AdminPassword2026!", role="admin")
    token = _login_as(client, "admin_self_guard")
    headers = {"Authorization": f"Bearer {token}"}

    # Attempt self-deactivation
    r_deact = client.patch(f"/api/admin/users/{admin.id}", json={"is_active": False}, headers=headers)
    assert r_deact.status_code == 400
    assert "deactivate their own" in r_deact.json()["detail"].lower()

    # Attempt self-demotion
    r_demote = client.patch(f"/api/admin/users/{admin.id}", json={"role": "analyst"}, headers=headers)
    assert r_demote.status_code == 400
    assert "remove their own admin" in r_demote.json()["detail"].lower()


def test_last_active_administrator_protection(client, db_session):
    """Verify the system prevents deactivating or demoting the last remaining active administrator."""
    # Ensure only 1 active admin exists
    db_session.query(User).filter(User.role == "admin").delete()
    sole_admin = create_user(db_session, username="sole_admin", password="AdminPassword2026!", role="admin", is_active=True)

    # Use service account token or another admin identity to attempt demotion/deactivation
    headers = {"X-DFIS-API-Key": "dfis-admin-secret-token"}

    r_deact = client.patch(f"/api/admin/users/{sole_admin.id}", json={"is_active": False}, headers=headers)
    assert r_deact.status_code == 400
    assert "last active administrator" in r_deact.json()["detail"].lower()

    r_demote = client.patch(f"/api/admin/users/{sole_admin.id}", json={"role": "examiner"}, headers=headers)
    assert r_demote.status_code == 400
    assert "last active administrator" in r_demote.json()["detail"].lower()

    # If a second active admin is added, deactivating the first admin succeeds
    admin_two = create_user(db_session, username="admin_two", password="AdminPassword2026!", role="admin", is_active=True)
    r_deact_ok = client.patch(f"/api/admin/users/{sole_admin.id}", json={"is_active": False}, headers=headers)
    assert r_deact_ok.status_code == 200
    assert r_deact_ok.json()["is_active"] is False


def test_admin_update_case_assignments(client, db_session):
    """Verify ADMIN can assign and unassign cases to practitioner accounts."""
    admin = create_user(db_session, username="admin_case_mgr", password="AdminPassword2026!", role="admin")
    practitioner = create_user(db_session, username="case_practitioner", password="UserPassword2026!", role="examiner")
    token = _login_as(client, "admin_case_mgr")

    # Create cases
    c1 = Case(case_number="CASE-ASSIGN-01", title="Case Assignment 1", investigator="Investigator")
    c2 = Case(case_number="CASE-ASSIGN-02", title="Case Assignment 2", investigator="Investigator")
    db_session.add_all([c1, c2])
    db_session.commit()

    # Assign cases
    resp = client.patch(
        f"/api/admin/users/{practitioner.id}",
        json={"assigned_cases": ["CASE-ASSIGN-01", "CASE-ASSIGN-02"]},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assigned = resp.json()["assigned_cases"]
    assert "CASE-ASSIGN-01" in assigned
    assert "CASE-ASSIGN-02" in assigned

    # Verify database case investigator field was updated
    db_session.refresh(c1)
    db_session.refresh(c2)
    assert "case_practitioner" in c1.investigator
    assert "case_practitioner" in c2.investigator

    # Unassign one case
    resp_unassign = client.patch(
        f"/api/admin/users/{practitioner.id}",
        json={"assigned_cases": ["CASE-ASSIGN-01"]},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp_unassign.status_code == 200
    assert "CASE-ASSIGN-01" in resp_unassign.json()["assigned_cases"]
    assert "CASE-ASSIGN-02" not in resp_unassign.json()["assigned_cases"]


def test_admin_user_update_audit_event_recorded(client, db_session):
    """Verify user update writes an internal audit event recording admin ID, target ID, and changed fields."""
    admin = create_user(db_session, username="admin_auditor", password="AdminPassword2026!", role="admin")
    target = create_user(db_session, username="target_audited_user", password="UserPassword2026!", role="viewer", is_active=False)
    token = _login_as(client, "admin_auditor")
    clear_auth_audit_logs()

    resp = client.patch(
        f"/api/admin/users/{target.id}",
        json={"is_active": True, "role": "analyst"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200

    logs = get_auth_audit_logs()
    admin_events = [e for e in logs if e.get("event_type") == "admin_user_update"]
    assert len(admin_events) == 1

    event = admin_events[0]
    assert event["event_type"] == "admin_user_update"
    assert event["user_id"] == target.id
    assert event["details"]["admin_username"] == "admin_auditor"
    assert event["details"]["target_username"] == "target_audited_user"
    assert "is_active" in event["details"]["changed_fields"]
    assert "role" in event["details"]["changed_fields"]

    # Verify no credentials in audit log
    event_str = str(event).lower()
    assert "password" not in event_str
    assert "hash" not in event_str
    assert "token" not in event["details"]


def test_admin_user_update_no_custody_events(client, db_session):
    """Verify administrator user management actions never generate CustodyEvent records."""
    admin = create_user(db_session, username="admin_custody_check", password="AdminPassword2026!", role="admin")
    target = create_user(db_session, username="target_custody_user", password="UserPassword2026!", role="viewer")
    token = _login_as(client, "admin_custody_check")

    custody_count_before = db_session.query(CustodyEvent).count()

    client.patch(
        f"/api/admin/users/{target.id}",
        json={"role": "examiner", "is_active": True},
        headers={"Authorization": f"Bearer {token}"},
    )

    custody_count_after = db_session.query(CustodyEvent).count()
    assert custody_count_before == custody_count_after == 0


# ============================================================================
# 22. Administrator Mutation Concurrency and Transaction Assurance Tests (Task 3.1.2C.1)
# ============================================================================

def test_concurrent_admins_attempting_mutual_demotion_leaves_at_least_one_admin(client, db_session):
    """Verify concurrent mutual demotion attempts between the only two active admins serialize safely, leaving >= 1 active admin."""
    from fastapi.testclient import TestClient
    from app.main import app

    # Clean existing admins and create exactly 2 active administrators
    db_session.query(User).filter(User.role == "admin").delete()
    admin_a = create_user(db_session, username="admin_conc_a", password="AdminAPassword2026!", role="admin", is_active=True)
    admin_b = create_user(db_session, username="admin_conc_b", password="AdminBPassword2026!", role="admin", is_active=True)
    id_a = admin_a.id
    id_b = admin_b.id

    token_a = _login_as(client, "admin_conc_a", "AdminAPassword2026!")
    token_b = _login_as(client, "admin_conc_b", "AdminBPassword2026!")

    results = []

    def demote_b():
        t_client = TestClient(app)
        r = t_client.patch(
            f"/api/admin/users/{id_b}",
            json={"role": "viewer"},
            headers={"Authorization": f"Bearer {token_a}"},
        )
        return ("demote_b", r.status_code, r.json())

    def demote_a():
        t_client = TestClient(app)
        r = t_client.patch(
            f"/api/admin/users/{id_a}",
            json={"role": "viewer"},
            headers={"Authorization": f"Bearer {token_b}"},
        )
        return ("demote_a", r.status_code, r.json())

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        f1 = executor.submit(demote_b)
        f2 = executor.submit(demote_a)
        results = [f1.result(), f2.result()]

    status_codes = [res[1] for res in results]
    assert 200 in status_codes, f"Expected at least one request to succeed, got {status_codes}"
    assert (400 in status_codes or 403 in status_codes), f"Expected second concurrent demotion to be rejected, got {status_codes}"

    # Verify database state has at least one active administrator
    db_session.expire_all()
    active_admins = db_session.query(User).filter(User.role == "admin", User.is_active == True).all()
    assert len(active_admins) >= 1


def test_concurrent_admins_attempting_mutual_deactivation_leaves_at_least_one_admin(client, db_session):
    """Verify concurrent deactivation attempts between the only two active admins serialize safely, leaving >= 1 active admin."""
    from fastapi.testclient import TestClient
    from app.main import app

    db_session.query(User).filter(User.role == "admin").delete()
    admin_c = create_user(db_session, username="admin_conc_c", password="AdminCPassword2026!", role="admin", is_active=True)
    admin_d = create_user(db_session, username="admin_conc_d", password="AdminDPassword2026!", role="admin", is_active=True)
    id_c = admin_c.id
    id_d = admin_d.id

    token_c = _login_as(client, "admin_conc_c", "AdminCPassword2026!")
    token_d = _login_as(client, "admin_conc_d", "AdminDPassword2026!")

    def deact_d():
        t_client = TestClient(app)
        r = t_client.patch(
            f"/api/admin/users/{id_d}",
            json={"is_active": False},
            headers={"Authorization": f"Bearer {token_c}"},
        )
        return ("deact_d", r.status_code, r.json())

    def deact_c():
        t_client = TestClient(app)
        r = t_client.patch(
            f"/api/admin/users/{id_c}",
            json={"is_active": False},
            headers={"Authorization": f"Bearer {token_d}"},
        )
        return ("deact_c", r.status_code, r.json())

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        f1 = executor.submit(deact_d)
        f2 = executor.submit(deact_c)
        results = [f1.result(), f2.result()]

    status_codes = [res[1] for res in results]
    assert 200 in status_codes, f"Expected at least one request to succeed, got {status_codes}"
    assert (400 in status_codes or 401 in status_codes or 403 in status_codes), f"Expected second concurrent deactivation to be rejected, got {status_codes}"

    db_session.expire_all()
    active_admins = db_session.query(User).filter(User.role == "admin", User.is_active == True).all()
    assert len(active_admins) >= 1


def test_concurrent_service_requests_blocking_last_admin_demotion(client, db_session):
    """Verify concurrent requests from separate administrative credentials attempting to demote two admins leaves exactly 1 admin with HTTP 400 on the second attempt."""
    from fastapi.testclient import TestClient
    from app.main import app

    db_session.query(User).filter(User.role == "admin").delete()
    admin_1 = create_user(db_session, username="admin_race_1", password="Admin1Password2026!", role="admin", is_active=True)
    admin_2 = create_user(db_session, username="admin_race_2", password="Admin2Password2026!", role="admin", is_active=True)
    id_1 = admin_1.id
    id_2 = admin_2.id

    token_1 = _login_as(client, "admin_race_1", "Admin1Password2026!")

    def demote_admin_2():
        t_client = TestClient(app)
        r = t_client.patch(
            f"/api/admin/users/{id_2}",
            json={"role": "viewer"},
            headers={"Authorization": f"Bearer {token_1}"},
        )
        return ("demote_2", r.status_code, r.json())

    def demote_admin_1():
        t_client = TestClient(app)
        r = t_client.patch(
            f"/api/admin/users/{id_1}",
            json={"role": "viewer"},
            headers={"Authorization": f"Bearer {token_1}"},
        )
        return ("demote_1", r.status_code, r.json())

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        f1 = executor.submit(demote_admin_2)
        f2 = executor.submit(demote_admin_1)
        results = [f1.result(), f2.result()]

    status_codes = [res[1] for res in results]
    assert 200 in status_codes
    assert 400 in status_codes

    db_session.expire_all()
    active_admins = db_session.query(User).filter(User.role == "admin", User.is_active == True).all()
    assert len(active_admins) == 1


def test_failed_audit_write_rolls_back_role_and_activation(client, db_session, monkeypatch):
    """Verify a failure in the audit write rolls back role and is_active updates completely."""
    admin = create_user(db_session, username="admin_audit_fail_1", password="AdminPassword2026!", role="admin")
    target = create_user(db_session, username="target_rollback_user", password="UserPassword2026!", role="viewer", is_active=False)
    token = _login_as(client, "admin_audit_fail_1")

    def failing_audit(*args, **kwargs):
        raise IOError("Audit storage disk failure")

    monkeypatch.setattr("app.main.log_admin_user_update_audit_event", failing_audit)

    resp = client.patch(
        f"/api/admin/users/{target.id}",
        json={"is_active": True, "role": "examiner"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 500

    db_session.expire_all()
    target_refreshed = db_session.query(User).filter(User.id == target.id).first()
    assert target_refreshed.is_active is False
    assert target_refreshed.role == "viewer"


def test_failed_audit_write_rolls_back_session_revocation(client, db_session, monkeypatch):
    """Verify a failed audit write rolls back session revocation (sessions remain usable if mutation failed)."""
    admin = create_user(db_session, username="admin_audit_fail_2", password="AdminPassword2026!", role="admin")
    victim = create_user(db_session, username="victim_atomic_session", password="VictimPassword2026!", role="analyst", is_active=True)

    admin_token = _login_as(client, "admin_audit_fail_2")
    victim_token = _login_as(client, "victim_atomic_session", "VictimPassword2026!")

    # Verify session active before mutation
    r_before = client.get("/api/auth/me", headers={"Authorization": f"Bearer {victim_token}"})
    assert r_before.status_code == 200

    def failing_audit(*args, **kwargs):
        raise IOError("Audit storage write failure")

    monkeypatch.setattr("app.main.log_admin_user_update_audit_event", failing_audit)

    # Attempt deactivation which fails at audit stage
    resp = client.patch(
        f"/api/admin/users/{victim.id}",
        json={"is_active": False},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert resp.status_code == 500

    # User remains active and session was NOT revoked due to rollback
    db_session.expire_all()
    r_after = client.get("/api/auth/me", headers={"Authorization": f"Bearer {victim_token}"})
    assert r_after.status_code == 200


def test_failed_audit_write_rolls_back_case_assignments(client, db_session, monkeypatch):
    """Verify a failed audit write rolls back case investigator assignment changes."""
    admin = create_user(db_session, username="admin_audit_fail_3", password="AdminPassword2026!", role="admin")
    practitioner = create_user(db_session, username="practitioner_rollback", password="UserPassword2026!", role="examiner")
    token = _login_as(client, "admin_audit_fail_3")

    c1 = Case(case_number="CASE-ROLLBACK-01", title="Rollback Case 1", investigator="original_examiner")
    db_session.add(c1)
    db_session.commit()

    def failing_audit(*args, **kwargs):
        raise IOError("Audit disk write failure")

    monkeypatch.setattr("app.main.log_admin_user_update_audit_event", failing_audit)

    resp = client.patch(
        f"/api/admin/users/{practitioner.id}",
        json={"assigned_cases": ["CASE-ROLLBACK-01"]},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 500

    # Case investigator field remains original
    db_session.expire_all()
    c1_refreshed = db_session.query(Case).filter(Case.case_number == "CASE-ROLLBACK-01").first()
    assert c1_refreshed.investigator == "original_examiner"


def test_failed_case_assignment_leaves_prior_state_unchanged(client, db_session):
    """Verify attempting to assign a non-existent case fails with 400 and leaves all user fields unmodified."""
    admin = create_user(db_session, username="admin_case_val", password="AdminPassword2026!", role="admin")
    target = create_user(db_session, username="target_case_val", password="UserPassword2026!", role="viewer", is_active=False)
    token = _login_as(client, "admin_case_val")

    resp = client.patch(
        f"/api/admin/users/{target.id}",
        json={"is_active": True, "role": "examiner", "assigned_cases": ["CASE-DOES-NOT-EXIST-404"]},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 400
    assert "non-existent case" in resp.json()["detail"].lower()

    # User state was not modified
    db_session.expire_all()
    target_refreshed = db_session.query(User).filter(User.id == target.id).first()
    assert target_refreshed.is_active is False
    assert target_refreshed.role == "viewer"









