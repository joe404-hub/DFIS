"""Authentication and Session Management Service for DFIS.

Provides secure password hashing (bcrypt), constant-time verification,
dummy verification against user enumeration timing attacks, cryptographically secure
session token generation (256-bit entropy), SHA-256 token persistence hashing,
throttled session activity tracking, session lifecycle management (creation, validation,
expiration, revocation), and role/identity resolution.
"""

from __future__ import annotations

import hashlib
import logging
import os
import secrets
from datetime import datetime, timedelta
from typing import Any, Optional, Tuple

import bcrypt
from sqlalchemy.orm import Session

from app.models import User, UserSession

# Precomputed dummy bcrypt hash (cost 12) for constant-time dummy verification on non-existent usernames
# This guarantees equal computational latency regardless of whether a username exists.
_DUMMY_BCRYPT_HASH = "$2b$12$e8Y5t1hKkJz9hKJZw2c0k.u3N7a4p0e1f2g3h4i5j6k7l8m9n0o1p"

DEFAULT_SESSION_TTL_HOURS = int(os.environ.get("DFIS_SESSION_TTL_HOURS", "8"))
ACTIVITY_UPDATE_INTERVAL_SECONDS = int(os.environ.get("DFIS_ACTIVITY_UPDATE_INTERVAL_SECONDS", "60"))


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt with a secure work factor of 12."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash in constant time."""
    if not password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False


def dummy_verify_password(password: str) -> bool:
    """Execute dummy bcrypt verification to equalize response timing when a user is not found."""
    try:
        pw_bytes = (password or "dummy_password_timing_pad").encode("utf-8")
        bcrypt.checkpw(pw_bytes, _DUMMY_BCRYPT_HASH.encode("utf-8"))
    except Exception:
        pass
    return False


def generate_session_token() -> str:
    """Generate a cryptographically secure opaque session token with 256 bits of entropy."""
    # secrets.token_urlsafe(32) generates 32 random bytes (256 bits) encoded as base64url (~43 chars)
    return secrets.token_urlsafe(32)


def hash_session_token(raw_token: str) -> str:
    """Compute the SHA-256 digest of a session token for database lookup and storage."""
    if not isinstance(raw_token, str):
        return ""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_user_session(
    db: Session,
    user: User,
    ttl_hours: int = DEFAULT_SESSION_TTL_HOURS,
    ip_address: str = "",
    user_agent: str = "",
) -> Tuple[str, UserSession]:
    """Create a new database-backed session for an authenticated user.
    
    Returns:
        (raw_session_token, UserSession_record)
    """
    raw_token = generate_session_token()
    token_hash = hash_session_token(raw_token)
    now = datetime.utcnow()
    expires_at = now + timedelta(hours=ttl_hours)

    session = UserSession(
        token_hash=token_hash,
        user_id=user.id,
        created_at=now,
        expires_at=expires_at,
        is_revoked=False,
        revoked_at=None,
        last_accessed_at=now,
        ip_address=ip_address[:64] if ip_address else "",
        user_agent=user_agent[:512] if user_agent else "",
    )
    db.add(session)
    db.commit()
    db.refresh(session)
    return raw_token, session


def validate_session_token(
    db: Session,
    raw_token: str,
) -> Optional[Tuple[User, UserSession]]:
    """Validate a raw session token against the database session store with write throttling.
    
    Fails closed if:
    - Token is malformed or invalid
    - Session is not found in database
    - Session has been revoked
    - Session has expired
    - Associated user account is disabled/inactive
    - Database transaction fails
    
    Returns:
        (User, UserSession) if valid, None otherwise.
    """
    if not raw_token or not isinstance(raw_token, str) or len(raw_token) < 16:
        return None

    try:
        token_hash = hash_session_token(raw_token)
        session = db.query(UserSession).filter(UserSession.token_hash == token_hash).first()
        if not session:
            return None

        if session.is_revoked:
            return None

        now = datetime.utcnow()
        if session.expires_at <= now:
            return None

        user = session.user
        if not user:
            user = db.query(User).filter(User.id == session.user_id).first()

        if not user or not user.is_active:
            return None

        # Throttle last_accessed_at database writes to reduce I/O lock contention on SQLite/PostgreSQL
        # Only updates when more than ACTIVITY_UPDATE_INTERVAL_SECONDS (default: 60s) have elapsed
        if not session.last_accessed_at or (now - session.last_accessed_at).total_seconds() > ACTIVITY_UPDATE_INTERVAL_SECONDS:
            session.last_accessed_at = now
            db.commit()

        return user, session
    except Exception:
        db.rollback()
        return None


def revoke_session_token(db: Session, raw_token: str) -> bool:
    """Revoke an active session token immediately."""
    if not raw_token or not isinstance(raw_token, str):
        return False

    try:
        token_hash = hash_session_token(raw_token)
        session = db.query(UserSession).filter(UserSession.token_hash == token_hash).first()
        if not session:
            return False

        session.is_revoked = True
        session.revoked_at = datetime.utcnow()
        db.commit()
        return True
    except Exception:
        db.rollback()
        return False


def revoke_all_user_sessions(db: Session, user_id: int, commit: bool = True) -> int:
    """Revoke all active sessions belonging to a specific user (e.g. upon deactivation)."""
    try:
        now = datetime.utcnow()
        count = (
            db.query(UserSession)
            .filter(UserSession.user_id == user_id, UserSession.is_revoked == False)
            .update({"is_revoked": True, "revoked_at": now})
        )
        if commit:
            db.commit()
        else:
            db.flush()
        return count
    except Exception:
        if commit:
            db.rollback()
        raise


def authenticate_user(
    db: Session,
    identifier: str,
    password: str,
) -> Optional[User]:
    """Authenticate user credentials using constant-time comparison and dummy verification.
    
    Returns:
        User object if credentials are valid and user is active, None otherwise.
    """
    clean_id = (identifier or "").strip()
    if not clean_id or not password:
        dummy_verify_password(password or "dummy")
        return None

    try:
        # Query by username or email
        user = (
            db.query(User)
            .filter((User.username == clean_id) | (User.email == clean_id.lower()))
            .first()
        )

        if not user:
            dummy_verify_password(password)
            return None

        if not user.is_active:
            # Disabled users fail with identical timing/error
            dummy_verify_password(password)
            return None

        if not verify_password(password, user.password_hash):
            return None

        return user
    except Exception:
        db.rollback()
        dummy_verify_password(password)
        return None


def create_user(
    db: Session,
    username: str,
    password: str,
    role: str = "viewer",
    email: str = "",
    full_name: str = "",
    is_active: bool = True,
) -> User:
    """Create a new user with a bcrypt password hash."""
    clean_username = username.strip()
    if not clean_username:
        raise ValueError("Username cannot be empty.")

    clean_role = role.strip().lower()
    from app.services.rbac import VALID_ROLES
    if clean_role not in VALID_ROLES:
        raise ValueError(f"Invalid role '{clean_role}'. Must be one of {sorted(list(VALID_ROLES))}")

    existing = db.query(User).filter(User.username == clean_username).first()
    if existing:
        raise ValueError(f"User '{clean_username}' already exists.")

    pw_hash = hash_password(password)
    user = User(
        username=clean_username,
        email=email.strip().lower() if email else f"{clean_username}@dfis.local",
        full_name=full_name.strip() or clean_username,
        password_hash=pw_hash,
        role=clean_role,
        is_active=is_active,
        created_at=datetime.utcnow(),
        updated_at=datetime.utcnow(),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def bootstrap_admin_from_env(db: Session) -> Optional[User]:
    """Bootstrap initial administrator from environment variables if explicitly configured."""
    admin_user = (
        os.environ.get("DFIS_INITIAL_ADMIN_USERNAME", "").strip()
        or os.environ.get("DFIS_ADMIN_USERNAME", "").strip()
        or "admin"
    )
    admin_pass = (
        os.environ.get("DFIS_INITIAL_ADMIN_PASSWORD", "").strip()
        or os.environ.get("DFIS_ADMIN_PASSWORD", "").strip()
    )

    if not admin_user or not admin_pass:
        return None

    if len(admin_pass) < 8:
        return None

    existing = db.query(User).filter(User.username == admin_user).first()
    if existing:
        return existing

    return create_user(
        db=db,
        username=admin_user,
        password=admin_pass,
        role="admin",
        email=(
            os.environ.get("DFIS_INITIAL_ADMIN_EMAIL", "").strip()
            or os.environ.get("DFIS_ADMIN_EMAIL", "").strip()
            or f"{admin_user}@dfis.local"
        ),
        full_name=(
            os.environ.get("DFIS_INITIAL_ADMIN_NAME", "").strip()
            or os.environ.get("DFIS_ADMIN_NAME", "").strip()
            or "System Administrator"
        ),
    )


def is_demo_mode_enabled() -> bool:
    """Check if demonstration mode is permitted and active in the current environment.

    Security Invariants:
    - Strictly returns False in production mode under all circumstances (fails closed).
    - Production indicators in ANY supported environment variable override demo-mode flags.
    - Strictly returns False in undeclared, unknown, or ambiguous environments (fails closed).
    - Conflicting environment declarations fail closed to False.
    - In recognized non-production environments (development, dev, local),
      returns True only if DFIS_ENABLE_DEMO_ACCOUNTS or DFIS_DEMO_MODE is explicitly affirmative (1, true, yes, on).
    """
    from app.services.rbac import _is_recognized_non_production
    if not _is_recognized_non_production():
        return False

    demo_flag = (
        os.environ.get("DFIS_ENABLE_DEMO_ACCOUNTS", "").strip().lower()
        or os.environ.get("DFIS_DEMO_MODE", "").strip().lower()
    )
    return demo_flag in {"1", "true", "yes", "on"}


def is_registration_enabled() -> bool:
    """Check if public self-registration is enabled in the current environment.

    Security Policies:
    - Disabled by default (returns False).
    - Production mode strictly prohibits public registration under all circumstances (fails closed).
    - Unknown, missing, conflicting, or ambiguous environment declarations fail closed (returns False).
    - Enabled ONLY when unambiguously running in a recognized non-production environment
      (_is_recognized_non_production()) AND DFIS_REGISTRATION_ENABLED (or REGISTRATION_ENABLED)
      is explicitly set to an affirmative truthy value ('1', 'true', 'yes', 'on').
    """
    from app.services.rbac import _is_recognized_non_production
    if not _is_recognized_non_production():
        return False

    reg_flag = (
        os.environ.get("DFIS_REGISTRATION_ENABLED", "").strip().lower()
        or os.environ.get("REGISTRATION_ENABLED", "").strip().lower()
    )
    return reg_flag in {"1", "true", "yes", "on"}


def bootstrap_demo_accounts_if_enabled(db: Session) -> list[User]:
    """Create demonstration accounts ONLY if demo mode is explicitly enabled and not in production.
    
    Guarantees atomicity: all demo accounts are provisioned in a single transaction, or none if any error occurs.
    """
    if not is_demo_mode_enabled():
        return []

    demo_pass = os.environ.get("DFIS_DEMO_PASSWORD", "").strip()
    if not demo_pass or len(demo_pass) < 12:
        # Refuse to silently use predictable default passwords; require strong configured password
        return []

    demo_specs = [
        ("examiner01", "examiner01@dfis.local", "A. Rao", "examiner"),
        ("admin01", "admin01@dfis.local", "Sarah Chen", "admin"),
        ("analyst01", "analyst01@dfis.local", "Marcus Vance", "analyst"),
        ("viewer01", "viewer01@dfis.local", "Legal Counsel", "viewer"),
    ]
    created = []
    try:
        for uname, email, fname, role in demo_specs:
            existing = db.query(User).filter(User.username == uname).first()
            if not existing:
                clean_username = uname.strip()
                pw_hash = hash_password(demo_pass)
                user = User(
                    username=clean_username,
                    email=email.strip().lower() if email else f"{clean_username}@dfis.local",
                    full_name=fname.strip() or clean_username,
                    password_hash=pw_hash,
                    role=role,
                    is_active=True,
                    created_at=datetime.utcnow(),
                    updated_at=datetime.utcnow(),
                )
                db.add(user)
                created.append(user)
        db.commit()
        for u in created:
            db.refresh(u)
        return created
    except Exception:
        db.rollback()
        return []


# ==============================================================================
# Authentication & Registration Security Audit Logging Architecture
# ==============================================================================

audit_logger = logging.getLogger("dfis.auth.audit")

# Internal in-memory store for authentication security audit events (audit assurance & testing)
_AUTH_AUDIT_LOGS: list[dict[str, Any]] = []


def record_auth_audit_event(
    event_type: str,
    user_id: Optional[int] = None,
    username: Optional[str] = None,
    outcome: str = "success",
    details: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Record an internal authentication security audit event.

    Security & Privacy Invariants:
    - Never records plaintext passwords, password hashes, password confirmations, bearer tokens, or authorization headers.
    - Does NOT create or interact with Case evidence CustodyEvent records.
    - Emits structured log output to 'dfis.auth.audit' logger and maintains the internal audit log store.
    """
    forbidden_substrings = (
        "password",
        "hash",
        "token",
        "secret",
        "bearer",
        "credential",
        "authorization",
        "cookie",
    )

    safe_details: dict[str, Any] = {}
    if details:
        for k, v in details.items():
            k_lower = str(k).lower()
            if any(sub in k_lower for sub in forbidden_substrings):
                continue
            if isinstance(v, str):
                safe_details[k] = v[:512]
            else:
                safe_details[k] = v

    event = {
        "event_type": event_type,
        "user_id": user_id,
        "username": username or "",
        "outcome": outcome,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "details": safe_details,
    }

    try:
        audit_logger.info(
            "AUTH_AUDIT: event_type=%s user_id=%s username=%s outcome=%s timestamp=%s",
            event["event_type"],
            event["user_id"],
            event["username"],
            event["outcome"],
            event["timestamp"],
        )
        _AUTH_AUDIT_LOGS.append(event)
    except Exception as exc:
        audit_logger.error("Failed to write authentication audit event: %s", exc)
        raise exc

    return event


def log_registration_audit_event(
    user_id: int,
    username: str,
    email: Optional[str] = None,
    outcome: str = "pending_approval",
    client_ip: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> dict[str, Any]:
    """Record an internal authentication security audit event for a newly registered user account."""
    details: dict[str, Any] = {}
    if email:
        details["email"] = email
    if client_ip:
        details["client_ip"] = client_ip
    if user_agent:
        details["user_agent"] = user_agent[:512]

    return record_auth_audit_event(
        event_type="account_registration",
        user_id=user_id,
        username=username,
        outcome=outcome,
        details=details,
    )


def log_admin_user_update_audit_event(
    admin_user_id: Optional[int],
    admin_username: str,
    target_user_id: int,
    target_username: str,
    changed_fields: dict[str, Any],
) -> dict[str, Any]:
    """Record an internal authentication security audit event for administrative user updates."""
    return record_auth_audit_event(
        event_type="admin_user_update",
        user_id=target_user_id,
        username=target_username,
        outcome="success",
        details={
            "admin_user_id": admin_user_id,
            "admin_username": admin_username,
            "target_user_id": target_user_id,
            "target_username": target_username,
            "changed_fields": changed_fields,
        },
    )


def get_auth_audit_logs() -> list[dict[str, Any]]:
    """Retrieve a copy of recorded authentication audit logs."""
    return list(_AUTH_AUDIT_LOGS)


def clear_auth_audit_logs() -> None:
    """Clear recorded authentication audit logs (useful for test isolation)."""
    _AUTH_AUDIT_LOGS.clear()


def remove_auth_audit_event(event: dict[str, Any]) -> None:
    """Remove an in-memory audit log entry if its associated transaction rolled back."""
    try:
        if event in _AUTH_AUDIT_LOGS:
            _AUTH_AUDIT_LOGS.remove(event)
    except Exception:
        pass


