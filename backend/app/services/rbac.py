"""Hardened Role-Based Access Control (RBAC) & Authentication Module for DFIS.

Enforces cryptographic / server-side verified identity validation.
Prevents unauthenticated privilege escalation, rejects unverified client-supplied role headers,
uses constant-time token comparison, validates database-backed session tokens,
isolates interactive user sessions from headless service API keys,
and strictly fails closed on privileged digital forensic operations.
"""

from __future__ import annotations

import os
import secrets
from enum import Enum
from typing import Any, Callable, Optional, Set, Tuple

from fastapi import Depends, Header, HTTPException, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.db import get_db

security_bearer = HTTPBearer(auto_error=False)


class Role(str, Enum):
    ADMIN = "admin"
    EXAMINER = "examiner"
    INVESTIGATOR = "investigator"
    ANALYST = "analyst"
    VIEWER = "viewer"
    ANONYMOUS = "anonymous"


# Standard capability permissions
ROLE_PERMISSIONS: dict[str, Set[str]] = {
    Role.ADMIN.value: {"read", "scan", "verify", "manage_rules", "delete", "export"},
    Role.EXAMINER.value: {"read", "scan", "verify", "manage_rules", "export"},
    Role.INVESTIGATOR.value: {"read", "scan", "verify", "export"},
    Role.ANALYST.value: {"read", "scan", "export"},
    Role.VIEWER.value: {"read", "export"},
    Role.ANONYMOUS.value: set(),
}

VALID_ROLES = {r.value for r in Role if r != Role.ANONYMOUS}

# Server-side legacy token / API Key mappings for testing & development
DEFAULT_AUTH_TOKENS: dict[str, Tuple[str, str]] = {
    # token: (username, role)
    "dfis-admin-secret-token": ("admin_user", Role.ADMIN.value),
    "dfis-examiner-secret-token": ("lead_examiner", Role.EXAMINER.value),
    "dfis-investigator-secret-token": ("investigator_user", Role.INVESTIGATOR.value),
    "dfis-analyst-secret-token": ("analyst_user", Role.ANALYST.value),
    "dfis-viewer-secret-token": ("viewer_user", Role.VIEWER.value),
}


SUPPORTED_ENV_VARS = ("DFIS_ENV", "ENVIRONMENT", "ENV", "FASTAPI_ENV", "NODE_ENV")
PROD_ENV_NAMES = {"production", "prod", "live", "prd"}
RECOGNIZED_NON_PROD_ENV_NAMES = {"development", "dev", "local"}


def _get_active_env_values() -> list[str]:
    """Collect all non-empty lowercase environment declarations across supported variables."""
    values = []
    for var in SUPPORTED_ENV_VARS:
        val = os.environ.get(var, "").strip().lower()
        if val:
            values.append(val)
    return values


def _is_production() -> bool:
    """Check if the application is running in production mode across standard environment variables.
    
    Returns True if ANY supported environment variable indicates a production environment.
    """
    for val in _get_active_env_values():
        if val in PROD_ENV_NAMES:
            return True
    return False


def _is_recognized_non_production() -> bool:
    """Check if the application is unambiguously running in a recognized non-production environment.
    
    Fails closed:
    - If ANY variable indicates production -> returns False (production overrides everything)
    - If NO environment variable is set -> returns False (ambiguous/unknown)
    - If ANY variable contains an unrecognized/ambiguous value (e.g. staging, test, qa, uat, custom) -> returns False
    - Returns True ONLY when at least one recognized non-prod env is set and ALL set values are recognized non-prod
    """
    if _is_production():
        return False

    active_values = _get_active_env_values()
    if not active_values:
        # Fails closed when environment is undeclared / ambiguous
        return False

    for val in active_values:
        if val not in RECOGNIZED_NON_PROD_ENV_NAMES:
            return False

    return True


def _is_development() -> bool:
    """Check if the application is explicitly running in development mode across standard environment variables."""
    return _is_recognized_non_production()


def _dev_tokens_enabled() -> bool:
    """Check if legacy static dev tokens are permitted in the current environment.
    
    Security Guarantees:
    - Strictly disabled in production under all circumstances, even if test flags are set.
    - Disabled by default in all environments unless DFIS_ALLOW_DEV_TOKENS=true is explicitly set.
    - Requires an unambiguous recognized non-production environment.
    """
    if not _is_recognized_non_production():
        return False
    return os.environ.get("DFIS_ALLOW_DEV_TOKENS", "false").strip().lower() in ("1", "true", "yes", "on")


def _get_server_token_map() -> dict[str, Tuple[str, str, str]]:
    """Build authoritative service token mapping: token -> (username, role, identity_type).
    
    - Legacy static dev tokens are only included if explicitly enabled in non-production.
    - Environment-configured service API keys (DFIS_ADMIN_TOKEN, etc.) are always registered as service accounts.
    """
    token_map: dict[str, Tuple[str, str, str]] = {}

    if _dev_tokens_enabled():
        for tok, (uname, v_role) in DEFAULT_AUTH_TOKENS.items():
            token_map[tok] = (uname, v_role, "legacy_dev_account")

    if os.environ.get("DFIS_ADMIN_TOKEN"):
        token_map[os.environ["DFIS_ADMIN_TOKEN"]] = ("admin_service", Role.ADMIN.value, "service_account")
    if os.environ.get("DFIS_EXAMINER_TOKEN"):
        token_map[os.environ["DFIS_EXAMINER_TOKEN"]] = ("examiner_service", Role.EXAMINER.value, "service_account")
    if os.environ.get("DFIS_INVESTIGATOR_TOKEN"):
        token_map[os.environ["DFIS_INVESTIGATOR_TOKEN"]] = ("investigator_service", Role.INVESTIGATOR.value, "service_account")
    if os.environ.get("DFIS_ANALYST_TOKEN"):
        token_map[os.environ["DFIS_ANALYST_TOKEN"]] = ("analyst_service", Role.ANALYST.value, "service_account")
    if os.environ.get("DFIS_VIEWER_TOKEN"):
        token_map[os.environ["DFIS_VIEWER_TOKEN"]] = ("viewer_service", Role.VIEWER.value, "service_account")

    return token_map


class AuthenticatedIdentity:
    """Represents a server-verified authenticated practitioner or service identity."""

    def __init__(
        self,
        username: str,
        role: str,
        is_authenticated: bool = True,
        user_id: Optional[int] = None,
        email: Optional[str] = None,
        full_name: Optional[str] = None,
        session_id: Optional[int] = None,
        identity_type: str = "user",  # "user" | "service_account" | "legacy_dev_account" | "anonymous"
    ):
        self.username = username
        self.role = role
        self.is_authenticated = is_authenticated
        self.user_id = user_id
        self.email = email
        self.full_name = full_name
        self.session_id = session_id
        self.identity_type = identity_type
        self.is_service_account = identity_type in {"service_account", "legacy_dev_account"}

    def __repr__(self):
        return (
            f"<AuthenticatedIdentity user='{self.username}' role='{self.role}' "
            f"type='{self.identity_type}' authenticated={self.is_authenticated}>"
        )


def get_current_identity(
    auth: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer),
    x_api_key: Optional[str] = Header(None, alias="X-DFIS-API-Key"),
    x_user_role: Optional[str] = Header(None, alias="X-User-Role"),
    x_dfis_role: Optional[str] = Header(None, alias="X-DFIS-Role"),
    db: Session = Depends(get_db),
) -> AuthenticatedIdentity:
    """Authenticate request using Bearer session token or API key with constant-time verification.
    
    SECURITY SAFEGUARDS:
    - Strictly distinguishes interactive user sessions from service API keys.
    - Validates Bearer session tokens against database user sessions.
    - Resolves identity and role exclusively from verified database record.
    - Disabled, expired, revoked, and invalid sessions fail closed.
    - Never defaults unauthenticated requests to 'examiner'.
    - Never trusts raw unauthenticated 'X-User-Role' headers without matching valid credentials.
    - Constant-time secret comparison for service API keys to prevent timing side-channels.
    - Fails closed for unauthenticated or invalid credentials.
    """
    token_candidate = None
    if auth and auth.credentials:
        token_candidate = auth.credentials.strip()
    elif x_api_key:
        token_candidate = x_api_key.strip()

    if token_candidate:
        # 1. Check service API keys and environment / legacy dev tokens first (constant-time comparison)
        token_map = _get_server_token_map()
        matched_service = None
        for secret_token, (uname, v_role, id_type) in token_map.items():
            if secrets.compare_digest(token_candidate, secret_token):
                matched_service = (uname, v_role, id_type)
                break

        if matched_service:
            return AuthenticatedIdentity(
                username=matched_service[0],
                role=matched_service[1],
                is_authenticated=True,
                identity_type=matched_service[2],
            )

        # 2. Attempt database-backed session token validation
        from app.services.auth import validate_session_token
        validated = validate_session_token(db, token_candidate)
        if validated:
            user, session = validated
            return AuthenticatedIdentity(
                username=user.username,
                role=user.role,
                is_authenticated=True,
                user_id=user.id,
                email=user.email,
                full_name=user.full_name,
                session_id=session.id,
                identity_type="user",
            )

        # Failed all validation paths
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or unauthorized authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Unauthenticated caller is anonymous (Role.ANONYMOUS)
    # Untrusted client-supplied headers (X-User-Role / X-DFIS-Role) are explicitly discarded
    return AuthenticatedIdentity(
        username="anonymous",
        role=Role.ANONYMOUS.value,
        is_authenticated=False,
        identity_type="anonymous",
    )


def get_current_role(
    identity: AuthenticatedIdentity = Depends(get_current_identity),
) -> str:
    """Return the verified role string from authenticated identity."""
    return identity.role


def require_role(allowed_roles: list[str]) -> Callable:
    """FastAPI dependency to strictly enforce authenticated role authorization.
    
    Fails closed:
    - Unauthenticated callers receive 401 Unauthorized.
    - Callers with insufficient verified role receive 403 Forbidden.
    """
    normalized_allowed = {r.lower() for r in allowed_roles}

    def role_guard(identity: AuthenticatedIdentity = Depends(get_current_identity)) -> AuthenticatedIdentity:
        if not identity.is_authenticated or identity.role == Role.ANONYMOUS.value:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required: Please provide a valid Bearer token or X-DFIS-API-Key.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if identity.role not in normalized_allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Access Forbidden: Role '{identity.role}' is not authorized to perform this operation. "
                    f"Required: {sorted(normalized_allowed)}"
                ),
            )
        return identity

    return role_guard


def require_permission(permission: str) -> Callable:
    """FastAPI dependency to enforce capability permission from verified role."""

    def perm_guard(identity: AuthenticatedIdentity = Depends(get_current_identity)) -> AuthenticatedIdentity:
        if not identity.is_authenticated or identity.role == Role.ANONYMOUS.value:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required: Please provide a valid Bearer token or X-DFIS-API-Key.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        user_perms = ROLE_PERMISSIONS.get(identity.role, set())
        if permission not in user_perms:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access Forbidden: Role '{identity.role}' lacks required capability: '{permission}'",
            )
        return identity

    return perm_guard


# Operational safeguard flag for multi-practitioner deployments
# When enabled, cases MUST be explicitly assigned to named practitioner usernames;
# generic unassigned placeholders ('Investigator') are not accessible to non-admin users.
DFIS_ENFORCE_NAMED_CASE_ASSIGNMENTS = (
    os.environ.get("DFIS_ENFORCE_NAMED_CASE_ASSIGNMENTS", "false").strip().lower()
    in {"1", "true", "yes", "on"}
)


def is_authorized_for_case(case: Any, identity: AuthenticatedIdentity) -> bool:
    """Check if the authenticated identity has permission to access the specific case.

    Case Access & Authorization Model:
    1. Authentication is required; anonymous callers are rejected.
    2. Role 'admin' possesses administrative oversight across all cases.
    3. If case.investigator is unassigned or set to a generic shared placeholder
       ('Investigator', 'Examiner', 'Unassigned', 'All', 'Public', 'Team', ''),
       all authenticated practitioners and authorized service accounts with valid role permissions
       are authorized by default.
    4. If case.investigator is explicitly assigned to specific practitioner(s)
       (e.g., 'lead_examiner', 'investigator_user', 'investigator_alice', 'examiner_service'),
       only the assigned practitioner(s)/service(s) and administrators are granted access to the case.
    """
    if not identity or not identity.is_authenticated or identity.role == Role.ANONYMOUS.value:
        return False

    if identity.role == Role.ADMIN.value:
        return True

    raw_investigator = getattr(case, "investigator", "") or ""
    assigned_list = [
        x.strip().lower() for x in raw_investigator.split(",") if x.strip()
    ]

    generic_shared = {"investigator", "examiner", "unassigned", "all", "public", "team", ""}
    is_generic = not assigned_list or any(inv in generic_shared for inv in assigned_list)
    if is_generic:
        if DFIS_ENFORCE_NAMED_CASE_ASSIGNMENTS:
            return False
        return True

    user_lower = (identity.username or "").strip().lower()
    return user_lower in assigned_list


def verify_case_access(case: Any, identity: AuthenticatedIdentity) -> None:
    """Enforce case-specific authorization.

    Raises HTTP 403 Forbidden if the authenticated user lacks permission for this case.
    """
    if not is_authorized_for_case(case, identity):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Access Forbidden: User '{identity.username}' (role: '{identity.role}') is not authorized "
                f"to access case {getattr(case, 'id', 'unknown')} assigned to '{getattr(case, 'investigator', '')}'."
            ),
        )
