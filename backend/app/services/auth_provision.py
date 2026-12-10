"""DFIS Interactive & Headless Administrator Provisioning & Password Recovery CLI.

Usage (Interactive User Provisioning):
  python3 -m app.services.auth_provision --username admin --role admin

Usage (Interactive Password Reset / Recovery):
  python3 -m app.services.auth_provision --username adminx --reset-password

Usage (Scripted / Headless):
  DFIS_PROVISION_PASSWORD="<SECURE_PASSWORD>" python3 -m app.services.auth_provision --username adminx --reset-password
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from datetime import datetime
from pathlib import Path

# Ensure package root is in sys.path when executed directly
_PKG_ROOT = Path(__file__).resolve().parents[2]
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from app.db import Base, engine, get_db, migrate
from app.models import User
from app.services.auth import create_user, hash_password, revoke_all_user_sessions
from app.services.rbac import VALID_ROLES


def provision_user_cli(
    username: str | None = None,
    role: str = "admin",
    email: str = "",
    full_name: str = "",
    password: str | None = None,
) -> int:
    """Provision a new administrator or practitioner user."""
    # Ensure database tables and schema migrations are applied
    Base.metadata.create_all(bind=engine)
    migrate()

    if not username:
        try:
            username = input("Enter username: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nAborted.", file=sys.stderr)
            return 1

    username = (username or "").strip()
    if not username:
        print("Error: Username cannot be blank.", file=sys.stderr)
        return 1

    role = role.strip().lower()
    if role not in VALID_ROLES:
        print(f"Error: Invalid role '{role}'. Allowed: {sorted(list(VALID_ROLES))}", file=sys.stderr)
        return 1

    db = next(get_db())
    try:
        # Check for existing user to refuse accidental replacement
        existing = db.query(User).filter(User.username == username).first()
        if existing:
            print(f"Error: User '{username}' already exists. Accidental replacement is prevented. Use --reset-password to update credentials.", file=sys.stderr)
            return 1

        if not password:
            # Check environment variable for scripted setups
            env_pass = os.environ.get("DFIS_PROVISION_PASSWORD")
            if env_pass:
                password = env_pass
            else:
                try:
                    p1 = getpass.getpass("Enter password (min 8 chars): ")
                    if len(p1) < 8:
                        print("Error: Password must be at least 8 characters long.", file=sys.stderr)
                        return 1
                    p2 = getpass.getpass("Confirm password: ")
                    if p1 != p2:
                        print("Error: Passwords do not match.", file=sys.stderr)
                        return 1
                    password = p1
                except (EOFError, KeyboardInterrupt):
                    print("\nAborted.", file=sys.stderr)
                    return 1

        if len(password) < 8:
            print("Error: Password must be at least 8 characters long.", file=sys.stderr)
            return 1

        user = create_user(
            db=db,
            username=username,
            password=password,
            role=role,
            email=email or f"{username}@dfis.local",
            full_name=full_name or username,
        )
        print(f"Successfully provisioned user '{user.username}' with role '{user.role}' (ID: {user.id}).")
        return 0
    finally:
        db.close()


def reset_user_password_cli(
    username: str | None = None,
    password: str | None = None,
) -> int:
    """Securely reset the password for an existing administrator or practitioner user.
    
    Guarantees:
    - Verifies user exists in the database.
    - Preserves existing role, active status, email, name, and case assignments.
    - Prompts for masked interactive entry via getpass with confirmation when password is not supplied.
    - Validates minimum password length (min 8 characters).
    - Persists password hash securely with bcrypt (cost 12).
    - Revokes all active database sessions immediately upon reset.
    - Never prints plaintext passwords, hashes, or session tokens.
    """
    Base.metadata.create_all(bind=engine)
    migrate()

    if not username:
        try:
            username = input("Enter username to reset: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nAborted.", file=sys.stderr)
            return 1

    username = (username or "").strip()
    if not username:
        print("Error: Username cannot be blank.", file=sys.stderr)
        return 1

    db = next(get_db())
    try:
        user = db.query(User).filter(User.username == username).first()
        if not user:
            print(f"Error: User '{username}' does not exist.", file=sys.stderr)
            return 1

        if not password:
            env_pass = os.environ.get("DFIS_PROVISION_PASSWORD")
            if env_pass:
                password = env_pass
            else:
                try:
                    p1 = getpass.getpass("Enter new password (min 8 chars): ")
                    if len(p1) < 8:
                        print("Error: Password must be at least 8 characters long.", file=sys.stderr)
                        return 1
                    p2 = getpass.getpass("Confirm new password: ")
                    if p1 != p2:
                        print("Error: Passwords do not match.", file=sys.stderr)
                        return 1
                    password = p1
                except (EOFError, KeyboardInterrupt):
                    print("\nAborted.", file=sys.stderr)
                    return 1

        if len(password) < 8:
            print("Error: Password must be at least 8 characters long.", file=sys.stderr)
            return 1

        user.password_hash = hash_password(password)
        user.updated_at = datetime.utcnow()

        # Revoke all active sessions for this user
        revoked_count = revoke_all_user_sessions(db, user.id, commit=False)

        db.commit()
        db.refresh(user)

        print(
            f"Successfully updated password for '{user.username}' (Role: {user.role}, Status: {'Active' if user.is_active else 'Inactive'}). "
            f"Revoked {revoked_count} active session(s)."
        )
        return 0
    finally:
        db.close()


def main():
    parser = argparse.ArgumentParser(description="DFIS User & Administrator Provisioning and Password Reset CLI")
    parser.add_argument("--username", "-u", type=str, help="Username for account creation or password reset")
    parser.add_argument("--role", "-r", type=str, default="admin", help="Role for new account (admin, examiner, investigator, analyst, viewer)")
    parser.add_argument("--email", "-e", type=str, default="", help="Email address for new account")
    parser.add_argument("--name", "-n", type=str, default="", help="Full name for new account")
    parser.add_argument("--reset-password", "--reset", action="store_true", help="Reset password for an existing account and revoke sessions")
    parser.add_argument("--password", "-p", type=str, default=None, help=argparse.SUPPRESS)  # For automated test harnesses
    args = parser.parse_args()

    if args.reset_password:
        sys.exit(reset_user_password_cli(
            username=args.username,
            password=args.password,
        ))
    else:
        sys.exit(provision_user_cli(
            username=args.username,
            role=args.role,
            email=args.email,
            full_name=args.name,
            password=args.password,
        ))


if __name__ == "__main__":
    main()
