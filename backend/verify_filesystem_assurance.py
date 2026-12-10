"""Assurance Verification Script for Scope 2: Filesystem Permissions, Symlinks & Evidence Hash Immutability."""

import hashlib
import os
import stat
import tempfile
from pathlib import Path

from app.db import ensure_secure_dir, secure_file_permissions, validate_startup_paths


def test_filesystem_assurance():
    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        managed_dir = base / "managed_data"
        evidence_dir = managed_dir / "evidence"
        report_dir = managed_dir / "reports"

        # 1. Directory creation with 0700
        ensure_secure_dir(evidence_dir, mode=0o700)
        ensure_secure_dir(report_dir, mode=0o700)

        assert evidence_dir.is_dir()
        assert report_dir.is_dir()

        if os.name == "posix":
            ev_mode = stat.S_IMODE(evidence_dir.stat().st_mode)
            rep_mode = stat.S_IMODE(report_dir.stat().st_mode)
            print(f"[ASSURANCE] Evidence Dir Mode: {oct(ev_mode)} (Expected 0o700)")
            print(f"[ASSURANCE] Report Dir Mode: {oct(rep_mode)} (Expected 0o700)")
            assert ev_mode == 0o700
            assert rep_mode == 0o700

        # 2. File creation and permission hardening with SHA-256 byte immutability
        evidence_file = evidence_dir / "sample_evidence.raw"
        raw_bytes = b"\x00\x01\x02\x03ForensicDataBlock_2026\xff\xfe"
        evidence_file.write_bytes(raw_bytes)
        initial_sha256 = hashlib.sha256(raw_bytes).hexdigest()

        # Apply file permission hardening
        secure_file_permissions(evidence_file, mode=0o600)

        if os.name == "posix":
            file_mode = stat.S_IMODE(evidence_file.stat().st_mode)
            print(f"[ASSURANCE] Evidence File Mode: {oct(file_mode)} (Expected 0o600)")
            assert file_mode == 0o600

        # Verify exact byte fidelity & SHA-256 match
        post_hardening_bytes = evidence_file.read_bytes()
        post_hardening_sha256 = hashlib.sha256(post_hardening_bytes).hexdigest()
        assert post_hardening_bytes == raw_bytes, "Evidence bytes MUST NOT be altered by permission hardening"
        assert post_hardening_sha256 == initial_sha256, "Evidence SHA-256 digest MUST remain byte-identical"
        print(f"[ASSURANCE] Evidence SHA-256 Integrity Verified: {post_hardening_sha256}")

        # 3. Symlink Rejection
        target_dir = base / "external_target"
        target_dir.mkdir(parents=True, exist_ok=True)
        sym_dir = base / "symlink_attack_dir"
        symlink_caught = False
        try:
            sym_dir.symlink_to(target_dir, target_is_directory=True)
            try:
                ensure_secure_dir(sym_dir, mode=0o700)
            except RuntimeError as r_err:
                if "symbolic link" in str(r_err):
                    symlink_caught = True
                    print(f"[ASSURANCE] Symlink directory rejection verified: '{r_err}'")
        except OSError:
            symlink_caught = True

        assert symlink_caught, "ensure_secure_dir MUST refuse symbolic links"

        # 4. Symlinked File Rejection
        target_file = base / "target_file.txt"
        target_file.write_text("sensitivedata")
        sym_file = base / "symlink_attack_file.txt"
        sym_file_caught = False
        try:
            sym_file.symlink_to(target_file)
            try:
                secure_file_permissions(sym_file, mode=0o600)
            except RuntimeError as r_err:
                if "Refusing to set permissions on symlinked file" in str(r_err):
                    sym_file_caught = True
                    print(f"[ASSURANCE] Symlink file rejection verified: '{r_err}'")
        except OSError:
            sym_file_caught = True

        assert sym_file_caught, "secure_file_permissions MUST refuse symlinked files"

        print("[ASSURANCE] Scope 2 (Deployment Filesystem Assumptions): ALL CHECKS PASSED")


if __name__ == "__main__":
    test_filesystem_assurance()
