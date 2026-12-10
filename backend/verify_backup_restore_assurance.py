"""Assurance Verification Script for Scope 6: SQLite Backup, Restore & Forensic Volume Consistency."""

import sqlite3
import tempfile
from pathlib import Path


def test_backup_and_restore_assurance():
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        source_db_path = tmp_path / "source_forensic.db"
        backup_db_path = tmp_path / "backup_forensic.db"
        restore_db_path = tmp_path / "restored_forensic.db"

        # 1. Create and populate source database with WAL mode and foreign keys
        src_conn = sqlite3.connect(str(source_db_path))
        src_conn.execute("PRAGMA journal_mode=WAL;")
        src_conn.execute("PRAGMA foreign_keys=ON;")

        src_conn.executescript("""
        CREATE TABLE cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_number TEXT UNIQUE NOT NULL,
            title TEXT NOT NULL,
            investigator TEXT NOT NULL
        );
        CREATE TABLE evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id),
            filename TEXT NOT NULL,
            stored_path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL
        );
        CREATE TABLE artifacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id),
            evidence_id INTEGER NOT NULL REFERENCES evidence(id),
            event_id TEXT NOT NULL,
            description TEXT NOT NULL
        );
        CREATE TABLE custody_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id),
            action TEXT NOT NULL,
            actor TEXT NOT NULL,
            detail TEXT NOT NULL
        );

        INSERT INTO cases (id, case_number, title, investigator) VALUES (1, 'CASE-BACKUP-001', 'Critical Backup Test Case', 'Lead Examiner');
        INSERT INTO evidence (id, case_id, filename, stored_path, sha256, size_bytes) VALUES (1, 1, 'usb_dump.bin', '/evidence/usb_dump.bin', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 4096);
        INSERT INTO artifacts (id, case_id, evidence_id, event_id, description) VALUES (1, 1, 1, '6416', 'USBSTOR SanDisk device plugged in');
        INSERT INTO custody_events (id, case_id, action, actor, detail) VALUES (1, 1, 'evidence_ingested', 'Evidence Ingestion Engine', 'Ingested usb_dump.bin');
        """)
        src_conn.commit()

        # 2. Perform SQLite online backup (matches sqlite3 .backup CLI command)
        bak_conn = sqlite3.connect(str(backup_db_path))
        src_conn.backup(bak_conn)
        bak_conn.close()
        src_conn.close()

        print(f"[ASSURANCE] Online backup generated at: {backup_db_path} ({backup_db_path.stat().st_size} bytes)")

        # 3. Restore backup to new test location
        restore_db_path.write_bytes(backup_db_path.read_bytes())

        # 4. Verify integrity and foreign keys on restored database
        res_conn = sqlite3.connect(str(restore_db_path))
        res_conn.execute("PRAGMA foreign_keys=ON;")

        integrity_res = res_conn.execute("PRAGMA integrity_check;").fetchall()
        print(f"[ASSURANCE] Restored PRAGMA integrity_check: {integrity_res}")
        assert len(integrity_res) == 1 and integrity_res[0][0] == "ok", f"Integrity check failed: {integrity_res}"

        fk_check_res = res_conn.execute("PRAGMA foreign_key_check;").fetchall()
        print(f"[ASSURANCE] Restored PRAGMA foreign_key_check violations: {len(fk_check_res)}")
        assert len(fk_check_res) == 0, f"Foreign key check failed: {fk_check_res}"

        # 5. Verify restored forensic records
        case_rows = res_conn.execute("SELECT case_number, title, investigator FROM cases WHERE id = 1;").fetchone()
        assert case_rows == ("CASE-BACKUP-001", "Critical Backup Test Case", "Lead Examiner")

        ev_rows = res_conn.execute("SELECT filename, sha256, size_bytes FROM evidence WHERE id = 1;").fetchone()
        assert ev_rows == ("usb_dump.bin", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 4096)

        art_rows = res_conn.execute("SELECT event_id, description FROM artifacts WHERE id = 1;").fetchone()
        assert art_rows == ("6416", "USBSTOR SanDisk device plugged in")

        cust_rows = res_conn.execute("SELECT action, actor FROM custody_events WHERE id = 1;").fetchone()
        assert cust_rows == ("evidence_ingested", "Evidence Ingestion Engine")

        res_conn.close()
        print("[ASSURANCE] Restored case, evidence, artifact, and custody records match perfectly")
        print("[ASSURANCE] Scope 6 (Backup and Restore Procedure): ALL CHECKS PASSED")


if __name__ == "__main__":
    test_backup_and_restore_assurance()
