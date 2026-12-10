"""Assurance Verification Script for Scope 1: SQLite Configuration & Concurrency."""

import os
import sqlite3
import time
import tempfile
import threading
from pathlib import Path
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from app.db import configure_sqlite_connection, Base


def test_sqlite_assurance():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test_assurance.db"
        db_url = f"sqlite:///{db_path}"

        # Test environment variable override
        os.environ["DFIS_BUSY_TIMEOUT_MS"] = "200"

        engine = create_engine(db_url, connect_args={"check_same_thread": False})
        event.listen(engine, "connect", configure_sqlite_connection)

        Session = sessionmaker(bind=engine)

        # 1. Initialize schema
        with engine.begin() as conn:
            conn.execute(text("CREATE TABLE cases (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);"))
            conn.execute(text("CREATE TABLE evidence (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER NOT NULL REFERENCES cases(id), filename TEXT NOT NULL);"))

        # Verify PRAGMAs on live connection
        with engine.connect() as conn:
            fk = conn.execute(text("PRAGMA foreign_keys;")).scalar()
            timeout = conn.execute(text("PRAGMA busy_timeout;")).scalar()
            journal = conn.execute(text("PRAGMA journal_mode;")).scalar()
            sync = conn.execute(text("PRAGMA synchronous;")).scalar()

            print(f"[ASSURANCE] PRAGMA foreign_keys: {fk} (Expected: 1)")
            print(f"[ASSURANCE] PRAGMA busy_timeout: {timeout}ms (Expected: 200)")
            print(f"[ASSURANCE] PRAGMA journal_mode: {journal.upper()} (Expected: WAL)")
            print(f"[ASSURANCE] PRAGMA synchronous: {sync} (Expected: 1/NORMAL)")

            assert fk == 1, "foreign_keys must be 1"
            assert timeout == 200, "busy_timeout must match DFIS_BUSY_TIMEOUT_MS"
            assert journal.upper() == "WAL", "journal_mode must be WAL"

        # 2. Foreign Key Constraint Enforcement
        fk_blocked = False
        try:
            with engine.begin() as conn:
                conn.execute(text("INSERT INTO evidence (case_id, filename) VALUES (999, 'orphan.bin');"))
        except Exception as e:
            fk_blocked = True
            print(f"[ASSURANCE] Foreign key block verified: {type(e).__name__}")
        assert fk_blocked, "Foreign key constraint MUST block orphan rows"

        # 3. Atomic Rollback Verification
        with engine.begin() as conn:
            conn.execute(text("INSERT INTO cases (name) VALUES ('Case 1');"))

        initial_count = engine.connect().execute(text("SELECT COUNT(*) FROM cases;")).scalar()
        rollback_verified = False
        try:
            with engine.begin() as conn:
                conn.execute(text("INSERT INTO cases (name) VALUES ('Case 2');"))
                conn.execute(text("INSERT INTO cases (id, name) VALUES (1, 'Duplicate ID Case');"))  # Unique violation
        except Exception:
            rollback_verified = True

        after_count = engine.connect().execute(text("SELECT COUNT(*) FROM cases;")).scalar()
        print(f"[ASSURANCE] Atomic rollback: Initial count={initial_count}, After failure count={after_count}")
        assert rollback_verified and initial_count == after_count, "Rollback must leave no partial rows"

        # 4. Concurrent Readers and Writer
        errors = []
        reader_successes = []

        def reader_worker(stop_evt):
            while not stop_evt.is_set():
                try:
                    s = Session()
                    count = s.execute(text("SELECT COUNT(*) FROM cases;")).scalar()
                    reader_successes.append(count)
                    s.close()
                except Exception as ex:
                    errors.append(f"Reader error: {ex}")
                time.sleep(0.01)

        stop_event = threading.Event()
        threads = [threading.Thread(target=reader_worker, args=(stop_event,)) for _ in range(4)]
        for t in threads:
            t.start()

        # Writer inserts rows
        for i in range(10):
            with engine.begin() as conn:
                conn.execute(text(f"INSERT INTO cases (name) VALUES ('Concurrent Case {i}');"))
            time.sleep(0.02)

        stop_event.set()
        for t in threads:
            t.join()

        print(f"[ASSURANCE] Concurrent reader reads completed: {len(reader_successes)}, errors: {len(errors)}")
        assert len(errors) == 0, f"Readers encountered errors during active write: {errors}"
        assert len(reader_successes) > 10, "Readers must successfully read during active writes"

        # 5. Busy Timeout Exhaustion Test
        # Writer A opens raw transaction with BEGIN EXCLUSIVE
        conn_a = sqlite3.connect(str(db_path), timeout=0.1)
        conn_a.execute("BEGIN EXCLUSIVE;")
        conn_a.execute("INSERT INTO cases (name) VALUES ('Locked Case A');")

        # Writer B attempts write with busy_timeout=100ms
        conn_b = sqlite3.connect(str(db_path), timeout=0.1)  # 100ms timeout
        busy_timeout_hit = False
        start_time = time.time()
        try:
            conn_b.execute("INSERT INTO cases (name) VALUES ('Blocked Case B');")
        except sqlite3.OperationalError as op_err:
            elapsed = time.time() - start_time
            if "database is locked" in str(op_err) or "busy" in str(op_err).lower():
                busy_timeout_hit = True
                print(f"[ASSURANCE] Busy timeout exhaustion verified: '{op_err}' after {elapsed*1000:.1f}ms")
        finally:
            conn_a.rollback()
            conn_a.close()
            conn_b.close()

        assert busy_timeout_hit, "Concurrent exclusive write MUST exhaust busy_timeout and raise operational error"

        print("[ASSURANCE] Scope 1 (SQLite Configuration & Concurrency): ALL CHECKS PASSED")


if __name__ == "__main__":
    test_sqlite_assurance()
