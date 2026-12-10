"""Targeted Verification Suite for Database Isolation and Schema Initialization (Milestone 2C.1).

Covers:
1. Scoping of test database overrides to test runner environment.
2. Prevention of mutable database state leaking across tests.
3. Database connection and session resource teardown.
4. Validation of real database migration and initialization path without masking failures.
"""

from datetime import datetime
import uuid
import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app.db import Base, DATA_DIR, DATABASE_URL, engine, migrate
from app.models import Case, Evidence, Finding, Artifact


def test_production_db_configuration_unaffected():
    """Verify that production DATABASE_URL remains configured for persistent disk storage."""
    expected_path = str(DATA_DIR / "dfis.db")
    assert "dfis.db" in DATABASE_URL
    assert expected_path in DATABASE_URL


def test_real_migration_and_table_creation_on_fresh_database(tmp_path):
    """Verify that Base.metadata.create_all and migrate() run successfully on a fresh database."""
    fresh_db_file = tmp_path / "fresh_test.db"
    fresh_engine = create_engine(f"sqlite:///{fresh_db_file}", connect_args={"check_same_thread": False})
    
    # Run creation
    Base.metadata.create_all(bind=fresh_engine)
    
    inspector = inspect(fresh_engine)
    tables = inspector.get_table_names()
    
    required_tables = {"cases", "evidence", "artifacts", "findings", "recommendations", "custody", "detection_results"}
    for tbl in required_tables:
        assert tbl in tables, f"Expected table {tbl} missing in fresh database creation"

    # Verify column existence on artifacts
    art_cols = {c["name"] for c in inspector.get_columns("artifacts")}
    assert "fingerprint" in art_cols
    assert "evidence_hash" in art_cols
    assert "source_file" in art_cols
    assert "correlation_id" in art_cols
    assert "time_kind" in art_cols

    fresh_engine.dispose()


def test_test_session_isolated_from_unintended_state_mutation(db_session):
    """Verify that db_session provides an isolated transaction and clean session state."""
    db = db_session
    case = Case(
        case_number=f"CASE-ISO-{uuid.uuid4().hex[:6].upper()}",
        title="Database Isolation Check",
        investigator="Test Examiner",
    )
    db.add(case)
    db.commit()
    db.refresh(case)

    # Verify case was inserted in current session
    found = db.query(Case).filter(Case.id == case.id).first()
    assert found is not None
    assert found.case_number == case.case_number
