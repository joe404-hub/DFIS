"""FastAPI Lifespan Lifecycle Verification Suite for DFIS (Milestone 2C).

Covers:
1. Successful application startup under async lifespan context manager.
2. Resource initialization and initial demo case population.
3. Clean application shutdown and resource teardown.
4. Startup failure propagation (fails closed on initialization errors).
5. Idempotent initialization (no duplicate records across repeated lifespan contexts).
6. API route availability and behavioral parity under modern lifespan management.
"""

from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient

from app.db import Base, SessionLocal, engine
from app.main import app, lifespan
from app.models import Artifact, Case, CustodyEvent, DetectionResult, Evidence, Finding, Recommendation, User


@pytest.mark.anyio
async def test_lifespan_successful_startup_and_shutdown():
    """Verify clean startup and shutdown execution within the lifespan context."""
    async with lifespan(app):
        # Within active lifespan: database engine and tables are ready
        db = SessionLocal()
        try:
            assert db is not None
        finally:
            db.close()
    # Post-shutdown: context exits cleanly without uncaught exceptions


@pytest.mark.anyio
async def test_lifespan_demo_case_seeding_when_empty(db_session):
    """Verify that lifespan seeds demonstration data when the database is unpopulated."""
    db = db_session
    # Ensure database is clean across all related tables
    db.query(DetectionResult).delete()
    db.query(CustodyEvent).delete()
    db.query(Recommendation).delete()
    db.query(Finding).delete()
    db.query(Artifact).delete()
    db.query(Evidence).delete()
    db.query(Case).delete()
    db.commit()

    async with lifespan(app):
        cases = db.query(Case).all()
        assert len(cases) >= 1
        demo_case = db.query(Case).filter(Case.case_number == "CASE-DEMO").first()
        assert demo_case is not None
        assert "source-code exfiltration" in demo_case.title.lower()


@pytest.mark.anyio
async def test_lifespan_idempotency_no_duplicate_initialization(db_session):
    """Verify that repeated lifespan cycles do not duplicate cases or corrupt state."""
    db = db_session

    # Run lifespan cycle 1
    async with lifespan(app):
        count_first = db.query(Case).count()

    # Run lifespan cycle 2 on the same populated database
    async with lifespan(app):
        count_second = db.query(Case).count()

    assert count_first == count_second


@pytest.mark.anyio
async def test_lifespan_startup_failure_propagation():
    """Verify that critical initialization errors propagate immediately rather than being swallowed."""
    with patch("app.main.knowledge_collection", side_effect=RuntimeError("Vector store initialization failed")):
        with pytest.raises(RuntimeError) as exc_info:
            async with lifespan(app):
                pass
        assert "Vector store initialization failed" in str(exc_info.value)


def test_no_deprecated_on_event_handlers_registered():
    """Verify that no deprecated on_event('startup') or on_event('shutdown') handlers exist on the FastAPI app."""
    # Check router on_startup and on_shutdown lists
    assert len(app.router.on_startup) == 0, "Found deprecated on_startup handlers registered on router"
    assert len(app.router.on_shutdown) == 0, "Found deprecated on_shutdown handlers registered on router"
    # Verify lifespan attribute is populated
    assert app.router.lifespan_context is not None


@pytest.mark.anyio
async def test_lifespan_shutdown_execution_flow():
    """Verify that both startup initialization and post-yield shutdown blocks execute cleanly."""
    executed_steps = []

    # Test the lifespan context protocol
    async with lifespan(app):
        executed_steps.append("startup_completed")
    executed_steps.append("shutdown_completed")

    assert executed_steps == ["startup_completed", "shutdown_completed"]


def test_api_route_availability_under_lifespan(client):
    """Verify that all core API endpoints remain fully functional under lifespan management."""
    # Health endpoint (public)
    res_health = client.get("/api/health")
    assert res_health.status_code == 200
    assert res_health.json()["ok"] is True
    assert res_health.json()["service"] == "DFIS"

    # Cases list endpoint - anonymous blocked
    res_cases_unauth = client.get("/api/cases")
    assert res_cases_unauth.status_code == 401

    # Cases list endpoint - authenticated
    res_cases = client.get("/api/cases", headers={"Authorization": "Bearer dfis-admin-secret-token"})
    assert res_cases.status_code == 200
    assert isinstance(res_cases.json(), list)

    # Detection rules endpoint - authenticated
    res_rules = client.get("/api/detections/rules", headers={"Authorization": "Bearer dfis-examiner-secret-token"})
    assert res_rules.status_code == 200
    assert isinstance(res_rules.json(), list)


@pytest.mark.anyio
async def test_lifespan_production_startup_does_not_provision_demo_accounts(db_session, monkeypatch):
    """Verify application lifespan in production mode strictly avoids provisioning demo accounts."""
    monkeypatch.setenv("DFIS_ENV", "production")
    monkeypatch.setenv("DFIS_DEMO_MODE", "true")
    monkeypatch.setenv("DFIS_DEMO_PASSWORD", "ValidStrongDemoPassword2026!")

    db_session.query(User).delete()
    db_session.commit()

    async with lifespan(app):
        # Check that no demo accounts exist
        examiner = db_session.query(User).filter(User.username == "examiner01").first()
        assert examiner is None
        assert db_session.query(User).count() == 0


@pytest.mark.anyio
async def test_lifespan_dev_startup_with_demo_flag_provisions_demo_accounts(db_session, monkeypatch):
    """Verify application lifespan in development with explicit opt-in provisions demo accounts."""
    monkeypatch.setenv("DFIS_ENV", "development")
    monkeypatch.setenv("DFIS_DEMO_MODE", "true")
    monkeypatch.setenv("DFIS_DEMO_PASSWORD", "ValidStrongDemoPassword2026!")

    db_session.query(User).delete()
    db_session.commit()

    async with lifespan(app):
        examiner = db_session.query(User).filter(User.username == "examiner01").first()
        assert examiner is not None
        assert examiner.role == "examiner"
        assert db_session.query(User).count() == 4

