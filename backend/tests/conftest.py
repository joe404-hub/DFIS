"""Pytest Configuration for Isolated Testing Database."""

import os
# Explicitly enable dev tokens and development environment for test fixtures
os.environ.setdefault("DFIS_ENV", "development")
os.environ.setdefault("DFIS_ALLOW_DEV_TOKENS", "true")

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base, migrate
import app.db as app_db
import app.models  # Ensure all model tables are registered on Base.metadata

TEST_ENGINE = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
TestSessionLocal = sessionmaker(bind=TEST_ENGINE, autoflush=False, autocommit=False)


@pytest.fixture(scope="session", autouse=True)
def setup_test_schema():
    """Create test tables in memory and bind test engine for the test session."""
    Base.metadata.create_all(bind=TEST_ENGINE)
    app_db.engine = TEST_ENGINE
    app_db.SessionLocal = TestSessionLocal
    yield
    Base.metadata.drop_all(bind=TEST_ENGINE)


@pytest.fixture(autouse=True)
def clean_db_tables():
    """Ensure clean table state across individual test executions to guarantee test isolation."""
    yield
    with TEST_ENGINE.begin() as conn:
        for table in reversed(Base.metadata.sorted_tables):
            conn.execute(table.delete())


@pytest.fixture
def db_session():
    """Provide an isolated database session per test."""
    db = TestSessionLocal()
    try:
        yield db
    finally:
        db.rollback()
        db.close()


@pytest.fixture
def client(db_session):
    """Provide an isolated FastAPI TestClient with database session override."""
    from fastapi.testclient import TestClient
    from app.db import get_db
    from app.main import app

    app.dependency_overrides[get_db] = lambda: db_session
    yield TestClient(app)
    app.dependency_overrides.clear()

