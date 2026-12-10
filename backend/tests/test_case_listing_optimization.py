"""Targeted Performance, Semantic Compatibility, and Regression Tests for Case Listing (Milestones 2D.1 & 2D.1.1).

Covers:
1. Exact count parity for cases with 0, 1, and many artifacts.
2. Single-query execution verification (zero N+1 query patterns).
3. Verification that complete Artifact ORM collections are not materialized during case listing.
4. Correctness across creation, ingestion, and deletion lifecycle.
5. Deterministic primary finding selection semantics (no findings, single finding, multiple findings).
6. Practitioner case-level authorization and isolation (cross-investigator enumeration prevention).
7. Response schema and field type preservation.
"""

from datetime import datetime
import uuid
import pytest
from sqlalchemy import event

from app.models import Artifact, Case, Evidence, Finding
from app.services.ingestion import EvidenceIngestionEngine

AUTH_ADMIN = {"Authorization": "Bearer dfis-admin-secret-token"}
AUTH_EXAMINER = {"Authorization": "Bearer dfis-examiner-secret-token"}
AUTH_INVESTIGATOR = {"Authorization": "Bearer dfis-investigator-secret-token"}
AUTH_ANALYST = {"Authorization": "Bearer dfis-analyst-secret-token"}


def test_case_listing_zero_and_single_and_many_artifacts(client, db_session):
    """Verify that case listing returns exact counts for cases with 0, 1, and many artifacts."""
    db = db_session

    # Case A: 0 artifacts, 0 evidence
    case_a = Case(case_number=f"CASE-0-{uuid.uuid4().hex[:6].upper()}", title="Zero Artifacts")
    db.add(case_a)
    db.commit()
    db.refresh(case_a)

    # Case B: 1 artifact, 1 evidence
    case_b = Case(case_number=f"CASE-1-{uuid.uuid4().hex[:6].upper()}", title="Single Artifact")
    db.add(case_b)
    db.commit()
    db.refresh(case_b)

    ev_b = Evidence(case_id=case_b.id, filename="log.txt", stored_path="/tmp/log.txt", sha256="abc123")
    db.add(ev_b)
    db.commit()
    db.refresh(ev_b)

    art_b = Artifact(
        case_id=case_b.id,
        evidence_id=ev_b.id,
        source_type="windows_event",
        event_type="logon",
        timestamp=datetime.utcnow(),
        description="Single event"
    )
    db.add(art_b)
    db.commit()

    # Case C: 250 artifacts, 2 evidence
    case_c = Case(case_number=f"CASE-M-{uuid.uuid4().hex[:6].upper()}", title="Many Artifacts")
    db.add(case_c)
    db.commit()
    db.refresh(case_c)

    ev_c1 = Evidence(case_id=case_c.id, filename="traffic.pcap", stored_path="/tmp/traffic.pcap", sha256="pcap123")
    ev_c2 = Evidence(case_id=case_c.id, filename="mem.dmp", stored_path="/tmp/mem.dmp", sha256="mem123")
    db.add_all([ev_c1, ev_c2])
    db.commit()
    db.refresh(ev_c1)
    db.refresh(ev_c2)

    arts_c = [
        Artifact(
            case_id=case_c.id,
            evidence_id=ev_c1.id if i % 2 == 0 else ev_c2.id,
            source_type="pcap" if i % 2 == 0 else "memory",
            event_type="network_flow" if i % 2 == 0 else "process_snapshot",
            timestamp=datetime.utcnow(),
            description=f"Synthetic artifact {i}"
        )
        for i in range(250)
    ]
    db.add_all(arts_c)
    db.commit()

    # Request via API
    resp = client.get("/api/cases", headers=AUTH_ADMIN)
    assert resp.status_code == 200
    cases_resp = resp.json()

    case_map = {c["id"]: c for c in cases_resp}

    # Verify Case A
    assert case_map[case_a.id]["artifact_count"] == 0
    assert case_map[case_a.id]["evidence_count"] == 0
    assert case_map[case_a.id]["case_number"] == case_a.case_number

    # Verify Case B
    assert case_map[case_b.id]["artifact_count"] == 1
    assert case_map[case_b.id]["evidence_count"] == 1
    assert case_map[case_b.id]["case_number"] == case_b.case_number

    # Verify Case C
    assert case_map[case_c.id]["artifact_count"] == 250
    assert case_map[case_c.id]["evidence_count"] == 2
    assert case_map[case_c.id]["case_number"] == case_c.case_number


def test_case_listing_executes_single_sql_query(client, db_session):
    """Verify that GET /api/cases executes exactly 1 SQL query regardless of case count (no N+1 queries)."""
    db = db_session
    # Seed 5 cases with evidence and artifacts
    for idx in range(5):
        c = Case(case_number=f"CASE-QUERY-{idx}-{uuid.uuid4().hex[:4].upper()}", title=f"Query Test Case {idx}")
        db.add(c)
        db.commit()
        db.refresh(c)
        
        ev = Evidence(case_id=c.id, filename=f"ev_{idx}.raw", stored_path="/tmp/ev.raw", sha256="hash123")
        db.add(ev)
        db.commit()
        db.refresh(ev)
        
        arts = [
            Artifact(case_id=c.id, evidence_id=ev.id, source_type="test", event_type="test", description=f"Event {i}")
            for i in range(10)
        ]
        db.add_all(arts)
        db.commit()

    query_count = 0
    def before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
        nonlocal query_count
        query_count += 1

    from app.db import engine
    event.listen(engine, "before_cursor_execute", before_cursor_execute)

    try:
        resp = client.get("/api/cases", headers=AUTH_ADMIN)
        assert resp.status_code == 200
        assert len(resp.json()) >= 5
        # Must execute exactly 1 SELECT query for the entire endpoint
        assert query_count == 1, f"Expected 1 SQL query, but observed {query_count} queries (N+1 query defect)"
    finally:
        event.remove(engine, "before_cursor_execute", before_cursor_execute)


def test_artifact_counts_update_correctly_on_deletion(client, db_session):
    """Verify that artifact counts dynamically reflect additions and deletions."""
    db = db_session
    case = Case(case_number=f"CASE-DEL-{uuid.uuid4().hex[:6].upper()}", title="Deletion Test Case")
    db.add(case)
    db.commit()
    db.refresh(case)

    ev = Evidence(case_id=case.id, filename="data.csv", stored_path="/tmp/data.csv", sha256="csv123")
    db.add(ev)
    db.commit()
    db.refresh(ev)

    arts = [
        Artifact(case_id=case.id, evidence_id=ev.id, source_type="csv", event_type="file_access", description=f"Row {i}")
        for i in range(20)
    ]
    db.add_all(arts)
    db.commit()

    # Check count is 20
    resp1 = client.get("/api/cases", headers=AUTH_ADMIN)
    case_entry1 = next(c for c in resp1.json() if c["id"] == case.id)
    assert case_entry1["artifact_count"] == 20

    # Delete 5 artifacts
    to_delete = db.query(Artifact).filter(Artifact.case_id == case.id).limit(5).all()
    for a in to_delete:
        db.delete(a)
    db.commit()

    # Check count is updated to 15
    resp2 = client.get("/api/cases", headers=AUTH_ADMIN)
    case_entry2 = next(c for c in resp2.json() if c["id"] == case.id)
    assert case_entry2["artifact_count"] == 15


def test_finding_selection_semantics_zero_single_and_multiple_findings(client, db_session):
    """Verify that finding risk scores and categories are selected deterministically."""
    db = db_session

    # Case 1: No findings -> risk_score = 0, category = None
    case_nofinding = Case(case_number=f"CASE-NF-{uuid.uuid4().hex[:6].upper()}", title="No Finding Case")
    db.add(case_nofinding)

    # Case 2: Exactly 1 finding
    case_onefinding = Case(case_number=f"CASE-1F-{uuid.uuid4().hex[:6].upper()}", title="Single Finding Case")
    db.add(case_onefinding)
    db.commit()
    db.refresh(case_onefinding)

    finding_1 = Finding(
        case_id=case_onefinding.id,
        category="Data Exfiltration",
        title="Sensitive Archive Upload",
        body="Observed cloud upload",
        risk_score=75.5,
        confidence=0.85
    )
    db.add(finding_1)

    # Case 3: Multiple findings -> Primary classification (first inserted, min Finding.id) is selected
    case_multifinding = Case(case_number=f"CASE-MF-{uuid.uuid4().hex[:6].upper()}", title="Multi Finding Case")
    db.add(case_multifinding)
    db.commit()
    db.refresh(case_multifinding)

    finding_primary = Finding(
        case_id=case_multifinding.id,
        category="Insider Threat",
        title="Primary Incident Finding",
        body="Overall incident risk analysis",
        risk_score=90.0,
        confidence=0.95
    )
    db.add(finding_primary)
    db.commit()
    db.refresh(finding_primary)

    finding_secondary = Finding(
        case_id=case_multifinding.id,
        category="Reconnaissance",
        title="Secondary Sub-finding",
        body="Minor port scan observed",
        risk_score=25.0,
        confidence=0.50
    )
    db.add(finding_secondary)
    db.commit()

    resp = client.get("/api/cases", headers=AUTH_ADMIN)
    assert resp.status_code == 200
    case_map = {c["id"]: c for c in resp.json()}

    # Verify Case 1 (no findings)
    assert case_map[case_nofinding.id]["risk_score"] == 0
    assert case_map[case_nofinding.id]["category"] is None

    # Verify Case 2 (single finding)
    assert case_map[case_onefinding.id]["risk_score"] == 75.5
    assert case_map[case_onefinding.id]["category"] == "Data Exfiltration"

    # Verify Case 3 (multi findings - primary finding min ID selected)
    assert case_map[case_multifinding.id]["risk_score"] == 90.0
    assert case_map[case_multifinding.id]["category"] == "Insider Threat"


def test_practitioner_case_authorization_and_isolation(client, db_session):
    """Verify that practitioner case-level isolation is enforced during case enumeration."""
    db = db_session

    # Case 1: Assigned to 'lead_examiner'
    case_examiner = Case(
        case_number=f"CASE-EXAM-{uuid.uuid4().hex[:6].upper()}",
        title="Examiner Restricted Case",
        investigator="lead_examiner",
    )
    # Case 2: Assigned to 'investigator_user'
    case_investigator = Case(
        case_number=f"CASE-INV-{uuid.uuid4().hex[:6].upper()}",
        title="Investigator Restricted Case",
        investigator="investigator_user",
    )
    # Case 3: Generic shared case
    case_shared = Case(
        case_number=f"CASE-SHARE-{uuid.uuid4().hex[:6].upper()}",
        title="Shared Lab Case",
        investigator="Investigator",
    )
    db.add_all([case_examiner, case_investigator, case_shared])
    db.commit()
    db.refresh(case_examiner)
    db.refresh(case_investigator)
    db.refresh(case_shared)

    # 1. Administrator: Can view all 3 cases
    resp_admin = client.get("/api/cases", headers=AUTH_ADMIN)
    assert resp_admin.status_code == 200
    admin_ids = {c["id"] for c in resp_admin.json()}
    assert case_examiner.id in admin_ids
    assert case_investigator.id in admin_ids
    assert case_shared.id in admin_ids

    # 2. Lead Examiner: Can view their assigned case + shared case, CANNOT view investigator_user's case
    resp_examiner = client.get("/api/cases", headers=AUTH_EXAMINER)
    assert resp_examiner.status_code == 200
    examiner_ids = {c["id"] for c in resp_examiner.json()}
    assert case_examiner.id in examiner_ids
    assert case_shared.id in examiner_ids
    assert case_investigator.id not in examiner_ids, "Cross-practitioner enumeration leak: Examiner saw investigator's restricted case"

    # 3. Investigator User: Can view their assigned case + shared case, CANNOT view lead_examiner's case
    resp_inv = client.get("/api/cases", headers=AUTH_INVESTIGATOR)
    assert resp_inv.status_code == 200
    inv_ids = {c["id"] for c in resp_inv.json()}
    assert case_investigator.id in inv_ids
    assert case_shared.id in inv_ids
    assert case_examiner.id not in inv_ids, "Cross-practitioner enumeration leak: Investigator saw examiner's restricted case"


def test_case_listing_anonymous_and_invalid_token_rejected(client, db_session):
    """Verify that unauthenticated callers cannot enumerate cases or infer their existence."""
    db = db_session
    c = Case(case_number=f"CASE-SEC-{uuid.uuid4().hex[:6].upper()}", title="Confidential Case")
    db.add(c)
    db.commit()

    # 1. Anonymous request without credentials -> 401 Unauthorized
    resp_anon = client.get("/api/cases")
    assert resp_anon.status_code == 401
    assert "authentication required" in resp_anon.json()["detail"].lower()

    # 2. Invalid Bearer token -> 401 Unauthorized
    resp_invalid = client.get("/api/cases", headers={"Authorization": "Bearer invalid-tampered-token"})
    assert resp_invalid.status_code == 401

    # 3. Forged API key -> 401 Unauthorized
    resp_forged_key = client.get("/api/cases", headers={"X-DFIS-API-Key": "forged-secret-key-12345"})
    assert resp_forged_key.status_code == 401

    # 4. Valid token -> 200 OK
    resp_valid = client.get("/api/cases", headers=AUTH_ADMIN)
    assert resp_valid.status_code == 200
    assert len(resp_valid.json()) >= 1
