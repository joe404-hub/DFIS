"""Targeted Regression Tests for Forensic Event Ingestion Fingerprint Fallback (Milestone 2C.1).

Covers:
1. Preservation of existing valid fingerprints without modification.
2. Deterministic fingerprint computation for identical records missing fingerprint.
3. Distinct fingerprints generated for distinct forensic records.
4. Robust handling of missing, null, malformed, and differently ordered fields.
5. Invariance of evidence hashes, source files, raw event data, and custody metadata.
6. Re-ingestion deduplication consistency and artifact integrity.
"""

from datetime import datetime, timezone
import hashlib
import uuid
import pytest

from app.models import Artifact, Case, Evidence
from app.services.ingestion import EvidenceIngestionEngine
from app.services.timeline import build_timeline, fingerprint


def test_existing_valid_fingerprint_preserved_unchanged(db_session):
    """Verify that records with pre-existing valid fingerprints are preserved exactly as-is."""
    db = db_session
    case = Case(case_number=f"CASE-FP-{uuid.uuid4().hex[:6].upper()}", title="FP Test Case")
    db.add(case)
    db.commit()
    db.refresh(case)

    custom_fp = "custom_precomputed_cryptographic_fingerprint_9876543210abcdef"
    rec = {
        "source_type": "windows_event",
        "event_type": "process_create",
        "timestamp": datetime(2026, 8, 14, 10, 0, 0),
        "user": "analyst",
        "process": "cmd.exe",
        "description": "cmd.exe execution",
        "fingerprint": custom_fp,
        "evidence_hash": "a1b2c3d4e5f67890",
        "source_file": "Security.evtx",
        "raw_data": "<Event>Custom XML</Event>",
    }

    engine = EvidenceIngestionEngine(db, case)
    art = engine._create_artifact_row(evidence_id=1, rec=rec)

    assert art.fingerprint == custom_fp
    assert art.evidence_hash == "a1b2c3d4e5f67890"
    assert art.source_file == "Security.evtx"
    assert art.raw_data == "<Event>Custom XML</Event>"


def test_fallback_fingerprint_deterministic_for_identical_records(db_session):
    """Verify that identical records without a pre-existing fingerprint receive identical fallback fingerprints."""
    db = db_session
    case = Case(case_number=f"CASE-FP-{uuid.uuid4().hex[:6].upper()}", title="FP Test Case")
    db.add(case)
    db.commit()
    db.refresh(case)

    rec1 = {
        "source_type": "pcap",
        "event_type": "network_flow",
        "timestamp": datetime(2026, 8, 14, 12, 30, 0),
        "user": "network_daemon",
        "process": "curl",
        "target": "10.0.0.1:443",
        "description": "Outbound HTTPS flow to 10.0.0.1:443",
        # No fingerprint key provided
    }

    rec2 = {
        "source_type": "pcap",
        "event_type": "network_flow",
        "timestamp": datetime(2026, 8, 14, 12, 30, 0),
        "user": "network_daemon",
        "process": "curl",
        "target": "10.0.0.1:443",
        "description": "Outbound HTTPS flow to 10.0.0.1:443",
        "fingerprint": "",  # Empty string fingerprint
    }

    rec3 = {
        "source_type": "pcap",
        "event_type": "network_flow",
        "timestamp": datetime(2026, 8, 14, 12, 30, 0),
        "user": "network_daemon",
        "process": "curl",
        "target": "10.0.0.1:443",
        "description": "Outbound HTTPS flow to 10.0.0.1:443",
        "fingerprint": None,  # None fingerprint
    }

    engine = EvidenceIngestionEngine(db, case)
    art1 = engine._create_artifact_row(evidence_id=1, rec=rec1)
    art2 = engine._create_artifact_row(evidence_id=1, rec=rec2)
    art3 = engine._create_artifact_row(evidence_id=1, rec=rec3)

    assert art1.fingerprint != ""
    assert len(art1.fingerprint) == 64
    assert art1.fingerprint == art2.fingerprint == art3.fingerprint


def test_distinct_records_receive_distinct_fallback_fingerprints(db_session):
    """Verify that distinct forensic records produce distinct fingerprints."""
    db = db_session
    case = Case(case_number=f"CASE-FP-{uuid.uuid4().hex[:6].upper()}", title="FP Test Case")
    db.add(case)
    db.commit()
    db.refresh(case)

    base_time = datetime(2026, 8, 14, 8, 0, 0)
    records = [
        # Base event
        {"source_type": "sysmon", "event_type": "process_create", "timestamp": base_time, "user": "alice", "process": "powershell.exe", "description": "script1.ps1"},
        # Different timestamp
        {"source_type": "sysmon", "event_type": "process_create", "timestamp": datetime(2026, 8, 14, 8, 1, 0), "user": "alice", "process": "powershell.exe", "description": "script1.ps1"},
        # Different user
        {"source_type": "sysmon", "event_type": "process_create", "timestamp": base_time, "user": "bob", "process": "powershell.exe", "description": "script1.ps1"},
        # Different process
        {"source_type": "sysmon", "event_type": "process_create", "timestamp": base_time, "user": "alice", "process": "cmd.exe", "description": "script1.ps1"},
        # Different event type
        {"source_type": "sysmon", "event_type": "file_create", "timestamp": base_time, "user": "alice", "process": "powershell.exe", "description": "script1.ps1"},
        # Different source type
        {"source_type": "security_log", "event_type": "process_create", "timestamp": base_time, "user": "alice", "process": "powershell.exe", "description": "script1.ps1"},
        # Different description
        {"source_type": "sysmon", "event_type": "process_create", "timestamp": base_time, "user": "alice", "process": "powershell.exe", "description": "script2.ps1"},
    ]

    engine = EvidenceIngestionEngine(db, case)
    fps = [engine._create_artifact_row(evidence_id=1, rec=r).fingerprint for r in records]

    # All fingerprints must be unique
    assert len(fps) == len(set(fps)), "Collision detected across distinct forensic events"


def test_missing_null_malformed_and_unordered_fields_handled_consistently(db_session):
    """Verify that null, missing, differently ordered, or mixed-type fields produce consistent fingerprints without exceptions."""
    db = db_session
    case = Case(case_number=f"CASE-FP-{uuid.uuid4().hex[:6].upper()}", title="FP Test Case")
    db.add(case)
    db.commit()
    db.refresh(case)

    # Order 1
    rec_order1 = {
        "source_type": "browser",
        "event_type": "url_visit",
        "timestamp": datetime(2026, 8, 14, 15, 0, 0),
        "user": "analyst",
        "target": "https://example.com",
        "description": "Visited example.com",
    }

    # Order 2 (reversed insertion order)
    rec_order2 = {
        "description": "Visited example.com",
        "target": "https://example.com",
        "user": "analyst",
        "timestamp": datetime(2026, 8, 14, 15, 0, 0),
        "event_type": "url_visit",
        "source_type": "browser",
    }

    # Record with nulls
    rec_nulls = {
        "source_type": None,
        "event_type": None,
        "timestamp": None,
        "user": None,
        "target": None,
        "process": None,
        "description": None,
    }

    # Empty record
    rec_empty = {}

    engine = EvidenceIngestionEngine(db, case)
    art_order1 = engine._create_artifact_row(evidence_id=1, rec=rec_order1)
    art_order2 = engine._create_artifact_row(evidence_id=1, rec=rec_order2)
    art_nulls = engine._create_artifact_row(evidence_id=1, rec=rec_nulls)
    art_empty = engine._create_artifact_row(evidence_id=1, rec=rec_empty)

    # Key order must not affect SHA-256 fingerprint
    assert art_order1.fingerprint == art_order2.fingerprint
    assert len(art_order1.fingerprint) == 64

    # Null and empty records must not crash and produce valid 64-char hex fingerprints
    assert len(art_nulls.fingerprint) == 64
    assert len(art_empty.fingerprint) == 64
    assert art_nulls.fingerprint == art_empty.fingerprint


def test_fallback_does_not_overwrite_evidence_metadata_or_raw_content(db_session):
    """Verify that calculating fallback fingerprints leaves all evidentiary metadata, hashes, and raw data intact."""
    db = db_session
    case = Case(case_number=f"CASE-FP-{uuid.uuid4().hex[:6].upper()}", title="FP Test Case")
    db.add(case)
    db.commit()
    db.refresh(case)

    rec = {
        "source_type": "memory",
        "event_type": "process_snapshot",
        "timestamp": datetime(2026, 8, 14, 11, 0, 0),
        "actor": "system",
        "process": "lsass.exe",
        "pid": "680",
        "description": "LSASS Process Memory Space",
        "evidence_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "source_file": "memdump.raw",
        "parser_name": "Memory Process/Network Parser",
        "raw_data": "0x00007FF7C0000000: MZHeader LSASS Executable",
        "time_kind": "observation",
        "observation_time": "2026-08-14 11:00:00 UTC",
    }

    engine = EvidenceIngestionEngine(db, case)
    art = engine._create_artifact_row(evidence_id=42, rec=rec)

    assert art.evidence_id == 42
    assert art.evidence_hash == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert art.source_file == "memdump.raw"
    assert art.parser_name == "Memory Process/Network Parser"
    assert art.raw_data == "0x00007FF7C0000000: MZHeader LSASS Executable"
    assert art.time_kind == "observation"
    assert art.observation_time == "2026-08-14 11:00:00 UTC"
    assert art.pid == "680"
    assert len(art.fingerprint) == 64


def test_reingestion_deduplication_preservation():
    """Verify that re-ingesting duplicate records via timeline builder preserves deduplication behavior."""
    raw_event = {
        "source_type": "windows_event",
        "event_type": "logon",
        "timestamp": datetime(2026, 8, 14, 9, 0, 0),
        "user": "administrator",
        "host": "DC-01",
        "description": "Event 4624 Logon Successful",
    }

    # Build timeline with duplicate events
    timeline_batch1 = build_timeline([raw_event])
    assert len(timeline_batch1) == 1

    timeline_batch2 = build_timeline([raw_event, raw_event, dict(raw_event)])
    # Deduplication should collapse the 3 duplicates into 1 timeline event
    non_correlated = [e for e in timeline_batch2 if e.get("source_type") != "correlated"]
    assert len(non_correlated) == 1
    assert non_correlated[0]["fingerprint"] == timeline_batch1[0]["fingerprint"]
