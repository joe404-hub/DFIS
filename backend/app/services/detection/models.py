"""Pydantic schemas and dataclasses for the Forensic Detection Engine."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class DetectionRuleInfo(BaseModel):
    rule_id: str
    title: str
    rule_type: str  # "sigma" | "yara"
    description: str = ""
    author: str = ""
    severity: str = "medium"  # informational | low | medium | high | critical
    tags: List[str] = Field(default_factory=list)
    mitre_attack: List[str] = Field(default_factory=list)
    rule_hash: str = ""
    raw_content: str = ""
    file_path: Optional[str] = None
    is_custom: bool = False
    created_at: Optional[datetime] = None


class RuleValidationResult(BaseModel):
    valid: bool
    rule_id: Optional[str] = None
    title: Optional[str] = None
    rule_type: str
    severity: Optional[str] = None
    rule_hash: Optional[str] = None
    errors: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)


class RuleCreateIn(BaseModel):
    rule_type: str  # "sigma" | "yara"
    content: str
    rule_id: Optional[str] = None


class DetectionRunIn(BaseModel):
    rule_ids: Optional[List[str]] = None
    rule_types: List[str] = Field(default_factory=lambda: ["sigma", "yara"])
    evidence_ids: Optional[List[int]] = None


class DetectionStatusUpdateIn(BaseModel):
    status: str  # "unreviewed" | "in_progress" | "verified" | "dismissed" | "false_positive"
    examiner_notes: Optional[str] = ""
    examiner: Optional[str] = None


class DetectionResultOut(BaseModel):
    id: int
    detection_id: str
    case_id: int
    evidence_id: Optional[int] = None
    artifact_id: Optional[int] = None
    rule_id: str
    rule_name: str
    rule_source: str
    severity: str
    detected_at: str
    matched_fields: Dict[str, Any]
    match_explanation: str
    raw_context: Dict[str, Any]
    fingerprint: str
    rule_hash: str = ""
    source_file: str
    evidence_hash: str
    status: str
    examiner_notes: str
    verified_by: str
    verified_at: Optional[str] = None


class DetectionRunSummary(BaseModel):
    case_id: int
    scanned_events_count: int
    scanned_files_count: int
    rules_evaluated_count: int
    new_detections_count: int
    existing_detections_count: int
    total_detections_count: int
    yara_available: bool
    yara_status_message: str = ""
    status: str = "complete"  # "complete" | "partial" | "failed"
    skipped_items: List[Dict[str, Any]] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)
    integrity_failures: List[Dict[str, Any]] = Field(default_factory=list)
    detections: List[DetectionResultOut] = Field(default_factory=list)
