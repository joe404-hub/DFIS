"""Forensic Detection Engine Orchestrator for DFIS.

Coordinates Sigma-style structured event detection and YARA file scanning.
Enforces evidentiary traceability, stable content hashing, deduplication correctness,
tamper-proof read-only scanning with custody hash verification, and examiner review workflows.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.db import DATA_DIR
from app.models import Artifact, Case, CustodyEvent, DetectionResult, Evidence
from app.services.detection.models import (
    DetectionResultOut,
    DetectionRuleInfo,
    DetectionRunSummary,
    RuleValidationResult,
)
from app.services.detection.sigma_engine import (
    RegexEvaluationTimeoutError,
    RegexInputOversizedWarning,
    SigmaEngine,
    SigmaRule,
)
from app.services.detection.yara_engine import YaraEngine, YaraRule

RULES_DIR = Path(__file__).resolve().parent / "rules"
CUSTOM_RULES_DIR = DATA_DIR / "rules" / "custom"
CUSTOM_RULES_DIR.mkdir(parents=True, exist_ok=True)

SAFE_RULE_ID_REGEX = re.compile(r"^[A-Za-z0-9_\-\.]{1,128}$")


class DetectionEngine:
    """Singleton Forensic Detection Subsystem Manager."""

    _instance: Optional["DetectionEngine"] = None

    def __init__(self):
        self.sigma = SigmaEngine()
        self.yara = YaraEngine()
        self.load_all_rules()

    @classmethod
    def get_instance(cls) -> "DetectionEngine":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def load_all_rules(self) -> None:
        """Load bundled and custom Sigma and YARA rules from disk."""
        # 1. Load built-in Sigma rules
        sigma_dir = RULES_DIR / "sigma"
        if sigma_dir.is_dir():
            for p in sorted(sigma_dir.glob("*.yml")):
                try:
                    content = p.read_text(encoding="utf-8")
                    rule = self.sigma.parse_rule_yaml(content, source_path=str(p), is_custom=False)
                    self.sigma.add_rule(rule)
                except Exception:
                    pass

        # 2. Load built-in YARA rules
        yara_dir = RULES_DIR / "yara"
        if yara_dir.is_dir():
            for p in sorted(yara_dir.glob("*.yar")):
                try:
                    content = p.read_text(encoding="utf-8")
                    parsed_yara_rules = self.yara.parse_rule_source(content, source_path=str(p), is_custom=False)
                    for yr in parsed_yara_rules:
                        self.yara.add_rule_source(yr)
                except Exception:
                    pass

        # 3. Load custom rules
        if CUSTOM_RULES_DIR.is_dir():
            for p in sorted(CUSTOM_RULES_DIR.glob("*.yml")):
                try:
                    content = p.read_text(encoding="utf-8")
                    rule = self.sigma.parse_rule_yaml(content, source_path=str(p), is_custom=True)
                    self.sigma.add_rule(rule)
                except Exception:
                    pass
            for p in sorted(CUSTOM_RULES_DIR.glob("*.yar")):
                try:
                    content = p.read_text(encoding="utf-8")
                    for yr in self.yara.parse_rule_source(content, source_path=str(p), is_custom=True):
                        self.yara.add_rule_source(yr)
                except Exception:
                    pass

    def list_rules(
        self,
        rule_type: Optional[str] = None,
        severity: Optional[str] = None,
        tag: Optional[str] = None,
    ) -> list[DetectionRuleInfo]:
        """Return list of active detection rules matching criteria."""
        rules_out: list[DetectionRuleInfo] = []

        if not rule_type or rule_type.lower() == "sigma":
            for r in self.sigma.list_rules():
                if severity and r.severity.lower() != severity.lower():
                    continue
                if tag and not any(tag.lower() in t.lower() for t in r.tags):
                    continue
                rules_out.append(r.to_info())

        if not rule_type or rule_type.lower() == "yara":
            for yr in self.yara.list_rules():
                if severity and yr.severity.lower() != severity.lower():
                    continue
                if tag and not any(tag.lower() in t.lower() for t in yr.tags):
                    continue
                rules_out.append(yr.to_info())

        return rules_out

    def get_rule(self, rule_id: str) -> Optional[DetectionRuleInfo]:
        """Find a rule by its identifier."""
        s_rule = self.sigma.get_rule(rule_id)
        if s_rule:
            return s_rule.to_info()
        y_rule = self.yara.get_rule(rule_id)
        if y_rule:
            return y_rule.to_info()
        return None

    def validate_rule(self, rule_type: str, content: str) -> RuleValidationResult:
        """Validate raw rule content without saving."""
        rt = rule_type.strip().lower()
        if rt == "sigma":
            return self.sigma.validate_rule_yaml(content)
        elif rt == "yara":
            return self.yara.validate_rule_source(content)
        else:
            return RuleValidationResult(
                valid=False,
                rule_type=rule_type,
                errors=[f"Unsupported rule type: '{rule_type}'. Supported: 'sigma', 'yara'"],
            )

    def create_custom_rule(self, rule_type: str, content: str, rule_id: Optional[str] = None) -> DetectionRuleInfo:
        """Validate, persist, and register a custom detection rule with path sanitization."""
        validation = self.validate_rule(rule_type, content)
        if not validation.valid:
            raise HTTPException(
                status_code=400,
                detail=f"Rule validation failed: {'; '.join(validation.errors)}",
            )

        rt = rule_type.strip().lower()
        if rt == "sigma":
            rule = self.sigma.parse_rule_yaml(content, is_custom=True)
            if rule_id:
                rule.rule_id = rule_id

            if not SAFE_RULE_ID_REGEX.match(rule.rule_id):
                raise HTTPException(400, f"Invalid rule ID '{rule.rule_id}'. Must be alphanumeric with - or _")

            save_path = CUSTOM_RULES_DIR / f"{rule.rule_id}.yml"
            save_path.write_text(content, encoding="utf-8")
            rule.file_path = str(save_path)
            self.sigma.add_rule(rule)
            return rule.to_info()

        elif rt == "yara":
            parsed_rules = self.yara.parse_rule_source(content, is_custom=True)
            if not parsed_rules:
                raise HTTPException(400, "No valid YARA rule found in content.")
            primary = parsed_rules[0]
            if rule_id:
                primary.rule_id = rule_id

            if not SAFE_RULE_ID_REGEX.match(primary.rule_id):
                raise HTTPException(400, f"Invalid rule ID '{primary.rule_id}'.")

            save_path = CUSTOM_RULES_DIR / f"{primary.rule_id}.yar"
            save_path.write_text(content, encoding="utf-8")
            for yr in parsed_rules:
                yr.file_path = str(save_path)
                self.yara.add_rule_source(yr)
            return primary.to_info()

        raise HTTPException(400, f"Unsupported rule type '{rule_type}'")

    def run_case_detection(
        self,
        db: Session,
        case: Case,
        rule_ids: Optional[list[str]] = None,
        rule_types: Optional[list[str]] = None,
        evidence_ids: Optional[list[int]] = None,
    ) -> DetectionRunSummary:
        """Execute Sigma event matching and YARA file scanning against a case with integrity verification."""
        active_types = [t.lower() for t in (rule_types or ["sigma", "yara"])]
        rule_filter_set = set(rule_ids) if rule_ids else None

        scanned_events_count = 0
        scanned_files_count = 0
        rules_evaluated_count = 0
        new_detections: list[DetectionResult] = []
        existing_detections: list[DetectionResult] = []
        skipped_items: list[dict[str, Any]] = []
        errors: list[str] = []
        integrity_failures: list[dict[str, Any]] = []

        # 1. SIGMA EVENT DETECTION OVER NORMALIZED ARTIFACTS
        if "sigma" in active_types:
            art_query = db.query(Artifact).filter(Artifact.case_id == case.id)
            if evidence_ids:
                art_query = art_query.filter(Artifact.evidence_id.in_(evidence_ids))
            artifacts = art_query.all()
            scanned_events_count = len(artifacts)

            candidate_sigma_rules = [
                r for r in self.sigma.list_rules()
                if rule_filter_set is None or r.rule_id in rule_filter_set
            ]
            rules_evaluated_count += len(candidate_sigma_rules)

            for art in artifacts:
                ev_dict = self._artifact_to_schema_dict(art)
                for s_rule in candidate_sigma_rules:
                    try:
                        is_match, hit_fields, explanation = self.sigma.match_event(ev_dict, s_rule)
                    except RegexEvaluationTimeoutError as te:
                        errors.append(f"Sigma rule '{s_rule.rule_id}' regex evaluation timed out: {te}")
                        skipped_items.append({
                            "item_type": "rule",
                            "identifier": s_rule.rule_id,
                            "reason": f"Regex evaluation timed out on artifact {art.id}: {te}",
                            "status": "timeout",
                        })
                        continue
                    except RegexInputOversizedWarning as ow:
                        errors.append(f"Sigma rule '{s_rule.rule_id}' input limit exceeded on artifact {art.id}: {ow}")
                        skipped_items.append({
                            "item_type": "event_field",
                            "identifier": f"artifact_{art.id}:{ow.field_name}",
                            "reason": (
                                f"Event field '{ow.field_name}' ({ow.actual_len} chars) exceeded maximum regex evaluation "
                                f"limit ({ow.max_len} chars) for rule '{s_rule.rule_id}'. Incomplete evaluation."
                            ),
                            "status": "oversized_input",
                        })
                        continue
                    except Exception as e:
                        errors.append(f"Sigma rule '{s_rule.rule_id}' evaluation error on artifact {art.id}: {e}")
                        continue

                    if is_match:
                        # Include rule content hash & evidence content hash for stable deduplication
                        rule_hash = s_rule.rule_hash or hashlib.sha256(s_rule.raw_content.encode("utf-8")).hexdigest()
                        ev_hash = art.evidence_hash or ""
                        art_fp = art.fingerprint or ""
                        fp_source = f"{case.id}:{s_rule.rule_id}:{rule_hash}:{art.evidence_id}:{ev_hash}:{art.id}:{art_fp}:{art.source_file or ''}"
                        fingerprint = hashlib.sha256(fp_source.encode("utf-8")).hexdigest()

                        existing = (
                            db.query(DetectionResult)
                            .filter(
                                DetectionResult.case_id == case.id,
                                DetectionResult.fingerprint == fingerprint,
                            )
                            .first()
                        )

                        if existing:
                            existing_detections.append(existing)
                        else:
                            det = DetectionResult(
                                detection_id=f"det_{uuid.uuid4().hex[:16]}",
                                case_id=case.id,
                                evidence_id=art.evidence_id,
                                artifact_id=art.id,
                                rule_id=s_rule.rule_id,
                                rule_name=s_rule.title,
                                rule_source="sigma",
                                severity=s_rule.severity,
                                detected_at=datetime.utcnow(),
                                matched_fields=json.dumps(hit_fields),
                                match_explanation=explanation,
                                raw_context=json.dumps({
                                    "event_id": art.event_id,
                                    "source_type": art.source_type,
                                    "artifact_type": art.artifact_type,
                                    "event_type": art.event_type,
                                    "process": art.process,
                                    "target": art.target,
                                    "actor": art.actor,
                                    "timestamp_utc": art.timestamp_utc,
                                    "source_file": art.source_file,
                                    "description": art.description,
                                }),
                                fingerprint=fingerprint,
                                rule_hash=rule_hash,
                                source_file=art.source_file or "",
                                evidence_hash=ev_hash,
                                status="unreviewed",
                            )
                            db.add(det)
                            new_detections.append(det)

        # 2. YARA FILE SCANNING OVER ACQUIRED EVIDENCE FILES
        yara_available = self.yara.is_available
        yara_msg = ""
        if "yara" in active_types:
            ev_query = db.query(Evidence).filter(Evidence.case_id == case.id)
            if evidence_ids:
                ev_query = ev_query.filter(Evidence.id.in_(evidence_ids))
            evidence_list = ev_query.all()
            scanned_files_count = len(evidence_list)

            candidate_yara_rules = [
                yr for yr in self.yara.list_rules()
                if rule_filter_set is None or yr.rule_id in rule_filter_set
            ]
            rules_evaluated_count += len(candidate_yara_rules)

            if not yara_available:
                yara_msg = "yara-python is not installed. YARA scanning was skipped."
                skipped_items.append({
                    "item_type": "subsystem",
                    "identifier": "yara",
                    "reason": "yara-python runtime dependency is not installed.",
                    "status": "skipped",
                })
            else:
                for ev in evidence_list:
                    file_path = Path(ev.stored_path)
                    if not file_path.is_file():
                        skipped_items.append({
                            "item_type": "file",
                            "identifier": ev.filename,
                            "reason": f"Evidence file not found on disk at {ev.stored_path}",
                            "status": "missing",
                        })
                        errors.append(f"Evidence file missing on disk: {ev.filename}")
                        continue

                    # Scan with pre/post custody hash verification
                    report = self.yara.scan_file(file_path, expected_sha256=ev.sha256)

                    if not report.integrity_preserved:
                        integrity_failures.append({
                            "evidence_id": ev.id,
                            "filename": ev.filename,
                            "expected_sha256": ev.sha256,
                            "actual_sha256": report.sha256_before,
                            "error": report.error,
                        })
                        errors.append(f"Integrity failure on {ev.filename}: {report.error}")
                        continue

                    if not report.is_scanned and report.error:
                        skipped_items.append({
                            "item_type": "file",
                            "identifier": ev.filename,
                            "reason": report.error,
                            "status": "skipped",
                        })
                        errors.append(f"Skipped {ev.filename}: {report.error}")
                        continue

                    for ym in report.matches:
                        if rule_filter_set and ym.rule_id not in rule_filter_set:
                            continue

                        yr_rec = self.yara.get_rule(ym.rule_id)
                        rule_hash = yr_rec.rule_hash if yr_rec else ym.rule_id

                        fp_source = f"{case.id}:{ym.rule_id}:{rule_hash}:{ev.id}:{ev.sha256}:::{ev.filename}"
                        fingerprint = hashlib.sha256(fp_source.encode("utf-8")).hexdigest()

                        existing = (
                            db.query(DetectionResult)
                            .filter(
                                DetectionResult.case_id == case.id,
                                DetectionResult.fingerprint == fingerprint,
                            )
                            .first()
                        )

                        if existing:
                            existing_detections.append(existing)
                        else:
                            det = DetectionResult(
                                detection_id=f"det_{uuid.uuid4().hex[:16]}",
                                case_id=case.id,
                                evidence_id=ev.id,
                                artifact_id=None,
                                rule_id=ym.rule_id,
                                rule_name=ym.rule_name,
                                rule_source="yara",
                                severity=ym.severity,
                                detected_at=datetime.utcnow(),
                                matched_fields=json.dumps({
                                    "tags": ym.tags,
                                    "matched_strings_count": len(ym.strings),
                                    "strings": [s.__dict__ for s in ym.strings[:10]],
                                }),
                                match_explanation=ym.match_explanation,
                                raw_context=json.dumps({
                                    "filename": ev.filename,
                                    "stored_path": ev.stored_path,
                                    "sha256": ev.sha256,
                                    "tags": ym.tags,
                                    "meta": ym.meta,
                                }),
                                fingerprint=fingerprint,
                                rule_hash=rule_hash,
                                source_file=ev.filename,
                                evidence_hash=ev.sha256,
                                status="unreviewed",
                            )
                            db.add(det)
                            new_detections.append(det)

        if new_detections:
            db.commit()
            for d in new_detections:
                db.refresh(d)

        all_detections = new_detections + existing_detections
        all_detections.sort(key=lambda x: x.detected_at, reverse=True)

        # Overall run completion status
        if integrity_failures:
            run_status = "failed"
        elif errors or skipped_items:
            run_status = "partial" if (scanned_events_count > 0 or (scanned_files_count > len(skipped_items))) else "failed"
        else:
            run_status = "complete"

        return DetectionRunSummary(
            case_id=case.id,
            scanned_events_count=scanned_events_count,
            scanned_files_count=scanned_files_count,
            rules_evaluated_count=rules_evaluated_count,
            new_detections_count=len(new_detections),
            existing_detections_count=len(existing_detections),
            total_detections_count=len(all_detections),
            yara_available=yara_available,
            yara_status_message=yara_msg,
            status=run_status,
            skipped_items=skipped_items,
            errors=errors,
            integrity_failures=integrity_failures,
            detections=[self._to_out_schema(d) for d in all_detections],
        )

    def update_detection_status(
        self,
        db: Session,
        case_id: int,
        detection_id: str,
        status: str,
        notes: Optional[str] = "",
        examiner: Optional[str] = "examiner",
    ) -> DetectionResult:
        """Update examiner verification status with custody tracking."""
        det = (
            db.query(DetectionResult)
            .filter(
                DetectionResult.case_id == case_id,
                DetectionResult.detection_id == detection_id,
            )
            .first()
        )
        if not det:
            raise HTTPException(404, f"Detection '{detection_id}' not found in case {case_id}")

        allowed_statuses = {"unreviewed", "in_progress", "verified", "dismissed", "false_positive"}
        status_norm = status.strip().lower()
        if status_norm not in allowed_statuses:
            raise HTTPException(
                400,
                f"Invalid status '{status}'. Allowed values: {sorted(allowed_statuses)}",
            )

        old_status = det.status
        det.status = status_norm
        det.examiner_notes = notes or ""
        det.verified_by = examiner or "examiner"
        det.verified_at = datetime.utcnow()

        db.add(
            CustodyEvent(
                case_id=case_id,
                evidence_id=det.evidence_id,
                action="detection_verification_status",
                actor=examiner or "examiner",
                detail=(
                    f"Detection {det.detection_id} ({det.rule_name}) status updated "
                    f"from '{old_status}' to '{status_norm}'. Notes: {notes or 'None'}"
                ),
            )
        )
        db.commit()
        db.refresh(det)
        return det

    def _artifact_to_schema_dict(self, art: Artifact) -> dict[str, Any]:
        """Convert Artifact ORM object into normalized dictionary."""
        return {
            "id": art.id,
            "case_id": art.case_id,
            "evidence_id": art.evidence_id,
            "event_id": art.event_id or "",
            "timestamp": art.timestamp.isoformat() if art.timestamp else "",
            "timestamp_utc": art.timestamp_utc or "",
            "source": art.source or "",
            "source_type": art.source_type or "",
            "artifact_type": art.artifact_type or "",
            "event_type": art.event_type or "",
            "user": art.user or art.actor or "",
            "actor": art.actor or art.user or "",
            "host": art.host or "",
            "process": art.process or "",
            "pid": art.pid or "",
            "action": art.action or "",
            "object": art.object or art.target or "",
            "target": art.target or art.object or "",
            "path": art.path or art.source_path or "",
            "source_path": art.source_path or "",
            "destination_path": art.destination_path or "",
            "source_ip": art.source_ip or "",
            "source_port": art.source_port or "",
            "destination_ip": art.destination_ip or "",
            "destination_port": art.destination_port or "",
            "description": art.description or "",
            "evidence_hash": art.evidence_hash or "",
            "fingerprint": art.fingerprint or "",
            "parser_name": art.parser_name or "",
            "source_file": art.source_file or "",
            "time_kind": art.time_kind or "event",
            "observation_time": art.observation_time or "",
            "raw_data": art.raw_data or "",
        }

    def _to_out_schema(self, d: DetectionResult) -> DetectionResultOut:
        """Convert ORM DetectionResult to API Pydantic response."""
        try:
            matched_fields_obj = json.loads(d.matched_fields) if d.matched_fields else {}
        except Exception:
            matched_fields_obj = {"raw": d.matched_fields}

        try:
            raw_context_obj = json.loads(d.raw_context) if d.raw_context else {}
        except Exception:
            raw_context_obj = {"raw": d.raw_context}

        return DetectionResultOut(
            id=d.id,
            detection_id=d.detection_id,
            case_id=d.case_id,
            evidence_id=d.evidence_id,
            artifact_id=d.artifact_id,
            rule_id=d.rule_id,
            rule_name=d.rule_name,
            rule_source=d.rule_source,
            severity=d.severity,
            detected_at=d.detected_at.isoformat(),
            matched_fields=matched_fields_obj,
            match_explanation=d.match_explanation,
            raw_context=raw_context_obj,
            fingerprint=d.fingerprint,
            rule_hash=getattr(d, "rule_hash", "") or "",
            source_file=d.source_file,
            evidence_hash=d.evidence_hash,
            status=d.status,
            examiner_notes=d.examiner_notes or "",
            verified_by=d.verified_by or "",
            verified_at=d.verified_at.isoformat() if d.verified_at else None,
        )
