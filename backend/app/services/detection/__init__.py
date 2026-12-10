"""DFIS Forensic Detection Subsystem.

Provides Sigma-style structured event matching, YARA binary/file scanning,
evidentiary integrity verification, and examiner review workflows.
"""

from __future__ import annotations

from app.services.detection.engine import DetectionEngine
from app.services.detection.models import (
    DetectionResultOut,
    DetectionRuleInfo,
    DetectionRunIn,
    DetectionRunSummary,
    DetectionStatusUpdateIn,
    RuleCreateIn,
    RuleValidationResult,
)
from app.services.detection.sigma_engine import SigmaEngine, SigmaRule
from app.services.detection.yara_engine import YaraEngine, YaraRule, YaraScanReport

__all__ = [
    "DetectionEngine",
    "SigmaEngine",
    "SigmaRule",
    "YaraEngine",
    "YaraRule",
    "YaraScanReport",
    "DetectionRuleInfo",
    "RuleValidationResult",
    "RuleCreateIn",
    "DetectionRunIn",
    "DetectionStatusUpdateIn",
    "DetectionResultOut",
    "DetectionRunSummary",
]
