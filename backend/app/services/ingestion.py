"""Automated Evidence Ingestion Engine.

Orchestrates the complete evidence processing pipeline:
Archive Ingestion → SHA-256 Integrity → Content-Based File Type Detection →
Specialized Artifact Parsing → Common Forensic Schema Normalization →
Timestamp Normalization → Deduplication → Event Correlation → Database Persistence →
Case RAG Vector Indexing → AI Classification & Risk Analysis.

Provides auditable, first-class parser status tracking:
- parsed: Successfully extracted relevant forensic events
- empty: Recognized artifact structure inspected, but no relevant records present
- needs_review / unsupported: Recognized artifact type, but extraction needs examiner review
- error: Parser encountered an exception
- excluded: Intentionally excluded non-evidence documentation / ground truth
- skipped: Processing deliberately bypassed (e.g. zero-byte file)
"""

from __future__ import annotations

import os
import shutil
import stat
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.db import EVIDENCE_DIR, ensure_secure_dir, secure_file_permissions
from app.models import Artifact, Case, CustodyEvent, Evidence
from app.services.detector import DetectionResult, detect_file_type
from app.services.integrity import sha256_file
from app.services.parsers import classify_skipped, parse_file
from app.services.parsers.browser_parser import parse_with_diagnostics
from app.services.timeline import build_timeline, fingerprint


@dataclass
class ArchiveQuotaLimits:
    max_entries: int = 10_000
    max_entry_bytes: int = 100 * 1024 * 1024       # 100 MiB
    max_total_bytes: int = 1024 * 1024 * 1024     # 1 GiB
    max_compression_ratio: float = 100.0          # 100:1
    max_nested_depth: int = 2


def get_archive_limits() -> ArchiveQuotaLimits:
    """Load configurable archive extraction quotas from environment variables with safe defaults."""
    def _parse_int(var: str, default: int, min_val: int = 1) -> int:
        val = os.environ.get(var, "").strip()
        if not val:
            return default
        try:
            num = int(val)
            return max(num, min_val)
        except ValueError:
            return default

    def _parse_float(var: str, default: float, min_val: float = 1.0) -> float:
        val = os.environ.get(var, "").strip()
        if not val:
            return default
        try:
            num = float(val)
            return max(num, min_val)
        except ValueError:
            return default

    return ArchiveQuotaLimits(
        max_entries=_parse_int("DFIS_MAX_ARCHIVE_ENTRIES", 10_000),
        max_entry_bytes=_parse_int("DFIS_MAX_ARCHIVE_ENTRY_BYTES", 100 * 1024 * 1024),
        max_total_bytes=_parse_int("DFIS_MAX_ARCHIVE_TOTAL_BYTES", 1024 * 1024 * 1024),
        max_compression_ratio=_parse_float("DFIS_MAX_ARCHIVE_COMPRESSION_RATIO", 100.0),
        max_nested_depth=_parse_int("DFIS_MAX_ARCHIVE_NESTED_DEPTH", 2, min_val=1),
    )


def extract_archive_safely(
    file_path: Path,
    extract_dir: Path,
    limits: Optional[ArchiveQuotaLimits] = None,
    current_depth: int = 1,
    cumulative_state: Optional[list[int]] = None,
) -> Tuple[List[Tuple[Path, str]], Optional[str]]:
    """Safely extract a ZIP archive with strict quota enforcement and path containment.

    Guarantees:
    - Verifies archive integrity with zipfile.is_zipfile and handles BadZipFile.
    - Limits maximum entry count (DFIS_MAX_ARCHIVE_ENTRIES).
    - Blocks encrypted or password-protected archive members.
    - Blocks symbolic links, hard links, and special device files.
    - Blocks path traversal (../, ..\\, absolute paths, NUL bytes, Windows drive letters).
    - Enforces streaming uncompressed byte limits per entry (DFIS_MAX_ARCHIVE_ENTRY_BYTES).
    - Enforces streaming cumulative uncompressed byte limits (DFIS_MAX_ARCHIVE_TOTAL_BYTES).
    - Defends against Zip Bombs by monitoring compression ratios (DFIS_MAX_ARCHIVE_COMPRESSION_RATIO).
    - Restricts nested archive extraction depth (DFIS_MAX_ARCHIVE_NESTED_DEPTH).
    - Disallows duplicate destination paths.
    - Uses O_CREAT | O_EXCL to prevent overwriting existing files.
    - Cleans up partial extraction output on failure while leaving original container intact.

    Returns:
        (work_files, error_message): list of (absolute_path, relative_display_path) and error detail if failed.
    """
    if limits is None:
        limits = get_archive_limits()

    if cumulative_state is None:
        cumulative_state = [0]

    def _fail(msg: str) -> Tuple[List[Tuple[Path, str]], Optional[str]]:
        try:
            if extract_dir.exists():
                for item in extract_dir.iterdir():
                    if item.is_dir():
                        shutil.rmtree(item, ignore_errors=True)
                    else:
                        item.unlink(missing_ok=True)
        except Exception:
            pass
        return [], msg

    if current_depth > limits.max_nested_depth:
        return _fail(f"Archive exceeds maximum nested extraction depth quota ({current_depth} > {limits.max_nested_depth})")

    if not zipfile.is_zipfile(file_path):
        return _fail("File is not a valid ZIP archive or contains corrupted headers")

    try:
        zf = zipfile.ZipFile(file_path)
    except Exception as exc:
        return _fail(f"Failed to open ZIP archive: {exc}")

    with zf:
        infolist = zf.infolist()
        if len(infolist) > limits.max_entries:
            return _fail(f"Archive entry count quota exceeded ({len(infolist)} > {limits.max_entries} entries)")

        cumulative_uncompressed = 0
        extracted_destinations: set[str] = set()
        canonical_extract_dir = extract_dir.resolve()

        for member in infolist:
            member_name = member.filename

            # 1. Encrypted entry check (ZIP general purpose bit 0 indicates encryption)
            if member.flag_bits & 0x1:
                return _fail(f"Archive contains encrypted or password-protected member: {member_name}")

            # 2. Symlink / special device file check (UNIX mode in upper 16 bits of external_attr)
            unix_mode = (member.external_attr >> 16) & 0o170000
            if stat.S_ISLNK(unix_mode) or stat.S_ISFIFO(unix_mode) or stat.S_ISCHR(unix_mode) or stat.S_ISBLK(unix_mode) or stat.S_ISSOCK(unix_mode):
                return _fail(f"Archive contains forbidden symbolic link or special device member: {member_name}")

            # 3. Path sanitization and containment
            if "\x00" in member_name or ":" in member_name:
                return _fail(f"Archive member filename contains invalid characters: {member_name}")

            # Normalize path separators
            norm_name = member_name.replace("\\", "/").lstrip("/")
            target_path = (extract_dir / norm_name).resolve()

            if not target_path.is_relative_to(canonical_extract_dir):
                return _fail(f"Path traversal attempt detected in archive member: {member_name}")

            # 4. Duplicate destination check
            norm_dest_str = str(target_path)
            if norm_dest_str in extracted_destinations and not member.is_dir():
                return _fail(f"Duplicate destination path detected in archive: {member_name}")
            extracted_destinations.add(norm_dest_str)

            # 5. Directory entry handling
            if member.is_dir():
                target_path.mkdir(parents=True, exist_ok=True)
                continue

            target_path.parent.mkdir(parents=True, exist_ok=True)

            # 6. Pre-check declared uncompressed size against limits
            if member.file_size > limits.max_entry_bytes:
                return _fail(f"Archive member declared uncompressed size exceeds per-entry quota ({member.file_size} > {limits.max_entry_bytes} bytes): {member_name}")

            if cumulative_uncompressed + member.file_size > limits.max_total_bytes or cumulative_state[0] + member.file_size > limits.max_total_bytes:
                return _fail(f"Archive declared uncompressed size exceeds cumulative quota ({max(cumulative_uncompressed + member.file_size, cumulative_state[0] + member.file_size)} > {limits.max_total_bytes} bytes)")

            # 7. Streaming Decompression with dynamic byte and ratio counting
            entry_uncompressed = 0
            compressed_size = max(member.compress_size, 1)

            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(target_path, flags, 0o600)
            except FileExistsError:
                return _fail(f"Destination file already exists during archive extraction: {member_name}")
            except OSError as e:
                return _fail(f"Failed to create extracted file {member_name}: {e}")

            try:
                with os.fdopen(fd, "wb") as out_f, zf.open(member) as src_f:
                    while True:
                        chunk = src_f.read(65536)  # 64 KiB chunks
                        if not chunk:
                            break
                        chunk_len = len(chunk)
                        entry_uncompressed += chunk_len
                        cumulative_uncompressed += chunk_len
                        cumulative_state[0] += chunk_len

                        if entry_uncompressed > limits.max_entry_bytes:
                            return _fail(f"Extracted member exceeds per-entry uncompressed quota ({entry_uncompressed} > {limits.max_entry_bytes} bytes): {member_name}")

                        if cumulative_uncompressed > limits.max_total_bytes or cumulative_state[0] > limits.max_total_bytes:
                            return _fail(f"Cumulative extracted bytes exceed archive quota ({max(cumulative_uncompressed, cumulative_state[0])} > {limits.max_total_bytes} bytes)")

                        # Zip bomb compression ratio defense (evaluated once decompressed size >= 64 KiB)
                        if entry_uncompressed >= 65536:
                            ratio = entry_uncompressed / compressed_size
                            if ratio > limits.max_compression_ratio:
                                return _fail(f"Compression ratio quota exceeded ({ratio:.1f}:1 > {limits.max_compression_ratio:.1f}:1) for member: {member_name}")

                        out_f.write(chunk)
            except Exception as stream_exc:
                return _fail(f"Decompression stream failure on member {member_name}: {stream_exc}")

    # Collect extracted files
    work_files: list[tuple[Path, str]] = []
    for p in extract_dir.rglob("*"):
        if p.is_file():
            rel = str(p.relative_to(extract_dir))
            work_files.append((p, rel))

    return work_files, None


@dataclass
class IngestedFileReport:
    filename: str
    relative_path: str
    sha256: str
    size_bytes: int
    detected_type: str
    canonical_source: str
    subtype: str
    magic_signature: str
    parser_name: str
    events_extracted: int
    status: str  # parsed, empty, needs_review, unsupported, error, excluded, skipped
    reason: str = ""
    recommended_action: str = ""
    notes: str = ""


@dataclass
class IngestionSummary:
    case_id: int
    evidence_id: int
    archive_name: str
    archive_sha256: str
    total_files_discovered: int
    total_documentation_excluded: int
    total_artifacts_identified: int
    total_successfully_parsed: int
    total_empty_artifacts: int
    total_parser_errors: int
    total_unsupported: int
    total_events_extracted: int
    total_events_deduplicated: int
    total_correlated_groups: int
    status: str = "processed"
    files: list[IngestedFileReport] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    skipped_reasons: list[str] = field(default_factory=list)

    @property
    def total_files_parsed(self) -> int:
        return self.total_successfully_parsed

    @property
    def total_files_skipped(self) -> int:
        return self.total_documentation_excluded + self.total_empty_artifacts + self.total_unsupported


class EvidenceIngestionEngine:
    """Automated Forensic Ingestion Pipeline Manager."""

    def __init__(self, db: Session, case: Case):
        self.db = db
        self.case = case

    def ingest_evidence(
        self,
        file_path: Path,
        original_filename: str,
        notes: str = "",
    ) -> tuple[Evidence, IngestionSummary]:
        """Process an uploaded evidence package with full content inspection and auditable status logging."""
        file_path = Path(file_path)
        archive_digest = sha256_file(file_path)
        archive_size = file_path.stat().st_size

        # Detect the uploaded container/file
        top_detection = detect_file_type(file_path)

        ev = Evidence(
            case_id=self.case.id,
            filename=original_filename,
            stored_path=str(file_path),
            sha256=archive_digest,
            source_type=top_detection.canonical_source_type,
            detected_type=top_detection.artifact_type,
            magic_signature=top_detection.magic_signature,
            mime_type=top_detection.mime_type,
            size_bytes=archive_size,
            notes=notes or top_detection.description,
            integrity_ok=True,
        )
        self.db.add(ev)
        self.db.flush()

        # Record initial ingestion custody event
        self.db.add(
            CustodyEvent(
                case_id=self.case.id,
                evidence_id=ev.id,
                action="evidence_ingested",
                actor="Evidence Ingestion Engine",
                detail=f"Ingested {original_filename} ({archive_size} bytes) | SHA-256: {archive_digest} | Type: {top_detection.description}",
            )
        )

        # Extract archive if container
        work_files: list[tuple[Path, str]] = []  # (absolute_path, relative_display_name)
        extraction_error: Optional[str] = None

        if zipfile.is_zipfile(file_path) or top_detection.artifact_type == "container":
            extract_dir = file_path.parent / f"extracted_{ev.id}"
            if extract_dir.exists():
                shutil.rmtree(extract_dir, ignore_errors=True)
            ensure_secure_dir(extract_dir, mode=0o700)
            try:
                work_files, extraction_error = extract_archive_safely(
                    file_path=file_path,
                    extract_dir=extract_dir,
                    limits=get_archive_limits(),
                )
                if extraction_error:
                    shutil.rmtree(extract_dir, ignore_errors=True)
                    work_files = []
            except Exception as exc:
                shutil.rmtree(extract_dir, ignore_errors=True)
                extraction_error = f"Archive extraction exception on {original_filename}: {exc}"
                work_files = []
        else:
            work_files = [(file_path, original_filename)]

        if extraction_error:
            self.db.add(
                CustodyEvent(
                    case_id=self.case.id,
                    evidence_id=ev.id,
                    action="archive_extraction_rejected",
                    actor="Evidence Ingestion Engine",
                    detail=f"Archive extraction rejected for {original_filename}: {extraction_error}",
                )
            )
            ev.status = "rejected"
            ev.notes = f"Extraction Rejected: {extraction_error}"
            ev.integrity_ok = True
            ev.artifact_count = 0
            self.db.commit()
            self.db.refresh(ev)

            summary = IngestionSummary(
                case_id=self.case.id,
                evidence_id=ev.id,
                archive_name=original_filename,
                archive_sha256=archive_digest,
                total_files_discovered=0,
                total_documentation_excluded=0,
                total_artifacts_identified=0,
                total_successfully_parsed=0,
                total_empty_artifacts=0,
                total_parser_errors=0,
                total_unsupported=0,
                total_events_extracted=0,
                total_events_deduplicated=0,
                total_correlated_groups=0,
                status="rejected",
                files=[],
                warnings=[f"⚠️ Archive extraction rejected: {extraction_error}"],
                skipped_reasons=[extraction_error],
            )
            return ev, summary

        raw_events: list[dict[str, Any]] = []
        file_reports: list[IngestedFileReport] = []
        skipped_details: list[str] = []
        warnings: list[str] = []

        # Process each discovered file
        for fp, rel_name in work_files:
            file_digest = sha256_file(fp)
            fsize = fp.stat().st_size

            # Check zero-byte file
            if fsize == 0:
                file_reports.append(
                    IngestedFileReport(
                        filename=fp.name,
                        relative_path=rel_name,
                        sha256=file_digest,
                        size_bytes=0,
                        detected_type="empty_file",
                        canonical_source="unknown",
                        subtype="zero_byte",
                        magic_signature="Empty (0 bytes)",
                        parser_name="None",
                        events_extracted=0,
                        status="skipped",
                        reason="Zero-byte file",
                        recommended_action="Verify if file was acquired correctly",
                        notes="File is 0 bytes",
                    )
                )
                skipped_details.append(f"{rel_name} (zero bytes)")
                continue

            # Check if file should be excluded from forensic timeline (documentation, evaluation ground truth)
            skip_reason = classify_skipped(fp)
            if skip_reason:
                skipped_details.append(f"{rel_name} ({skip_reason})")
                file_reports.append(
                    IngestedFileReport(
                        filename=fp.name,
                        relative_path=rel_name,
                        sha256=file_digest,
                        size_bytes=fsize,
                        detected_type="excluded_document",
                        canonical_source="metadata",
                        subtype=skip_reason,
                        magic_signature="Filtered Documentation / Ground Truth",
                        parser_name="None",
                        events_extracted=0,
                        status="excluded",
                        reason=f"Excluded from timeline: {skip_reason}",
                        recommended_action="None (Non-evidence file)",
                        notes="Intentionally excluded documentation or evaluation baseline",
                    )
                )
                continue

            # Automatic File Type Detection by magic bytes and structure
            detection = detect_file_type(fp)

            # Specialized execution and diagnostics for SQLite browser databases
            if detection.artifact_type == "browser_sqlite":
                parsed, diag = parse_with_diagnostics(fp)
                parser_name = "SQLite Browser Parser"
                if parsed:
                    status = "parsed"
                    reason = f"Successfully parsed {len(parsed)} browser events from tables: {', '.join(diag.get('tables', []))}"
                    rec_action = "Review extracted URL visits and downloads"
                else:
                    status = "empty" if diag.get("tables") else "needs_review"
                    reason = f"SQLite database inspected (tables: {', '.join(diag.get('tables', [])) or 'none'}). Expected browser history/download queries returned 0 records."
                    rec_action = "Inspect database schema and table rows"
                    warnings.append(
                        f"⚠️ Browser History database identified ({rel_name}) but no events were extracted. "
                        f"Reason: {reason} Recommended action: {rec_action}."
                    )
            else:
                # Other specialized parsers
                parser_name = self._parser_display_name(detection.artifact_type)
                try:
                    parsed = parse_file(fp, detection=detection)
                    if parsed:
                        status = "parsed"
                        reason = f"Extracted {len(parsed)} forensic events"
                        rec_action = "Correlate with timeline"
                    elif detection.artifact_type in {"evtx", "registry_hive", "pcap", "memory", "csv_tabular"}:
                        status = "empty"
                        reason = f"Recognized {detection.description} artifact, but 0 relevant forensic records found"
                        rec_action = "Inspect artifact structure"
                        warnings.append(f"⚠️ Artifact {rel_name} ({detection.description}) inspected but 0 events were extracted.")
                    else:
                        status = "unsupported"
                        reason = f"Unrecognized or unsupported artifact format ({detection.description})"
                        rec_action = "Check if custom parser is required"
                except Exception as exc:
                    parsed = []
                    status = "error"
                    reason = f"Parser exception: {exc}"
                    rec_action = "Inspect error logs and file corruption"
                    warnings.append(f"❌ Error parsing {rel_name}: {exc}")

            # Populate Common Forensic Schema fields
            if parsed:
                for rec in parsed:
                    rec["evidence_id"] = ev.id
                    rec["evidence_hash"] = file_digest
                    rec["source_file"] = rel_name
                    rec["fingerprint"] = fingerprint(rec)
                    raw_events.append(rec)

            file_reports.append(
                IngestedFileReport(
                    filename=fp.name,
                    relative_path=rel_name,
                    sha256=file_digest,
                    size_bytes=fsize,
                    detected_type=detection.artifact_type,
                    canonical_source=detection.canonical_source_type,
                    subtype=detection.subtype,
                    magic_signature=detection.magic_signature,
                    parser_name=parser_name,
                    events_extracted=len(parsed),
                    status=status,
                    reason=reason,
                    recommended_action=rec_action,
                    notes=f"Detected: {detection.description}",
                )
            )

        # Log custody event for excluded/warning items
        if warnings:
            self.db.add(
                CustodyEvent(
                    case_id=self.case.id,
                    evidence_id=ev.id,
                    action="ingestion_warnings",
                    actor="Evidence Ingestion Engine",
                    detail="; ".join(warnings[:10]),
                )
            )
        if skipped_details:
            self.db.add(
                CustodyEvent(
                    case_id=self.case.id,
                    evidence_id=ev.id,
                    action="artifact_classification",
                    actor="Evidence Ingestion Engine",
                    detail="Excluded non-evidence/empty items: " + "; ".join(skipped_details[:20]),
                )
            )

        # Execute Timeline Normalization, Deduplication, and Correlation
        timeline_events = build_timeline(raw_events)

        # Persist normalized artifacts to database
        for rec in timeline_events:
            art_row = self._create_artifact_row(ev.id, rec)
            self.db.add(art_row)

        ev.artifact_count = len(timeline_events)
        self.db.commit()
        self.db.refresh(ev)

        # Count metrics
        corr_count = sum(1 for e in timeline_events if e.get("source_type") == "correlated")
        doc_excluded_count = sum(1 for f in file_reports if f.status == "excluded")
        identified_count = sum(1 for f in file_reports if f.status not in {"excluded", "skipped"})
        parsed_count = sum(1 for f in file_reports if f.status == "parsed")
        empty_count = sum(1 for f in file_reports if f.status == "empty")
        error_count = sum(1 for f in file_reports if f.status == "error")
        unsupported_count = sum(1 for f in file_reports if f.status in {"unsupported", "needs_review"})

        summary = IngestionSummary(
            case_id=self.case.id,
            evidence_id=ev.id,
            archive_name=original_filename,
            archive_sha256=archive_digest,
            total_files_discovered=len(work_files),
            total_documentation_excluded=doc_excluded_count,
            total_artifacts_identified=identified_count,
            total_successfully_parsed=parsed_count,
            total_empty_artifacts=empty_count,
            total_parser_errors=error_count,
            total_unsupported=unsupported_count,
            total_events_extracted=len(raw_events),
            total_events_deduplicated=len(timeline_events),
            total_correlated_groups=corr_count,
            files=file_reports,
            warnings=warnings,
            skipped_reasons=skipped_details,
        )

        return ev, summary

    def _parser_display_name(self, art_type: str) -> str:
        names = {
            "evtx": "Windows EVTX Parser",
            "registry_hive": "Registry Hive Parser",
            "browser_sqlite": "SQLite Browser Parser",
            "pcap": "Scapy PCAP Network Parser",
            "memory": "Memory Process/Network Parser",
            "csv_tabular": "Delimited Tabular CSV Parser",
            "filesystem": "Filesystem MFT/Stat Parser",
            "document_metadata": "Document Metadata Parser",
            "json": "JSON Structured Parser",
        }
        return names.get(art_type, "Forensic Parser")

    def _create_artifact_row(self, evidence_id: int, rec: dict[str, Any]) -> Artifact:
        """Instantiate an Artifact model row populated with Common Forensic Event Schema fields."""
        source_type = rec.get("source_type") or "unknown"
        time_kind = rec.get("time_kind") or ("observation" if source_type == "memory" else "event")
        obs_time = (
            rec.get("observation_time")
            or (str(rec.get("timestamp") or "") if source_type == "memory" else "")
        )

        return Artifact(
            case_id=self.case.id,
            evidence_id=evidence_id,
            event_id=str(rec.get("event_id") or ""),
            timestamp=rec.get("timestamp"),
            timestamp_utc=str(rec.get("timestamp_utc") or ""),
            source=str(rec.get("source") or f"{source_type.title()} Artifact"),
            source_type=source_type,
            artifact_type=str(rec.get("artifact_type") or source_type.replace("_", " ").title()),
            event_type=str(rec.get("event_type") or "event"),
            user=str(rec.get("user") or rec.get("actor") or ""),
            actor=str(rec.get("actor") or rec.get("user") or ""),
            host=str(rec.get("host") or ""),
            process=str(rec.get("process") or ""),
            pid=str(rec.get("pid") or ""),
            action=str(rec.get("action") or rec.get("event_type") or "Event"),
            object=str(rec.get("object") or rec.get("target") or "")[:512],
            target=str(rec.get("target") or rec.get("object") or "")[:512],
            path=str(rec.get("path") or "")[:512],
            source_path=str(rec.get("source_path") or "")[:512],
            destination_path=str(rec.get("destination_path") or "")[:512],
            source_ip=str(rec.get("source_ip") or ""),
            source_port=str(rec.get("source_port") or ""),
            destination_ip=str(rec.get("destination_ip") or ""),
            destination_port=str(rec.get("destination_port") or ""),
            description=str(rec.get("description") or ""),
            evidence_hash=str(rec.get("evidence_hash") or ""),
            fingerprint=str(rec.get("fingerprint") or fingerprint(rec) or ""),
            correlation_id=str(rec.get("correlation_id") or ""),
            raw_data=str(rec.get("raw_data") or "")[:4000],
            parser_name=str(rec.get("parser_name") or ""),
            source_file=str(rec.get("source_file") or ""),
            time_kind=time_kind,
            observation_time=obs_time,
        )
