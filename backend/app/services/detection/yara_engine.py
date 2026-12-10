"""YARA File Scanning Engine for DFIS.

Provides safe, read-only forensic binary and script scanning.
Verifies SHA-256 integrity directly against the opened file descriptor and recorded custody hash.
Eliminates TOCTOU race conditions by hashing and scanning the identical in-memory byte buffer.
Enforces authorized evidence root containment, symlink escape checks, timeout bounds, and explicit runtime status.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.db import DATA_DIR, EVIDENCE_DIR
from app.services.detection.models import DetectionRuleInfo, RuleValidationResult
from app.services.integrity import sha256_file

MAX_YARA_RULE_SIZE_BYTES = 256 * 1024  # 256 KB max rule size
MAX_FILE_SCAN_SIZE_BYTES = 200 * 1024 * 1024  # 200 MB max default scan file size
MAX_CONCURRENT_YARA_SCANS = int(os.environ.get("DFIS_MAX_CONCURRENT_YARA_SCANS", "2"))
MAX_AGGREGATE_SCAN_MEMORY_BYTES = int(os.environ.get("DFIS_MAX_AGGREGATE_SCAN_MEMORY_BYTES", str(500 * 1024 * 1024)))
YARA_ID_REGEX = re.compile(r"^[A-Za-z0-9_\-\.]{1,128}$")

# Dedicated application-controlled evidence staging directory
STAGING_DIR = Path(DATA_DIR) / "staging"
try:
    STAGING_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
except Exception:
    pass

# Default authorized storage locations for evidence (unrestricted /tmp is strictly excluded)
DEFAULT_ALLOWED_ROOTS = [
    Path(EVIDENCE_DIR).resolve(),
    Path(DATA_DIR).resolve(),
    Path(STAGING_DIR).resolve(),
]

# Concurrency semaphore and aggregate memory tracking for resource exhaustion defense
_YARA_SCAN_SEMAPHORE = threading.BoundedSemaphore(MAX_CONCURRENT_YARA_SCANS)
_YARA_MEMORY_LOCK = threading.Lock()
_CURRENT_ACTIVE_SCAN_BYTES = 0

# Check if yara / yara-python runtime is installed
try:
    import yara  # type: ignore

    HAVE_YARA = True
except ImportError:
    yara = None
    HARA_YARA = False
    HAVE_YARA = False


@dataclass
class YaraMatchString:
    identifier: str
    offset: int
    data: str


@dataclass
class YaraMatchResult:
    rule_id: str
    rule_name: str
    tags: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    severity: str = "medium"
    strings: list[YaraMatchString] = field(default_factory=list)
    file_path: str = ""
    file_sha256: str = ""
    match_explanation: str = ""


@dataclass
class YaraScanReport:
    file_path: str
    sha256_before: str
    sha256_after: str
    integrity_preserved: bool
    is_scanned: bool
    matches: list[YaraMatchResult] = field(default_factory=list)
    error: Optional[str] = None
    yara_available: bool = True
    bytes_scanned: int = 0


@dataclass
class YaraRule:
    rule_id: str
    title: str
    description: str = ""
    author: str = ""
    severity: str = "medium"
    tags: list[str] = field(default_factory=list)
    rule_hash: str = ""
    raw_content: str = ""
    file_path: Optional[str] = None
    is_custom: bool = False

    def to_info(self) -> DetectionRuleInfo:
        return DetectionRuleInfo(
            rule_id=self.rule_id,
            title=self.title,
            rule_type="yara",
            description=self.description,
            author=self.author,
            severity=self.severity,
            tags=self.tags,
            rule_hash=self.rule_hash,
            raw_content=self.raw_content,
            file_path=self.file_path,
            is_custom=self.is_custom,
        )


class YaraEngine:
    """Forensic File Scanner utilizing YARA rules with evidentiary integrity safeguards."""

    def __init__(self, allowed_roots: Optional[list[Path]] = None):
        self._rules: dict[str, YaraRule] = {}
        self._compiled_rules: Any = None
        self._compile_error: Optional[str] = None
        self._allowed_roots = allowed_roots or DEFAULT_ALLOWED_ROOTS

    @property
    def is_available(self) -> bool:
        """Return True if the underlying YARA C/Python runtime is loaded."""
        return HAVE_YARA

    def add_rule_source(self, rule: YaraRule) -> None:
        """Register a YARA rule source into the engine and mark compiled rules dirty."""
        self._rules[rule.rule_id] = rule
        self._compiled_rules = None  # Invalidate cached compilation

    def get_rule(self, rule_id: str) -> Optional[YaraRule]:
        return self._rules.get(rule_id)

    def list_rules(self) -> list[YaraRule]:
        return list(self._rules.values())

    def parse_rule_source(self, content: str, source_path: Optional[str] = None, is_custom: bool = False) -> list[YaraRule]:
        """Extract rule names, metadata, tags, and strings from a YARA rule file."""
        if not content or not content.strip():
            raise ValueError("Empty YARA rule content")

        if len(content.encode("utf-8")) > MAX_YARA_RULE_SIZE_BYTES:
            raise ValueError(f"YARA rule size exceeds maximum limit of {MAX_YARA_RULE_SIZE_BYTES // 1024} KB.")

        rules: list[YaraRule] = []

        # Regex to locate rule declarations: rule <name> [: tag1 tag2] { ... }
        rule_pattern = re.compile(
            r"rule\s+([A-Za-z0-9_]+)(?:\s*:\s*([A-Za-z0-9_\s]+))?\s*\{(.*?)\}(?=\s*(?:rule|\Z))",
            re.DOTALL,
        )

        matches = list(rule_pattern.finditer(content))
        if not matches:
            rule_header = re.search(r"rule\s+([A-Za-z0-9_]+)", content)
            if not rule_header:
                raise ValueError("No valid YARA 'rule <name>' declaration found.")
            rule_name = rule_header.group(1)
            rule_id = f"YARA-{rule_name}"
            if not YARA_ID_REGEX.match(rule_id):
                raise ValueError(f"Invalid YARA rule name '{rule_name}'.")
            rule_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
            rules.append(
                YaraRule(
                    rule_id=rule_id,
                    title=rule_name,
                    rule_hash=rule_hash,
                    raw_content=content,
                    file_path=source_path,
                    is_custom=is_custom,
                )
            )
            return rules

        for match in matches:
            name = match.group(1)
            raw_tags = match.group(2) or ""
            body = match.group(3)

            rule_id = f"YARA-{name}"
            if not YARA_ID_REGEX.match(rule_id):
                raise ValueError(f"Invalid YARA rule name '{name}'.")

            tags = [t.strip() for t in raw_tags.split() if t.strip()]

            # Extract meta section
            description = ""
            author = ""
            severity = "medium"

            meta_match = re.search(r"meta\s*:(.*?)(?:strings|condition|\})", body, re.DOTALL)
            if meta_match:
                meta_block = meta_match.group(1)
                desc_m = re.search(r'description\s*=\s*["\']([^"\']+)["\']', meta_block)
                if desc_m:
                    description = desc_m.group(1)
                auth_m = re.search(r'author\s*=\s*["\']([^"\']+)["\']', meta_block)
                if auth_m:
                    author = auth_m.group(1)
                sev_m = re.search(r'severity\s*=\s*["\']([^"\']+)["\']', meta_block)
                if sev_m:
                    sev_candidate = sev_m.group(1).lower()
                    if sev_candidate in {"critical", "high", "medium", "low", "informational"}:
                        severity = sev_candidate

            raw_block = match.group(0)
            rule_hash = hashlib.sha256(raw_block.encode("utf-8")).hexdigest()

            rules.append(
                YaraRule(
                    rule_id=rule_id,
                    title=name,
                    description=description,
                    author=author,
                    severity=severity,
                    tags=tags,
                    rule_hash=rule_hash,
                    raw_content=raw_block,
                    file_path=source_path,
                    is_custom=is_custom,
                )
            )

        return rules

    def validate_rule_source(self, content: str) -> RuleValidationResult:
        """Validate YARA rule syntax using the compiler if available, or regex fallback."""
        if not content or not content.strip():
            return RuleValidationResult(
                valid=False,
                rule_type="yara",
                errors=["Empty YARA rule content."],
            )

        try:
            rules = self.parse_rule_source(content)
        except Exception as e:
            return RuleValidationResult(
                valid=False,
                rule_type="yara",
                errors=[f"YARA Parse Error: {e}"],
            )

        if HAVE_YARA and yara is not None:
            try:
                yara.compile(source=content)
            except Exception as e:
                return RuleValidationResult(
                    valid=False,
                    rule_type="yara",
                    errors=[f"YARA Compiler Error: {e}"],
                )

        primary_rule = rules[0] if rules else None
        return RuleValidationResult(
            valid=True,
            rule_id=primary_rule.rule_id if primary_rule else None,
            title=primary_rule.title if primary_rule else None,
            rule_type="yara",
            severity=primary_rule.severity if primary_rule else "medium",
            rule_hash=primary_rule.rule_hash if primary_rule else None,
        )

    def _ensure_compiled(self) -> Tuple[Any, Optional[str]]:
        """Compile all registered YARA rules into a single scanner object."""
        if not HAVE_YARA or yara is None:
            return None, "YARA runtime is not available (yara-python not installed)"

        if self._compiled_rules is not None:
            return self._compiled_rules, None

        if not self._rules:
            return None, "No YARA rules registered"

        sources = {r.rule_id: r.raw_content for r in self._rules.values()}
        try:
            self._compiled_rules = yara.compile(sources=sources)
            self._compile_error = None
            return self._compiled_rules, None
        except Exception as e:
            self._compile_error = str(e)
            return None, f"Failed to compile YARA rules: {e}"

    def _is_path_contained(self, path: Path) -> bool:
        """Verify that canonical path is contained within authorized storage directories."""
        resolved = path.resolve()
        for root in self._allowed_roots:
            try:
                resolved.relative_to(root.resolve())
                return True
            except ValueError:
                continue
        return False

    def scan_file(
        self,
        file_path: Path | str,
        expected_sha256: Optional[str] = None,
        timeout: int = 30,
        max_file_size_bytes: int = MAX_FILE_SCAN_SIZE_BYTES,
    ) -> YaraScanReport:
        """Scan a file with forensic evidentiary safeguards and TOCTOU prevention.
        
        Guarantees:
        - Path containment within authorized roots (blocks path traversal / symlink escape).
        - Safe single-open reading: Hashes and scans identical in-memory bytes (0 TOCTOU gap).
        - Direct comparison with recorded custody SHA-256 before scanning.
        - Post-scan disk integrity verification.
        - Process and resource bounds (timeout, concurrency limits, aggregate memory budget, file size limit).
        """
        raw_path = Path(file_path)
        try:
            canonical_path = raw_path.resolve()
        except Exception as e:
            return YaraScanReport(
                file_path=str(raw_path),
                sha256_before="",
                sha256_after="",
                integrity_preserved=False,
                is_scanned=False,
                error=f"Invalid file path: {e}",
                yara_available=HAVE_YARA,
            )

        # 1. Path Containment & Symlink Escape Verification
        if not self._is_path_contained(canonical_path):
            return YaraScanReport(
                file_path=str(canonical_path),
                sha256_before="",
                sha256_after="",
                integrity_preserved=False,
                is_scanned=False,
                error=f"Security violation: path '{canonical_path}' is outside authorized evidence directories.",
                yara_available=HAVE_YARA,
            )

        if not canonical_path.is_file():
            return YaraScanReport(
                file_path=str(canonical_path),
                sha256_before="",
                sha256_after="",
                integrity_preserved=True,
                is_scanned=False,
                error=f"File not found or not a regular file: {canonical_path}",
                yara_available=HAVE_YARA,
            )

        # 2. Acquire concurrency slot with bounded timeout
        acquired_slot = _YARA_SCAN_SEMAPHORE.acquire(blocking=True, timeout=5.0)
        if not acquired_slot:
            return YaraScanReport(
                file_path=str(canonical_path),
                sha256_before="",
                sha256_after="",
                integrity_preserved=True,
                is_scanned=False,
                error="Resource limit reached: Maximum concurrent YARA scans exceeded. Scan skipped due to resource constraints.",
                yara_available=HAVE_YARA,
                bytes_scanned=0,
            )

        memory_reserved = 0
        try:
            # 3. Safe Open & Atomic In-Memory Byte Ingestion (TOCTOU Prevention)
            file_bytes = b""
            hash_before = ""
            file_size = 0
            try:
                fd = os.open(str(canonical_path), os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        return YaraScanReport(
                            file_path=str(canonical_path),
                            sha256_before="",
                            sha256_after="",
                            integrity_preserved=False,
                            is_scanned=False,
                            error=f"Security violation: path is not a regular file (mode: {oct(st.st_mode)})",
                            yara_available=HAVE_YARA,
                        )

                    file_size = st.st_size
                    if file_size > max_file_size_bytes:
                        return YaraScanReport(
                            file_path=str(canonical_path),
                            sha256_before="",
                            sha256_after="",
                            integrity_preserved=True,
                            is_scanned=False,
                            error=f"File size ({file_size} bytes) exceeds maximum scan limit ({max_file_size_bytes} bytes). Scanning skipped for resource safety.",
                            yara_available=HAVE_YARA,
                            bytes_scanned=0,
                        )

                    # Reserve aggregate memory budget
                    global _CURRENT_ACTIVE_SCAN_BYTES
                    with _YARA_MEMORY_LOCK:
                        if _CURRENT_ACTIVE_SCAN_BYTES + file_size > MAX_AGGREGATE_SCAN_MEMORY_BYTES:
                            return YaraScanReport(
                                file_path=str(canonical_path),
                                sha256_before="",
                                sha256_after="",
                                integrity_preserved=True,
                                is_scanned=False,
                                error=(
                                    f"Resource limit reached: Aggregate scan memory budget "
                                    f"({MAX_AGGREGATE_SCAN_MEMORY_BYTES // (1024*1024)} MB) would be exceeded by "
                                    f"{file_size // (1024*1024)} MB file. Scan skipped."
                                ),
                                yara_available=HAVE_YARA,
                                bytes_scanned=0,
                            )
                        _CURRENT_ACTIVE_SCAN_BYTES += file_size
                        memory_reserved = file_size

                    hasher = hashlib.sha256()
                    chunks = []
                    with os.fdopen(fd, "rb", closefd=False) as f:
                        while True:
                            buf = f.read(64 * 1024)
                            if not buf:
                                break
                            hasher.update(buf)
                            chunks.append(buf)

                    hash_before = hasher.hexdigest()
                    file_bytes = b"".join(chunks)
                finally:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            except Exception as e:
                return YaraScanReport(
                    file_path=str(canonical_path),
                    sha256_before="",
                    sha256_after="",
                    integrity_preserved=False,
                    is_scanned=False,
                    error=f"Failed to securely read file: {e}",
                    yara_available=HAVE_YARA,
                )

            # 4. Custody Hash Verification
            if expected_sha256 and expected_sha256.strip():
                if hash_before.lower() != expected_sha256.strip().lower():
                    return YaraScanReport(
                        file_path=str(canonical_path),
                        sha256_before=hash_before,
                        sha256_after=hash_before,
                        integrity_preserved=False,
                        is_scanned=False,
                        error=(
                            f"Evidence integrity violation: on-disk SHA-256 ({hash_before}) "
                            f"does not match recorded custody hash ({expected_sha256})"
                        ),
                        yara_available=HAVE_YARA,
                    )

            if not HAVE_YARA:
                return YaraScanReport(
                    file_path=str(canonical_path),
                    sha256_before=hash_before,
                    sha256_after=hash_before,
                    integrity_preserved=True,
                    is_scanned=False,
                    error="YARA runtime (yara-python) is unavailable. File scanning skipped.",
                    yara_available=False,
                    bytes_scanned=0,
                )

            compiled, comp_err = self._ensure_compiled()
            if comp_err or compiled is None:
                return YaraScanReport(
                    file_path=str(canonical_path),
                    sha256_before=hash_before,
                    sha256_after=hash_before,
                    integrity_preserved=True,
                    is_scanned=False,
                    error=comp_err,
                    yara_available=True,
                    bytes_scanned=0,
                )
    
            matches: list[YaraMatchResult] = []
            scan_err: Optional[str] = None
    
            # 4. In-Memory Scanning over the Exact Ingested & Verified Bytes
            try:
                yara_matches = compiled.match(data=file_bytes, timeout=timeout)
                for ym in yara_matches:
                    rule_rec = self._rules.get(ym.rule) or self._rules.get(f"YARA-{ym.rule}")
                    severity = rule_rec.severity if rule_rec else "medium"
                    desc = rule_rec.description if rule_rec else ym.meta.get("description", "")
    
                    matched_strings: list[YaraMatchString] = []
                    for s_item in getattr(ym, "strings", []):
                        try:
                            if isinstance(s_item, tuple) and len(s_item) >= 3:
                                offset, ident, data_bytes = s_item[0], s_item[1], s_item[2]
                                data_str = data_bytes.decode(errors="replace") if isinstance(data_bytes, bytes) else str(data_bytes)
                                matched_strings.append(YaraMatchString(identifier=str(ident), offset=int(offset), data=data_str[:128]))
                            else:
                                matched_strings.append(
                                    YaraMatchString(
                                        identifier=str(getattr(s_item, "identifier", "$s")),
                                        offset=int(getattr(s_item, "instances", [{}])[0].get("offset", 0)) if hasattr(s_item, "instances") else 0,
                                        data=str(getattr(s_item, "instances", [{}])[0].get("matched_data", ""))[:128] if hasattr(s_item, "instances") else "",
                                    )
                                )
                        except Exception:
                            pass
    
                    strings_summary = f"{len(matched_strings)} pattern matches" if matched_strings else "Signature condition matched"
                    explanation = (
                        f"YARA rule '{ym.rule}' [{severity.upper()}] matched on file '{canonical_path.name}' "
                        f"({strings_summary}). Description: {desc or 'Pattern match'}."
                    )
    
                    matches.append(
                        YaraMatchResult(
                            rule_id=f"YARA-{ym.rule}",
                            rule_name=ym.rule,
                            tags=list(ym.tags),
                            meta=dict(ym.meta),
                            severity=severity,
                            strings=matched_strings,
                            file_path=str(canonical_path),
                            file_sha256=hash_before,
                            match_explanation=explanation,
                        )
                    )
    
            except Exception as e:
                scan_err = f"YARA scanning exception: {e}"
    
            # 5. Post-Scan On-Disk Verification
            try:
                hash_after = sha256_file(canonical_path)
                integrity_ok = (hash_before == hash_after)
            except Exception as e:
                hash_after = ""
                integrity_ok = False
                scan_err = f"Failed to compute post-scan SHA-256 on disk: {e}"
    
            if not integrity_ok:
                matches = []
                scan_err = "Evidence integrity violation: on-disk file was modified during scanning."
    
            return YaraScanReport(
                file_path=str(canonical_path),
                sha256_before=hash_before,
                sha256_after=hash_after,
                integrity_preserved=integrity_ok,
                is_scanned=(scan_err is None and integrity_ok),
                matches=matches,
                error=scan_err,
                yara_available=True,
                bytes_scanned=file_size if integrity_ok else 0,
            )
        finally:
            if memory_reserved > 0:
                with _YARA_MEMORY_LOCK:
                    _CURRENT_ACTIVE_SCAN_BYTES = max(0, _CURRENT_ACTIVE_SCAN_BYTES - memory_reserved)
            _YARA_SCAN_SEMAPHORE.release()
