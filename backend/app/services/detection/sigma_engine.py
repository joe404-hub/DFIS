"""Sigma-Style Event Detection Engine for DFIS.

Parses, validates, and evaluates structured Sigma-like forensic rules
against Common Forensic Event Schema records without requiring external runtimes.
Supports field modifiers, CIDR evaluation, regex, multi-value logic,
and complex boolean conditions (AND/OR/NOT, 1 of selection*, all of them).
Includes strict resource bounds, input sanitization, and explicit construct rejection.
"""

from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

from app.services.detection.models import DetectionRuleInfo, RuleValidationResult

try:
    import regex as re_engine

    HAVE_REGEX_ENGINE = True
except ImportError:
    re_engine = None
    HAVE_REGEX_ENGINE = False


class RegexEvaluationTimeoutError(Exception):
    """Raised when a regular expression evaluation exceeds its allocated execution time budget."""

    pass


class RegexInputOversizedWarning(Exception):
    """Raised when an event field value exceeds the safe regex evaluation input threshold (4 KB)."""

    def __init__(self, field_name: str, actual_len: int, max_len: int):
        self.field_name = field_name
        self.actual_len = actual_len
        self.max_len = max_len
        super().__init__(
            f"Event field '{field_name}' length ({actual_len} chars) exceeds maximum regex evaluation bound ({max_len} chars)."
        )


MAX_SIGMA_RULE_SIZE_BYTES = 256 * 1024  # 256 KB max rule size
MAX_REGEX_PATTERN_LEN = 500
MAX_REGEX_INPUT_LEN = 4096
MAX_YAML_NESTING_DEPTH = 8
SIGMA_REGEX_TIMEOUT_SEC = float(os.environ.get("DFIS_SIGMA_REGEX_TIMEOUT_SEC", "0.05"))
RULE_ID_REGEX = re.compile(r"^[A-Za-z0-9_\-\.]{1,128}$")

DANGEROUS_REGEX_PATTERNS = [
    re.compile(r"\([^\)]*[\+\*]\)[\+\*]"),  # (a+)+ or (\w+)*
    re.compile(r"\([^\)]*[\+\*]\)\{[0-9]+,\}"),  # (a+){2,}
    re.compile(r"\([^\)]*\|[^\)]*[\+\*]\)[\+\*]"),  # (a|b+)+
    re.compile(r"\([^\)]*[\+\*]\)\?[\+\*]"),  # (a+)?+
    re.compile(r"\(\.\*|\.\+\)[\+\*]"),  # (.*)+
    re.compile(r"\(\[.*?\][\+\*]\)[\+\*]"),  # ([a-z]+)+
    re.compile(r"\\[0-9]+[\+\*]"),  # \1+
]


def is_regex_pattern_safe(pat_str: str) -> Tuple[bool, Optional[str]]:
    """Statically inspect regex pattern for length and catastrophic backtracking (ReDoS) hazards."""
    if len(pat_str) > MAX_REGEX_PATTERN_LEN:
        return False, f"Regex pattern exceeds maximum length of {MAX_REGEX_PATTERN_LEN} chars (length={len(pat_str)})."
    for d_pat in DANGEROUS_REGEX_PATTERNS:
        if d_pat.search(pat_str):
            return False, f"Potentially catastrophic backtracking regex detected (ReDoS risk): '{pat_str}'."
    try:
        if HAVE_REGEX_ENGINE and re_engine is not None:
            re_engine.compile(pat_str)
        else:
            re.compile(pat_str)
    except Exception as e:
        return False, f"Invalid regular expression '{pat_str}': {e}"
    return True, None

SUPPORTED_MODIFIERS: Set[str] = {
    "contains",
    "startswith",
    "endswith",
    "re",
    "regex",
    "exact",
    "equals",
    "cidr",
    "gt",
    "gte",
    "lt",
    "lte",
    "all",
    "any",
}

# Common Forensic Event Schema Field Aliases
FIELD_ALIASES: dict[str, list[str]] = {
    "image": ["process", "path", "source_path"],
    "process": ["process", "path"],
    "processname": ["process", "path"],
    "process_name": ["process", "path"],
    "parentimage": ["raw_data", "description"],
    "parentprocessname": ["raw_data", "description"],
    "commandline": ["raw_data", "description", "process", "object", "target", "path"],
    "command_line": ["raw_data", "description", "process", "object", "target", "path"],
    "cmdline": ["raw_data", "description", "process", "object", "target", "path"],
    "arguments": ["raw_data", "description", "object", "target"],
    "eventid": ["event_id"],
    "event_id": ["event_id"],
    "eventcode": ["event_id"],
    "event_type": ["event_type"],
    "eventtype": ["event_type"],
    "sourcetype": ["source_type"],
    "source_type": ["source_type"],
    "artifacttype": ["artifact_type"],
    "artifact_type": ["artifact_type"],
    "targetfilename": ["target", "object", "path", "destination_path"],
    "targetobject": ["target", "object", "path", "destination_path"],
    "objectname": ["object", "target", "path"],
    "target": ["target", "object", "path"],
    "object": ["object", "target", "path"],
    "path": ["path", "source_path", "destination_path", "target", "object"],
    "sourcefilename": ["source_path", "path"],
    "source_path": ["source_path", "path"],
    "destinationfilename": ["destination_path", "path", "target"],
    "destination_path": ["destination_path", "path", "target"],
    "user": ["user", "actor"],
    "actor": ["actor", "user"],
    "accountname": ["user", "actor"],
    "targetusername": ["user", "actor"],
    "user_name": ["user", "actor"],
    "host": ["host"],
    "computername": ["host"],
    "hostname": ["host"],
    "computer": ["host"],
    "sourceip": ["source_ip"],
    "src_ip": ["source_ip"],
    "source_ip": ["source_ip"],
    "sourceaddress": ["source_ip"],
    "sourceport": ["source_port"],
    "src_port": ["source_port"],
    "source_port": ["source_port"],
    "destinationip": ["destination_ip"],
    "dst_ip": ["destination_ip"],
    "destination_ip": ["destination_ip"],
    "destinationaddress": ["destination_ip"],
    "destinationport": ["destination_port"],
    "dst_port": ["destination_port"],
    "destination_port": ["destination_port"],
    "service": ["object", "target", "description", "raw_data"],
    "servicename": ["object", "target", "description", "raw_data"],
    "description": ["description"],
    "raw_data": ["raw_data"],
    "time_kind": ["time_kind"],
}


def _check_nesting_depth(data: Any, current_depth: int = 1) -> int:
    if current_depth > MAX_YAML_NESTING_DEPTH:
        raise ValueError(f"YAML nesting exceeds maximum allowed depth of {MAX_YAML_NESTING_DEPTH}")
    if isinstance(data, dict):
        return max([current_depth] + [_check_nesting_depth(v, current_depth + 1) for v in data.values()])
    elif isinstance(data, list):
        return max([current_depth] + [_check_nesting_depth(item, current_depth + 1) for item in data])
    return current_depth


@dataclass
class SigmaRule:
    rule_id: str
    title: str
    description: str = ""
    author: str = ""
    severity: str = "medium"
    status: str = "stable"
    tags: list[str] = field(default_factory=list)
    mitre_attack: list[str] = field(default_factory=list)
    logsource: dict[str, Any] = field(default_factory=dict)
    detection: dict[str, Any] = field(default_factory=dict)
    condition: str = ""
    timeframe: str = ""
    falsepositives: list[str] = field(default_factory=list)
    rule_hash: str = ""
    raw_content: str = ""
    file_path: Optional[str] = None
    is_custom: bool = False

    def to_info(self) -> DetectionRuleInfo:
        return DetectionRuleInfo(
            rule_id=self.rule_id,
            title=self.title,
            rule_type="sigma",
            description=self.description,
            author=self.author,
            severity=self.severity,
            tags=self.tags,
            mitre_attack=self.mitre_attack,
            rule_hash=self.rule_hash,
            raw_content=self.raw_content,
            file_path=self.file_path,
            is_custom=self.is_custom,
        )


class SigmaEngine:
    """Forensic Sigma-style Rule Parser, Validator, and Event Matcher."""

    def __init__(self):
        self._rules: dict[str, SigmaRule] = {}

    def parse_rule_yaml(self, content: str, source_path: Optional[str] = None, is_custom: bool = False) -> SigmaRule:
        """Parse raw YAML string into a SigmaRule object, raising ValueError on format error."""
        if not content or not content.strip():
            raise ValueError("Empty rule content.")

        if len(content.encode("utf-8")) > MAX_SIGMA_RULE_SIZE_BYTES:
            raise ValueError(f"Rule size exceeds maximum limit of {MAX_SIGMA_RULE_SIZE_BYTES // 1024} KB.")

        try:
            data = yaml.safe_load(content)
        except Exception as e:
            raise ValueError(f"YAML Syntax Error: {e}")

        if not isinstance(data, dict):
            raise ValueError("Sigma rule YAML must be a mapping/dictionary at root.")

        _check_nesting_depth(data)

        title = str(data.get("title") or "").strip()
        rule_id = str(data.get("id") or "").strip()
        if not title:
            raise ValueError("Rule is missing required field: 'title'")
        if not rule_id:
            rule_id = f"SIGMA-{re.sub(r'[^A-Za-z0-9]+', '-', title).upper()}"

        # Validate rule_id sanitization to prevent path traversal
        if not RULE_ID_REGEX.match(rule_id):
            raise ValueError(
                f"Invalid rule id '{rule_id}'. Must be 1-128 alphanumeric characters, underscores, hyphens, or dots."
            )

        detection = data.get("detection")
        if not isinstance(detection, dict):
            raise ValueError("Rule is missing required 'detection' mapping.")

        condition = detection.get("condition")
        if not condition or not isinstance(condition, str):
            raise ValueError("Detection mapping is missing required 'condition' string.")

        # Check for unsupported Sigma aggregation constructs
        if "|" in condition or " by " in condition.lower():
            raise ValueError(
                "Unsupported Sigma condition construct: Aggregation pipelines ('| count()', '| near', 'by <field>', etc.) "
                "are not supported in point-in-time event matching. Defer to Timeline Correlation Engine."
            )

        # Validate selection blocks and field modifiers
        selection_keys = [k for k in detection.keys() if k not in {"condition", "timeframe"}]
        if not selection_keys:
            raise ValueError("Detection section contains no selection or filter blocks.")

        for sk in selection_keys:
            sel_val = detection[sk]
            if not isinstance(sel_val, (dict, list)):
                raise ValueError(f"Selection '{sk}' must be a dictionary of field matchers or a list of dictionaries.")
            self._validate_selection_fields(sel_val, sk)

        # Extract MITRE tags
        raw_tags = data.get("tags") or []
        tags: list[str] = []
        mitre_attack: list[str] = []
        if isinstance(raw_tags, list):
            for t in raw_tags:
                t_str = str(t).strip()
                tags.append(t_str)
                if t_str.lower().startswith("attack.t") or t_str.lower().startswith("t1"):
                    mitre_attack.append(t_str)

        level = str(data.get("level") or "medium").strip().lower()
        if level not in {"critical", "high", "medium", "low", "informational"}:
            level = "medium"

        rule_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()

        return SigmaRule(
            rule_id=rule_id,
            title=title,
            description=str(data.get("description") or "").strip(),
            author=str(data.get("author") or "").strip(),
            severity=level,
            status=str(data.get("status") or "stable").strip(),
            tags=tags,
            mitre_attack=mitre_attack,
            logsource=data.get("logsource") or {},
            detection=detection,
            condition=condition.strip(),
            timeframe=str(detection.get("timeframe") or "").strip(),
            falsepositives=data.get("falsepositives") or [],
            rule_hash=rule_hash,
            raw_content=content,
            file_path=source_path,
            is_custom=is_custom,
        )

    def _validate_selection_fields(self, sel_def: Any, sel_name: str) -> None:
        """Verify field names, modifiers, and pattern validity (including regex bounds)."""
        items = sel_def if isinstance(sel_def, list) else [sel_def]
        for item in items:
            if not isinstance(item, dict):
                raise ValueError(f"Selection '{sel_name}' item must be a dictionary of field specifications.")
            for field_spec, pattern_val in item.items():
                field_name, modifiers = self._parse_field_spec(field_spec)
                for mod in modifiers:
                    if mod not in SUPPORTED_MODIFIERS:
                        raise ValueError(
                            f"Unsupported field modifier '|{mod}' on field '{field_name}' in selection '{sel_name}'. "
                            f"Supported: {sorted(SUPPORTED_MODIFIERS)}"
                        )

                # Validate regex patterns if re modifier used
                if "re" in modifiers or "regex" in modifiers:
                    if not HAVE_REGEX_ENGINE:
                        raise ValueError(
                            f"Regex modifier on field '{field_name}' in selection '{sel_name}' is unsupported: "
                            "hard execution timeout engine ('regex' package) is unavailable."
                        )
                    patterns = pattern_val if isinstance(pattern_val, list) else [pattern_val]
                    for pat in patterns:
                        pat_str = str(pat)
                        is_safe, err_msg = is_regex_pattern_safe(pat_str)
                        if not is_safe:
                            raise ValueError(f"{err_msg} (field: '{field_name}', selection: '{sel_name}')")

    def validate_rule_yaml(self, content: str) -> RuleValidationResult:
        """Validate a Sigma rule without raising exceptions, returning structured report."""
        errors: list[str] = []
        warnings: list[str] = []

        if not content or not content.strip():
            return RuleValidationResult(
                valid=False,
                rule_type="sigma",
                errors=["Empty rule content."],
            )

        try:
            rule = self.parse_rule_yaml(content)
        except Exception as e:
            return RuleValidationResult(
                valid=False,
                rule_type="sigma",
                errors=[str(e)],
            )

        selection_keys = [k for k in rule.detection.keys() if k not in {"condition", "timeframe"}]
        valid_cond, cond_err = self._validate_condition_syntax(rule.condition, selection_keys)
        if not valid_cond:
            errors.append(f"Invalid condition '{rule.condition}': {cond_err}")

        return RuleValidationResult(
            valid=len(errors) == 0,
            rule_id=rule.rule_id,
            title=rule.title,
            rule_type="sigma",
            severity=rule.severity,
            rule_hash=rule.rule_hash,
            errors=errors,
            warnings=warnings,
        )

    def _validate_condition_syntax(self, condition: str, available_selections: list[str]) -> Tuple[bool, str]:
        """Verify condition references known selections or valid wildcards."""
        tokens = self._tokenize_condition(condition)
        if not tokens:
            return False, "Condition is empty"

        for tok in tokens:
            if tok.lower() in {"and", "or", "not", "(", ")"}:
                continue
            if tok in {"1 of them", "all of them", "any of them", "1 of selection*", "all of selection*"}:
                continue
            # Wildcard selector like 1 of selection_*
            if tok.endswith("*") or tok.startswith("1 of ") or tok.startswith("all of "):
                continue
            # Must match a key in available_selections
            if tok not in available_selections:
                return False, f"Condition references undefined selection identifier '{tok}'"

        return True, ""

    def add_rule(self, rule: SigmaRule) -> None:
        """Register a Sigma rule into the engine."""
        self._rules[rule.rule_id] = rule

    def get_rule(self, rule_id: str) -> Optional[SigmaRule]:
        return self._rules.get(rule_id)

    def list_rules(self) -> list[SigmaRule]:
        return list(self._rules.values())

    def match_event(self, event: dict[str, Any], rule: SigmaRule) -> Tuple[bool, dict[str, Any], str]:
        """Evaluate a single normalized forensic event against a Sigma rule.
        
        Returns:
            (is_matched, matched_fields_dict, match_explanation)
        """
        detection = rule.detection
        selections = {k: v for k, v in detection.items() if k not in {"condition", "timeframe"}}

        # 1. Evaluate each selection / filter block
        eval_results: dict[str, bool] = {}
        matched_details: dict[str, Any] = {}

        for sel_name, sel_def in selections.items():
            matched, fields_hit = self._eval_selection_block(event, sel_def)
            eval_results[sel_name] = matched
            if matched:
                matched_details.update(fields_hit)

        # 2. Evaluate the overall condition expression
        final_matched = self._evaluate_condition(rule.condition, eval_results, selections)
        if not final_matched:
            return False, {}, ""

        # Construct explanation
        explanation = self._build_explanation(rule, event, matched_details)
        return True, matched_details, explanation

    def _eval_selection_block(self, event: dict[str, Any], sel_def: Any) -> Tuple[bool, dict[str, Any]]:
        """Evaluate a single selection block (dict of field rules or list of dicts)."""
        if isinstance(sel_def, list):
            for item in sel_def:
                if isinstance(item, dict):
                    m, hit = self._eval_selection_dict(event, item)
                    if m:
                        return True, hit
            return False, {}

        if isinstance(sel_def, dict):
            return self._eval_selection_dict(event, sel_def)

        return False, {}

    def _eval_selection_dict(self, event: dict[str, Any], sel_dict: dict[str, Any]) -> Tuple[bool, dict[str, Any]]:
        """Evaluate a dict of field matchers (all must match for AND logic)."""
        matched_fields: dict[str, Any] = {}

        for raw_field_name, pattern_val in sel_dict.items():
            field_name, modifiers = self._parse_field_spec(raw_field_name)
            is_hit, actual_val, matched_pat = self._eval_field(event, field_name, modifiers, pattern_val)
            if not is_hit:
                return False, {}
            matched_fields[field_name] = {
                "actual": actual_val,
                "matched_pattern": matched_pat,
                "field_spec": raw_field_name,
            }

        return True, matched_fields

    def _parse_field_spec(self, raw_name: str) -> Tuple[str, list[str]]:
        """Split 'CommandLine|contains|all' into ('CommandLine', ['contains', 'all'])."""
        parts = raw_name.split("|")
        field_name = parts[0].strip()
        modifiers = [p.strip().lower() for p in parts[1:] if p.strip()]
        return field_name, modifiers

    def _extract_field_values(self, event: dict[str, Any], field_name: str) -> list[Any]:
        """Extract all candidate values from the normalized event for the requested field/alias."""
        norm_key = field_name.lower().replace("-", "_").replace(" ", "")
        candidate_fields = FIELD_ALIASES.get(norm_key, [norm_key, field_name])

        values: list[Any] = []
        for k in candidate_fields:
            if k in event:
                v = event[k]
                if v is not None and v != "":
                    values.append(v)

        # Check inside raw_data if JSON string
        raw = event.get("raw_data")
        if raw and isinstance(raw, str):
            try:
                parsed_raw = json.loads(raw)
                if isinstance(parsed_raw, dict):
                    for k in candidate_fields:
                        if k in parsed_raw:
                            v = parsed_raw[k]
                            if v is not None and v != "":
                                values.append(v)
            except Exception:
                pass

        return values

    def _eval_field(
        self,
        event: dict[str, Any],
        field_name: str,
        modifiers: list[str],
        pattern: Any,
    ) -> Tuple[bool, Any, Any]:
        """Evaluate an event field against expected pattern with modifiers."""
        field_values = self._extract_field_values(event, field_name)
        if not field_values:
            return False, None, None

        use_all = "all" in modifiers
        patterns = pattern if isinstance(pattern, list) else [pattern]

        if use_all:
            matched_pats = []
            for pat in patterns:
                pat_matched = False
                for val in field_values:
                    if self._match_value(val, pat, modifiers, field_name=field_name):
                        pat_matched = True
                        matched_pats.append(pat)
                        break
                if not pat_matched:
                    return False, None, None
            return True, field_values[0], patterns

        # Default OR logic for pattern list
        for pat in patterns:
            for val in field_values:
                if self._match_value(val, pat, modifiers, field_name=field_name):
                    return True, val, pat

        return False, None, None

    def _match_value(self, actual: Any, expected: Any, modifiers: list[str], field_name: str = "field") -> bool:
        """Compare actual forensic field value with expected pattern using modifiers."""
        # 1. CIDR network matching
        if "cidr" in modifiers:
            try:
                net = ipaddress.ip_network(str(expected).strip(), strict=False)
                ip = ipaddress.ip_address(str(actual).strip())
                return ip in net
            except Exception:
                return False

        # 2. Numeric comparisons (gt, gte, lt, lte)
        if any(m in modifiers for m in {"gt", "gte", "lt", "lte"}):
            try:
                act_num = float(actual)
                exp_num = float(expected)
                if "gt" in modifiers:
                    return act_num > exp_num
                if "gte" in modifiers:
                    return act_num >= exp_num
                if "lt" in modifiers:
                    return act_num < exp_num
                if "lte" in modifiers:
                    return act_num <= exp_num
            except Exception:
                return False

        act_str = str(actual)
        exp_str = str(expected)

        # 3. Regex matching (bounded pattern and bounded execution)
        if "re" in modifiers or "regex" in modifiers:
            return self._safe_regex_match(exp_str, act_str, field_name=field_name)

        # Case-insensitive string comparison by default
        act_low = act_str.lower()
        exp_low = exp_str.lower()

        # 4. Modifiers: contains, startswith, endswith, exact
        if "contains" in modifiers:
            return exp_low in act_low
        if "startswith" in modifiers:
            return act_low.startswith(exp_low)
        if "endswith" in modifiers:
            return act_low.endswith(exp_low)
        if "exact" in modifiers or "equals" in modifiers:
            return act_low == exp_low

        # Wildcard string matching
        if "*" in exp_str or "?" in exp_str:
            return fnmatch.fnmatch(act_low, exp_low)

        if isinstance(actual, (int, float, bool)) and isinstance(expected, (int, float, bool)):
            return actual == expected

        return act_low == exp_low

    def _safe_regex_match(
        self,
        pattern: str,
        text: str,
        timeout_sec: Optional[float] = None,
        field_name: str = "field",
    ) -> bool:
        """Safely evaluate regex pattern against text with strict pattern bounds and hard per-match execution-time bounds.

        Guarantees:
        - NEVER truncates regex patterns: patterns exceeding MAX_REGEX_PATTERN_LEN are rejected with ValueError.
        - Strict per-match timeout executed natively in C without spawning threads or lingering background tasks.
        - Raises RegexEvaluationTimeoutError on timeout, allowing callers to distinguish timeouts from non-matches.
        - Detects oversized event text (> MAX_REGEX_INPUT_LEN): raises RegexInputOversizedWarning so that incomplete
          evaluations are recorded and overall run status is marked partial/failed instead of silently truncated.
        - Static ReDoS hazard rejection prior to compilation.
        """
        if not HAVE_REGEX_ENGINE or re_engine is None:
            raise ValueError("Regex execution engine ('regex') is unavailable.")

        # 1. Strict pattern validation (no silent truncation)
        if len(pattern) > MAX_REGEX_PATTERN_LEN:
            raise ValueError(
                f"Regex pattern exceeds maximum length of {MAX_REGEX_PATTERN_LEN} chars (length={len(pattern)}). "
                "Oversized patterns are rejected without truncation."
            )

        is_safe, err_msg = is_regex_pattern_safe(pattern)
        if not is_safe:
            raise ValueError(f"Unsafe regex pattern rejected: {err_msg}")

        # 2. Event text bound check (no silent truncation)
        if len(text) > MAX_REGEX_INPUT_LEN:
            raise RegexInputOversizedWarning(field_name, len(text), MAX_REGEX_INPUT_LEN)

        timeout = timeout_sec if timeout_sec is not None else SIGMA_REGEX_TIMEOUT_SEC

        try:
            compiled = re_engine.compile(pattern, re_engine.IGNORECASE)
            match = compiled.search(text, timeout=timeout)
            return bool(match)
        except TimeoutError as te:
            raise RegexEvaluationTimeoutError(
                f"Regex evaluation timed out after {timeout}s for pattern '{pattern}' on input (len={len(text)}): {te}"
            )
        except getattr(re_engine, "error", Exception) as re_err:
            raise ValueError(f"Regex compilation/execution error on pattern '{pattern}': {re_err}")

    def _tokenize_condition(self, condition: str) -> list[str]:
        """Tokenize condition string into operators, identifiers, and groupings."""
        pattern = r"\(|\)|\b(?:and|or|not)\b|(?:1|all|any)\s+of\s+[\w\*]+|[A-Za-z0-9_\*\-]+|\S"
        matches = re.findall(pattern, condition, flags=re.IGNORECASE)
        return [m.strip() for m in matches if m.strip()]

    def _evaluate_condition(
        self,
        condition: str,
        eval_results: dict[str, bool],
        selections: dict[str, Any],
    ) -> bool:
        """Evaluate boolean condition expression safely without eval()."""
        cond = condition.strip()
        if not cond:
            return False

        tokens = self._tokenize_condition(cond)
        expanded_tokens: list[str] = []

        for tok in tokens:
            tok_low = tok.lower()
            m_1_of = re.match(r"^1\s+of\s+([\w\*]+)$", tok_low)
            m_all_of = re.match(r"^all\s+of\s+([\w\*]+)$", tok_low)
            m_any_of = re.match(r"^any\s+of\s+([\w\*]+)$", tok_low)

            if m_1_of or m_any_of:
                pat = (m_1_of or m_any_of).group(1)
                matching_keys = self._filter_selection_keys(pat, selections.keys())
                if not matching_keys:
                    expanded_tokens.append("false")
                else:
                    sub_expr = ["("] + self._intersperse(matching_keys, "or") + [")"]
                    expanded_tokens.extend(sub_expr)
            elif m_all_of:
                pat = m_all_of.group(1)
                matching_keys = self._filter_selection_keys(pat, selections.keys())
                if not matching_keys:
                    expanded_tokens.append("false")
                else:
                    sub_expr = ["("] + self._intersperse(matching_keys, "and") + [")"]
                    expanded_tokens.extend(sub_expr)
            else:
                expanded_tokens.append(tok)

        return self._parse_boolean_expr(expanded_tokens, eval_results)

    def _filter_selection_keys(self, pattern: str, available_keys: Any) -> list[str]:
        if pattern in {"them", "*"}:
            return list(available_keys)
        return [k for k in available_keys if fnmatch.fnmatch(k.lower(), pattern.lower())]

    def _intersperse(self, items: list[str], op: str) -> list[str]:
        out: list[str] = []
        for i, it in enumerate(items):
            if i > 0:
                out.append(op)
            out.append(it)
        return out

    def _parse_boolean_expr(self, tokens: list[str], eval_results: dict[str, bool]) -> bool:
        """Evaluate tokens representing boolean expression using shunting-yard / AST evaluation."""
        precedence = {"not": 3, "and": 2, "or": 1}
        output_queue: list[Any] = []
        op_stack: list[str] = []

        for tok in tokens:
            low = tok.lower()
            if low == "true":
                output_queue.append(True)
            elif low == "false":
                output_queue.append(False)
            elif low in {"and", "or", "not"}:
                while (
                    op_stack
                    and op_stack[-1] != "("
                    and precedence.get(op_stack[-1], 0) >= precedence.get(low, 0)
                ):
                    output_queue.append(op_stack.pop())
                op_stack.append(low)
            elif tok == "(":
                op_stack.append("(")
            elif tok == ")":
                while op_stack and op_stack[-1] != "(":
                    output_queue.append(op_stack.pop())
                if op_stack and op_stack[-1] == "(":
                    op_stack.pop()
            else:
                val = eval_results.get(tok, False)
                output_queue.append(val)

        while op_stack:
            output_queue.append(op_stack.pop())

        eval_stack: list[bool] = []
        for item in output_queue:
            if isinstance(item, bool):
                eval_stack.append(item)
            elif item == "not":
                operand = eval_stack.pop() if eval_stack else False
                eval_stack.append(not operand)
            elif item == "and":
                right = eval_stack.pop() if eval_stack else False
                left = eval_stack.pop() if eval_stack else False
                eval_stack.append(left and right)
            elif item == "or":
                right = eval_stack.pop() if eval_stack else False
                left = eval_stack.pop() if eval_stack else False
                eval_stack.append(left or right)

        return eval_stack[0] if eval_stack else False

    def _build_explanation(self, rule: SigmaRule, event: dict[str, Any], hit_fields: dict[str, Any]) -> str:
        """Create a clear, evidence-linked match explanation."""
        field_strs = []
        for k, info in hit_fields.items():
            if isinstance(info, dict):
                field_strs.append(f"{k}='{info.get('actual')}'")
            else:
                field_strs.append(f"{k}='{info}'")

        fields_summary = ", ".join(field_strs[:4])
        event_src = event.get("source") or event.get("source_type") or "Evidence"
        event_type = event.get("event_type") or "event"

        return (
            f"Rule '{rule.title}' [{rule.severity.upper()}] triggered on {event_src} ({event_type}): "
            f"matched fields [{fields_summary}]."
        )
