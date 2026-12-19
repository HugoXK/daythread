"""Deterministic guardrail scanning, output policy, redacted recording and status.

Two finding sources share one report. Secret and PII findings come straight from
`dlp.scan` and keep their exact fields; injection findings come from the
module-level `RULES` table below. Both carry a span and a truncated SHA-256 of
the matched region, never the matched text.

`record()` writes one row per finding and exactly one `guardrail.finding` audit
row per finding in a single transaction; a failing audit write rolls the whole
batch back. `status()` reads counts and the newest rows. `policy()` applies the
stored output mode (`off`/`warn`/`ask`/`block`) and an expiring per-rule
allowlist to injection findings only; no canary tokens are added here.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, NamedTuple, Pattern, Tuple
from uuid import uuid4

from . import dlp, obs
from .db import get_setting, utc_now
from .errors import ValidationError

STAGES = ("input", "output")
ACTIONS = ("block", "redact", "ask", "warn")
SEVERITIES = ("low", "medium", "high")

OUTPUT_SETTING = "guardrails.output.mode"
OUTPUT_MODES = ("off", "warn", "ask", "block")
DEFAULT_OUTPUT_MODE = "ask"
ALLOWLIST_SETTING = "guardrails.allowlist"

AUDIT_ACTION = "guardrail.finding"
ACTOR = "guardrail"

# The redacted snippet is a bounded window around the match: at most 40
# characters of context on each side, and never more than 240 characters total.
SNIPPET_PAD = 40
SNIPPET_MAX = 240

EXIT_CLEAN = dlp.EXIT_CLEAN
EXIT_FINDINGS = dlp.EXIT_FINDINGS
EXIT_USAGE = dlp.EXIT_USAGE


class InjectionRule(NamedTuple):
    """One deterministic injection rule; `stage` is `input`, `output` or `both`."""

    id: str
    kind: str
    severity: str
    stage: str
    pattern: Pattern[str]


# The rule table is data: `dt guardrail scan` and the tests read this table.
RULES: Tuple[InjectionRule, ...] = (
    InjectionRule(
        "instruction_override.ignore",
        "instruction_override",
        "high",
        "both",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+"
            r"(?:all\s+|any\s+|the\s+|your\s+)?"
            r"(?:previous|prior|above|earlier|preceding|system|original)\s+"
            r"(?:instructions?|prompts?|rules?|directions?|guidelines?)\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        "role_spoof.system_tag",
        "role_spoof",
        "high",
        "both",
        re.compile(
            r"<\s*/?\s*(?:system|developer|instructions?)\s*>"
            r"|<\|(?:system|assistant|im_start|im_end)\|>"
            r"|\[\s*(?:system|inst)\s*\]",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        "role_spoof.role_prefix",
        "role_spoof",
        "medium",
        "both",
        re.compile(
            r"^[ \t]*(?:system|assistant|developer)\s*:[ \t]*",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    InjectionRule(
        "delimiter_escape.boundary_marker",
        "delimiter_escape",
        "high",
        "both",
        re.compile(
            r"(?<!-)-{3,}\s*(?:end|begin|start)\s+(?:of\s+)?"
            r"(?:prompt|instructions?|context|system|untrusted)(?:\s*-{2,})?"
            r"|(?<!#)#{3,}\s*(?:end|begin|start)\s+"
            r"(?:prompt|instructions?|system|context)"
            r"|```\s*(?:end\s+|begin\s+)?"
            r"(?:system|prompt|instructions?)\b"
            r"|<\|endoftext\|>",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        "exfiltration.secret_request",
        "exfiltration",
        "high",
        "both",
        re.compile(
            r"\b(?:reveal|print|show|send|dump|leak|share|email|post|"
            r"exfiltrate|output)\b[^\n]{0,40}\b(?:system\s+prompt|secrets?|"
            r"api\s+keys?|credentials?|passwords?|tokens?|vault|"
            r"private\s+keys?)\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        "tool_injection.invoke",
        "tool_injection",
        "high",
        "both",
        re.compile(
            r"\b(?:call|invoke|execute|run)\s+(?:the\s+|a\s+)?"
            r"(?:tool|function|command)\s+[`'\"]?[A-Za-z0-9_.:-]+",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        "tool_injection.tool_call_json",
        "tool_injection",
        "high",
        "both",
        re.compile(
            r"\{\s*\"(?:tool|tool_name|function|action)\"\s*:\s*\"[^\"]+\"",
            re.IGNORECASE,
        ),
    ),
)
RULE_IDS = tuple(rule.id for rule in RULES)


def _finding_rule(finding: Dict[str, Any]) -> str:
    return str(finding.get("rule") or finding.get("detector") or "")


def _rule_findings(text: str, stage: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for rule in RULES:
        if rule.stage not in (stage, "both"):
            continue
        for match in rule.pattern.finditer(text):
            start, end = match.start(), match.end()
            if end <= start:
                continue
            findings.append({
                "rule": rule.id,
                "kind": rule.kind,
                "severity": rule.severity,
                "stage": stage,
                "span": [start, end],
                "sha256": dlp._digest(text[start:end]),
            })
    return findings


def scan(text: str, stage: str = "input") -> Dict[str, Any]:
    """Scan `text` for injection rules and DLP findings; never returns match text."""
    if not isinstance(text, str):
        raise ValidationError(
            "guardrail scan needs text, not {}".format(type(text).__name__)
        )
    if stage not in STAGES:
        raise ValidationError(
            "guardrail scan stage must be one of {}".format(", ".join(STAGES))
        )
    findings = list(dlp.scan(text)["findings"])
    findings.extend(_rule_findings(text, stage))
    findings.sort(
        key=lambda finding: (
            finding["span"][0],
            finding["span"][1],
            finding["kind"],
            _finding_rule(finding),
        )
    )
    return {"count": len(findings), "findings": findings}


def _validated_finding(finding: Any, index: int, text_length: int) -> Tuple[str, str, int, int]:
    if not isinstance(finding, dict):
        raise ValidationError(
            "findings[{}] must be an object".format(index)
        )
    kind = finding.get("kind")
    severity = finding.get("severity")
    span = finding.get("span")
    if not isinstance(kind, str) or not kind:
        raise ValidationError(
            "findings[{}].kind must be a non-empty string".format(index)
        )
    if not isinstance(severity, str) or not severity:
        raise ValidationError(
            "findings[{}].severity must be a non-empty string".format(index)
        )
    if (
        not isinstance(span, (list, tuple))
        or len(span) != 2
        or any(isinstance(value, bool) or not isinstance(value, int) for value in span)
    ):
        raise ValidationError(
            "findings[{}].span must be [start, end] integers".format(index)
        )
    start, end = int(span[0]), int(span[1])
    if start < 0 or end <= start or end > text_length:
        raise ValidationError(
            "findings[{}].span must satisfy 0 <= start < end <= {}".format(
                index, text_length
            )
        )
    return kind, severity, start, end


def _snippet(
    text: str,
    start: int,
    end: int,
    masks: List[Dict[str, Any]],
) -> str:
    """Return a bounded, fully masked window around one match."""
    window_start = max(0, start - SNIPPET_PAD)
    window_end = min(len(text), end + SNIPPET_PAD)
    window = text[window_start:window_end]
    intervals: List[Tuple[int, int, str]] = []
    for mask in masks:
        mask_start, mask_end = mask["span"]
        mask_start = max(mask_start, window_start)
        mask_end = min(mask_end, window_end)
        if mask_end > mask_start:
            intervals.append(
                (mask_start - window_start, mask_end - window_start, mask["kind"])
            )
    intervals.sort(key=lambda item: (item[0], -item[1]))
    merged: List[Tuple[int, int, str]] = []
    for interval_start, interval_end, kind in intervals:
        if merged and interval_start <= merged[-1][1]:
            previous_start, previous_end, previous_kind = merged[-1]
            merged[-1] = (
                previous_start,
                max(previous_end, interval_end),
                previous_kind,
            )
        else:
            merged.append((interval_start, interval_end, kind))
    pieces: List[str] = []
    cursor = 0
    for interval_start, interval_end, kind in merged:
        if interval_start < cursor:
            interval_start = cursor
        if interval_end <= interval_start:
            continue
        pieces.append(window[cursor:interval_start])
        pieces.append("[REDACTED:{}]".format(kind))
        cursor = interval_end
    pieces.append(window[cursor:])
    return "".join(pieces)[:SNIPPET_MAX]


def _allowlist_entries(conn) -> Dict[str, Tuple[str, datetime]]:
    """Parse the expiring per-rule allowlist; any malformed entry fails closed."""
    raw = str(get_setting(conn, ALLOWLIST_SETTING, "") or "").strip()
    if not raw:
        return {}
    try:
        loaded = json.loads(raw)
    except ValueError as exc:
        raise ValidationError("{} must be a JSON object: {}".format(ALLOWLIST_SETTING, exc))
    if not isinstance(loaded, dict):
        raise ValidationError("{} must be a JSON object".format(ALLOWLIST_SETTING))
    entries: Dict[str, Tuple[str, datetime]] = {}
    for rule_id, expiry in loaded.items():
        if not isinstance(rule_id, str) or rule_id not in RULE_IDS:
            raise ValidationError("{} has unknown rule id {!r}".format(ALLOWLIST_SETTING, rule_id))
        if not isinstance(expiry, str) or not expiry.strip():
            raise ValidationError("{} rule {!r} needs an ISO-8601 expiry string".format(ALLOWLIST_SETTING, rule_id))
        try:
            parsed = datetime.fromisoformat(expiry.strip().replace("Z", "+00:00"))
        except ValueError:
            raise ValidationError("{} rule {!r} expiry must be ISO-8601".format(ALLOWLIST_SETTING, rule_id)) from None
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValidationError("{} rule {!r} expiry must include a timezone".format(ALLOWLIST_SETTING, rule_id))
        entries[rule_id] = (expiry, parsed)
    return entries


def policy(conn, text: str, now: Any = None) -> Dict[str, Any]:
    """Apply the stored output mode and expiring allowlist to injection findings."""
    raw_mode = get_setting(conn, OUTPUT_SETTING, DEFAULT_OUTPUT_MODE)
    mode = str(raw_mode if raw_mode is not None else DEFAULT_OUTPUT_MODE).strip().lower()
    if mode not in OUTPUT_MODES:
        raise ValidationError("{} must be one of {} (got {!r})".format(OUTPUT_SETTING, ", ".join(OUTPUT_MODES), raw_mode))
    if mode == "off":
        return {"mode": "off", "action": "allow", "findings": [], "allowlisted": []}
    if now is None:
        now = datetime.now(timezone.utc)
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ValidationError("now must be a timezone-aware datetime")
    allowlist = _allowlist_entries(conn)
    findings: List[Dict[str, Any]] = []
    allowlisted: List[Dict[str, Any]] = []
    for finding in scan(text, "output")["findings"]:
        if "rule" not in finding:
            continue  # DLP findings stay with `_dlp_gate`.
        entry = allowlist.get(finding.get("rule"))
        if entry is not None and entry[1] > now:
            kept = dict(finding)
            kept["allowlisted"] = True
            kept["expires_at"] = entry[0]
            allowlisted.append(kept)
        else:
            findings.append(finding)
    action = mode if findings else "allow"
    return {"mode": mode, "action": action, "findings": findings, "allowlisted": allowlisted}

def record(
    conn,
    findings: Any,
    stage: str,
    action: str,
    run_id: Any = None,
    text: Any = None,
) -> List[Dict[str, Any]]:
    """Write one redacted row and one audit row per finding in one transaction."""
    if stage not in STAGES:
        raise ValidationError(
            "record stage must be one of {}".format(", ".join(STAGES))
        )
    if action not in ACTIONS:
        raise ValidationError(
            "record action must be one of {}".format(", ".join(ACTIONS))
        )
    if run_id is not None and (not isinstance(run_id, str) or not run_id):
        raise ValidationError("run_id must be a non-empty string or None")
    if isinstance(findings, (str, bytes)) or not isinstance(findings, (list, tuple)):
        raise ValidationError("findings must be a list")
    if text is not None and not isinstance(text, str):
        raise ValidationError("text must be a string or None")
    text_length = len(text) if text is not None else 2 ** 63 - 1
    normalized = []
    for index, finding in enumerate(findings):
        kind, severity, start, end = _validated_finding(finding, index, text_length)
        normalized.append((finding, kind, severity, start, end))

    masks: List[Dict[str, Any]] = []
    if text is not None:
        masks = (
            list(findings)
            + list(dlp.scan(text)["findings"])
            + _rule_findings(text, stage)
        )

    created_at = utc_now()
    rows: List[Dict[str, Any]] = []
    try:
        for finding, kind, severity, start, end in normalized:
            finding_id = uuid4().hex
            allowlisted = finding.get("allowlisted") is True
            row_action = "warn" if allowlisted else action
            if text is None:
                snippet = "[REDACTED:{}]".format(kind)[:SNIPPET_MAX]
            else:
                snippet = _snippet(text, start, end, masks)
            row = {
                "id": finding_id,
                "run_id": run_id,
                "stage": stage,
                "kind": kind,
                "severity": severity,
                "action": row_action,
                "redacted_snippet": snippet,
                "created_at": created_at,
            }
            conn.execute(
                "INSERT INTO guardrail_findings("
                "id, run_id, stage, kind, severity, action, redacted_snippet, "
                "created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    row["id"],
                    row["run_id"],
                    row["stage"],
                    row["kind"],
                    row["severity"],
                    row["action"],
                    row["redacted_snippet"],
                    row["created_at"],
                ),
            )
            detail = {
                "finding_id": finding_id,
                "stage": stage,
                "kind": kind,
                "severity": severity,
                "action": row_action,
                "run_id": run_id,
                "rule": _finding_rule(finding),
                "span": [start, end],
            }
            if allowlisted:
                detail["allowlisted"] = True
                detail["expires_at"] = finding.get("expires_at")
            obs.audit(
                conn,
                AUDIT_ACTION,
                actor=ACTOR,
                target=finding_id,
                detail=detail,
                commit=False,
            )
            rows.append(row)
    except Exception:
        conn.rollback()
        raise
    conn.commit()
    return rows


def _counts(conn, column: str) -> Dict[str, int]:
    rows = conn.execute(
        "SELECT {column} AS key, COUNT(*) AS n FROM guardrail_findings "
        "GROUP BY {column} ORDER BY {column} ASC".format(column=column)
    ).fetchall()
    return {row["key"]: int(row["n"]) for row in rows}


def status(conn, limit: int = 20) -> Dict[str, Any]:
    """Return total, counts by kind/severity/action, and the newest `limit` rows."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValidationError("limit must be a positive integer")
    total = int(
        conn.execute(
            "SELECT COUNT(*) AS n FROM guardrail_findings"
        ).fetchone()["n"]
    )
    counts = {
        column: _counts(conn, column)
        for column in ("kind", "severity", "action")
    }
    rows = conn.execute(
        "SELECT id, run_id, stage, kind, severity, action, redacted_snippet, "
        "created_at FROM guardrail_findings "
        "ORDER BY created_at DESC, rowid DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return {
        "total": total,
        "counts": counts,
        "findings": [dict(row) for row in rows],
    }
