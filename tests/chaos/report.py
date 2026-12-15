"""Recovery report and quarantine policy for the chaos runner (#112, slice C).

The report is one row per scenario with the five fields the issue names --
``scenario, fault, invariant, result, recovery_ms`` -- and the reader refuses
anything it cannot account for: a missing report, a missing field, a negative,
non-numeric or non-finite ``recovery_ms``, an empty row list, an unknown mode
and an unknown fault are errors, never a skipped line.
"""

import json
import math
import os
import tempfile
from datetime import date, datetime, timezone
from pathlib import Path

REPORT_FORMAT = "daythread.chaos.recovery.v1"
REQUIRED_ROW_FIELDS = ("scenario", "fault", "invariant", "result", "recovery_ms")
RESULT_VALUES = ("pass", "fail", "unsupported", "quarantined", "error")
REPORT_PATH_NAMES = {
    "pr-subset": "recovery-report-pr-subset.json",
    "nightly": "recovery-report-nightly.json",
}

# The small PR subset is one scenario per environment fault; the nightly run is
# every checked-in scenario.
PR_SUBSET = (
    "crash-before-step-s2",
    "duplicate-delivery",
    "clock-jump-forward",
    "disk-full-write",
    "network-drop-retry",
    "lease-expired",
    "relay-5xx",
    "partial-write",
)


class ReportError(Exception):
    """A report is missing, malformed, or names something the runner cannot."""


def parse_quarantine(raw, error):
    """Return ``{"owner": ..., "expires": ...}`` or ``None``.

    A quarantine entry is an object: the owner is a non-empty name, the expiry
    is an ISO ``YYYY-MM-DD`` date. ``False``/absent means not quarantined; a
    boolean ``True`` or an object missing either field is a schema error.
    """
    if raw is None or raw is False:
        return None
    if raw is True:
        raise error("quarantine requires both 'owner' and 'expires'")
    if not isinstance(raw, dict):
        raise error("field 'quarantine' must be an object with 'owner' and 'expires'")
    owner = raw.get("owner")
    if not isinstance(owner, str) or not owner.strip():
        raise error("quarantine is missing 'owner'; a named owner is required")
    expires = raw.get("expires")
    if not isinstance(expires, str) or not expires.strip():
        raise error("quarantine is missing 'expires'; an expiry date is required")
    try:
        date.fromisoformat(expires)
    except ValueError:
        raise error("quarantine 'expires' must be an ISO date (YYYY-MM-DD), got {!r}".format(expires))
    unknown = sorted(set(raw) - {"owner", "expires", "reason"})
    if unknown:
        raise error("quarantine has unknown field(s): {}".format(", ".join(unknown)))
    parsed = {"owner": owner.strip(), "expires": expires}
    if "reason" in raw:
        parsed["reason"] = str(raw["reason"])
    return parsed


def quarantine_expired(quarantine, today=None):
    """Whether ``quarantine`` is past its expiry on ``today`` (UTC)."""
    today = today or datetime.now(timezone.utc).date()
    return date.fromisoformat(quarantine["expires"]) < today


def row_from_outcome(outcome):
    """Build the report row from a finished scenario outcome."""
    invariants = outcome.spec.get("invariants") or []
    row = {
        "scenario": outcome.spec["name"],
        "fault": outcome.spec["fault"],
        "invariant": ",".join(invariants),
        "result": outcome.result,
        "recovery_ms": round(float(outcome.recovery_ms), 3),
    }
    marker = getattr(outcome, "marker", None)
    if marker:
        row["marker"] = marker
    quarantine = outcome.spec.get("quarantine")
    if quarantine:
        row["quarantine"] = dict(quarantine)
    return row


def validate_row(row, faults):
    """Validate one report row, raising :class:`ReportError` on anything odd."""
    if not isinstance(row, dict):
        raise ReportError("report row must be a JSON object, got {!r}".format(row))
    for field in REQUIRED_ROW_FIELDS:
        if field not in row or row[field] is None or row[field] == "":
            raise ReportError("report row for {!r} is missing field {!r}".format(
                row.get("scenario", "<unknown>"), field
            ))
    if not isinstance(row["scenario"], str):
        raise ReportError("report row scenario must be a string")
    if row["fault"] not in faults:
        raise ReportError(
            "report row for {!r} names unknown fault {!r}; accepted: {}".format(
                row["scenario"], row["fault"], ", ".join(faults)
            )
        )
    if row["result"] not in RESULT_VALUES:
        raise ReportError(
            "report row for {!r} has unknown result {!r}; accepted: {}".format(
                row["scenario"], row["result"], ", ".join(RESULT_VALUES)
            )
        )
    recovery = row["recovery_ms"]
    if isinstance(recovery, bool) or not isinstance(recovery, (int, float)):
        raise ReportError("report row for {!r} has non-numeric recovery_ms {!r}".format(
            row["scenario"], recovery
        ))
    if not math.isfinite(recovery):
        raise ReportError("report row for {!r} has non-finite recovery_ms {!r}".format(
            row["scenario"], recovery
        ))
    if recovery < 0:
        raise ReportError("report row for {!r} has negative recovery_ms {!r}".format(
            row["scenario"], recovery
        ))
    return row


def validate_rows(rows, faults):
    if not isinstance(rows, list):
        raise ReportError("report 'rows' must be a list")
    if not rows:
        raise ReportError("report 'rows' must not be empty")
    for row in rows:
        validate_row(row, faults)
    return rows


def validate_report(document, faults, label="recovery report"):
    if not isinstance(document, dict):
        raise ReportError("{} is not a JSON object".format(label))
    if document.get("format") != REPORT_FORMAT:
        raise ReportError("{} has an unexpected format".format(label))
    mode = document.get("mode")
    if mode not in REPORT_PATH_NAMES:
        raise ReportError(
            "{} has missing or unknown mode {!r}; accepted: {}".format(
                label, mode, ", ".join(sorted(REPORT_PATH_NAMES))
            )
        )
    validate_rows(document.get("rows"), faults)
    return document


def write_report(path, mode, rows, faults):
    """Write the report atomically, then read it back; a missing report fails."""
    path = Path(path)
    report = {"format": REPORT_FORMAT, "mode": mode, "rows": rows}
    validate_report(report, faults, label="recovery report {}".format(path))
    handle = None
    tmp_name = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle, tmp_name = tempfile.mkstemp(
            prefix=path.name + ".", suffix=".tmp", dir=str(path.parent)
        )
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            handle = None
            json.dump(report, stream, sort_keys=True, indent=2)
            stream.write("\n")
        os.replace(tmp_name, path)
        tmp_name = None
    except OSError as exc:
        raise ReportError("could not write recovery report {}: {}".format(path, exc))
    finally:
        if handle is not None:
            try:
                os.close(handle)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    try:
        read_back = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ReportError("recovery report {} could not be read back: {}".format(path, exc))
    validate_report(read_back, faults, label="recovery report {}".format(path))
    return path


def load_report(path, faults):
    """Read and validate an existing report; a missing report is an error."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ReportError("recovery report not found: {}".format(path))
    except OSError as exc:
        raise ReportError("could not read recovery report {}: {}".format(path, exc))
    try:
        report = json.loads(text)
    except ValueError as exc:
        raise ReportError("recovery report {} is not valid JSON: {}".format(path, exc))
    validate_report(report, faults, label="recovery report {}".format(path))
    return report
