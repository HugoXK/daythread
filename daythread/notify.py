"""Native notification transport: redacted preview, retry, dead-letter (#104).

A row becomes an OS notification through a fixed argv (never a shell), and
every attempt is recorded so a bad adapter cannot spin.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import events, obs
from .db import utc_now
from .errors import NotFoundError, ValidationError, redact

MAX_ATTEMPTS = 3
DEFAULT_TIMEOUT = 5.0
RETRY_STATUSES = ("queued", "failed")
# A row is claimed before the adapter runs. The claim is a lease, not a lock:
# a process that dies mid-send leaves ``sending`` behind and a later flush may
# take it over once this much time has passed.
SENDING = "sending"
LEASE_SECONDS = 600
REDACTED_BODY = {
    "morning": "Your morning brief is ready.",
    "evening": "Your evening brief is ready.",
}
# Title and body travel through argv, so neither is interpolated into script
# source and no quoting bug can turn notification text into AppleScript.
_MACOS_SCRIPT = (
    "on run argv\n"
    "display notification (item 2 of argv) with title (item 1 of argv)\n"
    "end run"
)


def _busctl_notify_argv(title: str, body: str) -> List[str]:
    """Fixed argv for ``busctl`` on the user bus; ``--`` keeps title/body as data."""
    return ["busctl", "--user", "--", "call", "org.freedesktop.Notifications",
            "/org/freedesktop/Notifications", "org.freedesktop.Notifications",
            "Notify", "susssasa{sv}i", "Daythread", "0", "", title, body,
            "0", "0", "5000"]


def _busctl_reply_ok(stdout: str) -> bool:
    """Only busctl's typed ``u <replaces_id>`` reply is a delivery ack."""
    return bool(re.fullmatch(r"u \d+", stdout.strip()))


def resolve_adapter(
    requested: str = "auto", command: Optional[str] = None
) -> Tuple[str, Callable[[str, str], List[str]]]:
    """Return ``(name, argv-builder)`` or refuse before any row is touched."""
    if requested == "command":
        if not command:
            raise ValidationError("--adapter command needs --command PATH")
        return "command", lambda title, body: [command, title, body]
    if requested == "macos":
        if not shutil.which("osascript"):
            raise ValidationError("osascript is not available on this host")
        return "macos", lambda title, body: ["osascript", "-e", _MACOS_SCRIPT, title, body]
    if requested == "linux":
        if shutil.which("notify-send"):
            return "linux", lambda title, body: ["notify-send", title, body]
        if shutil.which("busctl"):
            return "linux-dbus", _busctl_notify_argv
        raise ValidationError(
            "notify-send and busctl are not available on this host; "
            "pass --adapter command --command PATH"
        )
    if requested != "auto":
        raise ValidationError(
            "unknown notification adapter: {!r} (auto, macos, linux, command)".format(
                requested
            )
        )
    if command:
        return "command", lambda title, body: [command, title, body]
    if shutil.which("osascript"):
        return "macos", lambda title, body: ["osascript", "-e", _MACOS_SCRIPT, title, body]
    if shutil.which("notify-send"):
        return "linux", lambda title, body: ["notify-send", title, body]
    if shutil.which("busctl"):
        return "linux-dbus", _busctl_notify_argv
    raise ValidationError(
        "no native notification adapter on this host; install notify-send "
        "or busctl, or pass --adapter command --command PATH"
    )


def _encode_argv(argv: List[str]) -> List[bytes]:
    """Encode argv once, as UTF-8, before the OS sees it.

    ``subprocess`` would otherwise use the parent's filesystem encoding, which
    is ASCII under ``LC_ALL=C``; a non-ASCII title/body then raises
    ``UnicodeEncodeError`` after the row was claimed. UTF-8 bytes never raise.
    """
    return [item.encode("utf-8") for item in argv]


def _row(conn, notification_id: str) -> Dict[str, Any]:
    row = conn.execute(
        "SELECT * FROM notifications WHERE id = ?", (notification_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError("notification not found: {}".format(notification_id))
    return dict(row)


def _preview(row: Dict[str, Any], preview: bool) -> Tuple[str, str]:
    title = str(row.get("title") or "Daythread")
    if preview:
        body = " ".join(str(row.get("body") or "").split())[:240]
    else:
        kind = str(row.get("kind") or "update")
        body = REDACTED_BODY.get(kind, "You have a new {} update.".format(kind))
    return title, body


def _failure_reason(returncode: int, detail: str, preview: bool) -> str:
    """A persisted failure reason that cannot carry the preview text.

    A failing ``--adapter command`` script commonly prints the argv it could
    not handle, and on ``--preview`` that argv contains the brief, whether the
    script echoes it exactly or quotes/serialises it. So on ``--preview`` the
    adapter output is not persisted at all: only the exit code is. The
    non-preview argv holds the generic body, so its redacted output stays for
    diagnosis.
    """
    if preview:
        return "adapter exited {}".format(returncode)
    text = redact(detail)
    if not text:
        return "adapter exited {}".format(returncode)
    return "adapter exited {}: {}".format(returncode, text)


def _report(
    row: Dict[str, Any], adapter: str, status: str, reason: str,
    preview: bool = False,
) -> Dict[str, Any]:
    return {
        "id": row["id"], "adapter": adapter, "status": status,
        "attempts": int(row.get("attempts") or 0),
        "delivered": status == "delivered", "preview": preview, "error": reason,
    }


def _stale_before() -> str:
    moment = datetime.now(timezone.utc) - timedelta(seconds=LEASE_SECONDS)
    return moment.replace(microsecond=0).isoformat()


def deliver(
    conn,
    notification_id: str,
    *,
    adapter: str = "auto",
    command: Optional[str] = None,
    preview: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
) -> Dict[str, Any]:
    """Attempt one delivery and persist the outcome.

    A failed adapter is a result, not an exception; a missing row or an
    unresolvable adapter is a typed refusal and leaves the row untouched.
    """
    row = _row(conn, notification_id)
    if row.get("status") == "delivered":
        return _report(row, adapter, "skipped", "already delivered", preview)
    if row.get("status") == "dead_letter":
        return _report(
            row, adapter, "skipped",
            "dead letter; create a new notification after fixing the adapter",
            preview,
        )
    name, build = resolve_adapter(adapter, command)
    attempts = int(row.get("attempts") or 0) + 1
    claimed_at = utc_now()
    # The conditional UPDATE is the single winner: a second fresh sender sees
    # attempts move, and a live ``sending`` row is only taken over after the
    # lease expires. Without it two shells both delivered and one count was lost.
    claimed = conn.execute(
        "UPDATE notifications SET status = ?, attempts = ?, claimed_at = ?,"
        " last_error = NULL WHERE id = ? AND attempts = ? AND ("
        "status IN (?, ?) OR (status = ? AND"
        " (claimed_at IS NULL OR claimed_at < ?)))",
        (
            SENDING, attempts, claimed_at, notification_id, attempts - 1,
            RETRY_STATUSES[0], RETRY_STATUSES[1], SENDING, _stale_before(),
        ),
    ).rowcount
    conn.commit()
    if claimed != 1:
        return _report(
            _row(conn, notification_id), adapter, "skipped",
            "delivery already in progress", preview,
        )
    title, body = _preview(row, preview)
    try:
        proc = subprocess.run(
            _encode_argv(build(title, body)), capture_output=True, text=True,
            timeout=max(0.1, float(timeout)), check=False,
        )
        if proc.returncode != 0:
            ok, error = False, _failure_reason(
                proc.returncode, (proc.stderr or proc.stdout or "").strip(),
                preview,
            )
        elif name == "linux-dbus" and not _busctl_reply_ok(proc.stdout or ""):
            ok, error = False, "adapter returned an invalid reply"
        else:
            ok, error = True, None
    except subprocess.TimeoutExpired:
        # The exception string carries the argv, which is the preview body on
        # ``--preview``; name the timeout instead of storing the brief text.
        ok, error = False, "adapter timed out after {}s".format(timeout)
    except OSError as exc:
        ok, error = False, redact(str(exc))
    except UnicodeDecodeError:
        # The parent could not decode what the adapter wrote (a non-UTF-8
        # locale). That is an output problem and must not be reported as an
        # encoding failure of the notification text.
        ok, error = False, "adapter output could not be decoded"
    except UnicodeError:
        # Defensive: a future adapter could add a non-UTF-8 argument. The row
        # must become a failed attempt, not an uncaught crash after the claim.
        ok, error = False, "notification text could not be encoded"

    status = "delivered" if ok else (
        "dead_letter" if attempts >= MAX_ATTEMPTS else "failed"
    )
    ack_at = utc_now() if ok else None
    conn.execute(
        "UPDATE notifications SET status = ?, attempts = ?, last_error = ?,"
        " ack_at = ?, delivered_at = COALESCE(delivered_at, ?)"
        " WHERE id = ? AND status = ? AND attempts = ?",
        (
            status, attempts, None if ok else error, ack_at, ack_at,
            notification_id, SENDING, attempts,
        ),
    )
    conn.commit()
    obs.audit(
        conn, "notification.delivered" if ok else "notification.failed",
        actor="user", target=notification_id,
        detail={"adapter": name, "attempts": attempts, "status": status},
    )
    obs.incr(conn, "notification.delivered" if ok else "notification.failed")
    if not preview:
        # #105: a preview is a dry run and records nothing else, so it must not
        # appear in the stream either.
        events.emit_safely(
            conn,
            "notification",
            {"notification_id": notification_id, "status": status, "adapter": name},
        )
    return {
        "id": notification_id, "adapter": name, "status": status,
        "attempts": attempts, "delivered": ok, "preview": preview,
        "error": error,
    }


def flush(
    conn,
    *,
    adapter: str = "auto",
    command: Optional[str] = None,
    preview: bool = False,
    limit: int = 20,
) -> Dict[str, Any]:
    """Deliver retryable rows oldest-first and return per-row results."""
    rows = conn.execute(
        "SELECT id FROM notifications WHERE status IN (?, ?) OR"
        " (status = ? AND (claimed_at IS NULL OR claimed_at < ?))"
        " ORDER BY ts LIMIT ?",
        RETRY_STATUSES + (SENDING, _stale_before(), max(1, int(limit))),
    ).fetchall()
    results = [
        deliver(conn, row["id"], adapter=adapter, command=command, preview=preview)
        for row in rows
    ]
    delivered = len([item for item in results if item["delivered"]])
    return {
        "attempted": len(results), "delivered": delivered,
        "failed": len(results) - delivered, "results": results,
    }
