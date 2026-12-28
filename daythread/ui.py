"""Today-first operator shell: brief, palette, keyboard approvals, CSP/CSRF.

Pages are server-rendered, so every path still works with JavaScript off. The
only scripts are inline and carry the per-response CSP nonce; this module has
no inline event handlers (the reviewer checklist grep stays at zero) and
loads no third-party asset. Mutating requests carry a CSRF token bound to the
API token, so a cross-site form cannot approve a run.
"""

# Operator workspace actions share this server-rendered shell (see docs/UI.md).

from __future__ import annotations

import hashlib
import hmac
import html as html_module
import json
import secrets
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from . import (
    breakers,
    brief,
    budgets,
    commitments,
    consent,
    controls,
    evidence,
    i18n,
    inbox,
    ledger,
    memory,
    planner,
    policy_store,
    proactivity,
    runtime,
    scheduler,
    syncops,
    tools,
    ui_charts,
    webhook,
)
from . import connectors as connectors_module
from . import tasks as tasks_module
from .db import get_setting
from .errors import LedgerCorruptError

__all__ = [
    "approval_diff",
    "approvals_page",
    "ask_page",
    "calendar_page",
    "connections_page",
    "csrf_ok",
    "csrf_token",
    "fact_detail_page",
    "facts_page",
    "fuzzy_match",
    "inbox_page",
    "nonce",
    "palette_items",
    "run_detail_page",
    "runs_page",
    "system_page",
    "tasks_page",
    "today_page",
    "today_view",
    "trust_page",
]

XSS_PAYLOADS = (
    "<script>alert(1)</script>",
    '"><script>alert(1)</script>',
    "'><img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
    "javascript:alert(1)",
    "<iframe src=javascript:alert(1)>",
    "<body onload=alert(1)>",
    '<a href="javascript:alert(1)">x</a>',
    "<details open ontoggle=alert(1)>",
    "<!--<script>alert(1)</script>-->",
    "<math><mtext><table><mglyph><style><img src=x onerror=alert(1)>",
    "</script><script>alert(1)</script>",
)

def nonce() -> str:
    """A fresh CSP nonce per response; generation failure must fail the page."""
    return secrets.token_urlsafe(18)


def csrf_token(secret: str, token: str) -> str:
    """Per-server CSRF value bound to the API token (double-submit style)."""
    return hmac.new(secret.encode("utf-8"), token.encode("utf-8"), hashlib.sha256).hexdigest()[:40]


def csrf_ok(secret: str, token: str, supplied: Optional[str]) -> bool:
    if not supplied:
        return False
    return hmac.compare_digest(csrf_token(secret, token), supplied)


def esc(value: Any) -> str:
    return html_module.escape("" if value is None else str(value), quote=True)


def _compact(value: Any, limit: int = 120) -> str:
    text = (
        value
        if isinstance(value, str)
        else json.dumps(value, ensure_ascii=False, sort_keys=True)
    )
    text = text.replace("\r", " ").replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _count(number: int, noun: str) -> str:
    return "{} {}{}".format(number, noun, "" if number == 1 else "s")


def _meter(value: Any, maximum: Any, label: str, css: str = "budget") -> str:
    """Render a usage meter as ``<progress>``.

    A ``style="width:N%"`` attribute would be stripped by the page's
    nonce-based CSP, so the native element carries the value instead.
    """
    try:
        used = float(value or 0)
        limit = float(maximum or 0)
    except (TypeError, ValueError):
        used, limit = 0.0, 0.0
    pct = 0 if limit <= 0 else max(0, min(100, int(round(100 * used / limit))))
    return (
        '<progress class="{css}" max="100" value="{pct}" '
        'aria-label="{label}">{pct}%</progress>'
    ).format(css=esc(css), pct=pct, label=esc(label))


def _csrf_field(csrf: str) -> str:
    return '<input type="hidden" name="csrf" value="{}">'.format(esc(csrf))


def _next_field(next_url: Optional[str]) -> str:
    """Only same-shell paths may be returned to; anything else becomes /ui."""
    target = str(next_url or "")
    if not (target == "/ui" or target.startswith("/ui/")) or target.startswith("//"):
        target = "/ui"
    return '<input type="hidden" name="next" value="{}">'.format(esc(target))


def _confidence(value: Any) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "unknown confidence"
    return "{:.0f}% confidence".format(max(0.0, min(1.0, number)) * 100)


def _fact_subject(fact: Dict[str, Any]) -> str:
    kind = str(fact.get("subject_type") or "entity")
    name = str(fact.get("subject_id") or "unknown")
    return "{} · {}".format(kind, name)


# A small, dependency-free icon set. Paths are drawn on a 24×24 grid with a
# 1.7px stroke and currentColor, so one definition serves the rail, buttons and
# inline links. No sprite request, no third-party asset, no nonce problem.
_ICON_PATHS = {
    "agent": '<path d="M4 4h16v12H9l-5 4zM8 9h8M8 12h5"/>',
    "today": (
        '<circle cx="12" cy="12" r="3.6"/><path d="M12 2.5v2M12 19.5v2'
        'M4.6 4.6l1.4 1.4M18 18l1.4 1.4M2.5 12h2M19.5 12h2'
        'M4.6 19.4L6 18M18 6l1.4-1.4"/>'
    ),
    "inbox": (
        '<path d="M4.5 5.5h15v13h-15z"/><path d="M4.5 13h4l2 3h3l2-3h4"/>'
    ),
    "tasks": (
        '<rect x="4.5" y="4.5" width="15" height="15" rx="3.2"/>'
        '<path d="M8.4 12.2l2.4 2.4 4.8-5"/>'
    ),
    "runs": '<path d="M3.5 12h3.6l2.6-7 3.8 14 2.7-7h4.3"/>',
    "approvals": (
        '<path d="M12 3.2l6.8 2.8v5.6c0 3.9-2.8 6.7-6.8 8.6-4-1.9-6.8-4.7-6.8-8.6V6z"/>'
        '<path d="M9.2 12l2 2 3.8-4"/>'
    ),
    "commitments": (
        '<circle cx="12" cy="12" r="8.2"/><path d="M8.6 12.2l2.3 2.3 4.6-4.8"/>'
    ),
    "conflicts": (
        '<path d="M5 5v4.5A3.5 3.5 0 008.5 13H19"/>'
        '<path d="M5 19v-4.5A3.5 3.5 0 018.5 11H19"/>'
        '<path d="M16 10l3 3-3 3"/>'
    ),
    "memory": (
        '<path d="M12 3.5l1.7 4.3 4.3 1.7-4.3 1.7L12 15.5l-1.7-4.3L6 9.5l4.3-1.7z"/>'
        '<path d="M18.5 15l.8 2 2 .8-2 .8-.8 2-.8-2-2-.8 2-.8z"/>'
    ),
    "proactivity": '<path d="M13.4 2.8L4.8 14h5.3l-1 7.2L18.8 10h-5.4z"/>',
    "connections": (
        '<path d="M9 7V3.5M15 7V3.5"/><path d="M6.8 7h10.4v4.1a5.2 5.2 0 01-10.4 0z"/>'
        '<path d="M12 16.3v4.2"/>'
    ),
    "trust": (
        '<rect x="5" y="10" width="14" height="10.5" rx="3"/>'
        '<path d="M8.5 10V7.3a3.5 3.5 0 017 0V10"/>'
    ),
    "calendar": (
        '<rect x="4" y="5.5" width="16" height="14.5" rx="2.8"/>'
        '<path d="M4 10h16M8.5 3.5v4M15.5 3.5v4"/>'
    ),
    "mail": (
        '<rect x="3.5" y="5.5" width="17" height="13" rx="2.8"/>'
        '<path d="M4 7l8 6 8-6"/>'
    ),
    "check": '<path d="M5 12.5l4.2 4.2L19 7"/>',
    "arrow": '<path d="M5 12h13M13 6l6 6-6 6"/>',
    "sync": (
        '<path d="M20 7v5h-5M4 17v-5h5"/>'
        '<path d="M6.1 8.2A7.2 7.2 0 0118.9 10M17.9 15.8A7.2 7.2 0 015.1 14"/>'
    ),
    "copy": (
        '<rect x="8.5" y="8.5" width="11" height="11" rx="2.5"/>'
        '<path d="M15.5 8.5V6a2 2 0 00-2-2H6a2 2 0 00-2 2v7.5a2 2 0 002 2h2.5"/>'
    ),
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "clock": '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
}


def _icon(name: str, size: int = 16, css: str = "") -> str:
    """One inline SVG from the local set, sized in CSS pixels."""
    path = _ICON_PATHS.get(name)
    if path is None:
        return ""
    return (
        '<svg class="icon {css}" width="{size}" height="{size}" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="1.7" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" '
        'focusable="false">{path}</svg>'
    ).format(css=esc(css), size=int(size), path=path)


# Provider and connector marks are deliberately simple drawings rather than
# fetched logos: the shell is offline-first and its CSP forbids remote images.
_CONNECTOR_MARKS = {
    "google": (
        '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">'
        '<path d="M29.7 16.3c0-.9-.1-1.8-.2-2.7H16.2v5.1h7.6c-.3 1.8-1.3 3.3'
        '-2.8 4.3v3.6h4.5c2.7-2.5 4.2-6.1 4.2-10.3z" fill="#4285f4"/>'
        '<path d="M16.2 30c3.7 0 6.8-1.2 9-3.4l-4.5-3.6c-1.2.8-2.8 1.3-4.5 '
        '1.3-3.5 0-6.5-2.3-7.5-5.5H3.9v3.7C6.1 27.1 10.8 30 16.2 30z" '
        'fill="#34a853"/>'
        '<path d="M8.7 18.8a8.5 8.5 0 010-5.6V9.5H3.9a14 14 0 000 13z" '
        'fill="#fbbc05"/>'
        '<path d="M16.2 7.7c2 0 3.8.7 5.2 2l3.9-3.9C23 3.6 20 2.3 16.2 2.3 '
        '9.8 2.3 6.1 5.5 3.9 9.5l4.8 3.7c1-3.2 4-5.5 7.5-5.5z" fill="#ea4335"/>'
        "</svg>"
    ),
    "gmail": (
        '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">'
        '<rect x="3" y="6" width="26" height="20" rx="4.5" fill="#fff" '
        'stroke="#dadce0" stroke-width="1.2"/>'
        '<path d="M4.5 8.5L16 17l11.5-8.5" fill="none" stroke="#ea4335" '
        'stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>'
        '<path d="M4.5 24V9.5l5.2 4" fill="none" stroke="#4285f4" stroke-width="2.2"/>'
        '<path d="M27.5 24V9.5l-5.2 4" fill="none" stroke="#34a853" stroke-width="2.2"/></svg>'
    ),
    "microsoft": (
        '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">'
        '<rect x="4" y="4" width="10.5" height="10.5" fill="#f25022"/>'
        '<rect x="17.5" y="4" width="10.5" height="10.5" fill="#7fba00"/>'
        '<rect x="4" y="17.5" width="10.5" height="10.5" fill="#00a4ef"/>'
        '<rect x="17.5" y="17.5" width="10.5" height="10.5" fill="#ffb900"/></svg>'
    ),
    "feishu": (
        '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">'
        '<rect x="3" y="3" width="26" height="26" rx="7" fill="#3370ff"/>'
        '<path d="M8.8 21.8c5.9-1.3 9.5-4 13-11-3.6 1.5-6.3 2.4-8.6 3.3'
        '-2.3.9-3.5 2.4-3.2 4 .3 1.6 1.7 2.4 3.6 2.3-1.2 1-3.2 1.5-4.8 1.4z" '
        'fill="#fff"/></svg>'
    ),
    "lark": (
        '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">'
        '<rect x="3" y="3" width="26" height="26" rx="7" fill="#0fbfc4"/>'
        '<path d="M8.4 21.8c5.2-.8 8.9-3.3 12.4-10.2-2.9 1.4-5.4 2.2-7.6 2.9'
        '-2.3.8-3.4 2.2-3.1 3.8.3 1.5 1.7 2.3 3.5 2.2-1.5 1-3.2 1.4-5.2 1.3z" '
        'fill="#fff"/></svg>'
    ),
    "mock": (
        '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">'
        '<rect x="3" y="3" width="26" height="26" rx="7" fill="#3a3d47"/>'
        '<path d="M12 8h8M13 8v5.2L9.8 19a3.4 3.4 0 002.9 5h6.6a3.4 3.4 0 '
        '002.9-5l-3.2-5.8V8" fill="none" stroke="#c7cbd4" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"/></svg>'
    ),
    "github": (
        '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">'
        '<rect x="3" y="3" width="26" height="26" rx="7" fill="#24292f"/>'
        '<g transform="translate(3.2 3.2) scale(1.6)" fill="#f0f3f6">'
        '<path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17'
        '.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94'
        '-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87'
        ' 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59'
        '.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27'
        's1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82'
        ' 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01'
        ' 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0016 8c0-4.42-3.58-8-8-8z"/>'
        '</g></svg>'
    ),
    "local": (
        '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">'
        '<rect x="3" y="3" width="26" height="26" rx="7" fill="#3a3d47"/>'
        '<rect x="9" y="9" width="14" height="11" rx="2" fill="none" '
        'stroke="#c7cbd4" stroke-width="1.8"/>'
        '<path d="M12 24h8M16 20v4" stroke="#c7cbd4" stroke-width="1.8" '
        'stroke-linecap="round"/></svg>'
    ),
    "weather": (
        '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">'
        '<rect x="3" y="3" width="26" height="26" rx="7" fill="#3a3d47"/>'
        '<circle cx="21" cy="11" r="4" fill="#f2b84b"/>'
        '<path d="M9.5 22.5h12a4 4 0 000-8 5.2 5.2 0 00-9.8 1.4 '
        '3.4 3.4 0 00-2.2 6.6z" fill="#c7cbd4"/></svg>'
    ),
    "files": (
        '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">'
        '<rect x="3" y="3" width="26" height="26" rx="7" fill="#3a3d47"/>'
        '<path d="M8 12h5l2 2h9v9a1.5 1.5 0 01-1.5 1.5h-13A1.5 1.5 0 018 23z" '
        'fill="none" stroke="#7fb8ef" stroke-width="1.8" stroke-linejoin="round"/>'
        '</svg>'
    ),
    "ics": (
        '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">'
        '<rect x="3" y="3" width="26" height="26" rx="7" fill="#3a3d47"/>'
        '<rect x="8" y="9" width="16" height="15" rx="2.5" fill="none" '
        'stroke="#f08080" stroke-width="1.8"/>'
        '<path d="M8 13.5h16M12 7.5v3.5M20 7.5v3.5" stroke="#f08080" '
        'stroke-width="1.8" stroke-linecap="round"/>'
        '<rect x="12" y="16.5" width="3" height="3" fill="#f08080"/></svg>'
    ),
    "maildir": (
        '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">'
        '<rect x="3" y="3" width="26" height="26" rx="7" fill="#3a3d47"/>'
        '<rect x="7" y="10" width="18" height="13" rx="2.5" fill="none" '
        'stroke="#7fd6a4" stroke-width="1.8"/>'
        '<path d="M8 11.5l8 6 8-6" fill="none" stroke="#7fd6a4" '
        'stroke-width="1.8" stroke-linejoin="round"/></svg>'
    ),
    "git": (
        '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">'
        '<rect x="3" y="3" width="26" height="26" rx="7" fill="#3a3d47"/>'
        '<circle cx="11" cy="9" r="2.2" fill="#c792ea"/>'
        '<circle cx="11" cy="23" r="2.2" fill="#c792ea"/>'
        '<circle cx="21" cy="12" r="2.2" fill="#c792ea"/>'
        '<path d="M11 11.2v9.6M11 15h4a4 4 0 004-4v1.8" fill="none" '
        'stroke="#c792ea" stroke-width="1.8" stroke-linecap="round"/></svg>'
    ),
    "rss": (
        '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">'
        '<rect x="3" y="3" width="26" height="26" rx="7" fill="#3a3d47"/>'
        '<circle cx="10" cy="22" r="2.2" fill="#f78c6c"/>'
        '<path d="M10 17.5a4.5 4.5 0 014.5 4.5M10 13a9 9 0 019 9" fill="none" '
        'stroke="#f78c6c" stroke-width="1.8" stroke-linecap="round"/></svg>'
    ),
}

_CONNECTOR_PROVIDER = {
    "google.calendar": "google",
    "google.gmail": "gmail",
    "microsoft.calendar": "microsoft",
    "microsoft.mail": "microsoft",
    "feishu.calendar": "feishu",
    "feishu.tasks": "feishu",
    "lark.calendar": "lark",
    "lark.tasks": "lark",
    "github.notifications": "github",
    "mock.gcal": "mock",
    "mock.gmail": "mock",
    "local.weather": "weather",
    "local.files": "files",
    "local.ics": "ics",
    "local.maildir": "maildir",
    "local.git": "git",
    "local.rss": "rss",
}

_PROVIDER_LABEL = {
    "google": "Google",
    "gmail": "Google",
    "microsoft": "Microsoft 365",
    "feishu": "Feishu",
    "lark": "Lark",
    "mock": "Demo",
    "github": "GitHub",
    "local": "Local",
    "weather": "Weather",
    "files": "Files",
    "ics": "Calendar file",
    "maildir": "Maildir",
    "git": "Git",
    "rss": "RSS / Atom",
}


def _connector_mark(connector_id: str, compact: bool = False) -> str:
    provider = _CONNECTOR_PROVIDER.get(str(connector_id), "local")
    mark = _CONNECTOR_MARKS.get(provider, _CONNECTOR_MARKS["local"])
    return (
        '<span class="provider-mark provider-{provider}{compact}" '
        'aria-hidden="true">{mark}</span>'
    ).format(
        provider=esc(provider),
        compact=" is-compact" if compact else "",
        mark=mark,
    )



def _raw_moment(value: Any) -> Optional[datetime]:
    """Parse a stored timestamp without moving it to the local zone."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _parse_moment(value: Any) -> Optional[datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone()


def _brief_time(value: Any) -> str:
    text = str(value or "")
    parsed = _parse_moment(text)
    if parsed is None:
        return text
    if len(text) == 10:
        return parsed.strftime("%b %d")
    return parsed.strftime("%H:%M")


def _health_time(value: Any) -> str:
    """Health timestamps keep the date; a run or expiry is not always today."""
    parsed = _parse_moment(str(value or ""))
    if parsed is None:
        return str(value or "") or "—"
    today = parsed.date() == datetime.now(timezone.utc).date()
    return parsed.strftime("%H:%M" if today else "%b %d %H:%M")


def _clock_label(moment: Optional[datetime] = None) -> str:
    return (moment or datetime.now().astimezone()).strftime("%H:%M")


def _day_label(moment: Optional[datetime] = None, locale: str = "en") -> str:
    return i18n.format_weekday_date((moment or datetime.now().astimezone()).date(), locale)


def _greeting(moment: Optional[datetime] = None, locale: str = "en") -> str:
    hour = (moment or datetime.now().astimezone()).hour
    if hour < 12:
        return i18n.translate("today.greeting.morning", locale)
    if hour < 18:
        return i18n.translate("today.greeting.afternoon", locale)
    return i18n.translate("today.greeting.evening", locale)


def _minutes_until(moment: datetime) -> str:
    minutes = int((moment - datetime.now().astimezone()).total_seconds() // 60)
    if minutes <= 0:
        return "now"
    if minutes < 60:
        return "in {} min".format(minutes)
    hours, rest = divmod(minutes, 60)
    return "in {} h{}".format(hours, " {} min".format(rest) if rest else "")


def _duration(start: Any, end: Any) -> str:
    first, last = _parse_moment(start), _parse_moment(end)
    if first is None or last is None:
        return ""
    minutes = int((last - first).total_seconds() // 60)
    if minutes <= 0:
        return ""
    if minutes < 60:
        return "{} min".format(minutes)
    hours, rest = divmod(minutes, 60)
    return "{} h{}".format(hours, " {} min".format(rest) if rest else "")


def _next_event(events: Iterable[Dict[str, Any]]) -> Optional[Dict[str, str]]:
    now = datetime.now().astimezone()
    best = None
    for event in events:
        if _all_day_event(event):
            # An all-day row has no clock time; "next event" is a countdown.
            continue
        start = _parse_moment(event.get("start"))
        if start is None:
            continue
        end = _parse_moment(event.get("end")) or start
        if end < now:
            continue
        if best is None or start < best[0]:
            best = (start, end, event)
    if best is None:
        return None
    start, _end, event = best
    connector = str(event.get("connector") or "").strip()
    meta = [connector or "Calendar"]
    length = _duration(event.get("start"), event.get("end"))
    if length:
        meta.append(length)
    return {
        "title": str(event.get("title") or "Untitled event"),
        "when": _clock_label(start),
        "countdown": _minutes_until(start),
        "meta": " · ".join(meta),
    }


def _all_day_event(event: Dict[str, Any]) -> bool:
    """Whether a calendar row is an all-day occurrence (#576 review).

    The sync stores all-day in two shapes: Google's ``date`` verbatim as
    ``YYYY-MM-DD``, and an ICS occurrence as midnight UTC with a whole-day
    span.  Both mean a calendar day, not an instant, so neither may be shifted
    through the local offset.
    """
    start = str(event.get("start") or "").strip()
    if len(start) == 10:
        return True
    moment = _raw_moment(start)
    if moment is None or moment.utcoffset() != timedelta(0):
        return False
    if (moment.hour, moment.minute, moment.second, moment.microsecond) != (0, 0, 0, 0):
        return False
    last = _raw_moment(event.get("end"))
    if last is None:
        return False
    span = (last - moment).total_seconds()
    return span > 0 and span % 86400 == 0


def _event_day(event: Dict[str, Any]) -> Optional[date]:
    """The local calendar day an event belongs to.

    A date-only or midnight-UTC all-day row keeps its written date; every
    other row is an instant and belongs to its local date.  Reading
    ``date(start, 'localtime')`` for all rows moved every all-day event for an
    operator west of Greenwich, and slicing the text moved every evening
    instant east of it.
    """
    start = str(event.get("start") or "").strip()
    if len(start) == 10:
        try:
            return date.fromisoformat(start)
        except ValueError:
            return None
    moment = _raw_moment(start)
    if moment is None:
        return None
    if _all_day_event(event):
        return moment.astimezone(timezone.utc).date()
    return moment.astimezone().date()


def _agenda(events: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = []
    for event in events:
        start = _parse_moment(event.get("start"))
        connector = str(event.get("connector") or "").strip()
        meta = [connector or "Calendar"]
        length = _duration(event.get("start"), event.get("end"))
        if length:
            meta.append(length)
        all_day = _all_day_event(event)
        when = "All day" if all_day else (_clock_label(start) if start else "—")
        rows.append(
            {
                "event_id": event.get("id"),
                "sort": start.timestamp() if start else float("inf"),
                "when": when,
                "title": str(event.get("title") or "Untitled event"),
                "meta": " · ".join(meta),
                "all_day": all_day,
            }
        )
    return sorted(rows, key=lambda row: row["sort"])


def _task_when(due: Any, today: Optional[date] = None) -> str:
    text = str(due or "").strip()
    if not text:
        return "Anytime"
    day = tasks_module.due_date(text)
    if day is None:
        return text[:16]
    moment = today or datetime.now().astimezone().date()
    if day < moment:
        return "Overdue"
    if day == moment:
        return "Today"
    return day.strftime("%b %d")


def _ago(value: Any) -> str:
    moment = _parse_moment(value)
    if moment is None:
        return str(value or "")
    seconds = int((datetime.now().astimezone() - moment).total_seconds())
    if seconds < 0:
        return _minutes_until(moment)
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return "{}m ago".format(seconds // 60)
    if seconds < 86400:
        return "{}h ago".format(seconds // 3600)
    return "{}d ago".format(seconds // 86400)


def _sentence(parts: Iterable[str]) -> str:
    items = list(parts)
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return "{} and {}".format(items[0], items[1])
    return "{}, and {}".format(", ".join(items[:-1]), items[-1])


def _risk_class(risk: Any) -> str:
    return "warn" if str(risk or "") in ("external", "destructive") else "tag"


def _score(query: str, text: str) -> Optional[int]:
    q, t = query.lower().strip(), text.lower()
    if not q:
        return 0
    found = t.find(q)
    if found >= 0:
        return 1000 - found
    position, gaps, last = 0, 0, -1
    for char in q:
        index = t.find(char, position)
        if index < 0:
            return None
        if last >= 0:
            gaps += index - last - 1
        last, position = index, index + 1
    return 500 - gaps


def fuzzy_match(
    query: str, items: Sequence[Dict[str, Any]], limit: int = 8
) -> List[Dict[str, Any]]:
    """Rank palette items by substring, then subsequence, match."""
    scored = []
    for item in items:
        score = _score(query, "{} {}".format(item.get("kind", ""), item.get("label", "")))
        if score is not None:
            scored.append((-score, item))
    scored.sort(key=lambda pair: pair[0])
    return [item for _, item in scored[:limit]]


def palette_items(
    runs: Iterable[Dict[str, Any]] = (),
    facts: Iterable[Dict[str, Any]] = (),
    connectors: Iterable[Dict[str, Any]] = (),
    tasks: Iterable[Dict[str, Any]] = (),
) -> List[Dict[str, str]]:
    items: List[Dict[str, str]] = []
    for task in tasks:
        items.append({
            "kind": "task",
            "label": task["title"],
            "href": "/ui/tasks#task-{}".format(task["id"]),
        })
    for run in runs:
        items.append(
            {
                "kind": "run",
                "label": "{} · {}".format(run.get("tool", "run"), run.get("state", "")),
                "href": "/ui/runs/{}".format(run["id"]),
            }
        )
    for fact in facts:
        items.append(
            {
                "kind": "fact",
                "label": "{} {} {}".format(
                    fact.get("subject_id", ""),
                    fact.get("predicate", ""),
                    _compact(fact.get("object", "")),
                ),
                "href": "/ui/facts/{}".format(fact["id"]),
            }
        )
    for connector in connectors:
        items.append(
            {
                "kind": "connector",
                "label": "{} · {}".format(
                    connector.get("name") or connector.get("id") or "connector",
                    connector.get("status", ""),
                ),
                "href": "/ui/connections#connector-{}".format(connector["id"]),
            }
        )
    return items


def approval_diff(run: Dict[str, Any]) -> List[str]:
    """The effects approval applies, one ``+`` line per planned step."""
    plan = run.get("plan") or {}
    steps = plan.get("steps") or []
    # A step is irreversible when it says so or when its tool is (message.send,
    # mcp.call, shell.run): the registry flag is not copied into the stored
    # plan, so the diff has to resolve it the same way the preview does
    # (#380/B3).
    irreversible = set(planner.irreversible_steps(steps))
    on_failure = plan.get("on_failure")
    lines = []
    for step in steps:
        args = runtime.redact_for_display(step.get("args") or {})
        detail = ", ".join("{}={}".format(k, _compact(v)) for k, v in sorted(args.items()))
        lines.append("+ {} {}".format(step.get("tool", "tool"), detail).rstrip())
        recipe = step.get("compensate")
        if recipe:
            # The reverse action belongs on this screen: a recipe can target a
            # path or row the step never wrote (#380).  `on_failure=` says
            # whether it fires by itself, which is what the approver is
            # actually consenting to (#380/B6).
            summary = planner.recipe_summary(runtime.redact_for_display(recipe))
            if on_failure:
                summary += "  on_failure={}".format(on_failure)
            lines.append("  " + summary)
        if step.get("irreversible") or step.get("id") in irreversible:
            lines.append("  irreversible: no compensation can undo this step")
    if not lines:
        lines.append("+ {}".format(run.get("tool", "tool")))
    return lines


def health_line(conn) -> str:
    total = conn.execute("SELECT COUNT(*) AS n FROM runs").fetchone()["n"]
    if not total:
        return "unknown"
    failed = conn.execute(
        "SELECT COUNT(*) AS n FROM runs WHERE state IN ('failed', 'denied')"
    ).fetchone()["n"]
    pending = conn.execute(
        "SELECT COUNT(*) AS n FROM runs WHERE state = 'pending_approval'"
    ).fetchone()["n"]
    if failed:
        return "attention · {} failed · {} pending".format(failed, pending)
    return "ok · {} runs · {} pending".format(total, pending)


def _brief_items(data: Dict[str, Any]) -> List[Dict[str, str]]:
    items = []
    for event in (data.get("calendar") or [])[:3]:
        items.append(
            {
                "kind": "event",
                "when": _brief_time(event.get("start", "")),
                "title": str(event.get("title", "")),
            }
        )
    for task in (data.get("tasks") or [])[:3]:
        items.append(
            {"kind": "task", "when": "", "title": str(task.get("title", ""))}
        )
    for fact in (data.get("commitments") or [])[:2]:
        items.append(
            {
                "kind": "commitment",
                "when": "",
                "title": _compact(fact.get("object", ""), 80),
            }
        )
    return items


def _next_actions(
    items: Sequence[Dict[str, Any]], data: Dict[str, Any], has_tasks: bool, limit: int = 3
) -> List[Dict[str, str]]:
    """The shortest honest route to a clear desk, not a generic suggestion.

    The queue already knows which approval, commitment or overdue task is
    first; use that. Signals are only a fallback, because a page whose first
    suggestion is "inspect the ledger" teaches the operator to ignore it.
    """
    actions: List[Dict[str, str]] = []
    seen = set()
    for item in items:
        label = str(item.get("title") or "Untitled")
        if label in seen:
            continue
        seen.add(label)
        actions.append(
            {
                "label": label,
                "href": str(item.get("href") or "/ui/inbox"),
                "kind": str(item.get("kind") or "task"),
            }
        )
        if len(actions) >= limit:
            break
    if not actions:
        for item in data.get("candidates") or []:
            label = str(item.get("title") or item.get("kind") or "candidate")
            if label in seen:
                continue
            seen.add(label)
            actions.append({"label": label, "href": "/ui/proactivity", "kind": "signal"})
            if len(actions) >= limit:
                break
    if not actions:
        actions.append({
            "label": "Review open tasks" if has_tasks else "Add a task",
            "href": "/ui/tasks" if has_tasks else "/ui/tasks#new-task",
            "kind": "tasks",
        })
    return actions[:limit]


def _events_for_day(conn, day: date) -> List[Dict[str, Any]]:
    stamp = day.isoformat()
    rows = conn.execute(
        "SELECT * FROM calendar_events WHERE substr(start, 1, 10) = ?"
        " OR date(start, 'localtime') = ? ORDER BY start, id",
        (stamp, stamp),
    )
    return [event for event in map(dict, rows) if _event_day(event) == day]


def today_view(conn) -> Dict[str, Any]:
    data = brief.morning_brief(conn)
    record = brief.compose(conn, "morning", data=data)
    report = proactivity.weekly_report(
        conn, week="current", home=None, deliver=False, persist=False
    )
    # The brief uses UTC days. The agenda's day is the local one, and the
    # all-day shapes stay on the date they were written (#576 review).
    today = datetime.now().astimezone().date()
    events = _events_for_day(conn, today)
    tasks = tasks_module.list_tasks(conn, limit=6)
    recent_runs = runtime.list_runs(conn, limit=6)
    recent_facts = memory.recent_facts(conn, limit=6)
    connector_items = connectors_module.list_connectors(conn)
    conflicts = memory.list_conflict_clusters(conn, include_resolved=False)
    open_commitments = [
        item
        for item in commitments.list_commitments(conn)
        if item.get("status") in ("proposed", "active", "needs_review", "snoozed")
    ]
    inbox_items = inbox.collect(conn)
    task_counts = tasks_module.summary(conn)
    return {
        "date": data["date"],
        "brief": record,
        "sections": record["sections"],
        "report": report,
        "commitments": commitments.list_commitments(conn),
        "open_commitments": open_commitments,
        "inbox": inbox_items,
        "inbox_counts": {
            kind: sum(1 for item in inbox_items if item["kind"] == kind)
            for kind in ("approval", "human_task", "conflict", "commitment", "task")
        },
        "task_counts": task_counts,
        "headline": "{} · {} due · {}".format(
            _count(len(events), "event"),
            _count(len(tasks), "task"),
            _count(len(open_commitments), "commitment"),
        ),
        "agenda": _agenda(events),
        "next_event": _next_event(events),
        "tasks": tasks,
        "recent_runs": recent_runs,
        "recent_facts": recent_facts,
        "connectors": connector_items,
        "connector_names": [
            item.get("name") or item.get("id") or "connector"
            for item in connector_items
        ],
        "conflicts": conflicts,
        "items": _brief_items(data),
        "actions": _next_actions(inbox_items, data, bool(task_counts["open"])),
        "approvals": data.get("pending_approvals") or [],
        "health": health_line(conn),
        "consents": consent.list_consents(conn, include_inactive=False),
        "palette": palette_items(
            runs=runtime.list_runs(conn, limit=20),
            facts=memory.recent_facts(conn, limit=20),
            connectors=connector_items,
            tasks=tasks_module.list_tasks(conn, limit=500),
        ),
    }


_CSS = """
:root{--bg:#f6f7f3;--bg-deep:#ece3d4;--panel:#fffffc;--panel-2:#eff4ef;--panel-3:#e8eee9;--line:#8f7d63;--border:rgba(61,43,26,.14);--border-strong:rgba(61,43,26,.26);--text:#182f30;--muted:#506461;--faint:#596966;--accent:#17635c;--accent-strong:#104a45;--accent-soft:rgba(23,99,92,.1);--ok:#3f7a57;--warn:#8a5a12;--bad:#ad3a3a;--radius:18px;--radius-sm:12px;--shadow:inset 0 1px 0 rgba(255,255,255,.7),0 22px 50px -38px rgba(74,48,22,.5);--serif:"Iowan Old Style","Palatino Linotype",Palatino,"Book Antiqua",Georgia,serif;--mono:"SF Mono",ui-monospace,Menlo,Consolas,"Liberation Mono",monospace;--rail-bg:#eaf0eb;--rail-sheen:rgba(255,255,255,.36);--scroll-thumb:#c4b6a1;--surface-bright:#fffdf8;--surface-hover:#fffdf8;--hover:rgba(61,43,26,.05);--hover-soft:rgba(61,43,26,.03);--hover-strong:rgba(61,43,26,.38);--nav-active:var(--panel);--nav-line:rgba(61,43,26,.06);--nav-shadow:0 1px 2px rgba(61,43,26,.10);--input-bg:#fffdf8;--check-line:#829792;--agenda-dot:#c9bba6;--track:#e7dccb;--code-text:#4a3826;--code-bg:rgba(61,43,26,.055);--diff-bg:#f6efe2;--diff-text:#3a2b1c;--muted-bg:rgba(255,250,242,.5);--brand-bg:#182f30;--brand-fg:#f6f7f3;--brand-shadow:0 8px 18px -12px rgba(34,26,17,.8);--glow-warm:rgba(23,99,92,.09);--glow-cool:rgba(63,122,87,.07);--selection:rgba(23,99,92,.18);--focus-1:#fffdf8;--focus-2:#eff4ef;--focus-hover:#e6f0ec;--focus-shadow:0 18px 40px -32px rgba(74,48,22,.55);--focus-shadow-hover:0 22px 44px -30px rgba(74,48,22,.6);--row-shadow:0 10px 24px -24px rgba(74,48,22,.5);--dialog-shadow:0 40px 100px -40px rgba(61,43,26,.5);--on-accent:#fffffc;--accent-glow:rgba(23,99,92,.9);--accent-ring:rgba(23,99,92,.14);--accent-border:rgba(23,99,92,.4);--danger-border:rgba(173,58,58,.34);--ok-soft:rgba(63,122,87,.10);--ok-line:rgba(63,122,87,.28);--ok-ring:rgba(63,122,87,.14);--warn-soft:rgba(138,90,18,.11);--warn-line:rgba(138,90,18,.28);--bad-soft:rgba(173,58,58,.10);--bad-line:rgba(173,58,58,.28)}
*{box-sizing:border-box}
html{color-scheme:dark;scrollbar-color:#3a3d47 transparent;scrollbar-width:thin}
body{margin:0;font:14px/1.6 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;background:radial-gradient(1100px 520px at 58% -12%,rgba(124,136,255,.07),transparent 62%),var(--bg);color:var(--text);-webkit-font-smoothing:antialiased;font-variant-numeric:tabular-nums;display:grid;grid-template-columns:248px minmax(0,1fr);min-height:100vh}
::selection{background:rgba(163,173,255,.22);color:var(--text)}
a{color:var(--accent);text-underline-offset:2px}
a:hover{color:var(--accent-strong)}
.skip{position:absolute;left:-9999px}
.skip:focus{left:8px;top:8px;background:var(--panel);padding:8px}
.icon{display:inline-block;flex:none;vertical-align:-3px}
.panel-head h2 .icon,.panel h2 .icon{color:var(--faint);margin-right:7px;vertical-align:-2px}
header.top nav a{gap:9px}
header.top nav a .nav-icon{color:var(--faint);opacity:.9;transition:color .15s,opacity .15s}
header.top nav a:hover .nav-icon,header.top nav a[aria-current=page] .nav-icon{color:var(--accent);opacity:1}
header.top{position:sticky;top:0;height:100vh;display:flex;flex-direction:column;gap:24px;padding:20px 14px 18px;background:linear-gradient(180deg,rgba(255,255,255,.015),transparent 180px),var(--panel-3);border-right:1px solid var(--border)}
.brand{display:flex;align-items:center;gap:11px;padding:0 8px;font-size:15px;font-weight:600;letter-spacing:-.015em;color:var(--text);text-decoration:none}
.brand-mark{display:grid;place-items:center;width:30px;height:30px;border-radius:9px;background:linear-gradient(160deg,rgba(163,173,255,.22),rgba(163,173,255,.06));border:1px solid rgba(163,173,255,.28);color:var(--accent);box-shadow:0 1px 0 rgba(255,255,255,.06) inset}
.brand-mark svg{display:block}
.brand:hover{color:var(--text)}
header.top nav{display:flex;flex-direction:column;gap:1px;overflow-y:auto}
header.top nav a{position:relative;display:flex;align-items:center;min-height:34px;padding:7px 10px;border-radius:8px;color:var(--muted);text-decoration:none;font-size:13px;font-weight:500;letter-spacing:.005em;transition:background .15s,color .15s}
header.top nav a:hover{background:rgba(255,255,255,.035);color:var(--text)}
header.top nav a[aria-current=page]{background:linear-gradient(90deg,rgba(163,173,255,.16),rgba(163,173,255,.05));color:var(--text);box-shadow:inset 2px 0 0 var(--accent)}
.rail-foot{margin-top:auto;display:flex;align-items:center;gap:8px;padding:10px 8px 2px;font-size:11px;letter-spacing:.01em;color:var(--faint);border-top:1px solid var(--border)}
.rail-foot .pulse{width:6px;height:6px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 3px rgba(95,224,160,.12)}
main{min-width:0;max-width:1160px;width:100%;margin:0 auto;padding:40px 44px 88px}
h1{font-size:30px;line-height:1.15;letter-spacing:-.035em;font-weight:600;margin:0 0 6px}
h1+p.muted{max-width:70ch;margin:0 0 30px}
h2{font-size:11px;line-height:1.2;text-transform:uppercase;letter-spacing:.13em;color:var(--faint);font-weight:600;margin:32px 0 11px}
h3{font-size:15px;line-height:1.4;letter-spacing:-.012em;font-weight:600;margin:2px 0 8px}
.page-head{display:flex;align-items:flex-end;justify-content:space-between;gap:20px;margin:0 0 26px}
.page-head h1{margin:0 0 5px}
.page-head p{margin:0}
.eyebrow{margin:0 0 9px;font-size:10px;text-transform:uppercase;letter-spacing:.15em;color:var(--faint);font-weight:600}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:0 0 26px}
.stat{position:relative;display:flex;flex-direction:column;gap:7px;padding:15px 16px 14px;background:linear-gradient(180deg,var(--panel-2),var(--panel));border:1px solid var(--border);border-radius:var(--radius);color:var(--text);text-decoration:none;box-shadow:var(--shadow);transition:border-color .15s,transform .15s,background .15s}
.stat:hover{border-color:var(--border-strong);background:var(--panel-2);transform:translateY(-1px);color:var(--text)}
.stat-label{font-size:10px;text-transform:uppercase;letter-spacing:.1em;color:var(--faint);font-weight:600}
.stat-value{font-size:26px;line-height:1;font-weight:600;letter-spacing:-.03em}
.cols{display:grid;grid-template-columns:minmax(0,1.18fr) minmax(0,1fr);gap:20px;align-items:start}
.col{display:flex;flex-direction:column;gap:20px;min-width:0}
.panel{background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);padding:18px 20px;box-shadow:var(--shadow)}
.panel h2{margin:0 0 14px}
.panel .card{background:transparent;border:0;border-top:1px solid var(--border);border-radius:0;padding:11px 0 0;margin:0}
.panel .card:first-child{border-top:0;padding-top:0}
.panel ul.plain{gap:0}
.panel li.card{border-top:1px solid var(--border);padding:11px 0}
.panel li.card:first-child{border-top:0;padding-top:0}
.headline{font-size:16px;line-height:1.5;font-weight:500;margin:0 0 10px}
.card{background:var(--panel-3);border:1px solid var(--border);border-radius:10px;padding:13px 15px;margin:0 0 10px}
.card.warning{border-color:var(--danger-border);background:var(--bad-soft)}
.card[role=note]{border-left:2px solid var(--accent);background:var(--accent-soft);color:var(--muted);font-size:11.5px;line-height:1.6;padding:9px 12px}
.card[role=note] code{color:var(--text)}
.token-note{margin:0 0 20px;border:1px solid var(--border);border-left:2px solid rgba(163,173,255,.45);border-radius:8px;background:rgba(163,173,255,.018);color:var(--faint);font-size:11px;line-height:1.55}
.token-note summary{padding:7px 12px;color:var(--faint);font-size:11px;list-style-position:inside}
.token-note summary:hover{color:var(--muted)}
.token-note p{margin:0;padding:0 12px 9px;color:var(--faint)}
.token-note code{color:var(--muted)}
.entry{display:flex;align-items:center;gap:10px}
.entry>span:last-child,.entry>a{min-width:0}
.action-card{display:flex;align-items:center;justify-content:space-between;gap:12px;min-height:32px;padding:6px 0;color:var(--text);text-decoration:none}
.action-card:hover{color:var(--accent)}
.action-card .action-go{color:var(--faint);transition:transform .15s,color .15s}
.action-card:hover .action-go{color:var(--accent);transform:translateX(2px)}
.health{font-family:inherit;color:var(--ok);font-weight:600;white-space:nowrap}
.health::before{content:"";display:inline-block;width:6px;height:6px;margin-right:6px;border-radius:50%;background:currentColor;vertical-align:1px}
.health-summary{display:flex;align-items:baseline;flex-wrap:wrap;gap:10px}
.health-summary .health-label{font-size:17px;font-weight:600;letter-spacing:-.015em}
.health-reasons{margin:10px 0 0;padding-left:18px;color:var(--muted);font-size:12.5px;line-height:1.6}
.health-row .panel-head h2{font-size:12.5px;text-transform:none;letter-spacing:0;color:var(--text);margin:0;overflow-wrap:anywhere}
.health-row p.muted{margin:6px 0 0;font-size:11.5px;line-height:1.55;overflow-wrap:anywhere}
.health-empty{color:var(--faint);border:1px dashed var(--border);border-radius:10px;padding:14px;font-size:12px;text-align:center}
.badge{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--border);border-radius:999px;padding:2px 9px;font-size:11px;font-weight:600;line-height:1.55;letter-spacing:.02em;color:var(--muted);background:var(--panel-3);vertical-align:middle;white-space:nowrap}
.badge::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor;opacity:.9}
.badge.tag{color:var(--muted);background:var(--panel-2);border-color:var(--border)}
.badge.tag::before{display:none}
.badge.ok{color:var(--ok);border-color:rgba(95,224,160,.35);background:rgba(95,224,160,.08)}
.badge.warn{color:var(--warn);border-color:rgba(242,192,99,.35);background:rgba(242,192,99,.08)}
.badge.bad{color:var(--bad);border-color:rgba(255,147,166,.35);background:rgba(255,147,166,.08)}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 16px}
.panel .chips{margin:0;gap:7px}
.chips b{font-weight:600;color:var(--text)}
.nav-label{display:block;padding:16px 10px 7px;font-size:9.5px;text-transform:uppercase;letter-spacing:.16em;color:var(--faint);font-weight:600}
header.top nav .nav-label:first-child{padding-top:0}
.brief .brief-item{display:grid;grid-template-columns:82px minmax(0,1fr);gap:4px 12px;align-items:center;padding:9px 0;border-top:1px solid var(--border)}
.brief .brief-item:first-child{border-top:0;padding-top:0}
.brief time{grid-column:1;color:var(--faint);font-size:11.5px;font-variant-numeric:tabular-nums}
.brief .badge{grid-column:1;justify-self:start}
.brief .brief-title{grid-column:2;grid-row:1/span 2;min-width:0;overflow:hidden;text-overflow:ellipsis}
.run-window{margin:-8px 0 0;font-size:12px;color:var(--faint)}
.list-head{display:grid;grid-template-columns:164px minmax(0,1fr) 96px 20px;gap:12px;align-items:center;padding:0 16px 8px;font-size:10px;text-transform:uppercase;letter-spacing:.11em;color:var(--faint);font-weight:600}
.run-row{display:grid;grid-template-columns:164px minmax(0,1fr) 96px 20px;gap:12px;align-items:center;padding:12px 16px}
.run-row>p{margin:0}
.run-row>.badge{justify-self:start}
.run-main{min-width:0;display:flex;flex-direction:column;gap:3px}
.run-title{color:var(--text);font-weight:600;text-decoration:none;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.run-title:hover{color:var(--accent)}
.run-sub{display:flex;flex-wrap:wrap;gap:7px;align-items:center;color:var(--faint);font-size:12px}
.run-sub .sep{opacity:.45}
.run-risk{justify-self:end;font-size:10px;text-transform:uppercase;letter-spacing:.06em}
.run-go{color:var(--faint);text-align:right;transition:transform .15s,color .15s}
.run-row:hover .run-go{color:var(--accent);transform:translateX(2px)}
form.filters{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin:16px 0 20px}
form.filters label{max-width:100%;font-size:12px;color:var(--muted)}
summary{cursor:pointer;padding:6px 0;color:var(--muted);font-size:12px}
summary:hover{color:var(--text)}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;color:#cfd4dd}
.muted{color:var(--muted)}
.faint{color:var(--faint)}
ul.plain{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:8px}
ul.notes{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:10px}
ul.notes li{position:relative;padding-left:16px;font-size:12.5px;line-height:1.6;color:var(--muted)}
ul.notes li:before{content:"";position:absolute;left:2px;top:.62em;width:5px;height:5px;border-radius:50%;background:var(--accent);opacity:.5}
li.row{background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);padding:16px 18px;margin:0;transition:border-color .15s,background .15s}
li.row:hover{border-color:var(--border-strong);background:var(--panel-2)}
li.row.sel{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent-soft),var(--row-shadow)}
li.row>p{margin:0 0 6px}
li.row>p:last-child{margin-bottom:0}
li.row>h3{margin-top:2px}
li.row>form{display:flex;gap:8px;margin-top:14px}
li.muted{color:var(--faint);border:1px solid var(--border);border-radius:10px;padding:26px 18px;text-align:center;font-size:12.5px;background:rgba(255,255,255,.012)}
a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,[tabindex]:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
pre.diff{overflow:auto;background:var(--panel-3);border:1px solid var(--border);border-radius:var(--radius-sm);padding:12px 14px;margin:8px 0;font:12px/1.75 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#c7cdd8;white-space:pre-wrap;overflow-wrap:anywhere}
table.variants{width:100%;border-collapse:collapse;font-size:13px;margin:10px 0}
table.variants th,table.variants td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--border);vertical-align:top}
table.variants th{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--faint);font-weight:600}
form.inline{display:inline-flex;gap:6px;align-items:center;margin:4px 8px 0 0}
select,input[type=text],input[type=number],input[type=search]{font:inherit;font-size:13px;padding:7px 10px;border:1px solid var(--border-strong);border-radius:var(--radius-sm);background:var(--panel-3);color:var(--text)}
input[type=number]{width:5.5em}
button{font:inherit;font-size:13px;font-weight:600;border:1px solid var(--border-strong);border-radius:8px;padding:7px 12px;background:linear-gradient(180deg,var(--panel-2),var(--panel));color:var(--text);cursor:pointer;transition:background .15s,border-color .15s,color .15s}
button:hover{background:var(--panel-2);border-color:var(--faint)}
button[value=approve]{background:linear-gradient(180deg,#aeb7ff,#8f99ff);border-color:#8f99ff;color:#0a0b10}
button[value=approve]:hover{background:linear-gradient(180deg,#bcc4ff,#9aa3ff);border-color:#a3adff}
button[value=reject]{background:transparent;border-color:var(--danger-border);color:var(--bad)}
button[value=reject]:hover{background:var(--bad-soft);border-color:var(--bad-line)}
.card-meta{display:flex;flex-wrap:wrap;align-items:center;gap:8px 10px;margin:0 0 8px;font-size:12px}
.card-meta time{color:var(--faint);font-variant-numeric:tabular-nums}
.step-head{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin:0 0 10px}
.step-head .kind{font-weight:600;letter-spacing:-.01em}
.hashes{display:grid;grid-template-columns:84px minmax(0,1fr);gap:5px 12px;margin:0 0 8px;font-size:12px}
.hashes dt{color:var(--faint);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.hashes dd{margin:0;min-width:0;overflow-wrap:anywhere}
.hashes dd code{white-space:normal;overflow-wrap:anywhere}
.detail-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:14px;align-items:start}
.plain.facts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.plain.facts .card{margin:0;display:flex;flex-direction:column;gap:4px}
.plain.facts .card>p{margin:0}
.plain.facts .card>div{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin-top:8px}
progress.bar{display:inline-block;width:120px;height:6px;padding:0;appearance:none;-webkit-appearance:none;background:var(--panel);border:1px solid var(--border);border-radius:999px;overflow:hidden;vertical-align:middle;margin:0 8px}
progress.bar::-webkit-progress-bar{background:var(--panel);border-radius:999px}
progress.bar::-webkit-progress-value{background:linear-gradient(90deg,var(--accent-strong),var(--accent));border-radius:999px}
progress.bar::-moz-progress-bar{background:var(--accent);border-radius:999px}
.card ul.plain{gap:0;margin-top:6px}
.card ul.plain li{padding:8px 0;border-top:1px solid var(--border);font-size:13px}
.card ul.plain li:first-child{border-top:0;padding-top:0}
.card ul.plain li:last-child{padding-bottom:0}
.card[data-proactivity-report]>p{margin:0 0 8px}
.error{max-width:760px;padding:24px;background:var(--panel);border:1px solid var(--danger-border);border-radius:var(--radius)}
.error h1{font-size:22px;color:var(--bad)}
.error .detail{font-size:15px;color:var(--text)}
.error .next{color:var(--muted)}
.error .trace,.error .code{margin-top:18px;color:var(--faint);font-size:12px}
dialog{border:1px solid var(--border-strong);border-radius:14px;background:var(--panel);color:var(--text);padding:0;width:min(620px,92vw);box-shadow:0 24px 80px rgba(0,0,0,.55)}
dialog::backdrop{background:rgba(0,0,0,.55)}
dialog input{width:100%;padding:14px 16px;border:0;border-bottom:1px solid var(--border);background:transparent;color:var(--text);font:inherit}
dialog ul{list-style:none;margin:0;padding:6px;max-height:50vh;overflow:auto}
dialog li{padding:9px 11px;border-radius:var(--radius-sm)}
dialog li[aria-selected=true]{background:var(--accent-soft);color:var(--text)}
kbd{border:1px solid var(--border-strong);border-bottom-width:2px;border-radius:5px;padding:0 4px;font-size:11px;font-family:inherit;color:var(--muted)}
button kbd{color:inherit;border-color:currentColor;opacity:.7}
.today-head{align-items:flex-start}
.today-head>div:first-child{min-width:0}
.today-head h1+p.muted{margin-bottom:3px}
.health-line{margin:0;font-size:11.5px;color:var(--faint)}
.health-line .health{color:var(--ok);font-weight:600}
.head-meta{display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding-top:6px}
.head-link{display:inline-flex;align-items:center;gap:4px;min-height:24px;padding:0 2px;font-size:12px;color:var(--muted);text-decoration:none;white-space:nowrap}
.head-link:hover{color:var(--text)}
[hidden]{display:none!important}
.hero{position:relative;display:grid;grid-template-columns:minmax(0,1.55fr) minmax(280px,1fr);gap:28px;padding:26px 28px;margin:0 0 22px;background:radial-gradient(520px 210px at 8% -20%,rgba(163,173,255,.14),transparent 68%),linear-gradient(155deg,#1b1c23,#121318 62%);border:1px solid var(--border-strong);border-radius:14px;box-shadow:var(--shadow);overflow:hidden}
.hero::after{content:"";position:absolute;inset:0;background:linear-gradient(90deg,transparent,rgba(255,255,255,.02));pointer-events:none}
.hero-main{position:relative;z-index:1;min-width:0}
.hero .eyebrow{margin-bottom:14px}
.hero-time{display:flex;align-items:baseline;gap:12px;margin:0 0 9px;font-size:38px;line-height:.95;letter-spacing:-.045em;font-weight:600}
.hero-time span{font-size:11.5px;font-weight:600;letter-spacing:.03em;color:var(--accent);white-space:nowrap}
.hero-title{margin:0 0 6px;font-size:20px;line-height:1.3;letter-spacing:-.025em;text-transform:none;color:var(--text)}
.hero-meta{margin:0;color:var(--muted);font-size:12.5px;line-height:1.55}
.hero-side{position:relative;z-index:1;display:flex;flex-direction:column;gap:11px;min-width:0}
.hero-side>.eyebrow{margin:0}
.focus-card{display:flex;flex-direction:column;gap:5px;padding:14px 15px;border:1px solid var(--border-strong);border-radius:12px;background:var(--panel-2);color:var(--text);text-decoration:none;transition:border-color .15s,background .15s,transform .15s}
.focus-card:hover{border-color:var(--accent);background:var(--panel-3);color:var(--text);transform:translateY(-1px)}
.focus-kicker{font-size:9px;text-transform:uppercase;letter-spacing:.12em;color:var(--accent);font-weight:700}
.focus-label{font-size:14px;line-height:1.4;font-weight:600;letter-spacing:-.01em;overflow-wrap:anywhere}
.focus-go{display:flex;align-items:center;gap:5px;margin-top:2px;font-size:11.5px;color:var(--muted)}
.focus-empty{padding:12px 0}
.hero-clear .hero-time{font-size:30px}
/* v3 Today command center: one hero, four counts, no stranded column. */
.hero.hero-v3{grid-template-columns:minmax(0,1.6fr) minmax(300px,1fr);gap:26px 32px;padding:26px 28px 0}
.hero-v3 .hero-main{display:flex;flex-direction:column}
.hero-v3 .hero-time span{padding:3px 8px;border:1px solid rgba(163,173,255,.32);border-radius:999px;background:rgba(163,173,255,.10);font-size:10.5px;letter-spacing:.03em}
.hero-v3 .hero-meta{margin-top:2px}
.hero-v3 .hero-side>.eyebrow{margin-bottom:2px}
.hero-v3 .focus-card{flex:1;min-height:112px;justify-content:center}
.hero-v3 .hero-foot{position:relative;z-index:1;grid-column:1/-1;display:grid;grid-template-columns:repeat(4,minmax(0,1fr));margin:22px -28px 0;border-top:1px solid var(--border)}
.hero-v3 .hero-stat{display:flex;align-items:baseline;gap:9px;padding:13px 16px 15px;border-left:1px solid var(--border);color:var(--text);text-decoration:none;transition:background .15s}
.hero-v3 .hero-stat:first-child{border-left:0;padding-left:22px}
.hero-v3 .hero-stat:last-child{padding-right:22px}
.hero-v3 .hero-stat:hover{background:rgba(255,255,255,.03);color:var(--text)}
.hero-v3 .hero-stat strong{font-size:22px;line-height:1;letter-spacing:-.04em}
.hero-v3 .hero-stat span{font-size:9.5px;text-transform:uppercase;letter-spacing:.08em;color:var(--faint);font-weight:600}
.mini-stats{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;margin:0 0 4px}
.mini-stat{display:flex;flex-direction:column;gap:1px;padding:8px 9px;border:1px solid var(--border);border-radius:8px;background:rgba(255,255,255,.018)}
.mini-stat strong{font-size:17px;line-height:1;letter-spacing:-.03em}
.mini-stat span{font-size:8.5px;text-transform:uppercase;letter-spacing:.07em;color:var(--faint);font-weight:600;line-height:1.25}
.empty code{color:var(--muted)}
.empty a{color:var(--accent);text-decoration:none}
.empty a:hover{text-decoration:underline}
@media (max-width:900px){
 .hero.hero-v3{grid-template-columns:minmax(0,1fr);gap:20px;padding:22px 22px 0}
 .hero-v3 .hero-foot{grid-template-columns:repeat(2,minmax(0,1fr));margin:18px -22px 0}
 .hero-v3 .hero-stat{border-left:0;border-top:1px solid var(--border);padding:11px 14px}
 .hero-v3 .hero-stat:nth-child(-n+2){border-top:0}
 .hero-v3 .hero-stat:nth-child(odd){padding-left:22px}
}
@media (max-width:700px){
 .hero.hero-v3 .hero-foot{grid-template-columns:minmax(0,1fr)}
 .hero-v3 .hero-stat,.hero-v3 .hero-stat:nth-child(odd){padding-left:22px}
 .hero-v3 .hero-stat:nth-child(2){border-top:1px solid var(--border)}
}
.panel-head{display:flex;align-items:baseline;justify-content:space-between;gap:12px;margin:0 0 14px}
.panel-head h2{margin:0}
.panel-head .muted{font-size:11px;color:var(--faint);white-space:nowrap}
.panel-link{display:inline-flex;align-items:center;min-height:24px;padding:0 2px;font-size:11.5px;color:var(--muted);text-decoration:none;white-space:nowrap}
.panel-link:hover{color:var(--accent)}
.agenda{list-style:none;margin:0;padding:0;display:flex;flex-direction:column}
.agenda-row{display:grid;grid-template-columns:64px 18px minmax(0,1fr);gap:0 10px;align-items:start;padding:13px 0;border-top:1px solid var(--border)}
.agenda-row:first-child{border-top:0;padding-top:0}
.agenda-time{padding-top:1px;font-size:11.5px;color:var(--faint);font-variant-numeric:tabular-nums;white-space:nowrap}
.agenda-rail{position:relative;display:flex;justify-content:center;padding-top:5px;align-self:stretch}
.agenda-rail::before{content:"";position:absolute;top:0;bottom:-13px;width:1px;background:var(--border)}
.agenda-row:last-child .agenda-rail::before{display:none}
.agenda-dot{position:relative;z-index:1;width:7px;height:7px;border-radius:50%;background:#5f6472;box-shadow:0 0 0 3px rgba(255,255,255,.02)}
.agenda-row.is-next .agenda-dot{background:var(--ok);box-shadow:0 0 0 3px rgba(95,224,160,.13)}
.agenda-body{display:flex;flex-direction:column;gap:2px;min-width:0}
.agenda-title{font-size:13.5px;line-height:1.45;font-weight:600;letter-spacing:-.005em;overflow-wrap:anywhere}
.agenda-row.is-next .agenda-title{color:var(--text)}
.agenda-meta{font-size:11.5px;color:var(--faint);overflow-wrap:anywhere}
.task-block{margin-top:18px;padding-top:16px;border-top:1px solid var(--border-strong)}
.task-block .panel-head{margin-bottom:4px}
.queue{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:8px}
.queue-item{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:4px 12px;align-items:center;padding:12px 14px;border:1px solid var(--border);border-radius:10px;background:var(--panel-3);color:var(--text);text-decoration:none;transition:border-color .15s,background .15s}
.queue-item:hover{border-color:var(--border-strong);background:var(--panel-2);color:var(--text)}
.queue-item>.badge{grid-column:1;grid-row:1;justify-self:start}
.queue-main{grid-column:1;grid-row:2;display:flex;flex-direction:column;gap:2px;min-width:0}
.queue-title{font-weight:600;font-size:13px;line-height:1.4;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.queue-meta{font-size:11.5px;color:var(--faint);overflow-wrap:anywhere}
.queue-cta{grid-column:2;grid-row:1/span 2;align-self:center;margin-left:auto;color:var(--faint);font-size:11.5px;white-space:nowrap}
.queue-item:hover .queue-cta{color:var(--accent)}
.empty{text-align:left;color:var(--faint);border:0;padding:8px 0;font-size:12.5px;line-height:1.6}
.agent-list,.memory-list,.conn-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column}
.agent-row{display:grid;grid-template-columns:auto minmax(0,1fr);gap:9px;align-items:start;padding:9px 0;border-top:1px solid var(--border)}
.agent-row:first-child{border-top:0;padding-top:0}
.agent-main{display:flex;flex-direction:column;gap:1px;min-width:0}
.agent-title{display:block;align-items:center;min-height:24px;padding:1px 0;color:var(--text);font-size:12.5px;font-weight:500;text-decoration:none;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.agent-title:hover{color:var(--accent)}
.agent-time{font-size:10.5px;color:var(--faint);white-space:nowrap}
.memory-row{display:flex;flex-direction:column;gap:1px;padding:9px 0;border-top:1px solid var(--border)}
.memory-row:first-child{border-top:0;padding-top:0}
.memory-subject{font-size:12.5px;font-weight:600;letter-spacing:-.005em}
.memory-fact{font-size:11.5px;color:var(--faint);line-height:1.5;overflow-wrap:anywhere}
.metric-line{margin:0 0 12px;font-size:12.5px;color:var(--muted)}
.metric-line strong{color:var(--text);font-size:16px;letter-spacing:-.02em}
progress.budget{display:block;width:100%;height:5px;padding:0;appearance:none;-webkit-appearance:none;border-radius:999px;background:var(--panel-3);border:1px solid var(--border);overflow:hidden}
progress.budget::-webkit-progress-bar{background:var(--panel-3);border-radius:999px}
progress.budget::-webkit-progress-value{background:linear-gradient(90deg,var(--accent-strong),var(--accent));border-radius:999px}
progress.budget::-moz-progress-bar{background:var(--accent);border-radius:999px}
.budget-note{margin:8px 0 0;font-size:11px;color:var(--faint)}
.conn-row{display:flex;align-items:center;gap:8px;padding:8px 0;border-top:1px solid var(--border);font-size:12px}
.conn-row:first-child{border-top:0;padding-top:0}
.dot{flex:none;width:6px;height:6px;border-radius:50%;background:var(--faint)}
.dot.ok{background:var(--ok);box-shadow:0 0 0 3px var(--ok-ring)}
.dot.bad{background:var(--bad)}
.conn-name{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.conn-meta{margin-left:auto;font-size:10.5px;color:var(--faint);white-space:nowrap}
.conn-note{margin:10px 0 0;font-size:10.5px;color:var(--faint)}
.setup{margin-bottom:20px;background:var(--panel)}
.setup-list{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px}
.setup-list li{display:flex;gap:10px;align-items:flex-start}
.setup-step{display:grid;place-items:center;flex:none;width:20px;height:20px;border-radius:50%;border:1px solid var(--border-strong);font-size:10px;color:var(--faint)}
.setup-list strong{font-size:12.5px;font-weight:600}
.setup-list p{margin:3px 0 0;font-size:11.5px;line-height:1.55;color:var(--faint)}
.stats-4{margin-bottom:20px}
.task-create-panel,.task-group,.memory-group{margin-bottom:16px}
.task-create{display:grid;grid-template-columns:minmax(0,1fr) 168px auto;gap:10px;align-items:end}
.field{display:flex;flex-direction:column;gap:5px;min-width:0}
.ask-form{display:grid;gap:14px;margin:18px 0}
.ask-form button{justify-self:start}
.ask-text,.ask-question{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.65}
.field textarea{box-sizing:border-box;width:100%;resize:vertical;padding:12px;border:1px solid var(--border-strong);border-radius:10px;background:var(--input-bg);color:var(--text);font:inherit}
.field>span{font-size:9.5px;text-transform:uppercase;letter-spacing:.1em;color:var(--faint);font-weight:600}
.field input,.field select{width:100%}
.answer-form{display:grid;gap:16px;max-width:42rem;grid-template-columns:minmax(0,1fr)}
.answer-form textarea{font:inherit;color:inherit;background:transparent;padding:10px;border:1px solid var(--border);border-radius:8px;resize:vertical}
.answer-form button{justify-self:start}
button.primary{background:linear-gradient(180deg,#aeb7ff,#8f99ff);border-color:#8f99ff;color:#0a0b10}
button.primary:hover{background:linear-gradient(180deg,#bcc4ff,#9aa3ff);border-color:#a3adff}
.task-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column}
.task-row{display:flex;align-items:center;gap:11px;flex-wrap:wrap;padding:11px 0;border-top:1px solid var(--border);min-width:0}
.task-edit{flex:1 0 100%;margin:0}
.task-edit>summary{margin-left:35px;padding:3px 0;font-size:11px;color:var(--faint)}
.task-edit-form{display:grid;grid-template-columns:minmax(0,1fr) 150px auto;gap:8px;align-items:end;margin:8px 0 2px 35px}
.task-row:first-child{border-top:0;padding-top:0}
.task-row.is-done{opacity:.62}
.task-toggle{margin:0;display:flex;flex:none}
.task-check{position:relative;flex:none;width:24px;height:24px;padding:0;border-radius:50%;border:1.5px solid var(--border-strong);background:var(--panel-3);box-shadow:none}
.task-check::after{content:"";position:absolute;left:8px;top:5px;width:5px;height:9px;border:1.5px solid transparent;border-top:0;border-left:0;transform:rotate(42deg)}
.task-check:hover{border-color:var(--accent);background:var(--accent-soft)}
.task-row.is-done .task-check{background:var(--ok);border-color:var(--ok)}
.task-row.is-done .task-check::after{border-color:var(--on-accent)}
.task-body{display:flex;flex-direction:column;gap:1px;min-width:0;flex:1}
.task-row:target,.connector-card:target{outline:2px solid var(--accent);scroll-margin-top:6rem}
.task-title{font-size:13.5px;line-height:1.45;overflow-wrap:anywhere}
.task-row.is-done .task-title{text-decoration:line-through;color:var(--faint)}
.task-meta{font-size:10.5px;color:var(--faint);overflow-wrap:anywhere}
.task-origin{color:var(--faint)}
.task-row>.badge{margin-left:auto;flex:none}
.done-block{margin-top:16px}
.done-block summary{padding:0;font-size:12px;color:var(--muted)}
.done-block .task-list{margin-top:12px}
.empty-panel h2{text-transform:none;letter-spacing:-.015em;font-size:16px;color:var(--text);margin:0 0 8px}
.empty-panel p{margin:0 0 6px;color:var(--muted);font-size:12.5px;line-height:1.6}
.queue-summary{margin:0 0 14px;font-size:11.5px;color:var(--faint)}
.chips a.chip{display:inline-flex;align-items:center;gap:7px;min-height:32px;padding:5px 11px;border:1px solid var(--border);border-radius:999px;background:var(--panel-3);color:var(--muted);text-decoration:none;font-size:12px;font-weight:500;transition:border-color .15s,background .15s,color .15s}
.chips a.chip:hover{border-color:var(--border-strong);color:var(--text)}
.chips a.chip.is-active{border-color:rgba(163,173,255,.5);background:var(--accent-soft);color:var(--text)}
.chips a.chip span{font-size:10.5px;color:var(--faint);font-variant-numeric:tabular-nums}
.chips a.chip.is-active span{color:var(--accent)}
.inbox-queue .queue-item{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:4px 12px;align-items:center;padding:12px 14px}
.inbox-queue .queue-item>.badge{grid-column:1;grid-row:1/span 2;align-self:center;justify-self:start}
.inbox-queue .queue-main{grid-column:2;grid-row:1/span 2;display:flex;flex-direction:column;gap:2px;min-width:0}
.inbox-queue .queue-title{display:block;width:100%;font-size:13px;font-weight:600;color:var(--text);text-decoration:none;white-space:normal;overflow:visible;text-overflow:clip;overflow-wrap:anywhere}
.inbox-queue .queue-title:hover{color:var(--accent)}
.inbox-queue .queue-cta,.inbox-queue .queue-action{grid-column:3;grid-row:1/span 2;align-self:center;margin:0;white-space:nowrap}
.queue-action button{padding:5px 10px;min-height:32px;font-size:12px}
.memory-search{display:flex;align-items:flex-end;flex-wrap:wrap;gap:10px;margin:0 0 18px}
.memory-search label{display:flex;flex-direction:column;gap:4px;flex:1 1 360px;max-width:440px;font-size:11px;color:var(--faint)}
.memory-search input[type=search]{width:100%}
.memory-group h2{text-transform:none;letter-spacing:-.01em;font-size:13.5px;color:var(--text);margin:0}
.memory-facts{list-style:none;margin:0;padding:0;display:flex;flex-direction:column}
.memory-fact{padding:12px 0;border-top:1px solid var(--border)}
.memory-fact:first-child{border-top:0;padding-top:0}
.memory-line{display:flex;align-items:baseline;flex-wrap:wrap;gap:4px 8px}
.memory-predicate{font-size:9.5px;text-transform:uppercase;letter-spacing:.1em;color:var(--faint);font-weight:600}
.memory-value{font-size:13.5px;line-height:1.45;font-weight:500;overflow-wrap:anywhere}
.memory-line{color:inherit;text-decoration:none}
.memory-line:hover .memory-value{color:var(--accent)}
.fact-detail .fact-value{font-size:19px;line-height:1.5;letter-spacing:-.015em;margin:0 0 14px;overflow-wrap:anywhere}
.fact-detail .memory-actions{margin-top:4px}
.evidence-snippet{margin:6px 0 8px;font-size:12.5px;line-height:1.6;color:var(--muted);white-space:pre-wrap;overflow-wrap:anywhere}
.evidence-row[data-taint=untrusted]{border-left:2px solid rgba(242,192,99,.55);padding-left:12px}
.path-row .run-sub code{overflow-wrap:anywhere}
.memory-meta{margin:4px 0 7px;font-size:10.5px;line-height:1.5;color:var(--faint)}
.memory-actions{display:flex;align-items:center;flex-wrap:wrap;gap:4px 6px}
.memory-actions form.inline{margin:0}
.memory-actions button{padding:5px 10px;min-height:30px;font-size:11.5px}
.memory-actions input[type=number]{width:4.6em;padding:5px 6px;font-size:12px}
.provider-mark{display:grid;place-items:center;width:34px;height:34px;flex:none;border-radius:9px;overflow:hidden;background:var(--panel-2);border:1px solid var(--border)}
.provider-mark svg{display:block;width:100%;height:100%}
.provider-mark.is-compact{width:20px;height:20px;border-radius:6px;border:0;background:transparent}
.provider-section{margin:0 0 24px}
.provider-head{display:flex;align-items:center;gap:10px;margin:0 0 12px}
.provider-head h2{margin:0}
.provider-head .muted{margin-left:auto;font-size:11px}
.connector-card.is-demo{border-style:dashed}
.connector-head .provider-mark{margin-top:1px}
.connector-ident{display:flex;align-items:center;gap:11px;min-width:0}
.cli{display:flex;align-items:center;gap:7px;flex-wrap:wrap;margin:2px 0 0;min-width:0}
.cli code{flex:1 1 220px;min-width:0;padding:7px 9px;border:1px solid var(--border);border-radius:8px;background:var(--panel-3);overflow-wrap:anywhere}
.cli-more{margin:2px 0 0}
.cli-more summary{font-size:11.5px;color:var(--faint)}
.cli-more .cli{margin-top:6px}
.danger-more{margin-left:auto}
.danger-more summary{font-size:11.5px;color:var(--faint)}
.danger-more form.inline{margin:6px 0 0}
.danger-more button{color:var(--bad);border-color:var(--danger-border)}
.conn-notice{margin:0 0 16px;padding:10px 13px;border:1px solid var(--ok-line);border-radius:10px;background:var(--ok-soft);font-size:12.5px;line-height:1.55;color:var(--text)}
.conn-notice strong{font-weight:600}
button.mini{min-height:30px;padding:4px 9px;font-size:11.5px;font-weight:600}
button.mini.is-done{color:var(--ok);border-color:var(--ok-line)}
.authorize-hint{margin:6px 0 0;font-size:11.5px;line-height:1.5;color:var(--faint)}
.connector-grid{list-style:none;margin:0 0 18px;padding:0;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
.connector-card{display:flex;flex-direction:column;gap:8px;min-width:0;padding:17px 18px;background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);box-shadow:var(--shadow)}
.connector-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px}
.connector-head h3{margin:0 0 2px;font-size:14.5px}
.connector-sub{margin:0;font-size:10.5px;color:var(--faint);overflow-wrap:anywhere}
.connector-desc{margin:0;font-size:12.5px;line-height:1.58;color:var(--muted)}
.connector-facts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin:2px 0;padding:9px 0;border-top:1px solid var(--border);border-bottom:1px solid var(--border)}
.connector-facts dt{font-size:9px;text-transform:uppercase;letter-spacing:.1em;color:var(--faint);font-weight:600}
.connector-facts dd{margin:2px 0 0;font-size:12px}
.conn-recent{margin:0}
.conn-recent summary{font-size:11px;color:var(--faint)}
.conn-recent ul{list-style:none;margin:4px 0 0;padding:0;display:flex;flex-direction:column;gap:4px}
.conn-recent li{display:flex;align-items:baseline;gap:7px;min-width:0;font-size:11.5px;line-height:1.45;color:var(--muted)}
.conn-recent li>span:last-child{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.conn-recent .badge{flex:none;font-size:9.5px;padding:1px 7px}
.conn-error{margin:0;font-size:11.5px;line-height:1.5;color:var(--bad);overflow-wrap:anywhere}
.connector-actions{display:flex;align-items:center;gap:8px;margin-top:auto;padding-top:2px;flex-wrap:wrap}
.connector-actions form.inline{margin:0}
.connector-actions button{min-height:32px;padding:5px 11px;font-size:12px}
.trust-cols{margin-top:2px}
.freeze-list,.flag-list,.backup-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column}
.freeze-row{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:8px 10px;align-items:center;padding:10px 0;border-top:1px solid var(--border)}
.freeze-row:first-child{border-top:0;padding-top:0}
.freeze-main{display:flex;flex-direction:column;gap:1px;min-width:0}
.freeze-reason{font-size:12.5px;overflow-wrap:anywhere}
.freeze-meta{font-size:10.5px;color:var(--faint)}
.freeze-row form.inline{margin:0}
.freeze-row button{min-height:30px;padding:5px 9px;font-size:11.5px}
.freeze-form{display:grid;grid-template-columns:150px minmax(0,1fr) auto;gap:10px;align-items:end;margin-top:14px;padding-top:14px;border-top:1px solid var(--border)}
.flag-row{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 0;border-top:1px solid var(--border);font-size:12.5px}
.flag-row:first-child{border-top:0;padding-top:0}
.budget-list{display:flex;flex-direction:column;gap:13px}
.budget-row{display:grid;grid-template-columns:70px minmax(0,1fr);gap:3px 12px;align-items:center}
.budget-label{font-size:9.5px;text-transform:uppercase;letter-spacing:.1em;color:var(--faint);font-weight:600}
.budget-value{text-align:right;font-size:11.5px;color:var(--muted);font-variant-numeric:tabular-nums}
.budget-row .budget{grid-column:1/-1}
.backup-row{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 0;border-top:1px solid var(--border);font-size:11.5px}
.backup-row:first-child{border-top:0;padding-top:0}
.backup-row code{font-size:11px;overflow-wrap:anywhere}
.commitment-section{margin-bottom:18px}
.commitment-row .commitment-actions{display:flex;flex-wrap:wrap;align-items:flex-end;gap:8px;margin-top:12px}
.commitment-actions form{margin:0}
.commitment-action{display:flex;flex-wrap:wrap;align-items:flex-end;gap:8px}
.inline-field{display:inline-flex;flex-direction:column;gap:3px;font-size:9.5px;text-transform:uppercase;letter-spacing:.08em;color:var(--faint);font-weight:600}
.inline-field input{padding:5px 8px;font-size:12px;text-transform:none;letter-spacing:normal;font-weight:400}
.review-reason{margin:6px 0 0;font-size:12px;line-height:1.5;color:var(--bad);overflow-wrap:anywhere}
/* ============================================================
   Workspace theme and typography.
   Light is the base; [data-theme="dark"] swaps the token set.
   ============================================================ */
html{color-scheme:light;scrollbar-color:var(--scroll-thumb) transparent}
html[data-theme=dark]{color-scheme:dark;scrollbar-color:var(--scroll-thumb) transparent}
body{font:13.5px/1.6 ui-sans-serif,-apple-system,"SF Pro Text","Segoe UI",Roboto,sans-serif;letter-spacing:.004em;
  background:radial-gradient(900px 520px at 82% -12%,var(--glow-warm),transparent 62%),radial-gradient(760px 420px at -6% 104%,var(--glow-cool),transparent 64%),var(--bg);color:var(--text);transition:background-color .2s,color .2s}
::selection{background:var(--selection);color:var(--text)}
a{color:var(--accent);text-underline-offset:3px}
a:hover{color:var(--accent-strong)}
header.top{width:248px;padding:24px 16px 18px;gap:18px;background:linear-gradient(180deg,var(--rail-sheen),transparent 200px),var(--rail-bg);border-right:1px solid var(--border)}
.brand{gap:11px;padding:0 10px 4px;font-family:var(--serif);font-size:19px;font-weight:600;letter-spacing:-.01em}
.brand-mark{width:32px;height:32px;border-radius:50%;background:var(--brand-bg);border:0;color:var(--brand-fg);box-shadow:var(--brand-shadow)}
.brand-mark svg{width:17px;height:17px}
header.top nav{gap:2px}
.nav-label{padding:16px 12px 7px;font-family:var(--mono);font-size:8.5px;letter-spacing:.19em;color:var(--faint)}
header.top nav a{min-height:34px;padding:7px 11px;border-radius:10px;font-size:12.5px;color:var(--muted);gap:10px}
header.top nav a:hover{background:var(--hover);color:var(--text)}
header.top nav a[aria-current=page]{background:var(--nav-active);color:var(--text);box-shadow:var(--nav-shadow),inset 0 0 0 1px var(--nav-line)}
header.top nav a[aria-current=page]::after{content:"";margin-left:auto;width:5px;height:5px;border-radius:50%;background:var(--accent)}
header.top nav a .nav-icon{color:var(--faint);opacity:1}
header.top nav a:hover .nav-icon,header.top nav a[aria-current=page] .nav-icon{color:var(--accent)}
.rail-foot{margin-top:0;padding:14px 10px 2px;font-size:10px;color:var(--faint);border-top:1px solid var(--border)}
.rail-foot .pulse{width:6px;height:6px;background:var(--ok);box-shadow:0 0 0 3px var(--ok-ring)}
main{max-width:1140px;padding:52px 56px 96px}
h1{font-family:var(--serif);font-size:42px;line-height:1.05;letter-spacing:-.025em;font-weight:600;margin:0 0 10px}
h2{font-family:var(--mono);font-size:9.5px;letter-spacing:.13em;color:var(--faint);font-weight:600;text-transform:uppercase}
.panel-head h2,.provider-head h2{white-space:nowrap}
h3{font-family:var(--serif);font-size:17px;letter-spacing:-.01em;font-weight:600}
.eyebrow{font-family:var(--mono);font-size:9px;letter-spacing:.18em;color:var(--faint)}
.page-head{margin-bottom:34px;gap:28px;align-items:flex-start}
.page-head h1{margin-bottom:8px}
.page-head p{margin:0;max-width:74ch;color:var(--muted)}
.head-meta{padding-top:14px;gap:16px}
.head-link{font-family:var(--mono);font-size:10.5px;letter-spacing:.04em;color:var(--muted)}
.head-link:hover{color:var(--accent)}
.health-line{margin-top:6px;font-family:var(--mono);font-size:9.5px;letter-spacing:.04em;color:var(--faint)}
.health-line .health{color:var(--ok)}
.today-head p.muted{max-width:76ch}

/* Surfaces: paper cards, one hairline, a soft lift. */
.panel{background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);padding:22px 24px;box-shadow:var(--shadow)}
.panel h2{margin:0 0 16px}
.panel-head{margin:0 0 16px}
.panel-head .muted{font-family:var(--mono);font-size:9px;letter-spacing:.06em;color:var(--faint)}
.panel-link{font-family:var(--mono);font-size:9.5px;letter-spacing:.04em;color:var(--muted)}
.cols{gap:22px;grid-template-columns:minmax(0,1.5fr) minmax(0,1fr)}
.col{gap:22px}

/* Brief typography */
.hero,.hero.hero-v3{grid-template-columns:minmax(0,1.55fr) minmax(280px,1fr);gap:24px 44px;padding:0 0 0;margin:0 0 30px;background:transparent;border:0;border-top:1px solid var(--border-strong);border-radius:0;box-shadow:none;overflow:visible}
.hero::before{display:none}
.hero::after{display:none}
.hero .hero-main,.hero.hero-v3 .hero-main{padding-top:28px}
.hero .hero-side,.hero.hero-v3 .hero-side{padding-top:28px}
.hero .hero-time,.hero.hero-v3 .hero-time{font-family:var(--serif);font-size:58px;line-height:.92;letter-spacing:-.035em;font-weight:600;margin:0 0 12px;gap:16px}
.hero .hero-time span,.hero.hero-v3 .hero-time span{font-family:var(--mono);font-size:10px;letter-spacing:.04em;padding:4px 10px;border:1px solid var(--border-strong);border-radius:999px;background:var(--panel-2);color:var(--accent);box-shadow:none}
.hero .hero-title,.hero.hero-v3 .hero-title{font-family:var(--serif);font-size:27px;line-height:1.2;letter-spacing:-.02em;font-weight:600;margin:0 0 7px}
.hero .hero-meta,.hero.hero-v3 .hero-meta{font-size:12.5px;color:var(--muted)}
.hero .hero-side>.eyebrow,.hero.hero-v3 .hero-side>.eyebrow{margin:0 0 12px}
.hero .focus-card,.hero.hero-v3 .focus-card{min-height:0;padding:18px 20px;border:1px solid var(--border);border-radius:16px;background:linear-gradient(165deg,var(--focus-1),var(--focus-2));box-shadow:var(--focus-shadow);gap:7px}
.hero .focus-card:hover,.hero.hero-v3 .focus-card:hover{border-color:var(--accent-border);background:linear-gradient(165deg,var(--focus-1),var(--focus-hover));box-shadow:var(--focus-shadow-hover);transform:translateY(-1px)}
.focus-kicker{font-family:var(--mono);font-size:8.5px;letter-spacing:.14em;color:var(--accent)}
.focus-label{font-family:var(--serif);font-size:19px;line-height:1.25;font-weight:600}
.focus-go{font-family:var(--mono);font-size:9.5px;letter-spacing:.03em;color:var(--muted)}
.hero .hero-foot,.hero.hero-v3 .hero-foot{grid-column:1/-1;margin:30px 0 0;border-top:1px solid var(--border);border-bottom:1px solid var(--border);padding:0}
.hero .hero-stat,.hero.hero-v3 .hero-stat{border-left:1px solid var(--border);padding:16px 20px 18px;gap:12px}
.hero .hero-stat:first-child,.hero.hero-v3 .hero-stat:first-child{border-left:0;padding-left:0}
.hero .hero-stat:last-child,.hero.hero-v3 .hero-stat:last-child{padding-right:0}
.hero .hero-stat:hover,.hero.hero-v3 .hero-stat:hover{background:var(--hover-soft);color:var(--text)}
.hero .hero-stat strong,.hero.hero-v3 .hero-stat strong{font-family:var(--serif);font-size:30px;line-height:1;letter-spacing:-.03em;font-weight:600}
.hero .hero-stat span,.hero.hero-v3 .hero-stat span{font-family:var(--mono);font-size:8.5px;letter-spacing:.12em;color:var(--faint)}
.brief-stats{gap:10px}
.brief-stat{border:1px solid var(--border);border-radius:12px;background:var(--panel-2);color:var(--text)}
.brief-stat:hover{border-color:var(--border-strong);background:var(--surface-hover);color:var(--text)}
.brief-stat strong{font-family:var(--serif);font-size:22px;font-weight:600}
.brief-stat span{font-family:var(--mono);font-size:8.5px;letter-spacing:.1em;color:var(--faint)}
.hero-clear .hero-time,.hero.hero-v3.hero-clear .hero-time{font-size:30px}
@media (max-width:560px){.hero .hero-time,.hero.hero-v3 .hero-time{font-size:30px}}

/* Agenda: a drawn timeline. */
.agenda-row{grid-template-columns:62px 18px minmax(0,1fr);padding:15px 0}
.agenda-time{font-family:var(--mono);font-size:10.5px;letter-spacing:.02em;color:var(--faint)}
.agenda-rail::before{background:var(--border-strong)}
.agenda-dot{width:7px;height:7px;background:var(--agenda-dot);box-shadow:0 0 0 3px var(--panel)}
.agenda-row.is-next .agenda-dot{background:var(--accent);box-shadow:0 0 0 4px var(--accent-ring)}
.agenda-row.is-next .agenda-time{color:var(--accent)}
.agenda-title{font-size:13.5px;font-weight:600}
.agenda-row.is-next .agenda-title{font-family:var(--serif);font-size:17px;font-weight:600;letter-spacing:-.01em}
.agenda-meta{font-family:var(--mono);font-size:9.5px;letter-spacing:.02em;color:var(--faint)}

/* Controls, badges, inputs. */
button{min-height:34px;padding:7px 14px;border-radius:999px;background:transparent;border:1px solid var(--border-strong);font-size:12px;font-weight:600;font-family:inherit;color:var(--text);box-shadow:none}
button:hover{background:var(--hover);border-color:var(--hover-strong)}
button.primary,button[value=approve]{background:var(--accent);border-color:var(--accent);color:var(--on-accent);box-shadow:0 12px 24px -16px var(--accent-glow)}
button.primary:hover,button[value=approve]:hover{background:var(--accent-strong);border-color:var(--accent-strong)}
button[value=reject]{background:transparent;border-color:var(--danger-border);color:var(--bad)}
button.mini{min-height:26px;padding:3px 10px;font-size:10.5px}
select,input[type=text],input[type=number],input[type=search]{padding:9px 12px;border-radius:10px;border:1px solid var(--border-strong);background:var(--input-bg);color:var(--text);font-size:13px}
select:focus,input:focus,textarea:focus,button:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-color:var(--accent)}
.badge{font-family:var(--mono);font-size:9px;letter-spacing:.03em;padding:3px 8px;border-radius:999px;background:var(--panel-2);border:1px solid var(--border);color:var(--muted)}
.badge.ok{background:var(--ok-soft);border-color:var(--ok-line);color:var(--ok)}
.badge.warn{background:var(--warn-soft);border-color:var(--warn-line);color:var(--warn)}
.badge.bad{background:var(--bad-soft);border-color:var(--bad-line);color:var(--bad)}
.badge.tag{background:var(--panel-2);color:var(--muted)}
code{font-family:var(--mono);font-size:11px;color:var(--code-text);background:var(--code-bg);padding:1px 5px;border-radius:5px}
pre.diff{background:var(--diff-bg);border:1px solid var(--border);border-radius:12px;font-size:11px;line-height:1.7;color:var(--diff-text)}
kbd{font-family:var(--mono);font-size:10px;border-radius:5px;background:var(--panel-2);border:1px solid var(--border);color:var(--muted)}
.token-note{margin:0 0 20px;border:0;border-radius:0;background:transparent;font-size:10px;color:var(--faint)}
.token-note summary{font-family:var(--mono);font-size:9px;letter-spacing:.03em;padding:0 0 6px;color:var(--faint)}
.token-note p{padding:0 0 6px;font-size:10px;color:var(--faint)}

/* Queues, rows, tasks. */
.queue{gap:9px}
.queue-item{padding:14px 16px;border-radius:14px;border:1px solid var(--border);background:linear-gradient(180deg,var(--surface-bright),var(--panel-2));box-shadow:var(--row-shadow)}
.queue-item:hover{border-color:var(--border-strong);background:var(--surface-hover);transform:translateY(-1px)}
.queue-title{font-size:13px}
.queue-meta{font-family:var(--mono);font-size:9.5px;letter-spacing:.02em;color:var(--faint)}
.queue-cta{font-family:var(--mono);font-size:9.5px}
.task-row{padding:12px 0}
.task-title{font-size:13.5px}
.task-meta{font-family:var(--mono);font-size:9px;letter-spacing:.02em;color:var(--faint)}
.task-check{width:24px;height:24px;border-color:var(--check-line);background:var(--input-bg)}
.task-check:hover{border-color:var(--accent);background:var(--accent-soft)}
.agent-row{padding:11px 0}
.agent-title{font-size:12.5px}
.agent-time{font-family:var(--mono);font-size:9px;color:var(--faint)}
.memory-subject{font-family:var(--serif);font-size:14px;font-weight:600}
.memory-fact{font-size:11px;color:var(--muted)}
.memory-predicate{font-family:var(--mono);font-size:8.5px;letter-spacing:.1em;color:var(--faint)}
.mini-stat{background:var(--panel-2);border:1px solid var(--border);border-radius:12px;padding:10px 11px}
.mini-stat strong{font-family:var(--serif);font-size:22px;font-weight:600}
.mini-stat span{font-family:var(--mono);font-size:7.5px;letter-spacing:.1em;color:var(--faint)}
.budget-note{font-family:var(--mono);font-size:8.5px;letter-spacing:.03em;color:var(--faint)}
progress.budget,progress.bar{border:0;background:var(--track)}
progress.budget::-webkit-progress-bar{background:var(--track)}
progress.budget::-webkit-progress-value{background:var(--accent)}

/* Connectors: brand tile + paper card. */
.connector-grid{gap:16px}
.connector-grid:has(> .connector-card:only-child){grid-template-columns:minmax(0,1fr)}
.connector-card{padding:20px 21px;border-radius:16px;background:var(--panel);border:1px solid var(--border);box-shadow:var(--shadow)}
.connector-card:hover{border-color:var(--border-strong)}
.connector-head h3{font-family:var(--serif);font-size:17px;font-weight:600}
.provider-mark{width:38px;height:38px;border-radius:12px;background:var(--panel-2);border:1px solid var(--border)}
.provider-mark.is-compact{width:20px;height:20px;border-radius:6px;border:0;background:transparent}
.connector-facts dt{font-family:var(--mono);font-size:8px;letter-spacing:.08em;color:var(--faint)}
.connector-facts dd{font-family:var(--mono);font-size:10.5px;color:var(--muted)}
.connector-sub{font-family:var(--mono);font-size:9px;letter-spacing:.02em;color:var(--faint)}
.conn-error{font-size:10.5px;color:var(--bad)}
.connector-desc{font-size:12px;color:var(--muted);line-height:1.6}

/* Lists and misc. */
li.row{padding:18px 20px;border-radius:16px;background:var(--panel);border:1px solid var(--border);box-shadow:var(--shadow)}
li.row:hover{background:var(--surface-hover);border-color:var(--border-strong)}
li.muted{border-radius:14px;padding:22px 20px;background:var(--muted-bg);border:1px dashed var(--border-strong);color:var(--faint)}
.empty{padding:9px 0;font-size:11.5px;color:var(--faint)}
dialog{border-radius:18px;border:1px solid var(--border-strong);background:var(--panel);box-shadow:var(--dialog-shadow)}
.chips a.chip{min-height:32px;padding:5px 12px;border-radius:999px;background:var(--panel-2);border:1px solid var(--border);font-size:11px;color:var(--muted)}
.chips a.chip.is-active{border-color:var(--accent-border);background:var(--accent-soft);color:var(--accent)}
table.variants th{font-family:var(--mono);font-size:8.5px;letter-spacing:.08em;color:var(--faint)}

/* Theme switch: three explicit states, not a color-only hint. */
.theme-switch{display:none;gap:2px;margin-top:auto;padding:12px 8px 0}
html.js .theme-switch{display:flex}
.theme-opt{display:grid;place-items:center;width:30px;height:26px;min-height:0;padding:0;border-radius:7px;border:1px solid transparent;background:transparent;color:var(--faint);box-shadow:none}
.theme-opt:hover{background:var(--hover);border-color:var(--border)}
.theme-opt[aria-pressed=true]{background:var(--nav-active);border-color:var(--border);color:var(--text);box-shadow:inset 0 0 0 1px var(--nav-line)}
.theme-opt svg{width:13px;height:13px}
@media (max-width:900px){
  body header.top{width:auto;min-width:0;background:var(--rail-bg)}
  body header.top nav{order:2;min-width:0}
  html.js .theme-switch{display:flex;order:1;margin:0 0 0 auto;padding:0}
}

/* Mid-width: stack the two columns before they get too narrow to read. */
@media (max-width:1120px){
  .cols{grid-template-columns:minmax(0,1fr)}
  .today-head{flex-direction:column;align-items:flex-start;gap:14px}
  .today-head .head-meta{padding-top:0;flex-wrap:wrap}
  .hero,.hero.hero-v3{grid-template-columns:minmax(0,1fr);gap:22px}
  .hero .hero-side,.hero.hero-v3 .hero-side{padding-top:0}
}

/* Night: deep teal and amber. Tokens only. */
html[data-theme=dark]{
  --bg:#101c1e;--bg-deep:#0e0b07;--panel:#19282a;--panel-2:#213537;--panel-3:#142123;
  --line:#78908c;--border:rgba(244,233,214,.10);--border-strong:rgba(244,233,214,.20);
  --text:#f4ead8;--muted:#bdcdca;--faint:#a1b5b2;
  --accent:#e59a5a;--accent-strong:#f2b27a;--accent-soft:rgba(229,154,90,.14);
  --ok:#7fc29a;--warn:#e0b063;--bad:#e88585;
  --shadow:inset 0 1px 0 rgba(255,255,255,.035),0 30px 70px -50px #000;
  --rail-bg:#142123;--rail-sheen:rgba(255,255,255,.02);--scroll-thumb:#708986;
  --surface-bright:#221c15;--surface-hover:#213537;
  --hover:rgba(244,233,214,.045);--hover-soft:rgba(244,233,214,.025);--hover-strong:rgba(244,233,214,.24);
  --nav-active:rgba(244,233,214,.07);--nav-line:rgba(244,233,214,.10);--nav-shadow:0 1px 2px rgba(0,0,0,.35);
  --input-bg:#142123;--check-line:#708986;--agenda-dot:#5a4c3b;--track:#2a231a;
  --code-text:#e9d6b8;--code-bg:rgba(244,233,214,.07);
  --diff-bg:#142123;--diff-text:#e6d4b6;
  --muted-bg:rgba(244,233,214,.025);
  --brand-bg:#f4ead8;--brand-fg:#101c1e;--brand-shadow:0 8px 18px -12px #000;
  --glow-warm:rgba(229,154,90,.10);--glow-cool:rgba(127,194,154,.05);
  --selection:rgba(229,154,90,.20);
  --focus-1:#213537;--focus-2:#19282a;--focus-hover:#2b4544;
  --focus-shadow:0 18px 40px -32px #000;--focus-shadow-hover:0 22px 44px -30px #000;
  --row-shadow:0 10px 24px -24px #000;
  --dialog-shadow:0 40px 100px -40px #000;
  --on-accent:#101c1e;--accent-glow:rgba(0,0,0,.55);--accent-ring:rgba(229,154,90,.34);--accent-border:rgba(229,154,90,.42);
  --danger-border:rgba(232,133,133,.34);
  --ok-soft:rgba(127,194,154,.10);--ok-line:rgba(127,194,154,.28);--ok-ring:rgba(127,194,154,.14);
  --warn-soft:rgba(224,176,99,.10);--warn-line:rgba(224,176,99,.28);
  --bad-soft:rgba(232,133,133,.10);--bad-line:rgba(232,133,133,.28);
}
@media (max-width:900px){
 body{display:block}
 header.top{position:sticky;top:0;z-index:20;height:auto;flex-direction:row;flex-wrap:wrap;align-items:center;gap:10px 14px;padding:10px 14px;border-right:0;border-bottom:1px solid var(--border);overflow:visible;background:rgba(14,15,18,.92);backdrop-filter:blur(12px)}
 .brand{padding:0 2px;white-space:nowrap}
 .brand-mark{width:26px;height:26px;border-radius:8px}
 header.top nav{flex:1 1 100%;flex-direction:row;flex-wrap:nowrap;gap:3px;width:100%;overflow-x:auto;overflow-y:hidden;padding-bottom:2px;scrollbar-width:none}
 header.top nav::-webkit-scrollbar{display:none}
 header.top nav a{flex:none;min-height:32px;padding:6px 9px;white-space:nowrap}
 header.top nav a[aria-current=page]{box-shadow:inset 0 -2px 0 var(--accent);background:transparent}
 .nav-label{display:none}
 .rail-foot{display:none}
 main{padding:26px 20px 64px}
 .stats{grid-template-columns:repeat(2,minmax(0,1fr))}
 .cols,.detail-grid{grid-template-columns:minmax(0,1fr)}
 .plain.facts{grid-template-columns:minmax(0,1fr)}
 .hero{grid-template-columns:minmax(0,1fr);gap:20px;padding:22px}
 .setup-list{grid-template-columns:minmax(0,1fr)}
 .connector-grid{grid-template-columns:minmax(0,1fr)}
 .today-head{flex-direction:column;align-items:flex-start;gap:12px}
 .head-meta{padding-top:0}
}
@media (max-width:700px){
 .list-head{display:none}
 .run-row{grid-template-columns:minmax(0,1fr) auto;gap:8px 12px}
 .run-main{grid-column:1/-1;grid-row:2}
 .run-risk{grid-row:1;grid-column:2;justify-self:end}
 .run-go{display:none}
 .brief .brief-item{grid-template-columns:minmax(0,1fr);gap:5px}
 .brief .brief-title{grid-column:1;grid-row:auto}
 .panel{padding:16px}
 .agenda-row{grid-template-columns:54px 16px minmax(0,1fr);gap:0 8px}
 .queue-cta{display:none}
 .queue-item{padding:11px 12px}
 .task-create{grid-template-columns:minmax(0,1fr) 150px auto}
 .freeze-form{grid-template-columns:132px minmax(0,1fr) auto}
}
@media (max-width:560px){
 h1{font-size:24px}
 .task-create{grid-template-columns:minmax(0,1fr)}
 .task-create .field-due{max-width:180px}
 .task-edit-form{grid-template-columns:minmax(0,1fr);margin-left:0}
 .task-edit>summary{margin-left:0}
 .freeze-form{grid-template-columns:minmax(0,1fr)}
 .inbox-queue .queue-item{grid-template-columns:minmax(0,1fr) auto;gap:4px 10px}
 .inbox-queue .queue-item>.badge{grid-column:1;grid-row:1;justify-self:start}
 .inbox-queue .queue-main{grid-column:1;grid-row:2}
 .inbox-queue .queue-cta{display:inline-flex;align-items:center;min-height:44px}
 .inbox-queue .queue-cta,.inbox-queue .queue-action{grid-column:2;grid-row:1/span 2}
 .hero{padding:18px}
 .hero-time{font-size:30px;gap:9px}
 .hero-time span{font-size:10.5px}
 .agenda-row{grid-template-columns:48px 14px minmax(0,1fr);gap:0 7px}
 .agenda-time{font-size:11px}
}
/* Shared workspace */
:root{--sea:#19796d;--gold:#d49735;--coral:#cd5848;--stone:#91a7b1;--blue:#5479ba;--now:#bc4f29}
html[data-theme=dark]{--sea:#68ceba;--gold:#f7bf66;--coral:#f1947f;--now:#ffa36f}
.theme-changing *{transition:none !important}
body{background:var(--bg);font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
h1,.page-head h1{font:650 34px/1.16 system-ui;letter-spacing:-.045em}
.page-head{margin-bottom:24px}
.page-head .eyebrow,.eyebrow,.nav-label{font:600 11px/1.5 system-ui;letter-spacing:.09em;text-transform:uppercase}
.page-head .eyebrow{margin-bottom:7px;color:var(--muted)}
.page-head .muted{font-size:14px;line-height:1.55}
.panel,.stat,.connector-card,li.row{border-radius:12px;box-shadow:none}
.panel .panel-head h2,.panel>h2{margin:0;white-space:normal;font:600 17px/1.4 system-ui;text-transform:none;letter-spacing:-.025em;color:var(--text)}
.panel-head h2 a{color:inherit;text-decoration:none}
.panel-head h2 a:hover{text-decoration:underline}
.panel-head h2 .icon,.review-title .icon{color:var(--accent);margin-right:9px}
.panel-head .muted,.panel-link,.head-link,.queue-meta,.agent-time,.agenda-meta,.budget-note{font:13px/1.45 system-ui;letter-spacing:0}
.panel-link,.head-link{color:var(--accent);font-weight:550}
button.task-check{min-height:24px}
.theme-opt{min-width:34px}
.skip:focus{z-index:30}
[id]{scroll-margin-top:18px}
.review-title{font:600 14px system-ui;margin:18px 0 8px}
li.row[data-run]{padding:22px;margin:14px 0;background:var(--panel);border:1px solid var(--border)}
li.row[data-run].sel{border-color:var(--accent);box-shadow:inset 4px 0 var(--accent)}
li.row[data-run] h3{font:600 20px system-ui}
li.row[data-run] button{border-radius:8px;min-height:40px}
li.row[data-run] button[value=approve]{background:var(--accent);color:var(--on-accent)}
@media(min-width:901px){
 body{grid-template-columns:222px minmax(0,1fr)}
 main{max-width:1300px;padding:32px clamp(26px,3.6vw,60px) 70px}
 header.top{width:222px;padding:26px 14px 16px;background:#112f31;color:#f3faf7;--text:#f3faf7;--muted:#d0e0dc;--faint:#a0bcb8;--accent:#9ce5d2;--nav-active:#245153;--hover:#1e4042;--border:#36595a;--ok:#7ad6ad}
 .brand,.brand:hover{color:#fff;font:600 20px system-ui;letter-spacing:-.04em}
 .brand-mark{background:#a5e9cd;color:#17393a;border-radius:10px}
 header.top nav a{font-size:14px;min-height:37px;border-radius:7px}
 header.top nav a .nav-icon{width:18px;height:18px}
 .nav-label{padding-top:18px;font-size:10px}
 .theme-switch .theme-opt{color:var(--muted)}
}
/* Daily workspace */
.day-tools,.day-tools button,.hours,.legend,.legend span,.setup-list a{display:flex;align-items:center;gap:10px}
.day-tools{margin-bottom:24px;border-bottom:1px solid var(--border);padding-bottom:18px}
.day-tools>span{margin-right:auto;font:600 18px system-ui;letter-spacing:-.03em}
.day-tools button,.day-tools>a{font:550 13px/20px system-ui;padding:9px 15px;border-radius:8px;text-decoration:none;box-shadow:none}
.day-tools button{display:none;background:var(--panel);color:var(--muted);border:1px solid var(--border)}
.js .day-tools button{display:flex}
.day-tools>a{background:var(--accent);color:var(--on-accent);white-space:nowrap}
.day-tools>a:hover{background:var(--accent-strong)}
.day-tools button:hover{border-color:var(--accent)}
.today-head{margin:0 0 22px}
.today-head .day-copy h1{font:500 clamp(36px,3.6vw,48px)/1.1 var(--serif);letter-spacing:-.045em;margin:6px 0}
.day-copy p.eyebrow{color:var(--accent)}
.hero.hero-v3{padding:0;gap:0;background:var(--panel);border:1px solid var(--border);border-radius:14px;overflow:hidden;margin-bottom:20px;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr);align-items:center}
.hero.hero-v3 .hero-main,.hero.hero-v3 .hero-side{padding:22px 26px;min-width:0;gap:0}
.hero.hero-v3 .hero-main .eyebrow,.hero.hero-v3 .hero-side>.eyebrow{margin:0 0 9px;color:var(--muted)}
.hero.hero-v3 .hero-time{font:600 27px/1 system-ui;margin:0 0 8px;gap:12px;flex-wrap:wrap}
.hero.hero-v3 .hero-time span{font:550 12px system-ui;letter-spacing:0}
.hero.hero-v3 .hero-title{font:600 21px/1.3 system-ui;letter-spacing:-.025em;overflow-wrap:anywhere;text-transform:none}
.hero.hero-v3 .hero-meta{font-size:13px}
.hero.hero-v3 .focus-card{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:5px 12px;background:var(--panel-2);padding:15px 18px;border:0;border-left:3px solid var(--sea);border-radius:6px;box-shadow:none}
.hero.hero-v3 .focus-card:hover{background:var(--accent-soft)}
.focus-kicker{font:600 11px system-ui;letter-spacing:.05em}
.focus-label{font:600 16px/1.4 system-ui}
.focus-go{grid-column:2;grid-row:1/3;align-self:center;margin:0;font:600 13px system-ui;color:var(--accent)}
.hero.hero-v3 .hero-foot{margin:0;border-bottom:0}
.hero.hero-v3 .hero-stat:nth-child(n){justify-content:center;align-items:center;gap:9px;padding:13px 6px}
.hero.hero-v3 .hero-stat strong{font:600 19px system-ui}
.hero.hero-v3 .hero-stat span{font:500 13px system-ui;letter-spacing:0;text-transform:none;color:var(--muted)}
.hero.hero-v3 .hero-stat:hover{background:var(--panel-2)}
.cols{gap:20px;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr)}
.col{gap:20px}
.agenda-row:target{background:var(--accent-soft);outline:2px solid var(--accent);border-radius:7px}
.setup-list{display:flex;flex-wrap:wrap;gap:10px}
.setup-list a{padding:9px 12px;background:var(--panel-2);border-radius:7px;text-decoration:none;font-weight:550}
.setup-list a:hover{background:var(--accent-soft)}
.report-period{margin:0 0 8px;font-size:13px;color:var(--muted)}
#close-search{position:absolute;right:8px;top:7px;width:34px;padding:0;font-size:20px}
#palette-q{padding-right:52px}
#palette-results li[data-href]{cursor:pointer;overflow-wrap:anywhere}
#palette-results li[data-href]:hover{background:var(--hover)}
#capture{margin:0 0 18px}
.queue-item,.inbox-queue .queue-item{background:var(--panel);box-shadow:none;border-radius:8px}
a.queue-item:hover{background:var(--panel-2)}
.queue-item .queue-cta,.focus-kicker,.badge,.task-meta,.mini-stat span{font:550 12px/1.4 system-ui;letter-spacing:0}
.queue-item .queue-cta{color:var(--accent)}
.queue-title,.agenda-title,.task-title,.agent-title{font:550 15px/1.45 system-ui}
.queue-item .queue-main{min-width:0}
.agenda-row.is-next .agenda-dot{background:var(--sea)}
.hero.hero-v3 .hero-main .hero-title{color:var(--text)}
/* Local clock and categorical charts */
.dayline{grid-column:1/-1;min-width:0;padding:0 24px 16px;color:var(--muted)}
.dayline svg{display:block;width:100%;color:var(--line)}
.hours{justify-content:space-between;font:12px var(--mono);margin-bottom:5px}
.dayline rect{fill:var(--sea)}
.dayline a:hover rect,.dayline a:focus rect{fill:var(--now);stroke:var(--text);stroke-width:3}
.legend{flex-wrap:wrap;gap:6px 18px;font:13px/1.45 system-ui;color:var(--muted);margin-top:8px}
.legend span{gap:7px}
.legend b{color:var(--text);font-weight:600}
.key{width:9px;height:9px;border-radius:3px;background:currentColor;flex:none}
.key.live{color:var(--now);width:3px}
.breakdown{margin:0 0 20px;font:600 14px system-ui;color:var(--text)}
.strip{background:var(--panel);border:1px solid var(--border);padding:18px 22px;border-radius:12px;display:flex;flex-direction:column-reverse;gap:14px}
.strip svg{height:9px;width:100%;border-radius:5px;fill:currentColor}
.ring{display:flex;align-items:center;gap:20px}
.ring svg{width:86px;flex:none}
.ring circle{stroke:currentColor;stroke-width:11;fill:none}
.ring text{font:600 25px system-ui;fill:var(--text)}
.col-side .ring .legend{display:grid}
.sea{color:var(--sea)}.gold{color:var(--gold)}.coral{color:var(--coral)}.stone{color:var(--stone)}.blue{color:var(--blue)}
@media(max-width:1100px){.cols{grid-template-columns:minmax(0,1fr)}}
@media(max-width:900px){[id]{scroll-margin-top:125px}}
@media(max-width:700px){
 .day-tools{gap:7px;margin-bottom:16px;padding-bottom:14px}
 .day-tools button,.day-tools>a{font-size:13px;padding:8px 11px}
 .day-tools kbd{display:none}
 .hero.hero-v3{grid-template-columns:minmax(0,1fr)}
 .hero.hero-v3 .hero-main,.hero.hero-v3 .hero-side{padding:18px}
 .hero.hero-v3 .hero-side{padding-top:0}
 .dayline{padding:0 16px 15px}
 .hero.hero-v3 .hero-foot{grid-template-columns:repeat(2,minmax(0,1fr));border-top:0}
 .hero.hero-v3 .hero-stat:nth-child(n){border-top:1px solid var(--border);padding:10px 4px}
 .hero.hero-v3 .hero-stat:nth-child(odd){border-left:0}
 .panel{padding:18px}
 .ring{gap:12px}
 .ring svg{width:70px}
}
@media (prefers-reduced-motion: reduce){*{transition:none !important;animation:none !important}}
"""


_THEME_JS = """
(function () {
  var key = "daythread-theme";
  var root = document.documentElement;
  var media = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  function resolve(mode) {
    return mode === "dark" || (mode === "auto" && media && media.matches) ? "dark" : "light";
  }
  function sync(mode) {
    root.setAttribute("data-theme", resolve(mode));
    root.setAttribute("data-theme-mode", mode);
    var options = document.querySelectorAll("[data-theme-option]");
    for (var i = 0; i < options.length; i += 1) {
      options[i].setAttribute(
        "aria-pressed",
        options[i].getAttribute("data-theme-option") === mode ? "true" : "false"
      );
    }
  }
  function apply(mode, persist) {
    // Switch foregrounds and surfaces in the same frame.
    if (document.body) {
      root.classList.add("theme-changing");
      requestAnimationFrame(function () {
        requestAnimationFrame(function () { root.classList.remove("theme-changing"); });
      });
    }
    sync(mode);
    if (persist) {
      try { localStorage.setItem(key, mode); } catch (err) {}
    }
  }
  var saved = "auto";
  try { saved = localStorage.getItem(key) || "auto"; } catch (err) {}
  if (saved !== "light" && saved !== "dark") { saved = "auto"; }
  apply(saved, false);
  root.classList.add("js");
  document.addEventListener("DOMContentLoaded", function () {
    sync(root.getAttribute("data-theme-mode") || "auto");
    var options = document.querySelectorAll("[data-theme-option]");
    for (var i = 0; i < options.length; i += 1) {
      options[i].addEventListener("click", function () {
        apply(this.getAttribute("data-theme-option"), true);
      });
    }
    if (media) {
      var onChange = function () {
        if (root.getAttribute("data-theme-mode") === "auto") { apply("auto", false); }
      };
      if (media.addEventListener) { media.addEventListener("change", onChange); }
      else if (media.addListener) { media.addListener(onChange); }
    }
  });
})();
"""


_THEME_SWITCH = (
    '<div class="theme-switch" role="group" aria-label="Theme">'
    '<button type="button" class="theme-opt" data-theme-option="auto" aria-pressed="true"'
    ' title="Match system" aria-label="Match system theme">'
    '<svg viewBox="0 0 16 16" aria-hidden="true" focusable="false">'
    '<circle cx="8" cy="8" r="5.6" fill="none" stroke="currentColor" stroke-width="1.4"/>'
    '<path d="M8 2.4a5.6 5.6 0 0 1 0 11.2z" fill="currentColor"/></svg></button>'
    '<button type="button" class="theme-opt" data-theme-option="light" aria-pressed="false"'
    ' title="Light" aria-label="Light theme">'
    '<svg viewBox="0 0 16 16" aria-hidden="true" focusable="false">'
    '<circle cx="8" cy="8" r="3" fill="none" stroke="currentColor" stroke-width="1.3"/>'
    '<path d="M8 1v1.6M8 13.4V15M1 8h1.6M13.4 8H15M3.05 3.05l1.13 1.13'
    'M11.82 11.82l1.13 1.13M12.95 3.05l-1.13 1.13M4.18 11.82l-1.13 1.13"'
    ' stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/></svg></button>'
    '<button type="button" class="theme-opt" data-theme-option="dark" aria-pressed="false"'
    ' title="Dark" aria-label="Dark theme">'
    '<svg viewBox="0 0 16 16" aria-hidden="true" focusable="false">'
    '<path d="M13.2 9.6A5.6 5.6 0 0 1 6.4 2.8a5.6 5.6 0 1 0 6.8 6.8z"'
    ' fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/></svg></button>'
    "</div>"
)


_PWA_MANIFEST = {
    "name": "Daythread", "short_name": "Daythread",
    "description": "Daythread: local-first, auditable personal agent.",
    "start_url": "/ui", "scope": "/ui", "display": "standalone",
    "background_color": "#f4ede1", "theme_color": "#f4ede1",
    "icons": [{"src": "/ui/icon.svg", "sizes": "any", "type": "image/svg+xml",
               "purpose": "any"}],
}
# The static web-app manifest; same-origin paths only, no remote URL.
_PWA_MANIFEST_JSON = json.dumps(_PWA_MANIFEST, ensure_ascii=False, sort_keys=True)

_PWA_ICON = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">'
    '<rect width="64" height="64" rx="14" fill="#221a11"/>'
    '<path d="M18 46 46 18" stroke="#f4ede1" stroke-width="6" stroke-linecap="round"/>'
    '<circle cx="18" cy="46" r="7" fill="#ab4326"/>'
    '<circle cx="46" cy="18" r="7" fill="#ab4326"/></svg>\n'
)


_UI_SW_JS = """/* Daythread UI shell worker (#107): caches only /ui/offline. */
var CACHE = 'daythread-ui-v1';
self.addEventListener('install', function (event) {
  event.waitUntil(caches.open(CACHE).then(function (cache) {
    return cache.addAll(['/ui/offline']); }));
});
self.addEventListener('activate', function (event) {
  event.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function (key) {
      return key.indexOf('daythread-ui-') === 0 && key !== CACHE;
    }).map(function (key) { return caches.delete(key); })); })
    .then(function () { return self.clients.claim(); }));
});
self.addEventListener('fetch', function (event) {
  var request = event.request, url = new URL(request.url);
  if (request.method !== 'GET' || request.mode !== 'navigate') { return; }
  if (url.origin !== self.location.origin) { return; }
  if (url.pathname !== '/ui' && url.pathname.indexOf('/ui/') !== 0) { return; }
  event.respondWith(fetch(request).catch(function () {
    return caches.match('/ui/offline').then(function (cached) {
      return cached || new Response('Daythread is offline and no offline shell is cached.',
        {status: 503, headers: {'Content-Type': 'text/plain; charset=utf-8'}});
    }); }));
});
"""

_PWA_INSTALL_BUTTON = (
    '<button type="button" class="head-link" data-pwa-install hidden>Install app</button>'
)
_PWA_JS = """
(function () {
  if (document.querySelector('[data-offline-banner]')) { return; }
  var button = document.querySelector('[data-pwa-install]'), deferred = null;
  function hide() { if (button) { button.hidden = true; } }
  window.addEventListener('beforeinstallprompt', function (event) {
    event.preventDefault(); deferred = event;
    if (button) { button.hidden = false; }
  });
  window.addEventListener('appinstalled', function () { deferred = null; hide(); });
  if (button) {
    button.addEventListener('click', function () {
      if (!deferred) { hide(); return; }
      var event = deferred; deferred = null;
      event.prompt(); hide();
    });
  }
  document.addEventListener('DOMContentLoaded', function () {
    if ('serviceWorker' in navigator && window.isSecureContext) {
      try { navigator.serviceWorker.register('/ui-sw.js', {scope: '/ui'}).catch(function () {}); }
      catch (err) {}
    }
  });
})();
"""

_OFFLINE_JS = """
(function () {
  var list = document.querySelector('[data-offline-brief]');
  var updated = document.querySelector('[data-offline-updated]');
  var retry = document.querySelector('[data-offline-retry]');
  function empty() {
    var li = document.createElement('li');
    li.textContent = 'No saved brief yet. Open Daythread while online to keep the last brief here.';
    list.appendChild(li); }
  if (retry) { retry.addEventListener('click', function () { window.location.reload(); }); }
  var snapshot = null;
  try {
    var raw = localStorage.getItem('daythread-last-brief');
    if (raw) { snapshot = JSON.parse(raw); }
  } catch (err) { snapshot = null; }
  if (!snapshot || typeof snapshot !== 'object' || !Array.isArray(snapshot.items) ||
      !snapshot.items.length) { empty(); return; }
  if (updated && snapshot.savedAt) { updated.textContent = String(snapshot.savedAt); }
  snapshot.items.forEach(function (item) {
    if (!item || typeof item !== 'object') { return; }
    var li = document.createElement('li'), when = document.createElement('span');
    var title = document.createElement('span');
    when.className = 'muted';
    when.textContent = item.when ? String(item.when) + ' · ' : '';
    title.textContent = item.title ? String(item.title) : '';
    li.appendChild(when); li.appendChild(title); list.appendChild(li); });
  if (!list.children.length) { empty(); }
})();
"""


def offline_page(page_nonce: str) -> str:
    """The static offline shell: no token, no CSRF, no form and no network call."""
    body = (
        '<section class="panel" aria-labelledby="offline-title"><h1 id="offline-title">'
        'Offline</h1><div class="card warning" role="status" data-offline-banner>'
        "<strong>You are offline.</strong> Showing the last brief saved in this browser; "
        "it may be stale. Last updated: <span data-offline-updated>unknown</span></div>"
        '<p class="muted">The local Daythread server is unreachable. This page is the '
        "static offline shell and cannot load or change anything.</p>"
        '<ul class="plain" data-offline-brief></ul>'
        '<button type="button" data-offline-retry>Try again</button>'
        "</section>")
    return _shell("Offline", page_nonce, body, {}, _OFFLINE_JS, embed_token=None)


def _script_payload(value: Any) -> str:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return text.replace("<", "\\u003c").replace(">", "\\u003e")


_EMBED_OFF_NOTICE = (
    '<details class="token-note" data-embed-token-off>'
    "<summary>Local mode · API bearer token is not embedded in this page</summary>"
    "<p>Token embedding is off (<code>api.ui_embed_token=0</code>): this page does "
    "not carry the API bearer token. To load a session that embeds it, run "
    "<code>dt ui --embed-token</code> or set <code>api.ui_embed_token=1</code> "
    "first; that opt-in puts the token in the page and may leave it in browser "
    "history and caches.</p>"
    "</details>\n"
)

_EMBED_ON_WARNING = (
    '<div class="card warning" role="alert" data-embed-token-warning>'
    "<strong>Operator opt-in: this page embeds the API bearer token.</strong> "
    "The token is visible in the page source and may be retained in browser "
    "history, caches, or a saved copy. Any local process that can read this "
    "response can use it. Set <code>api.ui_embed_token=0</code> and restart "
    "<code>dt ui</code> to turn this off."
    "</div>\n"
)

_AUTH_JS = """
const TOKEN = __TOKEN__;
window.DAYTHREAD_TOKEN = TOKEN;
window.daythreadApi = function (path, options) {
  options = options || {};
  options.headers = Object.assign({}, options.headers || {}, {
    Authorization: 'Bearer ' + TOKEN
  });
  return fetch(path, options).then(function (response) {
    if (!response.ok) {
      return response.text().then(function (text) {
        throw new Error(text || ('HTTP ' + response.status));
      });
    }
    return response.json();
  });
};
"""


def _embed_banner(embed_token: Optional[str]) -> str:
    """The visible statement for the chosen token mode; never contains the token."""
    return _EMBED_ON_WARNING if embed_token is not None else _EMBED_OFF_NOTICE


_LOGO = (
    '<svg width="18" height="18" viewBox="0 0 18 18" fill="none" '
    'aria-hidden="true"><path d="M4 14 14 4" stroke="currentColor" '
    'stroke-width="2" stroke-linecap="round"/><circle cx="4" cy="14" r="2.4" '
    'fill="currentColor"/><circle cx="14" cy="4" r="2.4" fill="currentColor"/>'
    "</svg>"
)

_NAV = (
    (
        "Workspace",
        (
            ("Today", "/ui"),
            ("Ask", "/ui/ask"),
            ("Inbox", "/ui/inbox"),
            ("Tasks", "/ui/tasks"),
            ("Calendar", "/ui/calendar"),
            ("Runs", "/ui/runs"),
        ),
    ),
    (
        "Review",
        (
            ("Approvals", "/ui/approvals"),
            ("Commitments", "/ui/commitments"),
            ("Conflicts", "/ui/conflicts"),
        ),
    ),
    (
        "Knowledge",
        (
            ("Memory", "/ui/facts"),
            ("Proactivity", "/ui/proactivity"),
        ),
    ),
    (
        "System",
        (
            ("Connections", "/ui/connections"),
            ("Trust", "/ui/trust"),
            ("System health", "/ui/system"),
        ),
    ),
)


_NAV_ICONS = {
    "Today": "today",
    "Ask": "agent",
    "Inbox": "inbox",
    "Tasks": "tasks",
    "Calendar": "calendar",
    "Runs": "runs",
    "Approvals": "approvals",
    "Commitments": "commitments",
    "Conflicts": "conflicts",
    "Memory": "memory",
    "Proactivity": "proactivity",
    "Connections": "connections",
    "Trust": "trust",
    "System health": "trust",
}


def _nav_links(active: str) -> str:
    groups = []
    for label, items in _NAV:
        links = "".join(
            '<a href="{href}"{current}>{icon}<span>{name}</span></a>'.format(
                href=esc(href),
                current=' aria-current="page"' if name == active else "",
                icon=_icon(_NAV_ICONS.get(name, "arrow"), css="nav-icon"),
                name=esc(name),
            )
            for name, href in items
        )
        groups.append(
            '<span class="nav-label">{}</span>{}'.format(esc(label), links)
        )
    return "".join(groups)


def _shell(
    title: str,
    page_nonce: str,
    body: str,
    payload: Any,
    script: str,
    embed_token: Optional[str] = None,
) -> str:
    auth_script = ""
    if embed_token is not None:
        auth_script = _AUTH_JS.replace("__TOKEN__", _script_payload(embed_token))
    active = "Runs" if title.startswith("Run ") else title
    return (
        '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="description" content="Daythread: local-first, auditable personal agent.">\n'
        '<link rel="manifest" href="/ui/manifest.webmanifest">\n'
        '<link rel="icon" type="image/svg+xml" href="/ui/icon.svg">\n'
        '<meta name="theme-color" content="#f4ede1" media="(prefers-color-scheme: light)">\n'
        '<meta name="theme-color" content="#14100b" media="(prefers-color-scheme: dark)">\n'
        "<title>{title} · Daythread</title>\n"
        '<script nonce="{nonce}">{theme_js}</script>\n'
        '<style nonce="{nonce}">{css}</style>\n</head>\n<body>\n'
        '<a class="skip" href="#main">Skip to content</a>\n'
        '<header class="top"><a class="brand" href="/ui" aria-label="Daythread home">'
        '<span class="brand-mark">{logo}</span><span>Daythread</span></a><nav>{nav}</nav>'
        '{theme_switch}{install}'
        '<div class="rail-foot"><span class="pulse" aria-hidden="true"></span>'
        "Daythread · Workspace</div></header>\n"
        '<main id="main">\n{body}\n</main>\n'
        '<script type="application/json" id="dt-data" nonce="{nonce}">{payload}</script>\n'
        '<script nonce="{nonce}">{script}</script>\n</body>\n</html>\n'
    ).format(
        title=esc(title),
        nonce=esc(page_nonce),
        css=_CSS,
        body=body,
        payload=_script_payload(payload),
        script=auth_script + _COPY_TRACE_SCRIPT + _PWA_JS + script,
        logo=_LOGO,
        nav=_nav_links(active),
        theme_js=_THEME_JS,
        theme_switch=_THEME_SWITCH,
        install=_PWA_INSTALL_BUTTON,
    )


_TODAY_JS = """
(function () {
  var data = JSON.parse(document.getElementById('dt-data').textContent);
  try {
    if (data.offline && data.offline.date) {
      localStorage.setItem("daythread-last-brief", JSON.stringify({
        savedAt: new Date().toISOString(), date: data.offline.date,
        items: data.offline.items}));
    }
  } catch (err) {}
  var dialog = document.getElementById('palette');
  var input = document.getElementById('palette-q');
  var list = document.getElementById('palette-results');
  function matches(query, text) {
    query = query.toLowerCase();
    text = text.toLowerCase();
    var i = 0;
    for (var c = 0; c < text.length && i < query.length; c++) {
      if (text[c] === query[i]) { i++; }
    }
    return i === query.length;
  }
  function render(query) {
    input.removeAttribute('aria-activedescendant');
    list.innerHTML = '';
    var rows = data.palette.filter(function (item) {
      return matches(query, item.kind + ' ' + item.label);
    });
    if (!rows.length) { list.textContent = 'No matches'; }
    rows.slice(0, 8).forEach(function (item, index) {
      var li = document.createElement('li');
      li.id = 'choice-' + index;
      li.setAttribute('role', 'option');
      if (!index) { input.setAttribute('aria-activedescendant', li.id); }
      li.textContent = item.kind + ' · ' + item.label;
      li.setAttribute('aria-selected', index === 0 ? 'true' : 'false');
      li.dataset.href = item.href;
      list.appendChild(li);
    });
  }
  function open() {
    if (dialog.open) { return; }
    dialog.showModal();
    input.value = '';
    render('');
    input.focus();
  }
  var trigger = document.getElementById('find-day');
  trigger.addEventListener('click', open);
  var capture = document.getElementById('capture');
  var entry = document.getElementById('new-entry');
  entry.setAttribute('aria-controls', 'capture');
  entry.setAttribute('aria-expanded', 'false');
  document.querySelectorAll('a[href="/ui/tasks#new-task"]').forEach(function (link) {
    link.addEventListener('click', function (event) {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) { return; }
      event.preventDefault();
      capture.hidden = link === entry && !capture.hidden;
      entry.setAttribute('aria-expanded', String(!capture.hidden));
      if (!capture.hidden) { document.getElementById('task-title').focus(); }
    });
  });
  document.getElementById('close-search').addEventListener('click', function () {
    dialog.close();
  });
  if (!/Mac/.test(navigator.platform)) { trigger.querySelector('kbd').textContent = 'Ctrl K'; }
  dialog.addEventListener('click', function (event) {
    if (event.target === dialog) { dialog.close(); }
  });
  list.addEventListener('click', function (event) {
    var row = event.target.closest('li[data-href]');
    if (row) { window.location.href = row.dataset.href; }
  });
  document.addEventListener('keydown', function (event) {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      open();
      return;
    }
    if (!dialog.open || event.target !== input || event.isComposing) { return; }
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      var rows = Array.from(list.querySelectorAll('li[data-href]'));
      if (!rows.length) { return; }
      var current = rows.findIndex(function (row) { return row.getAttribute('aria-selected') === 'true'; });
      var next = (current + (event.key === 'ArrowDown' ? 1 : -1) + rows.length) % rows.length;
      rows.forEach(function (row, i) { row.setAttribute('aria-selected', String(i === next)); });
      input.setAttribute('aria-activedescendant', rows[next].id);
      rows[next].scrollIntoView({block: 'nearest'});
    }
    if (event.key === 'Escape') { dialog.close(); }
    if (event.key === 'Enter') {
      var selected = list.querySelector('li[aria-selected="true"]');
      if (selected) { window.location.href = selected.dataset.href; }
    }
  });
  input.addEventListener('input', function () { render(input.value); });
})();
"""

_APPROVALS_JS = """
(function () {
  var rows = Array.prototype.slice.call(document.querySelectorAll('li[data-run]'));
  if (!rows.length) { return; }
  var index = 0;
  function select(next) {
    index = Math.max(0, Math.min(rows.length - 1, next));
    rows.forEach(function (row, i) { row.classList.toggle('sel', i === index); });
    rows[index].focus();
  }
  function decide(decision) {
    if (index < 0) { return; }
    var form = rows[index].querySelector('form');
    form.querySelector('input[name="decision"]').value = decision;
    form.submit();
  }
  document.addEventListener('keydown', function (event) {
    if (event.repeat || event.ctrlKey || event.metaKey || event.altKey) { return; }
    var key = event.key;
    if (key === 'j') { event.preventDefault(); select(index + 1); }
    else if (key === 'k') { event.preventDefault(); select(index - 1); }
    else if (key === 'a') { event.preventDefault(); decide('approve'); }
    else if (key === 'r') { event.preventDefault(); decide('reject'); }
  });
  var requested = document.getElementById(location.hash.slice(1));
  var target = rows.indexOf(requested);
  if (location.hash && target < 0) {
    rows.forEach(function (row) { row.classList.remove('sel'); });
    index = -1;
  } else {
    select(Math.max(0, target));
  }
})();
"""


def _controls_banner(conn) -> str:
    """The freeze/safe-mode banner: shown while active, never dismissible.

    A kill switch the page can hide is not a kill switch; the only way to make
    this disappear is `dt unfreeze` or `dt safe-mode off` (#357/#358).
    """
    try:
        state = controls.status(conn)
        auto = controls.auto_freeze_status(conn)
    except Exception:  # noqa: BLE001 - the page must render without controls
        return ""
    lines = []
    if state.get("safe_mode"):
        lines.append("Safe mode: local-only, external actions refused.")
    last = auto.get("last") or {}
    for freeze in state.get("freezes", []):
        trigger = controls.auto_freeze_trigger(freeze.get("reason"))
        if trigger is None:
            lines.append(
                "Frozen ({}): {}".format(freeze["scope"], freeze["reason"])
            )
            continue
        # An automatic freeze says so, with the numbers it saw (#406).  The
        # label is a fixed mapping, never the stored reason.
        line = "{} actions frozen automatically: {}".format(
            str(freeze["scope"]).capitalize(), controls.auto_freeze_label(trigger)
        )
        if last.get("freeze_id") == freeze.get("id") and last.get("observed"):
            unit = "failures" if trigger == "auth_failure" else "openings"
            line += " ({} {} in {} s)".format(
                last["observed"], unit, last["window_seconds"]
            )
        if trigger == "auth_failure":
            line += ". Check API credentials and proxy access logs before unfreezing"
        lines.append(line + ".")
    if not lines:
        return ""
    return (
        '<div class="card" data-controls role="status" aria-live="polite" aria-atomic="true">'
        + "".join("<p>{}</p>".format(esc(line)) for line in lines)
        + '<p class="muted">Clear with <code>dt unfreeze</code> or '
        '<code>dt safe-mode off --yes</code>.</p></div>'
    )


def _outcomes(runs: Sequence[Dict[str, Any]]) -> str:
    groups = {"ok": 0, "warn": 0, "bad": 0, "": 0}
    for run in runs:
        groups[_state_class(str(run.get("state")))] += 1
    return ui_charts.breakdown(
        "Recent runs",
        [(label, groups[key], tone) for key, label, tone in (
            ("ok", "Completed / undone", "sea"),
            ("warn", "In progress / pending", "gold"),
            ("bad", "Stopped / failed", "coral"),
            ("", "Other", "stone"),
        ) if groups[key]],
        ring=True,
    )


def today_page(
    conn, csrf: str, page_nonce: str, embed_token: Optional[str] = None
) -> str:
    view = today_view(conn)
    locale = i18n.resolve_locale(setting=get_setting(conn, "ui.language"))
    report = view["report"]["counts"]
    agenda = view["agenda"]
    tasks = view["tasks"]
    task_counts = view["task_counts"]
    inbox_items = view["inbox"]
    inbox_counts = view["inbox_counts"]
    recent_runs = view["recent_runs"]
    recent_facts = view["recent_facts"]
    connector_items = view["connectors"]
    next_event = view["next_event"]
    connected = [item for item in connector_items if item.get("status") == "connected"]

    waiting_parts = []
    if inbox_counts.get("approval"):
        waiting_parts.append(_count(inbox_counts["approval"], "approval"))
    if inbox_counts.get("human_task"):
        waiting_parts.append(_count(inbox_counts["human_task"], "human task"))
    if inbox_counts.get("conflict"):
        waiting_parts.append(_count(inbox_counts["conflict"], "conflict"))
    if inbox_counts.get("commitment"):
        waiting_parts.append(_count(inbox_counts["commitment"], "commitment"))
    for badge, label in (("overdue", "overdue"), ("today", "due today")):
        count = sum(item["kind"] == "task" and item["badge"] == badge for item in inbox_items)
        if count:
            waiting_parts.append(f'{_count(count, "task")} {label}')
    waiting = _sentence(waiting_parts)
    waiting_total = len(inbox_items)
    summary = (
        "{} {} you.".format(waiting, "needs" if waiting_total == 1 else "need")
        if waiting
        else "Nothing is waiting on you."
    )
    if task_counts["open"] and not waiting:
        summary += " {} open task{}.".format(
            task_counts["open"], "" if task_counts["open"] == 1 else "s"
        )

    focus = view["actions"][0] if view["actions"] else None
    if focus is not None:
        focus_card = (
            '<a class="focus-card" data-action href="{href}">'
            '<span class="focus-kicker">{kind}</span>'
            '<span class="focus-label">{label}</span>'
            '<span class="focus-go">Open <span aria-hidden="true">→</span></span></a>'
        ).format(
            href=esc(focus["href"]),
            kind=esc(focus["kind"]),
            label=esc(focus["label"]),
        )
    else:
        focus_card = '<p class="empty focus-empty">Nothing waiting. Enjoy the quiet.</p>'

    if next_event:
        hero_time = '<p class="hero-time">{}<span>{}</span></p>'.format(
            esc(next_event["when"]), esc(next_event["countdown"])
        )
        hero_title = '<h2 class="hero-title">{}</h2>'.format(
            esc(next_event["title"])
        )
        hero_meta = '<p class="hero-meta">{}</p>'.format(esc(next_event["meta"]))
        hero_class = "hero"
    elif agenda and all(row.get("all_day") for row in agenda):
        hero_time = ""
        title = (
            "All-day event today"
            if len(agenda) == 1
            else "All-day events today"
        )
        hero_title = '<h2 class="hero-title">{}</h2>'.format(title)
        hero_meta = '<p class="hero-meta">No timed events left today.</p>'
        hero_class = "hero hero-clear"
    else:
        hero_time = ""
        hero_title = '<h2 class="hero-title">No upcoming events</h2>'
        hero_meta = (
            '<p class="hero-meta">Your schedule is clear for the rest of today.</p>'
            if agenda else
            '<p class="hero-meta"><a href="/ui/connections">Manage calendar sources →</a></p>'
        )
        hero_class = "hero hero-clear"

    hero = (
        '<section class="{cls} hero-v3" aria-labelledby="next-up">'
        '<div class="hero-main"><p class="eyebrow" id="next-up">Next up</p>'
        "{when}{title}{meta}</div>"
        '<div class="hero-side"><p class="eyebrow">Next action</p>{focus}</div>'
        '{line}<div class="hero-foot">'
        '<a class="hero-stat" href="#schedule"><strong>{events}</strong>'
        "<span>{events_label}</span></a>"
        '<a class="hero-stat" href="#queue"><strong>{needs}</strong>'
        "<span>{needs_label}</span></a>"
        '<a class="hero-stat" href="#tasks"><strong>{tasks}</strong>'
        "<span>{tasks_label}</span></a>"
        '<a class="hero-stat" href="/ui/runs"><strong>{runs}</strong>'
        "<span>{runs_label}</span></a>"
        "</div></section>"
    ).format(
        cls=hero_class,
        when=hero_time,
        title=hero_title,
        meta=hero_meta,
        focus=focus_card,
        line=ui_charts.dayline(agenda, datetime.now().astimezone()),
        events=len(agenda),
        events_label="event" if len(agenda) == 1 else "events",
        needs=waiting_total,
        needs_label="needs you" if waiting_total == 1 else "need you",
        tasks=task_counts["open"],
        tasks_label="open task" if task_counts["open"] == 1 else "open tasks",
        runs=len(recent_runs),
        runs_label="recent run" if len(recent_runs) == 1 else "recent runs",
    )

    agenda_rows = []
    for index, row in enumerate(agenda):
        is_next = bool(
            next_event
            and row["when"] == next_event["when"]
            and row["title"] == next_event["title"]
        )
        agenda_rows.append(
            '<li id="event-{index}" tabindex="-1" class="agenda-row{next}">'
            '<span class="agenda-time">{when}</span>'
            '<span class="agenda-rail" aria-hidden="true">'
            '<span class="agenda-dot"></span></span>'
            '<span class="agenda-body"><span class="agenda-title">{title}</span>'
            '<span class="agenda-meta">{meta}</span></span></li>'.format(
                index=index,
                next=" is-next" if is_next else "",
                when=esc(row["when"]),
                title=esc(row["title"]),
                meta=esc(row["meta"]),
            )
        )

    task_rows = []
    for task in tasks:
        task_rows.append(_task_row(task, csrf, "/ui"))

    queue_rows = []
    for item in inbox_items[:6]:
        queue_rows.append(
            '<li><a class="queue-item" data-{kind}="{id}" href="{href}">'
            '<span class="badge {tone}">{badge}</span>'
            '<span class="queue-main"><span class="queue-title">{title}</span>'
            '<span class="queue-meta">{meta}</span></span>'
            '<span class="queue-cta">{cta} →</span></a></li>'.format(
                kind=item["kind"],
                id=esc(item["id"]),
                href=esc(item["href"]),
                tone=esc(item["tone"] or "tag"),
                badge=esc(item["badge"]),
                title=esc(item["title"]),
                meta=esc(item["meta"]),
                cta=esc(item["cta"]),
            )
        )

    agent_rows = []
    for run in recent_runs[:4]:
        state = str(run.get("state") or "unknown")
        agent_rows.append(
            '<li class="agent-row">'
            '<span class="badge {cls}">{state}</span>'
            '<span class="agent-main">'
            '<a class="agent-title" href="/ui/runs/{id}" title="{intent}">{intent}</a>'
            '<span class="agent-time">{when}</span></span></li>'.format(
                cls=esc(_state_class(state)),
                state=esc(_state_label(state)),
                id=esc(run.get("id") or ""),
                intent=esc(
                    runtime.redact_for_display(
                        run.get("intent") or run.get("tool") or "run"
                    )
                ),
                when=esc(_ago(run.get("created_at"))),
            )
        )

    memory_rows = []
    seen_facts = set()
    for fact in recent_facts:
        key = (
            fact.get("subject_id"),
            fact.get("predicate"),
            json.dumps(fact.get("object"), sort_keys=True, default=str),
        )
        if key in seen_facts:
            continue
        seen_facts.add(key)
        memory_rows.append(
            '<li class="memory-row">'
            '<a class="memory-subject" href="/ui/facts/{id}">{subject}</a>'
            '<span class="memory-fact"><span class="memory-predicate">'
            "{predicate}</span> &middot; {value}</span></li>".format(
                id=esc(fact["id"]),
                subject=esc(fact.get("subject_id") or "memory"),
                predicate=esc(fact.get("predicate") or "fact"),
                value=esc(_compact(fact.get("object"), 72)),
            )
        )
        if len(memory_rows) >= 4:
            break

    budget_rows = report["budget"]
    today_budget = next(
        (row for row in budget_rows if row.get("date") == view["date"]),
        {"sent": 0, "max_sent": 3},
    )
    conn_rows = "".join(
        '<li class="conn-row"><span class="dot {dot}" aria-hidden="true"></span>'
        '<span class="conn-name">{name}</span>'
        '<span class="conn-meta">{state}</span></li>'.format(
            dot="ok" if item.get("status") == "connected" else ("bad" if item.get("error") else ""),
            name=esc(item.get("name") or item.get("id") or "connector"),
            state=esc(item.get("status") or "available"),
        )
        for item in connected[:4]
    )

    onboarding = ""
    if (
        not agenda
        and not task_counts["open"]
        and not inbox_items
        and not recent_facts
        and not recent_runs
        and not connected
    ):
        onboarding = (
            '<section class="panel setup" aria-labelledby="setup">'
            '<div class="panel-head"><h2 id="setup">Start here</h2>'
            '</div><ol class="setup-list">'
            '<li><a href="/ui/tasks#new-task">' + _icon("tasks") + 'Add a task</a></li>'
            '<li><a href="/ui/connections">' + _icon("connections") + 'Connect a source</a></li>'
            '<li><a href="/ui/trust">' + _icon("trust") + 'Review permissions</a></li>'
            "</ol></section>"
        )

    parts = [
        '<div class="day-tools"><span>{today}</span>'
        '<button type="button" id="find-day" aria-haspopup="dialog">Search <kbd>⌘ K</kbd></button>'
        '<a id="new-entry" href="/ui/tasks#new-task">＋ New task</a></div>'.format(
            today=esc(i18n.translate("common.today", locale)),
        ),
        '<header class="page-head today-head">'
        '<div class="day-copy"><p class="eyebrow">{eyebrow}</p>'
        "<h1>{greeting}</h1>"
        '<p class="muted">{summary}</p>'
        "</div></header>".format(
            eyebrow=esc(i18n.translate(
                "today.eyebrow", locale,
                day=_day_label(locale=locale),
                clock=_clock_label(),
            )),
            greeting=esc(_greeting(locale=locale)),
            summary=esc(summary),
        ),
        _controls_banner(conn),
        _embed_banner(embed_token) if embed_token is not None else "",
        '<div id="capture" hidden>' + _task_form(csrf, "/ui") + "</div>",
        hero,
        '<div class="cols"><div class="col col-main">',
        onboarding,
        '<section class="panel" data-brief aria-labelledby="schedule">'
        '<div class="panel-head"><h2 id="schedule">'
        + _icon("calendar")
        + esc(i18n.translate("today.brief_badge", locale))
        + "</h2>"
        '<a class="panel-link" href="/ui/calendar">Calendar · {}</a></div>'
        '<ul class="agenda">{}</ul>'
        "{}"
        "</section>".format(
            _count(len(agenda), "event"),
            "".join(agenda_rows)
            or '<li class="muted">{}</li>'.format(
                esc(i18n.translate("today.nothing_scheduled", locale))
            ),
            (
                '<div class="task-block"><div class="panel-head">'
                '<h2 id="tasks">'
                + _icon("tasks")
                + '<a href="/ui/tasks">Open tasks</a></h2>'
                '<span class="muted">{}</span></div>'
                '<ul class="task-list">{}</ul></div>'.format(
                    _count(len(tasks), "task"), "".join(task_rows)
                )
                if tasks
                else '<a class="panel-link" id="tasks" href="/ui/tasks">See all tasks →</a>'
            ),
        ),
        '<section class="panel" aria-labelledby="memory">'
        '<div class="panel-head"><h2 id="memory">' + _icon("memory") + 'Memory</h2>'
        '<a class="panel-link" href="/ui/facts">All facts</a></div>'
        '<ul class="memory-list">{}</ul></section>'.format(
            "".join(memory_rows)
            or '<li class="empty">Nothing learned yet. '
            '<a href="/ui/facts#new-fact">Add a fact</a></li>'
        ),
        '</div><div class="col col-side">',
        '<section class="panel" aria-labelledby="queue">'
        '<div class="panel-head"><h2 id="queue">' + _icon("inbox") + 'Needs you</h2>'
        '<a class="panel-link" href="/ui/inbox">{} · {}</a></div>'
        '<ul class="queue">{}</ul></section>'.format(
            esc(i18n.translate("common.inbox", locale)),
            len(inbox_items),
            "".join(queue_rows)
            or '<li class="empty">Nothing waiting. The agent will pause anything '
            "that needs you.</li>",
        ),
        '<section class="panel" aria-labelledby="agent">'
        '<div class="panel-head"><h2 id="agent">' + _icon("runs") + 'Agent activity</h2>'
        '<a class="panel-link" href="/ui/runs">{} →</a></div>'
        '{}<ul class="agent-list">{}</ul></section>'.format(
            esc(i18n.translate("common.activity", locale)),
            _outcomes(recent_runs),
            "".join(agent_rows)
            or '<li class="empty">No runs yet. Activity appears here with the '
            "intent and outcome.</li>"
        ),
        '<section class="panel" aria-labelledby="proactivity">'
        '<div class="panel-head"><h2 id="proactivity">Proactivity</h2>'
        '<a class="panel-link" href="/ui/proactivity">Report</a></div>'
        '<p class="report-period">This week</p><div class="mini-stats">'
        '<div class="mini-stat"><strong>{}</strong><span>interrupts</span></div>'
        '<div class="mini-stat"><strong>{}</strong><span>deferred</span></div>'
        '<div class="mini-stat"><strong>{}</strong><span>false positives</span></div>'
        "</div>{}"
        '<p class="muted budget-note">{} of {} interrupt budget used today.</p>'
        "</section>".format(
            report["interrupts"],
            report["deferred"]["total"],
            report["false_positives"],
            _meter(
                today_budget.get("sent") or 0,
                today_budget.get("max_sent") or 0,
                "{} of {} interrupts used today".format(
                    today_budget.get("sent") or 0,
                    today_budget.get("max_sent") or 0,
                ),
            ),
            today_budget.get("sent") or 0,
            today_budget.get("max_sent") or 0,
        ),
        '<section class="panel" aria-labelledby="connections">'
        '<div class="panel-head"><h2 id="connections">Connections</h2>'
        '<span class="muted">{}/{}</span></div>'
        '<ul class="conn-list">{}</ul>'
        '<p class="muted conn-note">Read-only status. Tokens stay in the local '
        "vault.</p></section>".format(
            len(connected),
            len(connector_items),
            conn_rows
            or '<li class="empty">No connected sources yet. '
            '<a href="/ui/connections">Connect a calendar or inbox</a>.</li>',
        ),
        "</div></div>",
        '<p class="health-line">health: <span class="health">{}</span></p>'.format(
            esc(view["health"])
        ),
        _embed_banner(None) if embed_token is None else "",
        '<dialog id="palette" aria-label="Command palette">'
        '<button id="close-search" type="button" aria-label="Close search">×</button>'
        '<input id="palette-q" type="search" placeholder="Search open tasks, recent runs and facts, connectors" '
        'aria-label="Search" role="combobox" aria-expanded="true" aria-controls="palette-results" '
        'autocomplete="off"><ul id="palette-results" role="listbox"></ul></dialog>',
    ]
    if embed_token is not None:
        # #105: the page can only open an authenticated stream when it holds a
        # token; with embedding off the banner already says why the panel is
        # absent instead of shipping a client that can only 401.
        parts.append(
            '<p class="muted" id="event-stream-status" data-last="none" '
            'aria-live="polite">Live events: connecting…</p>'
        )
    return _shell(
        "Today",
        page_nonce,
        "\n".join(parts),
        {
            "palette": view["palette"],
            "offline": {"date": view["date"], "items": view["items"]},
        },
        _TODAY_JS + (_EVENTS_JS if embed_token is not None else ""),
        embed_token=embed_token,
    )


_EVENTS_JS = """
(function () {
  var status = document.getElementById('event-stream-status');
  if (!status || !window.DAYTHREAD_TOKEN) { return; }
  var seen = 0;
  function set(text) { status.textContent = text; }
  function connect() {
    var headers = {
      Authorization: 'Bearer ' + window.DAYTHREAD_TOKEN,
      Accept: 'text/event-stream'
    };
    if (seen) { headers['Last-Event-ID'] = String(seen); }
    var path = seen ? '/v1/events?last_event_id=' + seen : '/v1/events';
    fetch(path, {headers: headers, cache: 'no-store'}).then(function (response) {
      if (!response.ok || !response.body || !response.body.getReader) {
        throw new Error('stream ' + response.status);
      }
      set('Live events: connected');
      var reader = response.body.getReader();
      var decoder = new TextDecoder();
      var buffer = '';
      function read() {
        return reader.read().then(function (chunk) {
          if (chunk.done) { return; }
          buffer += decoder.decode(chunk.value, {stream: true});
          var blocks = buffer.split('\\n\\n');
          buffer = blocks.pop();
          blocks.forEach(function (block) {
            var name = 'message';
            var id = '';
            block.split('\\n').forEach(function (line) {
              if (line.indexOf('event: ') === 0) { name = line.slice(7); }
              if (line.indexOf('id: ') === 0) { id = line.slice(4); }
            });
            if (id) { seen = parseInt(id, 10) || 0; }
            if (name === 'heartbeat') { return; }
            status.dataset.last = name;
            if (name === 'resync') { seen = 0; }
            set('Live events: ' + name + (id ? ' #' + id : ''));
          });
          return read();
        });
      }
      return read();
    }).catch(function () {
      set('Live events: reconnecting');
      window.setTimeout(connect, 3000);
    });
  }
  connect();
})();
"""


_COPY_TRACE_SCRIPT = """
document.querySelectorAll("[data-copy]").forEach(function (button) {
  button.addEventListener("click", function () {
    var target = document.getElementById(button.getAttribute("data-copy"));
    if (!target) { return; }
    var text = target.textContent || "";
    function done(ok) {
      var old = button.textContent;
      button.textContent = ok ? "Copied" : "Select and copy";
      button.classList.toggle("is-done", ok);
      window.setTimeout(function () {
        button.textContent = old;
        button.classList.remove("is-done");
      }, 1600);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { done(true); },
        function () { done(false); });
    } else {
      done(false);
    }
  });
});
"""


def _sync_value(value: Any) -> str:
    """One stored value on one line, bounded so a card stays readable."""
    text = "-" if value is None else str(value)
    text = text.replace("\n", " ")
    return text if len(text) <= 160 else text[:157] + "..."

def _sync_conflict_section(conn, csrf: str, include_sensitive: bool) -> str:
    """The sync plane's rows on `/ui/conflicts` (`#82`).

    A separate section, not the same list as the fact clusters: an op that was
    skipped is a different record from rival values already in `facts`, and
    resolving one does not close the other. A row above `normal` sensitivity
    stays locked and offers no button, because the resolve path would refuse it.
    A soft-deleted local row offers only ``keep_local``: ``keep_remote`` is
    refused with ``sync_conflict_tombstoned`` because it would resurrect it.
    """
    try:
        rows = syncops.list_conflicts(conn, include_sensitive=include_sensitive)
    except Exception:
        # A page must still render if the sync tables are unreadable; the API
        # route is where that condition is reported by name.
        return '<h2>Sync conflicts</h2><p class="muted">Sync state is unreadable.</p>'
    cards = []
    for row in rows:
        header = (
            "<p class=\"muted\">{table} \u00b7 {entity} \u00b7 local v{local} vs "
            "remote v{remote} \u00b7 {reason} \u00b7 {sensitivity}</p>"
        ).format(
            table=esc(str(row["entity_table"])),
            entity=esc(str(row["entity_id"])[:16]),
            local=esc(str(row["local_version"])),
            remote=esc(str(row["remote_version"])),
            reason=esc(str(row["reason"])),
            sensitivity=esc(str(row["sensitivity"])),
        )
        if not isinstance(row.get("local"), dict):
            # Three different conditions share the non-dict shape; the
            # sensitivity text is true for exactly one. A missing row has no
            # side to keep and the resolver refuses it (`sync_conflict_gone`),
            # so the page says so instead of offering an opt-in that cannot
            # change it. An erased row is decided already: the erasure wins.
            state = str(row.get("local") or "")
            if state == "locked":
                message = (
                    "Sensitive ({sensitivity}); values stay locked. "
                    '<a href="/ui/conflicts?include_sensitive=1">Review with an '
                    "explicit opt-in</a> before resolving."
                ).format(sensitivity=esc(str(row["sensitivity"])))
            elif state == "missing":
                message = (
                    "No local row exists for this conflict, so it cannot be "
                    "resolved here: there is no side to keep and the resolver "
                    "refuses a row it cannot apply. This is not a sensitivity "
                    "lock, so the opt-in would not change it; a later pull that "
                    "restores the entity brings the row back."
                )
            else:
                message = (
                    "The entity behind this conflict was erased, so neither "
                    "side is shown and it cannot be resolved; the erasure wins."
                )
            cards.append(
                '<li class="card" data-sync-conflict="{id}">{header}'
                '<p class="muted">{message}</p></li>'.format(
                    id=esc(str(row["id"])),
                    header=header,
                    message=message,
                )
            )
            continue
        changed = row["remote"].get("changed") or {}
        cells = []
        for field in sorted(changed):
            if field == "id":
                continue
            cells.append(
                "<tr><td><code>{field}</code></td><td>{local}</td>"
                "<td>{remote}</td></tr>".format(
                    field=esc(field),
                    local=esc(_sync_value(row["local"].get(field))),
                    remote=esc(_sync_value(changed[field])),
                )
            )
        sensitive_hidden = (
            '<input type="hidden" name="include_sensitive" value="1">'
            if include_sensitive and row["sensitivity"] != "normal"
            else ""
        )
        deleted = bool(row["local"].get("deleted_at"))
        modes = ("keep_local",) if deleted else syncops.RESOLVE_MODES
        forms = "".join(
            '<form class="inline" method="post" action="/ui/sync-conflicts/{id}">'
            '<input type="hidden" name="csrf" value="{csrf}">'
            '<input type="hidden" name="mode" value="{mode}">'
            '<input type="hidden" name="expected_local_version" value="{version}">'
            "{sensitive}"
            "<button type=\"submit\">{label}</button></form>".format(
                id=esc(str(row["id"])),
                csrf=esc(csrf),
                mode=mode,
                version=esc(str(row["local_version"])),
                sensitive=sensitive_hidden,
                label="Keep local" if mode == "keep_local" else "Keep remote",
            )
            for mode in modes
        )
        advisory = (
            "The local row is deleted. Keep remote would resurrect it and is "
            "not offered; choose Keep local to record the deletion."
            if deleted
            else "Advisory only: nothing changes until you choose; the choice "
            "closes the row and propagates as a new op."
        )
        cards.append(
            '<li class="card" data-sync-conflict="{id}">{header}'
            '<table class="variants"><thead><tr><th>field</th><th>local</th>'
            "<th>remote</th></tr></thead><tbody>{cells}</tbody></table>"
            '<p class="muted">{advisory}</p>'
            "<div>{forms}</div></li>".format(
                id=esc(str(row["id"])),
                header=header,
                cells="".join(cells) or '<tr><td colspan="3">no fields</td></tr>',
                advisory=advisory,
                forms=forms,
            )
        )
    return (
        "<h2>Sync conflicts</h2>"
        '<p class="muted">Ops a peer sent that this device recorded instead of '
        "applying. Resolving one here does not close a fact conflict above, and "
        "the fact list does not close these.</p>"
        '<ul class="plain">{}</ul>'.format(
            "".join(cards) or '<li class="muted">No sync conflicts.</li>'
        )
    )

def conflicts_page(
    conn,
    csrf: str,
    page_nonce: str,
    subject: str = "",
    status: str = "open",
    include_sensitive: bool = False,
) -> str:
    if status not in ("open", "resolved", "all"):
        status = "open"
    clusters = memory.list_conflict_clusters(
        conn,
        include_sensitive=include_sensitive,
        include_resolved=status in ("resolved", "all"),
    )
    if subject:
        needle = subject.casefold()
        clusters = [
            cluster
            for cluster in clusters
            if needle in cluster["subject_id"].casefold()
        ]
    if status == "resolved":
        clusters = [cluster for cluster in clusters if cluster["status"] == "resolved"]
    elif status == "open":
        clusters = [cluster for cluster in clusters if cluster["status"] != "resolved"]
    cards = []
    for cluster in clusters:
        variants = []
        for variant in cluster["variants"]:
            period = "{} → {}".format(
                variant.get("valid_from") or "…", variant.get("valid_to") or "…"
            )
            variants.append(
                "<tr><td><code>{fact}</code></td><td>{value}</td>"
                "<td class=\"muted\">{period}</td><td>{taint}</td>"
                "<td>{source}</td></tr>".format(
                    fact=esc(variant.get("fact_id", "")[:12]),
                    value=esc(variant.get("object", "")),
                    period=esc(period),
                    taint=esc(variant.get("taint") or "trusted"),
                    source=esc(
                        "{}:{}".format(
                            variant.get("source_path") or "?",
                            variant.get("line") or "?",
                        )
                    ),
                )
            )
        diff = "\n".join(cluster.get("diff") or [])
        sensitive_hidden = (
            '<input type="hidden" name="include_sensitive" value="1">'
            if include_sensitive
            else ""
        )
        suggestions = []
        if cluster["restricted"] and not include_sensitive:
            suggestions.append(
                '<p class="muted">Sensitive variants are hidden. '
                '<a href="/ui/conflicts?include_sensitive=1">Review them with an '
                "explicit opt-in</a> before resolving.</p>"
            )
        visible_suggestions = (
            []
            if cluster["status"] != "open"
            or (cluster["restricted"] and not include_sensitive)
            else cluster.get("suggestions") or []
        )
        for suggestion in visible_suggestions:
            if suggestion["mode"] == "keep" and suggestion.get("fact_id"):
                suggestions.append(
                    '<form class="inline" method="post" action="/ui/conflicts/{id}">'
                    '<input type="hidden" name="csrf" value="{csrf}">'
                    '<input type="hidden" name="mode" value="keep">'
                    '<input type="hidden" name="fact_id" value="{fact}">{sensitive}'
                    '<button type="submit">Keep {short}</button></form>'.format(
                        id=esc(cluster["id"]),
                        csrf=esc(csrf),
                        fact=esc(suggestion["fact_id"]),
                        short=esc(suggestion["fact_id"][:8]),
                        sensitive=sensitive_hidden,
                    )
                )
            elif suggestion["mode"] == "time_range":
                suggestions.append(
                    '<form class="inline" method="post" action="/ui/conflicts/{id}">'
                    '<input type="hidden" name="csrf" value="{csrf}">'
                    '<input type="hidden" name="mode" value="time_range">{sensitive}'
                    '<button type="submit">Split by time range</button></form>'.format(
                        id=esc(cluster["id"]),
                        csrf=esc(csrf),
                        sensitive=sensitive_hidden,
                    )
                )
            elif suggestion["mode"] == "merge" and suggestion.get("value"):
                suggestions.append(
                    '<form class="inline" method="post" action="/ui/conflicts/{id}">'
                    '<input type="hidden" name="csrf" value="{csrf}">'
                    '<input type="hidden" name="mode" value="merge">{sensitive}'
                    '<input type="text" name="value" value="{value}" aria-label="merged value"> '
                    '<button type="submit">Merge</button></form>'.format(
                        id=esc(cluster["id"]),
                        csrf=esc(csrf),
                        value=esc(suggestion["value"]),
                        sensitive=sensitive_hidden,
                    )
                )
        if cluster["status"] != "open" and cluster.get("resolution"):
            resolution = cluster["resolution"]
            suggestions.append(
                '<p class="muted">{} via <code>{}</code>.</p>'.format(
                    "Stale; previous resolution" if cluster["status"] == "stale"
                    else "Resolved",
                    esc(str(resolution.get("mode") or "unknown")),
                )
            )
        cards.append(
            '<li class="card" data-cluster="{id}">'
            '<p class="muted">{type} · {subject} · {predicate} · {status}{restricted}</p>'
            '<table class="variants"><thead><tr><th>fact</th><th>value</th>'
            "<th>valid</th><th>taint</th><th>source</th></tr></thead>"
            "<tbody>{rows}</tbody></table>"
            '<pre class="diff">{diff}</pre>'
            '<p class="muted">Advisory only: nothing changes until you choose.</p>'
            '<div>{suggestions}</div>'
            "</li>".format(
                id=esc(cluster["id"]),
                type=esc(cluster["subject_type"]),
                subject=esc(cluster["subject_id"]),
                predicate=esc(cluster["predicate"]),
                status=esc(cluster["status"]),
                restricted=" · sensitive" if cluster["restricted"] else "",
                rows="".join(variants),
                diff=esc(diff),
                suggestions="".join(suggestions),
            )
        )
    selected = {
        "open": ' selected' if status == "open" else "",
        "resolved": ' selected' if status == "resolved" else "",
        "all": ' selected' if status == "all" else "",
    }
    filters = (
        '<form class="filters" method="get" action="/ui/conflicts">'
        '<input type="text" name="subject" value="{subject}" '
        'placeholder="subject" aria-label="subject"> '
        '<select name="status" aria-label="status">'
        '<option value="open"{open_selected}>open</option>'
        '<option value="resolved"{resolved_selected}>resolved</option>'
        '<option value="all"{all_selected}>all</option></select> '
        '<button type="submit">Filter</button></form>'
    ).format(
        subject=esc(subject),
        open_selected=selected["open"],
        resolved_selected=selected["resolved"],
        all_selected=selected["all"],
    )
    body = [
        (
            '<header class="page-head"><div><p class="eyebrow">Review queue</p>'
            "<h1>Conflicts</h1>"
            '<p class="muted" role="status" aria-live="polite" data-conflict-count>'
            "{} conflicts in view.</p></div></header>"
        ).format(len(clusters)),
        '<p class="muted">Same entity and predicate, different values. '
        "Review the diff, then keep, merge, or split by time range."
        + (
            " Sensitive variants are shown because you opted in."
            if include_sensitive
            else ""
        )
        + "</p>",
        filters,
        '<ul class="plain">',
        "".join(cards) or '<li class="muted">No open conflicts.</li>',
        "</ul>",
        _sync_conflict_section(conn, csrf, include_sensitive),
    ]
    return _shell(
        "Conflicts", page_nonce, "\n".join(body), {"count": len(clusters)}, ""
    )




def _task_row(
    task: Dict[str, Any],
    csrf: str,
    next_url: str = "/ui/tasks",
    done: bool = False,
    editable: bool = False,
) -> str:
    title = task.get("title") or "Untitled task"
    when = "Done" if done else _task_when(task.get("due"))
    tone = "tag"
    if not done:
        if when == "Overdue":
            tone = "bad"
        elif when == "Today":
            tone = "warn"
    action = "reopen" if done else "complete"
    label = "Reopen" if done else "Complete"
    due = str(task.get("due") or "")
    origin = ""
    if task.get("source_run"):
        origin = '<a class="task-origin" href="/ui/runs/{id}">from run</a>'.format(
            id=esc(task["source_run"])
        )
    meta = " · ".join(part for part in (esc(due) if due else "", origin) if part)
    edit = ""
    if editable and not done:
        edit = (
            '<details class="task-edit"><summary>Edit</summary>'
            '<form class="task-edit-form" method="post" action="/ui/tasks/{id}">'
            "{csrf}{next_field}"
            '<input type="hidden" name="action" value="edit">'
            '<label class="field"><span>Title</span>'
            '<input type="text" name="title" value="{title}" required '
            'maxlength="500"></label>'
            '<label class="field"><span>Due</span>'
            '<input type="date" name="due" value="{due_date}"></label>'
            '<button type="submit">Save</button></form></details>'
        ).format(
            id=esc(task.get("id") or ""),
            csrf=_csrf_field(csrf),
            next_field=_next_field(next_url),
            title=esc(title),
            due_date=esc(
                day.isoformat()
                if (day := tasks_module.due_date(due)) is not None
                else ""
            ),
        )
    return (
        '<li class="task-row{finished}" id="task-{id}" data-task="{id}">'
        '<form class="task-toggle" method="post" action="/ui/tasks/{id}">'
        "{csrf}{next_field}"
        '<input type="hidden" name="action" value="{action}">'
        '<button class="task-check" type="submit" title="{label}" '
        'aria-label="{label} task: {title}"></button></form>'
        '<span class="task-body"><span class="task-title">{title}</span>'
        '<span class="task-meta">{meta}</span></span>'
        '<span class="badge {tone}">{when}</span>{edit}</li>'
    ).format(
        finished=" is-done" if done else "",
        id=esc(task.get("id") or ""),
        csrf=_csrf_field(csrf),
        next_field=_next_field(next_url),
        action=action,
        label=label,
        title=esc(title),
        meta=meta,
        tone=tone,
        when=esc(when),
        edit=edit,
    )


def _task_bucket(task: Dict[str, Any], today: date) -> str:
    text = str(task.get("due") or "").strip()
    if not text:
        return "someday"
    day = tasks_module.due_date(text)
    if day is None:
        return "someday"
    if day < today:
        return "overdue"
    if day == today:
        return "today"
    return "upcoming"


def _calendar_actions(event: Dict[str, Any], csrf: str) -> str:
    if event["connector"] is not None or event["external_id"] is not None:
        return '<small>Imported · read only</small>'
    hidden = (
        _csrf_field(csrf)
        + '<input type="hidden" name="submission" value="{}">'.format(secrets.token_hex(16))
        + '<input type="hidden" name="id" value="{}">'.format(esc(event["id"]))
        + '<input type="hidden" name="expected" value="{}">'.format(tools.calendar_revision(event))
    )
    start, end = _parse_moment(event["start"]), _parse_moment(event["end"])
    edit = ""
    if (start and end and not _all_day_event(event) and start.date() == end.date()
            and not any((start.second, start.microsecond, end.second, end.microsecond))):
        edit = (
            '<form method="post" action="/ui/calendar" class="filters">{}'
            '<input type="hidden" name="action" value="move">'
            '<label>Title <input name="title" maxlength="120" required value="{}"></label>'
            '<label>Day <input type="date" name="day" required value="{}"></label>'
            '<label>Start <input type="time" name="start" required value="{}"></label>'
            '<label>End <input type="time" name="end" required value="{}"></label>'
            '<button type="submit">Review changes</button></form>'
        ).format(hidden, esc(event["title"]), start.date().isoformat(), start.strftime("%H:%M"), end.strftime("%H:%M"))
    return (
        '<details class="event-actions"><summary>Manage event</summary>{}'
        '<form method="post" action="/ui/calendar">{}'
        '<input type="hidden" name="action" value="cancel">'
        '<button type="submit">Review cancellation</button></form></details>'
    ).format(edit, hidden)


def calendar_page(conn, csrf: str, page_nonce: str, day: date) -> str:
    stamp = day.isoformat()
    zone = datetime.combine(day, datetime.min.time()).astimezone().strftime("%Z (UTC%z)")
    events = _events_for_day(conn, day)
    by_id = {event["id"]: event for event in events}
    agenda = _agenda(events)
    rows = "".join(
        '<li class="agenda-row"><span class="agenda-time">{}</span>'
        '<span class="agenda-rail" aria-hidden="true"><span class="agenda-dot"></span></span>'
        '<div class="agenda-body"><span class="agenda-title">{}</span>'
        '<span class="agenda-meta">{}</span>{}</div></li>'.format(
            esc(row["when"]), esc(row["title"]), esc(row["meta"]),
            _calendar_actions(by_id[row["event_id"]], csrf),
        ) for row in agenda
    )
    links = []
    for delta, label in ((-1, "Previous day"), (0, "Today"), (1, "Next day")):
        target = day + timedelta(days=delta) if delta else date.today()
        if 1900 <= target.year <= 9998:
            links.append('<a href="/ui/calendar?day={}">{}</a>'.format(target.isoformat(), label))
    body = [
        '<header class="page-head"><div><p class="eyebrow">Workspace</p>'
        '<h1>Calendar</h1><p class="muted">Server time at the start of this day · {}</p>'
        '</div><a class="head-link" href="/ui/connections">Calendar sources</a></header>'.format(esc(zone)),
        _controls_banner(conn),
        '<form class="filters" action="/ui/calendar" method="get">'
        '<label>Date <input type="date" name="day" required value="{}"></label>'
        '<button type="submit">Go</button>{}</form>'.format(stamp, " ".join(links)),
        '<section class="panel"><div class="panel-head"><h2>{}</h2><span>{}</span></div>'
        '<ul class="agenda">{}</ul></section>'.format(
            stamp, _count(len(agenda), "event"), rows or '<li class="muted">No events starting this day.</li>',
        ),
        '<section class="panel"><h2>New local event</h2>'
        '<form method="post" action="/ui/calendar" class="filters">{}'
        '<input type="hidden" name="submission" value="{}">'
        '<label>Title <input name="title" maxlength="120" required></label>'
        '<label>Day <input type="date" name="day" value="{}" required></label>'
        '<label>Start <input type="time" name="start" required></label>'
        '<label>End <input type="time" name="end" required></label>'
        '<button class="primary" type="submit">Review event</button></form>'
        '<p class="muted">Use server time and finish on the same day. Approval adds the event '
        'to this workspace only. No invitations are sent.</p></section>'.format(
            _csrf_field(csrf), secrets.token_hex(16), stamp,
        ),
    ]
    return _shell("Calendar", page_nonce, "".join(body), {}, "")


def _task_form(csrf: str, next_url: str) -> str:
    return (
        '<section class="panel task-create-panel" aria-labelledby="new-task">'
        '<div class="panel-head"><h2 id="new-task">New task</h2>'
        '<span class="muted">stored locally</span></div>'
        '<form class="task-create" method="post" action="/ui/tasks">'
        "{csrf}{next_field}"
        '<label class="field"><span>Task</span>'
        '<input id="task-title" type="text" name="title" required maxlength="500" '
        'placeholder="What needs doing?" autocomplete="off"></label>'
        '<label class="field field-due"><span>Due</span>'
        '<input type="date" name="due"></label>'
        '<button class="primary" type="submit">Add task</button>'
        "</form></section>"
    ).format(csrf=_csrf_field(csrf), next_field=_next_field(next_url))


def _task_plan_form(csrf: str, draft: Optional[str] = None) -> str:
    return (
        '<details class="panel task-create-panel" id="task-plan">'
        '<summary>{summary}</summary>'
        '<form class="filters" method="post" action="/ui/task-plans">{csrf}'
        '<input type="hidden" name="submission" value="{submission}">'
        '<label class="field">One task per line (up to 10, 120 characters each)'
        '<textarea name="titles" rows="5" maxlength="1210" required>{text}</textarea></label>'
        '<button type="submit">Review plan</button></form>'
        '<p class="muted">Edit the draft before review. Only approved plans create local tasks.</p>'
        '</details>'
    ).format(
        csrf=_csrf_field(csrf), submission=secrets.token_hex(16),
        summary="Make a task plan from this answer" if draft is not None else "Plan several tasks",
        text=esc(draft or ""),
    )


def tasks_page(
    conn, csrf: str, page_nonce: str, embed_token: Optional[str] = None
) -> str:
    today = datetime.now().astimezone().date()
    counts = tasks_module.summary(conn, today=today)
    items = tasks_module.list_tasks(conn, include_done=True, limit=500)
    open_tasks = [item for item in items if item["status"] != "done"]
    done_tasks = [item for item in items if item["status"] == "done"][:12]
    buckets: Dict[str, List[Dict[str, Any]]] = {
        "overdue": [],
        "today": [],
        "upcoming": [],
        "someday": [],
    }
    for task in open_tasks:
        buckets[_task_bucket(task, today)].append(task)

    sections = []
    labels = (
        ("overdue", "Overdue", "nothing is late"),
        ("today", "Today", "no tasks due today"),
        ("upcoming", "Upcoming", "nothing scheduled ahead"),
        ("someday", "No date", "capture now, schedule later"),
    )
    for key, name, empty in labels:
        group = buckets[key]
        if not group:
            continue
        rows = "".join(
            _task_row(task, csrf, "/ui/tasks", editable=True) for task in group
        )
        sections.append(
            '<section class="panel task-group" aria-labelledby="group-{key}">'
            '<div class="panel-head"><h2 id="group-{key}">{name}</h2>'
            '<span class="muted">{count}</span></div>'
            '<ul class="task-list">{rows}</ul></section>'.format(
                key=key,
                name=esc(name),
                count=_count(len(group), "task"),
                rows=rows,
            )
        )

    done_block = ""
    if done_tasks:
        done_block = (
            '<details class="panel done-block"><summary>{count} completed</summary>'
            '<ul class="task-list">{rows}</ul></details>'.format(
                count=_count(counts["done"], "task"),
                rows="".join(
                    _task_row(task, csrf, "/ui/tasks", done=True)
                    for task in done_tasks
                ),
            )
        )

    empty = ""
    if not open_tasks:
        empty = (
            '<section class="panel empty-panel"><h2>All clear</h2>'
            '<p>No open tasks. Capture the next small step above, or let a run '
            "propose one through the approval gate.</p>"
            '<p class="muted">Tasks are syncable user data; completing one is '
            "recorded as a sync op.</p></section>"
        )

    body = [
        '<header class="page-head"><div><p class="eyebrow">Follow-through</p>'
        "<h1>Tasks</h1>"
        '<p class="muted">{} open · {} due today</p></div>'.format(counts["open"], counts["today"])
        + '<div class="head-meta"><a class="head-link" href="/ui/inbox">'
        'Inbox <span aria-hidden="true">→</span></a></div></header>',
        _controls_banner(conn),
        _embed_banner(embed_token),
        ui_charts.breakdown(
            "Task progress",
            [("Completed", counts["done"], "sea"),
             ("Due today", counts["today"], "gold"),
             ("Overdue", counts["overdue"], "coral"),
             ("Other open", counts["open"] - counts["today"] - counts["overdue"], "stone")],
        ),
        _task_form(csrf, "/ui/tasks"),
        _task_plan_form(csrf),
        empty,
        "".join(sections)
        or '<p class="muted">Nothing open. Add a task above.</p>',
        done_block,
    ]
    return _shell(
        "Tasks",
        page_nonce,
        "\n".join(part for part in body if part),
        {"counts": counts},
        "",
        embed_token=embed_token,
    )


def inbox_page(
    conn,
    csrf: str,
    page_nonce: str,
    embed_token: Optional[str] = None,
    kind: str = "",
) -> str:
    data = inbox.summary(conn)
    counts = data["by_kind"]
    chosen = str(kind or "")
    if chosen not in ("approval", "human_task", "conflict", "commitment", "task"):
        chosen = ""
    items = [
        item for item in data["items"] if not chosen or item["kind"] == chosen
    ]

    filters = []
    for label, key in (
        ("All", ""),
        ("Approvals", "approval"),
        ("Questions", "human_task"),
        ("Conflicts", "conflict"),
        ("Commitments", "commitment"),
        ("Tasks", "task"),
    ):
        count = len(data["items"]) if not key else counts.get(key, 0)
        filters.append(
            '<a class="chip{active}" href="/ui/inbox{query}"{current}>'
            "{label} <span>{count}</span></a>".format(
                active=" is-active" if chosen == key else "",
                query="" if not key else "?kind=" + key,
                current=' aria-current="page"' if chosen == key else "",
                label=esc(label),
                count=count,
            )
        )

    rows = []
    for item in items:
        marker = ' data-{kind}="{id}"'.format(
            kind=item["kind"], id=esc(item["id"])
        )
        if item["kind"] == "task":
            action = (
                '<form class="queue-action" method="post" action="/ui/tasks/{id}">'
                "{csrf}{next_field}"
                '<input type="hidden" name="action" value="complete">'
                '<button type="submit">Complete</button></form>'
            ).format(
                id=esc(item["id"]),
                csrf=_csrf_field(csrf),
                next_field=_next_field("/ui/inbox"),
            )
        else:
            action = (
                '<a class="queue-cta" href="{href}">{cta} →</a>'
            ).format(href=esc(item["href"]), cta=esc(item["cta"]))
        rows.append(
            '<li class="queue-item"{marker}>'
            '<span class="badge {tone}">{badge}</span>'
            '<span class="queue-main"><a class="queue-title" href="{href}">'
            "{title}</a><span class=\"queue-meta\">{meta}</span></span>"
            "{action}</li>".format(
                marker=marker,
                tone=esc(item["tone"] or "tag"),
                badge=esc(item["badge"]),
                href=esc(item["href"]),
                title=esc(item["title"]),
                meta=esc(item["meta"]),
                action=action,
            )
        )

    summary = " · ".join(
        _count(count, "question" if kind == "human_task" else kind)
        for kind, count in sorted(counts.items())
    ) or "nothing waiting"
    label = "question" if chosen == "human_task" else chosen
    if chosen:
        queue_html = "".join(rows) or (
            '<li class="empty">No {label} right now. '
            '<a href="/ui/inbox">Show all {total} open items</a>.</li>'
        ).format(
            label=esc(label),
            total=len(data["items"]),
        )
    else:
        queue_html = "".join(rows) or (
            '<li class="empty">Inbox zero. Nothing needs a decision right '
            "now.</li>"
        )
    view_line = "{} · {} in view".format(summary, len(items))
    if chosen:
        view_line = "showing {} · {}".format(label, _count(len(items), "item"))
    body = [
        '<header class="page-head"><div><p class="eyebrow">Decisions</p>'
        "<h1>Inbox</h1>"
        '<p class="muted">Every approval, question, conflict, commitment and task due by today '
        "in one queue. Each item keeps its own rules; tasks can be completed "
        "here, everything else opens its own page.</p></div></header>",
        _controls_banner(conn),
        _embed_banner(embed_token),
        ui_charts.breakdown(
            "Inbox",
            [(label, counts.get(key, 0), tone) for key, label, tone in (
                ("approval", "Approvals", "gold"), ("conflict", "Conflicts", "coral"),
                ("commitment", "Commitments", "sea"), ("task", "Tasks", "stone"),
                ("human_task", "Human tasks", "blue"),
            ) if counts.get(key)],
        ),
        '<p class="queue-summary" role="status" aria-live="polite">'
        "{}</p>".format(esc(view_line)),
        '<nav class="chips" aria-label="Filter inbox">{}</nav>'.format(
            "".join(filters)
        ),
        '<ul class="queue inbox-queue">{}</ul>'.format(queue_html),
        '<p class="muted">Approvals open the full run diff. Conflicts show every '
        "variant. Commitments can be confirmed, snoozed, completed or dropped "
        "on their own page.</p>",
    ]
    return _shell(
        "Inbox",
        page_nonce,
        "\n".join(body),
        {"counts": counts, "total": data["total"]},
        "",
        embed_token=embed_token,
    )


def _fact_actions(fact: Dict[str, Any], csrf: str) -> str:
    actions = []
    pin_action = "unpin" if fact["pinned"] else "pin"
    pin_label = "Unpin" if fact["pinned"] else "Pin"
    actions.append(
        '<form class="inline" method="post" action="/ui/facts/{id}">'
        "{csrf}{next_field}"
        '<input type="hidden" name="action" value="{action}">'
        '<button type="submit">{label}</button></form>'.format(
            id=esc(fact["id"]),
            csrf=_csrf_field(csrf),
            next_field=_next_field("/ui/facts"),
            action=pin_action,
            label=pin_label,
        )
    )
    if fact["archived_at"]:
        actions.append(
            '<form class="inline" method="post" action="/ui/facts/{id}">'
            "{csrf}{next_field}"
            '<input type="hidden" name="action" value="restore">'
            '<button type="submit">Restore</button></form>'.format(
                id=esc(fact["id"]),
                csrf=_csrf_field(csrf),
                next_field=_next_field("/ui/facts"),
            )
        )
    else:
        actions.append(
            '<form class="inline" method="post" action="/ui/facts/{id}">'
            "{csrf}{next_field}"
            '<input type="hidden" name="action" value="archive">'
            '<button type="submit">Archive</button></form>'.format(
                id=esc(fact["id"]),
                csrf=_csrf_field(csrf),
                next_field=_next_field("/ui/facts"),
            )
        )
    actions.append(
        '<form class="inline" method="post" action="/ui/facts/{id}">'
        "{csrf}{next_field}"
        '<input type="hidden" name="action" value="importance">'
        '<input type="number" name="importance" min="0" max="1" step="0.05" '
        'value="{importance}" aria-label="importance"> '
        '<button type="submit">Set importance</button></form>'.format(
            id=esc(fact["id"]),
            csrf=_csrf_field(csrf),
            next_field=_next_field("/ui/facts"),
            importance=esc(format(float(fact["importance"]), ".2f")),
        )
    )
    return "".join(actions)


def _fact_row(fact: Dict[str, Any], csrf: str) -> str:
    flags = []
    if fact.get("archived_at"):
        flags.append("archived")
    if fact.get("pinned"):
        flags.append("pinned")
    if fact.get("decay_exempt"):
        flags.append("decay exempt")
    provenance = fact.get("provenance") or []
    evidence_count = len(provenance) if isinstance(provenance, list) else 0
    updated = _brief_time(fact.get("updated_at"))
    meta = [
        _confidence(fact.get("confidence")),
        "score {:.2f}".format(float(fact.get("score") or 0.0)),
        "source {}".format(fact.get("created_by") or "unknown"),
        "{} evidence".format(evidence_count),
    ]
    if updated and updated != "—":
        meta.append("updated {}".format(updated))
    meta_text = " · ".join(meta)
    if flags:
        meta_text += " · " + ", ".join(flags)
    return (
        '<li class="memory-fact" data-fact="{id}">'
        '<a class="memory-line" href="/ui/facts/{id}">'
        '<span class="memory-predicate">{predicate}</span>'
        '<span class="memory-value">{value}</span></a>'
        '<p class="memory-meta">{meta}</p>'
        '<div class="memory-actions">{actions}</div></li>'
    ).format(
        id=esc(fact["id"]),
        predicate=esc(fact["predicate"]),
        value=esc(_compact(fact.get("object"), 240)),
        meta=esc(meta_text),
        actions=_fact_actions(fact, csrf),
    )


def facts_page(
    conn,
    csrf: str,
    page_nonce: str,
    q: str = "",
    subject: str = "",
    embed_token: Optional[str] = None,
) -> str:
    query = str(q or "").strip()[:200]
    subject_filter = str(subject or "").strip()[:120]
    if query:
        facts = memory.search_facts(
            conn, query, include_archived=True, limit=120
        )
    else:
        facts = memory.list_facts(
            conn,
            subject_id=subject_filter or None,
            include_sensitive=False,
            include_archived=True,
            limit=300,
        )

    groups: Dict[Any, List[Dict[str, Any]]] = {}
    for fact in facts:
        key = (
            str(fact.get("subject_type") or "entity"),
            str(fact.get("subject_id") or "unknown"),
        )
        groups.setdefault(key, []).append(fact)
    ordered = sorted(
        groups.items(), key=lambda entry: (-len(entry[1]), entry[0][1].lower())
    )

    panels = []
    for (subject_type, subject_id), group in ordered:
        rendered = "".join(_fact_row(fact, csrf) for fact in group)
        panels.append(
            '<section class="panel memory-group" '
            'aria-labelledby="memory-{anchor}">'
            '<div class="panel-head"><h2 id="memory-{anchor}">'
            "{icon}{subject_type} · {subject_id}</h2>"
            '<span class="muted">{count}</span></div>'
            '<ul class="memory-facts">{rows}</ul></section>'.format(
                anchor=esc(
                    hashlib.sha256(
                        (subject_type + "/" + subject_id).encode("utf-8")
                    ).hexdigest()[:12]
                ),
                icon=_icon("memory"),
                subject_type=esc(subject_type),
                subject_id=esc(subject_id),
                count=_count(len(group), "fact"),
                rows=rendered,
            )
        )

    search = (
        '<form class="filters memory-search" method="get" action="/ui/facts">'
        '<label>Search <input type="search" name="q" value="{query}" '
        'placeholder="maya, deck, timezone…" autocomplete="off"></label>'
        '<button type="submit">Search</button>'
        "{clear}</form>"
    ).format(
        query=esc(query),
        clear='<a class="head-link" href="/ui/facts">Clear</a>' if query else "",
    )

    if query:
        context = (
            "{} matching “{}”. Ranked by lexical, structured and recency "
            "signals from the same index the API uses.".format(
                _count(len(facts), "fact"), esc(query)
            )
        )
    elif subject_filter:
        context = "{} for {}.".format(
            _count(len(facts), "fact"), esc(subject_filter)
        )
    else:
        context = (
            "Everything the agent remembers, grouped by the person, project or "
            "routine it is about. Provenance stays attached to every fact."
        )

    empty_message = (
        "No facts match “{}”. Try a person, project or predicate.".format(
            esc(query)
        )
        if query
        else "No facts yet. Save a fact above to get started."
    )
    create = (
        '<section class="panel" aria-labelledby="new-fact">'
        '<div class="panel-head"><h2 id="new-fact">Add a fact</h2></div>'
        '<form class="filters" method="post" action="/ui/facts">{csrf}'
        '<label>Type <select name="subject_type">{options}</select></label>'
        '<label>Subject <input name="subject_id" value="self" required maxlength="120"></label>'
        '<label>Property <input name="predicate" placeholder="timezone" required maxlength="120"></label>'
        '<label>Value <input name="value" placeholder="Asia/Shanghai" required maxlength="2000"></label>'
        '<button type="submit">Save fact</button></form>'
        '<p class="muted">Visible to anyone with workspace access. Keep secrets and health data out.</p>'
        '</section>'
    ).format(
        csrf=_csrf_field(csrf),
        options="".join(
            '<option value="{0}">{0}</option>'.format(esc(kind))
            for kind in memory.SUBJECT_TYPES
        ),
    )
    body = [
        '<header class="page-head"><div><p class="eyebrow">Knowledge</p>'
        "<h1>Memory</h1>"
        '<p class="muted">{}</p></div></header>'.format(context),
        _controls_banner(conn),
        _embed_banner(embed_token),
        create,
        search,
        '<p class="queue-summary">{}</p>'.format(
            "{} across {} subject{}".format(
                _count(len(facts), "fact"),
                len(ordered),
                "" if len(ordered) == 1 else "s",
            )
        ),
        "".join(panels) or '<section class="panel empty-panel"><p>{}</p>'
        "</section>".format(empty_message),
        '<p class="muted">Pin keeps a fact from decaying; archive hides it from '
        "retrieval without deleting it; importance feeds the decay score. "
        "Sensitive facts stay behind the API flag.</p>",
    ]
    return _shell(
        "Memory",
        page_nonce,
        "\n".join(body),
        {"count": len(facts), "query": query},
        "",
        embed_token=embed_token,
    )


def model_setup_page(conn, csrf, page_nonce, state, kind, options, error):
    hidden = _csrf_field(csrf) + '<input type="hidden" name="revision" value="{}">'.format(esc(state["revision"]))
    current = state["provider"]
    if current in ("local.ollama", "local.llamacpp"):
        current += " · " + (state["model"] or "auto")
    parts = [
        '<header class="page-head"><div><p class="eyebrow">Ask</p><h1>Local model setup</h1>'
        '<p>Current provider · {}</p></div><a href="/ui/ask">Back to Ask</a></header>'.format(esc(current)),
        _controls_banner(conn),
    ]
    if error or state["blocked"]:
        parts.append('<p class="panel" role="alert">{}</p>'.format(esc(error or state["blocked"])))
    if not state["blocked"]:
        parts.append(
            '<section class="panel"><h2>Find installed models</h2>'
            '<p>Start Ollama or llama-server on the Daythread server. In Docker, the runtime must '
            'share its network namespace. Discovery reads model names only.</p>'
            '<form method="post" action="/ui/ask/setup" class="filters">{}'
            '<input type="hidden" name="action" value="discover">'
            '<label>Runtime <select name="kind"><option value="ollama">Ollama</option>'
            '<option value="llamacpp"{}>llama.cpp</option></select></label>'
            '<button type="submit">Check connection</button></form></section>'.format(
                hidden, " selected" if kind == "llamacpp" else "",
            )
        )
        if options:
            choices = "".join('<option value="{}"{}>{}</option>'.format(
                esc(name), " selected" if state["model"] == name else "", esc(name)
            ) for name in options)
            parts.append(
                '<section class="panel"><h2>Connection verified</h2>'
                '<p>Saving changes the default model for this workspace, including background jobs. '
                'Open Ask to test a generated answer.</p>'
                '<form method="post" action="/ui/ask/setup" class="filters">{}'
                '<input type="hidden" name="action" value="save">'
                '<input type="hidden" name="kind" value="{}">'
                '<label>Installed model <select name="model" required>{}</select></label>'
                '<button class="primary" type="submit">Use this model</button></form></section>'.format(
                    hidden, esc(kind), choices,
                )
            )
        elif options == []:
            parts.append('<p class="panel" role="status">No models available. Install a model on the server '
                         'and check the connection again.</p>')
        if state["provider"] != "local.echo":
            parts.append(
                '<section class="panel"><h2>Echo test</h2><p>Switch the workspace back to repeating '
                'input without inference. Your local model stays installed.</p>'
                '<form method="post" action="/ui/ask/setup">{}'
                '<input type="hidden" name="action" value="save">'
                '<input type="hidden" name="kind" value="echo">'
                '<button type="submit">Switch to echo test</button></form></section>'.format(hidden)
            )
    return _shell("Local model setup", page_nonce, "".join(parts), {}, "")


def ask_page(
    conn, csrf: str, page_nonce: str, preview: Dict[str, Any], ticket: str,
    prompt: str = "", reply: Optional[Dict[str, Any]] = None, error: str = "",
    *, history: List[Dict[str, str]], encoded: str, trimmed: bool,
) -> str:
    routes = preview["destinations"]
    echo = all(item["provider"] == "local.echo" for item in routes)
    parts = [
        '<header class="page-head"><div><p class="eyebrow">Workspace</p><h1>Ask</h1>'
        '<p class="muted">Follow-ups include up to 8 recent exchanges in this tab. '
        'Tasks and saved memory stay out of the conversation. '
        'Leaving the page starts a new chat.</p></div></header>',
        _controls_banner(conn),
    ]
    if error:
        parts.append('<p class="card" role="alert">{}</p>'.format(esc(error)))
    if trimmed and reply is not None:
        message = ("Older exchanges were dropped to fit the context limit." if history else
                   "This exchange is too long to keep. Your next message starts a new chat.")
        parts.append('<p role="status" class="muted">{}</p>'.format(message))
    previous = history[:-2] if reply is not None else history
    if previous:
        rows = "".join(
            '<p><strong>{}</strong></p><p class="ask-text">{}</p>'.format(
                "You" if entry["role"] == "user" else "Assistant", esc(entry["content"]),
            )
            for entry in previous
        )
        parts.append(
            '<details class="panel"><summary>Earlier messages ({})</summary>{}</details>'.format(
                len(previous), rows,
            )
        )
    if reply is not None:
        if history:
            parts.append('<p class="ask-question"><strong>You</strong> {}</p>'.format(
                esc(history[-2]["content"]),
            ))
        parts.append(
            '<section class="panel" aria-labelledby="answer"><h2 id="answer">{}</h2>'
            '<p class="ask-text">{}</p><p class="muted">{} · {} · {} input tokens · '
            '{} output tokens{}</p></section>'.format(
                "Echo test result" if reply["provider"] == "local.echo" else "Answer",
                esc(reply["text"]), esc(reply["provider"]), esc(reply["model"]),
                int(reply["prompt_tokens"]), int(reply["completion_tokens"]),
                " · degraded route" if reply["degraded"] else "",
            )
        )
        if reply["provider"] != "local.echo":
            parts.append(_task_plan_form(csrf, reply["text"]))
    parts.append('<section class="panel"><h2>Model routing</h2><ol>')
    for item in routes:
        parts.append('<li>{} · {} · {}{}</li>'.format(
            esc(item["provider"]), esc(item["model"]),
            "local" if item["local"] else "remote",
            " · " + esc(item["host"]) if item["host"] else "",
        ))
    parts.append('</ol><p class="muted">{} tokens used today (UTC) · daily limit {} · {}</p>'.format(
        int(preview["used"]), int(preview["budget"]) or "unlimited", esc(preview["egress"]),
    ))
    parts.append('<p><a class="head-link" href="/ui/ask/setup">Local model setup</a></p>')
    if echo:
        parts.append(
            '<p>This workspace uses an echo test. It repeats your text. '
            'For generated answers, configure a running model on the server.</p>'
            '<details><summary>Set up a local Ollama model</summary>'
            '<p>Install a model in Ollama on the same host. Replace MODEL with its installed name.</p>'
            '<pre>dt config set model.local.model MODEL\ndt config set model.provider local.ollama</pre>'
            '<a href="/ui/ask">Reload configuration</a></details>'
        )
    consent = (
        '<label><input type="checkbox" name="remote" value="yes" required> '
        'I agree to send this message and the recent conversation to the listed remote providers, including fallbacks. '
        'Usage charges may apply.</label>' if preview["remote"] else ""
    )
    parts.append(
        '<form class="ask-form" action="/ui/ask" method="post">{}'
        '<input type="hidden" name="ticket" value="{}">'
        '<input type="hidden" name="history" value="{}">'
        '<label class="field">{}<textarea rows="5" name="prompt" required autocomplete="off" '
        'maxlength="{}">{}</textarea></label>{}'
        '<div><button class="primary" type="submit"{}>{}</button> '
        '<button type="submit" name="action" value="clear" formnovalidate>Clear conversation</button>'
        '</div></form><p class="muted">The form expires after 15 minutes. '
        'Keep sensitive information out of prompts.</p></section>'.format(
            _csrf_field(csrf), esc(ticket), esc(encoded), "Follow-up" if history else "Message",
            int(preview["limit"]), esc(prompt),
            consent, " disabled" if preview["paused"] else "",
            "Requests paused" if preview["paused"] else ("Test echo" if echo else "Send question"),
        )
    )
    return _shell("Ask", page_nonce, "".join(parts), {}, "")


def _safe_http_url(value: Any) -> str:
    """Only absolute http(s) links become anchors; everything else is text."""
    text = str(value or "").strip()
    lower = text.lower()
    if lower.startswith("http://") or lower.startswith("https://"):
        return text
    return ""


def editable_text_fact(fact: Dict[str, Any]) -> bool:
    return (
        fact.get("sensitivity") == "normal"
        and isinstance(fact.get("object"), str)
        and not any(fact.get(key) for key in ("deleted_at", "archived_at", "superseded_by"))
    )


def _fact_editor(fact: Dict[str, Any], csrf: str) -> str:
    if not editable_text_fact(fact):
        return ""
    return (
        '<details class="panel"><summary>Edit fact</summary>'
        '<form class="filters" method="post" action="/ui/facts/{id}">{csrf}'
        '<input type="hidden" name="action" value="edit">'
        '<input type="hidden" name="revision" value="{revision}">'
        '<label class="field">Property<input name="predicate" required '
        'maxlength="120" value="{predicate}"></label>'
        '<label class="field">Value<textarea name="value" rows="4" required '
        'maxlength="2000">{value}</textarea></label>'
        '<button type="submit">Save changes</button></form>'
        '<p class="muted">Saving records a correction. Original evidence stays attached.</p>'
        '</details>'
    ).format(
        id=esc(fact["id"]), csrf=_csrf_field(csrf), revision=memory.fact_revision(fact),
        predicate=esc(fact["predicate"]), value=esc(fact["object"]),
    )


def fact_detail_page(
    conn,
    csrf: str,
    page_nonce: str,
    fact_id: str,
    embed_token: Optional[str] = None,
) -> str:
    """Why one fact is believed: sources, taint, and the path behind it.

    ``secret`` and ``health`` facts fail closed here: the web shell
    has no sensitivity-unlock flow, so their value and every evidence snippet
    are replaced before rendering. ``dt fact why`` on the local console remains
    the audited way to inspect a restricted fact.
    """
    fact = memory.get_fact(conn, fact_id)
    explanation = evidence.explain(conn, fact_id)
    evidence_rows = explanation.get("evidence") or []
    sensitivity = str(fact.get("sensitivity") or "normal")
    restricted = sensitivity in ("secret", "health")
    taints = {str(row.get("taint") or "trusted") for row in evidence_rows}
    taint = (
        "untrusted"
        if "untrusted" in taints
        else str((fact.get("metadata") or {}).get("taint") or "trusted")
    )
    value = (
        "[restricted: sensitivity={}]".format(sensitivity)
        if restricted
        else _compact(fact.get("object"), 400)
    )

    badges = [
        '<span class="badge tag">{}</span>'.format(
            esc(_confidence(fact.get("confidence")))
        ),
        '<span class="badge tag">score {:.2f}</span>'.format(
            float(fact.get("score") or 0.0)
        ),
        '<span class="badge {css}">sensitivity {sensitivity}</span>'.format(
            css="bad"
            if restricted
            else ("warn" if sensitivity == "pii" else "tag"),
            sensitivity=esc(sensitivity),
        ),
        '<span class="badge {css}">taint {taint}</span>'.format(
            css="warn" if taint == "untrusted" else "tag",
            taint=esc(taint),
        ),
        '<span class="badge tag">source {}</span>'.format(
            esc(fact.get("created_by") or "unknown")
        ),
    ]
    if fact.get("pinned"):
        badges.append('<span class="badge tag">pinned</span>')
    if fact.get("decay_exempt"):
        badges.append('<span class="badge tag">decay exempt</span>')
    if fact.get("archived_at"):
        badges.append('<span class="badge warn">archived</span>')
    if fact.get("superseded_by"):
        badges.append('<span class="badge warn">superseded</span>')
    updated = _brief_time(fact.get("updated_at"))
    if updated and updated != "—":
        badges.append('<span class="badge tag">updated {}</span>'.format(esc(updated)))

    validity = []
    if fact.get("valid_from"):
        validity.append("from {}".format(_brief_time(fact.get("valid_from"))))
    if fact.get("valid_to"):
        validity.append("to {}".format(_brief_time(fact.get("valid_to"))))
    validity_text = " · ".join(part for part in validity if part)

    sources = []
    for row in evidence_rows:
        primary = row.get("id") == explanation.get("primary_evidence_id")
        snippet = str(row.get("snippet") or "")
        if restricted:
            snippet = "[redacted: sensitivity={}]".format(sensitivity)
        snippet_html = (
            esc(snippet)
            if snippet
            else '<span class="faint">no snippet stored</span>'
        )
        url = "" if restricted else _safe_http_url(row.get("url"))
        link = (
            '<a class="head-link" href="{url}" rel="noreferrer noopener">'
            "source ↗</a>".format(url=esc(url))
            if url
            else ""
        )
        digest = str(row.get("content_hash") or "")
        sources.append(
            (
                '<li class="card evidence-row" data-evidence="{id}" '
                'data-taint="{taint}">'
                '<div class="panel-head"><h2>{kind} · {source}</h2>'
                '<span class="muted">{ts}</span></div>'
                '<p class="evidence-snippet">{snippet}</p>'
                '<div class="run-sub">'
                '<span class="badge tag">relation {relation}</span>'
                '<span class="badge tag">weight {weight:.2f}</span>'
                '<span class="badge {taint_css}">taint {taint}</span>'
                "{primary}{digest}{link}</div></li>"
            ).format(
                id=esc(row.get("id")),
                taint=esc(row.get("taint") or "trusted"),
                taint_css="warn"
                if str(row.get("taint")) == "untrusted"
                else "tag",
                kind=esc(row.get("kind") or "evidence"),
                source=esc(row.get("source") or "unknown"),
                ts=esc(_brief_time(row.get("ts"))),
                snippet=snippet_html,
                relation=esc(row.get("relation") or "asserted"),
                weight=float(row.get("weight") or 0.0),
                primary='<span class="badge ok">primary</span>'
                if primary
                else "",
                digest='<code>sha256:{}</code>'.format(esc(digest[:16]))
                if digest
                else "",
                link=link,
            )
        )

    warning = ""
    if not sources:
        warning = (
            '<p class="card warning" role="note">No evidence row is linked to '
            "this fact. It predates the evidence graph or was imported without "
            "a source; treat it as unprovenanced until a source is attached.</p>"
        )

    events = (explanation.get("extraction") or {}).get("events") or []
    path_rows = []
    for event in events:
        if event.get("missing"):
            path_rows.append(
                '<li class="card path-row" data-event-missing="{id}">'
                '<div class="run-sub"><span class="badge bad">missing</span>'
                "<code>{id}</code>"
                '<span class="muted">event is no longer in the log</span>'
                "</div></li>".format(id=esc(event.get("id")))
            )
            continue
        path_rows.append(
            (
                '<li class="card path-row" data-event="{id}">'
                '<div class="run-sub"><code>{id}</code>'
                '<span class="badge tag">{source}</span>'
                '<span class="badge tag">{kind}</span>'
                '<span class="badge {taint_css}">taint {taint}</span>'
                '<span class="muted">{ts}</span></div></li>'
            ).format(
                id=esc(event.get("id")),
                source=esc(event.get("source") or "unknown"),
                kind=esc(event.get("type") or "event"),
                taint_css="warn"
                if str(event.get("taint")) == "untrusted"
                else "tag",
                taint=esc(event.get("taint") or "trusted"),
                ts=esc(_brief_time(event.get("ts"))),
            )
        )

    evidence_section = (
        '<section class="panel" data-evidence-panel '
        'aria-labelledby="evidence-h">'
        '<div class="panel-head"><h2 id="evidence-h">Evidence</h2>'
        '<span class="muted">{count}</span></div>{warning}'
        '<ul class="plain">{rows}</ul>'
        '<p class="muted">Each row is hashed at write time. A restricted fact '
        "never renders its snippet here, even if an older row still has one.</p>"
        "</section>"
    ).format(
        count=_count(len(sources), "source"),
        warning=warning,
        rows="".join(sources),
    )

    extraction_section = (
        '<section class="panel" data-extraction-panel '
        'aria-labelledby="extraction-h">'
        '<div class="panel-head"><h2 id="extraction-h">Extraction path</h2>'
        '<span class="muted">{count}</span></div>'
        "<p class=\"muted\">Provenance events in write order. Payloads are not "
        "rendered; this section only proves which events the fact came from.</p>"
        "{rows}</section>"
    ).format(
        count=_count(len(path_rows), "event"),
        rows="".join(path_rows)
        or '<p class="muted">No provenance events recorded.</p>',
    )

    body = [
        '<header class="page-head"><div><p class="eyebrow">Knowledge · fact</p>'
        "<h1>{predicate}</h1>"
        '<p class="muted">{subject} · why this is believed</p></div>'
        '<a class="head-link" href="/ui/facts">All memory →</a></header>'.format(
            predicate=esc(fact.get("predicate") or "fact"),
            subject=esc(_fact_subject(fact)),
        ),
        _controls_banner(conn),
        _embed_banner(embed_token),
        '<section class="panel fact-detail" data-fact-detail="{id}" '
        'data-sensitivity="{sensitivity}" data-taint="{taint}">'
        '<div class="panel-head"><h2>{subject}</h2>'
        '<span class="muted">{validity}</span></div>'
        '<p class="fact-value">{value}</p>'
        '<div class="chips">{badges}</div>'
        '<div class="memory-actions">{actions}</div></section>'.format(
            id=esc(fact["id"]),
            sensitivity=esc(sensitivity),
            taint=esc(taint),
            subject=esc(_fact_subject(fact)),
            validity=esc(validity_text),
            value=esc(value),
            badges="".join(badges),
            actions=_fact_actions(fact, csrf),
        ),
        _fact_editor(fact, csrf),
        evidence_section,
        extraction_section,
        '<p class="muted">This page uses the same '
        "<code>evidence.explain</code> path as <code>dt fact why</code>; "
        "restricted facts stay on the local console.</p>",
    ]
    return _shell(
        "Memory",
        page_nonce,
        "\n".join(body),
        {
            "fact": fact["id"],
            "evidence": len(sources),
            "events": len(path_rows),
        },
        "",
        embed_token=embed_token,
    )


_CONNECTOR_SETUP = {
    "google": "a Google Cloud OAuth client (Calendar + Gmail scopes)",
    "microsoft": "an Entra app registration (Calendar + Mail scopes)",
    "feishu": "a Feishu open-platform app",
    "lark": "a Lark open-platform app",
}


def _connector_form(connector_id: str, csrf: str, action: str, label: str) -> str:
    return (
        '<form class="inline" method="post" action="/ui/connectors/{id}">'
        "{csrf}{next_field}"
        '<input type="hidden" name="action" value="{action}">'
        '<button type="submit">{label}</button></form>'
    ).format(
        id=esc(connector_id),
        csrf=_csrf_field(csrf),
        next_field=_next_field("/ui/connections"),
        action=esc(action),
        label=esc(label),
    )


def _oauth_ready(conn, provider: str) -> bool:
    """A browser flow needs a client id before it can build a consent URL."""
    try:
        value = get_setting(conn, "oauth.{}.client_id".format(provider), "")
    except Exception:  # noqa: BLE001 - the page still renders without settings
        return False
    return bool(str(value or "").strip())


def _connector_recent(rows: List[Dict[str, Any]]) -> str:
    """The last few rows a sync stored, as a collapsible receipt."""
    if not rows:
        return ""
    lines = []
    for row in rows:
        payload = row.get("payload")
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except ValueError:
                payload = {}
        if not isinstance(payload, dict):
            payload = {}
        kind = str(row.get("kind") or "item")
        if kind == "calendar":
            when = str(payload.get("start") or "")[:16].replace("T", " ")
            text = " · ".join(
                part
                for part in (str(payload.get("title") or "(untitled)"), when)
                if part
            )
        elif kind == "message":
            text = " · ".join(
                part
                for part in (
                    str(payload.get("sender") or ""),
                    str(payload.get("subject") or "(no subject)"),
                )
                if part
            )
        else:
            text = str(payload.get("title") or row.get("external_id") or kind)
        lines.append(
            '<li><span class="badge tag">{kind}</span>'
            "<span>{text}</span></li>".format(
                kind=esc(kind),
                text=esc(text),
            )
        )
    return (
        '<details class="conn-recent"><summary>Last {count} synced '
        "{noun}</summary><ul>{lines}</ul></details>"
    ).format(
        count=len(rows),
        noun="item" if len(rows) == 1 else "items",
        lines="".join(lines),
    )


def _connector_card(
    item: Dict[str, Any], csrf: str, conn, stored: int = 0, recent=None
) -> str:
    connector_id = str(item.get("id") or "")
    provider = _CONNECTOR_PROVIDER.get(connector_id, "local")
    oauth_provider = str(item.get("oauth_provider") or provider)
    status = str(item.get("status") or "available")
    auth = str(item.get("auth") or "local")
    error = item.get("error")
    tone = "ok" if status == "connected" else ("bad" if error else "tag")
    survey = (
        '<dl class="connector-facts">'
        "<div><dt>Last sync</dt><dd>{last}</dd></div>"
        "<div><dt>Stored</dt><dd>{stored}</dd></div>"
        "<div><dt>Actions</dt><dd>{actions}</dd></div>"
        "<div><dt>Scopes</dt><dd>{scopes}</dd></div></dl>"
    ).format(
        last=esc(_ago(item.get("last_sync")) or "never"),
        stored=int(stored),
        actions=len(item.get("actions") or []),
        scopes=len(item.get("scopes") or []),
    )
    if error:
        action = _connector_form(connector_id, csrf, "sync", "Retry sync")
    elif status == "connected":
        action = _connector_form(connector_id, csrf, "sync", "Sync now")
    elif auth == "mock":
        action = _connector_form(connector_id, csrf, "connect", "Connect demo")
    elif auth == "local":
        # The manifest declares whether this local connector points at a file or
        # a directory; the hint is per adapter.
        is_folder = str(item.get("local_path") or "file") == "directory"
        hint = {
            "local.files": "Point at one directory of Markdown or text notes.",
            "local.maildir": "Point at one Maildir folder with cur/ and new/.",
            "local.git": "Point at one local Git repository working tree.",
            "local.ics": "Point at one iCalendar (.ics) file.",
            "local.weather": "Point at one cached forecast JSON file.",
        }.get(connector_id, "Point at one RSS 2.0 or Atom file.")
        action = (
            '<div class="cli">'
            '<code id="setup-{id}">dt config set connector.{id}.path '
            "&lt;absolute-path&gt;</code>"
            '<button class="mini" type="button" data-copy="setup-{id}">Copy</button>'
            "</div>"
            + _connector_form(
                connector_id, csrf, "connect",
                "Connect local folder" if is_folder else "Connect local file",
            )
            + '<p class="authorize-hint">{hint} Daythread reads it in place, '
            "opens no socket, and stores items only after you connect.</p>"
        ).format(id=esc(connector_id), hint=hint)
    elif item.get("callback") == "":
        action = '<p class="authorize-hint">Set DAYTHREAD_UI_ORIGIN on the server to enable browser login.</p>'
    elif _oauth_ready(conn, oauth_provider):
        action = (
            _connector_form(connector_id, csrf, "authorize", "Authorize in browser")
            + "<details class=\"cli-more\"><summary>or authorize from the terminal"
            "</summary><div class=\"cli\">"
            '<code id="cmd-{id}">dt connector auth {id}</code>'
            '<button class="mini" type="button" data-copy="cmd-{id}">Copy</button>'
            "</div></details>"
            '<p class="authorize-hint">Approve access at {label}. The token stays '
            "in the encrypted vault and refreshes automatically.</p>"
        ).format(
            id=esc(connector_id),
            label=esc(_PROVIDER_LABEL.get(provider, provider)),
        )
    else:
        config_key = "oauth.{}.client_id".format(oauth_provider)
        action = (
            '<div class="cli">'
            '<code id="setup-{id}">dt config set {key} &lt;client-id&gt;</code>'
            '<button class="mini" type="button" data-copy="setup-{id}">Copy</button>'
            "</div>"
            '<p class="authorize-hint">Set the client id once, then reload this '
            "page to authorize in the browser. Needs {setup}.</p>"
        ).format(
            id=esc(connector_id),
            key=esc(config_key),
            setup=esc(_CONNECTOR_SETUP.get(oauth_provider, "an OAuth client")),
        )
    if auth == "oauth2" and item.get("callback"):
        action += (
            '<p class="authorize-hint">Register this callback URL with the provider</p>'
            '<div class="cli"><code id="callback-{id}">{url}</code>'
            '<button class="mini" type="button" data-copy="callback-{id}">Copy</button></div>'
        ).format(id=esc(connector_id), url=esc(item["callback"]))
    secondary = ""
    if status == "connected" or error:
        if auth == "oauth2" and item.get("callback") != "" and _oauth_ready(conn, oauth_provider):
            secondary += _connector_form(
                connector_id, csrf, "authorize", "Re-authorize"
            )
        secondary += (
            '<details class="danger-more"><summary>Disconnect</summary>'
            + _connector_form(
                connector_id, csrf, "disconnect", "Clear this connection"
            )
            + '<p class="authorize-hint">Removes the stored token. Synced rows '
            "stay until connector data is deleted.</p></details>"
        )
    error_html = (
        '<p class="conn-error">{}</p>'.format(esc(error)) if error else ""
    )
    recent_html = _connector_recent(list(recent or []))
    return (
        '<li class="connector-card{extra}" id="connector-{id}" data-connector="{id}">'
        '<div class="connector-head"><div class="connector-ident">{mark}'
        "<div><h3>{name}</h3>"
        '<p class="connector-sub">{provider} · {auth}</p></div></div>'
        '<span class="badge {tone}">{status}</span></div>'
        '<p class="connector-desc">{description}</p>'
        "{survey}{recent}{error}"
        '<div class="connector-actions">{action}{secondary}</div></li>'
    ).format(
        extra=" is-demo" if auth == "mock" else "",
        id=esc(connector_id),
        mark=_connector_mark(connector_id),
        name=esc(item.get("name") or connector_id),
        provider=esc(_PROVIDER_LABEL.get(provider, provider)),
        auth=esc(auth),
        tone=tone,
        status=esc(status),
        description=esc(item.get("description") or "No description."),
        survey=survey,
        recent=recent_html,
        error=error_html,
        action=action,
        secondary=secondary,
    )


def _connector_section(
    key: str,
    title: str,
    note: str,
    group: List[Dict[str, Any]],
    csrf: str,
    conn,
    stored: Dict[str, int],
    recent: Dict[str, List[Dict[str, Any]]],
) -> str:
    if not group:
        return ""
    cards = "".join(
        _connector_card(
            item,
            csrf,
            conn,
            stored.get(str(item.get("id") or ""), 0),
            recent.get(str(item.get("id") or ""), []),
        )
        for item in group
    )
    return (
        '<section class="provider-section" aria-labelledby="providers-{key}">'
        '<div class="provider-head"><h2 id="providers-{key}">{title}</h2>'
        '<span class="muted">{note}</span></div>'
        '<ul class="connector-grid">{cards}</ul></section>'
    ).format(
        key=esc(key),
        title=esc(title),
        note=esc(note),
        cards=cards,
    )


def consent_page(page_nonce: str, connector_id: str, location: str, scopes: List[str]) -> str:
    body = (
        '<header class="page-head"><h1>Review requested access</h1></header>'
        '<section class="panel"><h2>{}</h2>'
        '<p>Continue in this browser within five minutes. The provider will ask you to sign in '
        'and approve these permissions.</p><ul>{}</ul>'
        '<a class="head-link" href="{}" rel="noreferrer">Continue to provider</a> '
        '<a href="/ui/connections">Back to Connections</a></section>'
    ).format(esc(connector_id), "".join("<li>{}</li>".format(esc(scope)) for scope in scopes), esc(location))
    return _shell("Review requested access", page_nonce, body, {}, "")


def connections_page(
    conn,
    csrf: str,
    page_nonce: str,
    embed_token: Optional[str] = None,
    notice: Optional[Dict[str, Any]] = None,
    callback_base: Optional[str] = None,
) -> str:
    items = connectors_module.list_connectors(conn)
    if callback_base is not None:
        for item in items:
            if item.get("auth") == "oauth2":
                item["callback"] = callback_base + item["id"] if callback_base else ""
    stored = {
        str(row["connector"]): int(row["n"])
        for row in conn.execute(
            "SELECT connector, COUNT(*) AS n FROM connector_items "
            "GROUP BY connector"
        ).fetchall()
    }
    recent: Dict[str, List[Dict[str, Any]]] = {}
    for row in conn.execute(
        """
        SELECT connector, kind, external_id, payload FROM (
            SELECT connector, kind, external_id, payload,
                   ROW_NUMBER() OVER (
                       PARTITION BY connector ORDER BY ts DESC, id DESC
                   ) AS rn
            FROM connector_items
        ) WHERE rn <= 3 ORDER BY connector, rn
        """
    ).fetchall():
        recent.setdefault(str(row["connector"]), []).append(
            {
                "kind": row["kind"],
                "external_id": row["external_id"],
                "payload": row["payload"],
            }
        )

    def rank(item: Dict[str, Any]) -> int:
        if item.get("error"):
            return 0
        if item.get("status") == "connected":
            return 1
        if item.get("auth") == "mock":
            return 3
        return 2

    items.sort(
        key=lambda item: (rank(item), str(item.get("name") or item.get("id")).lower())
    )
    broken = [item for item in items if item.get("error")]
    connected = [
        item
        for item in items
        if not item.get("error") and item.get("status") == "connected"
    ]
    available = [
        item
        for item in items
        if not item.get("error")
        and item.get("status") != "connected"
        and item.get("auth") != "mock"
    ]
    demo = [
        item
        for item in items
        if not item.get("error")
        and item.get("status") != "connected"
        and item.get("auth") == "mock"
    ]

    sections = [
        _connector_section(
            "attention",
            "Needs attention",
            _count(len(broken), "provider"),
            broken,
            csrf,
            conn,
            stored,
            recent,
        ),
        _connector_section(
            "connected",
            "Connected",
            _count(len(connected), "provider"),
            connected,
            csrf,
            conn,
            stored,
            recent,
        ),
        _connector_section(
            "available",
            "Available",
            "authorize once, then sync",
            available,
            csrf,
            conn,
            stored,
            recent,
        ),
        _connector_section(
            "demo",
            "Demo",
            "fixtures only · no network",
            demo,
            csrf,
            conn,
            stored,
            recent,
        ),
    ]

    notice_html = ""
    if notice:
        kind = str(notice.get("kind") or "")
        connector_id = str(notice.get("id") or "")
        name = next(
            (
                str(item.get("name") or connector_id)
                for item in items
                if str(item.get("id") or "") == connector_id
            ),
            connector_id,
        )
        if kind == "sync":
            extra = ""
            if notice.get("cap_hit"):
                from . import connectors

                extra = " " + connectors.cap_notice(notice)
            if notice.get("updated") or notice.get("removed"):
                extra = " {} updated, {} removed.".format(
                    int(notice.get("updated") or 0), int(notice.get("removed") or 0)
                ) + extra
            notice_html = (
                '<p class="conn-notice" role="status" data-sync-notice>'
                "Synced <strong>{name}</strong>: {inserted} new of {items} "
                "fetched.{extra}</p>"
            ).format(
                name=esc(name),
                inserted=int(notice.get("inserted") or 0),
                items=int(notice.get("items") or 0),
                extra=esc(extra),
            )
        elif kind == "granted":
            notice_html = '<p class="conn-notice" role="status">Connected {}. Choose Sync now to import items.</p>'.format(
                esc(name)
            )
        elif kind in ("expired", "changed", "denied", "paused", "failed"):
            reason = {
                "expired": "The authorization expired.",
                "changed": "Provider settings changed.",
                "denied": "Access was not granted.",
                "paused": "Authorization is paused. Check Trust.",
                "failed": "Check the client settings and network policy.",
            }[kind]
            notice_html = '<p class="conn-error" role="alert">{} · {} Start authorization again.</p>'.format(
                esc(name), reason
            )
        elif kind == "disconnect":
            notice_html = (
                '<p class="conn-notice" role="status" data-sync-notice>'
                "Disconnected <strong>{}</strong>. The stored token was "
                "removed.</p>".format(esc(name))
            )

    body = [
        '<header class="page-head"><div><p class="eyebrow">System</p>'
        "<h1>Connections</h1>"
        '<p class="muted">One place per provider the agent may read from. '
        "Tokens stay in the encrypted local vault, every sync is audited, and a "
        "freeze blocks the network call before it starts.</p></div>"
        '<div class="head-meta"><a class="head-link" href="/ui/trust">'
        'Trust <span aria-hidden="true">→</span></a></div></header>',
        _controls_banner(conn),
        _embed_banner(embed_token),
        notice_html,
        ui_charts.breakdown(
            _count(len(items), "connector"),
            [("Connected", len(connected), "sea"), ("Ready to add", len(available), "stone"),
             ("Errors", len(broken), "coral"), ("Demo", len(demo), "gold")],
        ),
        "".join(sections)
        or '<p class="empty">No connectors registered.</p>',
        '<section class="panel" aria-labelledby="provider-notes">'
        '<div class="panel-head"><h2 id="provider-notes">How authorization works</h2>'
        "</div><ul class=\"notes\">"
        "<li>OAuth providers authorize in the browser, or from the terminal "
        "with <code>dt connector auth &lt;id&gt;</code>. The agent token never "
        "travels through the consent page; it is stored in the encrypted vault. "
        "Set the client id once with "
        "<code>dt config set oauth.&lt;provider&gt;.client_id ...</code>.</li>"
        "<li>A failed sync keeps the last successful rows; Retry sync re-runs "
        "the same connector without touching the token. Re-authorize when the "
        "token is expired or its scopes changed.</li>"
        "<li>Demo connectors never touch the network. They exist so a fresh "
        "install has a working agenda before any account is linked.</li>"
        "</ul></section>",
    ]
    return _shell(
        "Connections",
        page_nonce,
        "\n".join(body),
        {"connected": len(connected), "total": len(items)},
        "",
        embed_token=embed_token,
    )


def _format_money(value: Any) -> str:
    try:
        return "${:.2f}".format(float(value))
    except (TypeError, ValueError):
        return str(value or "—")


def trust_page(
    conn,
    csrf: str,
    page_nonce: str,
    embed_token: Optional[str] = None,
    home: Optional[Path] = None,
) -> str:
    state = controls.status(conn)
    day_budget = budgets.state(conn)["day"]
    flags = controls.list_flags(conn)
    freezes = state.get("freezes") or []

    freeze_rows = "".join(
        '<li class="freeze-row" data-freeze="{scope}">'
        '<span class="badge bad">{scope}</span>'
        '<span class="freeze-main"><span class="freeze-reason">{reason}</span>'
        '<span class="freeze-meta">since {created}</span></span>'
        '<form class="inline" method="post" action="/ui/trust">'
        "{csrf}{next_field}"
        '<input type="hidden" name="action" value="unfreeze">'
        '<input type="hidden" name="scope" value="{scope}">'
        '<button type="submit">Lift freeze</button></form></li>'.format(
            scope=esc(item.get("scope") or "all"),
            reason=esc(item.get("reason") or "no reason recorded"),
            created=esc(_brief_time(item.get("created_at")) or "unknown"),
            csrf=_csrf_field(csrf),
            next_field=_next_field("/ui/trust"),
        )
        for item in freezes
    ) or '<li class="empty">No scope is frozen.</li>'

    flag_rows = "".join(
        '<li class="flag-row"><span>{name}</span>'
        '<span class="badge {tone}">{value}</span></li>'.format(
            name=esc(item.get("name") or "flag"),
            tone="ok" if item.get("enabled") else "tag",
            value="on" if item.get("enabled") else "off",
        )
        for item in flags
    ) or '<li class="empty">No feature flags recorded.</li>'

    budget_rows = []
    for dimension in ("tokens", "usd", "call"):
        used = day_budget.get("used", {}).get(dimension, 0.0)
        limit = day_budget.get("limits", {}).get(dimension)
        if dimension == "usd":
            used_text, limit_text = _format_money(used), _format_money(limit)
        else:
            used_text = "{:,.0f}".format(float(used or 0))
            limit_text = "no cap" if limit is None else "{:,.0f}".format(float(limit))
        budget_rows.append(
            '<div class="budget-row"><span class="budget-label">{dimension}</span>'
            '<span class="budget-value">{used} / {limit}</span>'
            "{meter}</div>".format(
                dimension=esc(dimension),
                used=esc(used_text),
                limit=esc(limit_text),
                meter=_meter(
                    used,
                    limit,
                    "{} of {} {} used".format(used_text, limit_text, dimension),
                ),
            )
        )

    backup_items = []
    backup_count = 0
    backup_dir = Path(home) / "backups" if home is not None else None
    if backup_dir is not None and backup_dir.is_dir():
        try:
            files = sorted(
                backup_dir.glob("*.json"),
                key=lambda path: path.stat().st_mtime,
                reverse=True,
            )
        except OSError:
            files = []
        backup_count = len(files)
        for path in files[:6]:
            try:
                size = path.stat().st_size
            except OSError:
                size = 0
            backup_items.append(
                '<li class="backup-row"><code>{name}</code>'
                '<span class="muted">{size} KB</span></li>'.format(
                    name=esc(path.name), size=max(1, int(round(size / 1024)))
                )
            )
    backups = "".join(backup_items) or '<li class="empty">No backups yet.</li>'

    safe_on = bool(state.get("safe_mode"))
    if safe_on:
        safe_action = (
            '<form class="inline" method="post" action="/ui/trust">'
            "{csrf}{next_field}"
            '<input type="hidden" name="action" value="safe_off">'
            '<input type="hidden" name="confirm" value="1">'
            '<button type="submit">Leave safe mode</button></form>'
        ).format(csrf=_csrf_field(csrf), next_field=_next_field("/ui/trust"))
    else:
        safe_action = (
            '<form class="inline" method="post" action="/ui/trust">'
            "{csrf}{next_field}"
            '<input type="hidden" name="action" value="safe_on">'
            '<button type="submit">Enter safe mode</button></form>'
        ).format(csrf=_csrf_field(csrf), next_field=_next_field("/ui/trust"))

    freeze_form = (
        '<form class="freeze-form" method="post" action="/ui/trust">'
        "{csrf}{next_field}"
        '<input type="hidden" name="action" value="freeze">'
        '<label class="field"><span>Scope</span><select name="scope">'
        '<option value="external">external</option>'
        '<option value="proactivity">proactivity</option>'
        '<option value="sync">sync</option>'
        '<option value="all">all</option></select></label>'
        '<label class="field"><span>Reason</span>'
        '<input type="text" name="reason" required maxlength="200" '
        'placeholder="why this must stop"></label>'
        '<button type="submit">Freeze</button></form>'
    ).format(csrf=_csrf_field(csrf), next_field=_next_field("/ui/trust"))

    backup_form = ""
    if home is not None:
        backup_form = (
            '<form class="inline" method="post" action="/ui/trust">'
            "{csrf}{next_field}"
            '<input type="hidden" name="action" value="backup">'
            '<button type="submit">Create backup now</button></form>'
        ).format(csrf=_csrf_field(csrf), next_field=_next_field("/ui/trust"))

    body = [
        '<header class="page-head"><div><p class="eyebrow">System</p>'
        "<h1>Trust &amp; safety</h1>"
        '<p class="muted">The kill switch, safe mode, spend caps and backups. '
        "Every change is audited with the operator as actor.</p></div></header>",
        _embed_banner(embed_token),
        '<div class="stats stats-4">'
        '<div class="stat"><span class="stat-label">Safe mode</span>'
        '<span class="stat-value">{safe}</span></div>'
        '<div class="stat"><span class="stat-label">Frozen scopes</span>'
        '<span class="stat-value">{frozen}</span></div>'
        '<div class="stat"><span class="stat-label">Budget today</span>'
        '<span class="stat-value">{spent}</span></div>'
        '<div class="stat"><span class="stat-label">Backups</span>'
        '<span class="stat-value">{backups}</span></div></div>'.format(
            safe="On" if safe_on else "Off",
            frozen=len(freezes),
            spent=_format_money(day_budget.get("used", {}).get("usd", 0.0)),
            backups=backup_count,
        ),
        '<div class="cols trust-cols"><div class="col col-main">',
        '<section class="panel" data-trust aria-labelledby="safe-mode">'
        '<div class="panel-head"><h2 id="safe-mode">Safe mode</h2>'
        '<span class="badge {tone}">{state}</span></div>'
        "<p>Local-only mode refuses connectors, webhooks, MCP and model egress. "
        "Leaving it restores the previous egress policy.</p>{action}</section>".format(
            tone="bad" if safe_on else "ok",
            state="engaged" if safe_on else "off",
            action=safe_action,
        ),
        '<section class="panel" aria-labelledby="freezes">'
        '<div class="panel-head"><h2 id="freezes">Kill switch</h2>'
        '<span class="muted">{}</span></div>'
        '<ul class="freeze-list">{}</ul>{}'
        "</section>".format(_count(len(freezes), "active freeze"), freeze_rows, freeze_form),
        '<section class="panel" aria-labelledby="budget">'
        '<div class="panel-head"><h2 id="budget">Daily budget</h2>'
        '<span class="muted">UTC day</span></div>'
        '<div class="budget-list">{}</div>'
        '<p class="muted">Caps come from <code>dt budget set --scope day</code>; '
        "runs stop before they exceed them.</p></section>".format(
            "".join(budget_rows)
        ),
        "</div><div class=\"col col-side\">",
        '<section class="panel" aria-labelledby="flags">'
        '<div class="panel-head"><h2 id="flags">Feature flags</h2></div>'
        '<ul class="flag-list">{}</ul></section>'.format(flag_rows),
        '<section class="panel" data-backups aria-labelledby="backups">'
        '<div class="panel-head"><h2 id="backups">Backups</h2>{}</div>'
        '<ul class="backup-list">{}</ul>'
        '<p class="muted">Backups are written to <code>backups/</code> under the '
        "Daythread home and can be restored with <code>dt backup restore</code>."
        "</p></section>".format(backup_form, backups),
        "</div></div>",
    ]
    return _shell(
        "Trust",
        page_nonce,
        "\n".join(body),
        {"safe_mode": safe_on, "frozen": state.get("frozen", [])},
        "",
        embed_token=embed_token,
    )



def _sync_status_section(conn) -> str:
    """Read-only sync status panel on /ui/system (A05.4, #109 slice 1).

    Reads ``syncops.status`` when this device has an id. When the setting is
    absent it reads the sync tables with SELECTs only, because
    ``device_id``/``push_slot``/``status`` would create the missing setting on
    a GET (the panel must never mutate the database).
    """
    local = get_setting(conn, "device.id", "") or ""
    not_registered = not bool(local)
    if not not_registered:
        state = syncops.status(conn)
        device = str(state.get("device_id") or "")
        tables = state.get("tables") or {}
        devices = state.get("devices") or []
        applied = int(state.get("applied_ops") or 0)
        conflicts = int(state.get("conflicts") or 0)
        erased = int(state.get("erased") or 0)
    else:
        device = ""
        versions = {
            row["entity_table"]: int(row["last_version"] or 0)
            for row in conn.execute(
                "SELECT entity_table, last_version FROM sync_state"
            )
        }
        tables = {
            table: {"version": versions.get(table, 0), "push_cursor": 0}
            for table in syncops.SYNCABLE_TABLES
        }
        devices = [
            dict(row)
            for row in conn.execute(
                "SELECT device_id, last_seen, last_ack_version "
                "FROM sync_devices ORDER BY device_id"
            )
        ]
        applied = int(
            conn.execute("SELECT COUNT(*) FROM sync_applied").fetchone()[0]
        )
        conflicts = len(syncops.conflicts(conn))
        erased = int(
            conn.execute("SELECT COUNT(*) FROM sync_erased").fetchone()[0]
        )

    table_items = []
    pending_total = 0
    for table in syncops.SYNCABLE_TABLES:
        info = tables.get(table) or {}
        version = int(info.get("version") or 0)
        cursor = int(info.get("push_cursor") or 0)
        pending = max(version - cursor, 0)
        if not not_registered:
            pending_total += pending
        tone = "warn" if pending > 0 else "ok"
        table_items.append(
            (
                '<li class="health-row" data-sync-table="{table}">'
                '<div class="panel-head"><h3><code>{table}</code></h3>'
                '<span class="badge {tone}">{pending} pending</span></div>'
                '<p class="muted">version {version} · push cursor {cursor}'
                " · {pending} pending</p></li>"
            ).format(
                table=esc(table),
                tone=tone,
                pending=pending,
                version=version,
                cursor=cursor,
            )
        )

    device_items = []
    for item in devices:
        device_key = item.get("device_id")
        seen = _health_time(item.get("last_seen"))
        ack = int(item.get("last_ack_version") or 0)
        device_items.append(
            (
                '<li class="health-row" data-sync-device="{device}">'
                '<div class="panel-head"><h3><code>{device}</code></h3>'
                '<span class="badge tag">ack v{ack}</span></div>'
                '<p class="muted">last seen {seen}</p></li>'
            ).format(
                device=esc(device_key),
                ack=ack,
                seen=esc(seen),
            )
        )

    if not_registered:
        convergence = "not-registered"
        badge_text = "not registered yet"
        badge_tone = "tag"
        pending_attr = 0
        local_line = "Local device: not registered yet"
    else:
        convergence = "pending" if pending_total > 0 else "in-sync"
        badge_text = "{} pending".format(pending_total) if pending_total else "in sync"
        badge_tone = "warn" if pending_total > 0 else "ok"
        pending_attr = pending_total
        local_line = "Local device: <code data-sync-local-device>{}</code>".format(
            esc(device)
        )

    counts = (
        '<span data-sync-applied="{applied}">applied ops {applied}</span> · '
        '<a href="/ui/conflicts" data-sync-conflicts="{conflicts}">'
        "open conflicts {conflicts}</a> · "
        '<span data-sync-erased="{erased}">erased {erased}</span>'
    ).format(applied=applied, conflicts=conflicts, erased=erased)

    return (
        '<section class="panel" data-sync-status-panel '
        'data-sync-convergence="{convergence}" data-sync-pending="{pending}" '
        'aria-labelledby="sync-status-h">'
        '<div class="panel-head"><h2 id="sync-status-h">Sync status</h2>'
        '<span class="badge {badge_tone}">{badge_text}</span>'
        '<a class="panel-link" href="/ui/conflicts">Conflicts</a></div>'
        '<p class="muted">{local_line}</p>'
        '<ul class="plain">{table_rows}</ul>'
        '<ul class="plain">{device_rows}</ul>'
        '<p class="muted">{counts}</p>'
        "</section>"
    ).format(
        convergence=convergence,
        pending=pending_attr,
        badge_tone=badge_tone,
        badge_text=esc(badge_text),
        local_line=local_line,
        table_rows="".join(table_items),
        device_rows="".join(device_items)
        or '<li class="health-empty">No peer device recorded yet.</li>',
        counts=counts,
    )


def _policy_section(conn) -> str:
    """Read-only Policy panel on /ui/system (S9, #771)."""

    def state(message: str, marker: str) -> str:
        return (
            '<section class="panel" data-policy-panel aria-labelledby="policy-h">'
            '<div class="panel-head"><h2 id="policy-h">Policy</h2></div>'
            '<p class="muted" {marker}>{message}</p></section>'
        ).format(marker=marker, message=message)

    try:
        version = policy_store.active_version(conn)
        if version is None:
            return state(
                "No active policy document — legacy risk settings apply.",
                "data-policy-empty",
            )
        digest, rules = policy_store.load_version(conn, version)
    except Exception:
        return state("Policy state is unreadable.", "data-policy-unreadable")

    rows = []
    for rule in rules:
        enabled = "true" if rule.enabled else "false"
        matches = " ".join(
            '<span class="muted">{key}={value}</span>'.format(
                key=esc(key), value=esc(rule.match[key])
            )
            for key in sorted(rule.match)
        )
        rows.append(
            (
                '<li class="card health-row" data-policy-rule="{id}" '
                'data-policy-decision="{decision}" data-policy-enabled="{enabled}">'
                '<div class="panel-head"><h3><code>{id}</code></h3>'
                '<span class="badge {decision_tone}">{decision}</span>'
                '<span class="badge {enabled_tone}">{enabled_label}</span></div>'
                '<div class="run-sub"><span class="muted">priority {priority}</span>'
                "{matches}</div>{reason}</li>"
            ).format(
                id=esc(rule.id),
                decision=esc(rule.decision),
                enabled=enabled,
                decision_tone={"allow": "ok", "ask": "warn", "deny": "bad"}.get(
                    rule.decision, "tag"
                ),
                enabled_tone="ok" if rule.enabled else "tag",
                enabled_label="enabled" if rule.enabled else "disabled",
                priority=esc(rule.priority),
                matches=matches,
                reason='<p class="muted">{}</p>'.format(esc(rule.reason)) if rule.reason else "",
            )
        )
    note = "version {} · {} rule{}".format(
        esc(version), len(rules), "" if len(rules) == 1 else "s"
    )
    return (
        '<section class="panel" data-policy-panel data-policy-version="{version}" '
        'data-policy-rule-count="{count}" aria-labelledby="policy-h">'
        '<div class="panel-head"><h2 id="policy-h">Policy</h2>'
        '<span class="muted">{note}</span></div>'
        '<p class="muted">digest <code data-policy-digest="{digest}">{digest}</code></p>'
        '<ul class="plain">{rows}</ul></section>'
    ).format(
        version=esc(version),
        count=len(rules),
        note=note,
        digest=esc(digest),
        rows="".join(rows) or '<li class="health-empty">No policy rules.</li>',
    )


def system_page(
    conn,
    page_nonce: str,
    embed_token: Optional[str] = None,
) -> str:
    """Read-only health snapshot: scheduler, webhooks, breakers, connectors."""

    def badge(label: Any, tone: str = "tag") -> str:
        return '<span class="badge {}">{}</span>'.format(tone, esc(label))

    runs = scheduler.list_scheduler_runs(conn, limit=12)
    subscriptions = webhook.list_subscriptions(conn, include_inactive=True)
    try:
        warn_days = int(get_setting(conn, "webhook.expiry_warn_days", "14") or 14)
    except (TypeError, ValueError):
        warn_days = 14
    expiring = webhook.list_subscriptions(
        conn, include_inactive=False, expiring_days=warn_days
    )
    breaker_rows = [dict(row) for row in breakers.list_rows(conn)]
    connector_rows = connectors_module.list_connectors(conn)
    connected = [item for item in connector_rows if item.get("status") == "connected"]

    failed_connectors = [item for item in connector_rows if item.get("error")]
    open_breakers = [
        item
        for item in breaker_rows
        if item.get("state") in (breakers.OPEN, breakers.HALF_OPEN)
    ]
    renewals = [
        item
        for item in subscriptions
        if item.get("status") == "active" and item.get("renew_required")
    ]

    reasons = []
    if failed_connectors:
        reasons.append(
            "{} connector{} last sync failed".format(
                len(failed_connectors), "" if len(failed_connectors) == 1 else "s"
            )
        )
    if open_breakers:
        reasons.append(
            "{} circuit breaker{} open or probing".format(
                len(open_breakers), "" if len(open_breakers) == 1 else "s"
            )
        )
    if renewals:
        count = len(renewals)
        reasons.append(
            "{} webhook subscription{} {} renewal".format(
                count,
                "" if count == 1 else "s",
                "needs" if count == 1 else "need",
            )
        )
    elif expiring:
        reasons.append(
            "{} webhook subscription{} expire within {} days".format(
                len(expiring), "" if len(expiring) == 1 else "s", warn_days
            )
        )
    if runs and str(runs[0].get("status")) == "error":
        reasons.append("the latest scheduler run failed")

    observed = bool(runs or connected or subscriptions or breaker_rows)
    if not observed:
        state, state_label, state_tone = "unknown", "No health data yet", "tag"
    elif reasons:
        state, state_label, state_tone = "attention", "Needs attention", "bad"
    else:
        state, state_label, state_tone = "ok", "All clear", "ok"

    run_items = []
    for run in runs:
        status = str(run.get("status") or "unknown")
        if status == "error":
            tone = "bad"
        elif status == "delivered":
            tone = "ok"
        elif status == "queued":
            tone = "warn"
        else:
            tone = "tag"
        run_items.append(
            (
                '<li class="card health-row" data-scheduler-run="{id}">'
                '<div class="panel-head"><h2>{job} · {scheduled}</h2>'
                "{status_badge}</div>"
                '<div class="run-sub"><span class="muted">started {started}</span>'
                '<span class="muted">finished {finished}</span>{already}</div></li>'
            ).format(
                id=esc(run.get("id")),
                job=esc(run.get("job") or "job"),
                scheduled=esc(run.get("scheduled_for") or "—"),
                status_badge=badge(status, tone),
                started=esc(_health_time(run.get("started_at"))),
                finished=esc(_health_time(run.get("finished_at"))),
                already=badge("already ran") if run.get("already_ran") else "",
            )
        )

    subscription_items = []
    for item in subscriptions:
        renew_state = str(item.get("renew_state") or "active")
        tone = (
            "bad"
            if item.get("renew_required")
            else ("warn" if renew_state == "expiring" else "tag")
        )
        expiry = _health_time(item.get("expires_at")) if item.get("expires_at") else "never"
        subscription_items.append(
            (
                '<li class="card health-row" data-webhook="{source}">'
                '<div class="panel-head"><h2>{source}</h2>{renew}</div>'
                '<div class="run-sub">{provider}{status}'
                '<span class="muted">expires {expiry}</span></div></li>'
            ).format(
                source=esc(item.get("source") or "source"),
                renew=badge(renew_state, tone),
                provider=badge(item.get("provider") or "generic"),
                status=badge(item.get("status") or "unknown"),
                expiry=esc(expiry),
            )
        )

    breaker_items = []
    for item in breaker_rows:
        breaker_state = str(item.get("state") or "closed")
        tone = (
            "bad"
            if breaker_state == breakers.OPEN
            else ("warn" if breaker_state == breakers.HALF_OPEN else "ok")
        )
        opened = (
            _health_time(item.get("opened_at")) if item.get("opened_at") else "not opened"
        )
        probe = (
            _health_time(item.get("next_probe_at"))
            if item.get("next_probe_at")
            else "none scheduled"
        )
        breaker_items.append(
            (
                '<li class="card health-row" data-breaker="{key}">'
                '<div class="panel-head"><h2><code>{key}</code></h2>{state}</div>'
                '<div class="run-sub">{failures}'
                '<span class="muted">opened {opened}</span>'
                '<span class="muted">next probe {probe}</span></div></li>'
            ).format(
                key=esc(item.get("key")),
                state=badge(breaker_state, tone),
                failures=badge(
                    "{} failures".format(int(item.get("failures") or 0))
                ),
                opened=esc(opened),
                probe=esc(probe),
            )
        )

    connector_items = []
    for item in connector_rows:
        status = str(item.get("status") or "available")
        error = item.get("error")
        connector_items.append(
            (
                '<li class="card health-row" data-connector-health="{id}">'
                '<div class="panel-head"><h2>{name}</h2>{status}</div>'
                '<div class="run-sub"><span class="muted">last sync {last}</span>'
                "{error_badge}</div>{error_text}</li>"
            ).format(
                id=esc(item.get("id")),
                name=esc(item.get("name") or item.get("id") or "connector"),
                status=badge(
                    status,
                    "bad" if error else ("ok" if status == "connected" else "tag"),
                ),
                last=esc(_health_time(item.get("last_sync"))),
                error_badge=badge("sync failed", "bad") if error else "",
                error_text='<p class="muted" data-sync-error>{}</p>'.format(
                    esc(error)
                )
                if error
                else "",
            )
        )

    summary = (
        '<section class="panel" data-system-health="{state}" '
        'aria-labelledby="system-health-h">'
        '<div class="panel-head"><h2 id="system-health-h">Health</h2>'
        '<span class="muted">Server status</span></div>'
        '<p class="health-summary">{tone_badge}'
        '<span class="health-label">{label}</span></p>{reasons}'
        "<p class=\"muted\">Built from scheduler runs, webhook expiry, circuit "
        "breakers and connector sync state; nothing is sampled or cached.</p>"
        "</section>"
    ).format(
        state=esc(state),
        tone_badge=badge(state, state_tone),
        label=esc(state_label),
        reasons='<ul class="health-reasons">{}</ul>'.format(
            "".join("<li>{}</li>".format(esc(reason)) for reason in reasons)
        )
        if reasons
        else "",
    )

    scheduler_section = (
        '<section class="panel" data-scheduler-panel '
        'aria-labelledby="scheduler-h">'
        '<div class="panel-head"><h2 id="scheduler-h">Scheduler</h2>'
        '<span class="muted">{count}</span></div><ul class="plain">{rows}</ul>'
        '<p class="muted">Jobs: {jobs}. A job that has never run stays missing '
        "rather than being assumed healthy.</p></section>"
    ).format(
        count=_count(len(runs), "run"),
        rows="".join(run_items)
        or '<li class="health-empty">No scheduler run recorded yet.</li>',
        jobs=esc(", ".join(scheduler.JOBS)),
    )

    webhook_section = (
        '<section class="panel" data-webhook-panel aria-labelledby="webhook-h">'
        '<div class="panel-head"><h2 id="webhook-h">Webhook expiry</h2>'
        '<span class="muted">{count} · {expiring} within {days}d</span></div>'
        '<ul class="plain">{rows}</ul></section>'
    ).format(
        count=_count(len(subscriptions), "subscription"),
        expiring=len(expiring),
        days=warn_days,
        rows="".join(subscription_items)
        or '<li class="health-empty">No webhook subscription recorded.</li>',
    )

    breaker_section = (
        '<section class="panel" data-breaker-panel aria-labelledby="breaker-h">'
        '<div class="panel-head"><h2 id="breaker-h">Circuit breakers</h2>'
        '<span class="muted">{open} open or probing · {total} tracked</span>'
        '</div><ul class="plain">{rows}</ul></section>'
    ).format(
        open=len(open_breakers),
        total=len(breaker_rows),
        rows="".join(breaker_items)
        or '<li class="health-empty">No breaker has tripped.</li>',
    )

    connector_section = (
        '<section class="panel" data-connector-health-panel '
        'aria-labelledby="connector-health-h">'
        '<div class="panel-head"><h2 id="connector-health-h">Connector sync</h2>'
        '<span class="muted">{connected} connected · {failed} failing '
        '<a class="panel-link" href="/ui/connections">Manage</a></span></div>'
        '<ul class="plain">{rows}</ul></section>'
    ).format(
        connected=len(connected),
        failed=len(failed_connectors),
        rows="".join(connector_items),
    )

    try:
        sync_section = _sync_status_section(conn)
    except Exception:
        # A page must still render if the sync tables are unreadable; the API
        # route is where that condition is reported by name.
        sync_section = (
            '<section class="panel" data-sync-status-panel '
            'aria-labelledby="sync-status-h">'
            '<div class="panel-head"><h2 id="sync-status-h">Sync status</h2>'
            "</div>"
            '<p class="muted">Sync state is unreadable.</p></section>'
        )

    body = [
        '<header class="page-head"><div><p class="eyebrow">Operations</p>'
        "<h1>System health</h1>"
        '<p class="muted">One read-only snapshot of the scheduler, webhook '
        "expiry, circuit breakers and connector sync state.</p></div>"
        '<a class="head-link" href="/ui/trust">Trust &amp; controls →</a>'
        "</header>",
        _controls_banner(conn),
        _embed_banner(embed_token),
        summary,
        scheduler_section,
        webhook_section,
        breaker_section,
        connector_section,
        sync_section,
        _policy_section(conn),
        '<p class="muted">Advisory only; use <code>dt scheduler tick</code>, '
        "<code>dt webhook renew</code> or <code>dt breaker reset</code>.</p>",
    ]
    return _shell(
        "System health",
        page_nonce,
        "\n".join(body),
        {"health": state, "reasons": len(reasons)},
        "",
        embed_token=embed_token,
    )


def error_page(problem: Dict[str, Any], page_nonce: str = "") -> str:
    """Render a failure with code, next step and a copyable trace id (never a traceback)."""
    trace_id = esc(problem.get("trace_id", ""))
    body = (
        '<section class="error" role="alert">'
        "<h1>{title}</h1>"
        '<p class="detail">{detail}</p>'
        '<p class="next"><strong>Next step:</strong> {remediation}</p>'
        '<p class="trace">Trace id: <code id="trace-id">{trace}</code> '
        '<button type="button" data-copy="trace-id">Copy</button></p>'
        '<p class="code">code: {code} · {category}</p>'
        "</section>"
    ).format(
        title=esc(problem.get("title", "Error")),
        detail=esc(problem.get("detail", "")),
        remediation=esc(problem.get("remediation", "")),
        trace=trace_id,
        code=esc(problem.get("code", "")),
        category=esc(problem.get("category", "")),
    )
    payload = {"code": problem.get("code", ""), "trace_id": problem.get("trace_id", "")}
    return _shell(str(problem.get("title", "Error")), page_nonce, body, payload, _COPY_TRACE_SCRIPT)


def _bar(sent: int, maximum: int) -> str:
    return _meter(
        sent,
        maximum,
        "{} of {} interrupts".format(sent, maximum),
        css="bar",
    )


def proactivity_page(
    conn, page_nonce: str, embed_token: Optional[str] = None
) -> str:
    report = proactivity.weekly_report(
        conn, week="current", home=None, deliver=False, persist=False
    )
    counts = report["counts"]
    budget_rows = "".join(
        "<li>{} {} <span class=\"muted\">{} / {}</span></li>".format(
            esc(row["date"]), _bar(row["sent"], row["max_sent"]), row["sent"], row["max_sent"]
        )
        for row in counts["budget"]
    ) or '<li class="muted">No interrupts recorded this week.</li>'
    kinds = "".join(
        "<li>{}: {}</li>".format(esc(kind), count)
        for kind, count in sorted(counts["delivered_by_kind"].items())
    ) or '<li class="muted">Nothing delivered.</li>'
    muted = "".join(
        "<li><code>{}</code> ×{}</li>".format(esc(topic["topic_hash"]), topic["count"])
        for topic in counts["top_muted_topics"]
    ) or '<li class="muted">No muted topics.</li>'
    body = [
        '<header class="page-head"><div><p class="eyebrow">Transparency</p>'
        "<h1>Proactivity</h1>"
        '<p class="muted">{} to {} · {} · checksum <code>{}</code></p>'
        "</div></header>".format(
            esc(report["week_start"]),
            esc(report["week_end"]),
            esc(report["timezone"]),
            esc(report["checksum"][:16]),
        ),
        _embed_banner(embed_token),
        '<h2 id="interrupts">Interrupts</h2>',
        '<div class="card" data-proactivity-report><p>{} interrupts · {} deferred · {} false positives</p>'
        "<ul class=\"plain\">{}</ul></div>".format(
            counts["interrupts"],
            counts["deferred"]["total"],
            counts["false_positives"],
            budget_rows,
        ),
        '<h2 id="delivered">Delivered by kind</h2><ul class="plain">{}</ul>'.format(kinds),
        '<h2 id="muted">Muted topics (hashed)</h2><ul class="plain">{}</ul>'.format(muted),
        '<p class="muted">No candidate titles or message bodies appear here; '
        "topics are one-way hashes.</p>",
    ]
    if report.get("incomplete"):
        body.insert(
            2,
            '<p class="card warning">Incomplete: {}</p>'.format(
                esc(report.get("incomplete_reason", "unknown"))
            ),
        )
    return _shell("Proactivity", page_nonce, "\n".join(body), {"report": report}, "")


def _commitment_actions(item: Dict[str, Any], csrf: str) -> str:
    status = str(item.get("status") or "")
    identifier = esc(item.get("id") or "")
    csrf_field = _csrf_field(csrf)
    next_field = _next_field("/ui/commitments")
    if status == "proposed":
        due = str(item.get("due_at") or item.get("due_raw") or "")[:10]
        return (
            '<form class="commitment-action" method="post" '
            'action="/ui/commitments/{id}">{csrf}{next}'
            '<input type="hidden" name="action" value="confirm">'
            '<label class="inline-field">Due <input type="date" name="due" '
            'value="{due}" required></label>'
            '<button type="submit">Confirm</button></form>'
            '<form class="inline" method="post" action="/ui/commitments/{id}">'
            "{csrf}{next}"
            '<input type="hidden" name="action" value="drop">'
            '<button type="submit">Drop</button></form>'
        ).format(
            id=identifier,
            csrf=csrf_field,
            next=next_field,
            due=esc(due),
        )
    if status == "active":
        return (
            '<form class="commitment-action" method="post" '
            'action="/ui/commitments/{id}">{csrf}{next}'
            '<input type="hidden" name="action" value="snooze">'
            '<label class="inline-field">Until <input type="date" name="until" '
            'required></label>'
            '<button type="submit">Snooze</button></form>'
            '<form class="inline" method="post" action="/ui/commitments/{id}">'
            "{csrf}{next}"
            '<input type="hidden" name="action" value="complete">'
            '<button type="submit">Complete</button></form>'
            '<form class="inline" method="post" action="/ui/commitments/{id}">'
            "{csrf}{next}"
            '<input type="hidden" name="action" value="drop">'
            '<button type="submit">Drop</button></form>'
        ).format(id=identifier, csrf=csrf_field, next=next_field)
    if status == "needs_review":
        return (
            '<form class="inline" method="post" action="/ui/commitments/{id}">'
            "{csrf}{next}"
            '<input type="hidden" name="action" value="drop">'
            '<button type="submit">Drop</button></form>'
        ).format(id=identifier, csrf=csrf_field, next=next_field)
    return ""


def commitments_page(
    conn, csrf: str, page_nonce: str, embed_token: Optional[str] = None
) -> str:
    items = commitments.list_commitments(conn)
    order = ("proposed", "active", "needs_review", "snoozed", "done", "dropped")
    labels = {
        "proposed": "Proposed",
        "active": "Active",
        "needs_review": "Needs review",
        "snoozed": "Snoozed",
        "done": "Completed",
        "dropped": "Dropped",
    }
    sections = []
    for status in order:
        group = [item for item in items if item.get("status") == status]
        if not group:
            continue
        rows = []
        for item in group:
            raw_due = item.get("due_at") or item.get("due_raw") or ""
            due = _brief_time(str(raw_due)[:10]) if raw_due else "unset"
            clarify = (
                '<span class="badge warn">needs clarification</span>'
                if item.get("needs_clarification")
                else ""
            )
            reason = ""
            if item.get("review_reason"):
                reason = '<p class="review-reason">{}</p>'.format(
                    esc(item["review_reason"])
                )
            rows.append(
                '<li class="row commitment-row" id="commitment-{id}" '
                'data-commitment="{id}">'
                '<p class="card-meta"><span class="badge {cls}">{status}</span>'
                '<span class="muted">due {due}</span>{clarify}</p>'
                "<h3>{description}</h3>"
                '<p class="muted">{direction} · {counterparty}</p>{reason}'
                "<div class=\"commitment-actions\">{actions}</div></li>".format(
                    id=esc(item["id"]),
                    status=esc(item["status"]),
                    cls=esc(_state_class(str(item["status"])) or "tag"),
                    due=esc(due),
                    clarify=clarify,
                    description=esc(item["description"]),
                    direction=esc(item.get("direction") or "outbound"),
                    counterparty=esc(
                        item.get("counterparty") or "no counterparty"
                    ),
                    reason=reason,
                    actions=_commitment_actions(item, csrf),
                )
            )
        sections.append(
            '<section class="commitment-section" aria-labelledby="status-{key}">'
            '<div class="panel-head"><h2 id="status-{key}">{label}</h2>'
            '<span class="muted">{count}</span></div>'
            '<ul class="plain" data-commitments>{rows}</ul></section>'.format(
                key=status,
                label=esc(labels[status]),
                count=_count(len(group), "commitment"),
                rows="".join(rows),
            )
        )
    body = [
        '<header class="page-head"><div><p class="eyebrow">Follow-through</p>'
        "<h1>Commitments</h1>"
        '<p class="muted">Proposals stay untracked until you confirm them. '
        "Confirm, snooze, complete or drop without leaving the page; due "
        "reminders become candidates, never sends.</p></div>"
        '<div class="head-meta"><a class="head-link" href="/ui/inbox">'
        'Inbox <span aria-hidden="true">→</span></a></div></header>',
        _controls_banner(conn),
        _embed_banner(embed_token),
        '<section class="panel" aria-labelledby="new-commitment">'
        '<h2 id="new-commitment">Propose a commitment</h2>'
        '<form class="filters" method="post" action="/ui/commitments">{csrf}'
        '<label>Direction <select name="direction"><option value="outbound">I owe</option>'
        '<option value="inbound">I expect</option></select></label>'
        '<label>Description <input name="description" required maxlength="500"></label>'
        '<label>With <input name="counterparty" maxlength="120"></label>'
        '<label>Due <input type="date" name="due"></label>'
        '<button type="submit">Propose</button></form></section>'.format(
            csrf=_csrf_field(csrf),
        ),
        "".join(sections)
        or '<section class="commitment-section">'
        '<ul class="plain" data-commitments>'
        '<li class="muted">No commitments. They appear here when you record '
        "one or a run proposes one.</li></ul></section>",
    ]
    return _shell(
        "Commitments",
        page_nonce,
        "\n".join(body),
        {"count": len(items)},
        "",
        embed_token=embed_token,
    )



def _calendar_warning(conn, run: Dict[str, Any]) -> str:
    """Advisory only. Recompute on each review and disclose no other titles."""
    for step in (run.get("plan") or {}).get("steps", []):
        if step.get("tool") not in ("calendar.add", "calendar.move"):
            continue
        args = step.get("args") or {}
        start, end = args.get("start"), args.get("end")
        if not isinstance(start, str) or not isinstance(end, str):
            continue
        exclude = str(args.get("id", "")) if step["tool"] == "calendar.move" else ""
        rows = conn.execute(
            "SELECT start, end FROM calendar_events WHERE id <> ?"
            " AND julianday(start) < julianday(?) AND julianday(end) > julianday(?)"
            " AND julianday(start) < julianday(end)", (exclude, end, start),
        )
        if any(not _all_day_event(dict(row)) for row in rows):
            return ('<p role="status"><strong>Schedule conflict</strong> · '
                    'Overlaps another timed event. Approve to keep both.</p>')
    return ""


def approvals_page(
    conn,
    csrf: str,
    page_nonce: str,
    embed_token: Optional[str] = None,
    decided: str = "",
    decided_run: str = "",
) -> str:
    # The page is the approver's read surface: build every row from the
    # display copy so the stored intent and plan text are redacted too.
    runs = [
        runtime.display_run(runtime.get_run(conn, item["id"]))
        for item in runtime.pending_runs(conn)
    ]
    rows = []
    for position, run in enumerate(runs):
        diff = "\n".join(approval_diff(run))
        findings = run.get("findings") or []
        dlp_info = run.get("dlp") or {}
        finding_note = ""
        if findings or dlp_info.get("error"):
            # Say which rule hid a value, never the value: an approver needs to
            # know the preview was masked, and by what.
            kinds = ", ".join(
                sorted({str(finding.get("kind") or "finding") for finding in findings})
            ) or "none"
            finding_note = (
                '<p class="muted" data-dlp-findings="{payload}">DLP findings: {kinds}'
                "{error}</p>"
            ).format(
                payload=esc(json.dumps(findings, ensure_ascii=False, sort_keys=True)),
                kinds=esc(kinds),
                error=esc(
                    " (preview redacted after a redactor error)"
                    if dlp_info.get("error")
                    else ""
                ),
            )
        rows.append(
            '<li class="row{selected}" id="review-{run_id}" data-run="{run_id}" tabindex="-1" aria-label="{label}">'
            '<p class="card-meta">'
            '<span class="badge {rcls}">{risk}</span>'
            "<time>{created}</time></p>"
            "<h3>{intent}</h3>"
            "{finding_note}"
            '<h4 class="review-title">{icon}Proposed changes</h4>'
            '<pre class="diff" data-diff>{diff}</pre>'
            '<form method="post" action="/ui/approvals/{run_id}">'
            '<input type="hidden" name="csrf" value="{csrf}">'
            '<input type="hidden" name="decision" value="">'
            '<button type="submit" name="decision" value="approve">Approve <kbd>a</kbd></button> '
            '<button type="submit" name="decision" value="reject">Reject <kbd>r</kbd></button>'
            "</form></li>".format(
                selected=" sel" if position == 0 else "",
                run_id=esc(run.get("id", "")),
                label=esc(run.get("intent", "")),
                risk=esc(run.get("risk", "risk")),
                rcls=esc(_risk_class(run.get("risk"))),
                created=esc(_short_time(run.get("created_at", ""))),
                intent=esc(run.get("intent", run.get("tool", "run"))),
                icon=_icon("approvals"),
                finding_note=finding_note + _calendar_warning(conn, run),
                diff=esc(diff),
                csrf=esc(csrf),
            )
        )
    decision = ""
    if decided in ("approve", "reject") and decided_run:
        decision = (
            '<p class="card" role="status" aria-live="polite" aria-atomic="true" '
            'tabindex="-1" autofocus data-decision="{outcome}" data-run="{run}">'
            '{verb} run <code>{run}</code>. <a href="/ui/runs/{run}">View outcome</a> {next}</p>'
        ).format(
            outcome=esc(decided),
            run=esc(decided_run),
            verb="Approved" if decided == "approve" else "Rejected",
            next=(
                "The next pending approval has focus."
                if runs
                else "Nothing is pending now."
            ),
        )
        if decided == "approve":
            saved = conn.execute("SELECT plan, state FROM runs WHERE id = ?", (decided_run,)).fetchone()
            steps = json.loads(saved["plan"]).get("steps", []) if saved and saved["plan"] else []
            day = None
            if len(steps) == 1 and steps[0].get("tool") in ("calendar.add", "calendar.move", "calendar.cancel"):
                args = steps[0].get("args", {})
                if saved["state"] == "completed":
                    day = _event_day({"start": args.get("start") or args.get("previous_start"),
                                      "end": args.get("end") or args.get("previous_end")})
                else:
                    decision += '<p>Calendar change did not complete. Check the run before trying again.</p>'
            if day:
                decision += '<a class="head-link" href="/ui/calendar?day={}">View calendar day</a>'.format(
                    day.isoformat()
                )
    body = [
        '<header class="page-head"><div><p class="eyebrow">Review queue</p>'
        "<h1>Approvals</h1>"
        '<p class="muted">Move with <kbd>j</kbd>/<kbd>k</kbd>, approve with <kbd>a</kbd>, '
        "reject with <kbd>r</kbd>.</p>"
        "</div></header>",
        _embed_banner(embed_token),
        decision,
        '<h2 id="queue">Awaiting review</h2>',
        '<ul class="plain">',
        "".join(rows) or '<li class="muted">No pending approvals.</li>',
        "</ul>",
    ]
    return _shell(
        "Approvals",
        page_nonce,
        "\n".join(body),
        {"count": len(runs)},
        _APPROVALS_JS,
        embed_token=embed_token,
    )


_RUN_STATE_CHOICES = (
    "pending_approval",
    "approved",
    "running",
    "completed",
    "failed",
    "denied",
    "rejected",
    "undone",
    "undo_failed",
    "cancelled",
    "timed_out",
)


def _state_class(state: str) -> str:
    if state in ("completed", "undone"):
        return "ok"
    if state in ("pending_approval", "running", "queued"):
        return "warn"
    if state in ("failed", "undo_failed", "denied", "rejected", "cancelled",
                  "timed_out"):
        return "bad"
    return ""


def _state_label(state: str) -> str:
    if state == "pending_approval":
        return "pending"
    return state.replace("_", " ")


def _short_hash(value: Any) -> str:
    text = str(value or "")
    return text[:12] + "…" if len(text) > 12 else (text or "—")


def _short_time(value: Any) -> str:
    text = str(value or "")
    return text[:16].replace("T", " ") if text else "—"


def _json_block(value: Any, limit: int = 4000) -> str:
    text = json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return esc(text)


def _checkpoint_matches_steps(
    conn, run_id: str, checkpoint: Dict[str, Any]
) -> bool:
    """True only when the stored checkpoint still folds the stored steps."""
    start = int(checkpoint["start_seq"])
    end = int(checkpoint["end_seq"])
    window = ledger.get_steps_between(conn, run_id, start, end)
    if [int(step["seq"]) for step in window] != list(range(start, end + 1)):
        return False
    try:
        ledger.refuse_tampered_window(run_id, window)
    except ledger.LedgerProofError:
        return False
    leaves = [ledger.leaf_hash(step) for step in window]
    return ledger.merkle_root(leaves) == checkpoint["root_hash"]


_ABSENT = "—"

_STEP_STATUS = {
    "executed": "succeeded",
    "step.succeeded": "succeeded",
    "step.failed": "failed",
    "execution_failed": "failed",
    "step.started": "started",
    "execution_started": "started",
    "decision": "decision",
}


def _duration_label(payload: Dict[str, Any]) -> str:
    """Only a measured duration renders; a missing one is a dash (#409 AC2)."""
    seconds = payload.get("duration_seconds")
    if isinstance(seconds, (int, float)) and not isinstance(seconds, bool):
        return "{:.1f} ms".format(float(seconds) * 1000.0)
    return _ABSENT


def _step_status(step: Dict[str, Any]) -> str:
    kind = str(step.get("kind") or "")
    return _STEP_STATUS.get(kind, kind or "unknown")


def _step_policy(payload: Dict[str, Any]) -> str:
    decisions = payload.get("decisions")
    rules: List[str] = []
    if isinstance(decisions, list):
        for decision in decisions:
            if not isinstance(decision, dict):
                continue
            rule = decision.get("rule") or decision.get("rule_id") or decision.get("id")
            if rule:
                rules.append(str(rule))
    if rules:
        return ", ".join(rules)
    rule = payload.get("rule") or payload.get("rule_id")
    return str(rule) if rule else _ABSENT


def _step_attempt(payload: Dict[str, Any]) -> str:
    attempt = payload.get("attempt")
    if isinstance(attempt, int) and not isinstance(attempt, bool):
        return str(attempt)
    return _ABSENT


def _step_retries(payload: Dict[str, Any]) -> str:
    retries = payload.get("retries")
    if isinstance(retries, int) and not isinstance(retries, bool):
        return str(retries)
    attempt = payload.get("attempt")
    if isinstance(attempt, int) and not isinstance(attempt, bool):
        return str(max(attempt - 1, 0))
    return _ABSENT


def _step_taint(payload: Dict[str, Any]) -> str:
    taint = payload.get("effective_taint") or payload.get("taint")
    return str(taint) if taint else _ABSENT


def _step_error_class(payload: Dict[str, Any]) -> str:
    error_class = payload.get("error_class") or payload.get("error_type")
    return str(error_class) if error_class else _ABSENT


def _checkpoint_window(entry: Dict[str, Any]) -> str:
    return "{}–{}".format(entry.get("start_seq"), entry.get("end_seq"))


def _ledger_status(
    conn,
    home,
    run_id: str,
    steps: List[Dict[str, Any]],
    verification: Dict[str, Any],
):
    """Badge state for a run: chain consistency *and* external attestation.

    ``verify_run_detailed`` only proves the rows agree with each other; a
    rehashed forgery passes it. A stored checkpoint pins the old root, and an
    anchor outside the database pins the checkpoint, so both are checked
    before the page is allowed to call a run verified.

    Rendered labels follow #409 AC3: only ``anchored`` is ``verified``;
    ``unanchored`` and ``anchor-unverified`` stay ``unanchored`` with the fact
    that made them so; every tamper is ``tampered``. The reason is derived
    from the same public helpers ``anchor_status`` uses, so the line names
    what the observed branch saw rather than a generic label.
    """
    if not steps:
        return "empty", "", "no steps to verify", None, None
    if not verification["ok"]:
        first_bad = verification.get("first_bad") or {}
        seq = first_bad.get("seq")
        if not isinstance(seq, int):
            seq = int(steps[-1].get("seq") or 0)
        return (
            "tampered",
            "bad",
            "tampered · ledger tampered",
            ledger.checkpoint_for_seq(conn, run_id, seq),
            seq,
        )
    checkpoints = ledger.list_checkpoints(conn, run_id)
    for checkpoint in checkpoints:
        if not _checkpoint_matches_steps(conn, run_id, checkpoint):
            return (
                "tampered",
                "bad",
                "checkpoint does not match current steps",
                checkpoint,
                int(checkpoint["end_seq"]),
            )
    seq = int(steps[-1].get("seq") or 0)
    checkpoint = ledger.checkpoint_for_seq(conn, run_id, seq)
    if checkpoint is None:
        return (
            "unanchored",
            "warn",
            "unanchored · no anchor (no checkpoint covers seq {})".format(seq),
            None,
            seq,
        )
    if home is None:
        # No home to read an anchor from (the direct builder call): the
        # covering checkpoint is still real evidence and stays on the page.
        return "unanchored", "warn", "unanchored · no anchor file", checkpoint, seq
    try:
        anchor = ledger.load_anchor(ledger.anchor_path(home))
    except FileNotFoundError:
        return "unanchored", "warn", "unanchored · no anchor file", checkpoint, seq
    except ledger.LedgerProofError:
        return (
            "tampered",
            "bad",
            "tampered · anchor file unreadable",
            checkpoint,
            seq,
        )
    status = ledger.anchor_status(
        anchor,
        str(checkpoint["id"]),
        str(checkpoint["root_hash"]),
        run_id=run_id,
        seq=seq,
    )
    if status == "anchored":
        return "verified", "ok", "verified · anchored", checkpoint, seq
    if status == "unanchored":
        return (
            "unanchored",
            "warn",
            "unanchored · no anchor entry for this checkpoint",
            checkpoint,
            seq,
        )
    if status == "anchor-unverified":
        return "unanchored", "warn", "unanchored · no key on this host", checkpoint, seq
    if status == "anchor-tampered":
        return (
            "tampered",
            "bad",
            "tampered · bad anchor (anchor file failed its integrity check)",
            checkpoint,
            seq,
        )
    entry = ledger.anchor_entry(
        anchor, str(checkpoint["id"]), str(checkpoint["root_hash"])
    ) or {}
    reason = "anchor entry does not match: run {}, window {}, seq {}".format(
        entry.get("run_id"), _checkpoint_window(entry), seq
    )
    return "tampered", "bad", "tampered · anchor mismatch — " + reason, checkpoint, seq


def _proof_section(run_id: str, checkpoint, seq) -> str:
    """The in-page ``#proof`` section: the facts plus two reproduction commands."""
    if checkpoint is None:
        body = (
            '<p class="muted" data-proof-missing>No checkpoint covers seq {seq}, '
            "so there is no Merkle proof to reproduce. This is a database below "
            "v19, or a run that has not closed a checkpoint yet.</p>"
        ).format(seq=esc(seq))
    else:
        signature = (
            "signature present"
            if checkpoint.get("signature")
            else "signature absent"
        )
        body = (
            '<dl class="hashes">'
            "<dt>checkpoint</dt><dd><code data-proof-checkpoint>{id}</code></dd>"
            "<dt>root_hash</dt><dd><code>{root}</code></dd>"
            "<dt>window</dt><dd>{start}–{end}</dd>"
            "<dt>signature</dt><dd data-proof-signature>{signature}</dd>"
            "</dl>"
            '<p class="muted">Reproduce it:</p>'
            '<pre class="diff">dt ledger {run} --proof {seq} --out proof.json\n'
            "dt ledger {run} --verify --proof proof.json</pre>"
        ).format(
            id=esc(checkpoint.get("id")),
            root=esc(checkpoint.get("root_hash")),
            start=esc(checkpoint.get("start_seq")),
            end=esc(checkpoint.get("end_seq")),
            signature=esc(signature),
            run=esc(run_id),
            seq=esc(seq),
        )
    return (
        '<section class="card" id="proof" data-proof>'
        '<p class="eyebrow">Proof</p>' + body + "</section>"
    )


def runs_page(conn, page_nonce: str, state: str = "") -> str:
    """Read-only run history: every action, newest first, linking to the ledger."""
    if state not in _RUN_STATE_CHOICES:
        state = ""
    history = runtime.list_runs(conn, limit=200)
    total = int(conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0])
    counts: Dict[str, int] = {}
    for run in history:
        counts[run["state"]] = counts.get(run["state"], 0) + 1
    runs = [run for run in history if not state or run["state"] == state]
    rows = []
    for run in runs:
        run_id = str(run.get("id") or "")
        run_state = str(run.get("state") or "unknown")
        rows.append(
            '<li class="row run-row" data-run-row="{id}">'
            '<span class="badge {cls}">{state}</span>'
            '<div class="run-main">'
            '<a class="run-title" href="/ui/runs/{id}">{intent}</a>'
            '<span class="run-sub"><code>{tool}</code><span class="sep">·</span>'
            "{created}</span>"
            "</div>"
            '<span class="badge {rcls} run-risk">{risk}</span>'
            '<span class="run-go" aria-hidden="true">→</span>'
            "</li>".format(
                id=esc(run_id),
                cls=esc(_state_class(run_state)),
                state=esc(run_state),
                rcls=esc(_risk_class(run.get("risk"))),
                risk=esc(run.get("risk") or "risk"),
                created=esc(_short_time(run.get("created_at"))),
                intent=esc(
                    runtime.redact_for_display(
                        run.get("intent") or run.get("tool") or "run"
                    )
                ),
                tool=esc(run.get("tool") or ""),
            )
        )
    options = ['<option value="">all states</option>']
    for choice in _RUN_STATE_CHOICES:
        options.append(
            '<option value="{value}"{selected}>{label} ({count})</option>'.format(
                value=esc(choice),
                selected=" selected" if state == choice else "",
                label=esc(choice),
                count=counts.get(choice, 0),
            )
        )
    summary = "".join(
        '<span class="badge {cls}">{name} <b>{count}</b></span>'.format(
            cls=esc(_state_class(name)), name=esc(name), count=count
        )
        for name, count in sorted(counts.items())
    ) or '<span class="badge">no runs yet</span>'
    window = len(history)
    if state:
        window_note = (
            "Showing {} of {} {} runs in the newest {} of {} runs. "
            "Counts cover this window.".format(
                len(runs), counts.get(state, 0), esc(state), window, total
            )
        )
    else:
        window_note = "Showing {} of {} runs{}. Counts cover this window.".format(
            window,
            total,
            " (newest 200)" if total > window else "",
        )
    body = [
        '<header class="page-head"><div><p class="eyebrow">Observability</p>'
        "<h1>Runs</h1>"
        '<p class="muted">Every action the agent took, newest first. '
        "Open a run to inspect its steps, hashes, and ledger plus anchor "
        "verification.</p>"
        "</div></header>",
        _outcomes(history),
        '<div class="chips" data-run-summary>{}</div>'.format(summary),
        '<p class="muted run-window" data-run-window>{}</p>'.format(window_note),
        '<form class="filters" method="get" action="/ui/runs">'
        '<label class="muted" for="run-state">State</label> '
        '<select id="run-state" name="state">{options}</select> '
        '<button type="submit">Filter</button></form>'.format(
            options="".join(options)
        ),
        '<div class="list-head run-row" aria-hidden="true">'
        "<span>State</span><span>Run</span><span>Risk</span><span></span></div>",
        '<ul class="plain" data-runs>',
        "".join(rows) or '<li class="muted">No runs match this filter.</li>',
        "</ul>",
    ]
    return _shell("Runs", page_nonce, "\n".join(body), {"count": len(runs)}, "")


def run_detail_page(conn, page_nonce: str, run_id: str, home=None) -> str:
    """One run as a trust record: metadata, recomputed chain, and steps."""
    # This is a reader surface, so build it from the display copy: DLP
    # findings and credential-named keys are masked in args, intent, plan and
    # every step payload. The verifier still reads the raw ledger rows.
    run = runtime.display_run(runtime.get_run(conn, run_id))
    steps = run.get("steps") or []
    for step in steps:
        if not isinstance(step.get("payload"), dict):
            raise LedgerCorruptError(
                "run {} step {} payload is not an object".format(
                    run_id, step.get("seq")
                ),
                details={"run_id": run_id, "seq": step.get("seq")},
            )
    try:
        verification = ledger.verify_run_detailed(conn, run_id)
    except ledger.LedgerProofError as exc:
        # A tamper whose freeze state is unreadable refuses the verdict; the
        # trust page must render that refusal as tampered, not answer 500.
        verification = {
            "ok": False,
            "errors": [str(exc)],
            "first_bad": None,
            "steps": len(steps),
        }
    ledger_status, ledger_class, ledger_label, checkpoint, proof_seq = _ledger_status(
        conn, home, run_id, steps, verification
    )
    run_state = str(run.get("state") or "unknown")
    errors = "".join(
        "<li><code>{}</code></li>".format(esc(error))
        for error in verification.get("errors") or []
    )
    first_bad = verification.get("first_bad")
    first_bad_line = ""
    if first_bad:
        first_bad_line = (
            '<p class="muted" data-first-bad>First bad step: seq {seq} · {kind}'
            " · expected <code>{expected}</code> · actual <code>{actual}</code></p>"
        ).format(
            seq=esc(first_bad.get("seq")),
            kind=esc(first_bad.get("kind")),
            expected=esc(_short_hash(first_bad.get("expected"))),
            actual=esc(_short_hash(first_bad.get("actual"))),
        )
    step_rows = []
    for step in steps:
        payload = step.get("payload") or {}
        status = _step_status(step)
        step_rows.append(
            '<li class="row" data-step="{seq}" tabindex="0">'
            '<p class="step-head"><span class="badge tag">#{seq}</span>'
            '<span class="kind" data-step-status>{status}</span></p>'
            '<dl class="hashes">'
            "<dt>tool</dt><dd><code data-step-tool>{tool}</code></dd>"
            "<dt>attempt</dt><dd data-step-attempt>{attempt}</dd>"
            "<dt>taint</dt><dd data-step-taint>{taint}</dd>"
            "<dt>policy</dt><dd data-step-policy>{policy}</dd>"
            "<dt>retries</dt><dd data-step-retries>{retries}</dd>"
            "<dt>error class</dt><dd data-step-error-class>{error_class}</dd>"
            "<dt>duration</dt><dd data-step-duration>{duration}</dd>"
            "<dt>hash</dt><dd><code>{hash}</code></dd>"
            "<dt>prev_hash</dt><dd><code>{prev}</code></dd></dl>"
            "<details><summary>Payload</summary>"
            '<pre class="diff">{payload}</pre></details></li>'.format(
                seq=esc(step.get("seq")),
                status=esc(status),
                tool=esc(payload.get("tool") or _ABSENT),
                attempt=esc(_step_attempt(payload)),
                taint=esc(_step_taint(payload)),
                policy=esc(_step_policy(payload)),
                retries=esc(_step_retries(payload)),
                error_class=esc(_step_error_class(payload)),
                duration=esc(_duration_label(payload)),
                hash=esc(step.get("hash")),
                prev=esc(step.get("prev_hash") or "—"),
                payload=_json_block(payload),
            )
        )
    meta = (
        '<div class="card" data-run-meta>'
        '<p class="eyebrow">Overview</p>'
        '<p><span class="badge {cls}">{state}</span> · {risk} · {taint}</p>'
        "<p><strong>{intent}</strong></p>"
        '{error}'
        '<p class="muted"><code>{tool}</code> · created {created} · updated {updated}</p>'
        '<p class="muted">run <code>{id}</code> · trace <code>{trace}</code></p>'
        "</div>"
    ).format(
        cls=esc(_state_class(run_state)),
        state=esc(run_state),
        risk=esc(run.get("risk") or "risk"),
        taint=esc(run.get("taint") or "trusted"),
        intent=esc(run.get("intent") or run.get("tool") or "run"),
        error=(
            '<p data-run-error><span class="badge bad">error</span> {}</p>'.format(
                esc(run.get("error"))
            )
            if run.get("error")
            else ""
        ),
        tool=esc(run.get("tool") or ""),
        created=esc(_short_time(run.get("created_at"))),
        updated=esc(_short_time(run.get("updated_at"))),
        id=esc(run_id),
        trace=esc(run.get("trace_id") or "—"),
    )
    waiting_on = run.get("waiting_on")
    if run_state == "waiting" and isinstance(waiting_on, dict) and waiting_on.get("human_task"):
        meta += '<p><a href="/ui/questions/{}">Review waiting question →</a></p>'.format(
            esc(waiting_on["human_task"])
        )
    findings = run.get("findings") or []
    dlp_info = run.get("dlp") or {}
    finding_note = ""
    if findings or dlp_info.get("error"):
        kinds = ", ".join(
            sorted({str(finding.get("kind") or "finding") for finding in findings})
        ) or "none"
        finding_note = (
            '<p class="muted" data-dlp-findings="{payload}">DLP findings: {kinds}'
            "{error}</p>"
        ).format(
            payload=esc(json.dumps(findings, ensure_ascii=False, sort_keys=True)),
            kinds=esc(kinds),
            error=esc(
                " (preview redacted after a redactor error)"
                if dlp_info.get("error")
                else ""
            ),
        )
    checkpoint_note = ""
    if checkpoint:
        checkpoint_note = (
            '<p class="muted" data-checkpoint="{id}">Checkpoint '
            "<code>{short_id}</code> · seq {start}–{end} · root "
            "<code>{root}</code></p>"
        ).format(
            id=esc(checkpoint["id"]),
            short_id=esc(_short_hash(checkpoint["id"])),
            start=esc(checkpoint["start_seq"]),
            end=esc(checkpoint["end_seq"]),
            root=esc(_short_hash(checkpoint["root_hash"])),
        )
    if ledger_status == "tampered":
        badge_html = (
            '<a class="badge {cls}" href="#proof" data-proof-link>{label}</a>'
        ).format(cls=esc(ledger_class), label=esc(ledger_label))
    else:
        badge_html = '<span class="badge {cls}">{label}</span>'.format(
            cls=esc(ledger_class), label=esc(ledger_label)
        )
    ledger_card = (
        '<div class="card" data-ledger-status="{status}">'
        '<p class="eyebrow">Ledger</p>'
        "<p>{badge} · {steps} step(s)</p>"
        "{checkpoint}{findings}{first_bad}"
        '<p class="muted">The chain is recomputed from every step hash and '
        "prev_hash on each page load, then checked against the stored "
        "checkpoints and the signed anchor; nothing is trusted from the run row. "
        '<a href="#proof" data-proof-link>Inspect the proof</a>.</p>'
        "{errors}</div>"
    ).format(
        status=esc(ledger_status),
        badge=badge_html,
        steps=len(steps),
        checkpoint=checkpoint_note,
        findings=finding_note,
        first_bad=first_bad_line,
        errors='<ul class="plain">' + errors + "</ul>" if errors else "",
    )
    proof_card = _proof_section(run_id, checkpoint, proof_seq)
    body = [
        '<p class="eyebrow"><a href="/ui/runs">← All runs</a></p>',
        '<header class="page-head"><div><h1>Run {}</h1>'
        '<p class="muted">{state} · <code>{tool}</code> · {created}</p></div>'
        "</header>".format(
            esc(_short_hash(run_id)),
            state=esc(run_state),
            tool=esc(run.get("tool") or ""),
            created=esc(_short_time(run.get("created_at"))),
        ),
        '<div class="detail-grid">',
        meta,
        ledger_card,
        "</div>",
        proof_card,
        '<h2 id="steps">Steps</h2>',
        '<ul class="plain" data-steps>',
        "".join(step_rows) or '<li class="muted">No steps recorded.</li>',
        "</ul>",
        '<p class="muted">Undo stays in the CLI while this view is read-only: '
        "<code>dt undo {}</code> verifies the chain before it applies anything.</p>".format(
            esc(run_id)
        ),
        "<details><summary>Arguments</summary>"
        '<pre class="diff">{}</pre></details>'.format(_json_block(run.get("args") or {})),
        "<details><summary>Plan</summary>"
        '<pre class="diff">{}</pre></details>'.format(_json_block(run.get("plan") or {})),
    ]
    return _shell(
        "Run {}".format(_short_hash(run_id)),
        page_nonce,
        "\n".join(body),
        {"run_id": run_id, "ledger": ledger_status},
        "",
    )
