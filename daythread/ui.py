"""Today-first operator shell: brief, palette, keyboard approvals, CSP/CSRF.

Pages are server-rendered, so every path still works with JavaScript off. The
only scripts are inline and carry the per-response CSP nonce; this module has
no inline event handlers (the reviewer checklist grep stays at zero) and
loads no third-party asset. Mutating requests carry a CSRF token bound to the
API token, so a cross-site form cannot approve a run.
"""

from __future__ import annotations

import hashlib
import hmac
import html as html_module
import json
import secrets
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from . import (
    brief,
    budgets,
    commitments,
    consent,
    controls,
    inbox,
    ledger,
    memory,
    planner,
    proactivity,
    runtime,
)
from . import connectors as connectors_module
from . import tasks as tasks_module
from .db import get_setting

__all__ = [
    "approval_diff",
    "approvals_page",
    "csrf_ok",
    "csrf_token",
    "fuzzy_match",
    "nonce",
    "palette_items",
    "run_detail_page",
    "runs_page",
    "today_page",
    "today_view",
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
    "local": (
        '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">'
        '<rect x="3" y="3" width="26" height="26" rx="7" fill="#3a3d47"/>'
        '<rect x="9" y="9" width="14" height="11" rx="2" fill="none" '
        'stroke="#c7cbd4" stroke-width="1.8"/>'
        '<path d="M12 24h8M16 20v4" stroke="#c7cbd4" stroke-width="1.8" '
        'stroke-linecap="round"/></svg>'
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
    "mock.gcal": "mock",
    "mock.gmail": "mock",
}

_PROVIDER_LABEL = {
    "google": "Google",
    "gmail": "Google",
    "microsoft": "Microsoft 365",
    "feishu": "Feishu",
    "lark": "Lark",
    "mock": "Demo",
    "local": "Local",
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


def _clock_label(moment: Optional[datetime] = None) -> str:
    return (moment or datetime.now().astimezone()).strftime("%H:%M")


def _day_label(moment: Optional[datetime] = None) -> str:
    today = (moment or datetime.now().astimezone()).strftime("%A, %B %d")
    return today.replace(" 0", " ", 1)


def _greeting(moment: Optional[datetime] = None) -> str:
    hour = (moment or datetime.now().astimezone()).hour
    if hour < 12:
        return "Morning"
    if hour < 18:
        return "Afternoon"
    return "Evening"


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


def _agenda(events: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = []
    for event in events:
        start = _parse_moment(event.get("start"))
        connector = str(event.get("connector") or "").strip()
        meta = [connector or "Calendar"]
        length = _duration(event.get("start"), event.get("end"))
        if length:
            meta.append(length)
        rows.append(
            {
                "sort": start.timestamp() if start else float("inf"),
                "when": _clock_label(start) if start else "—",
                "title": str(event.get("title") or "Untitled event"),
                "meta": " · ".join(meta),
            }
        )
    return sorted(rows, key=lambda row: row["sort"])


def _task_when(due: Any) -> str:
    text = str(due or "").strip()
    if not text:
        return "Anytime"
    parsed = _parse_moment(text)
    if parsed is not None:
        day = parsed.date()
    else:
        try:
            day = datetime.fromisoformat(text[:10]).date()
        except ValueError:
            return text[:16]
    today = datetime.now().astimezone().date()
    if day < today:
        return "Overdue"
    if day == today:
        return "Today"
    return _brief_time(day.isoformat())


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
) -> List[Dict[str, str]]:
    items: List[Dict[str, str]] = []
    for run in runs:
        items.append(
            {
                "kind": "run",
                "label": "{} · {}".format(run.get("tool", "run"), run.get("state", "")),
                "href": "/ui/approvals",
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
                "href": "/ui#brief",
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
                "href": "/ui#connectors",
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


def _brief_items(data: Dict[str, Any]) -> List[str]:
    items = []
    for event in (data.get("calendar") or [])[:3]:
        items.append("{} · {}".format(event.get("start", "")[:16], event.get("title", "")))
    for task in (data.get("tasks") or [])[:3]:
        items.append("task · {}".format(task.get("title", "")))
    for fact in (data.get("commitments") or [])[:2]:
        items.append("commitment · {}".format(_compact(fact.get("object", ""), 80)))
    return items


def _next_actions(conn, data: Dict[str, Any], limit: int = 3) -> List[Dict[str, str]]:
    actions = []
    for item in data.get("candidates") or []:
        actions.append(
            {
                "label": item.get("title") or item.get("kind") or "candidate",
            }
        )
    if len(actions) < limit:
        for task in data.get("tasks") or []:
            actions.append({"label": task.get("title", "task")})
    if len(actions) < limit:
        for run in data.get("pending_approvals") or []:
            actions.append(
                {
                    "label": "approve · {}".format(
                        runtime.redact_for_display(run.get("intent", run.get("tool", "")))
                    )
                }
            )
    return actions[:limit]


def today_view(conn) -> Dict[str, Any]:
    data = brief.morning_brief(conn)
    record = brief.compose(conn, "morning", data=data)
    report = proactivity.weekly_report(
        conn, week="current", home=None, deliver=False, persist=False
    )
    return {
        "date": data["date"],
        "brief": record,
        "sections": record["sections"],
        "report": report,
        "commitments": commitments.list_commitments(conn),
        "headline": "{} events · {} tasks due · {} commitments".format(
            len(data.get("calendar") or []),
            len(data.get("tasks") or []),
            len(data.get("commitments") or []),
        ),
        "items": _brief_items(data),
        "actions": _next_actions(conn, data),
        "approvals": data.get("pending_approvals") or [],
        "health": health_line(conn),
        "consents": consent.list_consents(conn, include_inactive=False),
        "connector_names": [
            item.get("name") or item.get("id") or "connector"
            for item in connectors_module.list_connectors(conn)
        ],
        "palette": palette_items(
            runs=runtime.list_runs(conn, limit=20),
            facts=memory.recent_facts(conn, limit=20),
            connectors=connectors_module.list_connectors(conn),
        ),
    }


_CSS = """
:root{--bg:#0b0f17;--panel:#141a26;--line:#556a90;--text:#eef2f8;--muted:#94a3b8;--accent:#7aa2ff;--ok:#5bd6a2;--bad:#ff7a90}
*{box-sizing:border-box}
body{margin:0;font:14px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--text)}
a{color:var(--accent)}
.skip{position:absolute;left:-9999px}
.skip:focus{left:8px;top:8px;background:var(--panel);padding:8px}
header.top{display:flex;gap:16px;align-items:center;padding:14px 20px;border-bottom:1px solid var(--line);background:var(--panel)}
.brand{font-weight:700;letter-spacing:.04em}
nav a{margin-right:12px;text-decoration:none}
main{max-width:860px;margin:0 auto;padding:22px 20px 60px}
h1{font-size:20px;margin:0 0 4px}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin:26px 0 8px}
.health{font-family:ui-monospace,monospace;color:var(--ok)}
.badge{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:0 8px;font-size:12px}
.badge.ok{color:var(--ok);border-color:var(--ok)}
.badge.bad{color:var(--bad);border-color:var(--bad)}
form.filters{margin:8px 0 14px}
select{font:inherit;padding:6px 8px;border:1px solid var(--line);border-radius:8px;background:#0b1220;color:var(--text)}
summary{cursor:pointer;padding:4px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin-bottom:10px}
.card.warning{border-color:var(--bad);background:#2a151b}
code{font-family:ui-monospace,monospace;font-size:12px}
.muted{color:var(--muted)}
ul.plain{list-style:none;margin:0;padding:0}
li.row{border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin-bottom:10px;background:var(--panel)}
li.row.sel{outline:2px solid var(--accent);outline-offset:2px}
a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,li.row:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
pre.diff{overflow:auto;background:#0a0e16;border:1px solid var(--line);border-radius:8px;padding:10px;font-size:12px}
table.variants{width:100%;border-collapse:collapse;font-size:13px;margin:8px 0}
table.variants th,table.variants td{text-align:left;padding:4px 8px;border-bottom:1px solid var(--line);vertical-align:top}
form.inline{display:inline-block;margin:4px 8px 0 0}
input[type=text],input[type=number]{font:inherit;padding:6px 8px;border:1px solid var(--line);border-radius:8px;background:#0b1220;color:var(--text)}
input[type=number]{width:5.5em}
button{font:inherit;border:1px solid var(--line);border-radius:8px;padding:6px 10px;background:#1b2434;color:var(--text);cursor:pointer}
button[value=approve]{border-color:var(--ok)}
button[value=reject]{border-color:var(--bad)}
dialog{border:1px solid var(--line);border-radius:12px;background:var(--panel);color:var(--text);padding:0;width:min(620px,92vw)}
dialog input{width:100%;padding:12px 14px;border:0;border-bottom:1px solid var(--line);background:transparent;color:var(--text);font:inherit}
dialog ul{list-style:none;margin:0;padding:6px;max-height:50vh;overflow:auto}
dialog li{padding:8px 10px;border-radius:8px}
dialog li[aria-selected=true]{background:#1f2b40}
kbd{border:1px solid var(--line);border-radius:4px;padding:0 4px;font-size:11px}
@media (prefers-reduced-motion: reduce){*{transition:none !important;animation:none !important}}
"""


def _script_payload(value: Any) -> str:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return text.replace("<", "\\u003c").replace(">", "\\u003e")


_EMBED_OFF_NOTICE = (
    '<div class="card" role="note" data-embed-token-off>'
    "Token embedding is off (<code>api.ui_embed_token=0</code>): this page does "
    "not carry the API bearer token. To load a session that embeds it, run "
    "<code>dt ui --embed-token</code> or set <code>api.ui_embed_token=1</code> "
    "first; that opt-in puts the token in the page and may leave it in browser "
    "history and caches."
    "</div>\n"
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
    return (
        '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="description" content="Daythread: local-first, auditable personal agent.">\n'
        "<title>{title} · Daythread</title>\n"
        '<style nonce="{nonce}">{css}</style>\n</head>\n<body>\n'
        '<a class="skip" href="#main">Skip to content</a>\n'
        '<header class="top"><span class="brand">Daythread</span><nav>'
        '<a href="/ui">Today</a><a href="/ui/approvals">Approvals</a>'
        '<a href="/ui/runs">Runs</a>'
        '<a href="/ui/proactivity">Proactivity</a>'
        '<a href="/ui/commitments">Commitments</a>'
        '<a href="/ui/conflicts">Conflicts</a><a href="/ui/facts">Memory</a>'
        "</nav></header>\n"
        '<main id="main">\n{body}\n</main>\n'
        '<script type="application/json" id="dt-data" nonce="{nonce}">{payload}</script>\n'
        '<script nonce="{nonce}">{script}</script>\n</body>\n</html>\n'
    ).format(
        title=esc(title),
        nonce=esc(page_nonce),
        css=_CSS,
        body=body,
        payload=_script_payload(payload),
        script=auth_script + script,
    )


_TODAY_JS = """
(function () {
  var data = JSON.parse(document.getElementById('dt-data').textContent);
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
    list.innerHTML = '';
    var rows = data.palette.filter(function (item) {
      return matches(query, item.kind + ' ' + item.label);
    });
    rows.slice(0, 8).forEach(function (item, index) {
      var li = document.createElement('li');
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
  document.addEventListener('keydown', function (event) {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      open();
      return;
    }
    if (!dialog.open) { return; }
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
  var rows = Array.prototype.slice.call(document.querySelectorAll('[data-run]'));
  if (!rows.length) { return; }
  var index = 0;
  function select(next) {
    index = Math.max(0, Math.min(rows.length - 1, next));
    rows.forEach(function (row, i) { row.classList.toggle('sel', i === index); });
    rows[index].focus();
  }
  function decide(decision) {
    var form = rows[index].querySelector('form');
    form.querySelector('input[name="decision"]').value = decision;
    form.submit();
  }
  document.addEventListener('keydown', function (event) {
    var key = event.key;
    if (key === 'j') { event.preventDefault(); select(index + 1); }
    else if (key === 'k') { event.preventDefault(); select(index - 1); }
    else if (key === 'a') { event.preventDefault(); decide('approve'); }
    else if (key === 'r') { event.preventDefault(); decide('reject'); }
  });
  select(0);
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
            line += " ({} openings in {} s)".format(
                last["observed"], last["window_seconds"]
            )
        lines.append(line + ".")
    if not lines:
        return ""
    return (
        '<div class="card" data-controls role="status" aria-live="polite" aria-atomic="true">'
        + "".join("<p>{}</p>".format(esc(line)) for line in lines)
        + '<p class="muted">Clear with <code>dt unfreeze</code> or '
        '<code>dt safe-mode off --yes</code>.</p></div>'
    )


def today_page(
    conn, csrf: str, page_nonce: str, embed_token: Optional[str] = None
) -> str:
    view = today_view(conn)
    parts = [
        _embed_banner(embed_token),
        _controls_banner(conn),
        "<h1>Today</h1>",
        '<p class="muted">{} · health: <span class="health">{}</span></p>'.format(
            esc(view["date"]), esc(view["health"])
        ),
        '<h2 id="brief">Brief</h2><div class="card" data-brief><p>{}</p><ul class="plain">{}</ul></div>'.format(
            esc(view["headline"]),
            "".join("<li>{}</li>".format(esc(item)) for item in view["items"])
            or '<li class="muted">Nothing scheduled.</li>',
        ),
        '<h2 id="proactivity">Proactivity this week</h2>'
        '<div class="card" data-proactivity><p>{} interrupts · {} deferred · {} false positives</p>'
        '<p><a href="/ui/proactivity">Open the weekly report</a></p></div>'.format(
            view["report"]["counts"]["interrupts"],
            view["report"]["counts"]["deferred"]["total"],
            view["report"]["counts"]["false_positives"],
        ),
        '<h2 id="commitments">Commitments</h2><ul class="plain">{}</ul>'.format(
            "".join(
                '<li class="card" data-commitment>{} · {}</li>'.format(
                    esc(item["status"]), esc(item["description"])
                )
                for item in view["commitments"]
            )
            or '<li class="muted">No commitments.</li>'
        ),
        '<h2 id="actions">Next actions</h2><ul class="plain">{}</ul>'.format(
            "".join(
                '<li class="card" data-action>{}</li>'.format(esc(action["label"]))
                for action in view["actions"]
            )
            or '<li class="muted">No suggested action.</li>'
        ),
        '<h2 id="approvals">Pending approvals</h2><ul class="plain">{}</ul>'.format(
            "".join(
                '<li class="card" data-approval>{} · <a href="/ui/approvals">{}</a></li>'.format(
                    esc(run.get("risk", "risk")),
                    esc(
                        runtime.redact_for_display(
                            run.get("intent", run.get("tool", "run"))
                        )
                    ),
                )
                for run in view["approvals"]
            )
            or '<li class="muted">No pending approvals.</li>'
        ),
        '<h2 id="consent">Standing consent</h2><ul class="plain">{}</ul>'.format(
            "".join(
                '<li class="card" data-consent>{} {} · <span class="muted">{}</span>'
                "</li>".format(
                    esc(row["action"]), esc(row["resource"]), esc(row["expires_at"] or "-")
                )
                for row in view["consents"]
            )
            or '<li class="muted">No standing consent.</li>'
        ),
        '<h2 id="connectors">Connectors</h2><p class="muted">{}</p>'.format(
            " · ".join(esc(name) for name in view["connector_names"]) or "No connectors."
        ),
        '<p class="muted">Press <kbd>Cmd</kbd>/<kbd>Ctrl</kbd>+<kbd>K</kbd> '
        "to open the command palette.</p>",
        '<dialog id="palette" aria-label="Command palette">'
        '<input id="palette-q" type="search" placeholder="Search runs, facts, connectors" '
        'autocomplete="off"><ul id="palette-results"></ul></dialog>',
    ]
    return _shell(
        "Today",
        page_nonce,
        "\n".join(parts),
        {"palette": view["palette"]},
        _TODAY_JS,
        embed_token=embed_token,
    )


_COPY_TRACE_SCRIPT = """
document.querySelectorAll("[data-copy]").forEach(function (button) {
  button.addEventListener("click", function () {
    var target = document.getElementById(button.getAttribute("data-copy"));
    if (target && navigator.clipboard) {
      navigator.clipboard.writeText(target.textContent || "");
    }
  });
});
"""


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
        "<h1>Conflicts</h1>",
        '<p class="muted" role="status" aria-live="polite" data-conflict-count>'
        "{} conflicts in view.</p>".format(len(clusters)),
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
    ]
    return _shell(
        "Conflicts", page_nonce, "\n".join(body), {"count": len(clusters)}, ""
    )




def facts_page(conn, csrf: str, page_nonce: str) -> str:
    facts = memory.list_facts(
        conn,
        include_sensitive=False,
        include_archived=True,
        limit=200,
    )
    rows = []
    for fact in facts:
        flags = []
        if fact["archived_at"]:
            flags.append("archived")
        if fact["pinned"]:
            flags.append("pinned")
        if fact["decay_exempt"]:
            flags.append("decay exempt")
        actions = []
        pin_action = "unpin" if fact["pinned"] else "pin"
        pin_label = "Unpin" if fact["pinned"] else "Pin"
        actions.append(
            '<form class="inline" method="post" action="/ui/facts/{id}">'
            '<input type="hidden" name="csrf" value="{csrf}">'
            '<input type="hidden" name="action" value="{action}">'
            '<button type="submit">{label}</button></form>'.format(
                id=esc(fact["id"]),
                csrf=esc(csrf),
                action=pin_action,
                label=pin_label,
            )
        )
        if fact["archived_at"]:
            actions.append(
                '<form class="inline" method="post" action="/ui/facts/{id}">'
                '<input type="hidden" name="csrf" value="{csrf}">'
                '<input type="hidden" name="action" value="restore">'
                '<button type="submit">Restore</button></form>'.format(
                    id=esc(fact["id"]), csrf=esc(csrf)
                )
            )
        else:
            actions.append(
                '<form class="inline" method="post" action="/ui/facts/{id}">'
                '<input type="hidden" name="csrf" value="{csrf}">'
                '<input type="hidden" name="action" value="archive">'
                '<button type="submit">Archive</button></form>'.format(
                    id=esc(fact["id"]), csrf=esc(csrf)
                )
            )
        actions.append(
            '<form class="inline" method="post" action="/ui/facts/{id}">'
            '<input type="hidden" name="csrf" value="{csrf}">'
            '<input type="hidden" name="action" value="importance">'
            '<input type="number" name="importance" min="0" max="1" step="0.05" '
            'value="{importance}" aria-label="importance"> '
            '<button type="submit">Set importance</button></form>'.format(
                id=esc(fact["id"]),
                csrf=esc(csrf),
                importance=esc(format(float(fact["importance"]), ".2f")),
            )
        )
        rows.append(
            '<li class="card" data-fact="{id}">'
            '<p><strong>{subject}</strong> · {predicate} = {value}</p>'
            '<p class="muted"><code>{id}</code> · score {score:.3f} · '
            "importance {importance:.2f}{flags}</p>"
            "<div>{actions}</div></li>".format(
                id=esc(fact["id"]),
                subject=esc(fact["subject_id"]),
                predicate=esc(fact["predicate"]),
                value=esc(fact["object"]),
                score=float(fact["score"]),
                importance=float(fact["importance"]),
                flags=" · " + ", ".join(flags) if flags else "",
                actions="".join(actions),
            )
        )
    body = [
        "<h1>Memory</h1>",
        '<p class="muted">Pin facts that must not decay, archive them without '
        "deleting, or tune importance. Archived facts stay searchable with "
        "<code>dt fact list --include-archived</code>.</p>",
        '<ul class="plain">',
        "".join(rows) or '<li class="muted">No facts yet.</li>',
        "</ul>",
    ]
    return _shell("Memory", page_nonce, "\n".join(body), {"count": len(facts)}, "")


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
    width = int(round(100 * sent / maximum)) if maximum else 0
    return (
        '<div class="bar" role="img" aria-label="{sent} of {maximum} interrupts">'
        '<span style="width:{width}%"></span></div>'
    ).format(sent=sent, maximum=maximum, width=max(0, min(width, 100)))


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
        _embed_banner(embed_token),
        "<h1>Proactivity</h1>",
        '<p class="muted">{} to {} · {} · checksum <code>{}</code></p>'.format(
            esc(report["week_start"]),
            esc(report["week_end"]),
            esc(report["timezone"]),
            esc(report["checksum"][:16]),
        ),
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
            3,
            '<p class="card warning">Incomplete: {}</p>'.format(
                esc(report.get("incomplete_reason", "unknown"))
            ),
        )
    return _shell("Proactivity", page_nonce, "\n".join(body), {"report": report}, "")


def commitments_page(
    conn, page_nonce: str, embed_token: Optional[str] = None
) -> str:
    items = commitments.list_commitments(conn)
    rows = []
    for item in items:
        rows.append(
            '<li class="row" data-commitment="{id}">'
            '<p class="muted">{status} · due {due}{clarify}</p>'
            "<h3>{description}</h3>"
            '<p class="muted">{counterparty}</p></li>'.format(
                id=esc(item["id"]),
                status=esc(item["status"]),
                due=esc(item.get("due_at") or item.get("due_raw") or "unset"),
                clarify=" · needs clarification" if item.get("needs_clarification") else "",
                description=esc(item["description"]),
                counterparty=esc(item.get("counterparty") or "no counterparty"),
            )
        )
    body = [
        _embed_banner(embed_token),
        "<h1>Commitments</h1>",
        '<p class="muted">Proposals stay untracked until you confirm them. '
        "Due reminders become candidates, never sends.</p>",
        '<ul class="plain" data-commitments>{}</ul>'.format(
            "".join(rows) or '<li class="muted">No commitments.</li>'
        ),
    ]
    return _shell("Commitments", page_nonce, "\n".join(body), {"count": len(items)}, "")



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
            '<li class="row{selected}" data-run="{run_id}" tabindex="-1" aria-label="{label}">'
            '<p class="muted">{risk} · {created}</p><h3>{intent}</h3>'
            "{finding_note}"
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
                created=esc(run.get("created_at", "")),
                intent=esc(run.get("intent", run.get("tool", "run"))),
                finding_note=finding_note,
                diff=esc(diff),
                csrf=esc(csrf),
            )
        )
    decision = ""
    if decided in ("approve", "reject") and decided_run:
        decision = (
            '<p class="card" role="status" aria-live="polite" aria-atomic="true" '
            'tabindex="-1" autofocus data-decision="{outcome}" data-run="{run}">'
            "{verb} run <code>{run}</code>. {next}</p>"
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
    body = [
        _embed_banner(embed_token),
        "<h1>Approvals</h1>",
        decision,
        '<p class="muted">Move with <kbd>j</kbd>/<kbd>k</kbd>, approve with <kbd>a</kbd>, '
        "reject with <kbd>r</kbd>. The forms below work without JavaScript.</p>",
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
)


def _state_class(state: str) -> str:
    if state in ("completed", "undone"):
        return "ok"
    if state in ("failed", "undo_failed", "denied", "rejected", "cancelled"):
        return "bad"
    return ""


def _short_hash(value: Any) -> str:
    text = str(value or "")
    return text[:12] + "…" if len(text) > 12 else (text or "—")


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
    ``unanchored`` and ``anchor-unverified`` stay ``unanchored`` with
    distinct reasons; every tamper is ``tampered``.
    """
    if not steps:
        return "empty", "", "no steps to verify", None
    if not verification["ok"]:
        return "tampered", "bad", "ledger tampered", None
    checkpoints = ledger.list_checkpoints(conn, run_id)
    if not checkpoints:
        return "unanchored", "warn", "unanchored · no anchor", None
    for checkpoint in checkpoints:
        if not _checkpoint_matches_steps(conn, run_id, checkpoint):
            return (
                "tampered",
                "bad",
                "checkpoint does not match current steps",
                None,
            )
    latest = checkpoints[-1]
    if home is None:
        return "unanchored", "warn", "unanchored · no anchor", latest
    try:
        anchor = ledger.load_anchor(ledger.anchor_path(home))
    except FileNotFoundError:
        anchor = None
    except ledger.LedgerProofError:
        return "tampered", "bad", "anchor file is unreadable", latest
    status = ledger.anchor_status(
        anchor,
        str(latest["id"]),
        str(latest["root_hash"]),
        run_id=run_id,
        seq=int(latest["end_seq"]),
    )
    badges = {
        "anchored": ("verified", "ok", "verified · anchored"),
        "unanchored": ("unanchored", "warn", "unanchored · no anchor"),
        "anchor-unverified": ("unanchored", "warn", "unanchored · no key"),
        "anchor-tampered": ("tampered", "bad", "tampered · bad anchor"),
        "anchor-mismatch": ("tampered", "bad", "tampered · anchor mismatch"),
    }
    return badges.get(
        status, ("unanchored", "warn", "unanchored · no anchor")
    ) + (latest,)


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
            '<li class="row" data-run-row="{id}">'
            '<p class="muted"><span class="badge {cls}">{state}</span>'
            " · {risk} · {created}</p>"
            '<p><strong><a href="/ui/runs/{id}">{intent}</a></strong></p>'
            '<p class="muted"><code>{tool}</code> · <code>{id}</code></p>'
            "</li>".format(
                id=esc(run_id),
                cls=esc(_state_class(run_state)),
                state=esc(run_state),
                risk=esc(run.get("risk") or "risk"),
                created=esc(run.get("created_at") or ""),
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
    summary = " · ".join(
        "{} {}".format(esc(name), count) for name, count in sorted(counts.items())
    ) or "no runs yet"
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
        "<h1>Runs</h1>",
        '<p class="muted">Every action the agent took, newest first. '
        "Open a run to inspect its steps, hashes, and ledger plus anchor "
        "verification.</p>",
        '<p class="muted" data-run-summary>{}</p>'.format(summary),
        '<p class="muted" data-run-window>{}</p>'.format(window_note),
        '<form class="filters" method="get" action="/ui/runs">'
        '<label class="muted" for="run-state">State</label> '
        '<select id="run-state" name="state">{options}</select> '
        '<button type="submit">Filter</button></form>'.format(
            options="".join(options)
        ),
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
    verification = ledger.verify_run_detailed(conn, run_id)
    steps = run.get("steps") or []
    ledger_status, ledger_class, ledger_label, checkpoint = _ledger_status(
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
        step_rows.append(
            '<li class="row" data-step="{seq}">'
            '<p class="muted">#{seq} · {kind}</p>'
            '<pre class="diff">hash      {hash}\nprev_hash {prev}</pre>'
            "<details><summary>Payload</summary>"
            '<pre class="diff">{payload}</pre></details></li>'.format(
                seq=esc(step.get("seq")),
                kind=esc(step.get("kind")),
                hash=esc(step.get("hash")),
                prev=esc(step.get("prev_hash") or "—"),
                payload=_json_block(step.get("payload") or {}),
            )
        )
    meta = (
        '<div class="card" data-run-meta>'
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
        created=esc(run.get("created_at") or ""),
        updated=esc(run.get("updated_at") or ""),
        id=esc(run_id),
        trace=esc(run.get("trace_id") or "—"),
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
    ledger_card = (
        '<div class="card" data-ledger-status="{status}">'
        '<p><span class="badge {cls}">{label}</span> · {steps} step(s)</p>'
        "{checkpoint}{findings}{first_bad}"
        '<p class="muted">The chain is recomputed from every step hash and '
        "prev_hash on each page load, then checked against the stored "
        "checkpoints and the signed anchor; nothing is trusted from the run row. "
        '<a href="#steps" data-proof-link>Inspect the proof steps</a>.</p>'
        "{errors}</div>"
    ).format(
        status=esc(ledger_status),
        cls=esc(ledger_class),
        label=esc(ledger_label),
        steps=len(steps),
        checkpoint=checkpoint_note,
        findings=finding_note,
        first_bad=first_bad_line,
        errors='<ul class="plain">' + errors + "</ul>" if errors else "",
    )
    body = [
        '<p class="muted"><a href="/ui/runs">← All runs</a></p>',
        "<h1>Run {}</h1>".format(esc(_short_hash(run_id))),
        meta,
        '<h2 id="ledger">Ledger</h2>',
        ledger_card,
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
