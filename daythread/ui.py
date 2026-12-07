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
from typing import Any, Dict, Iterable, List, Optional, Sequence

from . import (
    brief,
    commitments,
    consent,
    controls,
    ledger,
    memory,
    planner,
    proactivity,
    runtime,
)
from . import connectors as connectors_module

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


def _brief_items(data: Dict[str, Any]) -> List[Dict[str, str]]:
    items = []
    for event in (data.get("calendar") or [])[:3]:
        items.append(
            {
                "kind": "event",
                "when": str(event.get("start", ""))[:16],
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
:root{--bg:#08090a;--panel:#121316;--panel-2:#17181c;--panel-3:#0c0d0f;--line:#5d6676;--border:#24262c;--border-strong:#33363f;--text:#f4f5f7;--muted:#a8aeb8;--faint:#7f8792;--accent:#9aa4ff;--accent-strong:#7c88ff;--accent-soft:rgba(154,164,255,.12);--ok:#5fe0a0;--warn:#f2c063;--bad:#ff93a6;--radius:12px;--radius-sm:8px}
*{box-sizing:border-box}
html{color-scheme:dark}
body{margin:0;font:14px/1.6 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;background:var(--bg);color:var(--text);-webkit-font-smoothing:antialiased;font-variant-numeric:tabular-nums;display:grid;grid-template-columns:248px minmax(0,1fr);min-height:100vh}
a{color:var(--accent);text-underline-offset:2px}
a:hover{color:var(--accent-strong)}
.skip{position:absolute;left:-9999px}
.skip:focus{left:8px;top:8px;background:var(--panel);padding:8px}
header.top{position:sticky;top:0;height:100vh;display:flex;flex-direction:column;gap:26px;padding:22px 14px;background:var(--panel-3);border-right:1px solid var(--border)}
.brand{display:flex;align-items:center;gap:10px;padding:2px 10px;font-size:15px;font-weight:600;letter-spacing:-.01em;color:var(--text);text-decoration:none}
.brand svg{flex:none;color:var(--accent)}
.brand:hover{color:var(--text)}
header.top nav{display:flex;flex-direction:column;gap:2px;overflow-y:auto}
header.top nav a{display:flex;align-items:center;min-height:34px;padding:7px 10px;border-radius:var(--radius-sm);color:var(--muted);text-decoration:none;font-size:13px;font-weight:500;letter-spacing:.005em}
header.top nav a:hover{background:var(--panel-2);color:var(--text)}
header.top nav a[aria-current=page]{background:var(--accent-soft);color:var(--text);box-shadow:inset 2px 0 0 var(--accent)}
.rail-foot{margin-top:auto;display:flex;align-items:center;gap:8px;padding:10px;font-size:12px;color:var(--faint)}
.rail-foot .pulse{width:6px;height:6px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 3px rgba(95,224,160,.12)}
main{min-width:0;max-width:1120px;width:100%;margin:0 auto;padding:34px 40px 80px}
h1{font-size:28px;line-height:1.2;letter-spacing:-.03em;font-weight:600;margin:0 0 6px}
h1+p.muted{max-width:72ch;margin:0 0 28px}
h2{font-size:11px;line-height:1.2;text-transform:uppercase;letter-spacing:.12em;color:var(--faint);font-weight:600;margin:30px 0 10px}
h3{font-size:15px;line-height:1.35;letter-spacing:-.01em;font-weight:600;margin:2px 0 8px}
.page-head{display:flex;align-items:flex-end;justify-content:space-between;gap:20px;margin:0 0 22px}
.page-head h1{margin:0 0 4px}
.page-head p{margin:0}
.eyebrow{margin:0 0 8px;font-size:11px;text-transform:uppercase;letter-spacing:.12em;color:var(--faint);font-weight:600}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:0 0 26px}
.stat{display:flex;flex-direction:column;gap:5px;padding:14px 16px;background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);color:var(--text);text-decoration:none;transition:border-color .15s,background .15s}
.stat:hover{border-color:var(--border-strong);background:var(--panel-2);color:var(--text)}
.stat-label{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--faint);font-weight:600}
.stat-value{font-size:24px;line-height:1.1;font-weight:600;letter-spacing:-.02em}
.cols{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:18px;align-items:start}
.col{display:flex;flex-direction:column;gap:18px;min-width:0}
.panel{background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);padding:16px 18px}
.panel h2{margin:0 0 12px}
.panel .card{background:transparent;border:0;border-top:1px solid var(--border);border-radius:0;padding:11px 0 0;margin:0}
.panel .card:first-child{border-top:0;padding-top:0}
.panel ul.plain{gap:0}
.panel li.card{border-top:1px solid var(--border);padding:11px 0}
.panel li.card:first-child{border-top:0;padding-top:0}
.headline{font-size:16px;line-height:1.5;font-weight:500;margin:0 0 10px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);padding:14px 16px;margin:0 0 10px}
.card.warning{border-color:rgba(255,147,166,.35);background:rgba(255,147,166,.06)}
.card[role=note]{border-left:3px solid var(--accent);color:var(--muted);font-size:12px;line-height:1.6;padding:11px 14px}
.card[role=note] code{color:var(--text)}
.health{font-family:inherit;color:var(--ok);font-weight:600}
.health::before{content:"";display:inline-block;width:6px;height:6px;margin-right:6px;border-radius:50%;background:currentColor;vertical-align:1px}
.badge{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--border);border-radius:999px;padding:2px 9px;font-size:11px;font-weight:600;line-height:1.5;letter-spacing:.02em;color:var(--muted);background:var(--panel-3);vertical-align:middle;white-space:nowrap}
.badge::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor;opacity:.9}
.badge.ok{color:var(--ok);border-color:rgba(95,224,160,.35);background:rgba(95,224,160,.08)}
.badge.warn{color:var(--warn);border-color:rgba(242,192,99,.35);background:rgba(242,192,99,.08)}
.badge.bad{color:var(--bad);border-color:rgba(255,147,166,.35);background:rgba(255,147,166,.08)}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 16px}
.panel .chips{margin:0}
.nav-label{display:block;padding:14px 10px 6px;font-size:10px;text-transform:uppercase;letter-spacing:.14em;color:var(--faint);font-weight:600}
header.top nav .nav-label:first-child{padding-top:0}
.brief .brief-item{display:flex;align-items:center;gap:10px;padding:8px 0;border-top:1px solid var(--border)}
.brief .brief-item:first-child{border-top:0;padding-top:0}
.brief time{color:var(--faint);font-size:12px;min-width:98px;font-variant-numeric:tabular-nums}
.brief .badge{justify-content:center;min-width:86px}
.run-window{margin:-6px 0 0;font-size:12px}
.list-head{display:grid;grid-template-columns:164px minmax(0,1fr) 70px 20px;gap:12px;align-items:center;padding:0 16px 8px;font-size:10px;text-transform:uppercase;letter-spacing:.1em;color:var(--faint);font-weight:600}
.run-row{display:grid;grid-template-columns:164px minmax(0,1fr) 70px 20px;gap:12px;align-items:center;padding:12px 16px}
.run-row>p{margin:0}
.run-row>.badge{justify-self:start}
.run-main{min-width:0;display:flex;flex-direction:column;gap:3px}
.run-title{color:var(--text);font-weight:600;text-decoration:none;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.run-title:hover{color:var(--accent)}
.run-sub{display:flex;flex-wrap:wrap;gap:7px;align-items:center;color:var(--faint);font-size:12px}
.run-sub .sep{opacity:.45}
.run-id::before{content:"·";margin-right:7px;opacity:.45}
.run-risk{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--faint)}
.run-go{color:var(--faint);text-align:right;transition:transform .15s,color .15s}
.run-row:hover .run-go{color:var(--accent);transform:translateX(2px)}
form.filters{display:flex;align-items:center;gap:10px;margin:14px 0 18px}
form.filters label{font-size:12px;color:var(--muted)}
summary{cursor:pointer;padding:6px 0;color:var(--muted);font-size:12px}
summary:hover{color:var(--text)}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;color:#cdd2db}
.muted{color:var(--muted)}
.faint{color:var(--faint)}
ul.plain{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:8px}
li.row{background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);padding:16px 18px;margin:0;transition:border-color .15s,background .15s}
li.row:hover{border-color:var(--border-strong);background:var(--panel-2)}
li.row.sel{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent-soft)}
li.row>p{margin:0 0 6px}
li.row>p:last-child{margin-bottom:0}
li.row>h3{margin-top:2px}
li.row>form{display:flex;gap:8px;margin-top:12px}
li.muted{color:var(--muted);border:1px dashed var(--border);border-radius:var(--radius);padding:18px;text-align:center;font-size:13px}
a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,[tabindex]:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
pre.diff{overflow:auto;background:var(--panel-3);border:1px solid var(--border);border-radius:var(--radius-sm);padding:12px 14px;margin:8px 0;font:12px/1.7 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#c7cdd8;white-space:pre-wrap;overflow-wrap:anywhere}
table.variants{width:100%;border-collapse:collapse;font-size:13px;margin:10px 0}
table.variants th,table.variants td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--border);vertical-align:top}
table.variants th{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--faint);font-weight:600}
form.inline{display:inline-flex;gap:6px;align-items:center;margin:4px 8px 0 0}
select,input[type=text],input[type=number],input[type=search]{font:inherit;font-size:13px;padding:7px 10px;border:1px solid var(--border-strong);border-radius:var(--radius-sm);background:var(--panel-3);color:var(--text)}
input[type=number]{width:5.5em}
button{font:inherit;font-size:13px;font-weight:600;border:1px solid var(--border-strong);border-radius:var(--radius-sm);padding:7px 12px;background:var(--panel-2);color:var(--text);cursor:pointer;transition:background .15s,border-color .15s,color .15s}
button:hover{background:var(--panel-3);border-color:var(--faint)}
button[value=approve]{background:var(--accent);border-color:var(--accent);color:#0a0b10}
button[value=approve]:hover{background:var(--accent-strong);border-color:var(--accent-strong)}
button[value=reject]{background:transparent;border-color:rgba(255,147,166,.4);color:var(--bad)}
button[value=reject]:hover{background:rgba(255,147,166,.08);border-color:var(--bad)}
.detail-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:14px;align-items:start}
.bar{display:inline-block;width:120px;height:6px;background:var(--panel-3);border:1px solid var(--border);border-radius:999px;overflow:hidden;vertical-align:middle;margin:0 8px}
.bar span{display:block;height:100%;background:var(--accent)}
.error{max-width:760px;padding:24px;background:var(--panel);border:1px solid rgba(255,147,166,.3);border-radius:var(--radius)}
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
@media (max-width:900px){
 body{display:block}
 header.top{position:sticky;top:0;z-index:20;height:auto;flex-direction:row;flex-wrap:wrap;align-items:center;gap:8px 12px;padding:10px 14px;border-right:0;border-bottom:1px solid var(--border);overflow:visible}
 .brand{padding:0 4px;white-space:nowrap}
 header.top nav{flex-direction:row;flex-wrap:wrap;gap:4px;overflow:visible}
 header.top nav a{min-height:32px;padding:6px 9px;white-space:nowrap}
 header.top nav a[aria-current=page]{box-shadow:inset 0 -2px 0 var(--accent)}
 .nav-label{display:none}
 .rail-foot{display:none}
 main{padding:24px 18px 64px}
 .stats{grid-template-columns:repeat(2,minmax(0,1fr))}
 .cols,.detail-grid{grid-template-columns:minmax(0,1fr)}
}
@media (max-width:700px){
 .list-head{display:none}
 .run-row{grid-template-columns:minmax(0,1fr) auto;gap:8px 12px}
 .run-main{grid-column:1/-1;grid-row:2}
 .run-risk{grid-row:1;grid-column:2;justify-self:end}
 .run-go{display:none}
 .run-id::before{content:"";margin:0}
 .brief .brief-item{flex-wrap:wrap}
 .brief time{min-width:0}
}
@media (max-width:560px){
 h1{font-size:24px}
}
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
            ("Runs", "/ui/runs"),
            ("Approvals", "/ui/approvals"),
            ("Commitments", "/ui/commitments"),
        ),
    ),
    (
        "Insight",
        (
            ("Proactivity", "/ui/proactivity"),
            ("Conflicts", "/ui/conflicts"),
            ("Memory", "/ui/facts"),
        ),
    ),
)


def _nav_links(active: str) -> str:
    groups = []
    for label, items in _NAV:
        links = "".join(
            '<a href="{href}"{current}>{name}</a>'.format(
                href=esc(href),
                current=' aria-current="page"' if name == active else "",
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
        "<title>{title} · Daythread</title>\n"
        '<style nonce="{nonce}">{css}</style>\n</head>\n<body>\n'
        '<a class="skip" href="#main">Skip to content</a>\n'
        '<header class="top"><a class="brand" href="/ui" aria-label="Daythread home">'
        "{logo}<span>Daythread</span></a><nav>{nav}</nav>"
        '<div class="rail-foot"><span class="pulse" aria-hidden="true"></span>'
        "Local · loopback only</div></header>\n"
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
        logo=_LOGO,
        nav=_nav_links(active),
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
    except Exception:  # noqa: BLE001 - the page must render without controls
        return ""
    lines = []
    if state.get("safe_mode"):
        lines.append("Safe mode: local-only, external actions refused.")
    for freeze in state.get("freezes", []):
        lines.append(
            "Frozen ({}): {}".format(freeze["scope"], freeze["reason"])
        )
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
    report = view["report"]["counts"]
    parts = [
        '<header class="page-head"><div><p class="eyebrow">Your day</p>'
        "<h1>Today</h1>"
        '<p class="muted">{} · health: <span class="health">{}</span></p>'
        "</div></header>".format(esc(view["date"]), esc(view["health"])),
        _controls_banner(conn),
        _embed_banner(embed_token),
        '<div class="stats">'
        '<a class="stat" href="#approvals"><span class="stat-label">Approvals</span>'
        '<span class="stat-value">{}</span></a>'
        '<a class="stat" href="#actions"><span class="stat-label">Next actions</span>'
        '<span class="stat-value">{}</span></a>'
        '<a class="stat" href="#commitments"><span class="stat-label">Commitments</span>'
        '<span class="stat-value">{}</span></a>'
        '<a class="stat" href="/ui/proactivity"><span class="stat-label">Interrupts</span>'
        '<span class="stat-value">{}</span></a></div>'.format(
            len(view["approvals"]),
            len(view["actions"]),
            len(view["commitments"]),
            report["interrupts"],
        ),
        '<section class="panel" data-brief aria-labelledby="brief">'
        '<h2 id="brief">Brief</h2><p class="headline">{}</p>'
        '<ul class="plain brief">{}</ul></section>'.format(
            esc(view["headline"]),
            "".join(
                '<li class="brief-item"><span class="badge">{}</span>'
                '{}{}</li>'.format(
                    esc(item["kind"]),
                    '<time>{}</time>'.format(esc(item["when"]))
                    if item["when"]
                    else "",
                    esc(item["title"]),
                )
                for item in view["items"]
            )
            or '<li class="muted">Nothing scheduled.</li>',
        ),
        '<div class="cols"><div class="col">',
        '<section class="panel" aria-labelledby="actions">'
        '<h2 id="actions">Next actions</h2><ul class="plain">{}</ul></section>'.format(
            "".join(
                '<li class="card" data-action>{}</li>'.format(esc(action["label"]))
                for action in view["actions"]
            )
            or '<li class="muted">No suggested action.</li>'
        ),
        '<section class="panel" aria-labelledby="approvals">'
        '<h2 id="approvals">Pending approvals</h2><ul class="plain">{}</ul></section>'.format(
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
        '<section class="panel" aria-labelledby="commitments">'
        '<h2 id="commitments">Commitments</h2><ul class="plain">{}</ul></section>'.format(
            "".join(
                '<li class="card" data-commitment>{} · {}</li>'.format(
                    esc(item["status"]), esc(item["description"])
                )
                for item in view["commitments"]
            )
            or '<li class="muted">No commitments.</li>'
        ),
        "</div><div class=\"col\">",
        '<section class="panel" aria-labelledby="proactivity">'
        '<h2 id="proactivity">Proactivity this week</h2>'
        '<div class="card" data-proactivity><p>{} interrupts · {} deferred · {} false positives</p>'
        '<p><a href="/ui/proactivity">Open the weekly report</a></p></div></section>'.format(
            report["interrupts"],
            report["deferred"]["total"],
            report["false_positives"],
        ),
        '<section class="panel" aria-labelledby="consent">'
        '<h2 id="consent">Standing consent</h2><ul class="plain">{}</ul></section>'.format(
            "".join(
                '<li class="card" data-consent>{} {} · <span class="muted">{}</span>'
                "</li>".format(
                    esc(row["action"]), esc(row["resource"]), esc(row["expires_at"] or "-")
                )
                for row in view["consents"]
            )
            or '<li class="muted">No standing consent.</li>'
        ),
        '<section class="panel" aria-labelledby="connectors">'
        '<h2 id="connectors">Connectors</h2>'
        '<div class="chips">{}</div></section>'.format(
            "".join(
                '<span class="badge">{}</span>'.format(esc(name))
                for name in view["connector_names"]
            )
            or '<p class="muted">No connectors.</p>'
        ),
        "</div></div>",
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
        '<header class="page-head"><div><p class="eyebrow">Knowledge</p>'
        "<h1>Memory</h1>"
        '<p class="muted">Pin facts that must not decay, archive them without '
        "deleting, or tune importance. Archived facts stay searchable with "
        "<code>dt fact list --include-archived</code>.</p></div></header>",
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
        '<header class="page-head"><div><p class="eyebrow">Transparency</p>'
        "<h1>Proactivity</h1>"
        '<p class="muted">{} to {} · {} · checksum <code>{}</code></p>'
        "</div></header>".format(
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
            2,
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
        '<header class="page-head"><div><p class="eyebrow">Commitments</p>'
        "<h1>Commitments</h1>"
        '<p class="muted">Proposals stay untracked until you confirm them. '
        "Due reminders become candidates, never sends.</p></div></header>",
        '<h2 id="tracked">Tracked commitments</h2>',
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
        '<header class="page-head"><div><p class="eyebrow">Review queue</p>'
        "<h1>Approvals</h1>"
        '<p class="muted">Move with <kbd>j</kbd>/<kbd>k</kbd>, approve with <kbd>a</kbd>, '
        "reject with <kbd>r</kbd>. The forms below work without JavaScript.</p>"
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
)


def _state_class(state: str) -> str:
    if state in ("completed", "undone"):
        return "ok"
    if state in ("pending_approval", "running", "queued"):
        return "warn"
    if state in ("failed", "undo_failed", "denied", "rejected", "cancelled"):
        return "bad"
    return ""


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
            '<li class="row run-row" data-run-row="{id}">'
            '<span class="badge {cls}">{state}</span>'
            '<div class="run-main">'
            '<a class="run-title" href="/ui/runs/{id}">{intent}</a>'
            '<span class="run-sub"><code>{tool}</code><span class="sep">·</span>'
            '{created}<code class="run-id">{short}</code></span>'
            "</div>"
            '<span class="run-risk">{risk}</span>'
            '<span class="run-go" aria-hidden="true">→</span>'
            "</li>".format(
                id=esc(run_id),
                cls=esc(_state_class(run_state)),
                state=esc(run_state),
                risk=esc(run.get("risk") or "risk"),
                created=esc(_short_time(run.get("created_at"))),
                intent=esc(
                    runtime.redact_for_display(
                        run.get("intent") or run.get("tool") or "run"
                    )
                ),
                tool=esc(run.get("tool") or ""),
                short=esc(_short_hash(run_id)),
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
        '<p class="eyebrow">Ledger</p>'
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
