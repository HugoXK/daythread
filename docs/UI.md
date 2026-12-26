# Daythread UI system

Status: v4 · 2026-12-09
Scope: the server-rendered operator shell (`daythread/ui.py`). This is the source of truth for tokens, page templates, states, and the connector surface.

## 1. Constraints

- Server-rendered HTML; JavaScript is optional. Every mutation uses a CSRF-protected HTML form. Stored changes redirect with 303. Ask returns the answer directly with a fresh single-use form.
- Every inline `<style>` / `<script>` carries the per-response CSP nonce. No third-party CSS, fonts, images, or CDNs.
- No `style="..."` attributes; the a11y suite greps for them.
- Icons are inline SVG using `currentColor`; connector marks are local geometry, never remote images.
- Target: 1440px desktop, 390px mobile, keyboard-only, `prefers-reduced-motion`.
- Light and dark are both first-class. The palette is a token swap, never a second component stylesheet.

## 2. Tokens

Light (`:root`) is the base palette; `html[data-theme=dark]` swaps the same
token names to warm ink. Component rules never branch on the theme.

| Token | Light | Dark | Use |
|---|---|---|---|
| `--bg` | `#f4ede1` | `#14100b` | page canvas |
| `--panel` | `#fffaf2` | `#1d1812` | cards and page sections |
| `--panel-2` | `#f8f1e5` | `#241e16` | raised rows / hover |
| `--rail-bg` | `#efe7d9` | `#17130e` | navigation rail |
| `--border` / `--border-strong` | ink @ 14% / 26% | parchment @ 10% / 20% | dividers / inputs |
| `--text` | `#221a11` | `#f4ead8` | primary text |
| `--muted` | `#6b5f50` | `#bcae97` | body copy, secondary actions |
| `--faint` | `#6f6353` | `#9c8d77` | labels, metadata (4.5:1 on bg and rail) |
| `--line` | `#8f7d63` | `#746756` | 3:1 structural lines, measured by the a11y suite |
| `--accent` | `#ab4326` | `#e59a5a` | focus, links, primary |
| `--on-accent` | `#fffaf2` | `#14100b` | text on an accent fill |
| `--ok` / `--warn` / `--bad` | `#3f7a57` / `#8a5a12` / `#ad3a3a` | `#7fc29a` / `#e0b063` / `#e88585` | status only |
| `--radius` / `--radius-sm` | `18px` / `12px` | same | panels / controls |

Rules:

- Color is status, not decoration. A card is neutral; only a badge or a left border carries meaning.
- `--faint` is for metadata that is not required to act. Never use it for body copy.
- Accent is reserved for one focus action per view.
- Every new color enters both token blocks first, then a component rule references it.
- Surfaces use `--shadow`; do not hard-code a light or dark shadow in a component.

### Theme selection

- `auto` follows `prefers-color-scheme`; `light` and `dark` pin a palette.
- The choice is stored in `localStorage` under `daythread-theme`; the boot
  script applies `data-theme` before first paint, so reloads do not flash.
- The control is a `role="group"` of three native buttons; the active option
  carries `aria-pressed="true"`. It is hidden when scripting is off.
- Server rendering stays theme-agnostic: no per-user theme column, no tenant
  data in the script, no change to CSP or CSRF.
- With scripting off the light palette is served and the switch is hidden;
  `auto` is a progressive enhancement, not a no-JS guarantee.

## 3. Type scale

| Role | Size / weight / tracking |
|---|---|
| Page title `h1` | 42px serif / 600 / -0.025em |
| Hero time | 58px serif / 600 / -0.035em |
| Section title `h2` | 9.5px mono / 600 / 0.13em uppercase |
| Card title `h3` | 17px serif / 600 / -0.01em |
| Body | 13.5px / 400 |
| Meta | 11–11.5px / 400; tabular numerals on times |
| Label | 9.5–10px / 600 / 0.1em uppercase |

Density:

- Page padding: 40px 44px desktop, 26px 20px mobile.
- Panel padding: 18px 20px desktop, 16px mobile.
- Vertical rhythm: 20px between panels, 26px between page header and content.
- Rows: 9–13px vertical padding; 1px top border. Do not use zebra stripes.

## 4. Page templates

### Today / command center

1. Page head: eyebrow, title, one-line purpose, health line, Trust link.
2. Hero: next time block on the left; **Do this next** focus card + 3 counters on the right.
3. Two columns: Agenda + Needs you on the left; Agent activity + Proactivity + Connections on the right.
4. Each right-column panel has a `panel-link` to its full page.

Rules: one focus only. If the agent has nothing to suggest, show a calm empty state, not a fake suggestion.

### Calendar (`/ui/calendar`)

Choose a date to see events starting on that day. Timed entries use the
server's local clock. All-day entries keep their recorded date. The header
shows the offset at the start of the selected day.

Enter a title and a same-day start and end, then select **Review event**.
Nonexistent and ambiguous times during clock changes are rejected. Check
the timestamps in Approvals before approving. **View calendar day** opens
the saved event's day. Rejecting the proposal leaves the agenda unchanged.
Under **Manage event**, change a local title or reschedule a timed event,
then select **Review changes**. Use **Review cancellation** to remove a
local event after approval. The runtime can undo a cancellation while the
original ID is still available. Imported entries stay read-only. No
invitations are sent and no external calendars are modified.

The approval screen checks for overlaps with saved timed events that have
an end time. Adjacent slots and the event being edited are excluded.
This is a warning, not a reservation. Reload Approvals for a fresh check.
Changes to the target since the form was loaded block the write, even
when another change was approved while the proposal was pending.

### Ask (`/ui/ask`)

Open Ask to review the model chain, destination hosts and daily token usage.
A fresh install uses `local.echo` for connectivity checks. To generate answers,
open **Local model setup**. Start Ollama with an installed model on port
11434, or llama.cpp with a loaded GGUF on port 8080. Both must listen on
the Daythread server's loopback interface. For Docker, see the
[optional llama.cpp service](../deploy/README.md#local-inference-with-docker).

Choose the runtime, select **Check connection**, choose an installed model,
then **Use this model**. Discovery only lists names. Send a question in Ask
to check generation. Changes apply to the workspace default, including
background jobs. The page lists up to 200 names and checks availability
again on save. A changed route invalidates open conversation forms.
**Switch to echo test** stops using the model without uninstalling it.

Web setup leaves any custom routes, fallback providers and remote endpoints
under server control. It cannot change URLs, download models, or store API keys.
The default Ollama origin automatically maps to port 8080 for llama.cpp.
A custom `model.local.base_url` overrides both defaults.

Each follow-up includes the new message and up to eight preceding exchanges.
Oldest pairs drop first to fit the smaller of the configured input limit and
32,000 characters. The page carries the recent conversation in a hidden form
field. The ticket binds that field and the provider chain to prevent mixing
tabs or changing message roles. The server retains a digest for this check.
Clear conversation consumes the ticket and starts a new form. This does
not erase browser history or records kept by providers.

Remote fallbacks require fresh consent on every turn, including recent
messages. Tasks and saved memory are excluded. No tools are offered.
Use **Make a task plan from this answer** to edit an answer into task titles.
Reviewing creates a pending plan. Only approval can create the tasks. Answer text is HTML-escaped and the response cache is disabled.
The server keeps at most 1,024 outstanding form tickets for 15 minutes.
A duplicate submission, expired form or changed destination requires a fresh
review. A remote route is blocked during an external freeze. A local-only
chain remains usable unless all operations are frozen.

### Correcting memory and reviewing task plans

Open an active normal text fact from Memory and select **Edit fact**. A saved
correction preserves the original evidence and records history. If another
tab changes the fact, reload and compare before saving again.

In Tasks choose **Plan several tasks**, enter one title per line and review
the proposed steps. Approve to run the plan or reject to leave tasks unchanged.
**View outcome** opens the run and ledger. In Commitments, proposals stay
inactive until confirmed.

### Queue page (Inbox / Approvals / Commitments / Conflicts)

1. Page head + count summary.
2. Filter chips with counts; the active chip is `aria-current="page"`.
3. `role="status"` summary of what is in view.
4. Uniform queue rows: badge (kind), title, meta, one primary CTA.
5. Empty state names the filter and offers a way back to all items.

### Workbench page (Tasks / Memory / Connections / Trust)

1. Page head + optional link to a related surface.
2. 4 stat cards maximum.
3. One create/capture form (if the page owns data).
4. Grouped sections with a head (`h2` + count/note) and a list.
5. Inline actions; destructive actions live behind a `<details>` disclosure.

### System health page (`/ui/system`)

1. Page head + read-only framing.
2. Health summary, Scheduler, Webhook expiry, Circuit breakers, Connector sync.
3. Read-only **Sync status** panel (`data-sync-status-panel`): local device id, one row per `SYNCABLE_TABLES` table (version, push cursor, pending), peer devices from `sync_devices`, and counts for applied ops, open conflicts (link to `/ui/conflicts`) and erased rows. It renders ids, versions, cursors, counts and timestamps only — no payload values and no write action.
4. Read-only **Policy** panel (`data-policy-panel`, after Sync status): active version (`data-policy-version`), rule count (`data-policy-rule-count`), recomputed digest (`data-policy-digest`), and one row per rule (`data-policy-rule`, `data-policy-decision`, `data-policy-enabled`) with id, decision/enabled badges, priority, sorted match pairs and reason. A legacy install shows `No active policy document — legacy risk settings apply.`; an unreadable or tampered document shows `Policy state is unreadable.` and leaves the rest of the page rendering. No write action or form; every rendered value is escaped.

## 5. Connector surface

Every connector card answers, in order:

1. **What is it?** Brand mark + name + provider + auth mode.
2. **What state?** `available` / `connected` / `error` badge.
3. **What did it do?** Last sync, stored rows, action count, scope count.
4. **What did it pull?** A collapsed "Last 3 synced items" receipt.
5. **What can I do?** Sync / Retry / Authorize / Re-authorize, then Disconnect.
6. **What if it is not configured?** A copyable CLI command and one sentence of setup.

Grouping: `Needs attention` → `Connected` → `Available` → `Demo`. Demo cards are visually distinct and never claim a network connection.

Brand marks: 32×32 viewBox, local SVG, no `<img>`, `aria-hidden="true"`, `focusable="false"`. A mark is an identifier, not the status; status always has a text badge. The six zero-OAuth local connectors render their own marks and provider labels: `local.weather` → `Weather`, `local.files` → `Files`, `local.ics` → `Calendar file`, `local.maildir` → `Maildir`, `local.git` → `Git`, `local.rss` → `RSS / Atom`; any unknown connector id keeps the `Local` fallback.

## 6. States

| State | Pattern |
|---|---|
| Empty | One sentence explaining why it is empty + one link to the next action. No illustration. |
| Filtered empty | Name the filter ("No conflict right now.") and link to all items. |
| Error | Keep the last successful data visible; show the provider's error text; offer Retry. |
| Loading | Server-rendered pages have no spinner. A form submit disables nothing; the redirect is the feedback. |
| Success | One-shot flash cookie on the 303, rendered as `role="status"`, then cleared. |
| Disabled / unavailable | Explain the missing prerequisite and give the exact command. |
| Sync in sync | `in-sync` convergence when every table's version minus push cursor is zero. |
| Sync pending | `pending` convergence with the summed pending rows (`{n} pending`). |
| Sync not registered | `not-registered` when `settings.device.id` is absent; reads the sync tables without creating the setting and shows `not registered yet`. |
| Sync unreadable | Keep the rest of `/ui/system`; the Sync status panel shows `Sync state is unreadable.` |
| Policy legacy | `No active policy document — legacy risk settings apply.` in the Policy panel; no version, digest or rule rows. |
| Policy unreadable | Keep the rest of `/ui/system`; the Policy panel shows `Policy state is unreadable.` |

## 7. Accessibility

- Landmarks: one `<main id="main">`, `<header class="top">`, `<nav>`.
- Skip link is the first focusable element.
- Every icon-only control has `aria-label` or adjacent text.
- Active nav uses `aria-current="page"`.
- Status changes use `role="status"` / `aria-live="polite"`.
- Focus ring: 2px accent, 2px offset, on every interactive element.
- Contrast targets: body ≥ 7:1 on panel, muted ≥ 4.5:1, borders are decorative only.
- Reduced motion disables transitions.

## 8. CSS ownership

- Tokens and layout live in `_CSS` in `daythread/ui.py`.
- New components follow the existing flat class names (`.panel`, `.card`, `.badge`, `.chip`, `.queue`, `.connector-*`).
- Prefer one `display:grid` declaration for a new row/card; avoid nesting wrappers.
- Media queries: `1120px` stacks the two main columns, `900px` collapses the rail, `700px` collapses list headers, `560px` collapses forms.
- Any new color must be added as a token first in both palettes, then used. No raw hex in component rules except brand SVG fills.
- Component CSS must not target `[data-theme]`; theme changes belong in the token block.
- `:has()` is used only for the one-card connector grid. Browsers without it
  fall back to the multi-column grid; no layout may depend on it.

## 9. PWA shell

- Routes `/ui/manifest.webmanifest`, `/ui/icon.svg`, `/ui-sw.js` are static (`no-store`, locked-down CSP); `/ui-sw.js` alone adds `connect-src 'self'` so the worker can cache and fetch the local shell. `/ui/offline` is the HTML shell with nonce and no token, CSRF, form, or network call.
- Manifest sets `start_url`/`scope` `/ui` and `display: standalone` with a local SVG icon; the worker is network-first for same-origin `/ui` navigations and caches only `/ui/offline`.
- The shell links the manifest/icon, registers `/ui-sw.js` with scope `/ui`, and shows the install button only after `beforeinstallprompt`; Today saves `offline: {date, items}` to `localStorage["daythread-last-brief"]`.
- The offline page renders that snapshot with a stale banner; PWA routes return 404 with `api.ui_enabled=0` and 405 for non-GET. CSP adds `manifest-src 'self'` and `worker-src 'self'` only.
- Rollback: revert `daythread/ui.py`, `daythread/server.py`, `tests/test_ui_pwa.py`, and this section; no schema migration (`LATEST_VERSION` stays 52) and no new dependency.
