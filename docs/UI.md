# Daythread UI system

Status: v2 · 2026-12-07
Scope: the server-rendered operator shell (`daythread/ui.py`). This is the source of truth for tokens, page templates, states, and the connector surface.

## 1. Constraints

- Server-rendered HTML; JavaScript is optional. Every mutation is a normal HTML form with a CSRF field and a 303 redirect.
- One inline `<style nonce=...>` and one inline `<script nonce=...>` per response. No third-party CSS, fonts, images, or CDNs.
- No `style="..."` attributes; the a11y suite greps for them.
- Icons are inline SVG using `currentColor`; connector marks are local geometry, never remote images.
- Target: 1440px desktop, 390px mobile, keyboard-only, `prefers-reduced-motion`.

## 2. Tokens

| Token | Value | Use |
|---|---|---|
| `--bg` | `#0a0b0d` | page canvas |
| `--panel` | `#14151a` | cards and page sections |
| `--panel-2` | `#1a1b21` | raised rows / hover |
| `--panel-3` | `#0e0f12` | inset fields, inline code |
| `--border` | `#26282f` | default divider |
| `--border-strong` | `#363943` | inputs, active cards |
| `--text` | `#f5f6f8` | primary text |
| `--muted` | `#a6acb7` | body copy, secondary actions |
| `--faint` | `#7f8794` | labels, metadata |
| `--accent` | `#a3adff` | focus, links, primary |
| `--ok` / `--warn` / `--bad` | `#5fe0a0` / `#f2c063` / `#ff93a6` | status only |
| `--radius` / `--radius-sm` | `12px` / `8px` | panels / controls |

Rules:

- Color is status, not decoration. A card is neutral; only a badge or a left border carries meaning.
- `--faint` is for metadata that is not required to act. Never use it for body copy.
- Accent is reserved for one focus action per view.

## 3. Type scale

| Role | Size / weight / tracking |
|---|---|
| Page title `h1` | 30px / 600 / -0.035em |
| Hero time | 38px / 600 / -0.045em |
| Section title `h2` | 11px / 600 / 0.13em uppercase |
| Card title `h3` | 14.5–15px / 600 / -0.012em |
| Body | 13–14px / 400 |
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

## 5. Connector surface

Every connector card answers, in order:

1. **What is it?** Brand mark + name + provider + auth mode.
2. **What state?** `available` / `connected` / `error` badge.
3. **What did it do?** Last sync, stored rows, action count, scope count.
4. **What did it pull?** A collapsed "Last 3 synced items" receipt.
5. **What can I do?** Sync / Retry / Authorize / Re-authorize, then Disconnect.
6. **What if it is not configured?** A copyable CLI command and one sentence of setup.

Grouping: `Needs attention` → `Connected` → `Available` → `Demo`. Demo cards are visually distinct and never claim a network connection.

Brand marks: 32×32 viewBox, local SVG, no `<img>`, `aria-hidden="true"`, `focusable="false"`. A mark is an identifier, not the status; status always has a text badge.

## 6. States

| State | Pattern |
|---|---|
| Empty | One sentence explaining why it is empty + one link to the next action. No illustration. |
| Filtered empty | Name the filter ("No conflict right now.") and link to all items. |
| Error | Keep the last successful data visible; show the provider's error text; offer Retry. |
| Loading | Server-rendered pages have no spinner. A form submit disables nothing; the redirect is the feedback. |
| Success | One-shot flash cookie on the 303, rendered as `role="status"`, then cleared. |
| Disabled / unavailable | Explain the missing prerequisite and give the exact command. |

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
- Media queries: `900px` collapses the rail, `700px` collapses list headers, `560px` collapses forms.
- Any new color must be added as a token first, then used. No raw hex in component rules except brand SVG fills.
