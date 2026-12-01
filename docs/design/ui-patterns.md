# UI patterns: page header, type, buttons, status, times

Status: reference for UI ticket nl02 (builds on `nebula-look.md`). Presentation only: no data or route changes.

## Page header

```html
<header class="page-head">
  <h1>Title</h1>
  <div class="page-head__actions"><!-- buttons and back links --></div>
  <p class="page-head__lede hint">At most one short sentence.</p>
</header>
```

- `<h1>` in Space Grotesk (`--font-display`) on the left, actions on the right in one row.
- The older `.toolbar` (h1 + `.actions`) gives the same layout and stays where tests pin it.

## Type

| Use | Size | Token |
| --- | --- | --- |
| Body | 15 px | `--fs-base` |
| Tables (`.inventory`, `.table`), small text, hints | 14 px | `--fs-table`, `--fs-sm` |
| Table headers | 13 px | |

Numbers, times, IDs and hashes use `--font-numeric` with tabular figures: `<time>`, `.ts`, `.id`, `.num`, `td.num`.

## Buttons

| Level | Class | Use |
| --- | --- | --- |
| primary | `.button` (or `.button--primary`) | The main action, at most one per area (panel, form, page header). |
| normal | `.button--secondary` (alias `.button--normal`) | Every other action, back links shown as buttons. |
| danger | `.button--danger` | Destructive actions. |

A plain `.button` inside a table (`.inventory`, `.table`) is shown as normal: a row action is never the primary action of its area. Add `.button--primary` to override. `.button--small` only changes the size.

## Status pills

Template function `pill` (package `internal/web/ui/present`): `{{pill .State}}` renders `<span class="pill pill--TONE">label</span>`.

| Tone | Examples |
| --- | --- |
| ok | ok, ready, succeeded, done, healthy, active, approved, sent, known |
| warn | warning, degraded, stale, partial, aborted, held, observed |
| critical | critical, error, failed, unreachable, down, dead, unhealthy |
| running | running, pending, queued, in progress, waiting, scheduled |
| unknown | unknown, expired, rejected, revoked, skipped, stopped, and every word not listed |

Matching ignores case, spaces and hyphens. The label is escaped, made valid UTF-8 and capped at 40 runes. Older `badge {{.StateClass}}` markup uses the same shape and colours.

## Times

Template function `timeTag` (Go: `timeTag(t)`):

```html
<time datetime="2026-11-30T23:48:29Z"><span class="ts" title="2026-11-30 23:48:29 UTC">30.11. 23:48</span></time>
```

- Visible: `DD.MM. HH:MM`; a time more than one year before or after now adds the year: `30.11.2025 23:48`.
- The full UTC time with seconds is always in the `title`.
- `time.js` rewrites the visible text into the browser's local time in the same form and keeps the title.
- `agoTag` shows a relative age (`5m ago`, `in 2h`) with the same title; use it where a page already says "ago".
- Never show raw RFC 3339 machine times (`2026-11-30T23:48:29.186856494Z`) as text.

## IDs and hashes

Template function `shortID`: the first 12 characters and `…`, the full value in the `title`. Values that operators compare by eye (event key fingerprint, audit head hash) stay full.
