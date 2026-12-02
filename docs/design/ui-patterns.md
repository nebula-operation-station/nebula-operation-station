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

## Table layouts

Data tables whose columns users can show, hide, reorder and resize follow the markup contract in `docs/ui/tables.md` (`data-table` on the table, `data-col` on every header and body cell, header attributes from the `table-col` template). Widths never go into `style` attributes; compact rows use `data-density="compact"`.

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

## Filter bar (Claude, nl04)

One wrapping row above a list (inventory, vulnerabilities, history). Each field has a small upper-case label above it. Filters only change how the request is built, never its parameters: every control sends the same names and values as a plain GET form.

```html
<form class="filterbar" method="get">            <!-- or <div class="filterbar" role="search"> for link chips -->
  <label class="filterbar__field"><span class="filterbar__label">Tier</span>
    <select name="tier">…</select></label>
  <div class="filterbar__group">
    <span class="filterbar__label" id="x-label">Only</span>
    <div class="chips" role="group" aria-labelledby="x-label">
      <label class="chip chip--toggle"><input type="checkbox" name="kev" value="yes"> KEV</label>
    </div>
  </div>
  <button type="submit" class="button button--small">Filter</button>
</form>
```

- Single choice (inventory state, history event kind): `.chip` links, the current one `.chip--active` (and `aria-current="true"` where there is no other cue).
- On/off (vulnerabilities KEV, stale): `.chip--toggle` wraps a real checkbox; the chip is highlighted with `:has(input:checked)`.
- History offers the event kinds found on the newest page as chips (`/history?kind=<kind>`, one kind at a time as before); the "Other kind" field takes any kind not listed.
- `.filterbar__field--grow` for a search box that takes the remaining width.

## Form controls

Checkboxes and radios are 1 rem with `accent-color: var(--brand)`; checkboxes, radios, selects and file inputs share the 2 px brand focus ring (`:focus-visible`). The file input's button looks like a normal button (`::file-selector-button`). No inline styles anywhere (CSP).

## How this works

Long explanations go into a closed box under the section heading, not under the page head:

```html
<details class="howto"><summary>How this works</summary><p>…</p></details>
```
