# Table layouts (per user, stored on the server)

Status: nl05a (server side), nl05b (client side: `web/static/table.js`,
registers for all data tables).

Users can choose which columns a data table shows, in which order, at which
width, and whether the rows are compact. The layout is stored per user, per
table and per width class (`narrow` or `wide`) in the server database. A user
without a stored layout sees exactly the table as it was before this feature;
the markup only gains the `data-*` attributes below, the inert
`table-meta` template and (nl05b) an `aria-label` on tables that had none.

## Markup contract

```html
<table class="inventory" data-table="inventory" data-density="compact">
  <thead><tr>
    <th class="select">…</th>                  <!-- not a layout column -->
    <th data-col="host" data-required data-priority="1" data-min="160">Host</th>
    <th data-col="os" data-priority="3" data-min="80">OS</th>
  </tr></thead>
  <tbody><tr>
    <td class="select">…</td>
    <td data-col="host">…</td>
    <td data-col="os">…</td>
  </tr></tbody>
</table>
```

- `data-table` on the `<table>`: the register ID (`internal/web/ui/tablelayout`).
- `data-density="compact"` only when the user chose compact; normal density
  has no attribute.
- Every layout header cell has `data-col` (the column ID), `data-priority`
  (1 is kept longest when space is short), `data-min` (smallest sensible width
  in px, for the resize handle) and `data-required` when it cannot be hidden.
- Every body cell of a layout column has the matching `data-col`.
- Cells without `data-col` (the selection checkbox) are not part of the layout
  and stay where they are.
- The server renders only the visible columns, in the user's order. Hidden
  columns are not in the page at all.
- No `style` attributes: widths come from the per-user stylesheet (below).

Header and cell attributes come from the shared template `table-col`
(`web/templates/layout.html`); a page passes it a `tablelayout.Col`.

After the table, the shared template `table-meta` renders an inert
`<template data-table-meta="T" data-w="narrow|wide" [data-stored]>` with one
`<span data-col … [data-width] [data-hidden]>Label</span>` per register
column, hidden ones included, in the user's order. `table.js` builds the
column menu from it (a hidden column is not in the page, but must be offered
to be shown again). `data-w` is the width class the page was rendered for;
`data-stored` is set when the user has a stored layout of the table in some
width class. Without script the template has no effect.

## Column register

Each customisable table has a register in
`internal/web/ui/tablelayout/tablelayout.go`: the column IDs in default
order, which are required, their priority and minimum width. Registered
tables today:

| Table | Page | Columns (default order, priority) | Required |
|---|---|---|---|
| `inventory` | Inventory | `host` 1, `os` 3, `status` 1, `updates` 2, `containers` 4, `key` 3, `lastseen` 2 | `host`, `status` |
| `vuln-cves` | Vulnerabilities, by CVE | `vuln` 1, `tier` 1, `subjects` 2, `states` 3, `notes` 1 | `vuln`, `tier`, `notes` |
| `vuln-subjects` | Vulnerabilities, by subject | `subject` 1, `kind` 3, `status` 1, `runage` 2, `findings` 2 | `subject`, `status` |
| `history-events` | History, executor events | `seq` 3, `time` 1, `event` 1, `details` 2 | `time`, `event` |
| `settings-keys` | Settings, security keys | `label` 1, `authenticator` 3, `registered` 2, `credential` 1, `remove` 4 | `label`, `credential` |
| `operations` | Operations | `operation` 1, `action` 1, `risk` 2, `state` 1, `hosts` 2, `failed` 2, `by` 4, `created` 3, `finished` 3, `abort` 1 | `operation`, `action`, `state`, `abort` |
| `leases` | Read leases | `lease` 1, `scope` 2, `container` 3, `actions` 3, `hosts` 3, `expires` 1, `state` 1, `refresh` 2 | `lease`, `expires`, `state` |
| `deploy-runs` | Deployment runs | `guest` 1, `target` 2, `vmid` 3, `risk` 2, `state` 1, `proposed` 3 | `guest`, `state` |
| `discovery-staging` | Discovery scan results | `address` 1, `class` 1, `why` 1, `mac` 3, `hostname` 2, `ports` 3, `os` 4 | `address`, `class`, `why` |

Why (nl05b). A column is required when a row cannot be identified or
judged safely without it; it then has priority 1 and is never hidden, not
even automatically. Among the optional columns, priority 2 is what an
operator scans for first, 3 is context, 4 is detail that is also on the
detail page.

- `inventory`: name and status identify and judge a host; updates and last
  seen drive the next action; OS and key status are context; container
  counts are on the host page.
- `vuln-cves`: the tier is the priority signal and `notes` carries the
  "stale, not assessed or feed issue" warning; hiding either could make a
  list look cleaner than it is (rule: never shown green when not assessed).
  The number of subjects matters more than the state labels.
- `vuln-subjects`: the status says whether a subject is assessed, stale or
  unconfirmed; it must stay. The run age and the finding count are the next
  thing to check; the kind is context.
- `history-events`: an event without time and kind means nothing; the
  details come next; the sequence number is for cross-checks with
  `nebula events verify` and goes first.
- `settings-keys`: the label and the short credential ID identify a key
  (the ID is what `nebula webauthn remove` takes); the registration date
  helps to tell keys apart; the AAGUID is context; the remove command is
  long and copied rarely.
- `operations`: the ID (with the abort/reject checkbox), the action and the
  state identify an operation; the abort/reject buttons are a safety
  control and stay reachable. Risk, hosts and failures come next; times and
  the author are context.
- `leases`: what a lease is, until when it is valid and whether it is
  active are the safety facts; scope and refresh come next; container,
  counts are detail on the lease page.
- `deploy-runs`: guest and state; target and risk next; VMID and time are
  detail on the run page.
- `discovery-staging`: the address, the class (new, match, conflict) and the
  reason decide what an import does and why a conflict is not imported;
  hostname next; MAC, ports and OS are detail. The selection checkbox is not
  a layout column.

To add a table: add its register, render its header with
`{{template "table-col" .}}` and its cells with `data-col`, loop over the
layout's `Cols` in the template, render `{{template "table-meta" $layout}}`
after the table, and either call `h.tableLayout(r, "<id>")` in the handler
or list the table in `pageTables` (`internal/web/ui/tables.go`) and read it
in the template with `tableLayout $.Tables "<id>"`. Add a `head-extra`
block that links `TablesCSS`.

## Layout document

```json
{"columns":[{"id":"host","visible":true,"width":240},
            {"id":"os","visible":false,"width":null}],
 "density":"normal"}
```

Checked strictly against the register (`tablelayout.Parse`):

- at most 4096 bytes, valid UTF-8, a single JSON object, no trailing data,
  nesting at most three levels;
- exactly the fields `columns` and `density`; a column has `id` and `visible`
  and optionally `width`; field names are matched exactly (case-sensitive);
  any other field, and any duplicate key, is rejected;
- column IDs must be in the register and unique;
- required columns must be `visible: true`;
- `width` is an integer from 40 to 1200 (px) or `null`;
- `density` is `normal` or `compact`.

Columns the document does not list stay visible and follow the listed ones in
register order, so a column added to a register later appears for everybody.

The same check runs on every read from the database. A stored layout that no
longer fits the register is ignored (the default layout is shown) until the
user saves a new one.

## HTTP API

All routes need a web session. `PUT` and `DELETE` are state-changing: the
security middleware rejects them with 403 unless the `Origin` header is the
deployment's exact public origin, and the session cookie is
`SameSite=Strict` (the UI's CSRF protection). The user always comes from the
session; there is no parameter to address another user.

| Request | Answer |
|---|---|
| `PUT /ui/tables/{table}?w=narrow\|wide`, body: layout, `Content-Type: application/json` | 200 with `{"table","w","prefs"}` (the stored, canonical layout) |
| `DELETE /ui/tables/{table}?w=narrow\|wide`, no body | 204; the default layout applies again |
| `GET /ui/tables.css?w=narrow\|wide` | the user's width stylesheet |

Errors: 401 without a session (GET goes to `/login`), 403 wrong or missing
`Origin`, 404 unknown table (or the feature is not wired), 400 a query other
than exactly one `w`, an invalid layout or a DELETE with a body, 413 a body
over 4096 bytes, 415 a non-JSON content type. Write answers carry
`Cache-Control: no-store`.

## Widths: per-user stylesheet (decision)

The CSP is `style-src 'self'` without `'unsafe-inline'`, so widths cannot be
`style` attributes. Of the two allowed ways we use a per-user stylesheet,
`GET /ui/tables.css?w=…`, rather than setting widths through the CSSOM from a
script:

- it works without JavaScript and the widths are right on first paint (no
  jump when a script runs later);
- the server is the single place that turns a stored layout into CSS, from
  register IDs and checked integers only, so no user text reaches the CSS;
- the page links the stylesheet only when the layout has a width, so pages of
  users without widths load exactly what they loaded before.

The stylesheet contains only rules of the form
`[data-table="T"] [data-col="C"]{width:Npx}` and is served with
`Cache-Control: private, no-cache` (revalidated on every page view, never
shared). nl05b's resize handle may still adjust widths live through the
CSSOM while dragging and then `PUT` the result.

## Width class

A page is rendered with the layout of one width class: `narrow` when the
cookie `nebula_table_w` is exactly `narrow`, otherwise `wide`, and links the
stylesheet of the same class. The cookie is set by the client (nl05b) from
the viewport; until then every page uses `wide`.

`table.js` sets the cookie (`Path=/`, `SameSite=Strict`, one year, `Secure`
on HTTPS) to `narrow` below 1600 px viewport width and `wide` otherwise, on
load and after a window resize. When the class differs from the one the
page was rendered for and the user has a stored layout of a table on the
page (`data-stored`, or a save in this page view), pending saves go out and
the page reloads with the other class's layout; if a save fails, the page
stays in its class with the change still pending and the note shown, and
the next resize or blur tries again. The server finds the layout and the
`data-stored` flag with one store read per table. Without a stored layout both
classes render the default table, so the page is not reloaded. A reload
for the same class is not repeated within 10 s (a browser that drops the
cookie cannot cause a loop), and the reload waits while a column menu is
open, a column is being resized or a text field has focus.

## Client (nl05b): `web/static/table.js`

Loaded only on pages with a customisable table (`render` adds it). It is
progressive enhancement over the server-rendered table: without script
the table shows the stored layout completely; the script never uses `eval`,
`innerHTML` or `style` attributes.

- **Columns menu.** A "Columns" button in the page header (above the table
  when a page has more than one customisable table) opens a dialog: one
  checkbox per column (required columns are checked and disabled, marked
  "required"), ↑/↓ buttons and drag and drop to reorder, a density choice
  (Normal, Compact), "Reset" (DELETE, then reload) and "Done". Escape and
  "Done" close it and return focus to the button. Hiding a column hides its
  cells at once; showing a column the server did not render saves and
  reloads.
- **Resize.** Each header cell has a handle (`role="separator"`, focusable)
  on its right edge: drag it, double-click it (fit to content), or use
  ←/→ (16 px), Home (minimum, `data-min`), End (1200 px), Enter (fit).
  Live widths are rules `html [data-table="T"] [data-col="C"]{width:Npx}`
  inserted into the same-origin `app.css` through the CSSOM; they outrank
  `/ui/tables.css`. Cells of a sized column get `data-sized` and may wrap.
- **Reorder in the header.** Header cells are draggable; the drop position
  (left or right half of the target) decides before or after. Cells without
  `data-col` stay in place.
- **Auto-hide.** When the table is wider than its card, optional visible
  columns are hidden (attribute `hidden`), highest `data-priority` first,
  the rightmost of equal priority first, until it fits; this is recomputed
  when the card's width changes. The menu marks them "hidden – too narrow";
  they stay chosen and are not saved as hidden. If the required columns
  alone do not fit, the card scrolls as before. A body row with a single
  spanning cell (the operations group row) gets `colspan` = the number of
  shown columns.
- **Saving.** Every change is saved 700 ms after the last one with
  `PUT /ui/tables/{table}?w=<class>` (same-origin `fetch`: the server's
  exact-Origin check and the `SameSite=Strict` session cookie are the CSRF
  protection), and on `pagehide` with `keepalive`. A failed save shows a
  quiet status note next to the button ("Column layout not saved (HTTP
  …)."); the change stays pending, and the next successful save clears
  the note.

## Storage

Server database, migration `0060_ui_table_prefs.sql`: table
`ui_table_prefs (user_name, table_id, width_class, prefs, updated_at)`, primary
key `(user_name, table_id, width_class)`. `prefs` is the canonical JSON the
server wrote, at most 4096 bytes. Nothing is stored in the executor database.

## Wiring

`ui.Options.TableLayouts` takes a `ui.TableLayoutStore`;
`tablelayout.NewStore(db, now)` on the server database implements it. When it
is nil, every table renders in its default layout and the `/ui/tables` routes
answer 404.
