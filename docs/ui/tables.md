# Table layouts (per user, stored on the server)

Status: nl05a (server side). The client side (drag to reorder, resize
handles, column menu) is nl05b.

Users can choose which columns a data table shows, in which order, at which
width, and whether the rows are compact. The layout is stored per user, per
table and per width class (`narrow` or `wide`) in the server database. A user
without a stored layout sees exactly the table as it was before this feature;
the markup only gains the `data-*` attributes below.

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

## Column register

Each customisable table has a register in
`internal/web/ui/tablelayout/tablelayout.go`: the column IDs in default
order, which are required, their priority and minimum width. Registered
tables today:

| Table       | Columns (default order)                                          | Required       |
|-------------|------------------------------------------------------------------|----------------|
| `inventory` | `host`, `os`, `status`, `updates`, `containers`, `key`, `lastseen` | `host`, `status` |

To add a table: add its register, render its header with
`{{template "table-col" .}}` and its cells with `data-col`, loop over the
layout's `Cols` in the template, and call `h.tableLayout(r, "<id>")` in the
handler.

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
