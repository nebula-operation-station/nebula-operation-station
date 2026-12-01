// SPDX-License-Identifier: AGPL-3.0-or-later

// Package tablelayout holds the per-user layout of the web UI's data
// tables: which columns are shown, in which order, at which width, and the
// row density.
//
// Every table that can be customised has a column register (Register).
// A layout (Prefs) is accepted only when it fits that register: known and
// unique column IDs, required columns visible, widths between MinWidth
// and MaxWidth pixels or null, a known density, no unknown or duplicate
// JSON keys, at most MaxPrefsBytes bytes. The same check runs on every
// read from the database, so a stored layout that no longer fits the
// register is ignored rather than rendered.
//
// Without a stored layout a table renders exactly as before: every column
// of the register in register order, normal density, no widths.
//
// Widths reach the browser only through the per-user stylesheet built by
// CSS (served as GET /ui/tables.css); the strict CSP forbids style
// attributes. The markup contract is described in docs/ui/tables.md.
package tablelayout

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limits of a layout.
const (
	// MaxPrefsBytes is the largest accepted layout document.
	MaxPrefsBytes = 4096
	// MinWidth and MaxWidth bound a column width in CSS pixels.
	MinWidth = 40
	MaxWidth = 1200
	// maxJSONDepth bounds the nesting of a layout document; the valid
	// shape needs three levels (object, columns array, column object).
	maxJSONDepth = 3
)

// WidthClass is the viewport class a layout applies to. A user keeps one
// layout per table and class.
type WidthClass string

// The width classes.
const (
	Narrow WidthClass = "narrow"
	Wide   WidthClass = "wide"
)

// ParseWidthClass returns the width class named s; anything other than
// exactly "narrow" or "wide" is an error.
func ParseWidthClass(s string) (WidthClass, error) {
	switch WidthClass(s) {
	case Narrow, Wide:
		return WidthClass(s), nil
	}
	return "", fmt.Errorf("%w: width class must be narrow or wide", ErrInvalid)
}

// Densities.
const (
	DensityNormal  = "normal"
	DensityCompact = "compact"
)

// ErrInvalid marks a layout or parameter that does not fit the register.
// Its message is safe to show to the user: it names only register IDs and
// fixed texts, never input.
var ErrInvalid = errors.New("invalid table layout")

// ErrUnknownTable is returned for a table ID that has no register.
var ErrUnknownTable = errors.New("unknown table")

// Column is one entry of a table's column register.
type Column struct {
	// ID is the data-col value; lowercase letters, digits and '-'.
	ID string
	// Required columns cannot be hidden.
	Required bool
	// Priority orders columns for dropping on narrow screens: 1 is kept
	// longest. It is rendered as data-priority.
	Priority int
	// Min is the smallest sensible width in pixels, rendered as data-min
	// for the client-side resize handle.
	Min int
}

// Table is a column register: the columns a table can show, in default
// order.
type Table struct {
	ID      string
	Columns []Column
}

// column returns the register entry for id.
func (t Table) column(id string) (Column, bool) {
	for _, c := range t.Columns {
		if c.ID == id {
			return c, true
		}
	}
	return Column{}, false
}

// registers holds the tables that can be customised.
var registers = map[string]Table{
	"inventory": {ID: "inventory", Columns: []Column{
		{ID: "host", Required: true, Priority: 1, Min: 160},
		{ID: "os", Priority: 3, Min: 80},
		{ID: "status", Required: true, Priority: 1, Min: 100},
		{ID: "updates", Priority: 2, Min: 120},
		{ID: "containers", Priority: 4, Min: 80},
		{ID: "key", Priority: 3, Min: 80},
		{ID: "lastseen", Priority: 2, Min: 120},
	}},
}

// Register returns the column register of the table id.
func Register(id string) (Table, error) {
	t, ok := registers[id]
	if !ok {
		return Table{}, ErrUnknownTable
	}
	return t, nil
}

// ColumnPref is the user's setting for one column.
type ColumnPref struct {
	ID      string `json:"id"`
	Visible bool   `json:"visible"`
	// Width in pixels; nil leaves the width to the browser.
	Width *int `json:"width"`
}

// Prefs is a user's layout of one table.
type Prefs struct {
	Columns []ColumnPref `json:"columns"`
	Density string       `json:"density"`
}

// wirePrefs and wireColumn are the decoding shapes: pointers tell a
// missing field from a zero value.
type wirePrefs struct {
	Columns *[]wireColumn `json:"columns"`
	Density *string       `json:"density"`
}

type wireColumn struct {
	ID      *string `json:"id"`
	Visible *bool   `json:"visible"`
	Width   *int    `json:"width"`
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, a...)...)
}

// Parse checks data against the register of t and returns the layout.
//
// The document must be a single JSON object of at most MaxPrefsBytes
// valid UTF-8 bytes with exactly the fields "columns" and "density";
// each column has "id" and "visible" and optionally "width". Unknown or
// duplicate keys, trailing data, unknown or repeated column IDs, a hidden
// required column, a width outside MinWidth..MaxWidth and an unknown
// density are rejected with an error wrapping ErrInvalid.
//
// Columns of the register that the document does not list keep their
// default: visible, after the listed ones, in register order.
func Parse(t Table, data []byte) (Prefs, error) {
	if len(data) > MaxPrefsBytes {
		return Prefs{}, invalid("layout larger than %d bytes", MaxPrefsBytes)
	}
	if !utf8.Valid(data) {
		return Prefs{}, invalid("layout is not valid UTF-8")
	}
	if err := checkKeys(data); err != nil {
		return Prefs{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var w wirePrefs
	if err := dec.Decode(&w); err != nil {
		return Prefs{}, invalid("layout is not a valid layout object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Prefs{}, invalid("trailing data after the layout object")
	}
	if w.Columns == nil {
		return Prefs{}, invalid("columns is required")
	}
	if w.Density == nil {
		return Prefs{}, invalid("density is required")
	}
	p := Prefs{Density: *w.Density, Columns: make([]ColumnPref, 0, len(*w.Columns))}
	if p.Density != DensityNormal && p.Density != DensityCompact {
		return Prefs{}, invalid("density must be normal or compact")
	}
	seen := map[string]bool{}
	for i, wc := range *w.Columns {
		if wc.ID == nil || wc.Visible == nil {
			return Prefs{}, invalid("column %d needs id and visible", i)
		}
		reg, ok := t.column(*wc.ID)
		if !ok {
			return Prefs{}, invalid("column %d is not a column of table %s", i, t.ID)
		}
		if seen[reg.ID] {
			return Prefs{}, invalid("column %s is listed twice", reg.ID)
		}
		seen[reg.ID] = true
		if reg.Required && !*wc.Visible {
			return Prefs{}, invalid("column %s is required and cannot be hidden", reg.ID)
		}
		if wc.Width != nil && (*wc.Width < MinWidth || *wc.Width > MaxWidth) {
			return Prefs{}, invalid("width of column %s must be between %d and %d", reg.ID, MinWidth, MaxWidth)
		}
		var width *int
		if wc.Width != nil {
			v := *wc.Width
			width = &v
		}
		p.Columns = append(p.Columns, ColumnPref{ID: reg.ID, Visible: *wc.Visible, Width: width})
	}
	return p, nil
}

// Exact field names of the layout object and of a column object.
var (
	layoutKeys = map[string]bool{"columns": true, "density": true}
	columnKeys = map[string]bool{"id": true, "visible": true, "width": true}
)

// checkKeys walks data as a JSON token stream and rejects duplicate keys,
// keys other than the exact field names, and nesting deeper than
// maxJSONDepth. encoding/json alone would silently keep the last of two
// equal keys and match field names case-insensitively.
func checkKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	type frame struct {
		object  bool
		allowed map[string]bool
		keys    map[string]bool
		wantKey bool
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return invalid("layout is not valid JSON")
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.wantKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				continue
			}
			key, _ := tok.(string)
			if !top.allowed[key] {
				return invalid("unknown field in layout")
			}
			if top.keys[key] {
				return invalid("duplicate key in layout")
			}
			top.keys[key] = true
			top.wantKey = false
			continue
		}
		if top != nil && top.object {
			top.wantKey = true // this token is the value
		}
		switch tok {
		case json.Delim('{'):
			if len(stack) >= maxJSONDepth {
				return invalid("layout is nested too deeply")
			}
			// The layout object is at depth 0, a column object at depth 2
			// (inside the columns array); an object anywhere else has no
			// valid keys.
			var allowed map[string]bool
			switch len(stack) {
			case 0:
				allowed = layoutKeys
			case 2:
				allowed = columnKeys
			}
			stack = append(stack, &frame{object: true, allowed: allowed, keys: map[string]bool{}, wantKey: true})
		case json.Delim('['):
			if len(stack) >= maxJSONDepth {
				return invalid("layout is nested too deeply")
			}
			stack = append(stack, &frame{})
		case json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
	}
}

// Marshal returns the canonical JSON of p.
func Marshal(p Prefs) ([]byte, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal table layout: %w", err)
	}
	return b, nil
}

// Col is a column as rendered: a register entry plus the user's width.
type Col struct {
	Column
	// Width in pixels, 0 for none.
	Width int
}

// Layout is a table's resolved layout for rendering.
type Layout struct {
	Table string
	// Cols are the visible columns in display order.
	Cols []Col
	// Density is DensityNormal or DensityCompact.
	Density string
}

// Compact reports whether the rows are rendered compact.
func (l Layout) Compact() bool { return l.Density == DensityCompact }

// HasWidths reports whether any visible column has a width, so the page
// needs the per-user stylesheet.
func (l Layout) HasWidths() bool {
	for _, c := range l.Cols {
		if c.Width > 0 {
			return true
		}
	}
	return false
}

// Default is the layout of t without user settings: every column in
// register order, normal density, no widths.
func Default(t Table) Layout {
	l := Layout{Table: t.ID, Density: DensityNormal, Cols: make([]Col, 0, len(t.Columns))}
	for _, c := range t.Columns {
		l.Cols = append(l.Cols, Col{Column: c})
	}
	return l
}

// Resolve applies p to the register t. p must have come from Parse with
// the same register.
func Resolve(t Table, p Prefs) Layout {
	l := Layout{Table: t.ID, Density: p.Density}
	listed := map[string]bool{}
	for _, cp := range p.Columns {
		listed[cp.ID] = true
		reg, ok := t.column(cp.ID)
		if !ok || (!cp.Visible && !reg.Required) {
			continue
		}
		col := Col{Column: reg}
		if cp.Width != nil {
			col.Width = *cp.Width
		}
		l.Cols = append(l.Cols, col)
	}
	for _, c := range t.Columns {
		if !listed[c.ID] {
			l.Cols = append(l.Cols, Col{Column: c})
		}
	}
	return l
}

// CSS returns the per-user stylesheet for the given layouts: one rule
// [data-table="T"] [data-col="C"]{width:Npx} per column with a width.
// Table and column IDs come from the registers, never from input.
func CSS(layouts []Layout) []byte {
	var b strings.Builder
	b.WriteString("/* Nebula per-user table widths. */\n")
	for _, l := range layouts {
		for _, c := range l.Cols {
			if c.Width <= 0 {
				continue
			}
			b.WriteString(`[data-table="`)
			b.WriteString(l.Table)
			b.WriteString(`"] [data-col="`)
			b.WriteString(c.ID)
			b.WriteString(`"]{width:`)
			b.WriteString(strconv.Itoa(c.Width))
			b.WriteString("px}\n")
		}
	}
	return []byte(b.String())
}
