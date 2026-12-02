// SPDX-License-Identifier: AGPL-3.0-or-later

package tablelayout_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/serverdb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui/tablelayout"
)

func inventory(t *testing.T) tablelayout.Table {
	t.Helper()
	tb, err := tablelayout.Register("inventory")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	return tb
}

func TestParseRejectsInvalidLayouts(t *testing.T) {
	tb := inventory(t)
	for _, tc := range []struct {
		name string
		body string
	}{
		{"empty", ``},
		{"not an object", `[]`},
		{"null", `null`},
		{"unknown top-level field", `{"columns":[],"density":"normal","extra":1}`},
		{"unknown column field", `{"columns":[{"id":"os","visible":true,"style":"x"}],"density":"normal"}`},
		{"missing columns", `{"density":"normal"}`},
		{"missing density", `{"columns":[]}`},
		{"columns null", `{"columns":null,"density":"normal"}`},
		{"unknown density", `{"columns":[],"density":"cozy"}`},
		{"unknown column", `{"columns":[{"id":"evil","visible":true}],"density":"normal"}`},
		{"column id differs in case", `{"columns":[{"id":"Host","visible":true}],"density":"normal"}`},
		{"duplicate column", `{"columns":[{"id":"os","visible":true},{"id":"os","visible":false}],"density":"normal"}`},
		{"required column hidden", `{"columns":[{"id":"host","visible":false}],"density":"normal"}`},
		{"missing visible", `{"columns":[{"id":"os"}],"density":"normal"}`},
		{"missing id", `{"columns":[{"visible":true}],"density":"normal"}`},
		{"width too small", `{"columns":[{"id":"os","visible":true,"width":39}],"density":"normal"}`},
		{"width too large", `{"columns":[{"id":"os","visible":true,"width":1201}],"density":"normal"}`},
		{"width negative", `{"columns":[{"id":"os","visible":true,"width":-100}],"density":"normal"}`},
		{"width fractional", `{"columns":[{"id":"os","visible":true,"width":100.5}],"density":"normal"}`},
		{"width string", `{"columns":[{"id":"os","visible":true,"width":"100px"}],"density":"normal"}`},
		{"width overflow", `{"columns":[{"id":"os","visible":true,"width":99999999999999999999}],"density":"normal"}`},
		{"visible string", `{"columns":[{"id":"os","visible":"yes"}],"density":"normal"}`},
		{"duplicate top-level key", `{"columns":[],"density":"compact","density":"normal"}`},
		{"field name in other case", `{"Columns":[],"density":"normal"}`},
		{"column field in other case", `{"columns":[{"ID":"os","visible":true}],"density":"normal"}`},
		{"duplicate key differing in case", `{"columns":[],"density":"normal","DENSITY":"compact"}`},
		{"duplicate column key", `{"columns":[{"id":"os","id":"host","visible":true}],"density":"normal"}`},
		{"trailing data", `{"columns":[],"density":"normal"}{}`},
		{"trailing garbage", `{"columns":[],"density":"normal"} x`},
		{"nested too deep", `{"columns":[{"id":"os","visible":true,"width":[[1]]}],"density":"normal"}`},
		{"invalid utf-8", "{\"columns\":[],\"density\":\"normal\xff\"}"},
		{"too large", `{"columns":[],"density":"normal"}` + strings.Repeat(" ", tablelayout.MaxPrefsBytes)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tablelayout.Parse(tb, []byte(tc.body))
			if !errors.Is(err, tablelayout.ErrInvalid) {
				t.Fatalf("Parse(%q) = %v, want ErrInvalid", tc.body, err)
			}
		})
	}
}

func TestParseAcceptsValidLayout(t *testing.T) {
	tb := inventory(t)
	p, err := tablelayout.Parse(tb, []byte(`{"columns":[{"id":"status","visible":true,"width":40},{"id":"host","visible":true,"width":1200},{"id":"os","visible":false,"width":null}],"density":"compact"}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.Density != "compact" || len(p.Columns) != 3 || p.Columns[0].ID != "status" || *p.Columns[0].Width != 40 || p.Columns[2].Width != nil {
		t.Fatalf("Parse = %+v", p)
	}
}

func TestUnknownTableIsRejected(t *testing.T) {
	if _, err := tablelayout.Register("secrets"); !errors.Is(err, tablelayout.ErrUnknownTable) {
		t.Fatalf("Register(secrets) = %v, want ErrUnknownTable", err)
	}
}

func TestParseWidthClassIsExact(t *testing.T) {
	for _, s := range []string{"", "Wide", "narrow ", "medium"} {
		if _, err := tablelayout.ParseWidthClass(s); !errors.Is(err, tablelayout.ErrInvalid) {
			t.Fatalf("ParseWidthClass(%q) = %v, want ErrInvalid", s, err)
		}
	}
}

func ids(l tablelayout.Layout) string {
	var s []string
	for _, c := range l.Cols {
		s = append(s, c.ID)
	}
	return strings.Join(s, ",")
}

func TestDefaultIsRegisterOrder(t *testing.T) {
	l := tablelayout.Default(inventory(t))
	if got := ids(l); got != "host,os,status,updates,containers,key,lastseen" {
		t.Fatalf("default order = %s", got)
	}
	if l.Compact() || l.HasWidths() {
		t.Fatal("default layout must be normal density without widths")
	}
}

func TestResolveOrdersHidesAndAppendsUnlisted(t *testing.T) {
	tb := inventory(t)
	p, err := tablelayout.Parse(tb, []byte(`{"columns":[{"id":"lastseen","visible":true,"width":200},{"id":"host","visible":true},{"id":"os","visible":false}],"density":"compact"}`))
	if err != nil {
		t.Fatal(err)
	}
	l := tablelayout.Resolve(tb, p)
	if got := ids(l); got != "lastseen,host,status,updates,containers,key" {
		t.Fatalf("resolved order = %s", got)
	}
	if !l.Compact() || !l.HasWidths() {
		t.Fatal("want compact with widths")
	}
	css := string(tablelayout.CSS([]tablelayout.Layout{l}))
	if !strings.Contains(css, `[data-table="inventory"] [data-col="lastseen"]{width:200px}`) {
		t.Fatalf("css = %q", css)
	}
	if strings.Count(css, "{") != 1 {
		t.Fatalf("css has rules for columns without width: %q", css)
	}
}

func openStore(t *testing.T) *tablelayout.Store {
	t.Helper()
	db, err := serverdb.Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatalf("open server DB: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return tablelayout.NewStore(db, func() time.Time { return time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC) })
}

func TestStoreKeepsOneLayoutPerUserAndWidthClass(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	tb := inventory(t)
	wide, _ := tablelayout.Parse(tb, []byte(`{"columns":[{"id":"os","visible":true,"width":300}],"density":"normal"}`))
	narrow, _ := tablelayout.Parse(tb, []byte(`{"columns":[{"id":"os","visible":false}],"density":"compact"}`))
	if err := s.Put(ctx, "alice", "inventory", tablelayout.Wide, wide); err != nil {
		t.Fatalf("Put wide: %v", err)
	}
	if err := s.Put(ctx, "alice", "inventory", tablelayout.Narrow, narrow); err != nil {
		t.Fatalf("Put narrow: %v", err)
	}
	got, ok, err := s.Get(ctx, "alice", "inventory", tablelayout.Wide)
	if err != nil || !ok || got.Density != "normal" || *got.Columns[0].Width != 300 {
		t.Fatalf("Get wide = %+v %v %v", got, ok, err)
	}
	got, ok, err = s.Get(ctx, "alice", "inventory", tablelayout.Narrow)
	if err != nil || !ok || got.Density != "compact" || got.Columns[0].Visible {
		t.Fatalf("Get narrow = %+v %v %v", got, ok, err)
	}
	if _, ok, _ := s.Get(ctx, "bob", "inventory", tablelayout.Wide); ok {
		t.Fatal("bob sees alice's layout")
	}
	// Overwrite.
	if err := s.Put(ctx, "alice", "inventory", tablelayout.Wide, narrow); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.Get(ctx, "alice", "inventory", tablelayout.Wide); got.Density != "compact" {
		t.Fatalf("overwrite not stored: %+v", got)
	}
	ls, err := s.Layouts(ctx, "alice", tablelayout.Narrow)
	if err != nil || len(ls) != 1 || ls[0].Table != "inventory" {
		t.Fatalf("Layouts = %+v %v", ls, err)
	}
	if err := s.Delete(ctx, "alice", "inventory", tablelayout.Wide); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Get(ctx, "alice", "inventory", tablelayout.Wide); ok {
		t.Fatal("layout still there after Delete")
	}
	if _, ok, _ := s.Get(ctx, "alice", "inventory", tablelayout.Narrow); !ok {
		t.Fatal("Delete of wide removed narrow too")
	}
}

// Lookup answers both questions a page render has in one read: the layout
// in class w, and whether the user has a layout of the table in any class.
func TestStoreLookupReportsLayoutAndAnyClass(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	tb := inventory(t)
	narrow, _ := tablelayout.Parse(tb, []byte(`{"columns":[{"id":"os","visible":false}],"density":"compact"}`))
	if _, ok, stored, err := s.Lookup(ctx, "alice", "inventory", tablelayout.Wide); err != nil || ok || stored {
		t.Fatalf("Lookup without layouts = %v %v %v", ok, stored, err)
	}
	if err := s.Put(ctx, "alice", "inventory", tablelayout.Narrow, narrow); err != nil {
		t.Fatal(err)
	}
	if _, ok, stored, err := s.Lookup(ctx, "alice", "inventory", tablelayout.Wide); err != nil || ok || !stored {
		t.Fatalf("Lookup wide with a narrow layout = %v %v %v, want no layout but stored", ok, stored, err)
	}
	got, ok, stored, err := s.Lookup(ctx, "alice", "inventory", tablelayout.Narrow)
	if err != nil || !ok || !stored || got.Density != "compact" || got.Columns[0].Visible {
		t.Fatalf("Lookup narrow = %+v %v %v %v", got, ok, stored, err)
	}
	if _, ok, stored, _ := s.Lookup(ctx, "bob", "inventory", tablelayout.Narrow); ok || stored {
		t.Fatal("bob sees alice's layout")
	}
	if _, ok, stored, _ := s.Lookup(ctx, "alice", "operations", tablelayout.Narrow); ok || stored {
		t.Fatal("the inventory layout counts for another table")
	}
	if _, _, _, err := s.Lookup(ctx, "", "inventory", tablelayout.Wide); !errors.Is(err, tablelayout.ErrInvalid) {
		t.Fatalf("Lookup empty user = %v", err)
	}
	if _, _, _, err := s.Lookup(ctx, "alice", "nope", tablelayout.Wide); !errors.Is(err, tablelayout.ErrUnknownTable) {
		t.Fatalf("Lookup unknown table = %v", err)
	}
}

func TestStoreRejectsInvalidInput(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	bad := tablelayout.Prefs{Density: "normal", Columns: []tablelayout.ColumnPref{{ID: "host", Visible: false}}}
	if err := s.Put(ctx, "alice", "inventory", tablelayout.Wide, bad); !errors.Is(err, tablelayout.ErrInvalid) {
		t.Fatalf("Put hidden required = %v", err)
	}
	ok := tablelayout.Prefs{Density: "normal", Columns: []tablelayout.ColumnPref{}}
	if err := s.Put(ctx, "", "inventory", tablelayout.Wide, ok); !errors.Is(err, tablelayout.ErrInvalid) {
		t.Fatalf("Put empty user = %v", err)
	}
	if err := s.Put(ctx, "alice", "inventory", "medium", ok); !errors.Is(err, tablelayout.ErrInvalid) {
		t.Fatalf("Put bad width class = %v", err)
	}
	if err := s.Put(ctx, "alice", "nope", tablelayout.Wide, ok); !errors.Is(err, tablelayout.ErrUnknownTable) {
		t.Fatalf("Put unknown table = %v", err)
	}
}
