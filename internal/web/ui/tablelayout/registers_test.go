// SPDX-License-Identifier: AGPL-3.0-or-later

package tablelayout_test

import (
	"regexp"
	"slices"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui/tablelayout"
)

// nl05b registers every table of docs/ui/tables.md.
var wantTables = []string{
	"deploy-runs", "discovery-staging", "history-events", "inventory", "leases",
	"operations", "settings-keys", "vuln-cves", "vuln-subjects",
}

func TestTablesListsEveryRegister(t *testing.T) {
	if got := tablelayout.Tables(); !slices.Equal(got, wantTables) {
		t.Fatalf("Tables() = %v, want %v", got, wantTables)
	}
}

// The client builds CSS selectors and menu entries from register values,
// so IDs are restricted to a safe alphabet, labels must exist and
// priorities and minimum widths must be in range.
func TestRegistersAreWellFormed(t *testing.T) {
	idRe := regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	for _, id := range tablelayout.Tables() {
		tb, err := tablelayout.Register(id)
		if err != nil {
			t.Fatalf("Register(%s): %v", id, err)
		}
		if tb.ID != id || !idRe.MatchString(id) {
			t.Errorf("table ID %q is not well-formed", id)
		}
		seen := map[string]bool{}
		required := 0
		for _, c := range tb.Columns {
			if !idRe.MatchString(c.ID) {
				t.Errorf("%s: column ID %q is not well-formed", id, c.ID)
			}
			if seen[c.ID] {
				t.Errorf("%s: column %s listed twice", id, c.ID)
			}
			seen[c.ID] = true
			if c.Label == "" {
				t.Errorf("%s: column %s has no label", id, c.ID)
			}
			if c.Priority < 1 || c.Priority > 9 {
				t.Errorf("%s: column %s priority %d not in 1..9", id, c.ID, c.Priority)
			}
			if c.Min < tablelayout.MinWidth || c.Min > tablelayout.MaxWidth {
				t.Errorf("%s: column %s min %d out of range", id, c.ID, c.Min)
			}
			if c.Required {
				required++
				if c.Priority != 1 {
					t.Errorf("%s: required column %s must have priority 1", id, c.ID)
				}
			}
		}
		if required == 0 {
			t.Errorf("%s: no required column; a row must stay identifiable", id)
		}
	}
}

func TestLayoutAllKeepsHiddenColumnsInUserOrder(t *testing.T) {
	tb := inventory(t)
	p, err := tablelayout.Parse(tb, []byte(`{"columns":[{"id":"key","visible":false},{"id":"host","visible":true,"width":200},{"id":"os","visible":false}],"density":"normal"}`))
	if err != nil {
		t.Fatal(err)
	}
	l := tablelayout.Resolve(tb, p)
	var all, hidden []string
	for _, c := range l.All {
		all = append(all, c.ID)
		if c.Hidden {
			hidden = append(hidden, c.ID)
		}
	}
	if want := []string{"key", "host", "os", "status", "updates", "containers", "lastseen"}; !slices.Equal(all, want) {
		t.Fatalf("All = %v, want %v", all, want)
	}
	if want := []string{"key", "os"}; !slices.Equal(hidden, want) {
		t.Fatalf("hidden = %v, want %v", hidden, want)
	}
	if l.All[1].Width != 200 || l.All[1].Label != "Host" {
		t.Fatalf("host entry = %+v", l.All[1])
	}
	for _, c := range l.Cols {
		if c.Hidden {
			t.Fatalf("visible column list contains hidden %s", c.ID)
		}
	}
	d := tablelayout.Default(tb)
	if len(d.All) != len(tb.Columns) || len(d.Cols) != len(tb.Columns) {
		t.Fatalf("default layout: %d all, %d cols", len(d.All), len(d.Cols))
	}
}
