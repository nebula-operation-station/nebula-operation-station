// SPDX-License-Identifier: AGPL-3.0-or-later

package static_test

import (
	"strings"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/web/static"
)

// The table layout client (nl05b) must stay within the strict CSP
// (script-src 'self', style-src 'self'): no code from strings, no HTML
// from strings, no style attributes. Live widths go through the CSSOM.
func TestTableScriptIsCSPSafe(t *testing.T) {
	js := stripJSComments(mustRead(t, static.FS, "table.js"))
	for _, bad := range []string{
		"eval(", "new Function", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
		".style.", ".style=", ".style =", "cssText", "'style'", `"style"`, "setTimeout('", `setTimeout("`,
	} {
		if strings.Contains(js, bad) {
			t.Errorf("table.js contains %q", bad)
		}
	}
	// It saves with PUT to the nl05a route and sends JSON.
	for _, want := range []string{"'/ui/tables/'", "method: 'PUT'", "method: 'DELETE'", "'Content-Type': 'application/json'", "credentials: 'same-origin'"} {
		if !strings.Contains(js, want) {
			t.Errorf("table.js lacks %q", want)
		}
	}
	// IDs are checked before they reach a CSS selector.
	if !strings.Contains(js, "ID_RE.test(tid)") || !strings.Contains(js, "ID_RE.test(cid)") {
		t.Error("table.js builds CSS selectors from unchecked IDs")
	}
}

// jsFunc returns the source of the top-level-indented function name in js
// (from its declaration to the next "\n  }\n").
func jsFunc(t *testing.T, js, decl string) string {
	t.Helper()
	i := strings.Index(js, decl)
	if i < 0 {
		t.Fatalf("table.js has no %q", decl)
	}
	j := strings.Index(js[i:], "\n  }\n")
	if j < 0 {
		t.Fatalf("table.js: no end of %q", decl)
	}
	return js[i : i+j]
}

// A failed save must not lose the change: it stays pending (and its note
// stays), and a width class change does not reload over it (nl05b review).
func TestTableFailedSaveKeepsTheChange(t *testing.T) {
	js := stripJSComments(mustRead(t, static.FS, "table.js"))
	save := jsFunc(t, js, "async function save(st, keepalive)")
	if n := strings.Count(save, "st.pending = true;"); n != 2 {
		t.Errorf("save restores pending in %d failure branches, want 2 (HTTP error, network error)", n)
	}
	sw := jsFunc(t, js, "async function maybeSwitchClass()")
	i, j := strings.Index(sw, "if (saved.includes(false)) return;"), strings.Index(sw, "reloadGuarded(want)")
	if i < 0 || j < 0 || i > j {
		t.Error("maybeSwitchClass reloads without checking that the saves succeeded")
	}
}

// Full-width rows (the operations group row) follow the shown columns.
func TestTableFullWidthRowsFollowShownColumns(t *testing.T) {
	js := stripJSComments(mustRead(t, static.FS, "table.js"))
	for _, decl := range []string{"function applyVisibility(st)", "function fit(st)"} {
		if !strings.Contains(jsFunc(t, js, decl), "syncSpans(st);") {
			t.Errorf("%s does not update full-width spans", decl)
		}
	}
	if !strings.Contains(jsFunc(t, js, "function syncSpans(st)"), "cell.colSpan = n;") {
		t.Error("syncSpans does not set the span")
	}
}

// Cells the script hides must really disappear, whatever display the
// table rules give them.
func TestTableHiddenCellsAreNotDisplayed(t *testing.T) {
	css := stripCSSComments(mustRead(t, static.FS, "app.css"))
	found := false
	for _, r := range directRules(css) {
		if strings.TrimSpace(r.sel) == "table[data-table] [data-col][hidden]" && strings.Contains(r.body, "display: none") {
			found = true
		}
	}
	if !found {
		t.Fatal("app.css has no display:none rule for hidden layout cells")
	}
}
