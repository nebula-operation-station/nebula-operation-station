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
