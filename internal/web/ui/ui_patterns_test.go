// SPDX-License-Identifier: AGPL-3.0-or-later

package ui_test

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui/present"
	"github.com/nebula-operation-station/nebula-operation-station/web/static"
)

// The stylesheet carries every pill tone the template function can emit,
// the type scale (15 px body, 14 px tables), the page header and the three
// button levels (docs/design/ui-patterns.md).
func TestStylesheetCoversUIPatterns(t *testing.T) {
	raw, err := fs.ReadFile(static.FS, "app.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(raw)
	want := []string{
		"--fs-base: 0.9375rem;", "--fs-table: 0.875rem;", "font-size: var(--fs-table);",
		".page-head {", ".page-head__actions {", ".page-head__lede {",
		".button {", ".button--secondary,", ".button--danger {",
		"font-family: var(--font-numeric);",
	}
	for _, tone := range []present.Tone{present.ToneOK, present.ToneWarn, present.ToneCritical, present.ToneUnknown, present.ToneRunning} {
		want = append(want, ".pill--"+string(tone)+" {")
	}
	for _, w := range want {
		if !strings.Contains(css, w) {
			t.Errorf("app.css lacks %q", w)
		}
	}
}
