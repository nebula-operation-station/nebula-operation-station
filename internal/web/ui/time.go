// SPDX-License-Identifier: AGPL-3.0-or-later

package ui

import (
	"html/template"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui/present"
)

// pageFuncs are the template functions every page shares (package present):
// timeTag, agoTag, pill and shortID, plus tableLayout (tables.go). now is
// the page clock; nil uses time.Now.
func pageFuncs(now func() time.Time) template.FuncMap {
	f := present.Funcs(now)
	f["tableLayout"] = layoutFor
	return f
}

// timeTag renders a timestamp for Go code that builds a view field: the
// short time ("30.11. 23:48") with the full UTC time in the title, inside a
// <time datetime> element that time.js turns into the browser's local time.
// A zero time renders nothing.
//
// The element is built only from the time value — never from host data — so it
// is safe to emit as HTML.
func timeTag(t time.Time) template.HTML {
	return pageFuncs(nil)["timeTag"].(func(time.Time) template.HTML)(t)
}
