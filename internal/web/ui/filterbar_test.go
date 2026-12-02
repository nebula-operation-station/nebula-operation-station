// SPDX-License-Identifier: AGPL-3.0-or-later

package ui_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"html"
	"io/fs"
	"log/slog"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/auditlog"
	"github.com/nebula-operation-station/nebula-operation-station/internal/events"
	"github.com/nebula-operation-station/nebula-operation-station/internal/inventory"
	"github.com/nebula-operation-station/nebula-operation-station/internal/serverdb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vulnstore"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
	"github.com/nebula-operation-station/nebula-operation-station/web/static"
)

var (
	kindChipRe = regexp.MustCompile(`<a class="chip[^"]*" href="([^"]*)"[^>]*>([^<]*)</a>`)
	styleAttr  = regexp.MustCompile(`(?i)<[^>]+\sstyle=`)
)

// historyFilterHandler serves /history with executor events of the kinds
// unlocked, login_failed and one malformed kind, and one audit line of kind
// host_created.
func historyFilterHandler(t *testing.T) *ui.Handler {
	t.Helper()
	st := &memEvents{}
	ch := events.NewChain(st, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32)))
	_, _ = ch.Append("unlocked", map[string]string{"by": "axel"})
	_, _ = ch.Append("login_failed", map[string]string{"user": "eve"})
	_, _ = ch.Append("Bad Kind<b>", map[string]string{})
	ev := &fakeEvents{pub: ch.PublicKey(), recs: st.recs}

	db, err := serverdb.Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	audit := auditlog.New(db, true)
	slog.New(auditlog.NewHandler(slog.DiscardHandler, audit)).Info("audit", "kind", "host_created", "host", "web", "user", "axel")
	return newTestHandler(t, ui.Options{PublicOrigin: "https://nebula.example.org", Events: ev, Audit: audit})
}

// pageSection returns the part of page from the first match of start up to
// the next end after it.
func pageSection(t *testing.T, page, start, end string) string {
	t.Helper()
	i := strings.Index(page, start)
	if i < 0 {
		t.Fatalf("no %q in page", start)
	}
	rest := page[i:]
	j := strings.Index(rest, end)
	if j < 0 {
		t.Fatalf("no %q after %q", end, start)
	}
	return rest[:j+len(end)]
}

// TestHistoryKindChipsSendTheKindParameter: the event kinds that occur on
// the page are offered as chips; each chip is a GET /history with exactly
// one kind parameter, the same request the free-text field sent before.
func TestHistoryKindChipsSendTheKindParameter(t *testing.T) {
	h := historyFilterHandler(t).Handler()
	page := getBody(t, h, "/history")
	bar := pageSection(t, page, `<div class="filterbar"`, `</form>`)

	got := map[string]string{}
	for _, m := range kindChipRe.FindAllStringSubmatch(bar, -1) {
		u, err := url.Parse(html.UnescapeString(m[1]))
		if err != nil {
			t.Fatalf("chip href %q: %v", m[1], err)
		}
		if u.Path != "/history" {
			t.Errorf("chip %q goes to %q, want /history", m[2], u.Path)
		}
		q := u.Query()
		for k := range q {
			if k != "kind" {
				t.Errorf("chip %q sends parameter %q", m[2], k)
			}
		}
		if len(q["kind"]) > 1 {
			t.Errorf("chip %q sends %d kinds, want one", m[2], len(q["kind"]))
		}
		got[m[2]] = q.Get("kind")
	}
	want := map[string]string{"All": "", "host_created": "host_created", "login_failed": "login_failed", "unlocked": "unlocked"}
	for label, kind := range want {
		if k, ok := got[label]; !ok || k != kind {
			t.Errorf("chip %q: kind %q (present %v), want %q", label, k, ok, kind)
		}
	}
	if len(got) != len(want) {
		t.Errorf("chips %v, want exactly %v (a malformed kind is no chip)", got, want)
	}
	if strings.Contains(page, "Bad Kind<b>") {
		t.Error("malformed event kind rendered as markup")
	}

	// The free-text field stays for kinds not on the page: same form, same
	// parameter name and input rules as before.
	for _, w := range []string{`action="/history" method="get"`, `name="kind"`, `maxlength="64"`, `pattern="[a-z0-9_]{1,64}"`} {
		if !strings.Contains(bar, w) {
			t.Errorf("free-text kind form lacks %q", w)
		}
	}
	if !strings.Contains(page, `class="chip chip--active" href="/history" aria-current="true"`) {
		t.Error("All chip not active without a kind")
	}
}

// TestHistoryKindFilterSemanticsUnchanged: one kind selected filters both
// tables to that kind and marks only its chip; the other kinds stay
// selectable and an unknown kind typed as free text still applies.
func TestHistoryKindFilterSemanticsUnchanged(t *testing.T) {
	h := historyFilterHandler(t).Handler()
	cases := []struct {
		kind   string
		rows   []string
		absent []string
	}{
		// Executor event cells carry data-col (table layouts, nl05b); the
		// absent lists keep the plain form for the audit table as well.
		{"login_failed", []string{`<td data-col="event">login_failed</td>`}, []string{"<td>unlocked</td>", "<td>host_created</td>", `<td data-col="event">unlocked</td>`, `<td data-col="event">host_created</td>`}},
		{"unlocked", []string{`<td data-col="event">unlocked</td>`}, []string{"<td>login_failed</td>", "<td>host_created</td>", `<td data-col="event">login_failed</td>`, `<td data-col="event">host_created</td>`}},
		{"host_created", []string{"<td>host_created</td>"}, []string{"<td>unlocked</td>", "<td>login_failed</td>", `<td data-col="event">unlocked</td>`, `<td data-col="event">login_failed</td>`}},
	}
	for _, c := range cases {
		page := getBody(t, h, "/history?kind="+c.kind)
		for _, w := range c.rows {
			if !strings.Contains(page, w) {
				t.Errorf("kind=%s: missing %s", c.kind, w)
			}
		}
		for _, w := range c.absent {
			if strings.Contains(page, w) {
				t.Errorf("kind=%s: %s shown", c.kind, w)
			}
		}
		bar := pageSection(t, page, `<div class="filterbar"`, `</form>`)
		active := regexp.MustCompile(`class="chip chip--active" href="([^"]*)"`).FindAllStringSubmatch(bar, -1)
		if len(active) != 1 || html.UnescapeString(active[0][1]) != "/history?kind="+c.kind {
			t.Errorf("kind=%s: active chips %v", c.kind, active)
		}
		// Other kinds stay selectable while one is filtered.
		for _, other := range []string{"unlocked", "login_failed", "host_created"} {
			if !strings.Contains(bar, `href="/history?kind=`+other+`"`) {
				t.Errorf("kind=%s: no chip for %s", c.kind, other)
			}
		}
	}
	// An unknown kind typed into the free-text field is kept there and
	// still filters (to nothing here).
	page := getBody(t, h, "/history?kind=restore_done")
	if !strings.Contains(page, `value="restore_done"`) || !strings.Contains(page, "No events of this kind") {
		t.Error("free-text kind not kept or not applied")
	}
	if !strings.Contains(page, `class="chip chip--active" href="/history?kind=restore_done"`) {
		t.Error("the selected unknown kind has no active chip")
	}
	// A kind that fails the rule is ignored as before.
	if page := getBody(t, h, "/history?kind=Bad%20Kind"); !strings.Contains(page, `<td data-col="event">unlocked</td>`) || !strings.Contains(page, `<td data-col="event">login_failed</td>`) {
		t.Error("an invalid kind filtered the page")
	}
}

var (
	vulnSelectRe = regexp.MustCompile(`(?s)<select name="([a-z]+)">(.*?)</select>`)
	vulnOptionRe = regexp.MustCompile(`<option value="([a-z_]*)"( selected)?>`)
)

// TestVulnFilterBarKeepsParameters: the restyled filter sends the same
// parameter names and values as before and reflects the current filter.
func TestVulnFilterBarKeepsParameters(t *testing.T) {
	f := &fakeVuln{page: ui.VulnPage{
		Rows:         []ui.VulnRow{vulnRow(9, hostSubject("web"), "CVE-2024-0009", vulnstore.StateOpen, vulnstore.TierHigh, "kev")},
		Subjects:     []ui.VulnSubjectStatus{freshSubject(hostSubject("web"))},
		Feeds:        []ui.VulnFeedStatus{okFeed("kev")},
		LastComplete: vulnNow,
	}}
	h := vulnHandler(t, f)
	_, page := vulnGet(t, h, "/vulnerabilities?view=subject&tier=high&state=fixed&kind=image&kev=yes&stale=stale")
	form := pageSection(t, page, `<form class="filterbar vuln-filters" method="get">`, `</form>`)

	wantOptions := map[string][]string{
		"tier":  {"", "critical", "high", "medium", "low", "unknown"},
		"state": {"open", "accepted_risk", "false_positive", "fixed", "unconfirmed", "all"},
		"kind":  {"", "host", "image", "device"},
	}
	wantSelected := map[string]string{"tier": "high", "state": "fixed", "kind": "image"}
	seen := map[string]bool{}
	for _, m := range vulnSelectRe.FindAllStringSubmatch(form, -1) {
		name := m[1]
		seen[name] = true
		var values []string
		selected := ""
		for _, o := range vulnOptionRe.FindAllStringSubmatch(m[2], -1) {
			values = append(values, o[1])
			if o[2] != "" {
				selected = o[1]
			}
		}
		if !slices.Equal(values, wantOptions[name]) {
			t.Errorf("select %s: options %q, want %q", name, values, wantOptions[name])
		}
		if selected != wantSelected[name] {
			t.Errorf("select %s: selected %q, want %q", name, selected, wantSelected[name])
		}
	}
	if len(seen) != len(wantOptions) {
		t.Errorf("selects %v, want %v", seen, wantOptions)
	}
	for _, w := range []string{
		`<input type="hidden" name="view" value="subject">`,
		`<input type="checkbox" name="kev" value="yes" checked>`,
		`<input type="checkbox" name="stale" value="stale" checked>`,
		`<button type="submit"`,
	} {
		if !strings.Contains(form, w) {
			t.Errorf("filter form lacks %q", w)
		}
	}
	if regexp.MustCompile(`<form[^>]*\saction=`).MatchString(form) {
		t.Error("filter form gained an action: it must submit to the current page")
	}

	// Unfiltered: the defaults are unchanged and nothing is checked.
	_, page = vulnGet(t, h, "/vulnerabilities")
	form = pageSection(t, page, `<form class="filterbar vuln-filters" method="get">`, `</form>`)
	if strings.Contains(form, " checked") || strings.Contains(form, `name="view"`) {
		t.Error("default filter checks a box or sets the view")
	}
	if !strings.Contains(form, `<option value="open" selected>`) {
		t.Error("default state is not open")
	}
}

var (
	checkboxRe     = regexp.MustCompile(`<input type="checkbox"[^>]*>`)
	toggleChipRe   = regexp.MustCompile(`<label class="chip chip--toggle"><input type="checkbox" name="[a-z]+" value="[a-z]+"( checked)?> [^<]+</label>`)
	selectFieldRe  = regexp.MustCompile(`(?s)<label class="filterbar__field"><span class="filterbar__label">[^<]+</span>\s*<select name="[a-z]+">`)
	selectAnywhere = regexp.MustCompile(`<select `)
)

// TestFilterCheckboxLabelStructure: every checkbox in a filter bar sits
// inside its own label (a toggle chip with the text after the box) and
// every select has a visible label above it, so a click on the text
// toggles the box and screen readers announce a name.
func TestFilterCheckboxLabelStructure(t *testing.T) {
	f := &fakeVuln{page: ui.VulnPage{LastComplete: vulnNow}}
	_, page := vulnGet(t, vulnHandler(t, f), "/vulnerabilities?kev=yes")
	form := pageSection(t, page, `<form class="filterbar vuln-filters" method="get">`, `</form>`)
	boxes := checkboxRe.FindAllString(form, -1)
	chips := toggleChipRe.FindAllString(form, -1)
	if len(boxes) != 2 || len(chips) != len(boxes) {
		t.Errorf("%d checkboxes, %d in toggle-chip labels: %s", len(boxes), len(chips), form)
	}
	if n, m := len(selectAnywhere.FindAllString(form, -1)), len(selectFieldRe.FindAllString(form, -1)); n != 3 || m != n {
		t.Errorf("%d selects, %d with a label above: %s", n, m, form)
	}
}

// TestFilterPagesHaveNoInlineStyles: the CSP forbids inline styles, so the
// filter bars and hint boxes use classes only.
func TestFilterPagesHaveNoInlineStyles(t *testing.T) {
	hh := historyFilterHandler(t).Handler()
	pages := map[string]string{"/history": getBody(t, hh, "/history")}
	_, pages["/vulnerabilities"] = vulnGet(t, vulnHandler(t, &fakeVuln{page: ui.VulnPage{LastComplete: vulnNow}}), "/vulnerabilities")
	for path, page := range pages {
		if m := styleAttr.FindString(page); m != "" {
			t.Errorf("%s: inline style %q", path, m)
		}
	}
	// History: the long explanation is folded into a "How this works" box;
	// at most one short sentence stays under the page head.
	page := pages["/history"]
	if !strings.Contains(page, `<details class="howto">`) || !strings.Contains(page, "<summary>How this works</summary>") {
		t.Error("history has no How this works box")
	}
	lede := pageSection(t, page, `<p class="page-head__lede hint">`, `</p>`)
	if strings.Count(lede, ". ") > 0 || len(lede) > 140 {
		t.Errorf("lede is more than one short sentence: %s", lede)
	}
}

// TestStylesheetStylesFormControls: checkboxes, radios, selects and file
// inputs share one size, accent colour and focus ring everywhere, and the
// filter bar and How this works box are styled.
func TestStylesheetStylesFormControls(t *testing.T) {
	raw, err := fs.ReadFile(static.FS, "app.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(raw)
	for _, w := range []string{
		`input[type="checkbox"],`, `input[type="radio"]`, "accent-color: var(--brand);",
		`input[type="checkbox"]:focus-visible`, `select:focus-visible`, `input[type="file"]:focus-visible`,
		`::file-selector-button`,
		".filterbar {", ".filterbar__field {", ".filterbar__label {", ".chip--toggle {", ".chip--toggle:has(input:checked)",
		".howto {", ".howto > summary {",
	} {
		if !strings.Contains(css, w) {
			t.Errorf("app.css lacks %q", w)
		}
	}
}

// TestInventoryFilterBarKeepsChipLinks: the inventory filters use the
// shared filter bar; the chips keep their links.
func TestInventoryFilterBarKeepsChipLinks(t *testing.T) {
	h := newTestHandler(t, ui.Options{
		PublicOrigin: "https://nebula.example.org",
		Inventory:    newFakeInventory(),
		Operations:   &fakeOps{},
		Hosts: func(context.Context) ([]inventory.Host, error) {
			return []inventory.Host{{ID: "web-01"}}, nil
		},
	}).Handler()
	page := getBody(t, h, "/inventory?state=warning&stale=1")
	pageSection(t, page, `<div class="filterbar"`, `id="inventory-filter"`)
	for _, w := range []string{
		`href="/inventory?stale=1">All</a>`,
		`class="chip chip--active" href="/inventory?state=warning&amp;stale=1">Warning</a>`,
		`href="/inventory?state=critical&amp;stale=1">Critical</a>`,
		`href="/inventory?state=warning">Any age</a>`,
		`class="chip chip--active" href="/inventory?stale=1&amp;state=warning">Stale (no read in 24 h)</a>`,
	} {
		if !strings.Contains(page, w) {
			t.Errorf("inventory filter lacks %s", w)
		}
	}
	if m := styleAttr.FindString(page); m != "" {
		t.Errorf("inline style %q", m)
	}
}
