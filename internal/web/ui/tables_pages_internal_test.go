// SPDX-License-Identifier: AGPL-3.0-or-later

package ui

import (
	"bytes"
	"io"
	"log/slog"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui/tablelayout"
)

// tablePage is one page with a customisable table (nl05b) and the data
// that makes the page render the table with two rows.
type tablePage struct {
	content string
	table   string
	data    func() pageData
}

func tablePages() []tablePage {
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	return []tablePage{
		{"vuln", "vuln-cves", func() pageData {
			return pageData{Vuln: &vulnPageData{CVEs: []vulnCVEGroup{
				{VulnID: "CVE-2026-0001", Subjects: 2, Tier: vulnLabel{Text: "T1"}, Stale: true},
				{VulnID: "CVE-2026-0002", Subjects: 1, Tier: vulnLabel{Text: "T2"}},
			}}}
		}},
		{"vuln", "vuln-subjects", func() pageData {
			d := &vulnPageData{Subjects: []vulnSubjectGroup{
				{Kind: "host", ID: "web", Name: "web", Status: vulnLabel{Text: "stale"}, Shown: 3},
				{Kind: "image", ID: "img", Name: "img", Status: vulnLabel{Text: "assessed"}, Shown: 1},
			}}
			d.Filter.View = "subject"
			return pageData{Vuln: d}
		}},
		{"history", "history-events", func() pageData {
			return pageData{History: &historyData{Fingerprint: "SHA256:k", EventsVerified: true, Events: []historyRow{
				{Seq: 2, At: at, Kind: "run_finished", Text: "a"},
				{Seq: 1, RawTime: "yesterday", Kind: "run_started", Text: "b"},
			}}}
		}},
		{"settings", "settings-keys", func() pageData {
			return pageData{Settings: &settingsData{Theme: "system", Keys: []keyView{
				{Label: "YubiKey", AAGUID: "abcd", ShortID: "k1", RemoveCmd: "nebula webauthn remove k1"},
				{Label: "Touch ID", ShortID: "k2", RemoveCmd: "nebula webauthn remove k2"},
			}}}
		}},
		{"operations", "operations", func() pageData {
			return pageData{Ops: &operationsData{Items: []opsItem{
				{Row: &opsRow{ID: "op1", Short: "op1", Action: "core.facts", State: "finished", Created: at, CanAbort: true}},
				{Row: &opsRow{ID: "op2", Short: "op2", Action: "service.list", State: "running", Created: at}},
			}}}
		}},
		{"leases", "leases", func() pageData {
			return pageData{Leases: &leasesData{Rows: []leaseRow{
				{ID: "l1", Short: "l1", State: "active", ActionCount: 2, HostCount: 3, Expiry: at, ExpirySet: true},
				{ID: "l2", Short: "l2", State: "expired", Scope: "web"},
			}}}
		}},
		{"deploy_runs", "deploy-runs", func() pageData {
			return pageData{DeployRuns: []deployRunRow{
				{ID: "d1", Name: "guest-a", Remote: "r", Node: "n", State: "done", Risk: "MEDIUM", VMID: 101, Created: at},
				{ID: "d2", Name: "guest-b", Remote: "r", Node: "n", State: "failed", Risk: "MEDIUM", VMID: 102, Created: at},
			}}
		}},
		{"discovery_job", "discovery-staging", func() pageData {
			return pageData{Discovery: &discoveryData{Available: true, Job: &discoveryJobView{ID: "j1", Done: true, Hosts: 2}, Rows: []discoveryRowView{
				{Address: "192.0.2.1", Class: "new", ClassKey: "new", Importable: true},
				{Address: "192.0.2.2", Class: "conflict", ClassKey: "conflict", Reason: "MAC differs"},
			}}}
		}},
	}
}

func newTablePagesHandler(t *testing.T) *Handler {
	t.Helper()
	h, err := New(Options{PublicOrigin: "https://nebula.example", Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h
}

func renderTablePage(t *testing.T, h *Handler, p tablePage, tables map[string]tablelayout.Layout, css string) string {
	t.Helper()
	d := p.data()
	d.Content = p.content
	d.Title = "t"
	d.Tables = tables
	d.TablesCSS = css
	set, ok := h.pages[p.content]
	if !ok {
		t.Fatalf("no page %s", p.content)
	}
	var buf bytes.Buffer
	if err := set.ExecuteTemplate(&buf, "layout", d); err != nil {
		t.Fatalf("render %s: %v", p.content, err)
	}
	return buf.String()
}

var (
	tableTagRe = regexp.MustCompile(`(?s)<table [^>]*data-table="([a-z0-9-]+)"[^>]*>.*?</table>`)
	thColRe    = regexp.MustCompile(`<th [^>]*data-col="([a-z0-9-]+)"`)
	tdColRe    = regexp.MustCompile(`<td [^>]*data-col="([a-z0-9-]+)"`)
	metaColRe  = regexp.MustCompile(`<span data-col="([a-z0-9-]+)"[^>]*?( data-hidden)?>`)
)

// tableHTML returns the markup of the table with data-table id.
func tableHTML(t *testing.T, page, id string) string {
	t.Helper()
	for _, m := range tableTagRe.FindAllStringSubmatch(page, -1) {
		if m[1] == id {
			return m[0]
		}
	}
	t.Fatalf("page has no table %s", id)
	return ""
}

func matches(re *regexp.Regexp, s string) []string {
	var out []string
	for _, m := range re.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

// reversedLayout is a layout of tb in reverse register order with the
// last optional column (in register order) hidden, a width on the first
// shown column and compact rows.
func reversedLayout(t *testing.T, tb tablelayout.Table) (tablelayout.Layout, string) {
	t.Helper()
	hidden := ""
	for _, c := range tb.Columns {
		if !c.Required {
			hidden = c.ID
		}
	}
	var parts []string
	for i := len(tb.Columns) - 1; i >= 0; i-- {
		c := tb.Columns[i]
		width := "null"
		if i == len(tb.Columns)-1 {
			width = "150"
		}
		parts = append(parts, `{"id":"`+c.ID+`","visible":`+map[bool]string{true: "false", false: "true"}[c.ID == hidden]+`,"width":`+width+`}`)
	}
	p, err := tablelayout.Parse(tb, []byte(`{"columns":[`+strings.Join(parts, ",")+`],"density":"compact"}`))
	if err != nil {
		t.Fatalf("parse %s layout: %v", tb.ID, err)
	}
	l := tablelayout.Resolve(tb, p)
	l.Class = tablelayout.Narrow
	return l, hidden
}

func TestTablePagesRenderTheUsersLayout(t *testing.T) {
	h := newTablePagesHandler(t)
	for _, p := range tablePages() {
		t.Run(p.table, func(t *testing.T) {
			tb, err := tablelayout.Register(p.table)
			if err != nil {
				t.Fatal(err)
			}
			l, hidden := reversedLayout(t, tb)
			page := renderTablePage(t, h, p, map[string]tablelayout.Layout{p.table: l}, "/ui/tables.css?w=narrow")
			tbl := tableHTML(t, page, p.table)
			var want []string
			for _, c := range l.Cols {
				want = append(want, c.ID)
			}
			if got := matches(thColRe, tbl); !slices.Equal(got, want) {
				t.Fatalf("header order = %v, want %v", got, want)
			}
			body := tbl[strings.Index(tbl, "<tbody"):]
			rows := 0
			for _, tr := range strings.Split(body, "<tr")[1:] {
				got := matches(tdColRe, tr)
				if len(got) == 0 {
					continue
				}
				rows++
				if !slices.Equal(got, want) {
					t.Fatalf("row %d cell order = %v, want %v", rows, got, want)
				}
			}
			if rows != 2 {
				t.Fatalf("%d rows with layout cells, want 2", rows)
			}
			if strings.Contains(tbl, `data-col="`+hidden+`"`) {
				t.Fatalf("hidden column %s is in the table", hidden)
			}
			if !strings.Contains(tbl, `data-density="compact"`) {
				t.Fatal("compact density not rendered")
			}
			if !strings.Contains(page, `<link rel="stylesheet" href="/ui/tables.css?w=narrow">`) {
				t.Fatal("page does not link the width stylesheet")
			}
			if strings.Contains(page, "style=") || strings.Contains(page, "<style") {
				t.Fatal("page has inline style")
			}
			// The column menu's list: every register column in the user's
			// order, the hidden one marked.
			metaRe := regexp.MustCompile(`<template data-table-meta="` + p.table + `" data-w="narrow">(.*?)</template>`)
			m := metaRe.FindStringSubmatch(page)
			if m == nil {
				t.Fatal("no table-meta template")
			}
			var all, hid []string
			for _, mm := range metaColRe.FindAllStringSubmatch(m[1], -1) {
				all = append(all, mm[1])
				if mm[2] != "" {
					hid = append(hid, mm[1])
				}
			}
			var wantAll []string
			for _, c := range l.All {
				wantAll = append(wantAll, c.ID)
			}
			if !slices.Equal(all, wantAll) || !slices.Equal(hid, []string{hidden}) {
				t.Fatalf("meta columns = %v hidden %v, want %v hidden [%s]", all, hid, wantAll, hidden)
			}
			if !strings.Contains(m[1], `data-width="150"`) {
				t.Fatal("meta lacks the stored width")
			}
		})
	}
}

// Without a stored layout every table shows the register's columns in
// register order with their labels, normal density and no stylesheet.
func TestTablePagesDefaultLayoutIsRegisterOrder(t *testing.T) {
	h := newTablePagesHandler(t)
	for _, p := range tablePages() {
		t.Run(p.table, func(t *testing.T) {
			tb, _ := tablelayout.Register(p.table)
			page := renderTablePage(t, h, p, nil, "")
			tbl := tableHTML(t, page, p.table)
			var want []string
			for _, c := range tb.Columns {
				want = append(want, c.ID)
				if !strings.Contains(tbl, ">"+htmlText(c.Label)+"<") {
					t.Errorf("header label %q missing", c.Label)
				}
			}
			if got := matches(thColRe, tbl); !slices.Equal(got, want) {
				t.Fatalf("header order = %v, want %v", got, want)
			}
			if strings.Contains(tbl, "data-density") || strings.Contains(page, "tables.css") {
				t.Fatal("default table sets a density or links the stylesheet")
			}
		})
	}
}

func htmlText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// render adds table.js only to pages with a customisable table.
func TestTableScriptOnlyOnTablePages(t *testing.T) {
	h := newTablePagesHandler(t)
	for _, tc := range []struct {
		content string
		want    bool
	}{{"operations", true}, {"history", true}, {"inventory", true}, {"leases", true}, {"dashboard", false}, {"schedules", false},
		// The lease detail page shares leases.html but renders no table.
		{"lease", false}} {
		d := pageData{Content: tc.content}
		h.pageTableLayouts(httptest.NewRequest("GET", "/", nil), &d)
		if got := slices.Contains(d.Scripts, tableScript); got != tc.want {
			t.Errorf("%s: table.js loaded = %v, want %v", tc.content, got, tc.want)
		}
		if !tc.want && (d.Tables != nil || d.TablesCSS != "") {
			t.Errorf("%s: page without a table got layouts %v / %q", tc.content, d.Tables, d.TablesCSS)
		}
	}
}

// The lease detail page really renders no layout table, so it needs no
// layouts.
func TestLeaseDetailPageHasNoLayoutTable(t *testing.T) {
	h := newTablePagesHandler(t)
	page := renderTablePage(t, h, tablePage{content: "lease", data: func() pageData {
		return pageData{Lease: &leaseDetail{ID: "l1", Short: "l1", State: "active"}}
	}}, nil, "")
	if strings.Contains(page, "data-table=") || strings.Contains(page, "data-table-meta") {
		t.Fatal("the lease detail page renders a layout table")
	}
}
