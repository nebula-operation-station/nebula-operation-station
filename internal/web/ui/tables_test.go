// SPDX-License-Identifier: AGPL-3.0-or-later

package ui_test

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/inventory"
	"github.com/nebula-operation-station/nebula-operation-station/internal/serverdb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/auth"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/middleware"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui/tablelayout"
)

// tablesEnv serves the UI behind the real middleware and session check,
// once with the table layout store (srv) and once without it (plain), on
// the same server database and sessions.
type tablesEnv struct {
	t        *testing.T
	db       *sql.DB
	srv      *httptest.Server
	plain    *httptest.Server
	store    *tablelayout.Store
	sessions *auth.Store
	alice    *http.Cookie
	bob      *http.Cookie
}

func newTablesEnv(t *testing.T) *tablesEnv {
	t.Helper()
	db, err := serverdb.Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatalf("open server DB: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	clk := func() time.Time { return time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC) }
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := &tablesEnv{t: t, db: db, store: tablelayout.NewStore(db, clk), sessions: auth.NewStore(db, time.Now)}
	hosts := func(context.Context) ([]inventory.Host, error) {
		return []inventory.Host{
			{ID: "alpha", DisplayName: "alpha", Environment: inventory.EnvProd, Criticality: inventory.CriticalityMedium},
			{ID: "beta", DisplayName: "beta", Environment: inventory.EnvProd, Criticality: inventory.CriticalityMedium},
		}, nil
	}
	serve := func(store ui.TableLayoutStore) *httptest.Server {
		u, err := ui.New(ui.Options{PublicOrigin: pveOrigin, Log: logger, Now: clk, Hosts: hosts, TableLayouts: store})
		if err != nil {
			t.Fatalf("ui.New: %v", err)
		}
		a, err := auth.New(auth.Options{Executor: pveFakeExec{}, Sessions: e.sessions, Log: logger})
		if err != nil {
			t.Fatalf("auth.New: %v", err)
		}
		srv := httptest.NewServer(middleware.Handler(middleware.Options{PublicOrigin: pveOrigin}, a.Wrap(u.Handler())))
		t.Cleanup(srv.Close)
		return srv
	}
	e.srv = serve(e.store)
	e.plain = serve(nil)
	e.alice = e.session("cred-alice", "alice")
	e.bob = e.session("cred-bob", "bob")
	return e
}

func (e *tablesEnv) session(cred, user string) *http.Cookie {
	e.t.Helper()
	token, _, err := e.sessions.Create(context.Background(), cred, user)
	if err != nil {
		e.t.Fatalf("create session: %v", err)
	}
	return &http.Cookie{Name: auth.CookieName, Value: token}
}

type tableReq struct {
	srv         *httptest.Server
	method      string
	path        string
	body        string
	cookie      *http.Cookie
	origin      string // "" sends pveOrigin; "-" sends none
	contentType string // "" sends application/json; "-" sends none
	extra       []*http.Cookie
}

func (e *tablesEnv) do(q tableReq) (*http.Response, string) {
	e.t.Helper()
	srv := q.srv
	if srv == nil {
		srv = e.srv
	}
	req, err := http.NewRequest(q.method, srv.URL+q.path, strings.NewReader(q.body))
	if err != nil {
		e.t.Fatal(err)
	}
	switch q.origin {
	case "":
		req.Header.Set("Origin", pveOrigin)
	case "-":
	default:
		req.Header.Set("Origin", q.origin)
	}
	switch q.contentType {
	case "":
		req.Header.Set("Content-Type", "application/json")
	case "-":
	default:
		req.Header.Set("Content-Type", q.contentType)
	}
	if q.cookie != nil {
		req.AddCookie(q.cookie)
	}
	for _, c := range q.extra {
		req.AddCookie(c)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", q.method, q.path, err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return res, string(b)
}

func (e *tablesEnv) put(cookie *http.Cookie, w, body string) (*http.Response, string) {
	e.t.Helper()
	return e.do(tableReq{method: http.MethodPut, path: "/ui/tables/inventory?w=" + w, body: body, cookie: cookie})
}

func (e *tablesEnv) page(srv *httptest.Server, cookie *http.Cookie, extra ...*http.Cookie) string {
	e.t.Helper()
	res, body := e.do(tableReq{srv: srv, method: http.MethodGet, path: "/inventory", cookie: cookie, contentType: "-", extra: extra})
	if res.StatusCode != http.StatusOK {
		e.t.Fatalf("GET /inventory: %d", res.StatusCode)
	}
	return body
}

var (
	headerColRe = regexp.MustCompile(`<th [^>]*data-col="([a-z]+)"`)
	cellColRe   = regexp.MustCompile(`<td [^>]*data-col="([a-z]+)"`)
)

func cols(re *regexp.Regexp, s string) string {
	var out []string
	for _, m := range re.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return strings.Join(out, ",")
}

const defaultInventoryCols = "host,os,status,updates,containers,key,lastseen"

func TestTablePutRejectsInvalidLayouts(t *testing.T) {
	e := newTablesEnv(t)
	for _, tc := range []struct {
		name string
		body string
	}{
		{"unknown field", `{"columns":[],"density":"normal","x":1}`},
		{"unknown column", `{"columns":[{"id":"nope","visible":true}],"density":"normal"}`},
		{"duplicate column", `{"columns":[{"id":"os","visible":true},{"id":"os","visible":true}],"density":"normal"}`},
		{"required hidden", `{"columns":[{"id":"host","visible":false}],"density":"normal"}`},
		{"width too small", `{"columns":[{"id":"os","visible":true,"width":10}],"density":"normal"}`},
		{"width too large", `{"columns":[{"id":"os","visible":true,"width":5000}],"density":"normal"}`},
		{"bad density", `{"columns":[],"density":"tiny"}`},
		{"duplicate key", `{"columns":[],"density":"normal","density":"compact"}`},
		{"not json", `columns=`},
		{"trailing data", `{"columns":[],"density":"normal"} {}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, body := e.put(e.alice, "wide", tc.body)
			if res.StatusCode != http.StatusBadRequest {
				t.Fatalf("status %d (%s), want 400", res.StatusCode, body)
			}
			if strings.Contains(body, "nope") {
				t.Fatalf("error echoes input: %s", body)
			}
		})
	}
	if _, ok, _ := e.store.Get(context.Background(), "alice", "inventory", tablelayout.Wide); ok {
		t.Fatal("a rejected layout was stored")
	}
}

func TestTableRequestParametersAreStrict(t *testing.T) {
	e := newTablesEnv(t)
	ok := `{"columns":[],"density":"normal"}`
	for _, tc := range []struct {
		name string
		q    tableReq
		want int
	}{
		{"missing w", tableReq{method: http.MethodPut, path: "/ui/tables/inventory", body: ok}, http.StatusBadRequest},
		{"bad w", tableReq{method: http.MethodPut, path: "/ui/tables/inventory?w=medium", body: ok}, http.StatusBadRequest},
		{"w twice", tableReq{method: http.MethodPut, path: "/ui/tables/inventory?w=wide&w=narrow", body: ok}, http.StatusBadRequest},
		{"extra parameter", tableReq{method: http.MethodPut, path: "/ui/tables/inventory?w=wide&user=bob", body: ok}, http.StatusBadRequest},
		{"unknown table", tableReq{method: http.MethodPut, path: "/ui/tables/secrets?w=wide", body: ok}, http.StatusNotFound},
		{"form body", tableReq{method: http.MethodPut, path: "/ui/tables/inventory?w=wide", body: ok, contentType: "application/x-www-form-urlencoded"}, http.StatusUnsupportedMediaType},
		{"too large", tableReq{method: http.MethodPut, path: "/ui/tables/inventory?w=wide", body: ok + strings.Repeat(" ", tablelayout.MaxPrefsBytes)}, http.StatusRequestEntityTooLarge},
		{"post not served", tableReq{method: http.MethodPost, path: "/ui/tables/inventory?w=wide", body: ok}, http.StatusNotFound},
		{"delete with body", tableReq{method: http.MethodDelete, path: "/ui/tables/inventory?w=wide", body: ok}, http.StatusBadRequest},
		{"css bad w", tableReq{method: http.MethodGet, path: "/ui/tables.css?w=x", contentType: "-"}, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.q.cookie = e.alice
			res, body := e.do(tc.q)
			if res.StatusCode != tc.want {
				t.Fatalf("status %d (%s), want %d", res.StatusCode, body, tc.want)
			}
		})
	}
}

func TestTableWritesNeedOrigin(t *testing.T) {
	e := newTablesEnv(t)
	ok := `{"columns":[{"id":"os","visible":false}],"density":"compact"}`
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		for _, origin := range []string{"-", "https://evil.example"} {
			body := ok
			if method == http.MethodDelete {
				body = ""
			}
			res, _ := e.do(tableReq{method: method, path: "/ui/tables/inventory?w=wide", body: body, cookie: e.alice, origin: origin})
			if res.StatusCode != http.StatusForbidden {
				t.Fatalf("%s origin %q: status %d, want 403", method, origin, res.StatusCode)
			}
		}
	}
	if _, ok, _ := e.store.Get(context.Background(), "alice", "inventory", tablelayout.Wide); ok {
		t.Fatal("a cross-origin PUT was stored")
	}
}

func TestTableRoutesNeedSession(t *testing.T) {
	e := newTablesEnv(t)
	ok := `{"columns":[],"density":"normal"}`
	for _, q := range []tableReq{
		{method: http.MethodPut, path: "/ui/tables/inventory?w=wide", body: ok},
		{method: http.MethodDelete, path: "/ui/tables/inventory?w=wide"},
		{method: http.MethodPut, path: "/ui/tables/inventory?w=wide", body: ok, extra: []*http.Cookie{{Name: auth.CookieName, Value: "forged"}}},
	} {
		res, _ := e.do(q)
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s %s: status %d, want 401", q.method, q.path, res.StatusCode)
		}
	}
	// The stylesheet is a GET: without a session it goes to the login page.
	res, _ := e.do(tableReq{method: http.MethodGet, path: "/ui/tables.css?w=wide", contentType: "-"})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Fatalf("GET tables.css without session: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestTableLayoutIsStoredPerWidthClassAndUser(t *testing.T) {
	e := newTablesEnv(t)
	ctx := context.Background()
	res, body := e.put(e.alice, "wide", `{"columns":[{"id":"lastseen","visible":true,"width":220},{"id":"host","visible":true,"width":300}],"density":"normal"}`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("PUT wide: %d %s", res.StatusCode, body)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("PUT Cache-Control = %q", res.Header.Get("Cache-Control"))
	}
	if res, body := e.put(e.alice, "narrow", `{"columns":[{"id":"os","visible":false}],"density":"compact"}`); res.StatusCode != http.StatusOK {
		t.Fatalf("PUT narrow: %d %s", res.StatusCode, body)
	}
	wide, ok, err := e.store.Get(ctx, "alice", "inventory", tablelayout.Wide)
	if err != nil || !ok || wide.Columns[0].ID != "lastseen" || wide.Density != "normal" {
		t.Fatalf("stored wide = %+v %v %v", wide, ok, err)
	}
	narrow, ok, err := e.store.Get(ctx, "alice", "inventory", tablelayout.Narrow)
	if err != nil || !ok || narrow.Columns[0].ID != "os" || narrow.Density != "compact" {
		t.Fatalf("stored narrow = %+v %v %v", narrow, ok, err)
	}
	if _, ok, _ := e.store.Get(ctx, "bob", "inventory", tablelayout.Wide); ok {
		t.Fatal("alice's PUT wrote bob's layout")
	}

	res, css := e.do(tableReq{method: http.MethodGet, path: "/ui/tables.css?w=wide", cookie: e.alice, contentType: "-"})
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "private, no-cache" || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/css") {
		t.Fatalf("tables.css: %d %v", res.StatusCode, res.Header)
	}
	for _, rule := range []string{`[data-table="inventory"] [data-col="lastseen"]{width:220px}`, `[data-table="inventory"] [data-col="host"]{width:300px}`} {
		if !strings.Contains(css, rule) {
			t.Fatalf("tables.css misses %s:\n%s", rule, css)
		}
	}
	if _, css := e.do(tableReq{method: http.MethodGet, path: "/ui/tables.css?w=narrow", cookie: e.alice, contentType: "-"}); strings.Contains(css, "{width") {
		t.Fatalf("narrow stylesheet has widths: %s", css)
	}
	if _, css := e.do(tableReq{method: http.MethodGet, path: "/ui/tables.css?w=wide", cookie: e.bob, contentType: "-"}); strings.Contains(css, "{width") {
		t.Fatalf("bob gets alice's widths: %s", css)
	}

	res, _ = e.do(tableReq{method: http.MethodDelete, path: "/ui/tables/inventory?w=wide", cookie: e.alice, contentType: "-"})
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE: %d", res.StatusCode)
	}
	if _, ok, _ := e.store.Get(ctx, "alice", "inventory", tablelayout.Wide); ok {
		t.Fatal("DELETE left the wide layout")
	}
	if _, ok, _ := e.store.Get(ctx, "alice", "inventory", tablelayout.Narrow); !ok {
		t.Fatal("DELETE of wide removed narrow")
	}
}

func TestInventoryRendersStoredOrder(t *testing.T) {
	e := newTablesEnv(t)
	if res, body := e.put(e.alice, "wide", `{"columns":[{"id":"lastseen","visible":true,"width":220},{"id":"status","visible":true},{"id":"os","visible":false},{"id":"host","visible":true}],"density":"compact"}`); res.StatusCode != http.StatusOK {
		t.Fatalf("PUT: %d %s", res.StatusCode, body)
	}
	page := e.page(e.srv, e.alice)
	want := "lastseen,status,host,updates,containers,key"
	if got := cols(headerColRe, page); got != want {
		t.Fatalf("header order = %s, want %s", got, want)
	}
	if got := cols(cellColRe, page); got != want+","+want {
		t.Fatalf("cell order = %s, want two rows of %s", got, want)
	}
	if !strings.Contains(page, `<table class="inventory" data-table="inventory" data-density="compact">`) {
		t.Fatal("compact density not rendered")
	}
	if !strings.Contains(page, `<link rel="stylesheet" href="/ui/tables.css?w=wide">`) {
		t.Fatal("page does not link the width stylesheet")
	}
	if strings.Contains(page, "style=") {
		t.Fatal("widths must not be rendered as style attributes")
	}
	if !strings.Contains(page, `<th aria-sort="none" data-col="host" data-required data-priority="1" data-min="160">`) {
		t.Fatal("header markup contract not met")
	}

	// The narrow class has no layout: a narrow page is the default one.
	narrow := e.page(e.srv, e.alice, &http.Cookie{Name: "nebula_table_w", Value: "narrow"})
	if got := cols(headerColRe, narrow); got != defaultInventoryCols {
		t.Fatalf("narrow header order = %s", got)
	}
	// bob has no layout at all.
	if got := cols(headerColRe, e.page(e.srv, e.bob)); got != defaultInventoryCols {
		t.Fatalf("bob's header order = %s", got)
	}
}

func TestInventoryWithoutLayoutIsUnchanged(t *testing.T) {
	e := newTablesEnv(t)
	withStore := e.page(e.srv, e.alice)
	without := e.page(e.plain, e.alice)
	if withStore != without {
		t.Fatal("a user without a layout sees a different page than without the layout store")
	}
	if got := cols(headerColRe, withStore); got != defaultInventoryCols {
		t.Fatalf("default header order = %s, want %s", got, defaultInventoryCols)
	}
	if strings.Contains(withStore, "tables.css") || strings.Contains(withStore, "data-density") {
		t.Fatal("default page links the width stylesheet or sets a density")
	}
	// After DELETE the page is the default one again.
	if res, _ := e.put(e.alice, "wide", `{"columns":[{"id":"key","visible":true,"width":90}],"density":"compact"}`); res.StatusCode != http.StatusOK {
		t.Fatal("PUT failed")
	}
	if e.page(e.srv, e.alice) == without {
		t.Fatal("stored layout had no effect")
	}
	if res, _ := e.do(tableReq{method: http.MethodDelete, path: "/ui/tables/inventory?w=wide", cookie: e.alice, contentType: "-"}); res.StatusCode != http.StatusNoContent {
		t.Fatal("DELETE failed")
	}
	if e.page(e.srv, e.alice) != without {
		t.Fatal("page after DELETE differs from the default page")
	}
}

func TestInventoryIgnoresStoredLayoutThatNoLongerFits(t *testing.T) {
	e := newTablesEnv(t)
	without := e.page(e.plain, e.alice)
	// A row written behind the server's back (or by an older register).
	if _, err := e.db.Exec(`INSERT INTO ui_table_prefs (user_name, table_id, width_class, prefs, updated_at) VALUES (?, ?, ?, ?, ?)`,
		"alice", "inventory", "wide", `{"columns":[{"id":"host","visible":false},{"id":"gone","visible":true,"width":9999}],"density":"normal"}`, "2026-12-01T09:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if e.page(e.srv, e.alice) != without {
		t.Fatal("an invalid stored layout changed the page")
	}
	if _, css := e.do(tableReq{method: http.MethodGet, path: "/ui/tables.css?w=wide", cookie: e.alice, contentType: "-"}); strings.Contains(css, "9999") {
		t.Fatalf("invalid stored width reached the stylesheet: %s", css)
	}
}

// The column menu's list (table-meta) names every register column with
// its label, marks hidden ones, carries the width class the page was
// rendered for, and data-stored only when the user has a layout of the
// table in some class (table.js reloads on a class change only then).
func TestInventoryMetaListsAllColumnsAndStoredFlag(t *testing.T) {
	e := newTablesEnv(t)
	metaRe := regexp.MustCompile(`<template data-table-meta="inventory" data-w="(narrow|wide)"( data-stored)?>(.*?)</template>`)
	meta := func(page string) []string {
		t.Helper()
		m := metaRe.FindStringSubmatch(page)
		if m == nil {
			t.Fatal("no table-meta template for the inventory")
		}
		return m
	}
	if m := meta(e.page(e.srv, e.alice)); m[1] != "wide" || m[2] != "" ||
		!strings.Contains(m[3], `<span data-col="host" data-required data-priority="1" data-min="160">Host</span>`) ||
		!strings.Contains(m[3], `<span data-col="lastseen" data-priority="2" data-min="120">Last seen</span>`) {
		t.Fatalf("default meta = %q", m[0])
	}
	// A narrow layout only: the wide page is the default one, but the
	// user has a layout, so a switch to narrow must reload.
	if res, body := e.put(e.alice, "narrow", `{"columns":[{"id":"os","visible":false}],"density":"normal"}`); res.StatusCode != http.StatusOK {
		t.Fatalf("PUT: %d %s", res.StatusCode, body)
	}
	if m := meta(e.page(e.srv, e.alice)); m[1] != "wide" || m[2] == "" {
		t.Fatalf("wide meta after a narrow layout = %q", m[0])
	}
	narrow := meta(e.page(e.srv, e.alice, &http.Cookie{Name: "nebula_table_w", Value: "narrow"}))
	if narrow[1] != "narrow" || narrow[2] == "" || !strings.Contains(narrow[3], `<span data-col="os" data-priority="3" data-min="80" data-hidden>OS</span>`) {
		t.Fatalf("narrow meta = %q", narrow[0])
	}
	if m := meta(e.page(e.srv, e.bob)); m[2] != "" {
		t.Fatal("bob has no layout but gets data-stored")
	}
}

// countingStore counts the layout reads a page render makes.
type countingStore struct {
	*tablelayout.Store
	gets, lookups atomic.Int32
}

func (c *countingStore) Get(ctx context.Context, user, table string, w tablelayout.WidthClass) (tablelayout.Prefs, bool, error) {
	c.gets.Add(1)
	return c.Store.Get(ctx, user, table, w)
}

func (c *countingStore) Lookup(ctx context.Context, user, table string, w tablelayout.WidthClass) (tablelayout.Prefs, bool, bool, error) {
	c.lookups.Add(1)
	return c.Store.Lookup(ctx, user, table, w)
}

// Rendering a table costs one layout read, whether the user has a layout
// in the current class, only in the other one, or none at all.
func TestTablePageReadsTheStoreOnce(t *testing.T) {
	e := newTablesEnv(t)
	// The counting store shares the DB with e.store, which e.put writes to.
	cs := &countingStore{Store: e.store}
	u, err := ui.New(ui.Options{PublicOrigin: pveOrigin, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:   func() time.Time { return time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC) },
		Hosts: func(context.Context) ([]inventory.Host, error) { return nil, nil }, TableLayouts: cs})
	if err != nil {
		t.Fatalf("ui.New: %v", err)
	}
	a, err := auth.New(auth.Options{Executor: pveFakeExec{}, Sessions: e.sessions, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	counted := httptest.NewServer(middleware.Handler(middleware.Options{PublicOrigin: pveOrigin}, a.Wrap(u.Handler())))
	t.Cleanup(counted.Close)
	check := func(what string, extra ...*http.Cookie) {
		t.Helper()
		cs.gets.Store(0)
		cs.lookups.Store(0)
		e.page(counted, e.alice, extra...)
		if g, l := cs.gets.Load(), cs.lookups.Load(); g+l != 1 {
			t.Fatalf("%s: %d Get and %d Lookup calls for one table, want one read", what, g, l)
		}
	}
	check("no layout")
	if res, body := e.put(e.alice, "narrow", `{"columns":[{"id":"os","visible":false}],"density":"normal"}`); res.StatusCode != http.StatusOK {
		t.Fatalf("PUT: %d %s", res.StatusCode, body)
	}
	check("layout in the other class")
	check("layout in this class", &http.Cookie{Name: "nebula_table_w", Value: "narrow"})
}

func TestTableRoutesOffWithoutStore(t *testing.T) {
	e := newTablesEnv(t)
	res, _ := e.do(tableReq{srv: e.plain, method: http.MethodPut, path: "/ui/tables/inventory?w=wide", body: `{"columns":[],"density":"normal"}`, cookie: e.alice})
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("PUT without store: %d, want 404", res.StatusCode)
	}
	res, _ = e.do(tableReq{srv: e.plain, method: http.MethodGet, path: "/ui/tables.css?w=wide", cookie: e.alice, contentType: "-"})
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("tables.css without store: %d, want 404", res.StatusCode)
	}
}
