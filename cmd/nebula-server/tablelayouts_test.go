// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/serverdb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/auth"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
)

// TestTableLayoutsFeatureSetsStore: the real feature registry gives
// ui.Options a table layout store when the server has its database.
func TestTableLayoutsFeatureSetsStore(t *testing.T) {
	db, err := serverdb.Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	o := ui.Options{PublicOrigin: swOrigin}
	if err := applyServerFeatureOptions(serverDeps{db: db, log: slog.New(slog.DiscardHandler)}, &o); err != nil {
		t.Fatal(err)
	}
	if o.TableLayouts == nil {
		t.Fatal("ui.Options.TableLayouts is nil after the feature hooks; the /ui/tables routes would answer 404")
	}
}

// TestTableLayoutsWithoutDatabaseStopsStart: the hook refuses to start
// without a server database instead of leaving the routes silently off.
func TestTableLayoutsWithoutDatabaseStopsStart(t *testing.T) {
	var o ui.Options
	err := tableLayoutsOptions(serverDeps{}, &o)
	if !errors.Is(err, errNoTableLayoutDB) {
		t.Fatalf("err = %v, want errNoTableLayoutDB", err)
	}
	if o.TableLayouts != nil {
		t.Fatal("store set although the hook failed")
	}
}

// TestTableLayoutPutComesBackThroughServer is the production path: the
// options from the feature registry, ui.New, the pages behind the session
// check and the security middleware (origin check as CSRF protection).
// A PUT with session and same origin is stored in server.db and comes back
// in GET /ui/tables.css; without a session or from a foreign origin the PUT
// is refused and nothing is stored; DELETE restores the default.
func TestTableLayoutPutComesBackThroughServer(t *testing.T) {
	db, err := serverdb.Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	o := ui.Options{PublicOrigin: swOrigin}
	if err := applyServerFeatureOptions(serverDeps{db: db, log: slog.New(slog.DiscardHandler)}, &o); err != nil {
		t.Fatal(err)
	}
	uh, err := ui.New(o)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(db, nil)
	login, err := auth.New(auth.Options{Executor: &lazyExecutor{}, Sessions: sessions, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := sessions.Create(context.Background(), "cred-tables", "alice")
	if err != nil {
		t.Fatal(err)
	}
	pages := http.NewServeMux()
	pages.Handle("/", uh.Handler())
	srv, err := webServer(swOrigin, login, pages, nil)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, origin, cookie, body string) (int, string) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, swOrigin+path, rd)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: cookie})
		}
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	const body = `{"columns":[{"id":"os","visible":true,"width":180}],"density":"compact"}`
	const rule = `[data-table="inventory"] [data-col="os"]{width:180px}`
	css := func() string {
		t.Helper()
		code, out := do(http.MethodGet, "/ui/tables.css?w=wide", "", token, "")
		if code != http.StatusOK {
			t.Fatalf("GET /ui/tables.css: %d %q", code, out)
		}
		return out
	}

	if code, _ := do(http.MethodPut, "/ui/tables/inventory?w=wide", swOrigin, "", body); code == http.StatusOK {
		t.Fatal("PUT without a session was accepted")
	}
	if code, _ := do(http.MethodPut, "/ui/tables/inventory?w=wide", "https://evil.example.org", token, body); code != http.StatusForbidden {
		t.Fatalf("PUT from a foreign origin: %d, want 403", code)
	}
	if strings.Contains(css(), rule) {
		t.Fatal("a refused PUT was stored")
	}

	if code, out := do(http.MethodPut, "/ui/tables/inventory?w=wide", swOrigin, token, body); code != http.StatusOK {
		t.Fatalf("PUT with session: %d %q, want 200", code, out)
	}
	if got := css(); !strings.Contains(got, rule) {
		t.Fatalf("GET /ui/tables.css after PUT = %q, want the stored width rule", got)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM ui_table_prefs WHERE user_name = 'alice' AND table_id = 'inventory'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("rows in server.db ui_table_prefs = %d (err %v), want 1", n, err)
	}

	if code, out := do(http.MethodDelete, "/ui/tables/inventory?w=wide", swOrigin, token, ""); code != http.StatusNoContent {
		t.Fatalf("DELETE: %d %q, want 204", code, out)
	}
	if strings.Contains(css(), rule) {
		t.Fatal("width rule still served after DELETE")
	}
}
