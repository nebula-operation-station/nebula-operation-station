// SPDX-License-Identifier: AGPL-3.0-or-later

package ui

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/web/auth"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui/tablelayout"
)

// Per-user table layouts (nl05a; docs/ui/tables.md).
//
//	PUT    /ui/tables/{table}?w=narrow|wide  store the caller's layout
//	DELETE /ui/tables/{table}?w=narrow|wide  back to the default layout
//	GET    /ui/tables.css?w=narrow|wide      the caller's column widths
//
// All three need a session (auth.Wrap answers 401 without one; the handlers
// check again and fail closed). PUT and DELETE are state-changing, so the
// security middleware's exact-Origin check rejects cross-site requests
// with 403 and the session cookie is SameSite=Strict; that pair is the
// UI's CSRF protection. A user can only read and change their own
// layouts: the user comes from the session, never from the request.
//
// Widths reach the page through the stylesheet, not through style
// attributes: the CSP is style-src 'self' with no 'unsafe-inline', and a
// same-origin stylesheet works without script and gives the correct
// widths on first paint. Visibility, order and density are rendered by
// the server.

// tableWidthCookie names the cookie that selects the width class a page
// is rendered with. The client (nl05b) sets it from the viewport; without
// it, or with any other value than "narrow", pages use "wide".
const tableWidthCookie = "nebula_table_w"

// tableCallTimeout bounds a layout read or write.
const tableCallTimeout = 3 * time.Second

// TableLayoutStore keeps the users' table layouts;
// *tablelayout.Store implements it.
type TableLayoutStore interface {
	// Get returns the user's layout of table in class w; ok is false when
	// there is none (or the stored one no longer fits the register).
	Get(ctx context.Context, user, table string, w tablelayout.WidthClass) (p tablelayout.Prefs, ok bool, err error)
	// Lookup is Get for a page render: in one read it also reports
	// whether the user has a layout of table in any width class.
	Lookup(ctx context.Context, user, table string, w tablelayout.WidthClass) (p tablelayout.Prefs, ok, stored bool, err error)
	// Put stores the user's layout of table in class w.
	Put(ctx context.Context, user, table string, w tablelayout.WidthClass, p tablelayout.Prefs) error
	// Delete removes the user's layout of table in class w.
	Delete(ctx context.Context, user, table string, w tablelayout.WidthClass) error
	// Layouts returns the user's resolved layouts in class w.
	Layouts(ctx context.Context, user string, w tablelayout.WidthClass) ([]tablelayout.Layout, error)
}

func (h *Handler) registerTables(mux *http.ServeMux) {
	mux.HandleFunc("PUT /ui/tables/{table}", h.handleTablePut)
	mux.HandleFunc("DELETE /ui/tables/{table}", h.handleTableDelete)
	mux.HandleFunc("GET /ui/tables.css", h.handleTablesCSS)
}

// sessionUser returns the session user or answers 401.
func sessionUser(w http.ResponseWriter, r *http.Request) (string, bool) {
	s, ok := auth.SessionFrom(r.Context())
	if !ok || s.UserName == "" {
		writeJSONError(w, http.StatusUnauthorized, "login required")
		return "", false
	}
	return s.UserName, true
}

// widthClassQuery reads the query, which must be exactly one "w"
// parameter naming a width class.
func widthClassQuery(r *http.Request) (tablelayout.WidthClass, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) != 1 || len(q["w"]) != 1 {
		return "", errors.New("query must be exactly w=narrow or w=wide")
	}
	wc, err := tablelayout.ParseWidthClass(q["w"][0])
	if err != nil {
		return "", errors.New("query must be exactly w=narrow or w=wide")
	}
	return wc, nil
}

// tableRequest runs the checks PUT and DELETE share and returns the
// user, table and width class; on false it has answered.
func (h *Handler) tableRequest(w http.ResponseWriter, r *http.Request) (string, tablelayout.Table, tablelayout.WidthClass, bool) {
	w.Header().Set("Cache-Control", "no-store")
	if h.tableLayouts == nil {
		writeJSONError(w, http.StatusNotFound, "table layouts are not enabled")
		return "", tablelayout.Table{}, "", false
	}
	user, ok := sessionUser(w, r)
	if !ok {
		return "", tablelayout.Table{}, "", false
	}
	t, err := tablelayout.Register(r.PathValue("table"))
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "unknown table")
		return "", tablelayout.Table{}, "", false
	}
	wc, err := widthClassQuery(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return "", tablelayout.Table{}, "", false
	}
	return user, t, wc, true
}

func (h *Handler) handleTablePut(w http.ResponseWriter, r *http.Request) {
	user, t, wc, ok := h.tableRequest(w, r)
	if !ok {
		return
	}
	if ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); !strings.EqualFold(strings.TrimSpace(ct), "application/json") {
		writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, tablelayout.MaxPrefsBytes))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "layout larger than 4096 bytes")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "could not read the layout")
		return
	}
	p, err := tablelayout.Parse(t, body)
	if err != nil {
		// Parse's messages name only register IDs and fixed texts.
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), tableCallTimeout)
	defer cancel()
	if err := h.tableLayouts.Put(ctx, user, t.ID, wc, p); err != nil {
		h.log.Error("store table layout", "table", t.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "could not store the layout")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"table": t.ID, "w": string(wc), "prefs": p})
}

func (h *Handler) handleTableDelete(w http.ResponseWriter, r *http.Request) {
	user, t, wc, ok := h.tableRequest(w, r)
	if !ok {
		return
	}
	if r.ContentLength > 0 {
		writeJSONError(w, http.StatusBadRequest, "DELETE takes no body")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), tableCallTimeout)
	defer cancel()
	if err := h.tableLayouts.Delete(ctx, user, t.ID, wc); err != nil {
		h.log.Error("delete table layout", "table", t.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "could not delete the layout")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleTablesCSS(w http.ResponseWriter, r *http.Request) {
	if h.tableLayouts == nil {
		http.NotFound(w, r)
		return
	}
	s, ok := auth.SessionFrom(r.Context())
	if !ok || s.UserName == "" {
		http.Error(w, "login required", http.StatusUnauthorized)
		return
	}
	wc, err := widthClassQuery(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), tableCallTimeout)
	defer cancel()
	layouts, err := h.tableLayouts.Layouts(ctx, s.UserName, wc)
	if err != nil {
		// Fail to the default widths, not to an error page: the
		// stylesheet only refines the layout.
		h.log.Error("list table layouts", "error", err)
		layouts = nil
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-cache")
	_, _ = w.Write(tablelayout.CSS(layouts))
}

// tableWidthClass is the width class a page is rendered with.
func tableWidthClass(r *http.Request) tablelayout.WidthClass {
	if c, err := r.Cookie(tableWidthCookie); err == nil && c.Value == string(tablelayout.Narrow) {
		return tablelayout.Narrow
	}
	return tablelayout.Wide
}

// tableLayout returns the layout table is rendered with for this request
// and, when the layout has widths, the stylesheet URL the page must link.
// Anything that goes wrong (no store, no session, a store error, no or
// an outdated stored layout) gives the default layout, which is exactly
// the table as it was before layouts existed.
func (h *Handler) tableLayout(r *http.Request, table string) (tablelayout.Layout, string) {
	t, err := tablelayout.Register(table)
	if err != nil {
		// A programming error: every rendered table is registered.
		h.log.Error("table layout for unregistered table", "table", table)
		return tablelayout.Layout{Table: table}, ""
	}
	wc := tableWidthClass(r)
	def := tablelayout.Default(t)
	def.Class = wc
	if h.tableLayouts == nil {
		return def, ""
	}
	s, ok := auth.SessionFrom(r.Context())
	if !ok || s.UserName == "" {
		return def, ""
	}
	ctx, cancel := context.WithTimeout(r.Context(), tableCallTimeout)
	defer cancel()
	// One read gives the layout and whether the user has one in any
	// class: the client reloads on a width class change only then;
	// otherwise both classes look alike.
	p, ok, stored, err := h.tableLayouts.Lookup(ctx, s.UserName, t.ID, wc)
	if err != nil {
		h.log.Error("read table layout", "table", t.ID, "error", err)
		return def, ""
	}
	if !ok {
		def.Stored = stored
		return def, ""
	}
	l := tablelayout.Resolve(t, p)
	l.Class = wc
	l.Stored = true
	if !l.HasWidths() {
		return l, ""
	}
	return l, "/ui/tables.css?w=" + string(wc)
}

// pageTables lists the customisable tables a page (pageData.Content)
// renders besides the inventory, whose handler resolves its own layout.
// The lease detail page ("lease") shares leases.html but renders no
// table, so it is not listed.
var pageTables = map[string][]string{
	"vuln":          {"vuln-cves", "vuln-subjects"},
	"history":       {"history-events"},
	"settings":      {"settings-keys"},
	"operations":    {"operations"},
	"leases":        {"leases"},
	"deploy_runs":   {"deploy-runs"},
	"discovery_job": {"discovery-staging"},
}

// tableScript is the client side of the layouts (column menu, resize,
// reorder, auto-hide); only pages with a customisable table load it.
const tableScript = "table.js"

// pageTableLayouts fills data.Tables with the layouts of the page's
// tables, links the width stylesheet when one of them has a width and
// adds the table script.
func (h *Handler) pageTableLayouts(r *http.Request, data *pageData) {
	ids := pageTables[data.Content]
	if (len(ids) > 0 || data.Content == "inventory") && !slices.Contains(data.Scripts, tableScript) {
		data.Scripts = append(slices.Clone(data.Scripts), tableScript)
	}
	if len(ids) == 0 || data.Tables != nil {
		return
	}
	data.Tables = make(map[string]tablelayout.Layout, len(ids))
	for _, id := range ids {
		l, css := h.tableLayout(r, id)
		data.Tables[id] = l
		if css != "" {
			data.TablesCSS = css
		}
	}
}

// layoutFor is the template function tableLayout: the layout of table id
// from a page's Tables, or the default layout when the page has none
// (a template must never render a table without columns).
func layoutFor(tables map[string]tablelayout.Layout, id string) tablelayout.Layout {
	if l, ok := tables[id]; ok {
		return l
	}
	t, err := tablelayout.Register(id)
	if err != nil {
		return tablelayout.Layout{Table: id}
	}
	l := tablelayout.Default(t)
	l.Class = tablelayout.Wide
	return l
}
