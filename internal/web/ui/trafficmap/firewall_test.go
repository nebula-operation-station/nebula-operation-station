// SPDX-License-Identifier: AGPL-3.0-or-later

package trafficmap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/fwlogstore"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/middleware"
	"github.com/nebula-operation-station/nebula-operation-station/web/static"
)

// fakeFirewall is the firewall log store of the tests; it records every
// query.
type fakeFirewall struct {
	mu      sync.Mutex
	layer   fwlogstore.TrafficLayer
	err     error
	queries []fwlogstore.TrafficLayerQuery
}

func (f *fakeFirewall) TrafficLayer(_ context.Context, q fwlogstore.TrafficLayerQuery) (fwlogstore.TrafficLayer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, q)
	return f.layer, f.err
}

func (f *fakeFirewall) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.queries)
}

var fwNow = time.Date(2026, 12, 5, 12, 30, 0, 0, time.UTC)

func a(s string) netip.Addr { return netip.MustParseAddr(s) }

// adminHeader marks a test request as an admin session; the real rule is
// the server's (cmd/nebula-server isAdmin).
const adminHeader = "X-Test-Admin"

func isTestAdmin(r *http.Request) bool { return r.Header.Get(adminHeader) == "yes" }

func testNodes(context.Context) ([]FirewallNode, error) {
	return []FirewallNode{
		{ID: "host-a", Addrs: []netip.Addr{a("192.168.1.10")}},
		{ID: "asset:nas", Addrs: []netip.Addr{a("192.168.1.20"), a("fd00::20")}},
		// Two nodes claim .30: ambiguous, so it maps to neither.
		{ID: "host-b", Addrs: []netip.Addr{a("192.168.1.30")}},
		{ID: "host-c", Addrs: []netip.Addr{a("192.168.1.30")}},
	}, nil
}

func newFirewallHandler(t *testing.T, src *fakeFirewall) http.Handler {
	t.Helper()
	h, err := New(Options{PublicOrigin: testOrigin, Windows: allWindows, Firewall: &FirewallOptions{
		IsAdmin: isTestAdmin, Source: src, Nodes: testNodes, Now: func() time.Time { return fwNow },
	}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterPages(mux)
	h.RegisterModules(mux)
	srv, err := middleware.NewServer(middleware.Options{PublicOrigin: testOrigin}, mux)
	if err != nil {
		t.Fatalf("middleware.NewServer: %v", err)
	}
	return srv.Handler
}

func getAs(t *testing.T, h http.Handler, path string, admin bool) (int, string, http.Header) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if admin {
		req.Header.Set(adminHeader, "yes")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String(), rec.Header()
}

var dataFirewallRE = regexp.MustCompile(`data-firewall="([^"]*)"`)

// frameLayer returns the layer embedded in a firewall frame document.
func frameLayer(t *testing.T, body string) firewallLayer {
	t.Helper()
	m := dataFirewallRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("frame has no data-firewall attribute:\n%s", body)
	}
	var l firewallLayer
	dec := json.NewDecoder(strings.NewReader(html.UnescapeString(m[1])))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		t.Fatalf("decode layer: %v", err)
	}
	return l
}

const layerFrame = "/traffic/frame?firewall=on&window=24h"

// TestFirewallLayerIsAbsentForNonAdmins: for a non-admin the layer does
// not exist: no toggle, the page refuses the parameter like any unknown
// one, the layer frame answers 404, and the store is never read.
func TestFirewallLayerIsAbsentForNonAdmins(t *testing.T) {
	src := &fakeFirewall{}
	h := newFirewallHandler(t, src)
	code, body, _ := getAs(t, h, "/traffic", false)
	if code != http.StatusOK {
		t.Fatalf("page: %d", code)
	}
	if strings.Contains(body, "firewall") || strings.Contains(body, "Firewall") {
		t.Error("a non-admin page mentions the Firewall layer")
	}
	if !strings.Contains(body, `src="/traffic/frame"`) {
		t.Error("a non-admin page must load the normal renderer")
	}
	for _, q := range []string{"?firewall=on", "?window=24h&firewall=on", "?firewall=off"} {
		if code, body, _ := getAs(t, h, "/traffic"+q, false); code != http.StatusBadRequest || !strings.Contains(body, "unknown parameter") {
			t.Errorf("non-admin %s: %d %q, want 400 unknown parameter", q, code, body)
		}
	}
	for _, p := range []string{layerFrame, "/traffic/frame?firewall=on&window=21d", "/traffic/frame?window=24h"} {
		if code, body, _ := getAs(t, h, p, false); code != http.StatusNotFound || strings.Contains(body, "data-firewall") {
			t.Errorf("non-admin %s: %d, want 404", p, code)
		}
	}
	if n := src.calls(); n != 0 {
		t.Fatalf("the firewall log store was read %d times for a non-admin", n)
	}
	// The plain renderer document is unchanged for everyone.
	if code, body, _ := getAs(t, h, "/traffic/frame", false); code != http.StatusOK || strings.Contains(body, "data-firewall") {
		t.Errorf("plain frame: %d", code)
	}
}

// TestFirewallLayerIsAbsentWithoutStore: a server without a firewall log
// store has no layer, also for admins.
func TestFirewallLayerIsAbsentWithoutStore(t *testing.T) {
	h := newTestHandler(t, allWindows)
	req := func(p string) (int, string) {
		code, body, _ := getAs(t, h, p, true)
		return code, body
	}
	if code, body := req("/traffic"); code != http.StatusOK || strings.Contains(body, "Firewall") {
		t.Errorf("page without store: %d, mentions the layer: %v", code, strings.Contains(body, "Firewall"))
	}
	if code, _ := req("/traffic?firewall=on"); code != http.StatusBadRequest {
		t.Errorf("parameter without store: %d", code)
	}
	if code, _ := req(layerFrame); code != http.StatusNotFound {
		t.Errorf("layer frame without store: %d", code)
	}
}

// TestFirewallToggleForAdmins: an admin gets the switch next to the
// windows; the layer is off when the map opens (spec 12 v31-12-05), the
// switch keeps the window, and the windows keep the switch.
func TestFirewallToggleForAdmins(t *testing.T) {
	src := &fakeFirewall{}
	h := newFirewallHandler(t, src)
	code, body, _ := getAs(t, h, "/traffic?window=7d", true)
	if code != http.StatusOK {
		t.Fatalf("page: %d", code)
	}
	if !strings.Contains(body, `href="/traffic?firewall=on&amp;window=7d"`) || !strings.Contains(body, "Firewall layer: off") {
		t.Errorf("admin page lacks the off switch:\n%s", body)
	}
	if !strings.Contains(body, `src="/traffic/frame"`) {
		t.Error("layer off must load the normal renderer")
	}
	code, body, _ = getAs(t, h, "/traffic?window=7d&firewall=on", true)
	if code != http.StatusOK {
		t.Fatalf("page on: %d", code)
	}
	for _, want := range []string{
		`src="/traffic/frame?firewall=on&amp;window=7d"`,
		`href="/traffic?window=7d" aria-pressed="true"`,
		"Firewall layer: on",
		`href="/traffic?firewall=on&amp;window=21d"`,
		"Internet/extern",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("admin page with the layer lacks %s", want)
		}
	}
	if n := src.calls(); n != 0 {
		t.Errorf("the page itself read the store %d times; only the frame may", n)
	}
	for _, q := range []string{"?firewall=yes", "?firewall=on&firewall=on", "?firewall="} {
		if code, _, _ := getAs(t, h, "/traffic"+q, true); code != http.StatusBadRequest {
			t.Errorf("admin %s: %d, want 400", q, code)
		}
	}
}

func layerFixture() fwlogstore.TrafficLayer {
	ext := netip.Addr{}
	return fwlogstore.TrafficLayer{
		Hours: 24, IncompleteHours: 1,
		Edges: []fwlogstore.LayerEdge{
			{Src: a("192.168.1.10"), Dst: ext, Action: "allow", RuleNames: []string{"allow-web"}, Devices: []string{"fw-1"}, Sessions: 40, Bytes: 4000},
			{Src: a("192.168.1.10"), Dst: ext, Action: "allow", RuleNames: []string{"allow-dns"}, Devices: []string{"fw-1"}, Sessions: 2, Bytes: 200},
			{Src: a("192.168.1.10"), Dst: ext, Action: "drop", RuleNames: []string{"block-out"}, Devices: []string{"fw-1"}, Sessions: 7, Bytes: 0, Incomplete: true},
			{Src: a("192.168.1.10"), Dst: ext, Action: "deny", RuleNames: []string{"block-iot"}, Devices: []string{"fw-2"}, Sessions: 1, Bytes: 60},
			{Src: ext, Dst: a("192.168.1.20"), Action: "allow", RuleNames: []string{"nas-in"}, Devices: []string{"fw-1"}, Sessions: 5, Bytes: 500},
			{Src: a("192.168.1.10"), Dst: a("fd00::20"), Action: "allow", RuleNames: []string{"lan"}, Devices: []string{"fw-1"}, Sessions: 3, Bytes: 300},
			// Not drawn: unknown internal address, ambiguous address,
			// external to external, both ends one node.
			{Src: a("192.168.1.99"), Dst: ext, Action: "allow", Sessions: 9, Bytes: 900},
			{Src: a("192.168.1.30"), Dst: ext, Action: "allow", Sessions: 9, Bytes: 900},
			{Src: ext, Dst: ext, Action: "allow", Sessions: 1, Bytes: 1},
			{Src: a("192.168.1.20"), Dst: a("fd00::20"), Action: "allow", Sessions: 1, Bytes: 1},
		},
	}
}

func findFWEdge(l firewallLayer, from, to *string, denied bool) (firewallEdge, bool) {
	eq := func(x, y *string) bool { return (x == nil) == (y == nil) && (x == nil || *x == *y) }
	for _, e := range l.Edges {
		if eq(e.From, from) && eq(e.To, to) && e.Denied == denied {
			return e, true
		}
	}
	return firewallEdge{}, false
}

func ptr(s string) *string { return &s }

// TestFirewallFrameFoldsExternalsAndMarksDenied: external ends become the
// one "Internet/extern" end (null), internal ends map to map node IDs,
// denied keys form edges of their own, marked denied, and no address
// leaves the server.
func TestFirewallFrameFoldsExternalsAndMarksDenied(t *testing.T) {
	src := &fakeFirewall{layer: layerFixture()}
	h := newFirewallHandler(t, src)
	code, body, hdr := getAs(t, h, layerFrame, true)
	if code != http.StatusOK {
		t.Fatalf("frame: %d %s", code, body)
	}
	if got := hdr.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q", got)
	}
	for _, leak := range []string{"192.168.", "fd00:", "8.8."} {
		if strings.Contains(body, leak) {
			t.Fatalf("frame carries an address (%s):\n%s", leak, body)
		}
	}
	l := frameLayer(t, body)
	if l.Version != 1 || l.Window != "24h" || l.Source != "Firewall log" {
		t.Errorf("header: %+v", l)
	}
	allow, ok := findFWEdge(l, ptr("host-a"), nil, false)
	if !ok || allow.Sessions != 42 || allow.Bytes != 4200 || !slicesEqual(allow.Actions, []string{"allow"}) ||
		!slicesEqual(allow.Rules, []string{"allow-web", "allow-dns"}) || !slicesEqual(allow.Sources, []string{"fw-1"}) || allow.Incomplete {
		t.Errorf("allowed edge host-a -> Internet: %+v (found %v)", allow, ok)
	}
	denied, ok := findFWEdge(l, ptr("host-a"), nil, true)
	if !ok || denied.Sessions != 8 || denied.Bytes != 60 || !slicesEqual(denied.Actions, []string{"deny", "drop"}) ||
		!slicesEqual(denied.Rules, []string{"block-out", "block-iot"}) || !slicesEqual(denied.Sources, []string{"fw-1", "fw-2"}) || !denied.Incomplete {
		t.Errorf("denied edge host-a -> Internet: %+v (found %v)", denied, ok)
	}
	if in, ok := findFWEdge(l, nil, ptr("asset:nas"), false); !ok || in.Sessions != 5 {
		t.Errorf("inbound edge Internet -> asset:nas: %+v (found %v)", in, ok)
	}
	if lan, ok := findFWEdge(l, ptr("host-a"), ptr("asset:nas"), false); !ok || lan.Sessions != 3 {
		t.Errorf("internal edge host-a -> asset:nas: %+v (found %v)", lan, ok)
	}
	if len(l.Edges) != 4 {
		t.Errorf("edges = %d, want 4: %+v", len(l.Edges), l.Edges)
	}
	if l.UnmatchedAddresses != 2 || l.NotDrawn != 4 || l.Hours != 24 || l.IncompleteHours != 1 || l.Truncated || l.Omitted != 0 {
		t.Errorf("counts: %+v", l)
	}
	for _, e := range l.Edges {
		for _, end := range []*string{e.From, e.To} {
			if end != nil && !idRE.MatchString(*end) {
				t.Errorf("edge end %q is not a node id", *end)
			}
		}
	}
}

func slicesEqual(x, y []string) bool {
	return fmt.Sprint(x) == fmt.Sprint(y)
}

// TestFirewallFrameUsesTheMapWindow: the layer reads exactly the map
// window ending now, at most 21 days, and refuses anything else.
func TestFirewallFrameUsesTheMapWindow(t *testing.T) {
	src := &fakeFirewall{}
	h := newFirewallHandler(t, src)
	for _, w := range []struct {
		name string
		dur  time.Duration
	}{{"1h", time.Hour}, {"24h", 24 * time.Hour}, {"7d", 7 * 24 * time.Hour}, {"21d", 21 * 24 * time.Hour}} {
		before := src.calls()
		if code, body, _ := getAs(t, h, "/traffic/frame?firewall=on&window="+w.name, true); code != http.StatusOK {
			t.Fatalf("window %s: %d %s", w.name, code, body)
		}
		if src.calls() != before+1 {
			t.Fatalf("window %s: store not read once", w.name)
		}
		q := src.queries[len(src.queries)-1]
		if !q.To.Equal(fwNow) || q.To.Sub(q.From) != w.dur || q.MaxEdges != 0 {
			t.Errorf("window %s: query %+v", w.name, q)
		}
	}
	for _, p := range []string{
		"/traffic/frame?firewall=on&window=30d",
		"/traffic/frame?firewall=on",
		"/traffic/frame?firewall=on&window=24h&window=24h",
		"/traffic/frame?firewall=off&window=24h",
		"/traffic/frame?firewall=on&window=24h&focus=host-a",
	} {
		if code, _, _ := getAs(t, h, p, true); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", p, code)
		}
	}
}

// TestFirewallWindowsFollowTheMap: a window the map does not offer (a
// shorter flow retention) is not offered for the layer either.
func TestFirewallWindowsFollowTheMap(t *testing.T) {
	src := &fakeFirewall{}
	h, err := New(Options{PublicOrigin: testOrigin, Windows: func() []string { return []string{"1h", "24h"} },
		Firewall: &FirewallOptions{IsAdmin: isTestAdmin, Source: src, Nodes: testNodes}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterPages(mux)
	if code, _, _ := getAs(t, mux, "/traffic/frame?firewall=on&window=7d", true); code != http.StatusBadRequest {
		t.Errorf("7d beyond the map's windows: %d", code)
	}
}

// TestFirewallFrameIsSandboxedAndOffline: the layer frame has the same
// policy as the renderer document and boots the firewall renderer.
func TestFirewallFrameIsSandboxedAndOffline(t *testing.T) {
	h := newFirewallHandler(t, &fakeFirewall{})
	code, body, hdr := getAs(t, h, layerFrame, true)
	if code != http.StatusOK {
		t.Fatalf("frame: %d", code)
	}
	d := cspDirectives(t, hdr.Get("Content-Security-Policy"))
	for k, want := range map[string]string{
		"sandbox": "allow-scripts", "connect-src": "'none'", "img-src": "'none'", "default-src": "'none'",
		"script-src": testOrigin + "/static/trafficmap/", "frame-ancestors": testOrigin,
	} {
		if d[k] != want {
			t.Errorf("CSP %s = %q, want %q", k, d[k], want)
		}
	}
	if !strings.Contains(body, `<script type="module" src="`+firewallBootPath+`"></script>`) {
		t.Error("frame does not boot the firewall renderer")
	}
	if strings.Count(body, "<script") != 1 {
		t.Error("frame must carry exactly one (module) script")
	}
	if hdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("nosniff missing")
	}
}

// TestFirewallFrameCapsEdgesAndSaysSo: over MaxFirewallEdges the largest
// edges stay and the rest are counted; a store-side cut is passed on.
func TestFirewallFrameCapsEdgesAndSaysSo(t *testing.T) {
	var nodes []FirewallNode
	layer := fwlogstore.TrafficLayer{ScanCut: true}
	for i := range MaxFirewallEdges + 5 {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		nodes = append(nodes, FirewallNode{ID: fmt.Sprintf("n%d", i), Addrs: []netip.Addr{ip}})
		layer.Edges = append(layer.Edges, fwlogstore.LayerEdge{Src: ip, Action: "allow", Sessions: int64(i + 1), Bytes: 1})
	}
	src := &fakeFirewall{layer: layer}
	h, err := New(Options{PublicOrigin: testOrigin, Windows: allWindows, Firewall: &FirewallOptions{
		IsAdmin: isTestAdmin, Source: src, Nodes: func(context.Context) ([]FirewallNode, error) { return nodes, nil },
	}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterPages(mux)
	code, body, _ := getAs(t, mux, layerFrame, true)
	if code != http.StatusOK {
		t.Fatalf("frame: %d", code)
	}
	l := frameLayer(t, body)
	if len(l.Edges) != MaxFirewallEdges || l.Omitted != 5 || !l.Truncated {
		t.Fatalf("cap: %d edges, omitted %d, truncated %v", len(l.Edges), l.Omitted, l.Truncated)
	}
	if l.Edges[0].Sessions != int64(MaxFirewallEdges+5) {
		t.Errorf("the largest edge must come first: %+v", l.Edges[0])
	}
	if len(body) > MaxFirewallBytes*6 {
		t.Errorf("frame of %d bytes", len(body))
	}
}

// TestFirewallLayerCountsStoreAndMapCutsApart: log keys the store left out
// are counted apart from map edges a map cap left out, so "edges left out"
// is a count of map edges.
func TestFirewallLayerCountsStoreAndMapCutsApart(t *testing.T) {
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	nodes := []FirewallNode{{ID: "host-a", Addrs: []netip.Addr{a, b}}}
	in := fwlogstore.TrafficLayer{OmittedEdges: 3, Edges: []fwlogstore.LayerEdge{
		{Src: a, Action: "allow", Sessions: 2}, {Src: b, Action: "allow", Sessions: 1},
	}}
	l := buildFirewallLayer("24h", in, nodes)
	if len(l.Edges) != 1 || l.Omitted != 0 || l.OmittedLogKeys != 3 || !l.Truncated {
		t.Fatalf("store cut must not count as map edges: %+v", l)
	}
	cut := buildFirewallLayer("24h", fwlogstore.TrafficLayer{ScanCut: true}, nodes)
	if cut.Omitted != 0 || cut.OmittedLogKeys != 0 || !cut.Truncated {
		t.Fatalf("a scan cut is truncated without a count: %+v", cut)
	}
}

// TestFirewallFrameFailsClosed: a store or inventory error is a 500
// without detail and without layer data.
func TestFirewallFrameFailsClosed(t *testing.T) {
	src := &fakeFirewall{err: errors.New("fwlogstore: read layer: disk on fire")}
	h := newFirewallHandler(t, src)
	code, body, _ := getAs(t, h, layerFrame, true)
	if code != http.StatusInternalServerError || strings.Contains(body, "disk") || strings.Contains(body, "data-firewall") {
		t.Errorf("store error: %d %q", code, body)
	}
	h2, err := New(Options{PublicOrigin: testOrigin, Windows: allWindows, Firewall: &FirewallOptions{
		IsAdmin: isTestAdmin, Source: &fakeFirewall{}, Nodes: func(context.Context) ([]FirewallNode, error) { return nil, errors.New("inventory down") },
	}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h2.RegisterPages(mux)
	if code, body, _ := getAs(t, mux, layerFrame, true); code != http.StatusInternalServerError || strings.Contains(body, "inventory down") {
		t.Errorf("inventory error: %d %q", code, body)
	}
}

// TestFirewallLimitsMatchTheRenderer: the renderer rejects a layer over
// its limits as a whole, so the Go caps must equal them; the boot module
// the layer frame names is served.
func TestFirewallLimitsMatchTheRenderer(t *testing.T) {
	src, err := fs.ReadFile(static.FS, "trafficmap/firewall.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		fmt.Sprintf("bytes: %d,", MaxFirewallBytes),
		fmt.Sprintf("edges: %d,", MaxFirewallEdges),
		fmt.Sprintf("rules: %d,", maxRulesPerEdge),
		fmt.Sprintf("ruleLength: %d,", maxRuleBytes),
		fmt.Sprintf("sources: %d,", maxSourcesPerEdge),
		fmt.Sprintf("idLength: %d,", maxIDBytes),
		fmt.Sprintf("FIREWALL_VERSION = %d;", layerVersion),
		fmt.Sprintf("SOURCE_LABEL = %q;", layerSource),
	} {
		if !strings.Contains(string(src), want) {
			t.Errorf("firewall.js lacks %q", want)
		}
	}
	h := newFirewallHandler(t, &fakeFirewall{})
	if code, body, hdr := getAs(t, h, firewallBootPath, false); code != http.StatusOK ||
		!strings.Contains(body, "readFirewall") || !strings.HasPrefix(hdr.Get("Content-Type"), "text/javascript") {
		t.Errorf("boot module: %d %q", code, hdr.Get("Content-Type"))
	}
}

// TestFirewallOptionsAreValidated:a layer without admin rule, store or
// node source is a configuration error, never an open layer.
func TestFirewallOptionsAreValidated(t *testing.T) {
	src := &fakeFirewall{}
	for name, fo := range map[string]*FirewallOptions{
		"no admin rule": {Source: src, Nodes: testNodes},
		"no store":      {IsAdmin: isTestAdmin, Nodes: testNodes},
		"no nodes":      {IsAdmin: isTestAdmin, Source: src},
	} {
		if _, err := New(Options{PublicOrigin: testOrigin, Windows: allWindows, Firewall: fo}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
