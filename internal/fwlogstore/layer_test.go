// SPDX-License-Identifier: AGPL-3.0-or-later

package fwlogstore

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
)

func layerQuery(from, to time.Time) TrafficLayerQuery {
	return TrafficLayerQuery{From: from, To: to}
}

func mustLayer(t *testing.T, s *Store, q TrafficLayerQuery) TrafficLayer {
	t.Helper()
	l, err := s.TrafficLayer(context.Background(), q)
	if err != nil {
		t.Fatalf("TrafficLayer: %v", err)
	}
	return l
}

func findEdge(l TrafficLayer, src, dst netip.Addr, action string) (LayerEdge, bool) {
	for _, e := range l.Edges {
		if e.Src == src && e.Dst == dst && e.Action == action {
			return e, true
		}
	}
	return LayerEdge{}, false
}

// TestTrafficLayerFoldsExternalAddresses: every external address becomes
// the one external end; no external address leaves the store through the
// layer read, and allowed and denied keys stay apart.
func TestTrafficLayerFoldsExternalAddresses(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	deny := traffic(intA, ext6, 1, base)
	deny.Action = "deny"
	deny.RuleNames = attr("block-out")
	in := traffic(extB, intA, 4, base)
	mustIngest(t, s, trafficHour(base, traffic(intA, extA, 3, base), traffic(intA, extB, 2, base), deny, in), base.Add(time.Hour))

	l := mustLayer(t, s, layerQuery(base, base.Add(time.Hour)))
	ext := netip.Addr{}
	allow, ok := findEdge(l, addr(intA), ext, "allow")
	if !ok || allow.Sessions != 5 || allow.Bytes != 500 || !allow.DstExternal() || allow.SrcExternal() {
		t.Fatalf("allowed outbound edge: %+v (ok %v)", allow, ok)
	}
	if len(allow.RuleNames) != 1 || allow.RuleNames[0] != "allow-web" || len(allow.Devices) != 1 || allow.Devices[0] != device {
		t.Fatalf("rule or source of the allowed edge: %+v", allow)
	}
	denied, ok := findEdge(l, addr(intA), ext, "deny")
	if !ok || denied.Sessions != 1 || denied.RuleNames[0] != "block-out" {
		t.Fatalf("denied edge must stay apart from the allowed one: %+v (ok %v)", denied, ok)
	}
	inbound, ok := findEdge(l, ext, addr(intA), "allow")
	if !ok || inbound.Sessions != 4 || !inbound.SrcExternal() {
		t.Fatalf("inbound edge: %+v (ok %v)", inbound, ok)
	}
	if len(l.Edges) != 3 {
		t.Fatalf("edges = %d, want 3: %+v", len(l.Edges), l.Edges)
	}
	text := fmt.Sprintf("%+v", l)
	for _, a := range []string{extA, extB, ext6, "8.8.8."} {
		if strings.Contains(text, a) {
			t.Fatalf("external address %s left the store through the layer: %s", a, text)
		}
	}
	if l.Hours != 1 || l.IncompleteHours != 0 || l.Truncated() {
		t.Fatalf("hour counts: %+v", l)
	}
}

// TestTrafficLayerAppliesWindowAndRetention: only hours inside the window
// and inside Retention count, also before the pruning ran.
func TestTrafficLayerAppliesWindowAndRetention(t *testing.T) {
	c := &clock{t: base.Add(3 * time.Hour)}
	s := openTest(t, c)
	h1 := base.Add(time.Hour)
	mustIngest(t, s, trafficHour(base, traffic(intA, extA, 1, base)), base.Add(time.Hour))
	mustIngest(t, s, trafficHour(h1, traffic(intA, extA, 10, h1)), h1.Add(time.Hour))

	l := mustLayer(t, s, layerQuery(h1, h1.Add(time.Hour)))
	if len(l.Edges) != 1 || l.Edges[0].Sessions != 10 || l.Hours != 1 {
		t.Fatalf("window [h1, h1+1h): %+v", l)
	}
	l = mustLayer(t, s, layerQuery(base, h1.Add(time.Hour)))
	if len(l.Edges) != 1 || l.Edges[0].Sessions != 11 || l.Hours != 2 {
		t.Fatalf("window over both hours: %+v", l)
	}
	// Day 30 + 30 min: the first hour is past Retention, the second not.
	c.set(base.Add(Retention + 30*time.Minute))
	l = mustLayer(t, s, layerQuery(base, h1.Add(time.Hour)))
	if len(l.Edges) != 1 || l.Edges[0].Sessions != 10 || l.Hours != 1 {
		t.Fatalf("expired hour still read: %+v", l)
	}
	c.set(base.Add(Retention + 2*time.Hour))
	if l = mustLayer(t, s, layerQuery(base, h1.Add(time.Hour))); len(l.Edges) != 0 || l.Hours != 0 {
		t.Fatalf("everything expired: %+v", l)
	}
}

// TestTrafficLayerRejectsBadWindow: an empty or reversed window is an
// error, never a silent full read.
func TestTrafficLayerRejectsBadWindow(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	for _, q := range []TrafficLayerQuery{
		{},
		{From: base.Add(time.Hour), To: base},
		{From: base, To: base},
		{From: base, To: base.Add(time.Hour), MaxEdges: -1},
	} {
		if _, err := s.TrafficLayer(context.Background(), q); err == nil {
			t.Errorf("query %+v accepted", q)
		}
	}
}

// TestTrafficLayerTreatsReducedAddressesAsExternal: a catch-up hour stored
// reduced (a /24 prefix) is external, never an internal end.
func TestTrafficLayerTreatsReducedAddressesAsExternal(t *testing.T) {
	c := &clock{t: base.Add(9 * 24 * time.Hour)}
	s := openTest(t, c)
	mustIngest(t, s, trafficHour(base, traffic(intA, extA, 2, base)), base.Add(9*24*time.Hour))
	l := mustLayer(t, s, layerQuery(base, base.Add(time.Hour)))
	if len(l.Edges) != 1 || !l.Edges[0].DstExternal() || l.Edges[0].Src != addr(intA) {
		t.Fatalf("reduced address: %+v", l)
	}
}

// TestTrafficLayerUsesIPAMNetworksAsInternal: an address in an IPAM
// network is an internal end, also when it is public.
func TestTrafficLayerUsesIPAMNetworksAsInternal(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	dir := filepath.Join(t.TempDir(), "fwlog")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "fwlog.db"), Options{Now: c.now, Internal: func(context.Context) ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("8.8.8.0/29")}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	mustIngest(t, s, trafficHour(base, traffic(intA, extA, 1, base), traffic(intA, "8.8.8.9", 1, base)), base.Add(time.Hour))
	l := mustLayer(t, s, layerQuery(base, base.Add(time.Hour)))
	if _, ok := findEdge(l, addr(intA), addr(extA), "allow"); !ok {
		t.Fatalf("IPAM address must be an internal end: %+v", l)
	}
	if _, ok := findEdge(l, addr(intA), netip.Addr{}, "allow"); !ok {
		t.Fatalf("address outside IPAM must be external: %+v", l)
	}
}

// TestTrafficLayerMarksIncompleteHours: an edge from an incomplete hour is
// marked, and the window counts the incomplete hour.
func TestTrafficLayerMarksIncompleteHours(t *testing.T) {
	c := &clock{t: base.Add(3 * time.Hour)}
	s := openTest(t, c)
	h1 := base.Add(time.Hour)
	inc := trafficHour(base, traffic(intA, extA, 1, base))
	inc.Reasons = []netdevcontract.FWLogReason{netdevcontract.FWLogReasonJobFailed}
	mustIngest(t, s, inc, base.Add(time.Hour))
	mustIngest(t, s, trafficHour(h1, traffic("192.168.1.11", extA, 1, h1)), h1.Add(time.Hour))
	l := mustLayer(t, s, layerQuery(base, h1.Add(time.Hour)))
	if l.Hours != 2 || l.IncompleteHours != 1 {
		t.Fatalf("hour counts: %+v", l)
	}
	a, _ := findEdge(l, addr(intA), netip.Addr{}, "allow")
	b, _ := findEdge(l, addr("192.168.1.11"), netip.Addr{}, "allow")
	if !a.Incomplete || b.Incomplete {
		t.Fatalf("incomplete marks: %+v %+v", a, b)
	}
}

// TestTrafficLayerCapsEdgesAndSaysSo: over the edge cap the layer keeps
// the largest edges and counts the rest.
func TestTrafficLayerCapsEdgesAndSaysSo(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	var aggs []netdevcontract.FWTrafficAggregate
	for i := 1; i <= 5; i++ {
		aggs = append(aggs, traffic(fmt.Sprintf("192.168.1.%d", i), extA, uint64(i), base))
	}
	mustIngest(t, s, trafficHour(base, aggs...), base.Add(time.Hour))
	l := mustLayer(t, s, TrafficLayerQuery{From: base, To: base.Add(time.Hour), MaxEdges: 2})
	if len(l.Edges) != 2 || l.OmittedEdges != 3 || !l.Truncated() {
		t.Fatalf("cap: %+v", l)
	}
	if l.Edges[0].Sessions != 5 || l.Edges[1].Sessions != 4 {
		t.Fatalf("cap must keep the largest edges first: %+v", l.Edges)
	}
}

// TestTrafficLayerBudgetCutsAndSaysSo: a read over its wall-clock budget
// returns what it has, marked ScanCut, not an error; a caller that gives
// up still gets its error.
func TestTrafficLayerBudgetCutsAndSaysSo(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	mustIngest(t, s, trafficHour(base, traffic(intA, extA, 1, base)), base.Add(time.Hour))
	s.layerBudget = time.Nanosecond
	l := mustLayer(t, s, layerQuery(base, base.Add(time.Hour)))
	if !l.ScanCut || !l.Truncated() {
		t.Fatalf("budget cut not reported: %+v", l)
	}
	s.layerBudget = MaxLayerDuration
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.TrafficLayer(ctx, layerQuery(base, base.Add(time.Hour))); err == nil {
		t.Fatal("a cancelled caller must get an error")
	}
}

// TestTrafficLayerReadsTwentyOneDays:the 21-day window over a full hourly
// dataset is read through the hour index, folds every hour of a key into
// one edge and stays fast.
func TestTrafficLayerReadsTwentyOneDays(t *testing.T) {
	const days, keys = 21, 40
	now := base.Add(days * 24 * time.Hour)
	c := &clock{t: now}
	s := openTest(t, c)
	// This test checks the result and the plan; the budget has its own
	// test, and the race detector slows SQLite down a lot.
	s.layerBudget = time.Minute
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	sets := `{"values":["allow-web"],"other":0}`
	for h := 0; h < days*24; h++ {
		hour := base.Add(time.Duration(h) * time.Hour).Unix()
		if _, err := tx.Exec(`INSERT INTO fwlog_hours (device_id, log_type, hour, state, reasons, dropped_keys, invalid_records,
			pages_read, records_read, row_count, observed_at, ingested_at, reduced) VALUES (?, 'traffic', ?, 'complete', '', 0, 0, 1, ?, ?, 0, 0, 0)`,
			device, hour, keys, keys); err != nil {
			t.Fatal(err)
		}
		for k := 0; k < keys; k++ {
			if _, err := tx.Exec(`INSERT INTO fwlog_traffic_hourly (device_id, hour, src, dst, proto, dst_port, action, rule_uuid,
				src_reduced, dst_reduced, sessions, bytes, first_seen, last_seen, rule_names, applications, src_zones, dst_zones)
				VALUES (?, ?, ?, ?, 'tcp', 443, 'allow', ?, 0, 0, 1, 100, ?, ?, ?, ?, ?, ?)`,
				device, hour, fmt.Sprintf("192.168.1.%d", k%20+1), fmt.Sprintf("8.8.%d.%d", h%200, k+1), uuid, hour, hour, sets, sets, sets, sets); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	plan, err := s.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+trafficLayerSQL, base.Unix(), now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	var steps []string
	for plan.Next() {
		var id, parent, unused int
		var detail string
		if err := plan.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		steps = append(steps, detail)
	}
	_ = plan.Close()
	if joined := strings.Join(steps, "\n"); !strings.Contains(joined, "INDEX fwlog_traffic_hour") {
		t.Fatalf("the layer read must use the hour index, plan:\n%s", joined)
	}

	start := time.Now()
	l := mustLayer(t, s, layerQuery(now.Add(-days*24*time.Hour), now))
	took := time.Since(start)
	t.Logf("21-day layer read over %d rows: %v", days*24*keys, took)
	if len(l.Edges) != 20 || l.Hours != days*24 {
		t.Fatalf("edges = %d, hours = %d; want 20 and %d", len(l.Edges), l.Hours, days*24)
	}
	var sessions int64
	for _, e := range l.Edges {
		sessions += e.Sessions
	}
	if sessions != days*24*keys {
		t.Fatalf("sessions = %d, want %d", sessions, days*24*keys)
	}
}
