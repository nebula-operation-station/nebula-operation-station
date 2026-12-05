// SPDX-License-Identifier: AGPL-3.0-or-later

package fwlogstore

import (
	"context"
	"database/sql"
	"fmt"
	"math"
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

// TestLayerIndexMigrationUpgradesStore: a store at schema version 2 gets
// the covering layer index on open, and its rows read the same.
func TestLayerIndexMigrationUpgradesStore(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	dir := filepath.Join(t.TempDir(), "fwlog")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "fwlog.db")
	s, err := Open(path, Options{Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	mustIngest(t, s, trafficHour(base, traffic(intA, extA, 3, base)), base.Add(time.Hour))
	if _, err := s.db.Exec(`DROP INDEX fwlog_traffic_layer; PRAGMA user_version = 2`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path, Options{Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'fwlog_traffic_layer'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("layer index after upgrade: %d (%v)", n, err)
	}
	l := mustLayer(t, s, layerQuery(base, base.Add(time.Hour)))
	if e, ok := findEdge(l, addr(intA), netip.Addr{}, "allow"); !ok || e.Sessions != 3 {
		t.Fatalf("read after upgrade: %+v", l)
	}
}

// TestTrafficLayerCompactsKeysLargestFirstAndCountsOnce: past the key cap
// the largest keys so far stay, and every left-out key is counted once,
// also when several devices logged it.
func TestTrafficLayerCompactsKeysLargestFirstAndCountsOnce(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	s.layerKeys = 4
	// Sessions of the keys from 192.168.1.1 to 192.168.1.6.
	sessions := []uint64{4, 3, 5, 6, 2, 1}
	var aggs []netdevcontract.FWTrafficAggregate
	for i, n := range sessions {
		aggs = append(aggs, traffic(fmt.Sprintf("192.168.1.%d", i+1), extA, n, base))
	}
	mustIngest(t, s, trafficHour(base, aggs...), base.Add(time.Hour))
	second := trafficHour(base, aggs...)
	second.DeviceID = "fw-2"
	mustIngest(t, s, second, base.Add(time.Hour))

	// The rows arrive in the order of the backward index scan (newest
	// hour first, then device and address text descending): fw-2 with
	// .6 (1), .5 (2), .4 (6) and .3 (5) fills the cap, .2 compacts it to
	// the two largest so far (.4 and .3) and leaves out .6 and .5, then
	// .2 (3) and .1 (4) are added. fw-1 logs all six again; its rows of
	// the left-out keys are skipped, not counted again.
	l := mustLayer(t, s, layerQuery(base, base.Add(time.Hour)))
	if l.OmittedEdges != 2 || !l.Truncated() || l.ScanCut {
		t.Fatalf("left-out keys must be counted once each: %+v", l)
	}
	want := []int64{6, 5, 4, 3}
	if len(l.Edges) != len(want) {
		t.Fatalf("edges: %+v", l.Edges)
	}
	for i, e := range l.Edges {
		if e.Sessions != 2*want[i] || len(e.Devices) != 2 {
			t.Fatalf("edge %d: %+v, want %d sessions from 2 devices", i, e, 2*want[i])
		}
	}
}

// TestTrafficLayerStopsAtLeftOutKeyBound: when the remembered left-out keys
// reach their bound, the read stops and says so.
func TestTrafficLayerStopsAtLeftOutKeyBound(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	s.layerKeys = 2
	var aggs []netdevcontract.FWTrafficAggregate
	for i := 1; i <= 40; i++ {
		aggs = append(aggs, traffic(fmt.Sprintf("192.168.1.%d", i), extA, uint64(i), base))
	}
	mustIngest(t, s, trafficHour(base, aggs...), base.Add(time.Hour))
	l := mustLayer(t, s, layerQuery(base, base.Add(time.Hour)))
	if !l.ScanCut || l.OmittedEdges != layerOmittedFactor*2 || len(l.Edges) > 2 {
		t.Fatalf("left-out bound: %+v", l)
	}
}

// Volume of the 21-day test. NS-12 caps a stored hour at
// netdevcontract.MaxFWLogKeysPerHour = 20,000 keys (src, dst, proto, port,
// action, rule) per device; a homelab firewall logs far fewer, and no lab
// figure is recorded yet (NS-03). layerTestKeysPerHour (layer_bound_test.go)
// is 1,000 keys per hour (5 % of the cap, a busy lab): 21 days × 24 h ×
// 1,000 = 504,000 rows. 70 % of the keys go to external addresses that
// change every hour, given in full for the newest 7 days and as /24
// prefixes before (Q2 reduction), so grouping by the raw address keeps
// about 258,000 groups while the folded layer has 156 edges. Under the
// race detector the volume is a tenth (layer_bound_race_test.go).
const (
	layerTestDays = 21
	layerTestRows = layerTestDays * 24 * layerTestKeysPerHour
	// layerTestRelativeBound bounds the layer read as a multiple of one
	// plain read of the same rows (every column the layer needs, no
	// window, no order, no fold) on the same machine, so the bound holds
	// on a slow CI runner and under the race detector alike. Measured on
	// the development host (Go 1.27.3, 2026-12-05): the layer read is
	// 1.2 to 1.4 times the plain read; the previous read (GROUP BY of the
	// raw addresses over the non-covering hour index, then the fold) took
	// 3.1 times without and 3.8 times with the race detector for its SQL
	// alone, before any fold.
	layerTestRelativeBound = 2.5
)

// timeMin runs f twice and returns the shorter duration, to damp noise.
func timeMin(t *testing.T, f func()) time.Duration {
	t.Helper()
	best := time.Duration(math.MaxInt64)
	for range 2 {
		start := time.Now()
		f()
		best = min(best, time.Since(start))
	}
	return best
}

// plainRead reads every row of the traffic table once with the columns of
// trafficLayerSQL and returns the row count.
func plainRead(t *testing.T, s *Store) int {
	t.Helper()
	rows, err := s.db.Query(`SELECT device_id, hour, src_reduced, src, dst_reduced, dst, action, rule_uuid, rule_names, sessions, bytes
		FROM fwlog_traffic_hourly NOT INDEXED`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var dev, src, dst, action, rule, names sql.RawBytes
	var hour, srcRed, dstRed, sessions, bytes int64
	n := 0
	for rows.Next() {
		if err := rows.Scan(&dev, &hour, &srcRed, &src, &dstRed, &dst, &action, &rule, &names, &sessions, &bytes); err != nil {
			t.Fatal(err)
		}
		n++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return n
}

// fillLayerTraffic stores hours × keys traffic rows of device fw-1 ending
// at now, generated inside SQLite (an insert per row from Go would take
// longer than the read under test). Key j of every hour goes from
// 192.168.1.(j%60+1) to an internal 192.168.2.x for j%10 < 3, otherwise
// to an external address; j%7 == 0 is denied; the rule is j%20.
func fillLayerTraffic(t *testing.T, s *Store, hours, keys int, now time.Time) {
	t.Helper()
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	first := now.Add(-time.Duration(hours) * time.Hour).Unix()
	reducedBefore := now.Add(-7 * 24 * time.Hour).Unix()
	if _, err := tx.Exec(`WITH RECURSIVE h(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM h WHERE i < ?)
		INSERT INTO fwlog_hours (device_id, log_type, hour, state, reasons, dropped_keys, invalid_records,
			pages_read, records_read, row_count, observed_at, ingested_at, reduced)
		SELECT ?, 'traffic', ?+i*3600, 'complete', '', 0, 0, 1, ?, ?, 0, 0, (?+i*3600 < ?) FROM h`,
		hours-1, device, first, keys, keys, first, reducedBefore); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`WITH RECURSIVE h(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM h WHERE i < ?),
		k(j) AS (SELECT 0 UNION ALL SELECT j+1 FROM k WHERE j < ?),
		r(hour, red, j) AS (SELECT ?+i*3600, (?+i*3600 < ?), j FROM h, k)
		INSERT INTO fwlog_traffic_hourly (device_id, hour, src, dst, proto, dst_port, action, rule_uuid,
			src_reduced, dst_reduced, sessions, bytes, first_seen, last_seen, rule_names, applications, src_zones, dst_zones)
		SELECT ?, hour, '192.168.1.' || (j % 60 + 1),
			CASE WHEN j % 10 < 3 THEN '192.168.2.' || (j % 40 + 1)
			     WHEN red THEN '8.' || ((hour / 3600) % 200) || '.' || (j % 250) || '.0/24'
			     ELSE '8.' || ((hour / 3600) % 200) || '.' || (j % 250) || '.' || (j / 250 % 250 + 1) END,
			'tcp', j, CASE WHEN j % 7 = 0 THEN 'deny' ELSE 'allow' END, printf('rule-%02d', j % 20),
			0, CASE WHEN j % 10 < 3 THEN 0 ELSE red END, 1, 100, hour, hour,
			printf('{"values":["rule-%02d"],"other":0}', j % 20), '{"values":["ssl"],"other":0}',
			'{"values":["trust"],"other":0}', '{"values":["untrust"],"other":0}'
		FROM r`, hours-1, keys-1, first, first, reducedBefore, device); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// layerTestEdges returns the folded edges fillLayerTraffic produces.
func layerTestEdges(keys int) map[layerKey]bool {
	out := make(map[layerKey]bool)
	for j := range keys {
		k := layerKey{src: addr(fmt.Sprintf("192.168.1.%d", j%60+1)), action: "allow", ruleUUID: fmt.Sprintf("rule-%02d", j%20)}
		if j%10 < 3 {
			k.dst = addr(fmt.Sprintf("192.168.2.%d", j%40+1))
		}
		if j%7 == 0 {
			k.action = "deny"
		}
		out[k] = true
	}
	return out
}

// TestTrafficLayerReadsTwentyOneDays: the 21-day window over a realistic
// lab volume is answered from the covering index that SQLite picks on its
// own (no INDEXED BY), with no sort; every hour of a key folds into one
// edge, and the read stays inside layerTestBound (layer_bound_test.go).
func TestTrafficLayerReadsTwentyOneDays(t *testing.T) {
	now := base.Add(layerTestDays * 24 * time.Hour)
	c := &clock{t: now}
	s := openTest(t, c)
	// A budget cut would turn a slow read into a short ScanCut result;
	// this test measures the whole read instead (the budget has its own
	// test).
	s.layerBudget = time.Hour
	fillLayerTraffic(t, s, layerTestDays*24, layerTestKeysPerHour, now)
	ctx := context.Background()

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
	joined := strings.Join(steps, "\n")
	if strings.Contains(trafficLayerSQL, "INDEXED BY") || !strings.Contains(joined, "USING COVERING INDEX fwlog_traffic_layer (hour>? AND hour<?)") {
		t.Fatalf("the layer read must range over the covering index of its own choice, plan:\n%s", joined)
	}
	if strings.Contains(joined, "TEMP B-TREE") {
		t.Fatalf("the layer read must not sort, plan:\n%s", joined)
	}

	plain := timeMin(t, func() {
		if n := plainRead(t, s); n != layerTestRows {
			t.Fatalf("plain read: %d rows, want %d", n, layerTestRows)
		}
	})
	var l TrafficLayer
	took := timeMin(t, func() { l = mustLayer(t, s, layerQuery(now.Add(-layerTestDays*24*time.Hour), now)) })
	bound := time.Duration(layerTestRelativeBound * float64(plain))
	t.Logf("21-day layer read over %d rows: %v; plain read %v, relative bound %v, absolute bound %v", layerTestRows, took, plain, bound, layerTestAbsoluteBound)
	if took > bound {
		t.Errorf("21-day layer read over %d rows took %v, more than %.1f × the plain read of %v", layerTestRows, took, layerTestRelativeBound, plain)
	}
	if layerTestAbsoluteBound > 0 && took > layerTestAbsoluteBound {
		t.Errorf("21-day layer read over %d rows took %v, more than its budget %v", layerTestRows, took, layerTestAbsoluteBound)
	}
	want := layerTestEdges(layerTestKeysPerHour)
	if len(l.Edges) != len(want) || l.Hours != layerTestDays*24 || l.Truncated() {
		t.Fatalf("edges = %d, hours = %d, truncated %v; want %d, %d, false", len(l.Edges), l.Hours, l.Truncated(), len(want), layerTestDays*24)
	}
	var sessions int64
	for _, e := range l.Edges {
		if !want[layerKey{src: e.Src, dst: e.Dst, action: e.Action, ruleUUID: e.RuleUUID}] {
			t.Fatalf("unexpected edge %+v", e)
		}
		if len(e.RuleNames) != 1 || e.RuleNames[0] != e.RuleUUID || e.RuleNamesOther != 0 {
			t.Fatalf("rule names of %+v", e)
		}
		sessions += e.Sessions
	}
	if sessions != layerTestRows {
		t.Fatalf("sessions = %d, want %d", sessions, layerTestRows)
	}
}
