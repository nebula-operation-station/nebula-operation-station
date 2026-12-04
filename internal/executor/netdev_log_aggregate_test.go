// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/panapi"
)

var fwlogTestHour = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

const fwlogTestUUID = "0b6f6d6e-1a2b-4c3d-8e9f-001122334455"

// fwlogAddr returns a distinct IPv4 address for i < 2^24.
func fwlogAddr(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
}

func trafficRecord(i int) panapi.LogRecord {
	return panapi.LogRecord{Time: fwlogTestHour.Add(time.Minute), Src: fwlogAddr(i), Dst: netip.MustParseAddr("192.0.2.9"),
		Proto: 6, DstPort: 443, Application: "ssl", Action: "allow", Rule: "allow-web", RuleUUID: fwlogTestUUID,
		SrcZone: "lan", DstZone: "wan", Bytes: 100, Sessions: 1}
}

func threatRecord(i int) panapi.LogRecord {
	return panapi.LogRecord{Time: fwlogTestHour.Add(time.Minute), Src: fwlogAddr(i), Dst: netip.MustParseAddr("192.0.2.9"),
		Application: "web-browsing", Action: "alert", Rule: "allow-web", SrcZone: "lan", DstZone: "wan", Sessions: 1,
		ThreatID: 39040, ThreatName: "Eicar Test File", Severity: "high", Direction: "server-to-client"}
}

func finishHour(a *fwlogAggregator) netdevcontract.FWLogHour {
	h := netdevcontract.FWLogHour{DeviceID: "pa-1", Type: a.typ, Hour: fwlogTestHour}
	a.finish(&h)
	return h
}

func TestFWLogAggregateFoldsRecordsPerKey(t *testing.T) {
	a := newFWLogAggregator(netdevcontract.FWLogTraffic)
	r1 := trafficRecord(1)
	r2 := r1
	r2.Time, r2.Sessions, r2.Bytes, r2.Application = fwlogTestHour.Add(50*time.Minute), 3, 900, "web-browsing"
	r3 := r1
	r3.DstPort = 80 // another key
	for _, r := range []panapi.LogRecord{r1, r2, r3} {
		if !a.add(r) {
			t.Fatal("record refused")
		}
	}
	h := finishHour(a)
	if len(h.Traffic) != 2 || h.DroppedKeys != 0 {
		t.Fatalf("%+v", h.Traffic)
	}
	g := h.Traffic[0]
	if g.Sessions != 4 || g.Bytes != 1000 || g.DstPort != 443 || g.Protocol != "tcp" || g.RuleUUID != fwlogTestUUID ||
		!g.FirstSeen.Equal(r1.Time) || !g.LastSeen.Equal(r2.Time) ||
		strings.Join(g.Applications.Values, ",") != "ssl,web-browsing" || g.RuleNames.Values[0] != "allow-web" {
		t.Fatalf("aggregate %+v", g)
	}
	if err := netdevcontract.ValidateFWLogHour(h); err != nil {
		t.Fatal(err)
	}
}

func TestFWLogAggregateBoundsSets(t *testing.T) {
	a := newFWLogAggregator(netdevcontract.FWLogThreat)
	for i := range netdevcontract.MaxFWLogAttrValues + 3 {
		r := threatRecord(1)
		r.ThreatName = fmt.Sprintf("name-%d", i)
		r.Severity = netdevcontract.FWLogSeverities()[i%5]
		if !a.add(r) {
			t.Fatal("refused")
		}
	}
	h := finishHour(a)
	g := h.Threats[0]
	if len(g.ThreatNames.Values) != netdevcontract.MaxFWLogAttrValues || g.ThreatNames.Other != 3 ||
		len(g.Severities) != 5 || len(g.Directions) != 1 || g.Sessions != 11 {
		t.Fatalf("%+v", g)
	}
	if err := netdevcontract.ValidateFWLogHour(h); err != nil {
		t.Fatal(err)
	}
}

func TestFWLogAggregateRefusesForeignRecords(t *testing.T) {
	a := newFWLogAggregator(netdevcontract.FWLogTraffic)
	r := trafficRecord(1)
	r.Action = "alert"
	if a.add(r) {
		t.Fatal("threat action accepted on a traffic hour")
	}
	r = trafficRecord(1)
	r.RuleUUID = "x"
	if a.add(r) || a.keys() != 0 || a.charged != 0 {
		t.Fatal("malformed uuid admitted")
	}
}

// TestFWLogKeyCapKeepsTopBySessions: an hour of more than one page of
// records (several pages) reaches the key cap; every distinct key is kept until the
// end, so a key that is small early and large overall is kept, and ties
// are broken by the canonical key order.
func TestFWLogKeyCapKeepsTopBySessions(t *testing.T) {
	a := newFWLogAggregator(netdevcontract.FWLogTraffic)
	n := netdevcontract.MaxFWLogKeysPerHour + netdevcontract.FWLogPageRecords
	late := n + 1 // the key that grows late
	r := trafficRecord(late)
	if !a.add(r) {
		t.Fatal("refused")
	}
	for i := range n {
		r := trafficRecord(i)
		r.Sessions = 2
		if !a.add(r) {
			t.Fatalf("record %d refused", i)
		}
	}
	for range 5 {
		if !a.add(trafficRecord(late)) {
			t.Fatal("refused")
		}
	}
	h := finishHour(a)
	if len(h.Traffic) != netdevcontract.MaxFWLogKeysPerHour || h.DroppedKeys != uint64(n+1-netdevcontract.MaxFWLogKeysPerHour) {
		t.Fatalf("kept %d dropped %d", len(h.Traffic), h.DroppedKeys)
	}
	if h.Traffic[0].Src != fwlogAddr(late) || h.Traffic[0].Sessions != 6 {
		t.Fatalf("late key not first: %+v", h.Traffic[0])
	}
	// Ties (2 sessions each): the lowest addresses in canonical order win.
	if h.Traffic[1].Src != fwlogAddr(0) || h.Traffic[len(h.Traffic)-1].Src != fwlogAddr(netdevcontract.MaxFWLogKeysPerHour-2) {
		t.Fatalf("tie break: %v .. %v", h.Traffic[1].Src, h.Traffic[len(h.Traffic)-1].Src)
	}
	h.Reasons = []netdevcontract.FWLogReason{netdevcontract.FWLogReasonKeyCap}
	if err := netdevcontract.ValidateFWLogHour(h); err != nil {
		t.Fatal(err)
	}
}

func TestFWLogAggregateIsDeterministic(t *testing.T) {
	run := func() netdevcontract.FWLogHour {
		a := newFWLogAggregator(netdevcontract.FWLogThreat)
		for i := range netdevcontract.MaxFWLogKeysPerHour + 100 {
			r := threatRecord(i % 30011)
			r.ThreatID = uint64(i % 7)
			a.add(r)
		}
		return finishHour(a)
	}
	x, y := run(), run()
	if fmt.Sprint(x) != fmt.Sprint(y) {
		t.Fatal("selection differs between runs")
	}
}

func heapInUse() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// shortValue returns a fresh value of 16 bytes (as a parser would allocate).
func shortValue(prefix byte, i int) string { return fmt.Sprintf("%c%015d", prefix, i) }

// TestFWLogWorkingKeysWithShortValuesFitTheBudget: 100,000 distinct keys
// with one value of at most 16 bytes in each set (5 per threat key) stay
// inside MaxFWLogWorkingBytes, the 100,001st key is refused by
// MaxFWLogWorkingKeys, and the measured heap growth stays below the charged
// total (spec 09 v31-09-03).
func TestFWLogWorkingKeysWithShortValuesFitTheBudget(t *testing.T) {
	for _, typ := range []netdevcontract.FWLogType{netdevcontract.FWLogTraffic, netdevcontract.FWLogThreat} {
		t.Run(string(typ), func(t *testing.T) {
			before := heapInUse()
			a := newFWLogAggregator(typ)
			for i := range netdevcontract.MaxFWLogWorkingKeys {
				r := trafficRecord(i)
				if typ == netdevcontract.FWLogThreat {
					r = threatRecord(i)
					r.ThreatName = shortValue('t', i)
				}
				r.Rule, r.Application, r.SrcZone, r.DstZone = shortValue('r', i), shortValue('a', i), shortValue('s', i), shortValue('d', i)
				if !a.add(r) {
					t.Fatalf("key %d refused at %d bytes charged", i, a.charged)
				}
			}
			if a.charged > netdevcontract.MaxFWLogWorkingBytes {
				t.Fatalf("charged %d over budget", a.charged)
			}
			if a.add(trafficRecord(netdevcontract.MaxFWLogWorkingKeys + 1)) {
				t.Fatal("key beyond MaxFWLogWorkingKeys admitted")
			}
			growth := heapInUse() - before
			if int64(growth) >= a.charged {
				t.Fatalf("heap grew %d bytes, charged only %d", growth, a.charged)
			}
			t.Logf("%s: %d keys, charged %d, heap growth %d", typ, a.keys(), a.charged, growth)
			runtime.KeepAlive(a)
		})
	}
}

// TestFWLogManyShortValuesReachMemoryCap: 100,000 keys with 32 short values
// each (8 per set) do not fit; the aggregator refuses before the budget is
// passed and changes nothing for the refused record.
func TestFWLogManyShortValuesReachMemoryCap(t *testing.T) {
	a := newFWLogAggregator(netdevcontract.FWLogTraffic)
	stopped := false
	for i := 0; i < netdevcontract.MaxFWLogWorkingKeys && !stopped; i++ {
		for v := range netdevcontract.MaxFWLogAttrValues {
			r := trafficRecord(i)
			r.Rule, r.Application = shortValue('r', v), shortValue('a', v)
			r.SrcZone, r.DstZone = shortValue('s', v), shortValue('d', v)
			keys, charged := a.keys(), a.charged
			if !a.add(r) {
				if a.keys() != keys || a.charged != charged {
					t.Fatal("refused record changed the working set")
				}
				stopped = true
				break
			}
		}
	}
	if !stopped {
		t.Fatal("no memory cap")
	}
	if a.charged > netdevcontract.MaxFWLogWorkingBytes {
		t.Fatalf("charged %d", a.charged)
	}
}

// TestFWLogMaxLengthValuesReachMemoryCap: keys with 8 maximum-length values
// per set reach the cap instead of growing memory, and the heap growth up
// to the cap stays below the charged total.
func TestFWLogMaxLengthValuesReachMemoryCap(t *testing.T) {
	long := func(c byte, v int) string {
		s := fmt.Sprintf("%c%d", c, v)
		return s + strings.Repeat("x", netdevcontract.MaxFWLogTextBytes-len(s))
	}
	before := heapInUse()
	a := newFWLogAggregator(netdevcontract.FWLogThreat)
	stopped := false
	for i := 0; i < netdevcontract.MaxFWLogWorkingKeys && !stopped; i++ {
		for v := range netdevcontract.MaxFWLogAttrValues {
			r := threatRecord(i)
			r.Rule, r.Application, r.SrcZone, r.DstZone, r.ThreatName = long('r', v), long('a', v), long('s', v), long('d', v), long('t', v)
			if !a.add(r) {
				stopped = true
				break
			}
		}
	}
	if !stopped {
		t.Fatal("no memory cap")
	}
	growth := heapInUse() - before
	if int64(growth) >= a.charged {
		t.Fatalf("heap grew %d bytes, charged only %d", growth, a.charged)
	}
	t.Logf("%d keys, charged %d, heap growth %d", a.keys(), a.charged, growth)
	runtime.KeepAlive(a)
	h := finishHour(a)
	h.Reasons = []netdevcontract.FWLogReason{netdevcontract.FWLogReasonMemoryCap}
	if err := netdevcontract.ValidateFWLogHour(h); err != nil {
		t.Fatal(err)
	}
}
