// SPDX-License-Identifier: AGPL-3.0-or-later

package netdevcontract

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

var testFWHour = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

func validTrafficHour() FWLogHour {
	return FWLogHour{DeviceID: "pa-1", Type: FWLogTraffic, Hour: testFWHour, PagesRead: 1, RecordsRead: 3,
		Traffic: []FWTrafficAggregate{{
			Src: netip.MustParseAddr("10.0.0.5"), Dst: netip.MustParseAddr("2001:db8::1"), Protocol: "tcp", DstPort: 443,
			Action: "allow", RuleUUID: "0b6f6d6e-1a2b-4c3d-8e9f-001122334455", Sessions: 3, Bytes: 1200,
			FirstSeen: testFWHour.Add(time.Minute), LastSeen: testFWHour.Add(59 * time.Minute),
			RuleNames: FWLogAttrSet{Values: []string{"allow-web"}}, Applications: FWLogAttrSet{Values: []string{"ssl"}},
			SrcZones: FWLogAttrSet{Values: []string{"lan"}}, DstZones: FWLogAttrSet{Values: []string{"wan"}},
		}}}
}

func validThreatHour() FWLogHour {
	return FWLogHour{DeviceID: "pa-1", Type: FWLogThreat, Hour: testFWHour, PagesRead: 1, RecordsRead: 1,
		Threats: []FWThreatAggregate{{
			Src: netip.MustParseAddr("10.0.0.5"), Dst: netip.MustParseAddr("192.0.2.9"), ThreatID: 39040, Action: "reset-both",
			Sessions: 1, FirstSeen: testFWHour, LastSeen: testFWHour, ThreatNames: FWLogAttrSet{Values: []string{"Eicar Test File"}},
			Severities: []string{"medium"}, Directions: []string{"server-to-client"},
		}}}
}

func TestValidateFWLogHourAcceptsValidHours(t *testing.T) {
	for _, h := range []FWLogHour{validTrafficHour(), validThreatHour(),
		{DeviceID: "pa-1", Type: FWLogTraffic, Hour: testFWHour, Reasons: []FWLogReason{FWLogReasonJobFailed}},
		{DeviceID: "pa-1", Type: FWLogTraffic, Hour: testFWHour, Reasons: []FWLogReason{FWLogReasonBudgetExhausted, FWLogReasonJobFailed}}} {
		if err := ValidateFWLogHour(h); err != nil {
			t.Fatalf("valid hour refused: %v", err)
		}
	}
}

func TestValidateFWLogHourRefusesContractViolations(t *testing.T) {
	cases := map[string]func(*FWLogHour){
		"hour not aligned":   func(h *FWLogHour) { h.Hour = h.Hour.Add(time.Second) },
		"hour not UTC":       func(h *FWLogHour) { h.Hour = h.Hour.In(time.FixedZone("x", 3600)) },
		"bad device":         func(h *FWLogHour) { h.DeviceID = "../x" },
		"unknown type":       func(h *FWLogHour) { h.Type = "url" },
		"mixed lists":        func(h *FWLogHour) { h.Threats = []FWThreatAggregate{} },
		"unknown reason":     func(h *FWLogHour) { h.Reasons = []FWLogReason{"partial"} },
		"unsorted reasons":   func(h *FWLogHour) { h.Reasons = []FWLogReason{FWLogReasonNlogsCap, FWLogReasonJobFailed} },
		"unsorted budget":    func(h *FWLogHour) { h.Reasons = []FWLogReason{FWLogReasonJobFailed, FWLogReasonBudgetExhausted} },
		"repeated reason":    func(h *FWLogHour) { h.Reasons = []FWLogReason{FWLogReasonJobFailed, FWLogReasonJobFailed} },
		"dropped no reason":  func(h *FWLogHour) { h.DroppedKeys = 1 },
		"key_cap no count":   func(h *FWLogHour) { h.Reasons = []FWLogReason{FWLogReasonKeyCap} },
		"invalid no reason":  func(h *FWLogHour) { h.InvalidRecords = 1 },
		"stop page no cap":   func(h *FWLogHour) { h.StopPageRecords = 2 },
		"too many pages":     func(h *FWLogHour) { h.PagesRead = MaxFWLogPagesPerHour + 1 },
		"mapped address":     func(h *FWLogHour) { h.Traffic[0].Src = netip.MustParseAddr("::ffff:10.0.0.5") },
		"zoned address":      func(h *FWLogHour) { h.Traffic[0].Dst = netip.MustParseAddr("fe80::1%eth0") },
		"protocol not canon": func(h *FWLogHour) { h.Traffic[0].Protocol = "6" },
		"protocol unknown":   func(h *FWLogHour) { h.Traffic[0].Protocol = "sctp" },
		"action unknown":     func(h *FWLogHour) { h.Traffic[0].Action = "alert" },
		"uuid upper":         func(h *FWLogHour) { h.Traffic[0].RuleUUID = strings.ToUpper(h.Traffic[0].RuleUUID) },
		"zero sessions":      func(h *FWLogHour) { h.Traffic[0].Sessions = 0 },
		"time after hour":    func(h *FWLogHour) { h.Traffic[0].LastSeen = h.Hour.Add(time.Hour) },
		"time before hour":   func(h *FWLogHour) { h.Traffic[0].FirstSeen = h.Hour.Add(-time.Second) },
		"set too large": func(h *FWLogHour) {
			h.Traffic[0].Applications.Values = strings.Fields("a b c d e f g h i")
		},
		"set value repeated": func(h *FWLogHour) { h.Traffic[0].SrcZones.Values = []string{"lan", "lan"} },
		"set value control":  func(h *FWLogHour) { h.Traffic[0].RuleNames.Values = []string{"a\x00b"} },
		"set value long": func(h *FWLogHour) {
			h.Traffic[0].RuleNames.Values = []string{strings.Repeat("r", MaxFWLogTextBytes+1)}
		},
		"key repeated": func(h *FWLogHour) { h.Traffic = append(h.Traffic, h.Traffic[0]) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			h := validTrafficHour()
			mutate(&h)
			if err := ValidateFWLogHour(h); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
	threat := map[string]func(*FWThreatAggregate){
		"severity unknown":  func(a *FWThreatAggregate) { a.Severities = []string{"severe"} },
		"direction unknown": func(a *FWThreatAggregate) { a.Directions = []string{"both"} },
		"action unknown":    func(a *FWThreatAggregate) { a.Action = "drop-icmp" },
	}
	for name, mutate := range threat {
		t.Run(name, func(t *testing.T) {
			h := validThreatHour()
			mutate(&h.Threats[0])
			if err := ValidateFWLogHour(h); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
}

func TestValidateFWLogHourKeyCapIsOverLimit(t *testing.T) {
	h := validTrafficHour()
	base := h.Traffic[0]
	h.Traffic = make([]FWTrafficAggregate, 0, MaxFWLogKeysPerHour+1)
	for i := range MaxFWLogKeysPerHour + 1 {
		a := base
		a.DstPort = uint16(i % 65536)
		a.Src = netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		h.Traffic = append(h.Traffic, a)
	}
	if err := ValidateFWLogHour(h); !errors.Is(err, ErrOverLimit) {
		t.Fatalf("over-cap hour: %v", err)
	}
}

func TestFWLogProtocolCanonicalForms(t *testing.T) {
	for in, want := range map[string]string{"tcp": "tcp", "udp": "udp", "icmp": "icmp", "icmp6": "icmp6",
		"6": "tcp", "17": "udp", "0": "0", "255": "255", "47": "47"} {
		n, ok := ParseFWLogProtocol(in)
		if !ok || FWLogProtocolName(n) != want {
			t.Errorf("%q -> %d %v %q", in, n, ok, FWLogProtocolName(n))
		}
	}
	for _, in := range []string{"", "256", "06", "TCP", "-1", "1000", "sctp", " 6"} {
		if _, ok := ParseFWLogProtocol(in); ok {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestFWLogHourFromUnix(t *testing.T) {
	if h, ok := FWLogHourFromUnix(testFWHour.Unix()); !ok || !h.Equal(testFWHour) || h.Location() != time.UTC {
		t.Fatalf("%v %v", h, ok)
	}
	for _, sec := range []int64{0, -3600, testFWHour.Unix() + 1, testFWHour.Unix() + 1800} {
		if _, ok := FWLogHourFromUnix(sec); ok {
			t.Errorf("%d accepted", sec)
		}
	}
}

func TestCheckFWLogHourRequest(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 30, 0, 0, time.UTC)
	for _, tc := range []struct {
		hour time.Time
		ok   bool
	}{
		{time.Date(2026, 12, 4, 11, 0, 0, 0, time.UTC), true},
		{time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC), false}, // not completed
		{time.Date(2026, 12, 4, 11, 0, 1, 0, time.UTC), false},
		{time.Date(2026, 12, 4, 11, 0, 0, 1, time.UTC), false},
		{now.Add(-MaxFWLogHourAge).Truncate(time.Hour), false},
		{now.Add(-MaxFWLogHourAge).Truncate(time.Hour).Add(time.Hour), true},
		{time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC), false},
		{time.Time{}, false},
	} {
		if got := CheckFWLogHourRequest(tc.hour, now); got != tc.ok {
			t.Errorf("%v: %v, want %v", tc.hour, got, tc.ok)
		}
	}
}

func TestFWLogActionSetsAreSortedAndClosed(t *testing.T) {
	for _, typ := range []FWLogType{FWLogTraffic, FWLogThreat} {
		as := FWLogActions(typ)
		if len(as) == 0 || !slices.IsSorted(as) {
			t.Fatalf("%s actions not sorted: %v", typ, as)
		}
		for _, a := range as {
			if !ValidFWLogAction(typ, a) {
				t.Fatalf("%s %s", typ, a)
			}
		}
		as[0] = "commit"
		if ValidFWLogAction(typ, "commit") {
			t.Fatal("closed set mutated through FWLogActions")
		}
	}
	if FWLogActions("url") != nil || len(FWLogSeverities()) > 8 || len(FWLogDirections()) > 8 {
		t.Fatal("closed sets do not fit the aggregator bit sets")
	}
}

func TestFWLogLimitsMatchSpec(t *testing.T) {
	// MaxFWLogWorkingKeys is MaxFWLogPagesPerHour × nlogs (spec 09); with
	// nlogs at its spec maximum of 5,000 that is 100,000, with the smaller
	// page sized for ND-09 it is less.
	if MaxFWLogKeysPerHour != 20000 || MaxFWLogPagesPerHour != 20 ||
		MaxFWLogWorkingKeys != MaxFWLogPagesPerHour*FWLogPageRecords || MaxFWLogWorkingKeys > 100000 ||
		MaxFWLogWorkingBytes != 64<<20 || FWLogKeyChargeBytes != 256 || FWLogValueChargeBytes != 64 ||
		MaxFWLogAttrValues != 8 || FWLogPageRecords > 5000 || FWLogPageRecords < 1 {
		t.Fatal("firewall log limits differ from spec 09 v31-09-01/v31-09-03")
	}
	if MaxFWLogWorkingKeys <= MaxFWLogKeysPerHour {
		t.Fatal("pages × nlogs does not exceed MaxFWLogKeysPerHour: key_cap would be unreachable")
	}
}

// TestFWLogFullPageFitsXMLElementLimit checks the sizing of
// FWLogPageRecords: a full page of entries with FWLogMaxEntryElements
// elements each, plus the reply envelope, uses at most half of the ND-09
// element limit.
func TestFWLogFullPageFitsXMLElementLimit(t *testing.T) {
	const envelope = 16 // response, result, job and its children, log, logs
	if FWLogMaxEntryElements < 130 {
		t.Fatalf("assumed entry size %d is below a real PAN-OS entry (about 100 to 130 elements)", FWLogMaxEntryElements)
	}
	if full := FWLogPageRecords*FWLogMaxEntryElements + envelope; 2*full > MaxXMLElements {
		t.Fatalf("full log page has %d elements, more than half of MaxXMLElements %d", full, MaxXMLElements)
	}
}
