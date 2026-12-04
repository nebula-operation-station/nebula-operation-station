// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"cmp"
	"encoding/hex"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/panapi"
)

// Firewall log aggregation in the executor (ADR 0012 D5, spec 09 v31-09-01
// and v31-09-03; NS-12).
//
// The aggregator receives only minimised records (panapi.ParseLogPage
// decodes nothing outside the allowlist) and folds them per key. It keeps
// every distinct key of the call until the last page; the top-by-sessions
// selection (MaxFWLogKeysPerHour) runs once, in finish, over all of them,
// so the kept set is exact. The working set is bounded by
// MaxFWLogWorkingKeys and by the fixed MaxFWLogWorkingBytes budget, charged
// deterministically before a key or a set value is admitted: a record that
// would exceed either is not admitted at all and the caller stops reading
// (memory_cap).

// Indices of the bounded sets in fwlogAcc.sets.
const (
	fwlogSetRule = iota
	fwlogSetApp
	fwlogSetSrcZone
	fwlogSetDstZone
	fwlogSetThreatName
	fwlogSets
)

// fwlogTrafficKey is the traffic aggregate key. Action and protocol are
// stored as small codes, the rule UUID as bytes, so the key is compact.
type fwlogTrafficKey struct {
	src, dst netip.Addr
	uuid     [16]byte
	port     uint16
	proto    uint8
	action   uint8
}

// fwlogThreatKey is the threat aggregate key.
type fwlogThreatKey struct {
	src, dst netip.Addr
	id       uint64
	action   uint8
}

// fwlogAttr is one bounded set: at most MaxFWLogAttrValues values in
// first-seen order and the count of records whose value was not kept.
type fwlogAttr struct {
	vals  []string
	other uint64
}

// fwlogAcc accumulates one key.
type fwlogAcc struct {
	sessions, bytes uint64
	first, last     int64
	sets            [fwlogSets]fwlogAttr
	// severity and direction bit sets (threats only): closed-set values,
	// covered by the key charge.
	sev, dir uint8
}

// fwlogAggregator holds the working set of one log read call.
type fwlogAggregator struct {
	typ     netdevcontract.FWLogType
	actions []string
	traffic map[fwlogTrafficKey]*fwlogAcc
	threats map[fwlogThreatKey]*fwlogAcc
	// charged is the accounted working set in bytes.
	charged int64
	// budget is MaxFWLogWorkingBytes; only tests lower it.
	budget int64
}

func newFWLogAggregator(t netdevcontract.FWLogType) *fwlogAggregator {
	a := &fwlogAggregator{typ: t, actions: netdevcontract.FWLogActions(t), budget: netdevcontract.MaxFWLogWorkingBytes}
	if t == netdevcontract.FWLogTraffic {
		a.traffic = map[fwlogTrafficKey]*fwlogAcc{}
	} else {
		a.threats = map[fwlogThreatKey]*fwlogAcc{}
	}
	return a
}

// keys returns the number of distinct keys held.
func (a *fwlogAggregator) keys() int { return len(a.traffic) + len(a.threats) }

// recordSets returns the set values of r in fwlogAcc.sets order.
func (a *fwlogAggregator) recordSets(r *panapi.LogRecord) [fwlogSets]string {
	s := [fwlogSets]string{r.Rule, r.Application, r.SrcZone, r.DstZone, ""}
	if a.typ == netdevcontract.FWLogThreat {
		s[fwlogSetThreatName] = r.ThreatName
	}
	return s
}

// valueCharge is the charge of a value entering a set.
func valueCharge(v string) int64 { return netdevcontract.FWLogValueChargeBytes + int64(len(v)) }

// add admits one minimised record. It returns false, and changes nothing,
// when the record is not of the aggregator's form or admitting it would
// exceed MaxFWLogWorkingKeys or MaxFWLogWorkingBytes.
func (a *fwlogAggregator) add(r panapi.LogRecord) bool {
	action, ok := slices.BinarySearch(a.actions, r.Action)
	if !ok {
		return false
	}
	var acc *fwlogAcc
	var tk fwlogTrafficKey
	var hk fwlogThreatKey
	if a.typ == netdevcontract.FWLogTraffic {
		tk = fwlogTrafficKey{src: r.Src, dst: r.Dst, port: r.DstPort, proto: r.Proto, action: uint8(action)}
		if n, err := hex.Decode(tk.uuid[:], uuidHex(r.RuleUUID)); err != nil || n != len(tk.uuid) {
			return false
		}
		acc = a.traffic[tk]
	} else {
		hk = fwlogThreatKey{src: r.Src, dst: r.Dst, id: r.ThreatID, action: uint8(action)}
		acc = a.threats[hk]
	}
	sets := a.recordSets(&r)
	nsets := 4
	if a.typ == netdevcontract.FWLogThreat {
		nsets = fwlogSets
	}

	// Charge first, admit after: nothing changes if the record does not fit.
	var charge int64
	if acc == nil {
		if a.keys() >= netdevcontract.MaxFWLogWorkingKeys {
			return false
		}
		charge = netdevcontract.FWLogKeyChargeBytes
		for i := range nsets {
			charge += valueCharge(sets[i])
		}
	} else {
		for i := range nsets {
			s := &acc.sets[i]
			if len(s.vals) < netdevcontract.MaxFWLogAttrValues && !slices.Contains(s.vals, sets[i]) {
				charge += valueCharge(sets[i])
			}
		}
	}
	if a.charged+charge > min(a.budget, netdevcontract.MaxFWLogWorkingBytes) {
		return false
	}
	a.charged += charge

	ts := r.Time.Unix()
	if acc == nil {
		acc = &fwlogAcc{first: ts, last: ts}
		if a.typ == netdevcontract.FWLogTraffic {
			a.traffic[tk] = acc
		} else {
			a.threats[hk] = acc
		}
	}
	acc.sessions = addSat(acc.sessions, r.Sessions)
	acc.bytes = addSat(acc.bytes, r.Bytes)
	acc.first, acc.last = min(acc.first, ts), max(acc.last, ts)
	for i := range nsets {
		s := &acc.sets[i]
		switch {
		case slices.Contains(s.vals, sets[i]):
		case len(s.vals) < netdevcontract.MaxFWLogAttrValues:
			s.vals = append(s.vals, sets[i])
		default:
			s.other = addSat(s.other, 1)
		}
	}
	if a.typ == netdevcontract.FWLogThreat {
		acc.sev |= bitOf(netdevcontract.FWLogSeverities(), r.Severity)
		acc.dir |= bitOf(netdevcontract.FWLogDirections(), r.Direction)
	}
	return true
}

// uuidHex returns the 32 hex digits of a canonical UUID, nil otherwise.
func uuidHex(s string) []byte {
	if !netdevcontract.ValidFWLogRuleUUID(s) {
		return nil
	}
	out := make([]byte, 0, 32)
	for i := 0; i < len(s); i++ {
		if s[i] != '-' {
			out = append(out, s[i])
		}
	}
	return out
}

func formatUUID(u [16]byte) string {
	h := hex.EncodeToString(u[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func addSat(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

func bitOf(set []string, v string) uint8 {
	if i := slices.Index(set, v); i >= 0 && i < 8 {
		return 1 << i
	}
	return 0
}

func bitsToValues(set []string, bits uint8) []string {
	var out []string
	for i, v := range set {
		if i < 8 && bits&(1<<i) != 0 {
			out = append(out, v)
		}
	}
	return out
}

func attrSet(s fwlogAttr) netdevcontract.FWLogAttrSet {
	return netdevcontract.FWLogAttrSet{Values: slices.Clone(s.vals), Other: s.other}
}

func compareTrafficKeys(x, y fwlogTrafficKey) int {
	return cmp.Or(x.src.Compare(y.src), x.dst.Compare(y.dst), cmp.Compare(x.proto, y.proto), cmp.Compare(x.port, y.port),
		cmp.Compare(x.action, y.action), slices.Compare(x.uuid[:], y.uuid[:]))
}

func compareThreatKeys(x, y fwlogThreatKey) int {
	return cmp.Or(x.src.Compare(y.src), x.dst.Compare(y.dst), cmp.Compare(x.id, y.id), cmp.Compare(x.action, y.action))
}

// finish runs the top-by-sessions selection over every key held and fills
// h's aggregates and DroppedKeys. Ties are broken by the canonical key
// order, so the result is deterministic. The order of the output is the
// selection order.
func (a *fwlogAggregator) finish(h *netdevcontract.FWLogHour) {
	at := func(ts int64) time.Time { return time.Unix(ts, 0).UTC() }
	if a.typ == netdevcontract.FWLogTraffic {
		type kv struct {
			k fwlogTrafficKey
			v *fwlogAcc
		}
		all := make([]kv, 0, len(a.traffic))
		for k, v := range a.traffic {
			all = append(all, kv{k, v})
		}
		slices.SortFunc(all, func(x, y kv) int {
			return cmp.Or(cmp.Compare(y.v.sessions, x.v.sessions), compareTrafficKeys(x.k, y.k))
		})
		if n := len(all); n > netdevcontract.MaxFWLogKeysPerHour {
			h.DroppedKeys = uint64(n - netdevcontract.MaxFWLogKeysPerHour)
			all = all[:netdevcontract.MaxFWLogKeysPerHour]
		}
		h.Traffic = make([]netdevcontract.FWTrafficAggregate, 0, len(all))
		for _, e := range all {
			h.Traffic = append(h.Traffic, netdevcontract.FWTrafficAggregate{
				Src: e.k.src, Dst: e.k.dst, Protocol: netdevcontract.FWLogProtocolName(e.k.proto), DstPort: e.k.port,
				Action: a.actions[e.k.action], RuleUUID: formatUUID(e.k.uuid), Sessions: e.v.sessions, Bytes: e.v.bytes,
				FirstSeen: at(e.v.first), LastSeen: at(e.v.last),
				RuleNames: attrSet(e.v.sets[fwlogSetRule]), Applications: attrSet(e.v.sets[fwlogSetApp]),
				SrcZones: attrSet(e.v.sets[fwlogSetSrcZone]), DstZones: attrSet(e.v.sets[fwlogSetDstZone]),
			})
		}
		return
	}
	type kv struct {
		k fwlogThreatKey
		v *fwlogAcc
	}
	all := make([]kv, 0, len(a.threats))
	for k, v := range a.threats {
		all = append(all, kv{k, v})
	}
	slices.SortFunc(all, func(x, y kv) int {
		return cmp.Or(cmp.Compare(y.v.sessions, x.v.sessions), compareThreatKeys(x.k, y.k))
	})
	if n := len(all); n > netdevcontract.MaxFWLogKeysPerHour {
		h.DroppedKeys = uint64(n - netdevcontract.MaxFWLogKeysPerHour)
		all = all[:netdevcontract.MaxFWLogKeysPerHour]
	}
	h.Threats = make([]netdevcontract.FWThreatAggregate, 0, len(all))
	for _, e := range all {
		h.Threats = append(h.Threats, netdevcontract.FWThreatAggregate{
			Src: e.k.src, Dst: e.k.dst, ThreatID: e.k.id, Action: a.actions[e.k.action], Sessions: e.v.sessions,
			Bytes: e.v.bytes, FirstSeen: at(e.v.first), LastSeen: at(e.v.last),
			RuleNames: attrSet(e.v.sets[fwlogSetRule]), Applications: attrSet(e.v.sets[fwlogSetApp]),
			SrcZones: attrSet(e.v.sets[fwlogSetSrcZone]), DstZones: attrSet(e.v.sets[fwlogSetDstZone]),
			ThreatNames: attrSet(e.v.sets[fwlogSetThreatName]),
			Severities:  bitsToValues(netdevcontract.FWLogSeverities(), e.v.sev),
			Directions:  bitsToValues(netdevcontract.FWLogDirections(), e.v.dir),
		})
	}
}
