// SPDX-License-Identifier: AGPL-3.0-or-later

package netdevcontract

import (
	"cmp"
	"net/netip"
	"slices"
	"time"
)

// Firewall log aggregates (ADR 0012 D5, spec 09 v31-09-01 and v31-09-03,
// spec 03 v31-03-02; ticket NS-12). The executor reads one UTC hour of
// PAN-OS traffic or threat logs, keeps only the allowlisted fields of each
// record, aggregates them per key and hands on nothing else. This file is
// the contract of that output: its limits, closed value sets and the
// validation the executor applies before the result leaves it and the
// server applies again before storing it.

// Firewall log limits. Values marked *spec choice* in spec 09 are fixed
// there; FWLogPageRecords is the nlogs value, below the PAN-OS nlogs
// maximum of 5,000 (*verify* in NS-03) so that a full page fits the ND-09
// XML element limit.
const (
	// MaxFWLogKeysPerHour bounds the aggregate keys kept per device, log
	// type and hour. Over it the top keys by sessions are kept and the hour
	// is incomplete with reason key_cap.
	MaxFWLogKeysPerHour = 20000
	// MaxFWLogPagesPerHour bounds the log jobs (pages) one call runs for its
	// hour.
	MaxFWLogPagesPerHour = 20
	// FWLogPageRecords is the nlogs value of every page: the most records
	// one log job returns. It is chosen so that a full page stays well
	// inside the ND-09 response limit of MaxXMLElements = 500,000 elements:
	// a real PAN-OS traffic or threat entry has about 100 to 130 child
	// elements; we assume at most FWLogMaxEntryElements = 180 (room for
	// future fields) and keep a reserve factor of 2, so
	// 500,000 / (180 × 2) = 1,388, rounded down to 1,250. A full page is
	// then at most 1,250 × 180 = 225,000 elements plus a few envelope
	// elements, 45 % of the limit (and about 25 % with real 130-element
	// entries). Spec 09 allows nlogs up to 5,000; the smaller page lowers
	// the records per hour to MaxFWLogPagesPerHour × 1,250 = 25,000, still
	// above MaxFWLogKeysPerHour so that key_cap stays reachable, and a
	// busier hour is marked incomplete (nlogs_cap) instead of failing with
	// xml_limit.
	FWLogPageRecords = 1250
	// FWLogMaxEntryElements is the assumed upper bound of XML elements in
	// one PAN-OS log entry (including the entry element) that
	// FWLogPageRecords is sized against.
	FWLogMaxEntryElements = 180
	// MaxFWLogWorkingKeys bounds the distinct keys one call holds before
	// the top-by-sessions selection: one key per record at most.
	MaxFWLogWorkingKeys = MaxFWLogPagesPerHour * FWLogPageRecords
	// MaxFWLogWorkingBytes is the fixed byte budget of one call's working
	// set (spec 09 v31-09-03), accounted with the two charges below.
	MaxFWLogWorkingBytes = 64 << 20
	// FWLogKeyChargeBytes is charged for every distinct key.
	FWLogKeyChargeBytes = 256
	// FWLogValueChargeBytes is charged, plus the value's byte length, for
	// every value when it first enters a key's bounded set.
	FWLogValueChargeBytes = 64
	// MaxFWLogAttrValues bounds the values of one bounded set of one key;
	// further distinct values are counted as "other".
	MaxFWLogAttrValues = 8
	// MaxFWLogTextBytes bounds application, rule, zone and threat names.
	MaxFWLogTextBytes = MaxLabelBytes
	// MaxPANOSLogResponseBytes caps one log job result page at transport
	// and in the parser.
	MaxPANOSLogResponseBytes = 32 << 20
	// MaxFWLogHourAge is the oldest hour a log read may name: the 30-day
	// aggregate retention (spec 07 v31-07-01).
	MaxFWLogHourAge = 30 * 24 * time.Hour
)

// FWLogType is the log type of a firewall log read.
type FWLogType string

// Firewall log types. The set is closed.
const (
	FWLogTraffic FWLogType = "traffic"
	FWLogThreat  FWLogType = "threat"
)

// FWLogReason is one reason an hour is incomplete (spec 03 v31-03-02).
type FWLogReason string

// Incomplete reasons. The set is closed; an hour may carry several.
const (
	FWLogReasonKeyCap         FWLogReason = "key_cap"
	FWLogReasonNlogsCap       FWLogReason = "nlogs_cap"
	FWLogReasonInvalidRecords FWLogReason = "invalid_records"
	FWLogReasonJobFailed      FWLogReason = "job_failed"
	FWLogReasonMemoryCap      FWLogReason = "memory_cap"
	// FWLogReasonBudgetExhausted marks an hour the lease budget cut before the
	// last page (spec 07 v34-07-01); it is never re-read automatically.
	FWLogReasonBudgetExhausted FWLogReason = "budget_exhausted"
)

var fwLogReasons = []FWLogReason{FWLogReasonBudgetExhausted, FWLogReasonInvalidRecords, FWLogReasonJobFailed, FWLogReasonKeyCap,
	FWLogReasonMemoryCap, FWLogReasonNlogsCap}

// FWLogReasons returns the closed set of incomplete reasons in canonical
// (sorted) order.
func FWLogReasons() []FWLogReason { return slices.Clone(fwLogReasons) }

// Closed value sets of the minimised fields (spec 09 v31-09-01; the device
// spellings are *verify* in NS-03). A record with any other value is
// invalid.
var (
	fwLogTrafficActions = []string{"allow", "deny", "drop", "drop-icmp", "reset-both", "reset-client", "reset-server"}
	fwLogThreatActions  = []string{"alert", "allow", "block-ip", "deny", "drop", "drop-all-packets", "reset-both",
		"reset-client", "reset-server", "sinkhole"}
	fwLogSeverities = []string{"informational", "low", "medium", "high", "critical"}
	fwLogDirections = []string{"client-to-server", "server-to-client"}
)

// ValidFWLogAction reports whether a is an action of log type t.
func ValidFWLogAction(t FWLogType, a string) bool {
	switch t {
	case FWLogTraffic:
		return slices.Contains(fwLogTrafficActions, a)
	case FWLogThreat:
		return slices.Contains(fwLogThreatActions, a)
	}
	return false
}

// FWLogActions returns the closed action set of log type t in canonical
// (sorted) order, nil for an unknown type.
func FWLogActions(t FWLogType) []string {
	switch t {
	case FWLogTraffic:
		return slices.Clone(fwLogTrafficActions)
	case FWLogThreat:
		return slices.Clone(fwLogThreatActions)
	}
	return nil
}

// FWLogSeverities returns the threat severities, lowest first.
func FWLogSeverities() []string { return slices.Clone(fwLogSeverities) }

// FWLogDirections returns the threat directions.
func FWLogDirections() []string { return slices.Clone(fwLogDirections) }

// fwLogProtocolNames maps the protocol numbers with a canonical name.
var fwLogProtocolNames = map[uint8]string{1: "icmp", 6: "tcp", 17: "udp", 58: "icmp6"}

// FWLogProtocolName returns the canonical protocol text of protocol number
// p: tcp, udp, icmp, icmp6, or the decimal number.
func FWLogProtocolName(p uint8) string {
	if n, ok := fwLogProtocolNames[p]; ok {
		return n
	}
	return itoa(uint64(p))
}

// ParseFWLogProtocol maps a protocol text from the closed set (tcp, udp,
// icmp, icmp6, or a decimal 0-255 without leading zeros) to its number.
func ParseFWLogProtocol(s string) (uint8, bool) {
	for n, name := range fwLogProtocolNames {
		if s == name {
			return n, true
		}
	}
	if s == "" || len(s) > 3 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	v := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		v = v*10 + int(s[i]-'0')
	}
	if v > 255 {
		return 0, false
	}
	return uint8(v), true
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

// ValidFWLogText reports whether s is a non-empty printable UTF-8 name
// within MaxFWLogTextBytes (application, rule, zone, threat name).
func ValidFWLogText(s string) bool { return s != "" && validText(s, MaxFWLogTextBytes) }

// ValidFWLogRuleUUID reports whether s is a UUID in canonical lowercase
// 8-4-4-4-12 form.
func ValidFWLogRuleUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// CanonicalFWLogAddr parses s as an IP address in the form the store keeps:
// no zone, IPv4-mapped IPv6 unmapped. It reports false for anything else.
func CanonicalFWLogAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// FWLogAttrSet is a bounded set of one non-key field of one aggregate: at
// most MaxFWLogAttrValues distinct values in first-seen order; Other counts
// the records whose value was not kept because the set was full.
type FWLogAttrSet struct {
	Values []string `json:"values"`
	Other  uint64   `json:"other"`
}

// FWTrafficAggregate is one traffic key of one hour.
type FWTrafficAggregate struct {
	Src          netip.Addr   `json:"src"`
	Dst          netip.Addr   `json:"dst"`
	Protocol     string       `json:"protocol"`
	DstPort      uint16       `json:"dst_port"`
	Action       string       `json:"action"`
	RuleUUID     string       `json:"rule_uuid"`
	Sessions     uint64       `json:"sessions"`
	Bytes        uint64       `json:"bytes"`
	FirstSeen    time.Time    `json:"first_seen"`
	LastSeen     time.Time    `json:"last_seen"`
	RuleNames    FWLogAttrSet `json:"rule_names"`
	Applications FWLogAttrSet `json:"applications"`
	SrcZones     FWLogAttrSet `json:"src_zones"`
	DstZones     FWLogAttrSet `json:"dst_zones"`
}

// FWThreatAggregate is one threat key of one hour. Severities and
// Directions hold values of the closed sets only.
type FWThreatAggregate struct {
	Src          netip.Addr   `json:"src"`
	Dst          netip.Addr   `json:"dst"`
	ThreatID     uint64       `json:"threat_id"`
	Action       string       `json:"action"`
	Sessions     uint64       `json:"sessions"`
	Bytes        uint64       `json:"bytes"`
	FirstSeen    time.Time    `json:"first_seen"`
	LastSeen     time.Time    `json:"last_seen"`
	RuleNames    FWLogAttrSet `json:"rule_names"`
	Applications FWLogAttrSet `json:"applications"`
	SrcZones     FWLogAttrSet `json:"src_zones"`
	DstZones     FWLogAttrSet `json:"dst_zones"`
	ThreatNames  FWLogAttrSet `json:"threat_names"`
	Severities   []string     `json:"severities"`
	Directions   []string     `json:"directions"`
}

// FWLogHour is the result of one log read: one device, log type and UTC
// hour. Reasons is empty exactly when the hour is complete.
type FWLogHour struct {
	DeviceID string    `json:"device_id"`
	Type     FWLogType `json:"type"`
	Hour     time.Time `json:"hour"`
	// Reasons is sorted and free of repeats.
	Reasons []FWLogReason `json:"reasons"`
	// DroppedKeys counts the keys the key cap removed.
	DroppedKeys uint64 `json:"dropped_keys"`
	// InvalidRecords counts the records dropped by a field check or a time
	// outside the hour.
	InvalidRecords uint64 `json:"invalid_records"`
	// PagesRead counts the pages (log jobs) whose records were read,
	// including a page memory_cap stopped in.
	PagesRead int `json:"pages_read"`
	// RecordsRead counts the records seen, valid or not.
	RecordsRead uint64 `json:"records_read"`
	// StopPageRecords is, for memory_cap, the number of records seen on the
	// page that stopped; the records of unread pages are unknown.
	StopPageRecords int `json:"stop_page_records"`
	// Exactly the list of Type is set (it may be empty).
	Traffic []FWTrafficAggregate `json:"traffic,omitempty"`
	Threats []FWThreatAggregate  `json:"threats,omitempty"`
}

// Incomplete reports whether the hour carries at least one reason.
func (h FWLogHour) Incomplete() bool { return len(h.Reasons) > 0 }

// ValidFWLogHourStart reports whether t is the start of a UTC hour.
func ValidFWLogHourStart(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC && t.Equal(t.Truncate(time.Hour)) && t.Nanosecond() == 0
}

// FWLogHourFromUnix returns the UTC time of Unix seconds sec and whether
// it is the start of a UTC hour after the epoch (the hour of a log read
// request).
func FWLogHourFromUnix(sec int64) (time.Time, bool) {
	if sec <= 0 {
		return time.Time{}, false
	}
	t := time.Unix(sec, 0).UTC()
	return t, ValidFWLogHourStart(t)
}

// CheckFWLogHourRequest checks that hour names a completed UTC hour no
// older than MaxFWLogHourAge at now (spec 07 v31-07-01).
func CheckFWLogHourRequest(hour, now time.Time) bool {
	if !ValidFWLogHourStart(hour) {
		return false
	}
	end := hour.Add(time.Hour)
	return !end.After(now) && !hour.Before(now.Add(-MaxFWLogHourAge))
}

// ValidateFWLogHour checks h against the contract: identity, closed sets,
// caps, field forms, canonical order of the reasons, counts consistent
// with the reasons and every aggregate time inside the hour.
func ValidateFWLogHour(h FWLogHour) error {
	var p problems
	if !ValidDeviceID(h.DeviceID) {
		p.add("device_id malformed")
	}
	if !ValidFWLogHourStart(h.Hour) {
		p.add("hour is not the start of a UTC hour")
	}
	switch h.Type {
	case FWLogTraffic:
		if h.Threats != nil {
			p.add("traffic hour carries threat aggregates")
		}
	case FWLogThreat:
		if h.Traffic != nil {
			p.add("threat hour carries traffic aggregates")
		}
	default:
		p.add("unknown log type")
	}
	for i, r := range h.Reasons {
		if !slices.Contains(fwLogReasons, r) {
			p.add("unknown incomplete reason")
		}
		if i > 0 && cmp.Compare(h.Reasons[i-1], r) >= 0 {
			p.add("incomplete reasons not sorted or repeated")
		}
	}
	has := func(r FWLogReason) bool { return slices.Contains(h.Reasons, r) }
	if (h.DroppedKeys > 0) != has(FWLogReasonKeyCap) {
		p.add("dropped key count and key_cap disagree")
	}
	if (h.InvalidRecords > 0) != has(FWLogReasonInvalidRecords) {
		p.add("invalid record count and invalid_records disagree")
	}
	if h.StopPageRecords != 0 && !has(FWLogReasonMemoryCap) {
		p.add("stop page records without memory_cap")
	}
	if h.PagesRead < 0 || h.PagesRead > MaxFWLogPagesPerHour || h.StopPageRecords < 0 || h.StopPageRecords > FWLogPageRecords {
		p.add("page counts out of range")
	}
	if h.RecordsRead > uint64(MaxFWLogWorkingKeys) || h.InvalidRecords > h.RecordsRead {
		p.add("record counts out of range")
	}
	p.count("traffic aggregates", len(h.Traffic), MaxFWLogKeysPerHour)
	p.count("threat aggregates", len(h.Threats), MaxFWLogKeysPerHour)
	end := h.Hour.Add(time.Hour)
	inHour := func(first, last time.Time) bool {
		return !first.Before(h.Hour) && !last.Before(first) && last.Before(end)
	}
	seenT := map[fwTrafficKey]bool{}
	for _, a := range h.Traffic {
		k := fwTrafficKey{a.Src, a.Dst, a.Protocol, a.DstPort, a.Action, a.RuleUUID}
		if seenT[k] {
			p.add("traffic key repeated")
		}
		seenT[k] = true
		checkFWAddrs(&p, a.Src, a.Dst)
		if n, ok := ParseFWLogProtocol(a.Protocol); !ok || FWLogProtocolName(n) != a.Protocol {
			p.add("traffic protocol not canonical")
		}
		if !ValidFWLogAction(FWLogTraffic, a.Action) {
			p.add("traffic action unknown")
		}
		if !ValidFWLogRuleUUID(a.RuleUUID) {
			p.add("traffic rule_uuid malformed")
		}
		if a.Sessions == 0 || !inHour(a.FirstSeen, a.LastSeen) {
			p.add("traffic sessions or times invalid")
		}
		for _, s := range []FWLogAttrSet{a.RuleNames, a.Applications, a.SrcZones, a.DstZones} {
			checkFWAttrSet(&p, s)
		}
	}
	seenH := map[fwThreatKey]bool{}
	for _, a := range h.Threats {
		k := fwThreatKey{a.Src, a.Dst, a.ThreatID, a.Action}
		if seenH[k] {
			p.add("threat key repeated")
		}
		seenH[k] = true
		checkFWAddrs(&p, a.Src, a.Dst)
		if !ValidFWLogAction(FWLogThreat, a.Action) {
			p.add("threat action unknown")
		}
		if a.Sessions == 0 || !inHour(a.FirstSeen, a.LastSeen) {
			p.add("threat sessions or times invalid")
		}
		for _, s := range []FWLogAttrSet{a.RuleNames, a.Applications, a.SrcZones, a.DstZones, a.ThreatNames} {
			checkFWAttrSet(&p, s)
		}
		checkFWClosedSet(&p, "severity", a.Severities, fwLogSeverities)
		checkFWClosedSet(&p, "direction", a.Directions, fwLogDirections)
	}
	return p.err()
}

type fwTrafficKey struct {
	src, dst netip.Addr
	proto    string
	port     uint16
	action   string
	uuid     string
}

type fwThreatKey struct {
	src, dst netip.Addr
	id       uint64
	action   string
}

func checkFWAddrs(p *problems, as ...netip.Addr) {
	for _, a := range as {
		if !a.IsValid() || a.Zone() != "" || a.Is4In6() {
			p.add("address not canonical")
		}
	}
}

func checkFWAttrSet(p *problems, s FWLogAttrSet) {
	p.count("set values", len(s.Values), MaxFWLogAttrValues)
	for i, v := range s.Values {
		if !ValidFWLogText(v) {
			p.add("set value is not a valid name")
		}
		if slices.Contains(s.Values[:i], v) {
			p.add("set value repeated")
		}
	}
}

func checkFWClosedSet(p *problems, what string, vs, allowed []string) {
	for i, v := range vs {
		if !slices.Contains(allowed, v) || slices.Contains(vs[:i], v) {
			p.add("%s unknown or repeated", what)
		}
	}
}
