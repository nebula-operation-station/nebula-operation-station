// SPDX-License-Identifier: AGPL-3.0-or-later

package netdevcollect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

// Firewall log reads (ADR 0012 D5, NS-13). The collector reads each
// completed UTC hour of a PAN-OS device's traffic and threat logs once
// through the executor's typed log reads (NS-12) and spools the minimised
// aggregates as one file per device, log type and hour. The server side is
// FWLogImporter (fwlog_import.go) and internal/fwlogstore.

// Spool read names of the two log reads.
const (
	// ReadPANOSLogTraffic is the hourly PAN-OS traffic log aggregate read.
	ReadPANOSLogTraffic = "panos_log_traffic_hourly"
	// ReadPANOSLogThreat is the hourly PAN-OS threat log aggregate read.
	ReadPANOSLogThreat = "panos_log_threat_hourly"
)

// MaxFWLogSpoolBytes bounds the payload of one spooled log hour. The
// executor's response is at most 64 MiB of protobuf (its MaxResponseSize);
// the JSON form of the same aggregates is larger by its field names, so the
// limit leaves room of one half on top.
const MaxFWLogSpoolBytes = 96 << 20

// fwlogSpoolType maps the log read names to their log type.
var fwlogSpoolType = map[string]netdevcontract.FWLogType{
	ReadPANOSLogTraffic: netdevcontract.FWLogTraffic,
	ReadPANOSLogThreat:  netdevcontract.FWLogThreat,
}

// fwlogReads maps the executor log reads to their spool read names.
var fwlogReads = map[pb.NetDeviceRead]string{
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_LOG_TRAFFIC_HOURLY: ReadPANOSLogTraffic,
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_LOG_THREAT_HOURLY:  ReadPANOSLogThreat,
}

// fwlogReadOrder is the fixed order the two log reads of an hour run in.
var fwlogReadOrder = []pb.NetDeviceRead{
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_LOG_TRAFFIC_HOURLY,
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_LOG_THREAT_HOURLY,
}

// IsFWLogSpoolName reports whether a well-formed spool file name holds a
// firewall log hour.
func IsFWLogSpoolName(name string) bool {
	n, err := parseSpoolName(name)
	if err != nil {
		return false
	}
	_, ok := fwlogSpoolType[n.read]
	return ok
}

// fwlogReasonNames maps the executor's incomplete reasons to the contract.
var fwlogReasonNames = map[pb.NetDevFWLogReason]netdevcontract.FWLogReason{
	pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_KEY_CAP:          netdevcontract.FWLogReasonKeyCap,
	pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_NLOGS_CAP:        netdevcontract.FWLogReasonNlogsCap,
	pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_INVALID_RECORDS:  netdevcontract.FWLogReasonInvalidRecords,
	pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_JOB_FAILED:       netdevcontract.FWLogReasonJobFailed,
	pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_MEMORY_CAP:       netdevcontract.FWLogReasonMemoryCap,
	pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_BUDGET_EXHAUSTED: netdevcontract.FWLogReasonBudgetExhausted,
}

// errFWLogPayload marks a log payload that does not convert or validate.
var errFWLogPayload = errors.New("netdevcollect: invalid firewall log payload")

// fwlogHourFromPB converts the executor's log hour of one device and type to
// the contract form and validates it. Any value outside the contract fails;
// nothing is repaired.
func fwlogHourFromPB(deviceID string, t netdevcontract.FWLogType, m *pb.NetDevFWLogHour) (netdevcontract.FWLogHour, error) {
	hour, ok := netdevcontract.FWLogHourFromUnix(m.GetHourUnix())
	if !ok {
		return netdevcontract.FWLogHour{}, fmt.Errorf("%w: hour", errFWLogPayload)
	}
	h := netdevcontract.FWLogHour{DeviceID: deviceID, Type: t, Hour: hour, Reasons: []netdevcontract.FWLogReason{},
		DroppedKeys: m.GetDroppedKeys(), InvalidRecords: m.GetInvalidRecords(), PagesRead: int(m.GetPagesRead()),
		RecordsRead: m.GetRecordsRead(), StopPageRecords: int(m.GetStopPageRecords())}
	for _, r := range m.GetReasons() {
		name, ok := fwlogReasonNames[r]
		if !ok {
			return netdevcontract.FWLogHour{}, fmt.Errorf("%w: reason", errFWLogPayload)
		}
		h.Reasons = append(h.Reasons, name)
	}
	addrs := func(src, dst string) (netip.Addr, netip.Addr, error) {
		s, ok1 := netdevcontract.CanonicalFWLogAddr(src)
		d, ok2 := netdevcontract.CanonicalFWLogAddr(dst)
		if !ok1 || !ok2 {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("%w: address", errFWLogPayload)
		}
		return s, d, nil
	}
	switch t {
	case netdevcontract.FWLogTraffic:
		if len(m.GetThreats()) > 0 {
			return netdevcontract.FWLogHour{}, fmt.Errorf("%w: threat aggregates in a traffic hour", errFWLogPayload)
		}
		h.Traffic = make([]netdevcontract.FWTrafficAggregate, 0, len(m.GetTraffic()))
		for _, a := range m.GetTraffic() {
			src, dst, err := addrs(a.GetSrc(), a.GetDst())
			if err != nil {
				return netdevcontract.FWLogHour{}, err
			}
			if a.GetDstPort() > 65535 {
				return netdevcontract.FWLogHour{}, fmt.Errorf("%w: port", errFWLogPayload)
			}
			out := netdevcontract.FWTrafficAggregate{Src: src, Dst: dst}
			out.Protocol, out.DstPort, out.Action, out.RuleUUID = a.GetProtocol(), uint16(a.GetDstPort()), a.GetAction(), a.GetRuleUuid()
			out.Sessions, out.Bytes = a.GetSessions(), a.GetBytes()
			out.FirstSeen, out.LastSeen = time.Unix(a.GetFirstSeenUnix(), 0).UTC(), time.Unix(a.GetLastSeenUnix(), 0).UTC()
			out.RuleNames, out.Applications = attrFromPB(a.GetRuleNames()), attrFromPB(a.GetApplications())
			out.SrcZones, out.DstZones = attrFromPB(a.GetSrcZones()), attrFromPB(a.GetDstZones())
			h.Traffic = append(h.Traffic, out)
		}
	case netdevcontract.FWLogThreat:
		if len(m.GetTraffic()) > 0 {
			return netdevcontract.FWLogHour{}, fmt.Errorf("%w: traffic aggregates in a threat hour", errFWLogPayload)
		}
		h.Threats = make([]netdevcontract.FWThreatAggregate, 0, len(m.GetThreats()))
		for _, a := range m.GetThreats() {
			src, dst, err := addrs(a.GetSrc(), a.GetDst())
			if err != nil {
				return netdevcontract.FWLogHour{}, err
			}
			h.Threats = append(h.Threats, netdevcontract.FWThreatAggregate{
				Src: src, Dst: dst, ThreatID: a.GetThreatId(), Action: a.GetAction(),
				Sessions: a.GetSessions(), Bytes: a.GetBytes(),
				FirstSeen: time.Unix(a.GetFirstSeenUnix(), 0).UTC(), LastSeen: time.Unix(a.GetLastSeenUnix(), 0).UTC(),
				RuleNames: attrFromPB(a.GetRuleNames()), Applications: attrFromPB(a.GetApplications()),
				SrcZones: attrFromPB(a.GetSrcZones()), DstZones: attrFromPB(a.GetDstZones()),
				ThreatNames: attrFromPB(a.GetThreatNames()),
				Severities:  append([]string{}, a.GetSeverities()...),
				Directions:  append([]string{}, a.GetDirections()...),
			})
		}
	default:
		return netdevcontract.FWLogHour{}, fmt.Errorf("%w: log type", errFWLogPayload)
	}
	if err := netdevcontract.ValidateFWLogHour(h); err != nil {
		return netdevcontract.FWLogHour{}, fmt.Errorf("%w: %w", errFWLogPayload, err)
	}
	return h, nil
}

func attrFromPB(s *pb.NetDevFWLogAttrSet) netdevcontract.FWLogAttrSet {
	return netdevcontract.FWLogAttrSet{Values: append([]string{}, s.GetValues()...), Other: s.GetOther()}
}

// DecodeFWLogHour strictly decodes a spooled log hour: one JSON object of
// the contract form, no unknown field, no trailing data, then the full
// contract validation (spec 09 v31-09-01: the server revalidates every
// spooled aggregate before writing it).
func DecodeFWLogHour(payload []byte) (netdevcontract.FWLogHour, error) {
	var h netdevcontract.FWLogHour
	if len(payload) > MaxFWLogSpoolBytes {
		return h, fmt.Errorf("%w: payload over the limit", errFWLogPayload)
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		return netdevcontract.FWLogHour{}, fmt.Errorf("%w: decode", errFWLogPayload)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return netdevcontract.FWLogHour{}, fmt.Errorf("%w: trailing data", errFWLogPayload)
	}
	h.Hour = h.Hour.UTC()
	if h.Reasons == nil {
		h.Reasons = []netdevcontract.FWLogReason{}
	}
	if err := netdevcontract.ValidateFWLogHour(h); err != nil {
		return netdevcontract.FWLogHour{}, fmt.Errorf("%w: %w", errFWLogPayload, err)
	}
	return h, nil
}
