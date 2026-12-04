// SPDX-License-Identifier: AGPL-3.0-or-later

package panapi

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
)

// PAN-OS log queries (ADR 0012 D5, spec 07 v31-07-01, spec 09 v31-09-01;
// ticket NS-12).
//
// A log read is an asynchronous job: a type=log query enqueues it and
// returns a job ID, a type=log action=get request polls it until it is
// finished and then carries the records. Every query is built here from
// the log type, the UTC hour and the page number alone: the time window,
// nlogs, skip and direction are fixed, and no caller supplies a filter,
// query, xpath or field list.
//
// ParseLogPage decodes only the fields on the spec 09 allowlist. Every
// other element of a log entry (source and destination user and every
// other User-ID field, URLs, URL categories, file names and hashes, packet
// capture IDs, X-Forwarded-For, host names, endpoint serials, session IDs,
// NAT addresses and ports, ...) is skipped by the decoder and never
// becomes a Go value, so it cannot reach a result, a log line or an error.
// Field names and the time format are *verify* in NS-03.

// logTimeLayout is the PAN-OS log time format. The device clock is taken
// to be UTC (*verify* in NS-03); a record outside the requested hour is
// invalid either way, never moved into another hour.
const logTimeLayout = "2006/01/02 15:04:05"

// maxLogJobIDDigits bounds a job ID.
const maxLogJobIDDigits = 19

// Sentinel errors of the log parser. None repeats device text.
var (
	// ErrInvalidLog is returned for a well-formed log reply NOS refuses:
	// no or more than one job, a job ID other than the requested one, an
	// unknown job status, a record count over nlogs or one that disagrees
	// with the entries.
	ErrInvalidLog = errors.New("panapi: invalid log job reply")
	// ErrLogJobFailed is returned when the device reports the log job as
	// failed.
	ErrLogJobFailed = errors.New("panapi: log job failed")
)

// LogQueryRequest builds the fixed query of page page (0-based) of the
// hour starting at hour for log type t. The hour must be the start of a
// UTC hour and page below MaxFWLogPagesPerHour; the page is a record
// offset of page × FWLogPageRecords into the same fixed query.
func LogQueryRequest(t netdevcontract.FWLogType, hour time.Time, page int) (Request, error) {
	if t != netdevcontract.FWLogTraffic && t != netdevcontract.FWLogThreat {
		return Request{}, fmt.Errorf("%w: unknown log type", ErrInvalidRequest)
	}
	if !netdevcontract.ValidFWLogHourStart(hour) {
		return Request{}, fmt.Errorf("%w: log hour is not the start of a UTC hour", ErrInvalidRequest)
	}
	if page < 0 || page >= netdevcontract.MaxFWLogPagesPerHour {
		return Request{}, fmt.Errorf("%w: log page out of range", ErrInvalidRequest)
	}
	from := hour.Format(logTimeLayout)
	to := hour.Add(time.Hour - time.Second).Format(logTimeLayout)
	v := url.Values{
		"type":     {"log"},
		"log-type": {string(t)},
		"query":    {"(time_generated geq '" + from + "') and (time_generated leq '" + to + "')"},
		"nlogs":    {strconv.Itoa(netdevcontract.FWLogPageRecords)},
		"skip":     {strconv.Itoa(page * netdevcontract.FWLogPageRecords)},
		"dir":      {"forward"},
	}
	return Request{label: "log-query", typ: "log", form: v.Encode(), maxBytes: MaxOtherResponseBytes}, nil
}

// LogResultRequest builds the poll of log job id (type=log, action=get).
func LogResultRequest(id uint64) (Request, error) {
	if id == 0 {
		return Request{}, fmt.Errorf("%w: log job ID 0", ErrInvalidRequest)
	}
	v := url.Values{"type": {"log"}, "action": {"get"}, "job-id": {strconv.FormatUint(id, 10)}}
	return Request{label: "log-result", typ: "log", form: v.Encode(),
		maxBytes: int64(netdevcontract.MaxPANOSLogResponseBytes)}, nil
}

// LogRecord is one minimised log record: only the allowlisted fields of
// spec 09, validated. Threat fields are zero for a traffic record; Proto
// and DstPort are zero for a threat record.
type LogRecord struct {
	Time        time.Time
	Src, Dst    netip.Addr
	Proto       uint8
	DstPort     uint16
	Application string
	Action      string
	Rule        string
	RuleUUID    string
	SrcZone     string
	DstZone     string
	Bytes       uint64
	Sessions    uint64
	ThreatID    uint64
	ThreatName  string
	Severity    string
	Direction   string
}

// LogPage is one poll of a log job. Done is false while the job runs;
// then Records and the counts are empty. Seen counts the entries of a
// finished job, valid or not; Invalid counts those that failed a field
// check or lay outside the hour and were dropped.
type LogPage struct {
	Done    bool
	Records []LogRecord
	Seen    int
	Invalid int
}

// xml allowlist of the log replies. Single-valued fields are slices so a
// repetition is detected.
type (
	xmlLogEnqueue struct {
		Result []struct {
			Job []string `xml:"job"`
		} `xml:"result"`
	}
	xmlLogResponse struct {
		Result []xmlLogResult `xml:"result"`
	}
	xmlLogResult struct {
		Job []struct {
			ID     []string `xml:"id"`
			Status []string `xml:"status"`
		} `xml:"job"`
		Log []struct {
			Logs []xmlLogs `xml:"logs"`
		} `xml:"log"`
	}
	xmlLogs struct {
		Count   string        `xml:"count,attr"`
		Entries []xmlLogEntry `xml:"entry"`
	}
	// xmlLogEntry is the field allowlist (spec 09 v31-09-01). Nothing
	// else of an entry is decoded.
	xmlLogEntry struct {
		TimeGenerated []string `xml:"time_generated"`
		Src           []string `xml:"src"`
		Dst           []string `xml:"dst"`
		DPort         []string `xml:"dport"`
		Proto         []string `xml:"proto"`
		App           []string `xml:"app"`
		Action        []string `xml:"action"`
		Rule          []string `xml:"rule"`
		RuleUUID      []string `xml:"rule_uuid"`
		From          []string `xml:"from"`
		To            []string `xml:"to"`
		Bytes         []string `xml:"bytes"`
		RepeatCnt     []string `xml:"repeatcnt"`
		TID           []string `xml:"tid"`
		ThreatID      []string `xml:"threatid"`
		Severity      []string `xml:"severity"`
		Direction     []string `xml:"direction"`
	}
)

// decodeLogXML runs the ND-09 limit checks and the strict decoder.
func decodeLogXML(data []byte, limit int, v any) error {
	if err := netdevcontract.CheckXML(data, limit); err != nil {
		if errors.Is(err, netdevcontract.ErrOverLimit) {
			return fmt.Errorf("%w: %w", ErrXMLLimit, err)
		}
		return fmt.Errorf("%w: XML check failed", ErrMalformedResponse)
	}
	if err := checkResponse(data); err != nil {
		return err
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: decode failed", ErrMalformedResponse)
	}
	return nil
}

// ParseLogJobEnqueued returns the job ID of the reply to LogQueryRequest.
func ParseLogJobEnqueued(data []byte) (uint64, error) {
	var resp xmlLogEnqueue
	if err := decodeLogXML(data, int(MaxOtherResponseBytes), &resp); err != nil {
		return 0, fmt.Errorf("parse log enqueue: %w", err)
	}
	if len(resp.Result) != 1 || len(resp.Result[0].Job) != 1 {
		return 0, fmt.Errorf("parse log enqueue: %w: want exactly one job", ErrInvalidLog)
	}
	id, err := parseLogJobID(resp.Result[0].Job[0])
	if err != nil {
		return 0, fmt.Errorf("parse log enqueue: %w", err)
	}
	return id, nil
}

func parseLogJobID(s string) (uint64, error) {
	if len(s) > maxLogJobIDDigits {
		return 0, fmt.Errorf("%w: job ID malformed", ErrInvalidLog)
	}
	id, err := parseDecimal(s)
	if err != nil || id == 0 {
		return 0, fmt.Errorf("%w: job ID malformed", ErrInvalidLog)
	}
	return id, nil
}

// ParseLogPage parses the reply to LogResultRequest(id) for log type t and
// the hour starting at hour. It performs no I/O. The reply must name
// exactly job id. A running job (ACT, PEND) yields Done false; a finished
// one (FIN) its minimised records; a failed one ErrLogJobFailed. Errors
// never contain device text.
func ParseLogPage(data []byte, t netdevcontract.FWLogType, id uint64, hour time.Time) (LogPage, error) {
	p, err := parseLogPage(data, t, id, hour)
	if err != nil {
		return LogPage{}, fmt.Errorf("parse log page: %w", err)
	}
	return p, nil
}

func parseLogPage(data []byte, t netdevcontract.FWLogType, id uint64, hour time.Time) (LogPage, error) {
	if t != netdevcontract.FWLogTraffic && t != netdevcontract.FWLogThreat {
		return LogPage{}, fmt.Errorf("%w: unknown log type", ErrInvalidRequest)
	}
	if !netdevcontract.ValidFWLogHourStart(hour) {
		return LogPage{}, fmt.Errorf("%w: hour", ErrInvalidRequest)
	}
	var resp xmlLogResponse
	if err := decodeLogXML(data, netdevcontract.MaxPANOSLogResponseBytes, &resp); err != nil {
		return LogPage{}, err
	}
	if len(resp.Result) != 1 || len(resp.Result[0].Job) != 1 {
		return LogPage{}, fmt.Errorf("%w: want exactly one job", ErrInvalidLog)
	}
	res := resp.Result[0]
	job := res.Job[0]
	if len(job.ID) != 1 || len(job.Status) != 1 {
		return LogPage{}, fmt.Errorf("%w: job ID or status missing or repeated", ErrInvalidLog)
	}
	if got, err := parseLogJobID(job.ID[0]); err != nil || got != id {
		return LogPage{}, fmt.Errorf("%w: job ID is not the requested one", ErrInvalidLog)
	}
	switch JobStatus(job.Status[0]) {
	case JobActive, JobPending:
		return LogPage{}, nil
	case JobFinished:
	case "FAIL":
		return LogPage{}, ErrLogJobFailed
	default:
		return LogPage{}, fmt.Errorf("%w: job status", ErrUnknownJobState)
	}
	var entries []xmlLogEntry
	switch {
	case len(res.Log) > 1:
		return LogPage{}, fmt.Errorf("%w: log repeated", ErrInvalidLog)
	case len(res.Log) == 1 && len(res.Log[0].Logs) > 1:
		return LogPage{}, fmt.Errorf("%w: logs repeated", ErrInvalidLog)
	case len(res.Log) == 1 && len(res.Log[0].Logs) == 1:
		logs := res.Log[0].Logs[0]
		entries = logs.Entries
		if n, err := strconv.Atoi(logs.Count); logs.Count != "" && (err != nil || n != len(entries)) {
			return LogPage{}, fmt.Errorf("%w: record count disagrees with the entries", ErrInvalidLog)
		}
	}
	if len(entries) > netdevcontract.FWLogPageRecords {
		return LogPage{}, fmt.Errorf("%w: more records than nlogs", ErrInvalidLog)
	}
	page := LogPage{Done: true, Seen: len(entries), Records: make([]LogRecord, 0, len(entries))}
	for i := range entries {
		r, ok := minimiseLogEntry(&entries[i], t, hour)
		if !ok {
			page.Invalid++
			continue
		}
		page.Records = append(page.Records, r)
	}
	return page, nil
}

// one returns the single value of a field; ok is false when it is missing
// or repeated.
func one(vs []string) (string, bool) {
	if len(vs) != 1 {
		return "", false
	}
	return vs[0], true
}

// optional returns the value of a field that may be absent; ok is false
// when it is repeated.
func optional(vs []string) (string, bool) {
	switch len(vs) {
	case 0:
		return "", true
	case 1:
		return vs[0], true
	}
	return "", false
}

// minimiseLogEntry checks the allowlisted fields of one entry and returns
// the record; ok is false for an invalid record (spec 09 "Field checks").
func minimiseLogEntry(e *xmlLogEntry, t netdevcontract.FWLogType, hour time.Time) (LogRecord, bool) {
	var r LogRecord
	ts, ok := one(e.TimeGenerated)
	if !ok {
		return LogRecord{}, false
	}
	tm, err := time.ParseInLocation(logTimeLayout, ts, time.UTC)
	if err != nil || tm.Before(hour) || !tm.Before(hour.Add(time.Hour)) {
		return LogRecord{}, false
	}
	r.Time = tm
	for _, f := range []struct {
		vs  []string
		dst *netip.Addr
	}{{e.Src, &r.Src}, {e.Dst, &r.Dst}} {
		s, ok := one(f.vs)
		if !ok {
			return LogRecord{}, false
		}
		if *f.dst, ok = netdevcontract.CanonicalFWLogAddr(s); !ok {
			return LogRecord{}, false
		}
	}
	for _, f := range []struct {
		vs  []string
		dst *string
	}{{e.App, &r.Application}, {e.Rule, &r.Rule}, {e.From, &r.SrcZone}, {e.To, &r.DstZone}} {
		s, ok := one(f.vs)
		if !ok || !netdevcontract.ValidFWLogText(s) {
			return LogRecord{}, false
		}
		*f.dst = s
	}
	if r.Action, ok = one(e.Action); !ok || !netdevcontract.ValidFWLogAction(t, r.Action) {
		return LogRecord{}, false
	}
	cnt, ok := optional(e.RepeatCnt)
	if !ok {
		return LogRecord{}, false
	}
	r.Sessions = 1
	if cnt != "" {
		if r.Sessions, err = parseDecimal(cnt); err != nil || r.Sessions == 0 {
			return LogRecord{}, false
		}
	}
	if t == netdevcontract.FWLogTraffic {
		return minimiseTraffic(e, r)
	}
	return minimiseThreat(e, r)
}

func minimiseTraffic(e *xmlLogEntry, r LogRecord) (LogRecord, bool) {
	var ok bool
	if r.RuleUUID, ok = one(e.RuleUUID); !ok || !netdevcontract.ValidFWLogRuleUUID(r.RuleUUID) {
		return LogRecord{}, false
	}
	p, ok := one(e.Proto)
	if !ok {
		return LogRecord{}, false
	}
	if r.Proto, ok = netdevcontract.ParseFWLogProtocol(p); !ok {
		return LogRecord{}, false
	}
	port, ok := one(e.DPort)
	if !ok {
		return LogRecord{}, false
	}
	v, err := parseDecimal(port)
	if err != nil || v > 65535 {
		return LogRecord{}, false
	}
	r.DstPort = uint16(v)
	b, ok := one(e.Bytes)
	if !ok {
		return LogRecord{}, false
	}
	if r.Bytes, err = parseDecimal(b); err != nil {
		return LogRecord{}, false
	}
	return r, true
}

func minimiseThreat(e *xmlLogEntry, r LogRecord) (LogRecord, bool) {
	tid, ok := one(e.TID)
	if !ok {
		return LogRecord{}, false
	}
	var err error
	if r.ThreatID, err = parseDecimal(tid); err != nil {
		return LogRecord{}, false
	}
	name, ok := one(e.ThreatID)
	if !ok {
		return LogRecord{}, false
	}
	// The display name may end in "(<tid>)"; the ID is kept on its own.
	name = strings.TrimSpace(strings.TrimSuffix(name, "("+tid+")"))
	if !netdevcontract.ValidFWLogText(name) {
		return LogRecord{}, false
	}
	r.ThreatName = name
	if r.Severity, ok = one(e.Severity); !ok || !contains(netdevcontract.FWLogSeverities(), r.Severity) {
		return LogRecord{}, false
	}
	if r.Direction, ok = one(e.Direction); !ok || !contains(netdevcontract.FWLogDirections(), r.Direction) {
		return LogRecord{}, false
	}
	return r, true
}

func contains(vs []string, v string) bool {
	for _, s := range vs {
		if s == v {
			return true
		}
	}
	return false
}
