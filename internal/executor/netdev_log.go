// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/panapi"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/pvetransport"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/schedgrant"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
)

// PAN-OS firewall log reads (ADR 0012 D5; spec 07 v31-07-01, spec 09
// v31-09-01 and v31-09-03; NS-12).
//
// panos.log.traffic_hourly and panos.log.threat_hourly take only the
// device and the hour. After ReadNetDevice has authorized and spent the
// read under the device read lease, readPANOSLog:
//
//  1. opens the device's separate read-only log key (netDevLogCredRef,
//     purpose netDevPurposeLog). No other read opens that vault entry, and
//     the log reads never open the configuration read key;
//  2. runs up to MaxFWLogPagesPerHour log jobs one after another, each a
//     fixed query built by panapi.LogQueryRequest from the log type, the
//     hour and the page number, polling each within the call's poll count
//     (MaxFWLogPollsPerCall) and wall-clock budget (FWLogCallBudget). The
//     read's spend pays the first job; every later job is booked against
//     the lease's request budget before it starts (chargeFWLogJob). A
//     budget that ends before the last page starts no further job and
//     marks the hour incomplete with job_failed, like a failed job; a lease
//     revoked or expired meanwhile ends the call with the lease error;
//  3. parses every page with the ND-09 limits, keeping only the allowlisted
//     fields, and aggregates page by page (fwlogAggregator), stopping with
//     memory_cap before the working set passes its budget;
//  4. returns only the hour's aggregates and its collection state, after
//     netdevcontract.ValidateFWLogHour, and discards the result if the
//     vault, the device or either credential changed meanwhile.
//
// No raw record, query, job reply or dropped field leaves this file: the
// audit line carries counts and fixed labels only.

// netDevPurposeLog tags a log credential envelope; netDevPurposeRead
// envelopes are refused by the log path and the reverse.
const netDevPurposeLog byte = 'l'

// Poll and wall-clock budgets of one log read call (spec 07 v31-07-01:
// "named poll count and wall-clock budget per call"). They are executor
// constants, never request parameters.
const (
	// FWLogPollInterval is the wait before every poll of a log job.
	FWLogPollInterval = 2 * time.Second
	// MaxFWLogPollsPerCall bounds the polls of all jobs of one call.
	MaxFWLogPollsPerCall = 240
	// FWLogCallBudget bounds one whole call: dial, every job and poll, and
	// parsing.
	FWLogCallBudget = 12 * time.Minute
)

// fwlogReads maps the log reads to their log type. Every other read is not
// a log read and must not carry an hour.
var fwlogReads = map[pb.NetDeviceRead]netdevcontract.FWLogType{
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_LOG_TRAFFIC_HOURLY: netdevcontract.FWLogTraffic,
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_LOG_THREAT_HOURLY:  netdevcontract.FWLogThreat,
}

// fwlogReadType returns the log type of a log read.
func fwlogReadType(r pb.NetDeviceRead) (netdevcontract.FWLogType, bool) {
	t, ok := fwlogReads[r]
	return t, ok
}

// fwlogWait waits d or until ctx ends. Tests replace it to run without
// real time.
var fwlogWait = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// netDevLogCredRef returns the device-scoped vault id of the log
// credential, "netdev-<scope>-lc" with the scoping of netDevKeyRefs. It is
// never the row's credential reference, and its suffix differs from the
// read credential ("-rc") and key ("-dk", "-fk") suffixes.
func netDevLogCredRef(d executordb.NetDevice) string {
	dk, _ := netDevKeyRefs(d.ID)
	return strings.TrimSuffix(dk, "-dk") + "-lc"
}

// errNetDevPANOSLogCredential refuses a log read without a usable log key.
var errNetDevPANOSLogCredential = status.Error(codes.FailedPrecondition,
	"read network device: the log credential is unavailable or changed")

// openPANOSLogKey opens the device's log key and returns it with its vault
// version. The vault value is wiped; errors carry neither key nor ref.
func (s *Service) openPANOSLogKey(dev executordb.NetDevice) (string, int64, error) {
	value, version, err := s.vault.OpenVersion(netDevLogCredRef(dev))
	defer clear(value)
	switch {
	case errors.Is(err, vault.ErrLocked):
		return "", 0, errNetDevPANOSVaultLocked
	case err != nil || version < 1:
		return "", 0, errNetDevPANOSLogCredential
	}
	_, secret, err := decodeNetDevCredential(netDevPurposeLog, value)
	if err != nil || len(secret) == 0 || len(secret) > panapi.MaxKeyLength {
		return "", 0, errNetDevPANOSLogCredential
	}
	return string(secret), version, nil
}

// fwlogFatal reports whether a request error ends the call with an error
// instead of a job_failed hour: trust, credential and address refusals,
// which say nothing about the log job.
func fwlogFatal(err error) bool {
	for _, e := range []error{panapi.ErrTrustMismatch, panapi.ErrUnauthorized, panapi.ErrInvalidKey,
		panapi.ErrKeyUnavailable, panapi.ErrAddressRefused, panapi.ErrRedirect} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// fwlogDo sends one request and returns the response body.
type fwlogDo func(ctx context.Context, req panapi.Request) ([]byte, error)

// fwlogOutcome is the collection state of one call besides the aggregates.
type fwlogOutcome struct {
	reasons         []netdevcontract.FWLogReason
	pages           int
	records         uint64
	invalid         uint64
	stopPageRecords int
	polls           int
	// failClass is a fixed label of the error that ended the job loop.
	failClass string
}

func (o *fwlogOutcome) reason(r netdevcontract.FWLogReason) {
	if !slices.Contains(o.reasons, r) {
		o.reasons = append(o.reasons, r)
	}
}

// fwlogCharge books one more log job against the paying lease's request
// budget before the job is started (chargeFWLogJob).
type fwlogCharge func() error

// errFWLogCharge marks an error of a log job booking. A used-up budget
// (ErrBudget) ends the hour with job_failed; every other booking error ends
// the call with that error and no hour.
var errFWLogCharge = errors.New("book log job against the device read lease")

// fwlogJobActionKey is the interval key the later log jobs of a call are
// booked under. It differs from the read's own key (netDevActionKey), so a
// job booking never moves the read's minimum interval.
func fwlogJobActionKey(read string) string { return netDevActionKey(read) + "/job" }

// chargeFWLogJob returns the fwlogCharge of one call of read g on dev. The
// call's own spend (checkNetDeviceGrant) pays its first job; every later
// job books one more unit with the same ReserveReadRun counter, lease and
// budget as that spend, without an interval (spec 07 v31-07-01, spec 09
// v31-09-03: every page counts against the lease's request budget; polls
// count only against the call's poll count). A used-up budget is
// ErrBudget, an inactive lease ErrGrantExpired, both wrapped in
// errFWLogCharge.
func (s *Service) chargeFWLogJob(dev executordb.NetDevice, g netDeviceGrant) fwlogCharge {
	budget := 0
	return func() error {
		if budget == 0 {
			b, err := s.netDevLeaseBudget(g.GrantID)
			if err != nil {
				return fmt.Errorf("%w: %w", errFWLogCharge, err)
			}
			budget = b
		}
		ok, err := s.db.ReserveReadRun(g.GrantID, fwlogJobActionKey(g.Read), netDevBudgetKey(dev.ID), s.clock(), budget, 0)
		switch {
		case errors.Is(err, permit.ErrReadGrantInactive):
			return fmt.Errorf("%w: %w", errFWLogCharge, ErrGrantExpired)
		case err != nil:
			return fmt.Errorf("%w: lease %s: %w", errFWLogCharge, g.GrantID, err)
		case !ok:
			return fmt.Errorf("%w: %w", errFWLogCharge, ErrBudget)
		}
		return nil
	}
}

// netDevLeaseBudget returns the request budget the spend of lease id was
// reserved with in checkNetDeviceGrant: the lease's run budget, capped at
// schedgrant.NetDeviceMaxRunBudget. A lease no longer stored is
// ErrGrantExpired.
func (s *Service) netDevLeaseBudget(id string) (int, error) {
	grants, err := s.db.ReadGrants()
	if err != nil {
		return 0, fmt.Errorf("load read grants: %w", err)
	}
	for _, sg := range grants {
		if sg.ID != id {
			continue
		}
		doc, isLease, err := netDevLeaseDoc(sg)
		if err != nil {
			return 0, err
		}
		if !isLease || doc.RunBudget < 1 {
			return 0, fmt.Errorf("read grant %s: not a device read lease", id)
		}
		return int(min(doc.RunBudget, schedgrant.NetDeviceMaxRunBudget)), nil
	}
	return 0, ErrGrantExpired
}

// fwlogBudgetClass is the fail class of an hour whose later jobs the
// lease's request budget no longer covers.
const fwlogBudgetClass = "budget"

// collectFWLogHour reads every page of the hour into agg. Before every job
// after the first it calls charge; a charge refused because the budget is
// used up starts no further job and ends the loop with budget_exhausted,
// keeping the pages already read (spec 07 v34-07-01: a budget that ends
// before the last page marks the hour incomplete with reason
// budget_exhausted; a failed or timed-out job stays job_failed). Any other charge error ends the call
// with that error. Otherwise it returns an error only for a fatal request
// error (fwlogFatal) or a cancellation by the caller (parent), and only if
// no page was read yet for a transport error; every other failure ends the
// loop with job_failed.
func collectFWLogHour(parent, ctx context.Context, do fwlogDo, charge fwlogCharge, t netdevcontract.FWLogType,
	hour time.Time, agg *fwlogAggregator) (fwlogOutcome, error) {
	var o fwlogOutcome
	if charge == nil {
		return o, fmt.Errorf("%w: no booking", errFWLogCharge)
	}
	fail := func(err error) error {
		switch {
		case parent.Err() != nil:
			return parent.Err()
		case fwlogFatal(err):
			return err
		}
		o.failClass = panosErrorClass(err)
		o.reason(netdevcontract.FWLogReasonJobFailed)
		return nil
	}
	for page := range netdevcontract.MaxFWLogPagesPerHour {
		req, err := panapi.LogQueryRequest(t, hour, page)
		if err != nil {
			return o, err
		}
		if page > 0 {
			// A call whose budget already ended books nothing more.
			if err := ctx.Err(); err != nil {
				return o, fail(err)
			}
			if err := charge(); err != nil {
				if !errors.Is(err, ErrBudget) || parent.Err() != nil {
					return o, err
				}
				o.failClass = fwlogBudgetClass
				o.reason(netdevcontract.FWLogReasonBudgetExhausted)
				return o, nil
			}
		}
		body, err := do(ctx, req)
		if err != nil {
			if o.pages == 0 && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, panapi.ErrAPIStatus) && parent.Err() == nil &&
				!fwlogFatal(err) {
				// Nothing was read and no job started: the device is unreachable.
				return o, err
			}
			return o, fail(err)
		}
		id, err := panapi.ParseLogJobEnqueued(body)
		clear(body)
		if err != nil {
			return o, fail(err)
		}
		lp, err := pollFWLogJob(ctx, do, t, id, hour, &o)
		if err != nil {
			return o, fail(err)
		}
		o.pages++
		o.records += uint64(lp.Seen)
		o.invalid += uint64(lp.Invalid)
		for _, r := range lp.Records {
			if !agg.add(r) {
				// memory_cap: this and every later record and page are not
				// aggregated; no further job is started.
				o.stopPageRecords = lp.Seen
				o.reason(netdevcontract.FWLogReasonMemoryCap)
				return o, nil
			}
		}
		if lp.Seen < netdevcontract.FWLogPageRecords {
			return o, nil
		}
	}
	// The last allowed page was full: the hour may hold more records.
	o.reason(netdevcontract.FWLogReasonNlogsCap)
	return o, nil
}

// errFWLogPollBudget ends a job whose poll count is used up.
var errFWLogPollBudget = errors.New("log job poll budget used up")

// pollFWLogJob polls job id until it is finished, within the call's poll
// count; the wall-clock budget is ctx.
func pollFWLogJob(ctx context.Context, do fwlogDo, t netdevcontract.FWLogType, id uint64, hour time.Time,
	o *fwlogOutcome) (panapi.LogPage, error) {
	req, err := panapi.LogResultRequest(id)
	if err != nil {
		return panapi.LogPage{}, err
	}
	for {
		if o.polls >= MaxFWLogPollsPerCall {
			return panapi.LogPage{}, errFWLogPollBudget
		}
		o.polls++
		if err := fwlogWait(ctx, FWLogPollInterval); err != nil {
			return panapi.LogPage{}, err
		}
		body, err := do(ctx, req)
		if err != nil {
			return panapi.LogPage{}, err
		}
		lp, err := panapi.ParseLogPage(body, t, id, hour)
		clear(body)
		if err != nil {
			return panapi.LogPage{}, err
		}
		if lp.Done {
			return lp, nil
		}
	}
}

// fwlogPBReasons maps the contract reasons to the reply enum.
var fwlogPBReasons = map[netdevcontract.FWLogReason]pb.NetDevFWLogReason{
	netdevcontract.FWLogReasonKeyCap:          pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_KEY_CAP,
	netdevcontract.FWLogReasonNlogsCap:        pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_NLOGS_CAP,
	netdevcontract.FWLogReasonInvalidRecords:  pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_INVALID_RECORDS,
	netdevcontract.FWLogReasonJobFailed:       pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_JOB_FAILED,
	netdevcontract.FWLogReasonMemoryCap:       pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_MEMORY_CAP,
	netdevcontract.FWLogReasonBudgetExhausted: pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_BUDGET_EXHAUSTED,
}

func pbAttrSet(s netdevcontract.FWLogAttrSet) *pb.NetDevFWLogAttrSet {
	return &pb.NetDevFWLogAttrSet{Values: s.Values, Other: s.Other}
}

// pbFWLogHour builds the reply payload of a validated hour.
func pbFWLogHour(h netdevcontract.FWLogHour) *pb.NetDevFWLogHour {
	out := &pb.NetDevFWLogHour{HourUnix: h.Hour.Unix(), DroppedKeys: h.DroppedKeys, InvalidRecords: h.InvalidRecords,
		PagesRead: uint32(h.PagesRead), RecordsRead: h.RecordsRead, StopPageRecords: uint32(h.StopPageRecords)}
	for _, r := range h.Reasons {
		out.Reasons = append(out.Reasons, fwlogPBReasons[r])
	}
	for _, a := range h.Traffic {
		out.Traffic = append(out.Traffic, &pb.NetDevFWTrafficAggregate{Src: a.Src.String(), Dst: a.Dst.String(),
			Protocol: a.Protocol, DstPort: uint32(a.DstPort), Action: a.Action, RuleUuid: a.RuleUUID, Sessions: a.Sessions,
			Bytes: a.Bytes, FirstSeenUnix: a.FirstSeen.Unix(), LastSeenUnix: a.LastSeen.Unix(),
			RuleNames: pbAttrSet(a.RuleNames), Applications: pbAttrSet(a.Applications), SrcZones: pbAttrSet(a.SrcZones),
			DstZones: pbAttrSet(a.DstZones)})
	}
	for _, a := range h.Threats {
		out.Threats = append(out.Threats, &pb.NetDevFWThreatAggregate{Src: a.Src.String(), Dst: a.Dst.String(),
			ThreatId: a.ThreatID, Action: a.Action, Sessions: a.Sessions, Bytes: a.Bytes, FirstSeenUnix: a.FirstSeen.Unix(),
			LastSeenUnix: a.LastSeen.Unix(), RuleNames: pbAttrSet(a.RuleNames), Applications: pbAttrSet(a.Applications),
			SrcZones: pbAttrSet(a.SrcZones), DstZones: pbAttrSet(a.DstZones), ThreatNames: pbAttrSet(a.ThreatNames),
			Severities: a.Severities, Directions: a.Directions})
	}
	return out
}

// readPANOSLog runs one authorized log read of dev for the hour starting at
// hour. g is the spent grant.
func (s *Service) readPANOSLog(ctx context.Context, dev executordb.NetDevice, g netDeviceGrant, read pb.NetDeviceRead,
	hour time.Time) (*pb.ReadNetDeviceResponse, error) {
	typ, ok := fwlogReadType(read)
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "read network device: unknown read")
	}
	if err := checkPANOSReadable(dev); err != nil {
		return nil, err
	}
	if s.vault == nil {
		return nil, s.netDevReadFailed(ErrNetDevNoStore)
	}
	vaultGen := s.vault.LockGeneration()
	if st, err := s.vault.State(); err != nil || st != vault.StateUnlocked {
		return nil, errNetDevPANOSVaultLocked
	}
	var pin [32]byte
	if n, err := hex.Decode(pin[:], []byte(dev.PinValue)); err != nil || n != len(pin) || dev.PinValue != g.Target.TrustPin {
		return nil, s.netDevReadFailed(errors.New("network device pin is not a hex SHA-256 or differs from the lease"))
	}
	ap, err := DialAddr(dev)
	if err != nil {
		return nil, s.netDevReadFailed(err)
	}
	key, logVersion, err := s.openPANOSLogKey(dev)
	if err != nil {
		return nil, err
	}
	// The lease binds the log key version (spec 07 v31-07-01): a key
	// rotated after the lease was approved is never used under it.
	if g.Target.LogCredentialVersion < 1 || logVersion != g.Target.LogCredentialVersion {
		return nil, errNetDevPANOSLogCredential
	}
	client, err := panapi.New(panapi.Options{
		Endpoint: ap,
		Trust:    pvetransport.Trust{LeafFingerprint: pin},
		Key:      func(context.Context) (string, error) { return key, nil },
		Logger:   s.log,
		Now:      s.clock,
		Dial:     s.transport.DialContext,
	})
	if err != nil {
		return nil, s.netDevReadFailed(err)
	}
	defer client.Close()

	callCtx, cancel := context.WithTimeout(ctx, FWLogCallBudget)
	defer cancel()
	do := func(ctx context.Context, req panapi.Request) ([]byte, error) {
		resp, err := client.Do(ctx, req)
		if err != nil {
			return nil, err
		}
		return resp.Body, nil
	}
	agg := newFWLogAggregator(typ)
	o, err := collectFWLogHour(ctx, callCtx, do, s.chargeFWLogJob(dev, g), typ, hour, agg)
	if errors.Is(err, errFWLogCharge) {
		// The lease was revoked or expired, or its booking failed, during the
		// call: no further job and no hour. A used-up budget never gets here;
		// collectFWLogHour ends that hour with job_failed.
		if s.log != nil {
			s.log.Warn("netdev: log read stopped by the lease booking", "device", dev.ID, "read", g.Read,
				"grant", g.GrantID, "pages", o.pages, "polls", o.polls)
		}
		if st := netDeviceGrantStatus(err); status.Code(st) != codes.Internal {
			return nil, st
		}
		return nil, s.netDevReadFailed(err)
	}
	if err != nil {
		return nil, s.panosTransportFailed(ctx, dev.ID, g.Read, err)
	}
	h := netdevcontract.FWLogHour{DeviceID: dev.ID, Type: typ, Hour: hour, InvalidRecords: o.invalid, PagesRead: o.pages,
		RecordsRead: o.records, StopPageRecords: o.stopPageRecords}
	agg.finish(&h)
	if h.DroppedKeys > 0 {
		o.reason(netdevcontract.FWLogReasonKeyCap)
	}
	if o.invalid > 0 {
		o.reason(netdevcontract.FWLogReasonInvalidRecords)
	}
	h.Reasons = slices.Sorted(slices.Values(o.reasons))
	if err := netdevcontract.ValidateFWLogHour(h); err != nil {
		return nil, s.panosContentRefused(dev.ID, g.Read, err)
	}

	// A read in flight across a vault lock, a block, a removal, a re-pin or
	// a change of either credential is discarded.
	if s.vault.LockGeneration() != vaultGen {
		return nil, errNetDevPANOSChanged
	}
	if st, err := s.vault.State(); err != nil || st != vault.StateUnlocked {
		return nil, errNetDevPANOSChanged
	}
	cur, credVersions, err := s.netDevLiveIdentity(dev.ID)
	if err != nil || !netDevTargetMatches(g.Target, cur, credVersions) || credVersions.log != logVersion {
		return nil, errNetDevPANOSChanged
	}

	observed := s.clock()
	payload := pbFWLogHour(h)
	out := &pb.ReadNetDeviceResponse{DeviceId: dev.ID, TrustGeneration: g.Target.TrustGeneration,
		ObservedAtUnix: observed.Unix(), Incomplete: h.Incomplete()}
	if typ == netdevcontract.FWLogTraffic {
		out.Payload = &pb.ReadNetDeviceResponse_PanosLogTrafficHourly{PanosLogTrafficHourly: payload}
	} else {
		out.Payload = &pb.ReadNetDeviceResponse_PanosLogThreatHourly{PanosLogThreatHourly: payload}
	}
	if s.log != nil {
		reasons := make([]string, 0, len(h.Reasons))
		for _, r := range h.Reasons {
			reasons = append(reasons, string(r))
		}
		s.log.Info("audit", "kind", "netdev_log_read", "device", dev.ID, "read", g.Read, "grant", g.GrantID,
			"hour", hour.Unix(), "incomplete_reasons", strings.Join(reasons, ","), "pages", h.PagesRead,
			"records", h.RecordsRead, "invalid_records", h.InvalidRecords, "keys", len(h.Traffic)+len(h.Threats),
			"dropped_keys", h.DroppedKeys, "polls", o.polls, "fail_class", o.failClass)
	}
	return out, nil
}
