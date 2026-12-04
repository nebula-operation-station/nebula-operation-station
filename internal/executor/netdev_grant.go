// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/schedgrant"
)

// Device read lease enforcement (ADR 0010 D4; ND-13 part 2).
//
// Every ReadNetDevice call needs an approved, unexpired, unrevoked read
// grant of rate profile schedgrant.NetDeviceReadProfile whose frozen
// target for the device names exactly the current registry row: trust
// pin, trust generation and read credential version, and the typed read.
// Nothing re-binds: a re-pin, a credential rotation or a removal leaves
// every older lease stale (ErrGrantStale) until a new one is approved.
//
// Reads obey the permit authority's read pause and nothing else
// (permit.Authority.ReadDispatchEpoch), exactly like SSH and provider
// reads: after Lock, a recovery login or restart no read is authorized
// until local credential unlock resumes read dispatch, and none while
// recovery is pending.
//
// The spend is reserved durably in the executor's shared read-grant
// counters (executordb ReserveReadRun) before any device I/O: one unit of
// the per-device rolling-hour budget and the per-read interval, at least
// schedgrant.NetDeviceMinInterval (15 minutes). The counters are shared by
// every grant, so overlapping leases cannot multiply either limit, and
// they are atomic, so concurrent calls cannot overspend. When the re-check
// after the reservation refuses (lock, re-pin, rotation, block), the
// reservation is released again: no device I/O happened.

// Sentinel errors of checkNetDeviceGrant. Callers branch with errors.Is;
// netDeviceGrantStatus maps them to gRPC codes.
var (
	// ErrNoGrant: no approved, unrevoked device read lease names the device.
	ErrNoGrant = errors.New("executor: no approved device read lease covers the network device")
	// ErrGrantExpired: the only leases naming the device have expired.
	ErrGrantExpired = errors.New("executor: the device read lease has expired")
	// ErrGrantStale: a lease names the device, but its trust pin, trust
	// generation or read credential version, or for a lease naming a log
	// read its log key version, is no longer the registry's.
	ErrGrantStale = errors.New("executor: the network device's trust or read credential changed; the device read lease needs replacement")
	// ErrReadNotGranted: a current lease names the device but not the read.
	ErrReadNotGranted = errors.New("executor: the device read lease does not grant this read")
	// ErrBudget: the per-device rolling-hour read budget is exhausted.
	ErrBudget = errors.New("executor: the network device's rolling-hour read budget is exhausted")
	// ErrTooSoon: the same read of the device ran within its interval.
	ErrTooSoon = errors.New("executor: the same read of the network device ran less than its minimum interval ago")
	// ErrNetDevReadPaused: the permit authority's read pause holds (lock,
	// recovery login or restart without local credential unlock, or
	// pending recovery).
	ErrNetDevReadPaused = errors.New("executor: network device reads are paused until local credential unlock")
	// ErrNetDevReadBlocked: the device is blocked.
	ErrNetDevReadBlocked = errors.New("executor: the network device is blocked")
	// ErrNetDevReadGone: the device is unknown or removed.
	ErrNetDevReadGone = errors.New("executor: the network device is not registered")
	// ErrNetDevReadNoCredential: the device has no read credential.
	ErrNetDevReadNoCredential = errors.New("executor: the network device has no read credential")
	// ErrNetDevReadNoLogCredential: a lease names a log read but the device
	// has no log key whose version it could bind.
	ErrNetDevReadNoLogCredential = errors.New("executor: the network device has no log credential")
)

// netDeviceReadEnumPrefix is the enum name prefix stripped to get the
// schedgrant read name.
const netDeviceReadEnumPrefix = "NET_DEVICE_READ_"

// netDevGrantKeyPrefix keeps the device counters disjoint from host,
// provider ("pve:") and action keys in the shared read counters.
const netDevGrantKeyPrefix = "netdev:"

// netDeviceGrant is one authorized and spent device read.
type netDeviceGrant struct {
	// GrantID names the lease whose budget paid for the read.
	GrantID string
	// Read is the schedgrant read name.
	Read string
	// Target is the frozen device target of the paying lease; it equals
	// the registry row at reservation time.
	Target permit.NetDeviceTarget
}

// netDeviceGrantRead returns the schedgrant name of a typed read: the
// lowercase enum suffix, one to one (schedgrant.NetDeviceReads).
func netDeviceGrantRead(r pb.NetDeviceRead) (string, bool) {
	if _, ok := netDeviceReadFamily(r); !ok {
		return "", false
	}
	name := strings.ToLower(strings.TrimPrefix(r.String(), netDeviceReadEnumPrefix))
	return name, schedgrant.IsNetDeviceRead(name)
}

// netDevBudgetKey is the rolling-hour budget key of a device.
func netDevBudgetKey(deviceID string) string { return netDevGrantKeyPrefix + deviceID }

// netDevActionKey is the interval key of one read; combined with the
// budget key it is per device and read.
func netDevActionKey(read string) string { return netDevGrantKeyPrefix + read }

// netDevAfterReserve, when a test sets it, runs between a successful
// reservation and the re-check that follows it.
var netDevAfterReserve atomic.Pointer[func()]

// netDevReadEpoch returns the permit authority's read lock generation; a
// read pause or pending recovery is ErrNetDevReadPaused. It adds no pause
// condition of its own.
func (s *Service) netDevReadEpoch() (uint64, error) {
	if s.auth == nil {
		return 0, ErrNetDevReadPaused
	}
	epoch, err := s.auth.ReadDispatchEpoch()
	if err == nil {
		return epoch, nil
	}
	switch permit.CodeOf(err) {
	case permit.CodeLeaseInactive, permit.CodeLeaseUnavailable:
		return 0, ErrNetDevReadPaused
	}
	return 0, fmt.Errorf("read pause: %w", err)
}

// netDevTooSoon reports, from the durable interval counter, whether the
// read of the device last ran less than interval before the read clock.
// It only tells ErrTooSoon from ErrBudget after the counters refused; it
// never authorizes.
func (s *Service) netDevTooSoon(deviceID, read string, now time.Time, interval time.Duration) (bool, error) {
	effective, err := s.db.ReadGrantClock(now)
	if err != nil {
		return false, fmt.Errorf("read grant clock: %w", err)
	}
	last, ok, err := s.db.ReadActionLastRun(netDevActionKey(read), netDevBudgetKey(deviceID))
	if err != nil {
		return false, fmt.Errorf("device read interval: %w", err)
	}
	return ok && last.Unix() > effective.Unix()-int64(interval/time.Second), nil
}

// netDevCredVersions are the current vault versions of a device's
// credentials: the read credential and the separate log key (0 if none is
// stored).
type netDevCredVersions struct {
	read int64
	log  int64
}

// netDevCurrentCredentialVersions returns the vault versions of the
// device's read credential and log key, 0 for one not stored. It reads
// metadata only.
func (s *Service) netDevCurrentCredentialVersions(d executordb.NetDevice) (netDevCredVersions, error) {
	rows, err := s.db.ListSecrets()
	if err != nil {
		return netDevCredVersions{}, fmt.Errorf("list vault secrets: %w", err)
	}
	readRef, logRef := netDevReadCredRef(d), netDevLogCredRef(d)
	var v netDevCredVersions
	for _, r := range rows {
		switch r.ID {
		case readRef:
			v.read = r.Version
		case logRef:
			v.log = r.Version
		}
	}
	return v, nil
}

// netDevLiveIdentity loads the device and returns its current frozen
// identity with its credential versions, refusing an unknown, removed or
// blocked device and one without read credential.
func (s *Service) netDevLiveIdentity(deviceID string) (executordb.NetDevice, netDevCredVersions, error) {
	dev, ok, err := s.db.GetNetDevice(deviceID)
	if err != nil {
		return executordb.NetDevice{}, netDevCredVersions{}, fmt.Errorf("load network device %s: %w", deviceID, err)
	}
	switch {
	case !ok || dev.TombstonedAt != nil:
		return executordb.NetDevice{}, netDevCredVersions{}, ErrNetDevReadGone
	case dev.Blocked:
		return executordb.NetDevice{}, netDevCredVersions{}, ErrNetDevReadBlocked
	}
	versions, err := s.netDevCurrentCredentialVersions(dev)
	if err != nil {
		return executordb.NetDevice{}, netDevCredVersions{}, fmt.Errorf("network device %s: %w", deviceID, err)
	}
	if versions.read < 1 {
		return executordb.NetDevice{}, netDevCredVersions{}, ErrNetDevReadNoCredential
	}
	return dev, versions, nil
}

// netDevTargetMatches reports whether a frozen target names exactly the
// device's current trust and credentials: the read credential version
// always, and the log key version when the target names a log read
// (spec 07 v31-07-01). A target naming a log read with no log version, or
// a device without a stored log key, never matches.
func netDevTargetMatches(t permit.NetDeviceTarget, dev executordb.NetDevice, versions netDevCredVersions) bool {
	if t.DeviceID != dev.ID || t.TrustPin != dev.PinValue || t.TrustGeneration != dev.TrustGeneration ||
		t.CredentialVersion != versions.read {
		return false
	}
	// Same as t.NamesLogRead, spelled with package functions so the ND-14
	// read-path guard (test/security) can see it does no I/O.
	if slices.ContainsFunc(t.Reads, schedgrant.IsNetDeviceLogRead) {
		return t.LogCredentialVersion >= 1 && t.LogCredentialVersion == versions.log
	}
	return t.LogCredentialVersion == 0
}

// netDevGrantCandidate is one active lease covering the read.
type netDevGrantCandidate struct {
	id     string
	doc    permit.ReadGrantDoc
	target permit.NetDeviceTarget
}

// netDevLeaseDoc parses a stored grant if it is a device read lease. It
// returns false for every other grant; a device read lease that does not
// verify against its stored digest, id and expiry is an error.
func netDevLeaseDoc(g permit.StoredReadGrant) (permit.ReadGrantDoc, bool, error) {
	var header struct {
		Grant       string `json:"grant"`
		RateProfile string `json:"rate_profile"`
	}
	if err := json.Unmarshal(g.Doc, &header); err != nil {
		return permit.ReadGrantDoc{}, false, fmt.Errorf("read grant %s: stored document is not JSON", g.ID)
	}
	if header.Grant != permit.ReadGrantFormat || header.RateProfile != schedgrant.NetDeviceReadProfile {
		return permit.ReadGrantDoc{}, false, nil
	}
	doc, _, digest, err := permit.ParseReadGrant(g.Doc, g.CreatedAt)
	if err != nil || digest != g.Digest || doc.ID != g.ID || doc.ExpiryUnix != g.ExpiresAt.Unix() ||
		doc.RateProfile != schedgrant.NetDeviceReadProfile {
		return permit.ReadGrantDoc{}, false, fmt.Errorf("read grant %s: stored device read lease does not verify", g.ID)
	}
	return doc, true, nil
}

// netDevRecheck re-verifies a reserved read: the read pause still allows
// reads in the same lock generation, and the device is still live with
// exactly the identity the paying lease froze.
func (s *Service) netDevRecheck(epoch uint64, deviceID string, target permit.NetDeviceTarget) error {
	cur, err := s.netDevReadEpoch()
	if err != nil {
		return err
	}
	if cur != epoch {
		return ErrNetDevReadPaused
	}
	dev, credVersion, err := s.netDevLiveIdentity(deviceID)
	if err != nil {
		return err
	}
	if !netDevTargetMatches(target, dev, credVersion) {
		return ErrGrantStale
	}
	return nil
}

// checkNetDeviceGrant authorizes one typed read of deviceID at now and
// durably spends it. It refuses, in this order: paused reads
// (ErrNetDevReadPaused); an unknown, removed or blocked device or one
// without read credential, before any lease lookup; then, over the
// device read leases naming the device, ErrGrantStale, ErrReadNotGranted,
// ErrGrantExpired or ErrNoGrant; and when the shared counters refuse,
// ErrTooSoon or ErrBudget, told apart by the durable interval counter.
// A refusal of the re-check after the reservation releases it. Other
// errors are internal and carry no secret.
func (s *Service) checkNetDeviceGrant(ctx context.Context, deviceID string, r pb.NetDeviceRead, now time.Time) (netDeviceGrant, error) {
	if err := ctx.Err(); err != nil {
		return netDeviceGrant{}, err
	}
	read, ok := netDeviceGrantRead(r)
	if !ok {
		return netDeviceGrant{}, fmt.Errorf("%w: unknown read", ErrReadNotGranted)
	}
	if s.db == nil {
		return netDeviceGrant{}, ErrNetDevNoStore
	}
	epoch, err := s.netDevReadEpoch()
	if err != nil {
		return netDeviceGrant{}, err
	}
	dev, credVersion, err := s.netDevLiveIdentity(deviceID)
	if err != nil {
		return netDeviceGrant{}, err
	}
	if string(dev.Family) != schedgrant.NetDeviceReadFamily(read) {
		return netDeviceGrant{}, fmt.Errorf("%w: read of another device family", ErrReadNotGranted)
	}
	effective, err := s.db.ReadGrantClock(now)
	if err != nil {
		return netDeviceGrant{}, fmt.Errorf("read grant clock: %w", err)
	}
	grants, err := s.db.ReadGrants()
	if err != nil {
		return netDeviceGrant{}, fmt.Errorf("load read grants: %w", err)
	}
	slices.SortFunc(grants, func(x, y permit.StoredReadGrant) int { return strings.Compare(x.ID, y.ID) })

	var candidates []netDevGrantCandidate
	var sawStale, sawNotGranted, sawExpired bool
	for _, g := range grants {
		if !g.RevokedAt.IsZero() {
			continue
		}
		doc, isLease, err := netDevLeaseDoc(g)
		if err != nil {
			return netDeviceGrant{}, err
		}
		if !isLease {
			continue
		}
		t, ok := doc.NetDeviceTarget(deviceID)
		switch {
		case !ok:
			continue
		case !effective.Before(g.ExpiresAt):
			sawExpired = true
		case !netDevTargetMatches(t, dev, credVersion):
			sawStale = true
		case !t.AllowsRead(read):
			sawNotGranted = true
		default:
			candidates = append(candidates, netDevGrantCandidate{id: g.ID, doc: doc, target: t})
		}
	}
	if len(candidates) == 0 {
		switch {
		case sawStale:
			return netDeviceGrant{}, ErrGrantStale
		case sawNotGranted:
			return netDeviceGrant{}, ErrReadNotGranted
		case sawExpired:
			return netDeviceGrant{}, ErrGrantExpired
		}
		return netDeviceGrant{}, ErrNoGrant
	}

	actionKey, budgetKey := netDevActionKey(read), netDevBudgetKey(deviceID)
	denied := false
	var deniedInterval time.Duration
	for _, c := range candidates {
		interval := max(time.Duration(c.doc.MinIntervalS)*time.Second, schedgrant.NetDeviceMinInterval)
		budget := min(int(c.doc.RunBudget), schedgrant.NetDeviceMaxRunBudget)
		prev, hadPrev, err := s.db.ReadActionLastRun(actionKey, budgetKey)
		if err != nil {
			return netDeviceGrant{}, fmt.Errorf("device read interval: %w", err)
		}
		reserved, err := s.db.ReserveReadRun(c.id, actionKey, budgetKey, now, budget, interval)
		if errors.Is(err, permit.ErrReadGrantInactive) {
			// Revoked, expired or recovery started since the lookup.
			sawExpired = true
			continue
		}
		if err != nil {
			return netDeviceGrant{}, fmt.Errorf("reserve device read on lease %s: %w", c.id, err)
		}
		if !reserved {
			denied, deniedInterval = true, max(deniedInterval, interval)
			continue
		}
		if hook := netDevAfterReserve.Load(); hook != nil {
			(*hook)()
		}
		if err := s.netDevRecheck(epoch, deviceID, c.target); err != nil {
			// No device I/O happened: give the spend back.
			if _, rerr := s.db.ReleaseReadRun(c.id, actionKey, budgetKey, prev, hadPrev); rerr != nil && s.log != nil {
				s.log.Error("netdev: release device read reservation", "device", deviceID, "grant", c.id, "error", rerr.Error())
			}
			return netDeviceGrant{}, err
		}
		if s.log != nil {
			s.log.Info("audit", "kind", "netdev_read_authorized", "device", deviceID, "read", read, "grant", c.id)
		}
		return netDeviceGrant{GrantID: c.id, Read: read, Target: c.target}, nil
	}
	switch {
	case denied:
		tooSoon, err := s.netDevTooSoon(deviceID, read, now, deniedInterval)
		if err != nil {
			return netDeviceGrant{}, err
		}
		if tooSoon {
			return netDeviceGrant{}, ErrTooSoon
		}
		return netDeviceGrant{}, ErrBudget
	case sawExpired:
		return netDeviceGrant{}, ErrGrantExpired
	}
	return netDeviceGrant{}, ErrNoGrant
}

// netDeviceGrantStatus maps a checkNetDeviceGrant error to its gRPC status
// with a fixed message, consistent with ReadPVE: missing or unusable
// authority is PermissionDenied, exhausted limits ResourceExhausted, a
// device or executor state FailedPrecondition. Anything else is Internal
// (the caller logs it).
func netDeviceGrantStatus(err error) error {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return status.FromContextError(err).Err()
	case errors.Is(err, ErrNoGrant):
		return status.Error(codes.PermissionDenied, "read network device: no approved device read lease covers the device")
	case errors.Is(err, ErrGrantExpired):
		return status.Error(codes.PermissionDenied, "read network device: the device read lease has expired")
	case errors.Is(err, ErrGrantStale):
		return status.Error(codes.PermissionDenied, "read network device: the device's trust or read credential changed; the device read lease needs replacement")
	case errors.Is(err, ErrReadNotGranted):
		return status.Error(codes.PermissionDenied, "read network device: the device read lease does not grant this read")
	case errors.Is(err, ErrTooSoon):
		return status.Error(codes.ResourceExhausted, "read network device: the same read ran less than its minimum interval ago")
	case errors.Is(err, ErrBudget):
		return status.Error(codes.ResourceExhausted, "read network device: the device's rolling-hour read budget is exhausted")
	case errors.Is(err, ErrNetDevReadPaused):
		return status.Error(codes.FailedPrecondition, "read network device: reads are paused until local credential unlock")
	case errors.Is(err, ErrNetDevReadBlocked):
		return status.Error(codes.FailedPrecondition, "read network device: device is blocked")
	case errors.Is(err, ErrNetDevReadNoCredential):
		return status.Error(codes.FailedPrecondition, "read network device: device has no read credential")
	case errors.Is(err, ErrNetDevReadGone):
		return status.Error(codes.NotFound, "read network device: device not found")
	}
	return status.Error(codes.Internal, netDevRPCFailed)
}
