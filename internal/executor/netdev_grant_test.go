// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/riskpolicy"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/schedgrant"
	"github.com/nebula-operation-station/nebula-operation-station/internal/totp"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnverify"
)

const (
	netDevGrantDevice = "core-sw"
	netDevGrantFW     = "edge-fw"
	netDevGrantSecret = "s3cr3t-switch-password"
)

// netDevGrantEnv is an executor with an unlocked keyring and vault, read
// dispatch resumed, a live CBS switch and a live PAN-OS firewall, each
// with a read credential at version 1.
type netDevGrantEnv struct {
	*reconcileEnv
	grantSeq int
}

func newNetDevGrantEnv(t *testing.T) *netDevGrantEnv {
	t.Helper()
	return newNetDevGrantEnvWithCredentials(t, netDevGrantDevice, netDevGrantFW)
}

// newNetDevGrantEnvWithCredentials is newNetDevGrantEnv, but only the
// devices in withCredential get their first read credential; the others
// stay at credential version 0.
func newNetDevGrantEnvWithCredentials(t *testing.T, withCredential ...string) *netDevGrantEnv {
	t.Helper()
	e := newReconcileEnv(t)
	v, err := webauthnverify.New(webauthnverify.Config{RPID: "reconcile.test", Origins: []string{"https://reconcile.test"}, Counters: e.db}, nil)
	if err != nil {
		t.Fatal(err)
	}
	risk, err := riskpolicy.New(e.db)
	if err != nil {
		t.Fatal(err)
	}
	e.svc.auth, err = permit.New(permit.Options{Verifier: v, Store: e.db, RiskPolicy: risk, Leases: e.db, Now: e.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.auth.ResumeReadDispatch(); err != nil {
		t.Fatal(err)
	}
	e.svc.SetVaultParams(testVaultParams)
	pass := []byte(strings.Repeat("correct-horse-battery-staple-", 4))
	if err := e.svc.vault.Init(pass, testVaultParams, "test"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.vault.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	reg := &NetDeviceRegistry{Store: e.db, Vault: e.svc.vault}
	ctx := context.Background()
	if _, err := reg.RegisterNetDevice(ctx, cbsReq(netDevGrantDevice, "10.20.0.2")); err != nil {
		t.Fatal(err)
	}
	fw := cbsReq(netDevGrantFW, "10.20.0.1")
	fw.Family, fw.PinKind, fw.Pin, fw.Port = netdevcontract.FamilyPANOS, netdevcontract.PinTLSLeaf, testNetDevPin2, 443
	if _, err := reg.RegisterNetDevice(ctx, fw); err != nil {
		t.Fatal(err)
	}
	ge := &netDevGrantEnv{reconcileEnv: e}
	for _, id := range withCredential {
		if _, v, err := e.svc.netDevAdmin().SetCredential(ctx, NetDevCredential{DeviceID: id, Username: "nos", Secret: []byte(netDevGrantSecret), By: "admin"}); err != nil || v != 1 {
			t.Fatalf("set credential %s: v%d %v", id, v, err)
		}
	}
	return ge
}

func (e *netDevGrantEnv) device(id string) executordb.NetDevice {
	e.t.Helper()
	d, ok, err := e.db.GetNetDevice(id)
	if err != nil || !ok {
		e.t.Fatalf("device %s: %v %v", id, ok, err)
	}
	return d
}

// target freezes the current registry row of id with the given reads; a
// target naming a log read also freezes the current log key version.
func (e *netDevGrantEnv) target(id string, reads ...string) permit.NetDeviceTarget {
	e.t.Helper()
	d := e.device(id)
	v, err := e.svc.netDevAdmin().credentialVersion(netDevReadCredRef(d))
	if err != nil {
		e.t.Fatal(err)
	}
	t := permit.NetDeviceTarget{DeviceID: d.ID, TrustPin: d.PinValue, TrustGeneration: d.TrustGeneration, CredentialVersion: v, Reads: reads}
	if t.NamesLogRead() {
		if t.LogCredentialVersion, err = e.svc.netDevAdmin().credentialVersion(netDevLogCredRef(d)); err != nil {
			e.t.Fatal(err)
		}
	}
	return t
}

// grant proposes and approves a device read lease and returns its id.
func (e *netDevGrantEnv) grant(budget, intervalS int64, lifetime time.Duration, targets ...permit.NetDeviceTarget) string {
	e.t.Helper()
	e.grantSeq++
	id := fmt.Sprintf("00000000-0000-4000-8000-%012x", 0xd13b00+e.grantSeq)
	now := e.clock.Now()
	d := permit.ReadGrantDoc{
		Grant: permit.ReadGrantFormat, ID: id, Issuer: "root", CreatedUnix: now.Unix(),
		ExpiryUnix: now.Add(lifetime).Unix(), Trigger: permit.TriggerScheduled,
		Actions: []permit.ReadGrantAction{}, MinIntervalS: intervalS, RunBudget: budget,
		RateProfile: schedgrant.NetDeviceReadProfile, NetDeviceTargets: targets,
	}
	raw, err := json.Marshal(d)
	if err != nil {
		e.t.Fatal(err)
	}
	p, err := e.svc.auth.ProposeReadGrant(raw)
	if err != nil {
		e.t.Fatalf("propose: %v", err)
	}
	if _, err := e.svc.auth.ApproveReadGrantCLI(p.Digest, "test"); err != nil {
		e.t.Fatalf("approve: %v", err)
	}
	return id
}

// defaultGrant grants every CBS read on the switch with the default
// budget and the 15-minute floor.
func (e *netDevGrantEnv) defaultGrant() string {
	return e.grant(schedgrant.NetDeviceDefaultRunBudget, 900, permit.DefaultReadGrantLifetime,
		e.target(netDevGrantDevice, schedgrant.NetDeviceReadCBSVersion, schedgrant.NetDeviceReadCBSVLANs,
			schedgrant.NetDeviceReadCBSInterfaces, schedgrant.NetDeviceReadCBSMACTable, schedgrant.NetDeviceReadCBSLLDP))
}

func (e *netDevGrantEnv) read(id string, r pb.NetDeviceRead) error {
	got, err := e.svc.ReadNetDevice(context.Background(), &pb.ReadNetDeviceRequest{DeviceId: id, Read: r})
	if got != nil {
		e.t.Errorf("%s %v: reply %v, want none", id, r, got)
	}
	return err
}

func (e *netDevGrantEnv) check(id string, r pb.NetDeviceRead) (netDeviceGrant, error) {
	return e.svc.checkNetDeviceGrant(context.Background(), id, r, e.clock.Now())
}

// spent counts the reservations recorded for the device in the shared
// rolling-hour counter (a read grant budget of one denies after one).
func (e *netDevGrantEnv) spent(id string) int {
	e.t.Helper()
	n := 0
	for {
		ok, err := e.db.ReserveReadRun(e.anyActiveGrant(), fmt.Sprintf("probe-%d", n), netDevBudgetKey(id), e.clock.Now(), n+1, 0)
		if err != nil {
			e.t.Fatal(err)
		}
		if ok {
			return n
		}
		n++
		if n > schedgrant.NetDeviceMaxRunBudget {
			e.t.Fatal("spent counter does not converge")
		}
	}
}

func (e *netDevGrantEnv) activeGrant() (string, bool) {
	e.t.Helper()
	gs, err := e.db.ReadGrants()
	if err != nil {
		e.t.Fatal(err)
	}
	for _, g := range gs {
		if g.RevokedAt.IsZero() && e.clock.Now().Before(g.ExpiresAt) {
			return g.ID, true
		}
	}
	return "", false
}

func (e *netDevGrantEnv) anyActiveGrant() string {
	e.t.Helper()
	id, ok := e.activeGrant()
	if !ok {
		e.t.Fatal("no active grant to probe with")
	}
	return id
}

// TestNetDeviceReadNamesMatchGrantReads: every typed read of the RPC maps
// to the schedgrant read of the same name and family.
func TestNetDeviceReadNamesMatchGrantReads(t *testing.T) {
	logReads := []pb.NetDeviceRead{pb.NetDeviceRead_NET_DEVICE_READ_PANOS_LOG_TRAFFIC_HOURLY, pb.NetDeviceRead_NET_DEVICE_READ_PANOS_LOG_THREAT_HOURLY}
	for _, r := range append(append(append([]pb.NetDeviceRead{}, cbsReads...), panosReads...), logReads...) {
		name, ok := netDeviceGrantRead(r)
		fam, _ := netDeviceReadFamily(r)
		if !ok || !schedgrant.IsNetDeviceRead(name) || schedgrant.NetDeviceReadFamily(name) != string(fam) {
			t.Errorf("%v: grant read %q ok=%v", r, name, ok)
		}
	}
	// 11 and 12 are the NS-12 log reads; 13 is the first value outside the set.
	for _, r := range []pb.NetDeviceRead{pb.NetDeviceRead_NET_DEVICE_READ_UNSPECIFIED, pb.NetDeviceRead(13), pb.NetDeviceRead(-1)} {
		if name, ok := netDeviceGrantRead(r); ok {
			t.Errorf("%v maps to %q", r, name)
		}
	}
}

// netDevReadAuthorized reports whether err is the outcome of a CBS read in
// these tests that passed every authority check: the lease was spent and
// readCBS then refused the test credential (a plain string, not an SSH
// private key) before any device I/O. (Before ND-14 CBS device I/O the
// marker was Unimplemented.)
func netDevReadAuthorized(err error) bool {
	return err != nil && err.Error() == errNetDevCBSCredential.Error()
}

// TestReadNetDeviceGrantHappyPathRecordsSpend: an approved grant that
// matches the registry row lets the read past the authority checks (to
// the credential refusal, netDevReadAuthorized) and spends one unit of the
// shared per-device counter.
func TestReadNetDeviceGrantHappyPathRecordsSpend(t *testing.T) {
	e := newNetDevGrantEnv(t)
	id := e.defaultGrant()
	err := e.read(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION)
	if !netDevReadAuthorized(err) {
		t.Fatalf("read: %v, want authorized", err)
	}
	if strings.Contains(err.Error(), netDevGrantSecret) {
		t.Fatal("error repeats the credential")
	}
	if n := e.spent(netDevGrantDevice); n != 1 {
		t.Fatalf("spent %d, want 1", n)
	}
	recs := e.logs.find("netdev_read_authorized", "")
	if len(recs) != 1 || recs[0].attrs["grant"] != id || recs[0].attrs["device"] != netDevGrantDevice {
		t.Fatalf("audit records %v, want one for grant %s", recs, id)
	}
	e.logs.mu.Lock()
	for _, r := range e.logs.records {
		if strings.Contains(r.msg+fmt.Sprint(r.attrs), netDevGrantSecret) {
			t.Error("log repeats the credential")
		}
	}
	e.logs.mu.Unlock()
}

// TestCheckNetDeviceGrantErrorClasses: each refusal has its typed error
// and its status code, and no refused call spends.
func TestCheckNetDeviceGrantErrorClasses(t *testing.T) {
	cbsVersion := pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION
	for _, tc := range []struct {
		name  string
		setup func(e *netDevGrantEnv)
		want  error
		code  codes.Code
	}{
		{"no grant", func(*netDevGrantEnv) {}, ErrNoGrant, codes.PermissionDenied},
		{"grant for another device", func(e *netDevGrantEnv) {
			e.grant(24, 900, permit.DefaultReadGrantLifetime, e.target(netDevGrantFW, schedgrant.NetDeviceReadPANOSZones))
		}, ErrNoGrant, codes.PermissionDenied},
		{"revoked", func(e *netDevGrantEnv) {
			if err := e.svc.auth.RevokeReadGrant(e.defaultGrant(), "test"); err != nil {
				e.t.Fatal(err)
			}
		}, ErrNoGrant, codes.PermissionDenied},
		{"expired", func(e *netDevGrantEnv) {
			e.grant(24, 900, permit.ReadGrantMinLifetime, e.target(netDevGrantDevice, schedgrant.NetDeviceReadCBSVersion))
			e.clock.Add(permit.ReadGrantMinLifetime + time.Second)
		}, ErrGrantExpired, codes.PermissionDenied},
		{"read not granted", func(e *netDevGrantEnv) {
			e.grant(24, 900, permit.DefaultReadGrantLifetime, e.target(netDevGrantDevice, schedgrant.NetDeviceReadCBSLLDP))
		}, ErrReadNotGranted, codes.PermissionDenied},
		{"stale pin", func(e *netDevGrantEnv) {
			tg := e.target(netDevGrantDevice, schedgrant.NetDeviceReadCBSVersion)
			tg.TrustPin = testNetDevPin2
			e.grant(24, 900, permit.DefaultReadGrantLifetime, tg)
		}, ErrGrantStale, codes.PermissionDenied},
		{"stale generation", func(e *netDevGrantEnv) {
			tg := e.target(netDevGrantDevice, schedgrant.NetDeviceReadCBSVersion)
			tg.TrustGeneration++
			e.grant(24, 900, permit.DefaultReadGrantLifetime, tg)
		}, ErrGrantStale, codes.PermissionDenied},
		{"stale credential version", func(e *netDevGrantEnv) {
			tg := e.target(netDevGrantDevice, schedgrant.NetDeviceReadCBSVersion)
			tg.CredentialVersion = 2
			e.grant(24, 900, permit.DefaultReadGrantLifetime, tg)
		}, ErrGrantStale, codes.PermissionDenied},
		{"blocked", func(e *netDevGrantEnv) {
			e.defaultGrant()
			if _, err := e.db.BlockNetDevice(netDevGrantDevice, "test"); err != nil {
				e.t.Fatal(err)
			}
		}, ErrNetDevReadBlocked, codes.FailedPrecondition},
		{"tombstoned", func(e *netDevGrantEnv) {
			e.defaultGrant()
			if _, err := e.db.TombstoneNetDevice(netDevGrantDevice); err != nil {
				e.t.Fatal(err)
			}
		}, ErrNetDevReadGone, codes.NotFound},
		{"executor locked", func(e *netDevGrantEnv) {
			e.defaultGrant()
			e.svc.auth.Lock("test")
		}, ErrNetDevReadPaused, codes.FailedPrecondition},
		{"recovery pending", func(e *netDevGrantEnv) {
			e.defaultGrant()
			if err := e.db.SetRecoveryPending(); err != nil {
				e.t.Fatal(err)
			}
		}, ErrNetDevReadPaused, codes.FailedPrecondition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newNetDevGrantEnv(t)
			tc.setup(e)
			if _, err := e.check(netDevGrantDevice, cbsVersion); !errors.Is(err, tc.want) {
				t.Fatalf("check: %v, want %v", err, tc.want)
			}
			if got := status.Code(netDeviceGrantStatus(tc.want)); got != tc.code {
				t.Fatalf("status %v, want %v", got, tc.code)
			}
			if got := status.Code(e.read(netDevGrantDevice, cbsVersion)); got != tc.code {
				t.Fatalf("ReadNetDevice status %v, want %v", got, tc.code)
			}
			// The spend probe below reserves, which recovery refuses.
			if err := e.db.ClearRecoveryPending(); err != nil {
				t.Fatal(err)
			}
			if _, ok := e.activeGrant(); ok && e.spent(netDevGrantDevice) != 0 {
				t.Fatal("a refused check spent")
			}
		})
	}
}

// TestCheckNetDeviceGrantNoCredential: a device without a read credential
// is refused before any grant lookup.
func TestCheckNetDeviceGrantNoCredential(t *testing.T) {
	e := newNetDevGrantEnv(t)
	reg := &NetDeviceRegistry{Store: e.db, Vault: e.svc.vault}
	req := cbsReq("bare-sw", "10.20.0.7")
	req.Pin = strings.Repeat("ab", 32)
	if _, err := reg.RegisterNetDevice(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if _, err := e.check("bare-sw", pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION); !errors.Is(err, ErrNetDevReadNoCredential) {
		t.Fatalf("check: %v", err)
	}
	if status.Code(netDeviceGrantStatus(ErrNetDevReadNoCredential)) != codes.FailedPrecondition {
		t.Fatal("no credential is not FailedPrecondition")
	}
}

// TestNetDeviceGrantStaleAfterRepin: a re-pin (trust generation bump)
// leaves every older grant stale; reads stay refused, nothing re-binds.
func TestNetDeviceGrantStaleAfterRepin(t *testing.T) {
	e := newNetDevGrantEnv(t)
	e.defaultGrant()
	if err := e.read(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION); !netDevReadAuthorized(err) {
		t.Fatalf("before repin: %v", err)
	}
	if _, err := e.db.BumpTrustGeneration(netDevGrantDevice, testNetDevPin2); err != nil {
		t.Fatal(err)
	}
	for _, r := range cbsReads {
		if _, err := e.check(netDevGrantDevice, r); !errors.Is(err, ErrGrantStale) {
			t.Fatalf("%v after repin: %v, want ErrGrantStale", r, err)
		}
		if err := e.read(netDevGrantDevice, r); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%v after repin: %v, want PermissionDenied", r, err)
		}
	}
	// A new grant for the new generation works again.
	e.defaultGrant()
	if err := e.read(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VLANS); !netDevReadAuthorized(err) {
		t.Fatalf("with new grant: %v", err)
	}
}

// TestNetDeviceGrantStaleAfterRotation: a credential rotation revokes every
// older grant of the device (ADR 0010 D2), so none is merely stale: each is
// revoked in the store and no read is authorized. (The stale path itself is
// covered by TestNetDeviceGrantStaleAfterRepin, which bumps the trust
// generation without the lifecycle.)
func TestNetDeviceGrantStaleAfterRotation(t *testing.T) {
	e := newNetDevGrantEnv(t)
	e.defaultGrant()
	if _, v, err := e.svc.netDevAdmin().RotateCredential(context.Background(), NetDevCredential{
		DeviceID: netDevGrantDevice, Username: "nos", Secret: []byte("rotated-secret"), ExpectedVersion: 1, By: "admin"}); err != nil || v != 2 {
		t.Fatalf("rotate: v%d %v", v, err)
	}
	for _, r := range cbsReads {
		if _, err := e.check(netDevGrantDevice, r); !errors.Is(err, ErrNoGrant) {
			t.Fatalf("%v after rotation: %v, want ErrNoGrant (old lease revoked)", r, err)
		}
	}
	gs, err := e.db.ReadGrants()
	if err != nil {
		t.Fatal(err)
	}
	if len(gs) == 0 {
		t.Fatal("no stored lease")
	}
	for _, g := range gs {
		if g.RevokedAt.IsZero() {
			t.Errorf("lease %s still active after rotation", g.ID)
		}
	}
}

// TestNetDevLifecycleRevokesLeasesAheadOfRegistry (ADR 0010 D1/D2): a
// lease approved ahead of the registry (credential version or trust
// generation the device does not have yet) must not go live once a later
// credential set, rotation, block, unblock, re-pin or removal brings the
// registry to that identity. Each lifecycle step revokes every device read
// lease of the device, so the ahead lease is revoked in the store right
// after that step alone and, once the registry has caught up, it still
// authorizes no read. A lease of the other device is untouched.
func TestNetDevLifecycleRevokesLeasesAheadOfRegistry(t *testing.T) {
	ctx := context.Background()
	// The re-pin case runs the production Repin against a loopback SSH
	// endpoint that presents the new host key.
	repinSrv := startNetDevSSHServer(t)
	newPin := sshPinOf(repinSrv.key)
	rotate := func(e *netDevGrantEnv, from int64) {
		e.t.Helper()
		if _, v, err := e.svc.netDevAdmin().RotateCredential(ctx, NetDevCredential{
			DeviceID: netDevGrantDevice, Username: "nos", Secret: []byte("rotated-secret"), ExpectedVersion: from, By: "admin"}); err != nil || v != from+1 {
			e.t.Fatalf("rotate from v%d: v%d %v", from, v, err)
		}
	}
	block := func(e *netDevGrantEnv) {
		e.t.Helper()
		if _, err := e.svc.netDevAdmin().Block(ctx, netDevGrantDevice, "maintenance"); err != nil {
			e.t.Fatalf("block: %v", err)
		}
	}
	unblock := func(e *netDevGrantEnv) {
		e.t.Helper()
		if _, err := e.svc.netDevAdmin().Unblock(ctx, netDevGrantDevice, netDevConfirmWord); err != nil {
			e.t.Fatalf("unblock: %v", err)
		}
	}
	cases := []struct {
		name string
		// noCredential leaves the switch without a read credential
		// (credential version 0) before the lease is approved.
		noCredential bool
		// prepare runs before the lease is approved (nil for none).
		prepare func(*netDevGrantEnv)
		// ahead edits the lease target to an identity the registry reaches
		// only through lifecycle or catchUp.
		ahead func(*permit.NetDeviceTarget)
		// before is the refusal of the read before the lifecycle step.
		before error
		// lifecycle is the single admin step that must revoke the lease;
		// the store is checked right after it.
		lifecycle func(*netDevGrantEnv)
		// catchUp brings the registry to the lease's identity (nil when the
		// lifecycle step itself does).
		catchUp func(*netDevGrantEnv)
		// want is the refusal of the read after catch-up.
		want error
	}{
		// First credential set: a lease approved for credential version 1
		// while the device had no credential must not go live once the
		// admin stores the first credential (version 1).
		{"first credential set", true, nil, func(t *permit.NetDeviceTarget) { t.CredentialVersion = 1 }, ErrNetDevReadNoCredential,
			func(e *netDevGrantEnv) {
				if _, v, err := e.svc.netDevAdmin().SetCredential(ctx, NetDevCredential{
					DeviceID: netDevGrantDevice, Username: "nos", Secret: []byte(netDevGrantSecret), By: "admin"}); err != nil || v != 1 {
					e.t.Fatalf("set credential: v%d %v", v, err)
				}
			}, nil, ErrNoGrant},
		{"rotation", false, nil, func(t *permit.NetDeviceTarget) { t.CredentialVersion = 2 }, ErrGrantStale,
			func(e *netDevGrantEnv) { rotate(e, 1) }, nil, ErrNoGrant},
		// Block alone must revoke: the store is checked before the unblock
		// (which revokes too) and the rotation that catches up.
		{"block", false, nil, func(t *permit.NetDeviceTarget) { t.CredentialVersion = 2 }, ErrGrantStale,
			block, func(e *netDevGrantEnv) { unblock(e); rotate(e, 1) }, ErrNoGrant},
		// A lease approved while the device is blocked: only the unblock
		// can revoke it, so it is the step under test.
		{"unblock", false, block, func(t *permit.NetDeviceTarget) { t.CredentialVersion = 2 }, ErrNetDevReadBlocked,
			unblock, func(e *netDevGrantEnv) { rotate(e, 1) }, ErrNoGrant},
		// Re-pin through the production Repin (probe of the new key, the
		// permit check stubbed to approve), which reaches the ahead lease's
		// trust generation and pin itself.
		{"re-pin", false, nil, func(t *permit.NetDeviceTarget) { t.TrustGeneration = 2; t.TrustPin = newPin }, ErrGrantStale,
			func(e *netDevGrantEnv) {
				a := e.svc.netDevAdmin()
				d := &netDevDialer{target: repinSrv.addr}
				a.Dial = d.dial
				a.AuthorizeRepin = func(context.Context, NetDevRepinBinding, string) error { return nil }
				if _, err := a.Repin(ctx, netDevGrantDevice, testNetDevPin, newPin, "digest"); err != nil {
					e.t.Fatalf("repin: %v", err)
				}
			}, nil, ErrNoGrant},
		// Removal tombstones the id: no read at all, and the lease is
		// revoked so it cannot match a later registration.
		{"removal", false, nil, func(t *permit.NetDeviceTarget) { t.CredentialVersion = 2 }, ErrGrantStale,
			func(e *netDevGrantEnv) {
				if _, err := e.svc.netDevAdmin().Remove(ctx, netDevGrantDevice, netDevConfirmWord); err != nil {
					e.t.Fatalf("remove: %v", err)
				}
			}, nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var e *netDevGrantEnv
			if tc.noCredential {
				e = newNetDevGrantEnvWithCredentials(t, netDevGrantFW)
			} else {
				e = newNetDevGrantEnv(t)
			}
			if tc.prepare != nil {
				tc.prepare(e)
			}
			tgt := e.target(netDevGrantDevice, schedgrant.NetDeviceReadCBSVersion)
			tc.ahead(&tgt)
			id := e.grant(schedgrant.NetDeviceDefaultRunBudget, 900, time.Hour, tgt)
			fwID := e.grant(schedgrant.NetDeviceDefaultRunBudget, 900, time.Hour, e.target(netDevGrantFW, schedgrant.NetDeviceReadPANOSZones))
			// Ahead of the registry: refused before the lifecycle.
			if _, err := e.check(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION); !errors.Is(err, tc.before) {
				t.Fatalf("before %s: %v, want %v", tc.name, err, tc.before)
			}
			tc.lifecycle(e)
			revoked := map[string]bool{}
			gs, err := e.db.ReadGrants()
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range gs {
				revoked[g.ID] = !g.RevokedAt.IsZero()
			}
			if !revoked[id] {
				t.Errorf("%s left the lease ahead of the registry active", tc.name)
			}
			if revoked[fwID] {
				t.Errorf("%s revoked the other device's lease", tc.name)
			}
			if tc.catchUp != nil {
				tc.catchUp(e)
			}
			if tc.want == nil {
				// Removed: the device is gone, so no lease can cover it.
				if _, err := e.check(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION); err == nil {
					t.Fatal("read of a removed device authorized")
				}
				return
			}
			// The registry now has exactly the identity the lease named.
			cur := e.target(netDevGrantDevice, schedgrant.NetDeviceReadCBSVersion)
			if cur.TrustGeneration != tgt.TrustGeneration || cur.CredentialVersion != tgt.CredentialVersion || cur.TrustPin != tgt.TrustPin {
				t.Fatalf("registry at %+v, lease at %+v: catch-up did not reach the lease identity", cur, tgt)
			}
			if _, err := e.check(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION); !errors.Is(err, tc.want) {
				t.Fatalf("after %s and catch-up: %v, want %v (the ahead lease went live)", tc.name, err, tc.want)
			}
		})
	}
}

// setNetDevCredWriteHook installs f as the credential write stage hook for
// this test only.
func setNetDevCredWriteHook(t *testing.T, f func(stage netDevCredWriteStage, deviceID string)) {
	t.Helper()
	netDevCredWriteHook.Store(&f)
	t.Cleanup(func() { netDevCredWriteHook.Store(nil) })
}

// concurrentRead runs one CBS version read of the switch on another
// goroutine and returns its result.
func (e *netDevGrantEnv) concurrentRead() error {
	done := make(chan error, 1)
	go func() {
		got, err := e.svc.ReadNetDevice(context.Background(), &pb.ReadNetDeviceRequest{DeviceId: netDevGrantDevice, Read: pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION})
		if got != nil {
			err = errors.Join(err, fmt.Errorf("read reply %v, want none", got))
		}
		done <- err
	}()
	return <-done
}

// TestReadNetDeviceRefusedBetweenCredentialCommitAndRevocation (ADR 0010
// D1/D2): at every stage of a credential write (blocked before the commit,
// committed before the revocation, revoked before the unblock) a read on
// another goroutine is refused by the credential write lock (Unavailable;
// a lock taken only after the commit or released before the revocation
// fails this), the device is durably blocked, and the lease check alone
// (without the lock) refuses too. After the commit the new version is
// visible and leases approved ahead of the registry for it (one before the
// write, one inside the window) are active until the revocation. After the
// write both are revoked, the device is unblocked, and only a lease
// approved afterwards authorizes a read. First set, first rotation and a
// later rotation, each through the RPC handler (holding netDevAdminMu) and
// through NetDevAdmin directly.
func TestReadNetDeviceRefusedBetweenCredentialCommitAndRevocation(t *testing.T) {
	ctx := context.Background()
	type tcase struct {
		name string
		from int64 // credential version before the write
		rpc  bool  // through the RPC handler, else NetDevAdmin directly
	}
	var cases []tcase
	for _, c := range []tcase{{"first set", 0, false}, {"first rotation", 1, false}, {"later rotation", 2, false}} {
		cases = append(cases, c)
		c.rpc, c.name = true, c.name+" via RPC"
		cases = append(cases, c)
	}
	read := func(e *netDevGrantEnv) error {
		got, err := e.svc.ReadNetDevice(ctx, &pb.ReadNetDeviceRequest{DeviceId: netDevGrantDevice, Read: pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION})
		if got != nil {
			e.t.Errorf("read reply %v, want none", got)
		}
		return err
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var e *netDevGrantEnv
			if tc.from == 0 {
				e = newNetDevGrantEnvWithCredentials(t, netDevGrantFW)
			} else {
				e = newNetDevGrantEnv(t)
			}
			for v := int64(1); v < tc.from; v++ {
				if _, err := e.svc.RotateNetDeviceCredential(ctx, &pb.RotateNetDeviceCredentialRequest{DeviceId: netDevGrantDevice, Username: "nos",
					Secret: []byte("step-secret"), ExpectedCredentialVersion: v}); err != nil {
					t.Fatalf("prepare rotation from v%d: %v", v, err)
				}
			}
			tgt := e.target(netDevGrantDevice, schedgrant.NetDeviceReadCBSVersion)
			if tgt.CredentialVersion != tc.from {
				t.Fatalf("registry at credential version %d, want %d", tgt.CredentialVersion, tc.from)
			}
			tgt.CredentialVersion = tc.from + 1
			// Approved before the write, ahead of the registry.
			e.grant(schedgrant.NetDeviceDefaultRunBudget, 900, time.Hour, tgt)

			stages := map[netDevCredWriteStage]bool{}
			setNetDevCredWriteHook(t, func(stage netDevCredWriteStage, deviceID string) {
				if deviceID != netDevGrantDevice {
					return
				}
				stages[stage] = true
				wantVersion := tc.from
				if stage != netDevCredBeforeCommit {
					wantVersion = tc.from + 1
				}
				if cur := e.target(netDevGrantDevice, schedgrant.NetDeviceReadCBSVersion); cur.CredentialVersion != wantVersion {
					t.Errorf("stage %d: credential version %d, want %d", stage, cur.CredentialVersion, wantVersion)
				}
				if d := e.device(netDevGrantDevice); !d.Blocked || d.BlockReason != netDevCredChangeReason {
					t.Errorf("stage %d: blocked %v reason %q, want the durable credential change block", stage, d.Blocked, d.BlockReason)
				}
				_, active := e.activeGrant()
				switch stage {
				case netDevCredAfterCommit:
					// The window: committed, the ahead lease not yet revoked.
					if !active {
						t.Error("after commit: the ahead lease is already revoked; the window is not forced")
					}
					// A second lease approved inside the window.
					e.grant(schedgrant.NetDeviceDefaultRunBudget, 900, time.Hour, tgt)
				case netDevCredAfterRevoke:
					if active {
						t.Error("after revoke: a lease is still active")
					}
				}
				if err := e.concurrentRead(); status.Code(err) != codes.Unavailable {
					t.Errorf("concurrent read at stage %d: %v, want Unavailable (credential write lock held)", stage, err)
				}
				// Without the lock the block still refuses the lease check.
				if g, err := e.check(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION); err == nil {
					t.Errorf("lease check at stage %d authorized lease %s", stage, g.GrantID)
				}
				// spent records a probe reservation itself, so it is taken
				// once, in the window, covering the reads of both stages.
				if stage == netDevCredAfterCommit {
					if n := e.spent(netDevGrantDevice); n != 0 {
						t.Errorf("reads before the revocation spent %d", n)
					}
				}
			})
			var err error
			switch {
			case tc.rpc && tc.from == 0:
				_, err = e.svc.SetNetDeviceCredential(ctx, &pb.SetNetDeviceCredentialRequest{DeviceId: netDevGrantDevice, Username: "nos", Secret: []byte("first-secret")})
			case tc.rpc:
				_, err = e.svc.RotateNetDeviceCredential(ctx, &pb.RotateNetDeviceCredentialRequest{DeviceId: netDevGrantDevice, Username: "nos",
					Secret: []byte("rotated-secret"), ExpectedCredentialVersion: tc.from})
			case tc.from == 0:
				_, _, err = e.svc.netDevAdmin().SetCredential(ctx, NetDevCredential{DeviceID: netDevGrantDevice, Username: "nos", Secret: []byte("first-secret"), By: "admin"})
			default:
				_, _, err = e.svc.netDevAdmin().RotateCredential(ctx, NetDevCredential{DeviceID: netDevGrantDevice, Username: "nos",
					Secret: []byte("rotated-secret"), ExpectedVersion: tc.from, By: "admin"})
			}
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			for _, st := range []netDevCredWriteStage{netDevCredBeforeCommit, netDevCredAfterCommit, netDevCredAfterRevoke} {
				if !stages[st] {
					t.Fatalf("stage hook %d did not run", st)
				}
			}
			if d := e.device(netDevGrantDevice); d.Blocked {
				t.Fatalf("after %s: device still blocked (%q)", tc.name, d.BlockReason)
			}
			// Both ahead leases are revoked; the read is now refused for
			// lack of a lease, not for the write in progress.
			if id, ok := e.activeGrant(); ok {
				t.Fatalf("lease %s still active after %s", id, tc.name)
			}
			if err := read(e); status.Code(err) != codes.PermissionDenied {
				t.Fatalf("read after %s: %v, want PermissionDenied", tc.name, err)
			}
			// A lease approved after the write authorizes the read.
			e.grant(schedgrant.NetDeviceDefaultRunBudget, 900, time.Hour, tgt)
			if err := read(e); !netDevReadAuthorized(err) {
				t.Fatalf("read under a lease approved after %s: %v, want authorized", tc.name, err)
			}
		})
	}
}

// netDevBlockFaultStore wraps the executor database and fails
// BlockNetDevice after okBlocks calls passed through (-1: never).
// putFault fails PutSecret before writing (putFailBefore) or after a
// successful write (putFailAfter, an ambiguous commit).
type netDevBlockFaultStore struct {
	*executordb.DB
	okBlocks int
	blocks   int
	putFault int
}

const (
	putFailBefore = 1
	putFailAfter  = 2
)

func (s *netDevBlockFaultStore) PutSecret(v executordb.VaultSecret) error {
	switch s.putFault {
	case putFailBefore:
		return errors.New("injected put failure")
	case putFailAfter:
		if err := s.DB.PutSecret(v); err != nil {
			return err
		}
		return errors.New("injected put failure after write")
	}
	return s.DB.PutSecret(v)
}

func (s *netDevBlockFaultStore) BlockNetDevice(id, reason string) (executordb.NetDevice, error) {
	if s.okBlocks >= 0 && s.blocks >= s.okBlocks {
		return executordb.NetDevice{}, errors.New("injected block failure")
	}
	s.blocks++
	return s.DB.BlockNetDevice(id, reason)
}

// TestNetDevCredentialWriteFailsClosedWhenRevocationAndBlockFail (ADR 0010
// D1/D2): a lease approved ahead of the registry for the next credential
// version never authorizes a read, whatever part of the credential write
// fails. If the block before the commit fails, nothing is committed (the
// lease stays stale). If the revocation after the commit fails, its
// fallback block failing or finding the device already blocked, the device
// stays durably blocked from before the commit: reads are refused and
// Unblock is refused while the revocation fails; once it works Unblock
// revokes the ahead lease, and only a lease approved afterwards
// authorizes. First set and rotation.
func TestNetDevCredentialWriteFailsClosedWhenRevocationAndBlockFail(t *testing.T) {
	ctx := context.Background()
	down := errors.New("grant store down")
	type tcase struct {
		name     string
		okBlocks int  // netDevBlockFaultStore.okBlocks
		commits  bool // the new version gets committed
	}
	failures := []tcase{
		{"block before commit fails", 0, false},
		{"revocation and fallback block fail", 1, true},
		{"revocation fails, fallback finds the device blocked", -1, true},
	}
	for _, from := range []int64{0, 1} {
		for _, tc := range failures {
			name := map[int64]string{0: "first set", 1: "rotation"}[from] + ": " + tc.name
			t.Run(name, func(t *testing.T) {
				var e *netDevGrantEnv
				if from == 0 {
					e = newNetDevGrantEnvWithCredentials(t, netDevGrantFW)
				} else {
					e = newNetDevGrantEnv(t)
				}
				store := &netDevBlockFaultStore{DB: e.db, okBlocks: tc.okBlocks}
				a := e.svc.netDevAdmin()
				a.Store = store
				realRevoke := a.Revoke
				var failRevoke bool
				revokes := 0
				a.Revoke = func(id, reason string) error {
					revokes++
					if failRevoke {
						return down
					}
					return realRevoke(id, reason)
				}

				tgt := e.target(netDevGrantDevice, schedgrant.NetDeviceReadCBSVersion)
				tgt.CredentialVersion = from + 1
				ahead := e.grant(schedgrant.NetDeviceDefaultRunBudget, 900, time.Hour, tgt)

				failRevoke = true
				in := NetDevCredential{DeviceID: netDevGrantDevice, Username: "nos", Secret: []byte("new-secret"), ExpectedVersion: from, By: "admin"}
				var err error
				if from == 0 {
					_, _, err = a.SetCredential(ctx, in)
				} else {
					_, _, err = a.RotateCredential(ctx, in)
				}
				if err == nil {
					t.Fatal("credential write with injected failures succeeded")
				}
				if tc.commits != errors.Is(err, ErrNetDevRevoke) {
					t.Fatalf("credential write: %v, ErrNetDevRevoke %v, want %v", err, errors.Is(err, ErrNetDevRevoke), tc.commits)
				}
				wantVersion := from
				if tc.commits {
					wantVersion = from + 1
				}
				if v := e.target(netDevGrantDevice).CredentialVersion; v != wantVersion {
					t.Fatalf("credential version %d, want %d", v, wantVersion)
				}
				dev := e.device(netDevGrantDevice)
				if tc.commits != dev.Blocked || (tc.commits && dev.BlockReason != netDevCredChangeReason) {
					t.Fatalf("after the failed write: blocked %v reason %q, want blocked %v", dev.Blocked, dev.BlockReason, tc.commits)
				}
				if id, ok := e.activeGrant(); !ok || id != ahead {
					t.Fatalf("ahead lease %s not active (got %s %v); the case does not exercise it", ahead, id, ok)
				}
				// The ahead lease never authorizes: refused by the block, or
				// stale because nothing was committed.
				if err := e.concurrentRead(); err == nil || netDevReadAuthorized(err) {
					t.Fatalf("read with the ahead lease after the failed write: %v, want refused", err)
				}
				if g, err := e.check(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION); err == nil {
					t.Fatalf("lease check authorized lease %s", g.GrantID)
				}
				if n := e.spent(netDevGrantDevice); n != 0 {
					t.Fatalf("refused reads spent %d", n)
				}
				if !tc.commits {
					return
				}

				// Unblock retries the revocation and keeps the block while it
				// fails.
				n := revokes
				if _, err := a.Unblock(ctx, netDevGrantDevice, "yes"); !errors.Is(err, ErrNetDevRevoke) || revokes != n+1 {
					t.Fatalf("unblock with failing revocation: %v (revocations %d), want ErrNetDevRevoke after a retry", err, revokes-n)
				}
				if d := e.device(netDevGrantDevice); !d.Blocked {
					t.Fatal("refused unblock lifted the block")
				}
				failRevoke = false
				if d, err := a.Unblock(ctx, netDevGrantDevice, "yes"); err != nil || d.Blocked {
					t.Fatalf("unblock once revocation works: %+v %v", d, err)
				}
				if id, ok := e.activeGrant(); ok {
					t.Fatalf("lease %s still active after the unblock", id)
				}
				if err := e.concurrentRead(); status.Code(err) != codes.PermissionDenied {
					t.Fatalf("read after the unblock: %v, want PermissionDenied", err)
				}
				e.grant(schedgrant.NetDeviceDefaultRunBudget, 900, time.Hour, tgt)
				if err := e.concurrentRead(); !netDevReadAuthorized(err) {
					t.Fatalf("read under a lease approved afterwards: %v, want authorized", err)
				}
			})
		}
	}
}

// TestNetDevRefusedCredentialWriteLiftsItsBlock: a credential write the
// vault refuses (wrong expected version, existing first credential) or a
// store failure before the write commits nothing, revokes nothing and
// leaves the device unblocked. An ambiguous commit (written, then an
// error) counts as committed: the device stays blocked while the
// revocation fails. A device that was blocked before keeps its block and
// reason after a successful rotation.
func TestNetDevRefusedCredentialWriteLiftsItsBlock(t *testing.T) {
	ctx := context.Background()
	e := newNetDevGrantEnv(t)
	a := e.svc.netDevAdmin()
	realRevoke := a.Revoke
	revokes := 0
	a.Revoke = func(id, reason string) error {
		revokes++
		return realRevoke(id, reason)
	}
	if _, _, err := a.RotateCredential(ctx, NetDevCredential{DeviceID: netDevGrantDevice, Username: "nos", Secret: []byte("x-secret"), ExpectedVersion: 5, By: "admin"}); !errors.Is(err, ErrNetDevCredentialVersion) {
		t.Fatalf("rotation at a wrong version: %v", err)
	}
	if _, _, err := a.SetCredential(ctx, NetDevCredential{DeviceID: netDevGrantDevice, Username: "nos", Secret: []byte("x-secret"), By: "admin"}); !errors.Is(err, ErrNetDevCredentialExists) {
		t.Fatalf("second first set: %v", err)
	}
	if d := e.device(netDevGrantDevice); d.Blocked || revokes != 0 || e.target(netDevGrantDevice).CredentialVersion != 1 {
		t.Fatalf("after refused writes: blocked %v (%q), revocations %d, version %d", d.Blocked, d.BlockReason, revokes, e.target(netDevGrantDevice).CredentialVersion)
	}

	// A store failure before the write commits nothing: block lifted, no
	// revocation.
	store := &netDevBlockFaultStore{DB: e.db, okBlocks: -1, putFault: putFailBefore}
	a.Store = store
	if _, _, err := a.RotateCredential(ctx, NetDevCredential{DeviceID: netDevGrantDevice, Username: "nos", Secret: []byte("x-secret"), ExpectedVersion: 1, By: "admin"}); err == nil {
		t.Fatal("rotation with a failing store succeeded")
	}
	if d := e.device(netDevGrantDevice); d.Blocked || revokes != 0 || e.target(netDevGrantDevice).CredentialVersion != 1 {
		t.Fatalf("after a failed store: blocked %v (%q), revocations %d", d.Blocked, d.BlockReason, revokes)
	}

	// An ambiguous commit (written, then an error) is treated as committed:
	// the ahead lease is revoked, and the block stays while that fails.
	tgt := e.target(netDevGrantDevice, schedgrant.NetDeviceReadCBSVersion)
	tgt.CredentialVersion = 2
	e.grant(schedgrant.NetDeviceDefaultRunBudget, 900, time.Hour, tgt)
	store.putFault = putFailAfter
	realRevokeOK := a.Revoke
	a.Revoke = func(string, string) error { revokes++; return errors.New("grant store down") }
	if _, _, err := a.RotateCredential(ctx, NetDevCredential{DeviceID: netDevGrantDevice, Username: "nos", Secret: []byte("x-secret"), ExpectedVersion: 1, By: "admin"}); !errors.Is(err, ErrNetDevRevoke) {
		t.Fatalf("ambiguous commit with failing revocation: %v, want ErrNetDevRevoke", err)
	}
	if d := e.device(netDevGrantDevice); !d.Blocked || d.BlockReason != netDevCredChangeReason || e.target(netDevGrantDevice).CredentialVersion != 2 {
		t.Fatalf("after an ambiguous commit: blocked %v (%q), want the credential change block", d.Blocked, d.BlockReason)
	}
	if err := e.concurrentRead(); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("read after an ambiguous commit: %v, want FailedPrecondition (blocked)", err)
	}
	a.Revoke, a.Store = realRevokeOK, e.db
	if d, err := a.Unblock(ctx, netDevGrantDevice, "yes"); err != nil || d.Blocked {
		t.Fatalf("unblock: %+v %v", d, err)
	}
	if id, ok := e.activeGrant(); ok {
		t.Fatalf("ahead lease %s still active", id)
	}

	if _, err := e.db.BlockNetDevice(netDevGrantDevice, "maintenance"); err != nil {
		t.Fatal(err)
	}
	if _, v, err := a.RotateCredential(ctx, NetDevCredential{DeviceID: netDevGrantDevice, Username: "nos", Secret: []byte("y-secret"), ExpectedVersion: 2, By: "admin"}); err != nil || v != 3 {
		t.Fatalf("rotation of a blocked device: v%d %v", v, err)
	}
	if d := e.device(netDevGrantDevice); !d.Blocked || d.BlockReason != "maintenance" {
		t.Fatalf("after rotating a blocked device: blocked %v reason %q, want the earlier block", d.Blocked, d.BlockReason)
	}
}

// TestNetDeviceGrantPausedByLock: after Lock no read is authorized, even
// once the vault alone is unlocked again; only a credential unlock (which
// resumes read dispatch) lets reads continue.
func TestNetDeviceGrantPausedByLock(t *testing.T) {
	e := newNetDevGrantEnv(t)
	e.usePrivateKeyring()
	e.defaultGrant()
	if _, err := e.svc.Lock(context.Background(), &pb.LockRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.check(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION); !errors.Is(err, ErrNetDevReadPaused) {
		t.Fatalf("after lock: %v", err)
	}
	if err := e.read(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("after lock: %v, want FailedPrecondition", err)
	}
	if err := e.svc.vault.Unlock([]byte(strings.Repeat("correct-horse-battery-staple-", 4))); err != nil {
		t.Fatal(err)
	}
	if _, err := e.check(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION); !errors.Is(err, ErrNetDevReadPaused) {
		t.Fatalf("vault unlocked, keys locked: %v", err)
	}
	e.localUnlock()
	if _, err := e.check(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION); err != nil {
		t.Fatalf("after local credential unlock: %v", err)
	}
}

// localUnlock is the local credential unlock (keys scope) that resumes
// read dispatch for SSH, provider and device reads alike.
func (e *netDevGrantEnv) localUnlock() {
	e.t.Helper()
	resp, err := e.svc.Unlock(context.Background(), &pb.UnlockRequest{Passphrase: []byte(testPassphrase), Scope: pb.UnlockScope_UNLOCK_SCOPE_KEYS})
	if err != nil || !resp.GetKeysUnlocked() {
		e.t.Fatalf("local unlock: %v %v", resp, err)
	}
}

// TestNetDeviceGrantPausedAfterRecoveryUntilUnlock: a recovery login
// pauses device reads like every other read; finishing the recovery does
// not resume them, only the local credential unlock does.
func TestNetDeviceGrantPausedAfterRecoveryUntilUnlock(t *testing.T) {
	e := newNetDevGrantEnv(t)
	e.usePrivateKeyring()
	e.defaultGrant()
	v := pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION
	secret := []byte(strings.Repeat("r", 20))
	if err := e.db.SetTOTP(secret, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := e.db.UseTOTPStep(1); err != nil { // activates the secret
		t.Fatal(err)
	}
	if _, err := e.svc.RecoveryLogin(context.Background(), &pb.RecoveryLoginRequest{Code: totp.Code(secret, time.Now())}); err != nil {
		t.Fatalf("recovery login: %v", err)
	}
	if _, err := e.check(netDevGrantDevice, v); !errors.Is(err, ErrNetDevReadPaused) {
		t.Fatalf("recovery pending: %v, want ErrNetDevReadPaused", err)
	}
	// FinishRecovery's state change: the recovery is no longer pending.
	if err := e.db.ClearRecoveryPending(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.check(netDevGrantDevice, v); !errors.Is(err, ErrNetDevReadPaused) {
		t.Fatalf("recovery finished, not unlocked: %v, want ErrNetDevReadPaused", err)
	}
	if err := e.read(netDevGrantDevice, v); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("recovery finished, not unlocked: %v, want FailedPrecondition", err)
	}
	e.localUnlock()
	if _, err := e.check(netDevGrantDevice, v); err != nil {
		t.Fatalf("after local credential unlock: %v", err)
	}
}

// TestNetDeviceGrantRecheckAfterReserveReleases: a lock, re-pin, credential
// rotation or block between the reservation and the return refuses the
// read and gives the reservation back (budget and interval).
func TestNetDeviceGrantRecheckAfterReserveReleases(t *testing.T) {
	v := pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION
	for _, tc := range []struct {
		name  string
		act   func(e *netDevGrantEnv)
		want  error
		after func(e *netDevGrantEnv) // restores a state a new check may pass
	}{
		{"lock", func(e *netDevGrantEnv) { e.svc.auth.Lock("test") }, ErrNetDevReadPaused,
			func(e *netDevGrantEnv) { e.localUnlock() }},
		{"repin", func(e *netDevGrantEnv) {
			if _, err := e.db.BumpTrustGeneration(netDevGrantDevice, testNetDevPin2); err != nil {
				e.t.Fatal(err)
			}
		}, ErrGrantStale, func(e *netDevGrantEnv) { e.defaultGrant() }},
		{"rotation", func(e *netDevGrantEnv) {
			if _, _, err := e.svc.netDevAdmin().RotateCredential(context.Background(), NetDevCredential{
				DeviceID: netDevGrantDevice, Username: "nos", Secret: []byte("rotated-secret"), ExpectedVersion: 1, By: "admin"}); err != nil {
				e.t.Fatal(err)
			}
		}, ErrGrantStale, func(e *netDevGrantEnv) { e.defaultGrant() }},
		{"block", func(e *netDevGrantEnv) {
			if _, err := e.db.BlockNetDevice(netDevGrantDevice, "test"); err != nil {
				e.t.Fatal(err)
			}
		}, ErrNetDevReadBlocked, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newNetDevGrantEnv(t)
			e.usePrivateKeyring()
			e.defaultGrant()
			calls := 0
			hook := func() { calls++; tc.act(e) }
			netDevAfterReserve.Store(&hook)
			t.Cleanup(func() { netDevAfterReserve.Store(nil) })
			if _, err := e.check(netDevGrantDevice, v); !errors.Is(err, tc.want) {
				t.Fatalf("check: %v, want %v", err, tc.want)
			}
			netDevAfterReserve.Store(nil)
			if calls != 1 {
				t.Fatalf("hook ran %d times, want 1", calls)
			}
			if _, ok, err := e.db.ReadActionLastRun(netDevActionKey(schedgrant.NetDeviceReadCBSVersion), netDevBudgetKey(netDevGrantDevice)); err != nil || ok {
				t.Fatalf("interval still reserved: %v %v", ok, err)
			}
			if recs := e.logs.find("netdev_read_authorized", ""); len(recs) != 0 {
				t.Fatalf("refused read audited as authorized: %v", recs)
			}
			if tc.after != nil {
				tc.after(e)
				// The interval was released, so the same read runs at once.
				if _, err := e.check(netDevGrantDevice, v); err != nil {
					t.Fatalf("after release: %v", err)
				}
				return
			}
			if n := e.spent(netDevGrantDevice); n != 0 {
				t.Fatalf("spent %d after release, want 0", n)
			}
		})
	}
}

// TestNetDeviceGrantTooSoonAfterRestart: the interval refusal is told from
// the budget refusal by the durable counters, so a restarted executor (new
// authority and handler on the same store) still reports ErrTooSoon.
func TestNetDeviceGrantTooSoonAfterRestart(t *testing.T) {
	e := newNetDevGrantEnv(t)
	e.defaultGrant()
	v := pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION
	if _, err := e.check(netDevGrantDevice, v); err != nil {
		t.Fatal(err)
	}
	risk, err := riskpolicy.New(e.db)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := webauthnverify.New(webauthnverify.Config{RPID: "reconcile.test", Origins: []string{"https://reconcile.test"}, Counters: e.db}, nil)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := permit.New(permit.Options{Verifier: verifier, Store: e.db, RiskPolicy: risk, Leases: e.db, Now: e.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	restarted := NewService(auth, e.svc.keys, e.db, e.svc.reg, e.svc.log)
	restarted.Now = e.clock.Now
	if _, err := restarted.checkNetDeviceGrant(context.Background(), netDevGrantDevice, v, e.clock.Now()); !errors.Is(err, ErrNetDevReadPaused) {
		t.Fatalf("restart before unlock: %v, want ErrNetDevReadPaused", err)
	}
	if err := auth.ResumeReadDispatch(); err != nil { // local credential unlock
		t.Fatal(err)
	}
	e.clock.Add(schedgrant.NetDeviceMinInterval - time.Second)
	if _, err := restarted.checkNetDeviceGrant(context.Background(), netDevGrantDevice, v, e.clock.Now()); !errors.Is(err, ErrTooSoon) {
		t.Fatalf("within floor after restart: %v, want ErrTooSoon", err)
	}
	e.clock.Add(time.Second)
	if _, err := restarted.checkNetDeviceGrant(context.Background(), netDevGrantDevice, v, e.clock.Now()); err != nil {
		t.Fatalf("after floor: %v", err)
	}
}

// TestNetDeviceGrantBudgetNotTooSoon: an exhausted budget with no recent
// run of the read is ErrBudget, never ErrTooSoon.
func TestNetDeviceGrantBudgetNotTooSoon(t *testing.T) {
	e := newNetDevGrantEnv(t)
	e.grant(1, 900, permit.DefaultReadGrantLifetime, e.target(netDevGrantDevice, schedgrant.NetDeviceReadCBSVersion, schedgrant.NetDeviceReadCBSVLANs))
	if _, err := e.check(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION); err != nil {
		t.Fatal(err)
	}
	if _, err := e.check(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VLANS); !errors.Is(err, ErrBudget) {
		t.Fatalf("other read, budget spent: %v, want ErrBudget", err)
	}
}

// TestNetDeviceGrantFifteenMinuteFloor: the same read on the same device
// is refused within 15 minutes, also under a second grant and also when
// the grant asked for less; another read is not affected.
func TestNetDeviceGrantFifteenMinuteFloor(t *testing.T) {
	e := newNetDevGrantEnv(t)
	e.defaultGrant()
	v := pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION
	if _, err := e.check(netDevGrantDevice, v); err != nil {
		t.Fatal(err)
	}
	e.defaultGrant() // a second grant must not reset the floor
	e.clock.Add(schedgrant.NetDeviceMinInterval - time.Second)
	if _, err := e.check(netDevGrantDevice, v); !errors.Is(err, ErrTooSoon) {
		t.Fatalf("within floor: %v, want ErrTooSoon", err)
	}
	if status.Code(netDeviceGrantStatus(ErrTooSoon)) != codes.ResourceExhausted {
		t.Fatal("too soon is not ResourceExhausted")
	}
	if _, err := e.check(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VLANS); err != nil {
		t.Fatalf("other read: %v", err)
	}
	e.clock.Add(time.Second)
	if _, err := e.check(netDevGrantDevice, v); err != nil {
		t.Fatalf("after floor: %v", err)
	}
}

// TestNetDeviceGrantBudgetExhausted: the per-device rolling-hour budget is
// shared across reads and grants; the next call is ErrBudget.
func TestNetDeviceGrantBudgetExhausted(t *testing.T) {
	e := newNetDevGrantEnv(t)
	tg := e.target(netDevGrantDevice, schedgrant.NetDeviceReadCBSVersion, schedgrant.NetDeviceReadCBSVLANs, schedgrant.NetDeviceReadCBSLLDP)
	e.grant(2, 900, permit.DefaultReadGrantLifetime, tg)
	e.grant(2, 900, permit.DefaultReadGrantLifetime, tg)
	for _, r := range []pb.NetDeviceRead{pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VLANS} {
		if _, err := e.check(netDevGrantDevice, r); err != nil {
			t.Fatalf("%v: %v", r, err)
		}
	}
	_, err := e.check(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_LLDP)
	if !errors.Is(err, ErrBudget) {
		t.Fatalf("third read: %v, want ErrBudget", err)
	}
	if err := e.read(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_LLDP); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("rpc: %v, want ResourceExhausted", err)
	}
	e.clock.Add(permit.RollingHour + time.Second)
	if _, err := e.check(netDevGrantDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_LLDP); err != nil {
		t.Fatalf("after the hour: %v", err)
	}
}

// TestNetDeviceGrantConcurrentCallsKeepBudget: many concurrent calls
// against a budget of 3 succeed exactly three times. Concurrent RPCs for
// one device are partly refused by the one-read-per-device slot
// (Unavailable, before the spend; ND-14), so the RPC round authorizes at
// most three and spends exactly what it authorized; concurrent lease
// checks then use up the rest, and the total is exactly three.
func TestNetDeviceGrantConcurrentCallsKeepBudget(t *testing.T) {
	e := newNetDevGrantEnv(t)
	all := []string{schedgrant.NetDeviceReadCBSVersion, schedgrant.NetDeviceReadCBSVLANs, schedgrant.NetDeviceReadCBSInterfaces,
		schedgrant.NetDeviceReadCBSMACTable, schedgrant.NetDeviceReadCBSLLDP}
	e.grant(3, 900, permit.DefaultReadGrantLifetime, e.target(netDevGrantDevice, all...))
	var (
		wg                                 sync.WaitGroup
		mu                                 sync.Mutex
		exhausted, authorized, busy, bad   int
		checked, checkExhausted, checkElse int
	)
	for i := 0; i < 20; i++ {
		r := cbsReads[i%len(cbsReads)]
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := e.svc.ReadNetDevice(context.Background(), &pb.ReadNetDeviceRequest{DeviceId: netDevGrantDevice, Read: r})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case netDevReadAuthorized(err):
				authorized++
			case status.Code(err) == codes.ResourceExhausted:
				exhausted++
			case status.Code(err) == codes.Unavailable:
				busy++
			default:
				bad++
				t.Errorf("unexpected: %v", err)
			}
		}()
	}
	wg.Wait()
	if authorized < 1 || authorized > 3 || bad != 0 {
		t.Fatalf("authorized %d (want 1..3), exhausted %d, busy %d, other %d", authorized, exhausted, busy, bad)
	}
	// e.spent reserves a probe run, so it is only read at the end.
	for i := 0; i < 20; i++ {
		r := cbsReads[i%len(cbsReads)]
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := e.check(netDevGrantDevice, r)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				checked++
			case errors.Is(err, ErrBudget):
				checkExhausted++
			default:
				// The 15-minute floor of a read already run in the RPC
				// round refuses that read; it spends nothing.
				checkElse++
				if !errors.Is(err, ErrTooSoon) {
					t.Errorf("check %v: %v", r, err)
				}
			}
		}()
	}
	wg.Wait()
	if authorized+checked != 3 {
		t.Fatalf("authorized %d (rpc exhausted %d, busy %d) + checked %d, want 3 in total (exhausted %d, other %d)",
			authorized, exhausted, busy, checked, checkExhausted, checkElse)
	}
	if n := e.spent(netDevGrantDevice); n != 3 {
		t.Fatalf("spent %d, want 3", n)
	}
}
