// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/schedgrant"
)

// The log key set through the RPC is the one the log reads use, stays apart
// from the read key, and a set or rotation ends the leases approved before.
func TestNetDeviceLogCredentialLifecycle(t *testing.T) {
	noFWLogWait(t)
	pe := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
	ctx := context.Background()
	fw := &fwlogFirewall{status: map[uint64]string{}}
	pe.srv.setReply(fw.reply)
	e := &fwlogEnv{panosEnv: pe, fw: fw, hour: pe.clock.Now().UTC().Truncate(time.Hour).Add(-time.Hour)}
	grant := func(reads ...string) {
		t.Helper()
		pe.grant(schedgrant.NetDeviceMaxRunBudget, 900, permit.DefaultReadGrantLifetime, pe.target(panosTestDevice, reads...))
	}

	// A lease from before the log key does not survive the set.
	grant(schedgrant.NetDeviceReadPANOSZones)
	key := []byte(panosTestLogKey)
	res, err := pe.svc.SetNetDeviceLogCredential(ctx, &pb.SetNetDeviceLogCredentialRequest{DeviceId: panosTestDevice, Secret: key})
	if err != nil {
		t.Fatal(err)
	}
	d := res.GetDevice()
	if d.GetLogCredentialVersion() != 1 || d.GetCredentialVersion() < 1 || d.GetBlocked() {
		t.Fatalf("set reply %v", d)
	}
	if !bytes.Equal(key, make([]byte, len(key))) {
		t.Fatal("secret buffer not wiped")
	}
	if _, err := pe.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("read under the old lease: %v, want PermissionDenied", err)
	}

	grant(schedgrant.NetDeviceReadPANOSLogTrafficHourly, schedgrant.NetDeviceReadPANOSLogThreatHourly)
	if _, err := e.readLog(fwlogTrafficRead); err != nil {
		t.Fatalf("log read with the stored key: %v", err)
	}
	reqs := pe.srv.requests()
	if len(reqs) == 0 {
		t.Fatal("the firewall saw no request")
	}
	for _, r := range reqs {
		if r.panKey != panosTestLogKey {
			t.Fatal("a log read sent another key")
		}
	}

	again := []byte(panosTestLogKey + "x")
	if _, err := pe.svc.SetNetDeviceLogCredential(ctx, &pb.SetNetDeviceLogCredentialRequest{DeviceId: panosTestDevice, Secret: again}); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("second set: %v, want AlreadyExists", err)
	}
	for _, v := range []int64{0, 2} {
		_, err := pe.svc.RotateNetDeviceLogCredential(ctx, &pb.RotateNetDeviceLogCredentialRequest{DeviceId: panosTestDevice, ExpectedLogCredentialVersion: v, Secret: []byte("n" + panosTestLogKey)})
		if err == nil {
			t.Fatalf("rotation at version %d accepted", v)
		}
	}
	rot, err := pe.svc.RotateNetDeviceLogCredential(ctx, &pb.RotateNetDeviceLogCredentialRequest{DeviceId: panosTestDevice, ExpectedLogCredentialVersion: 1, Secret: []byte("n" + panosTestLogKey)})
	if err != nil || rot.GetDevice().GetLogCredentialVersion() != 2 || rot.GetDevice().GetCredentialVersion() != d.GetCredentialVersion() || rot.GetDevice().GetBlocked() {
		t.Fatalf("rotate: %v %v", rot.GetDevice(), err)
	}
	if got, v, err := pe.svc.openPANOSLogKey(pe.device(panosTestDevice)); err != nil || v != 2 || got != "n"+panosTestLogKey {
		t.Fatalf("stored log key v%d, %v", v, err)
	}
	if _, err := e.readLog(fwlogThreatRead); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("log read under the lease of version 1: %v, want PermissionDenied", err)
	}
	e.assertNoLogSecret("lifecycle", res.String(), rot.String())
}

// A refused log key stores nothing, wipes the buffer and never appears in
// the error.
func TestNetDeviceLogCredentialRefusals(t *testing.T) {
	pe := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
	ctx := context.Background()
	for name, c := range map[string]struct {
		device, key string
		code        codes.Code
	}{
		"read key":       {panosTestDevice, panosTestKey, codes.InvalidArgument},
		"empty":          {panosTestDevice, "", codes.InvalidArgument},
		"two lines":      {panosTestDevice, "LOGKEY\nLOGKEY", codes.InvalidArgument},
		"too long":       {panosTestDevice, strings.Repeat("LOGKEY", 1000), codes.InvalidArgument},
		"unknown device": {"no-such-fw", panosTestLogKey, codes.NotFound},
	} {
		b := []byte(c.key)
		_, err := pe.svc.SetNetDeviceLogCredential(ctx, &pb.SetNetDeviceLogCredentialRequest{DeviceId: c.device, Secret: b})
		if status.Code(err) != c.code {
			t.Errorf("%s: %v, want %v", name, err, c.code)
		}
		if err != nil && c.key != "" && strings.Contains(err.Error(), c.key) {
			t.Errorf("%s: the error carries the key", name)
		}
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Errorf("%s: buffer not wiped", name)
		}
	}
	dev := pe.device(panosTestDevice)
	if v, err := pe.svc.netDevAdmin().credentialVersion(netDevLogCredRef(dev)); err != nil || v != 0 || dev.Blocked {
		t.Fatalf("a refused key left version %d, blocked %v, %v", v, dev.Blocked, err)
	}
}

// Only a PAN-OS device takes a log key; a failed revocation leaves the
// device blocked, as for the read credential.
func TestNetDevLogCredentialFamilyAndRevocation(t *testing.T) {
	e := newNetDevTestEnv(t)
	sw := registerTestNetDev(t, e, "core-sw", "10.20.0.2", testNetDevPin)
	rev := &netDevRevokes{}
	a := &NetDevAdmin{Store: e.store, Vault: e.vault, Revoke: rev.revoke}
	in := NetDevCredential{By: "admin", DeviceID: sw.ID, Secret: []byte("log-api-key")}
	if _, _, err := a.SetLogCredential(t.Context(), in); !errors.Is(err, ErrNetDevLogCredentialFamily) || rev.count() != 0 {
		t.Fatalf("log key for a switch: %v, %d revocations", err, rev.count())
	}
	if slices.Contains(e.secretIDs(t), netDevLogCredRef(sw)) {
		t.Fatal("log key stored for a switch")
	}

	pe := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
	b := pe.svc.netDevAdmin()
	b.Revoke = func(string, string) error { return errors.New("grant store down") }
	in.DeviceID = panosTestDevice
	if _, _, err := b.SetLogCredential(t.Context(), in); !errors.Is(err, ErrNetDevRevoke) {
		t.Fatalf("failed revocation: %v, want ErrNetDevRevoke", err)
	}
	if !pe.device(panosTestDevice).Blocked {
		t.Fatal("device not blocked after a failed revocation")
	}
}
