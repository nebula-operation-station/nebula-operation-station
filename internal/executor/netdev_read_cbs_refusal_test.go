// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/prototext"

	"github.com/nebula-operation-station/nebula-operation-station/internal/cbsparse"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevredact"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

// TestReadNetDeviceCBSRedactsFreeTextBeforeReturn: a VLAN name, a port
// description and LLDP texts that match the fail-closed keyword rule are
// replaced by the marker before the reply is built; the original text is
// neither in the reply nor in a log line, and the audit line counts it.
func TestReadNetDeviceCBSRedactsFreeTextBeforeReturn(t *testing.T) {
	e := newCBSEnv(t, "", cbsTestUser, nil)
	vlan := cbsFixture(t, "vlan_cbs350.txt")
	desc := cbsFixture(t, "interfaces_description_cbs350.txt")
	lldp := cbsFixture(t, "lldp_neighbors_cbs350.txt")
	// Same-width replacements keep the table columns intact.
	desc = strings.Replace(desc, "synthetic access port 1", "pw=Hunter2Secret!      ", 1)
	lldp = strings.Replace(lldp, "pve-node-a", "token-x9y8", 1)
	pv, _, err := cbsparse.ParseVLANs([]byte(vlan))
	if err != nil || len(pv) < 2 || len(pv[1].Name) < 4 {
		t.Fatalf("fixture vlans: %v %v", pv, err)
	}
	vlanName := pv[1].Name
	repl := "psk" + strings.Repeat("q", len(vlanName)-3)
	vlan = strings.Replace(vlan, " "+vlanName+" ", " "+repl+" ", 1)
	e.srv.set(func(s *cbsServer) {
		s.outputs["show interfaces description"] = desc
		s.outputs["show lldp neighbors"] = lldp
		s.outputs["show vlan"] = vlan
	})
	var texts []string
	for _, r := range []pb.NetDeviceRead{pb.NetDeviceRead_NET_DEVICE_READ_CBS_INTERFACES,
		pb.NetDeviceRead_NET_DEVICE_READ_CBS_LLDP, pb.NetDeviceRead_NET_DEVICE_READ_CBS_VLANS} {
		got, err := e.read(r)
		if err != nil {
			t.Fatalf("%v: %v", r, err)
		}
		text := prototext.Format(got)
		if !strings.Contains(text, netdevredact.CBSRedactedMarker) {
			t.Errorf("%v: no redaction marker in %s", r, text)
		}
		texts = append(texts, text)
	}
	if p := texts[0]; !strings.Contains(p, netdevredact.CBSRedactedMarker) {
		t.Errorf("port description not redacted: %s", p)
	}
	e.logs.mu.Lock()
	audits := 0
	for _, r := range e.logs.records {
		line := fmt.Sprintf("%s %v", r.msg, r.attrs)
		texts = append(texts, line)
		if strings.Contains(line, "redacted_unknown") {
			audits++
		}
	}
	e.logs.mu.Unlock()
	if audits != 3 {
		t.Errorf("%d audit lines with redacted_unknown, want 3", audits)
	}
	for _, s := range texts {
		for _, leak := range []string{"Hunter2Secret", "token-x9y8", repl} {
			if strings.Contains(s, leak) {
				t.Fatalf("output contains %q: %s", leak, s)
			}
		}
	}
}

// TestReadNetDeviceCBSUnusableCredentialSendsNothing: a credential without
// a user name, one that is not an SSH private key, and an encrypted key
// are refused after the spend with the fixed credential error and before
// any connection; the error repeats nothing of the secret.
func TestReadNetDeviceCBSUnusableCredentialSendsNothing(t *testing.T) {
	_, ck, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKeyWithPassphrase(ck, "", []byte("passphrase-for-test"))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		user   string
		secret []byte
	}{
		"no user":       {"", nil},
		"password":      {cbsTestUser, []byte("plain-password-0123456789")},
		"encrypted key": {cbsTestUser, pem.EncodeToMemory(blk)},
	} {
		t.Run(name, func(t *testing.T) {
			e := newCBSEnv(t, "", tc.user, tc.secret)
			got, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION)
			if got != nil || err == nil || err.Error() != errNetDevCBSCredential.Error() {
				t.Fatalf("got %v, %v; want %v", got, err, errNetDevCBSCredential)
			}
			if n := e.srv.conns.Load(); n != 0 {
				t.Fatalf("%d connections with an unusable credential", n)
			}
			for _, leak := range []string{"plain-password", "passphrase-for", "PRIVATE"} {
				if strings.Contains(err.Error(), leak) {
					t.Fatalf("error repeats %q", leak)
				}
			}
			e.assertNoSecret(name, err.Error())
		})
	}
}

// TestReadNetDeviceCBSRefusedKeyIsAHardStop: a device that refuses the key
// gets one authentication attempt and no command, and the read ends with
// the fixed error; the device is not blocked (the pin matched).
func TestReadNetDeviceCBSRefusedKeyIsAHardStop(t *testing.T) {
	e := newCBSEnv(t, "", cbsTestUser, nil)
	e.srv.set(func(s *cbsServer) { s.auth = func(string, ssh.PublicKey) bool { return false } })
	got, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION)
	if got != nil || err == nil || err.Error() != errNetDevCBSRefusedKey.Error() {
		t.Fatalf("got %v, %v; want %v", got, err, errNetDevCBSRefusedKey)
	}
	if a := e.srv.auths.Load(); a != 1 {
		t.Fatalf("%d auth attempts, want 1", a)
	}
	if len(e.srv.commands()) != 0 || e.device(cbsTestDevice).Blocked {
		t.Fatal("commands sent or device blocked after an auth failure")
	}
	e.assertNoSecret("auth", err.Error())
}

// TestReadNetDeviceCBSDatadumpRefusedStops: a device that does not accept
// terminal datadump gets no read command.
func TestReadNetDeviceCBSDatadumpRefusedStops(t *testing.T) {
	e := newCBSEnv(t, "", cbsTestUser, nil)
	e.srv.set(func(s *cbsServer) { delete(s.outputs, "terminal datadump") })
	got, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION)
	if got != nil || err == nil || err.Error() != errNetDevCBSDatadump.Error() {
		t.Fatalf("got %v, %v; want %v", got, err, errNetDevCBSDatadump)
	}
	if cmds := e.srv.commands(); strings.Join(cmds, "|") != "terminal datadump" {
		t.Fatalf("device received %q", cmds)
	}
}

// TestReadNetDeviceCBSOutputLimits: output over the transport cap and
// output with control characters are refused; a MAC table over the
// contract cap comes back cut at the cap and marked incomplete.
func TestReadNetDeviceCBSOutputLimits(t *testing.T) {
	t.Run("over byte cap", func(t *testing.T) {
		e := newCBSEnv(t, "", cbsTestUser, nil)
		big := strings.Repeat(strings.Repeat("x", 100)+"\n", netdevcontract.MaxCBSCommandOutputBytes/100+10)
		e.srv.set(func(s *cbsServer) { s.outputs["show version"] = big })
		got, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION)
		if got != nil || err == nil || err.Error() != errNetDevPANOSOverLimit.Error() {
			t.Fatalf("got %v, %v; want over limit", got, err)
		}
	})
	t.Run("control characters", func(t *testing.T) {
		e := newCBSEnv(t, "", cbsTestUser, nil)
		e.srv.set(func(s *cbsServer) { s.outputs["show version"] = "Model : \x1b[31mCBS\n" })
		got, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION)
		if got != nil || err == nil || err.Error() != errNetDevPANOSMalformed.Error() {
			t.Fatalf("got %v, %v; want malformed", got, err)
		}
	})
	t.Run("mac table over cap", func(t *testing.T) {
		e := newCBSEnv(t, "", cbsTestUser, nil)
		var b strings.Builder
		b.WriteString("    Vlan        Mac Address         Port       Type\n")
		b.WriteString("-------- --------------------- ---------- ----------\n")
		for i := 0; i < netdevcontract.MaxMACEntriesPerDevice+5; i++ {
			fmt.Fprintf(&b, "   1      02:00:00:%02x:%02x:%02x       gi1/0/1     dynamic\n", i>>16&0xff, i>>8&0xff, i&0xff)
		}
		if b.Len() > netdevcontract.MaxCBSCommandOutputBytes {
			t.Fatalf("synthetic table %d bytes exceeds the transport cap", b.Len())
		}
		e.srv.set(func(s *cbsServer) { s.outputs["show mac address-table"] = b.String() })
		got, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_MAC_TABLE)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(got.GetCbsMacTable().GetEntries()); n != netdevcontract.MaxMACEntriesPerDevice || !got.Incomplete {
			t.Fatalf("%d entries incomplete %v, want %d and incomplete", n, got.Incomplete, netdevcontract.MaxMACEntriesPerDevice)
		}
	})
}

// TestReadNetDeviceCBSLockedVaultSendsNothing: with the vault locked the
// authorized read is refused without a connection.
func TestReadNetDeviceCBSLockedVaultSendsNothing(t *testing.T) {
	e := newCBSEnv(t, "", cbsTestUser, nil)
	e.svc.vault.Lock()
	if _, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION); err == nil {
		t.Fatal("read with locked vault succeeded")
	}
	if e.srv.conns.Load() != 0 {
		t.Fatal("connection made with locked vault")
	}
}

// TestReadNetDeviceCBSDiscardsReadAcrossVaultLock: a vault lock while the
// session runs discards the result.
func TestReadNetDeviceCBSDiscardsReadAcrossVaultLock(t *testing.T) {
	e := newCBSEnv(t, "", cbsTestUser, nil)
	e.srv.set(func(s *cbsServer) {
		s.hook = func(cmd string) {
			if cmd == "show version" {
				e.svc.vault.Lock()
			}
		}
	})
	got, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION)
	if got != nil || err == nil || err.Error() != errNetDevPANOSChanged.Error() {
		t.Fatalf("got %v, %v; want %v", got, err, errNetDevPANOSChanged)
	}
}

// TestReadNetDeviceCBSOneSessionPerDevice: a second read while a session
// is open is Unavailable before its lease is spent.
func TestReadNetDeviceCBSOneSessionPerDevice(t *testing.T) {
	e := newCBSEnv(t, "", cbsTestUser, nil)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	e.srv.set(func(s *cbsServer) {
		s.hook = func(cmd string) {
			if cmd == "show version" {
				once.Do(func() { close(entered); <-release })
			}
		}
	})
	done := make(chan error, 1)
	go func() {
		_, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION)
		done <- err
	}()
	<-entered
	got, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_VLANS)
	if status.Code(err) != codes.Unavailable || got != nil {
		t.Errorf("second read: %v, want Unavailable", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("first read: %v", err)
	}
	if _, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_VLANS); err != nil {
		t.Fatalf("read after release: %v", err)
	}
}
