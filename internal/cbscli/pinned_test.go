// SPDX-License-Identifier: AGPL-3.0-or-later

package cbscli

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/sshtransport"
)

// pinOf is the registry pin of target's host key: SHA-256 of its wire form.
func pinOf(t sshtransport.Target) [sha256.Size]byte {
	return sha256.Sum256(t.HostKey.Marshal())
}

// TestOpenPinnedMatchingDigestRunsCommands: with the SHA-256 pin of the
// device's host key the session opens and runs an allowlisted command.
func TestOpenPinnedMatchingDigestRunsCommands(t *testing.T) {
	f := newFakeCBS()
	target, key := f.start(t)
	pin := pinOf(target)
	target.HostKey = nil
	s, err := newTestDriver().OpenPinned(context.Background(), target, pin, key, Options{})
	if err != nil {
		t.Fatalf("OpenPinned: %v", err)
	}
	defer s.Close()
	out, err := s.Run(context.Background(), ShowVersion())
	if err != nil || string(out) != synthVersion {
		t.Fatalf("show version = %q, %v", out, err)
	}
	s.Close()
	if got := f.got(); !slices.Equal(got, []string{"terminal datadump", "show version"}) {
		t.Fatalf("device received %q", got)
	}
	// The probe sends no user name or key: only the credentialed
	// connection authenticates.
	if auths, sessions, _, _, _ := f.counts(); auths != 1 || sessions != 1 {
		t.Fatalf("auths %d sessions %d, want 1 and 1", auths, sessions)
	}
}

// TestOpenPinnedWrongDigestStopsBeforeLogin: a host key whose digest is
// not the pin is a hard stop before authentication: the device sees no
// user name, no key and no command, and the error matches both
// ErrHostKeyPinMismatch and the sshtransport mismatch class without
// repeating either digest.
func TestOpenPinnedWrongDigestStopsBeforeLogin(t *testing.T) {
	f := newFakeCBS()
	target, key := f.start(t)
	right := pinOf(target)
	wrong := right
	wrong[0] ^= 0xff
	target.HostKey = nil
	s, err := newTestDriver().OpenPinned(context.Background(), target, wrong, key, Options{})
	if err == nil {
		s.Close()
		t.Fatal("OpenPinned succeeded with a wrong pin")
	}
	if !errors.Is(err, ErrHostKeyPinMismatch) || sshtransport.ClassOf(err) != sshtransport.ClassHostKeyMismatch {
		t.Fatalf("err = %v, want ErrHostKeyPinMismatch with class %s", err, sshtransport.ClassHostKeyMismatch)
	}
	if auths, sessions, _, _, _ := f.counts(); auths != 0 || sessions != 0 {
		t.Fatalf("auths %d sessions %d after a pin mismatch, want 0", auths, sessions)
	}
	if got := f.got(); len(got) != 0 {
		t.Fatalf("device received %q", got)
	}
	for _, leak := range []string{string(right[:]), string(wrong[:]), "SHA256:"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("error repeats a digest: %v", err)
		}
	}
}

// TestOpenPinnedRefusesBadTargets: a target that already carries a host
// key, or more than one endpoint, is refused without connecting.
func TestOpenPinnedRefusesBadTargets(t *testing.T) {
	f := newFakeCBS()
	target, key := f.start(t)
	pin := pinOf(target)
	withKey := target
	two := target
	two.HostKey = nil
	two.Endpoints = append(slices.Clone(target.Endpoints), target.Endpoints[0])
	none := target
	none.HostKey, none.Endpoints = nil, nil
	for name, tg := range map[string]sshtransport.Target{"host key set": withKey, "two endpoints": two, "no endpoint": none} {
		if s, err := newTestDriver().OpenPinned(context.Background(), tg, pin, key, Options{}); err == nil {
			s.Close()
			t.Errorf("%s: OpenPinned succeeded", name)
		}
	}
	if auths, sessions, _, _, _ := f.counts(); auths != 0 || sessions != 0 {
		t.Fatalf("auths %d sessions %d, want 0", auths, sessions)
	}
}

// TestOpenPinnedUnreachableKeepsClass: a device that cannot be reached is
// reported with the transport's unreachable class, not as a mismatch.
func TestOpenPinnedUnreachableKeepsClass(t *testing.T) {
	d := newTestDriver()
	d.Transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no route")
	}
	target := sshtransport.Target{HostID: "sw", User: "nos-read",
		Endpoints: []sshtransport.Endpoint{{Host: "127.0.0.1", Port: 1}}}
	_, err := d.OpenPinned(context.Background(), target, [sha256.Size]byte{1}, signer(t), Options{})
	if err == nil || errors.Is(err, ErrHostKeyPinMismatch) || sshtransport.ClassOf(err) != sshtransport.ClassUnreachable {
		t.Fatalf("err = %v, want class %s", err, sshtransport.ClassUnreachable)
	}
}
