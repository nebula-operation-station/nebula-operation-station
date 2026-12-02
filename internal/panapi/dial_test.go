// SPDX-License-Identifier: AGPL-3.0-or-later

package panapi

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/pvetransport"
)

// TestDialHookGetsTheCheckedEndpoint: with Options.Dial, New keeps the
// production address check, the hook receives exactly the checked
// endpoint literal, and the pinned handshake runs over the connection it
// returns.
func TestDialHookGetsTheCheckedEndpoint(t *testing.T) {
	ts := newTestServer(t, nil, replyXML(okBody))
	ep := netip.MustParseAddrPort("10.20.0.1:443")
	var dialled atomic.Pointer[string]
	c, err := New(Options{
		Endpoint:   ep,
		ServerName: "example.com", // the httptest certificate's DNS SAN
		Trust:      ts.leafPin(),
		Key:        func(context.Context) (string, error) { return testKey, nil },
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			dialled.Store(&address)
			var d net.Dialer
			return d.DialContext(ctx, network, ts.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Do(context.Background(), SystemInfoRequest()); err != nil {
		t.Fatal(err)
	}
	if got := dialled.Load(); got == nil || *got != ep.String() {
		t.Fatalf("dial address %v, want %s", got, ep)
	}
	if rec := ts.last.Load(); rec == nil || rec.panKey != testKey {
		t.Fatal("request did not carry the key header")
	}
}

// TestDialHookNeverSeesARefusedAddress: the address check runs before the
// hook, so a public endpoint is refused by New and the hook is never
// called; a pin mismatch over the hook sends no request.
func TestDialHookNeverSeesARefusedAddress(t *testing.T) {
	var calls atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("must not be called")
	}
	key := func(context.Context) (string, error) { return testKey, nil }
	if _, err := New(Options{Endpoint: netip.MustParseAddrPort("8.8.8.8:443"),
		Trust: pvetransport.Trust{LeafFingerprint: [32]byte{1}}, Key: key, Dial: dial}); !errors.Is(err, ErrAddressRefused) {
		t.Fatalf("err = %v, want ErrAddressRefused", err)
	}
	if calls.Load() != 0 {
		t.Fatal("dial hook called for a refused address")
	}

	ts := newTestServer(t, nil, replyXML(okBody))
	c, err := New(Options{Endpoint: netip.MustParseAddrPort("10.20.0.1:443"), ServerName: "example.com",
		Trust: pvetransport.Trust{LeafFingerprint: [32]byte{1}}, Key: key,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, ts.Listener.Addr().String())
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Do(context.Background(), SystemInfoRequest()); !errors.Is(err, ErrTrustMismatch) {
		t.Fatalf("err = %v, want ErrTrustMismatch", err)
	}
	if ts.hits.Load() != 0 {
		t.Fatal("request sent despite pin mismatch")
	}
}
