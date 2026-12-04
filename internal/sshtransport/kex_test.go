// SPDX-License-Identifier: AGPL-3.0-or-later

package sshtransport

import (
	"context"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/nebula-operation-station/nebula-operation-station/internal/hostrun/hostruntest"
)

// dialTestSSHD dials a hostruntest server that offers only kex, with the
// unchanged executor client configuration.
func dialTestSSHD(t *testing.T, kex string) (*Client, error) {
	t.Helper()
	user := edSigner(t)
	s := hostruntest.StartWithConfig(t, user.PublicKey(), func(c *ssh.ServerConfig) {
		c.KeyExchanges = []string{kex}
	})
	ep, err := ParseEndpoint(s.Addr)
	if err != nil {
		t.Fatal(err)
	}
	return fast.Dial(context.Background(), Target{HostID: "h1", Endpoints: []Endpoint{ep}, User: "nebula", HostKey: s.HostKey.PublicKey()}, user)
}

func TestClientNegotiatesMLKEM768X25519(t *testing.T) {
	c, err := dialTestSSHD(t, ssh.KeyExchangeMLKEM768X25519)
	if err != nil {
		t.Fatalf("server offering only %s: %v", ssh.KeyExchangeMLKEM768X25519, err)
	}
	defer c.Close()
	md, ok := c.Conn.(ssh.AlgorithmsConnMetadata)
	if !ok {
		t.Fatal("connection does not report negotiated algorithms")
	}
	if got := md.Algorithms().KeyExchange; got != ssh.KeyExchangeMLKEM768X25519 {
		t.Fatalf("negotiated kex %q, want %q", got, ssh.KeyExchangeMLKEM768X25519)
	}
	// The connection is usable, not just negotiated.
	out, err := mustSession(t, c).Output("echo ok")
	if err != nil || string(out) != "ok\n" {
		t.Fatalf("exec: %q %v", out, err)
	}
}

// TestClientRejectsKexItDoesNotOffer is the counter-check: if the server's
// only kex is one the client does not offer, the handshake must fail, so
// the test above really depends on the client offering ML-KEM.
func TestClientRejectsKexItDoesNotOffer(t *testing.T) {
	// Implemented server-side by x/crypto but not in the client defaults.
	c, err := dialTestSSHD(t, ssh.KeyExchangeDH16SHA512)
	if err == nil {
		c.Close()
		t.Fatalf("client connected with %s, which it should not offer", ssh.KeyExchangeDH16SHA512)
	}
	e := wantClass(t, err, ClassUnreachable)
	if len(e.Attempts) != 1 || e.Attempts[0].Stage != StageHandshake {
		t.Fatalf("attempts %+v", e.Attempts)
	}
	var ne *ssh.AlgorithmNegotiationError
	if !errors.As(e.Attempts[0].Err, &ne) || ne.What != "key exchange" {
		t.Fatalf("want key exchange negotiation error, got %v", e.Attempts[0].Err)
	}
}

func mustSession(t *testing.T, c *Client) *ssh.Session {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
