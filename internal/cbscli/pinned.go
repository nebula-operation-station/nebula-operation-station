// SPDX-License-Identifier: AGPL-3.0-or-later

package cbscli

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/nebula-operation-station/nebula-operation-station/internal/sshtransport"
)

// ErrHostKeyPinMismatch: the device presented a host key whose SHA-256 is
// not the pin, or a key the transport policy does not accept (which can
// never be the pinned one). Nothing was sent: no user name, no key, no
// command. The error also has sshtransport.ClassHostKeyMismatch.
var ErrHostKeyPinMismatch = errors.New("cbscli: host key does not match the pinned digest")

// OpenPinned is Open for a device whose trust pin is the SHA-256 of its SSH
// host key in wire format (netdevcontract.PinSSHHostKey) rather than the
// key itself. t must have exactly one endpoint and no HostKey.
//
// It first reads the host key without authenticating (sshtransport Probe,
// which stops the handshake in the host key callback), and refuses unless
// the key's SHA-256 equals pin. Only then does it Open with that exact key
// as t.HostKey, so sshtransport checks on the credentialed connection that
// the device proves possession of the same key and negotiates only its
// type; a key swapped between probe and login is a host key mismatch
// there. A failed probe keeps its sshtransport class.
func (d *Driver) OpenPinned(ctx context.Context, t sshtransport.Target, pin [sha256.Size]byte, signer ssh.Signer, opts Options) (*Session, error) {
	if t.HostKey != nil {
		return nil, errors.New("cbscli: open pinned: target already carries a host key")
	}
	if len(t.Endpoints) != 1 {
		return nil, fmt.Errorf("cbscli: open pinned: need exactly one endpoint, got %d", len(t.Endpoints))
	}
	key, err := d.Transport.Probe(ctx, t.Endpoints[0])
	if err != nil {
		if sshtransport.ClassOf(err) == sshtransport.ClassInvalid {
			// The key fails the spec 08 policy; the pinned key passed it
			// at registration, so this is another key.
			return nil, pinMismatch(t.HostID)
		}
		return nil, fmt.Errorf("cbscli: open pinned %s: probe: %w", t.HostID, err)
	}
	got := sha256.Sum256(key.Marshal())
	if subtle.ConstantTimeCompare(got[:], pin[:]) != 1 {
		return nil, pinMismatch(t.HostID)
	}
	t.HostKey = key
	return d.Open(ctx, t, signer, opts)
}

// pinMismatch builds the mismatch error. It names neither the presented
// nor the pinned digest.
func pinMismatch(hostID string) error {
	return fmt.Errorf("cbscli: open pinned %s: %w: %w", hostID, ErrHostKeyPinMismatch,
		&sshtransport.Error{Class: sshtransport.ClassHostKeyMismatch, Detail: "presented host key does not match the pin"})
}
