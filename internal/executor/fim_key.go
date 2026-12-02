// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/nebula-operation-station/nebula-operation-station/internal/canonical"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
)

// D6 installation key (ADR 0015 D6 "Content hashes and secrets"; details
// in docs/implementation/integrity-wiring-decisions.md, "D6 installation
// key").
//
// The installation key is 32 bytes from crypto/rand, stored only as the
// vault secret fimInstallationKeyID and created on first use. k_host is
// HKDF-SHA-256(ikm = installation key, salt = empty,
// info = "nebula-fim-content-v1" || 0x00 || host ID). Changing the ID, the
// size or the encoding re-baselines every keyed path on every host.
//
// Neither key ever leaves the executor: no RPC, CLI, export, log line or
// error carries them, and nothing here keys a caller-supplied value (that
// would be a guessing oracle). The ID is reserved (executordb.
// IsReservedSecretID): a run cannot name it in nebula_secrets, SetSecret
// and DeleteSecret refuse it, and the store refuses to delete it. A locked
// or missing vault is an error, never a substitute key; so is a key that
// was created once and is gone (the marker written with it remains).
const (
	// fimInstallationKeyID is the fixed vault ID of the installation key.
	fimInstallationKeyID = executordb.FIMInstallationKeySecretID
	// fimInstallationKeySize is the size of the installation key.
	fimInstallationKeySize = 32
	// fimInstallationKeyActor is the vault author of the key. It is no
	// RPC caller name ("<role>:uid<n>" or "unknown"), so a key written
	// through SetSecret is recognised and refused.
	fimInstallationKeyActor = "executor fim-key"
	// fimHostKeyInfo is the HKDF info label; a 0x00 byte and the host ID
	// follow it.
	fimHostKeyInfo = "nebula-fim-content-v1"
)

var (
	// ErrFIMKeyUnavailable means the installation key cannot be read or
	// created now (vault locked, not initialised, store error). It wraps
	// the cause, which never contains key material.
	ErrFIMKeyUnavailable = errors.New("executor: fim installation key unavailable")
	// ErrFIMKeyInvalid means the stored installation key was not written
	// once by the executor (replaced, planted, wrong size or all zero).
	// It is never repaired automatically: a new key re-baselines every
	// keyed path.
	ErrFIMKeyInvalid = errors.New("executor: fim installation key in the vault is not the executor's original key")
	// ErrFIMKeyMissing means the installation key was created once and its
	// vault row is gone. It also matches ErrFIMKeyInvalid. A new key is
	// never created in its place: that would re-baseline every keyed path.
	ErrFIMKeyMissing = errors.New("executor: fim installation key was created and is missing")
	// ErrFIMHostID means the host ID is empty or not a valid host ID.
	ErrFIMHostID = errors.New("executor: fim host key: invalid host ID")
)

// fimHostKey returns k_host for hostID (ADR 0015 D6). It creates the
// installation key on the first call of the installation.
func (s *Service) fimHostKey(ctx context.Context, hostID string) ([fimscan.HostKeySize]byte, error) {
	var out [fimscan.HostKeySize]byte
	if err := ctx.Err(); err != nil {
		return out, fmt.Errorf("fim host key: %w", err)
	}
	if !canonical.ValidHostID(hostID) {
		return out, ErrFIMHostID
	}
	ikm, err := s.fimInstallationKey()
	if err != nil {
		return out, err
	}
	defer clear(ikm)
	return deriveFIMHostKey(ikm, hostID)
}

// deriveFIMHostKey is the fixed k_host encoding. Its input is the
// installation key, never a caller-supplied value.
func deriveFIMHostKey(ikm []byte, hostID string) ([fimscan.HostKeySize]byte, error) {
	var out [fimscan.HostKeySize]byte
	if !canonical.ValidHostID(hostID) {
		return out, ErrFIMHostID
	}
	if len(ikm) != fimInstallationKeySize {
		return out, ErrFIMKeyInvalid
	}
	k, err := hkdf.Key(sha256.New, ikm, nil, fimHostKeyInfo+"\x00"+hostID, fimscan.HostKeySize)
	if err != nil {
		return out, fmt.Errorf("fim host key: derive: %w", err)
	}
	copy(out[:], k)
	clear(k)
	return out, nil
}

// fimInstallationKey opens the installation key, creating it as version 1
// if it does not exist. Concurrent first calls all return the one key that
// won the insert. The caller wipes the result.
func (s *Service) fimInstallationKey() ([]byte, error) {
	if s.vault == nil || s.db == nil {
		return nil, fmt.Errorf("%w: no executor vault", ErrFIMKeyUnavailable)
	}
	key, err := s.openFIMInstallationKey()
	if !errors.Is(err, vault.ErrNotFound) {
		return key, err
	}
	fresh := make([]byte, fimInstallationKeySize)
	defer clear(fresh)
	if _, err := rand.Read(fresh); err != nil {
		return nil, fmt.Errorf("%w: random: %w", ErrFIMKeyUnavailable, err)
	}
	// Version 1 only: the store writes the key and its marker in one
	// transaction, refuses if a key row exists (ErrSecretVersion) and
	// refuses if the marker exists without one (ErrFIMKeyLost). An
	// existing secret also makes the vault ask for version 2, which is
	// refused. Either way a key that exists is never replaced, and a key
	// that existed is never recreated.
	_, err = s.vault.PutWithCommit(fimInstallationKeyID, fresh, fimInstallationKeyActor, func(sec executordb.VaultSecret) error {
		if sec.Version != 1 {
			return executordb.ErrSecretVersion
		}
		return s.db.PutFIMInstallationKey(sec)
	})
	switch {
	case errors.Is(err, executordb.ErrFIMKeyLost):
		return nil, errFIMKeyMissing
	case err != nil && !errors.Is(err, vault.ErrConcurrentChange):
		return nil, fmt.Errorf("%w: create: %w", ErrFIMKeyUnavailable, err)
	}
	// Read back, so every caller returns the stored key, ours or the one
	// a concurrent first call committed.
	key, err = s.openFIMInstallationKey()
	if errors.Is(err, vault.ErrNotFound) {
		return nil, fmt.Errorf("%w: removed while being created", ErrFIMKeyUnavailable)
	}
	return key, err
}

// errFIMKeyMissing matches both ErrFIMKeyMissing and ErrFIMKeyInvalid.
var errFIMKeyMissing = fmt.Errorf("%w: %w", ErrFIMKeyInvalid, ErrFIMKeyMissing)

// openFIMInstallationKey decrypts the stored key and checks that the
// executor wrote it once. It returns an error wrapping vault.ErrNotFound
// only if no key was ever created; a key that was created and is gone is
// errFIMKeyMissing.
//
// The decrypt and the metadata read are two queries. They are bound by
// the version: OpenVersion reports the version it decrypted, and the key
// row is (ID, version 1) for its whole life, since every update raises
// the version and the store refuses to delete the row. So an opened
// version 1 together with stored metadata of version 1 by the executor is
// the one row the executor wrote; any replacement in between shows as a
// higher version and is refused.
func (s *Service) openFIMInstallationKey() ([]byte, error) {
	key, version, err := s.vault.OpenVersion(fimInstallationKeyID)
	if errors.Is(err, vault.ErrNotFound) {
		st, serr := s.db.GetFIMInstallationKeyState()
		switch {
		case serr != nil:
			return nil, fmt.Errorf("%w: read metadata: %w", ErrFIMKeyUnavailable, serr)
		case st.Key.Version != 0:
			// A concurrent first use committed after our open; the row
			// is never deleted, so open it once more.
			key, version, err = s.vault.OpenVersion(fimInstallationKeyID)
		case st.Created:
			return nil, errFIMKeyMissing
		default:
			return nil, err
		}
	}
	if errors.Is(err, vault.ErrNotFound) {
		return nil, errFIMKeyMissing
	}
	if err != nil {
		return nil, fmt.Errorf("%w: open: %w", ErrFIMKeyUnavailable, err)
	}
	st, err := s.db.GetFIMInstallationKeyState()
	if err != nil {
		clear(key)
		return nil, fmt.Errorf("%w: read metadata: %w", ErrFIMKeyUnavailable, err)
	}
	meta := st.Key
	if !st.Created || version != 1 || meta.Version != version || meta.UpdatedBy != fimInstallationKeyActor ||
		len(key) != fimInstallationKeySize || subtle.ConstantTimeCompare(key, make([]byte, fimInstallationKeySize)) == 1 {
		clear(key)
		return nil, ErrFIMKeyInvalid
	}
	return key, nil
}
