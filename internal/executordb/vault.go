// SPDX-License-Identifier: AGPL-3.0-or-later

package executordb

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Vault errors.
var (
	ErrNoVault       = errors.New("executordb: vault is not initialized")
	ErrVaultExists   = errors.New("executordb: vault is already initialized")
	ErrNoSecret      = errors.New("executordb: secret not found")
	ErrSecretVersion = errors.New("executordb: secret changed concurrently")
)

// VaultMeta is the vault header: KDF parameters, salt and the wrapped
// master key (nonce || ciphertext). Only package vault interprets it.
type VaultMeta struct {
	Format        int
	KDFTime       uint32
	KDFMemoryKiB  uint32
	KDFThreads    uint8
	Salt          []byte
	WrappedMaster []byte
	CreatedAt     time.Time
	CreatedBy     string
}

// VaultSecret is one encrypted secret.
type VaultSecret struct {
	ID         string
	Version    int64
	WrappedDEK []byte // nonce || ciphertext of the data key
	Sealed     []byte // nonce || ciphertext of the value
	UpdatedAt  time.Time
	UpdatedBy  string
}

// InitVault stores the vault header once; a second call fails with
// ErrVaultExists.
func (db *DB) InitVault(m VaultMeta) error {
	if err := checkText("created_by", m.CreatedBy, maxActorLen, false); err != nil {
		return err
	}
	res, err := db.sql.Exec(`INSERT INTO vault_meta (id, format, kdf_time, kdf_memory_kib, kdf_threads, salt, wrapped_master, created_at, created_by)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING`,
		m.Format, m.KDFTime, m.KDFMemoryKiB, m.KDFThreads, m.Salt, m.WrappedMaster, db.now().Unix(), m.CreatedBy)
	if err != nil {
		return fmt.Errorf("executordb: init vault: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return ErrVaultExists
	}
	return nil
}

// GetVault returns the vault header or ErrNoVault.
func (db *DB) GetVault() (VaultMeta, error) {
	var m VaultMeta
	var at int64
	err := db.sql.QueryRow(`SELECT format, kdf_time, kdf_memory_kib, kdf_threads, salt, wrapped_master, created_at, created_by
		FROM vault_meta WHERE id = 1`).Scan(&m.Format, &m.KDFTime, &m.KDFMemoryKiB, &m.KDFThreads, &m.Salt, &m.WrappedMaster, &at, &m.CreatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return VaultMeta{}, ErrNoVault
	}
	if err != nil {
		return VaultMeta{}, fmt.Errorf("executordb: get vault: %w", err)
	}
	m.CreatedAt = time.Unix(at, 0)
	return m, nil
}

// PutSecret stores s. s.Version must be one more than the stored version
// (1 for a new secret); otherwise ErrSecretVersion, so two concurrent
// writers cannot both win.
func (db *DB) PutSecret(s VaultSecret) error {
	return putSecret(db.sql, s, db.now())
}

type secretWriter interface {
	Exec(string, ...any) (sql.Result, error)
}

func putSecret(q secretWriter, s VaultSecret, now time.Time) error {
	if err := checkText("updated_by", s.UpdatedBy, maxActorLen, false); err != nil {
		return err
	}
	var res sql.Result
	var err error
	if s.Version == 1 {
		res, err = q.Exec(`INSERT INTO vault_secrets (id, version, wrapped_dek, sealed, updated_at, updated_by)
			VALUES (?, 1, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING`, s.ID, s.WrappedDEK, s.Sealed, now.Unix(), s.UpdatedBy)
	} else {
		res, err = q.Exec(`UPDATE vault_secrets SET version = ?, wrapped_dek = ?, sealed = ?, updated_at = ?, updated_by = ?
			WHERE id = ? AND version = ?`, s.Version, s.WrappedDEK, s.Sealed, now.Unix(), s.UpdatedBy, s.ID, s.Version-1)
	}
	if err != nil {
		return fmt.Errorf("executordb: put secret: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return ErrSecretVersion
	}
	return nil
}

// GetSecret returns the encrypted secret id or ErrNoSecret.
func (db *DB) GetSecret(id string) (VaultSecret, error) {
	s := VaultSecret{ID: id}
	var at int64
	err := db.sql.QueryRow(`SELECT version, wrapped_dek, sealed, updated_at, updated_by FROM vault_secrets WHERE id = ?`, id).
		Scan(&s.Version, &s.WrappedDEK, &s.Sealed, &at, &s.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return VaultSecret{}, ErrNoSecret
	}
	if err != nil {
		return VaultSecret{}, fmt.Errorf("executordb: get secret: %w", err)
	}
	s.UpdatedAt = time.Unix(at, 0)
	return s, nil
}

// ListSecrets returns all secrets ordered by ID, without their blobs.
func (db *DB) ListSecrets() ([]VaultSecret, error) {
	rows, err := db.sql.Query(`SELECT id, version, updated_at, updated_by FROM vault_secrets ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("executordb: list secrets: %w", err)
	}
	defer rows.Close()
	var out []VaultSecret
	for rows.Next() {
		var s VaultSecret
		var at int64
		if err := rows.Scan(&s.ID, &s.Version, &at, &s.UpdatedBy); err != nil {
			return nil, fmt.Errorf("executordb: list secrets: %w", err)
		}
		s.UpdatedAt = time.Unix(at, 0)
		out = append(out, s)
	}
	return out, rows.Err()
}

// D6 FIM installation key (ADR 0015 D6). The key row and its marker row
// are written once, in one transaction, by PutFIMInstallationKey, and are
// never deleted: DeleteSecret refuses both IDs. The marker outlives a key
// row removed outside this package, so a missing key after first use is an
// error and never a reason to create a second key.
const (
	// FIMInstallationKeySecretID is the fixed vault ID of the installation
	// key.
	FIMInstallationKeySecretID = "fim-installation-key-v1"
	// FIMInstallationKeyMarkerID is the vault row that records that the
	// installation key was created. Its blobs are zero filler of the
	// lengths the schema requires; it is no secret and is never opened.
	FIMInstallationKeyMarkerID = "fim-installation-key-v1.created"
	// fimMarkerDEKLen and fimMarkerSealedLen are the minimum blob lengths
	// of the vault_secrets schema (migration 0006).
	fimMarkerDEKLen    = 72
	fimMarkerSealedLen = 40
)

var (
	// ErrSecretReserved means the secret ID belongs to the executor itself
	// and cannot be deleted (or, at the RPC layer, set or named by a run).
	ErrSecretReserved = errors.New("executordb: secret ID is reserved for the executor")
	// ErrFIMKeyLost means the installation key was created once and its
	// row is gone now. It is never recreated automatically.
	ErrFIMKeyLost = errors.New("executordb: fim installation key was created and is missing")
)

// IsReservedSecretID reports whether id is a vault ID only the executor
// itself writes and reads: the D6 installation key and its marker.
func IsReservedSecretID(id string) bool {
	return id == FIMInstallationKeySecretID || id == FIMInstallationKeyMarkerID
}

// FIMInstallationKeyState is the stored state of the installation key, read
// in one transaction.
type FIMInstallationKeyState struct {
	// Key is the key row without its blobs; Key.Version is 0 if there is
	// none.
	Key VaultSecret
	// Created reports whether the marker row exists.
	Created bool
}

// PutFIMInstallationKey stores s, version 1 of the installation key, and
// the marker in one transaction. It returns ErrSecretVersion if a key row
// exists (a concurrent first use won) and ErrFIMKeyLost if the marker
// exists without a key row.
func (db *DB) PutFIMInstallationKey(s VaultSecret) (err error) {
	if s.ID != FIMInstallationKeySecretID || s.Version != 1 {
		return ErrSecretVersion
	}
	tx, err := db.sql.Begin()
	if err != nil {
		return fmt.Errorf("executordb: put fim installation key: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	st, err := fimInstallationKeyState(tx)
	if err != nil {
		return err
	}
	switch {
	case st.Key.Version != 0:
		return ErrSecretVersion
	case st.Created:
		return ErrFIMKeyLost
	}
	now := db.now()
	if err := putSecret(tx, s, now); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO vault_secrets (id, version, wrapped_dek, sealed, updated_at, updated_by)
		VALUES (?, 1, ?, ?, ?, ?)`, FIMInstallationKeyMarkerID, make([]byte, fimMarkerDEKLen), make([]byte, fimMarkerSealedLen), now.Unix(), s.UpdatedBy); err != nil {
		return fmt.Errorf("executordb: put fim installation key marker: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("executordb: put fim installation key: %w", err)
	}
	return nil
}

// GetFIMInstallationKeyState returns the key row metadata and whether the
// marker exists, read in one transaction.
func (db *DB) GetFIMInstallationKeyState() (FIMInstallationKeyState, error) {
	tx, err := db.sql.Begin()
	if err != nil {
		return FIMInstallationKeyState{}, fmt.Errorf("executordb: get fim installation key: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	return fimInstallationKeyState(tx)
}

func fimInstallationKeyState(tx *sql.Tx) (FIMInstallationKeyState, error) {
	st := FIMInstallationKeyState{Key: VaultSecret{ID: FIMInstallationKeySecretID}}
	var at int64
	err := tx.QueryRow(`SELECT version, updated_at, updated_by FROM vault_secrets WHERE id = ?`, FIMInstallationKeySecretID).
		Scan(&st.Key.Version, &at, &st.Key.UpdatedBy)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return FIMInstallationKeyState{}, fmt.Errorf("executordb: get fim installation key: %w", err)
	default:
		st.Key.UpdatedAt = time.Unix(at, 0)
	}
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM vault_secrets WHERE id = ?`, FIMInstallationKeyMarkerID).Scan(&n); err != nil {
		return FIMInstallationKeyState{}, fmt.Errorf("executordb: get fim installation key marker: %w", err)
	}
	st.Created = n > 0
	return st, nil
}

// DeleteSecret removes secret id and reports whether it existed. Reserved
// executor IDs (IsReservedSecretID) are refused with ErrSecretReserved.
func (db *DB) DeleteSecret(id string) (bool, error) {
	if IsReservedSecretID(id) {
		return false, ErrSecretReserved
	}
	res, err := db.sql.Exec(`DELETE FROM vault_secrets WHERE id = ?`, id)
	if err != nil {
		return false, fmt.Errorf("executordb: delete secret: %w", err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
