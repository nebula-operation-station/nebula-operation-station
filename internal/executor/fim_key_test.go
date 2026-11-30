// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
)

const fimTestPass = "correct-horse-battery-staple-correct-horse-battery-staple-"

// fimKeyEnv is one executor installation: its data directory, database
// and an unlocked vault.
type fimKeyEnv struct {
	dir string
	db  *executordb.DB
	v   *vault.Vault
	svc *Service
}

func newFIMKeyEnv(t *testing.T) *fimKeyEnv {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db := openTestDB(t, dir)
	v := vault.New(db)
	v.SetMinParams(testVaultParams)
	if err := v.Init([]byte(fimTestPass), testVaultParams, "test"); err != nil {
		t.Fatal(err)
	}
	if err := v.Unlock([]byte(fimTestPass)); err != nil {
		t.Fatal(err)
	}
	return &fimKeyEnv{dir: dir, db: db, v: v, svc: &Service{db: db, vault: v}}
}

// reopen simulates an executor restart: the vault is locked, the database
// closed, then both are opened and unlocked again.
func (e *fimKeyEnv) reopen(t *testing.T) {
	t.Helper()
	e.v.Lock()
	if err := e.db.Close(); err != nil {
		t.Fatal(err)
	}
	e.db = openTestDB(t, e.dir)
	e.v = vault.New(e.db)
	e.v.SetMinParams(testVaultParams)
	if err := e.v.Unlock([]byte(fimTestPass)); err != nil {
		t.Fatal(err)
	}
	e.svc = &Service{db: e.db, vault: e.v}
}

func mustFIMHostKey(t *testing.T, s *Service, host string) [fimscan.HostKeySize]byte {
	t.Helper()
	k, err := s.fimHostKey(context.Background(), host)
	if err != nil {
		t.Fatalf("fimHostKey(%q): %v", host, err)
	}
	if k == ([fimscan.HostKeySize]byte{}) {
		t.Fatalf("fimHostKey(%q) returned the zero key", host)
	}
	return k
}

func TestFIMHostKeyStableAcrossRestart(t *testing.T) {
	e := newFIMKeyEnv(t)
	first := mustFIMHostKey(t, e.svc, "pve-node-01")
	if again := mustFIMHostKey(t, e.svc, "pve-node-01"); again != first {
		t.Fatal("same installation and host gave a different key")
	}
	e.reopen(t)
	if after := mustFIMHostKey(t, e.svc, "pve-node-01"); after != first {
		t.Fatal("key changed after reopening the database")
	}
}

func TestFIMHostKeyDiffersPerHost(t *testing.T) {
	e := newFIMKeyEnv(t)
	a := mustFIMHostKey(t, e.svc, "host-a")
	b := mustFIMHostKey(t, e.svc, "host-b")
	if a == b {
		t.Fatal("two hosts share k_host")
	}
}

func TestFIMHostKeyDiffersPerInstallation(t *testing.T) {
	a := mustFIMHostKey(t, newFIMKeyEnv(t).svc, "host-a")
	b := mustFIMHostKey(t, newFIMKeyEnv(t).svc, "host-a")
	if a == b {
		t.Fatal("two installations derived the same k_host")
	}
}

func TestFIMInstallationKeyConcurrentFirstUseCreatesOne(t *testing.T) {
	e := newFIMKeyEnv(t)
	const n = 16
	keys := make([][fimscan.HostKeySize]byte, n)
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			keys[i], errs[i] = e.svc.fimHostKey(context.Background(), "host-a")
		}()
	}
	close(start)
	wg.Wait()
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("caller %d: %v", i, errs[i])
		}
		if keys[i] != keys[0] {
			t.Fatalf("caller %d got a different key: more than one installation key", i)
		}
	}
	list, err := e.v.List()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, s := range list {
		if s.ID == fimInstallationKeyID {
			found++
			if s.Version != 1 || s.UpdatedBy != fimInstallationKeyActor {
				t.Fatalf("stored key version %d by %q, want version 1 by %q", s.Version, s.UpdatedBy, fimInstallationKeyActor)
			}
		}
	}
	if found != 1 {
		t.Fatalf("%d installation keys in the vault, want 1", found)
	}
}

// TestFIMInstallationKeySecondConnectionFailsClosed: "exactly one
// installation key" rests on executordb holding its database with one
// connection (SetMaxOpenConns(1)) under an exclusive lock and a directory
// flock. A concurrent first use over a second connection to the same
// executor.db - a second executordb.Open, or a raw SQLite connection
// writing a key row - fails while the executor creates its key, and no
// second key comes into being.
func TestFIMInstallationKeySecondConnectionFailsClosed(t *testing.T) {
	e := newFIMKeyEnv(t)
	path := filepath.Join(e.dir, executordb.FileName)
	start := make(chan struct{})
	var wg sync.WaitGroup
	var key [fimscan.HostKeySize]byte
	var keyErr, openErr, rawErr error
	wg.Add(3)
	go func() {
		defer wg.Done()
		<-start
		key, keyErr = e.svc.fimHostKey(context.Background(), "host-a")
	}()
	go func() {
		defer wg.Done()
		<-start
		db2, err := executordb.Open(e.dir)
		if err == nil {
			db2.Close()
			openErr = errors.New("second Open succeeded")
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		raw, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(200)")
		if err != nil {
			rawErr = err
			return
		}
		defer raw.Close()
		_, rawErr = raw.Exec(`INSERT INTO vault_secrets (id, version, wrapped_dek, sealed, updated_at, updated_by)
			VALUES (?, 1, zeroblob(72), zeroblob(40), 1, ?)`, fimInstallationKeyID, fimInstallationKeyActor)
		if rawErr == nil {
			rawErr = errors.New("raw insert succeeded")
		} else if !strings.Contains(rawErr.Error(), "locked") && !strings.Contains(rawErr.Error(), "busy") {
			rawErr = fmt.Errorf("raw insert failed for another reason than the lock: %w", rawErr)
		} else {
			rawErr = nil
		}
	}()
	close(start)
	wg.Wait()
	if keyErr != nil || key == ([fimscan.HostKeySize]byte{}) {
		t.Fatalf("executor first use: %v", keyErr)
	}
	if openErr != nil {
		t.Fatal(openErr)
	}
	if rawErr != nil {
		t.Fatal(rawErr)
	}
	list, err := e.v.List()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range list {
		if s.ID == fimInstallationKeyID {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d installation keys, want 1", n)
	}
	if again := mustFIMHostKey(t, e.svc, "host-a"); again != key {
		t.Fatal("the key changed after the concurrent attempts")
	}
}

func TestFIMHostKeyLockedVaultFailsWithoutKey(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, e *fimKeyEnv)
		want  error
	}{
		{"locked before first use", func(_ *testing.T, e *fimKeyEnv) { e.v.Lock() }, vault.ErrLocked},
		{"locked after first use", func(t *testing.T, e *fimKeyEnv) {
			mustFIMHostKey(t, e.svc, "host-a")
			e.v.Lock()
		}, vault.ErrLocked},
		{"not initialized", func(t *testing.T, e *fimKeyEnv) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			db := openTestDB(t, dir)
			e.db, e.v = db, vault.New(db)
			e.svc = &Service{db: db, vault: e.v}
		}, vault.ErrNotInitialized},
		{"no vault", func(_ *testing.T, e *fimKeyEnv) { e.svc = &Service{db: e.db} }, ErrFIMKeyUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newFIMKeyEnv(t)
			tc.setup(t, e)
			before, _ := e.db.ListSecrets()
			k, err := e.svc.fimHostKey(context.Background(), "host-a")
			if !errors.Is(err, ErrFIMKeyUnavailable) || !errors.Is(err, tc.want) {
				t.Fatalf("err %v, want ErrFIMKeyUnavailable and %v", err, tc.want)
			}
			if k != ([fimscan.HostKeySize]byte{}) {
				t.Fatal("a key was returned with the error")
			}
			after, _ := e.db.ListSecrets()
			if len(after) != len(before) {
				t.Fatal("a failed call wrote to the vault")
			}
		})
	}
}

// The executor never replaces its installation key. A key changed or
// planted through the generic vault API is refused, not used.
func TestFIMInstallationKeyNotFromExecutorIsRefused(t *testing.T) {
	t.Run("overwritten", func(t *testing.T) {
		e := newFIMKeyEnv(t)
		mustFIMHostKey(t, e.svc, "host-a")
		if _, err := e.v.Put(fimInstallationKeyID, bytes.Repeat([]byte{7}, fimInstallationKeySize), "admin:uid0"); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.fimHostKey(context.Background(), "host-a"); !errors.Is(err, ErrFIMKeyInvalid) {
			t.Fatalf("overwritten key: %v, want ErrFIMKeyInvalid", err)
		}
	})
	t.Run("planted", func(t *testing.T) {
		e := newFIMKeyEnv(t)
		if _, err := e.v.Put(fimInstallationKeyID, bytes.Repeat([]byte{7}, fimInstallationKeySize), "admin:uid0"); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.fimHostKey(context.Background(), "host-a"); !errors.Is(err, ErrFIMKeyInvalid) {
			t.Fatalf("planted key: %v, want ErrFIMKeyInvalid", err)
		}
	})
	for _, tc := range []struct {
		name string
		val  []byte
	}{
		{"short", bytes.Repeat([]byte{7}, fimInstallationKeySize-1)},
		{"long", bytes.Repeat([]byte{7}, fimInstallationKeySize+1)},
		{"zero", make([]byte, fimInstallationKeySize)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newFIMKeyEnv(t)
			if _, err := e.v.Put(fimInstallationKeyID, tc.val, fimInstallationKeyActor); err != nil {
				t.Fatal(err)
			}
			k, err := e.svc.fimHostKey(context.Background(), "host-a")
			if !errors.Is(err, ErrFIMKeyInvalid) || k != ([fimscan.HostKeySize]byte{}) {
				t.Fatalf("%s key: %v, want ErrFIMKeyInvalid and no key", tc.name, err)
			}
		})
	}
}

func TestFIMHostKeyRejectsInvalidHostID(t *testing.T) {
	e := newFIMKeyEnv(t)
	for _, h := range []string{"", "Host-A", "-a", "a b", "a\x00b", "ä", strings.Repeat("a", 64)} {
		if _, err := e.svc.fimHostKey(context.Background(), h); !errors.Is(err, ErrFIMHostID) {
			t.Errorf("host %q: %v, want ErrFIMHostID", h, err)
		}
	}
	// Invalid input does not create the installation key.
	if _, err := e.v.Open(fimInstallationKeyID); !errors.Is(err, vault.ErrNotFound) {
		t.Fatalf("installation key after invalid hosts: %v", err)
	}
}

func TestFIMHostKeyHonoursCancelledContext(t *testing.T) {
	e := newFIMKeyEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.svc.fimHostKey(ctx, "host-a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
}

// rfc5869SHA256 is HKDF-SHA-256 (empty salt, one output block) written out
// with crypto/hmac, independent of crypto/hkdf.
func rfc5869SHA256(ikm, info []byte) []byte {
	ext := hmac.New(sha256.New, make([]byte, sha256.Size))
	ext.Write(ikm)
	prk := ext.Sum(nil)
	exp := hmac.New(sha256.New, prk)
	exp.Write(info)
	exp.Write([]byte{1})
	return exp.Sum(nil)
}

// The encoding is fixed: changing it re-baselines every keyed path on
// every host. The golden value must never be edited.
func TestFIMHostKeyDerivationVector(t *testing.T) {
	ikm := make([]byte, fimInstallationKeySize)
	for i := range ikm {
		ikm[i] = byte(i)
	}
	const host = "pve-node-01"
	got, err := deriveFIMHostKey(ikm, host)
	if err != nil {
		t.Fatal(err)
	}
	want := rfc5869SHA256(ikm, []byte("nebula-fim-content-v1\x00"+host))
	if !bytes.Equal(got[:], want) {
		t.Fatalf("derivation differs from RFC 5869 with info nebula-fim-content-v1 || 0x00 || host ID")
	}
	const golden = "f5469aedbebac93daac34d178df00556231eff1a074c779c12232de829896ae4"
	if hex.EncodeToString(got[:]) != golden {
		t.Fatalf("derivation vector changed: got %x", got)
	}
	other, err := deriveFIMHostKey(ikm, "pve-node-02")
	if err != nil || other == got {
		t.Fatalf("different host gave the same key (%v)", err)
	}
}

func TestFIMKeyErrorsCarryNoKeyBytes(t *testing.T) {
	e := newFIMKeyEnv(t)
	mustFIMHostKey(t, e.svc, "host-a")
	ikm, err := e.v.Open(fimInstallationKeyID)
	if err != nil {
		t.Fatal(err)
	}
	hk, err := deriveFIMHostKey(ikm, "host-a")
	if err != nil {
		t.Fatal(err)
	}
	var msgs []string
	collect := func(err error) {
		if err != nil {
			msgs = append(msgs, err.Error())
		}
	}
	_, err = e.svc.fimHostKey(context.Background(), "BAD")
	collect(err)
	if _, perr := e.v.Put(fimInstallationKeyID, ikm, "admin:uid0"); perr != nil {
		t.Fatal(perr)
	}
	_, err = e.svc.fimHostKey(context.Background(), "host-a")
	collect(err)
	e.v.Lock()
	_, err = e.svc.fimHostKey(context.Background(), "host-a")
	collect(err)
	if len(msgs) != 3 {
		t.Fatalf("expected three errors, got %q", msgs)
	}
	for _, m := range msgs {
		for _, secret := range [][]byte{ikm, hk[:]} {
			if strings.Contains(m, string(secret)) ||
				strings.Contains(strings.ToLower(m), hex.EncodeToString(secret)) ||
				strings.Contains(strings.ToLower(m), hex.EncodeToString(secret[:8])) {
				t.Fatalf("error %q contains key material", m)
			}
		}
	}
}
