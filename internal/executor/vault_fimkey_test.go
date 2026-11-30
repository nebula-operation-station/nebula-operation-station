// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
)

var fimReservedIDs = []string{executordb.FIMInstallationKeySecretID, executordb.FIMInstallationKeyMarkerID}

// The generic vault RPCs can neither plant, replace nor delete the D6
// installation key or its marker, so they cannot block keyed FIM either.
func TestVaultRPCsRefuseFIMInstallationKey(t *testing.T) {
	ctx := context.Background()
	t.Run("before first use", func(t *testing.T) {
		e := newFIMKeyEnv(t)
		for _, id := range fimReservedIDs {
			_, err := e.svc.SetSecret(ctx, &pb.SetSecretRequest{Id: id, Value: bytes.Repeat([]byte{7}, fimInstallationKeySize)})
			wantCode(t, err, codes.PermissionDenied)
		}
		if list, _ := e.db.ListSecrets(); len(list) != 0 {
			t.Fatalf("a refused SetSecret wrote %d rows", len(list))
		}
		// First use still creates the key normally.
		mustFIMHostKey(t, e.svc, "host-a")
	})
	t.Run("after first use", func(t *testing.T) {
		e := newFIMKeyEnv(t)
		want := mustFIMHostKey(t, e.svc, "host-a")
		for _, id := range fimReservedIDs {
			_, err := e.svc.SetSecret(ctx, &pb.SetSecretRequest{Id: id, Value: bytes.Repeat([]byte{7}, fimInstallationKeySize)})
			wantCode(t, err, codes.PermissionDenied)
			_, err = e.svc.DeleteSecret(ctx, &pb.DeleteSecretRequest{Id: id})
			wantCode(t, err, codes.PermissionDenied)
		}
		if got := mustFIMHostKey(t, e.svc, "host-a"); got != want {
			t.Fatal("k_host changed after refused vault RPCs")
		}
		st, err := e.db.GetFIMInstallationKeyState()
		if err != nil || !st.Created || st.Key.Version != 1 || st.Key.UpdatedBy != fimInstallationKeyActor {
			t.Fatalf("key row changed: %+v, %v", st, err)
		}
	})
}

// The vault API below the RPCs cannot delete it either: the store refuses.
func TestVaultDeleteRefusesFIMInstallationKey(t *testing.T) {
	e := newFIMKeyEnv(t)
	want := mustFIMHostKey(t, e.svc, "host-a")
	for _, id := range fimReservedIDs {
		if err := e.v.Delete(id); !errors.Is(err, executordb.ErrSecretReserved) {
			t.Fatalf("vault.Delete(%s): %v, want ErrSecretReserved", id, err)
		}
	}
	if got := mustFIMHostKey(t, e.svc, "host-a"); got != want {
		t.Fatal("k_host changed")
	}
}

// removeFIMKeyRowOutOfBand deletes the key row with plain SQL, as a
// tampered or partly restored database would, leaving the marker.
func (e *fimKeyEnv) removeFIMKeyRowOutOfBand(t *testing.T) {
	t.Helper()
	e.v.Lock()
	if err := e.db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", filepath.Join(e.dir, executordb.FileName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DELETE FROM vault_secrets WHERE id = ?`, fimInstallationKeyID); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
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

// A key that was created once and is gone is an error, never a first use:
// a second installation key would silently re-baseline every keyed path.
func TestFIMInstallationKeyMissingAfterCreationIsNotRecreated(t *testing.T) {
	e := newFIMKeyEnv(t)
	mustFIMHostKey(t, e.svc, "host-a")
	e.removeFIMKeyRowOutOfBand(t)
	for range 2 {
		k, err := e.svc.fimHostKey(context.Background(), "host-a")
		if !errors.Is(err, ErrFIMKeyMissing) || !errors.Is(err, ErrFIMKeyInvalid) || errors.Is(err, vault.ErrNotFound) {
			t.Fatalf("missing key: %v, want ErrFIMKeyMissing", err)
		}
		if k != ([32]byte{}) {
			t.Fatal("a key was returned with the error")
		}
	}
	st, err := e.db.GetFIMInstallationKeyState()
	if err != nil || st.Key.Version != 0 || !st.Created {
		t.Fatalf("a second installation key was created: %+v, %v", st, err)
	}
	// A key planted in its place through the vault API is refused too.
	if _, err := e.v.Put(fimInstallationKeyID, bytes.Repeat([]byte{7}, fimInstallationKeySize), "admin:uid0"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.fimHostKey(context.Background(), "host-a"); !errors.Is(err, ErrFIMKeyInvalid) {
		t.Fatalf("planted after loss: %v, want ErrFIMKeyInvalid", err)
	}
}

// A key row with the executor's author but without the marker (written
// through the vault API, not by first use) is refused.
func TestFIMInstallationKeyWithoutMarkerIsRefused(t *testing.T) {
	e := newFIMKeyEnv(t)
	if _, err := e.v.Put(fimInstallationKeyID, bytes.Repeat([]byte{7}, fimInstallationKeySize), fimInstallationKeyActor); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.fimHostKey(context.Background(), "host-a"); !errors.Is(err, ErrFIMKeyInvalid) {
		t.Fatalf("key without marker: %v, want ErrFIMKeyInvalid", err)
	}
}
