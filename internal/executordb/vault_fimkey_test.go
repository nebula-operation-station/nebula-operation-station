// SPDX-License-Identifier: AGPL-3.0-or-later

package executordb

import (
	"errors"
	"testing"
)

func fimKeyRow() VaultSecret {
	s := sealedSecret(FIMInstallationKeySecretID, 1)
	s.UpdatedBy = "executor fim-key"
	return s
}

func TestFIMInstallationKeyWrittenWithMarker(t *testing.T) {
	db := openT(t, privateDir(t))
	st, err := db.GetFIMInstallationKeyState()
	if err != nil || st.Created || st.Key.Version != 0 {
		t.Fatalf("fresh store: %+v, %v", st, err)
	}
	if err := db.PutFIMInstallationKey(fimKeyRow()); err != nil {
		t.Fatal(err)
	}
	st, err = db.GetFIMInstallationKeyState()
	if err != nil || !st.Created || st.Key.Version != 1 || st.Key.UpdatedBy != "executor fim-key" {
		t.Fatalf("after put: %+v, %v", st, err)
	}
	if err := db.PutFIMInstallationKey(fimKeyRow()); !errors.Is(err, ErrSecretVersion) {
		t.Fatalf("second put: %v, want ErrSecretVersion", err)
	}
}

func TestFIMInstallationKeyPutRefusesOtherRows(t *testing.T) {
	db := openT(t, privateDir(t))
	for _, s := range []VaultSecret{sealedSecret("other", 1), func() VaultSecret { s := fimKeyRow(); s.Version = 2; return s }()} {
		if err := db.PutFIMInstallationKey(s); !errors.Is(err, ErrSecretVersion) {
			t.Fatalf("put %s v%d: %v, want ErrSecretVersion", s.ID, s.Version, err)
		}
	}
	if st, _ := db.GetFIMInstallationKeyState(); st.Created {
		t.Fatal("a refused put wrote the marker")
	}
}

func TestFIMInstallationKeyPutRefusesExistingRowWithoutMarker(t *testing.T) {
	db := openT(t, privateDir(t))
	if err := db.PutSecret(fimKeyRow()); err != nil {
		t.Fatal(err)
	}
	if err := db.PutFIMInstallationKey(fimKeyRow()); !errors.Is(err, ErrSecretVersion) {
		t.Fatalf("put over planted row: %v, want ErrSecretVersion", err)
	}
	if st, _ := db.GetFIMInstallationKeyState(); st.Created {
		t.Fatal("marker written for a row the executor did not create")
	}
}

func TestDeleteSecretRefusesReservedIDs(t *testing.T) {
	db := openT(t, privateDir(t))
	if err := db.PutFIMInstallationKey(fimKeyRow()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{FIMInstallationKeySecretID, FIMInstallationKeyMarkerID} {
		ok, err := db.DeleteSecret(id)
		if ok || !errors.Is(err, ErrSecretReserved) {
			t.Fatalf("delete %s: %v %v, want ErrSecretReserved", id, ok, err)
		}
	}
	st, err := db.GetFIMInstallationKeyState()
	if err != nil || !st.Created || st.Key.Version != 1 {
		t.Fatalf("reserved rows changed: %+v, %v", st, err)
	}
}

// A key row removed outside the store (the marker stays) is never
// recreated as a first use.
func TestFIMInstallationKeyPutRefusesAfterLoss(t *testing.T) {
	db := openT(t, privateDir(t))
	if err := db.PutFIMInstallationKey(fimKeyRow()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.sql.Exec(`DELETE FROM vault_secrets WHERE id = ?`, FIMInstallationKeySecretID); err != nil {
		t.Fatal(err)
	}
	if err := db.PutFIMInstallationKey(fimKeyRow()); !errors.Is(err, ErrFIMKeyLost) {
		t.Fatalf("put after loss: %v, want ErrFIMKeyLost", err)
	}
	st, err := db.GetFIMInstallationKeyState()
	if err != nil || !st.Created || st.Key.Version != 0 {
		t.Fatalf("after refused put: %+v, %v", st, err)
	}
}

func TestIsReservedSecretID(t *testing.T) {
	for id, want := range map[string]bool{
		FIMInstallationKeySecretID: true,
		FIMInstallationKeyMarkerID: true,
		"fim-installation-key-v2":  false,
		"fim-installation-key-v1x": false,
		"pve-token-1":              false,
		"":                         false,
	} {
		if got := IsReservedSecretID(id); got != want {
			t.Errorf("IsReservedSecretID(%q) = %v, want %v", id, got, want)
		}
	}
}
