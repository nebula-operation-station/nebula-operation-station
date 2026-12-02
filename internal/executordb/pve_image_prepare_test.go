// SPDX-License-Identifier: AGPL-3.0-or-later

package executordb

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// testImagePrepare is an enabled image preparation scope.
var testImagePrepare = PveImagePrepare{Storages: []string{"import1", "local-lvm"}, Pool: "nos-templates", MinVMID: 9000, MaxVMID: 9099}

// TestPveImagePrepareDefaultsOff: a new remote has the extension off.
func TestPveImagePrepareDefaultsOff(t *testing.T) {
	db := pveDB(t)
	rm := addPveRemote(t, db, pveClusterRemote("pve-a", pinOf("ca-a")))
	if rm.ImagePrepare.Enabled() || rm.ImagePrepare.String() != "off" {
		t.Fatalf("new remote image prepare = %+v, want off", rm.ImagePrepare)
	}
	assertPveRemotePersisted(t, db, rm)
}

// TestPveImagePrepareMigrationKeepsRemotesOff applies 0030 on a database
// whose remotes and change trail predate it: rows and ids survive, every
// remote is off, and the new change type is accepted.
func TestPveImagePrepareMigrationKeepsRemotesOff(t *testing.T) {
	dir := privateDir(t)
	ms := mustMigrations(t)
	idx := -1
	for i, m := range ms {
		if m.name == "0030_pve_remote_image_prepare.sql" {
			idx = i
		}
	}
	if idx < 1 {
		t.Fatal("0030 migration not shipped")
	}
	if err := seedPrePveDatabase(t, dir, ms[:idx]); err != nil {
		t.Fatal(err)
	}
	// Put a remote and a change row in with the pre-0030 schema.
	path := filepath.Join(dir, FileName)
	sdb, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO pve_remotes (remote_id, name, kind, trust_pin_kind, trust_pin, trust_generation, state,
		read_credential_ref, read_credential_version, action_credential_ref, action_credential_version,
		created_at, updated_at, updated_by)
		VALUES ('old', '', 'cluster', 'ca', '` + pinOf("old") + `', 1, 'active', 'pve-old-read', 1, '', 0, 0, 0, 'admin')`,
		`INSERT INTO pve_remote_endpoints (remote_id, seq, host, port) VALUES ('old', 1, 'pve1', 8006)`,
		`INSERT INTO pve_remote_changes (id, remote_id, change_type, detail, actor, at) VALUES (7, 'old', 'site', 'site=onsite (was unset)', 'admin', 0)`,
	} {
		if _, err := sdb.Exec(q); err != nil {
			sdb.Close()
			t.Fatal(err)
		}
	}
	if err := sdb.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path + "-wal", path + "-shm"} {
		_ = os.Remove(p)
	}

	db := openT(t, dir)
	rm, ok, err := db.GetRemote("old")
	if err != nil || !ok {
		t.Fatalf("get migrated remote: ok=%v err=%v", ok, err)
	}
	if rm.ImagePrepare.Enabled() {
		t.Fatalf("migrated remote image prepare = %+v, want off", rm.ImagePrepare)
	}
	var id int
	if err := db.sql.QueryRow(`SELECT id FROM pve_remote_changes WHERE remote_id = 'old'`).Scan(&id); err != nil || id != 7 {
		t.Fatalf("change row id after rebuild = %d, %v; want 7", id, err)
	}
	if _, err := db.SetRemoteImagePrepare(rm, testImagePrepare, false, "admin"); err != nil {
		t.Fatalf("set scope on migrated remote: %v", err)
	}
	// The database refuses an inverted range and an out-of-range VMID even
	// when the Go checks are bypassed.
	for _, q := range []string{
		`UPDATE pve_remotes SET image_min_vmid = 200, image_max_vmid = 100 WHERE remote_id = 'old'`,
		`UPDATE pve_remotes SET image_min_vmid = 100, image_max_vmid = 4294967296 WHERE remote_id = 'old'`,
	} {
		if _, err := db.sql.Exec(q); err == nil {
			t.Fatalf("database accepted %s", q)
		}
	}
}

// TestPveImagePrepareSetAndAudit stores, narrows and disables the scope;
// every change is in the trail with actor, old and new scope.
func TestPveImagePrepareSetAndAudit(t *testing.T) {
	db := pveDB(t)
	rm, err := db.AddRemote(pveClusterRemote("pve-a", pinOf("ca-a")),
		PveRemoteCredentials{ReadRef: "pve-a-read", ReadVersion: 1, ActionRef: "pve-a-action", ActionVersion: 3}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	rm, err = db.SetRemoteImagePrepare(rm, PveImagePrepare{Storages: []string{"local-lvm", "import1"}, Pool: "nos-templates", MinVMID: 9000, MaxVMID: 9099}, false, "uid:1000")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rm.ImagePrepare, testImagePrepare) {
		t.Fatalf("stored scope = %+v, want sorted %+v", rm.ImagePrepare, testImagePrepare)
	}
	assertPveRemotePersisted(t, db, rm)

	narrow := PveImagePrepare{Storages: []string{"local-lvm"}, MinVMID: 9000, MaxVMID: 9009}
	rm, err = db.SetRemoteImagePrepare(rm, narrow, false, "uid:1000")
	if err != nil {
		t.Fatal(err)
	}
	if rm.Credentials.ActionRef != "pve-a-action" || rm.Credentials.ActionVersion != 3 {
		t.Fatalf("action credentials changed without withdrawal: %+v", rm.Credentials)
	}
	rm, err = db.SetRemoteImagePrepare(rm, PveImagePrepare{}, true, "uid:1000")
	if err != nil {
		t.Fatal(err)
	}
	if rm.ImagePrepare.Enabled() || rm.Credentials.ActionRef != "" || rm.Credentials.ActionVersion != 0 || rm.Credentials.ReadRef != "pve-a-read" {
		t.Fatalf("after disable with withdrawal: scope %+v creds %+v", rm.ImagePrepare, rm.Credentials)
	}
	assertPveRemotePersisted(t, db, rm)

	changes, err := db.RemoteChanges("pve-a")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range changes[1:] {
		got = append(got, c.ChangeType+"|"+c.Actor+"|"+c.Detail)
	}
	want := []string{
		"image_prepare|uid:1000|image_prepare=storages=import1,local-lvm pool=nos-templates vmids=9000-9099 (was off)",
		"image_prepare|uid:1000|image_prepare=storages=local-lvm vmids=9000-9009 (was storages=import1,local-lvm pool=nos-templates vmids=9000-9099)",
		"image_prepare|uid:1000|image_prepare=off (was storages=local-lvm vmids=9000-9009)",
		"credentials|uid:1000|read=pve-a-read@1 action=@0 (action token withdrawn: image prepare scope narrowed)",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("trail:\n got %q\nwant %q", got, want)
	}
}

// TestPveImagePrepareUnchangedIsNoop: writing the current scope again
// changes nothing and adds no trail entry.
func TestPveImagePrepareUnchangedIsNoop(t *testing.T) {
	db := pveDB(t)
	rm := addPveRemote(t, db, pveClusterRemote("pve-a", pinOf("ca-a")))
	rm, err := db.SetRemoteImagePrepare(rm, testImagePrepare, false, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetRemoteImagePrepare(rm, testImagePrepare, false, "admin"); err != nil {
		t.Fatal(err)
	}
	changes, err := db.RemoteChanges("pve-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 {
		t.Fatalf("trail has %d entries, want 2: %+v", len(changes), changes)
	}
}

// TestPveImagePrepareFullScopeAuditNotTruncated: the largest valid scope
// change fits into one trail entry, old and new scope complete.
func TestPveImagePrepareFullScopeAuditNotTruncated(t *testing.T) {
	db := pveDB(t)
	rm := addPveRemote(t, db, pveClusterRemote("pve-a", pinOf("ca-a")))
	big := PveImagePrepare{Pool: strings.Repeat("p", MaxPveImageIDBytes), MinVMID: 100, MaxVMID: 4294967295}
	for i := range MaxPveImageStorages {
		big.Storages = append(big.Storages, fmt.Sprintf("%02d", i)+strings.Repeat("s", MaxPveImageIDBytes-2))
	}
	rm, err := db.SetRemoteImagePrepare(rm, big, false, "admin")
	if err != nil {
		t.Fatal(err)
	}
	other := big
	other.Pool = strings.Repeat("q", MaxPveImageIDBytes)
	if _, err := db.SetRemoteImagePrepare(rm, other, false, "admin"); err != nil {
		t.Fatal(err)
	}
	changes, err := db.RemoteChanges("pve-a")
	if err != nil {
		t.Fatal(err)
	}
	last := changes[len(changes)-1].Detail
	if last != "image_prepare="+other.String()+" (was "+big.String()+")" {
		t.Fatalf("full scope detail truncated or wrong (%d bytes)", len(last))
	}
}

// TestPveImagePrepareRejectsInvalid: malformed scopes are refused with
// ErrInvalid and change nothing.
func TestPveImagePrepareRejectsInvalid(t *testing.T) {
	db := pveDB(t)
	rm := addPveRemote(t, db, pveClusterRemote("pve-a", pinOf("ca-a")))
	tooMany := PveImagePrepare{Pool: "p"}
	for i := range MaxPveImageStorages + 1 {
		tooMany.Storages = append(tooMany.Storages, fmt.Sprintf("s%02d", i))
	}
	for name, s := range map[string]PveImagePrepare{
		"storages without vm scope": {Storages: []string{"s"}},
		"pool without storages":     {Pool: "p"},
		"too many storages":         tooMany,
		"duplicate storage":         {Storages: []string{"s", "s"}, Pool: "p"},
		"storage with comma":        {Storages: []string{"a,b"}, Pool: "p"},
		"storage dotdot":            {Storages: []string{".."}, Pool: "p"},
		"storage too long":          {Storages: []string{strings.Repeat("s", MaxPveImageIDBytes+1)}, Pool: "p"},
		"pool with slash":           {Storages: []string{"s"}, Pool: "a/b"},
		"range inverted":            {Storages: []string{"s"}, MinVMID: 9100, MaxVMID: 9000},
		"range below min vmid":      {Storages: []string{"s"}, MinVMID: 99, MaxVMID: 200},
		"range min only":            {Storages: []string{"s"}, MinVMID: 9000},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := db.SetRemoteImagePrepare(rm, s, false, "admin"); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
			if _, err := db.AddRemoteWithImagePrepare(pveClusterRemote("pve-b", pinOf("ca-b")), PveRemoteCredentials{}, s, "admin"); !errors.Is(err, ErrInvalid) {
				t.Fatalf("add: err = %v, want ErrInvalid", err)
			}
		})
	}
	got, _, err := db.GetRemote("pve-a")
	if err != nil || got.ImagePrepare.Enabled() {
		t.Fatalf("scope changed by refused writes: %+v %v", got.ImagePrepare, err)
	}
	if _, ok, _ := db.GetRemote("pve-b"); ok {
		t.Fatal("remote added with an invalid scope")
	}
}

// TestPveImagePrepareStaleOrRemoved: a write against a changed or removed
// remote is refused, and a re-added remote starts off.
func TestPveImagePrepareStaleOrRemoved(t *testing.T) {
	db := pveDB(t)
	rm := addPveRemote(t, db, pveClusterRemote("pve-a", pinOf("ca-a")))
	if _, err := db.SetRemoteImagePrepare(rm, testImagePrepare, false, "admin"); err != nil {
		t.Fatal(err)
	}
	// rm still carries the old (off) scope: stale.
	if _, err := db.SetRemoteImagePrepare(rm, PveImagePrepare{}, false, "admin"); !errors.Is(err, ErrSecretVersion) {
		t.Fatalf("stale write: err = %v, want ErrSecretVersion", err)
	}
	if _, err := db.SetRemoteImagePrepare(PveRemote{RemoteID: "nope"}, PveImagePrepare{}, false, "admin"); !errors.Is(err, ErrRemoteNotFound) {
		t.Fatalf("missing: err = %v", err)
	}
	if _, err := db.RemoveRemote("pve-a", "admin"); err != nil {
		t.Fatal(err)
	}
	cur, _, err := db.GetRemote("pve-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetRemoteImagePrepare(cur, PveImagePrepare{}, false, "admin"); !errors.Is(err, ErrRemoteState) {
		t.Fatalf("removed: err = %v, want ErrRemoteState", err)
	}
	re, err := db.AddRemote(pveClusterRemote("pve-a", pinOf("ca-a")), PveRemoteCredentials{ReadRef: "pve-a-read", ReadVersion: 1}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if re.ImagePrepare.Enabled() {
		t.Fatalf("re-added remote kept scope %+v", re.ImagePrepare)
	}
}

// TestPveImagePrepareAddWithScope stores the scope with the remote and
// records it in the trail.
func TestPveImagePrepareAddWithScope(t *testing.T) {
	db := pveDB(t)
	rm, err := db.AddRemoteWithImagePrepare(pveClusterRemote("pve-a", pinOf("ca-a")), PveRemoteCredentials{ReadRef: "pve-a-read", ReadVersion: 1}, testImagePrepare, "uid:1000")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rm.ImagePrepare, testImagePrepare) {
		t.Fatalf("scope = %+v", rm.ImagePrepare)
	}
	changes, err := db.RemoteChanges("pve-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 || changes[1].ChangeType != ChangeImagePrepare || changes[1].Actor != "uid:1000" ||
		changes[1].Detail != "image_prepare="+testImagePrepare.String()+" (was off)" {
		t.Fatalf("trail: %+v", changes)
	}
}
