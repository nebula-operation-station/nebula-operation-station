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

// testGuestProvision is an enabled guest provisioning scope, sorted.
var testGuestProvision = PveGuestProvision{TemplatePool: "nos-templates", MinVMID: 9100, MaxVMID: 9199,
	Storages: []string{"local-lvm", "tank"}, Bridges: []string{"vmbr0", "zone1/vnet1"}}

// TestPveGuestProvisionDefaultsOff: a new remote has the profile off.
func TestPveGuestProvisionDefaultsOff(t *testing.T) {
	db := pveDB(t)
	rm := addPveRemote(t, db, pveClusterRemote("pve-a", pinOf("ca-a")))
	if rm.GuestProvision.Enabled() || rm.GuestProvision.String() != "off" {
		t.Fatalf("new remote guest provision = %+v, want off", rm.GuestProvision)
	}
	assertPveRemotePersisted(t, db, rm)
}

// TestPveGuestProvisionMigrationKeepsRemotesOff applies 0032 on a database
// whose remotes and change trail predate it: rows and ids survive, every
// remote is off, the new change type is accepted and the database itself
// refuses an inverted or out-of-range VMID range.
func TestPveGuestProvisionMigrationKeepsRemotesOff(t *testing.T) {
	dir := privateDir(t)
	ms := mustMigrations(t)
	idx := -1
	for i, m := range ms {
		if m.name == "0032_pve_remote_guest_provision.sql" {
			idx = i
		}
	}
	if idx < 1 {
		t.Fatal("0032 migration not shipped")
	}
	if err := seedPrePveDatabase(t, dir, ms[:idx]); err != nil {
		t.Fatal(err)
	}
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
		`INSERT INTO pve_remote_changes (id, remote_id, change_type, detail, actor, at) VALUES (9, 'old', 'image_prepare', 'image_prepare=off (was off)', 'admin', 0)`,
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
	if rm.GuestProvision.Enabled() {
		t.Fatalf("migrated remote guest provision = %+v, want off", rm.GuestProvision)
	}
	var id int
	if err := db.sql.QueryRow(`SELECT id FROM pve_remote_changes WHERE remote_id = 'old'`).Scan(&id); err != nil || id != 9 {
		t.Fatalf("change row id after rebuild = %d, %v; want 9", id, err)
	}
	if _, err := db.SetRemoteGuestProvision(rm, testGuestProvision, false, "admin"); err != nil {
		t.Fatalf("set scope on migrated remote: %v", err)
	}
	for _, q := range []string{
		`UPDATE pve_remotes SET guest_min_vmid = 200, guest_max_vmid = 100 WHERE remote_id = 'old'`,
		`UPDATE pve_remotes SET guest_min_vmid = 100, guest_max_vmid = 4294967296 WHERE remote_id = 'old'`,
		`UPDATE pve_remotes SET guest_bridges = '` + strings.Repeat("b", 1101) + `' WHERE remote_id = 'old'`,
	} {
		if _, err := db.sql.Exec(q); err == nil {
			t.Fatalf("database accepted %s", q)
		}
	}
}

// TestPveGuestProvisionSetAndAudit stores, narrows and disables the scope;
// every change is in the trail with actor, old and new scope, never a
// token value.
func TestPveGuestProvisionSetAndAudit(t *testing.T) {
	db := pveDB(t)
	rm, err := db.AddRemote(pveClusterRemote("pve-a", pinOf("ca-a")),
		PveRemoteCredentials{ReadRef: "pve-a-read", ReadVersion: 1, ActionRef: "pve-a-action", ActionVersion: 3}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	rm, err = db.SetRemoteGuestProvision(rm, PveGuestProvision{TemplatePool: "nos-templates", MinVMID: 9100, MaxVMID: 9199,
		Storages: []string{"tank", "local-lvm"}, Bridges: []string{"zone1/vnet1", "vmbr0"}}, false, "uid:1000")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rm.GuestProvision, testGuestProvision) {
		t.Fatalf("stored scope = %+v, want sorted %+v", rm.GuestProvision, testGuestProvision)
	}
	assertPveRemotePersisted(t, db, rm)

	narrow := PveGuestProvision{TemplatePool: "nos-templates", MinVMID: 9100, MaxVMID: 9109, Storages: []string{"tank"}, Bridges: []string{"vmbr0"}}
	rm, err = db.SetRemoteGuestProvision(rm, narrow, false, "uid:1000")
	if err != nil {
		t.Fatal(err)
	}
	if rm.Credentials.ActionRef != "pve-a-action" || rm.Credentials.ActionVersion != 3 {
		t.Fatalf("action credentials changed without withdrawal: %+v", rm.Credentials)
	}
	rm, err = db.SetRemoteGuestProvision(rm, PveGuestProvision{}, true, "uid:1000")
	if err != nil {
		t.Fatal(err)
	}
	if rm.GuestProvision.Enabled() || rm.Credentials.ActionRef != "" || rm.Credentials.ActionVersion != 0 || rm.Credentials.ReadRef != "pve-a-read" {
		t.Fatalf("after disable with withdrawal: scope %+v creds %+v", rm.GuestProvision, rm.Credentials)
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
		"guest_provision|uid:1000|guest_provision=pool=nos-templates vmids=9100-9199 storages=local-lvm,tank bridges=vmbr0,zone1/vnet1 (was off)",
		"guest_provision|uid:1000|guest_provision=pool=nos-templates vmids=9100-9109 storages=tank bridges=vmbr0 (was pool=nos-templates vmids=9100-9199 storages=local-lvm,tank bridges=vmbr0,zone1/vnet1)",
		"guest_provision|uid:1000|guest_provision=off (was pool=nos-templates vmids=9100-9109 storages=tank bridges=vmbr0)",
		"credentials|uid:1000|read=pve-a-read@1 action=@0 (action token withdrawn: guest provision scope narrowed)",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("trail:\n got %q\nwant %q", got, want)
	}
}

// TestPveGuestProvisionUnchangedIsNoop: writing the current scope again
// changes nothing and adds no trail entry.
func TestPveGuestProvisionUnchangedIsNoop(t *testing.T) {
	db := pveDB(t)
	rm := addPveRemote(t, db, pveClusterRemote("pve-a", pinOf("ca-a")))
	rm, err := db.SetRemoteGuestProvision(rm, testGuestProvision, false, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetRemoteGuestProvision(rm, testGuestProvision, false, "admin"); err != nil {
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

// TestPveGuestProvisionFullScopeAuditNotTruncated: the largest valid scope
// change fits into one trail entry, old and new scope complete.
func TestPveGuestProvisionFullScopeAuditNotTruncated(t *testing.T) {
	db := pveDB(t)
	rm := addPveRemote(t, db, pveClusterRemote("pve-a", pinOf("ca-a")))
	big := PveGuestProvision{TemplatePool: strings.Repeat("p", MaxPveGuestIDBytes), MinVMID: 100, MaxVMID: 4294967295}
	for i := range MaxPveGuestStorages {
		big.Storages = append(big.Storages, fmt.Sprintf("%02d", i)+strings.Repeat("s", MaxPveGuestIDBytes-2))
	}
	for i := range MaxPveGuestBridges {
		big.Bridges = append(big.Bridges, fmt.Sprintf("%02d", i)+strings.Repeat("z", 30)+"/"+strings.Repeat("v", MaxPveGuestIDBytes-33))
	}
	rm, err := db.SetRemoteGuestProvision(rm, big, false, "admin")
	if err != nil {
		t.Fatal(err)
	}
	other := big
	other.TemplatePool = strings.Repeat("q", MaxPveGuestIDBytes)
	if _, err := db.SetRemoteGuestProvision(rm, other, false, "admin"); err != nil {
		t.Fatal(err)
	}
	changes, err := db.RemoteChanges("pve-a")
	if err != nil {
		t.Fatal(err)
	}
	last := changes[len(changes)-1].Detail
	if last != "guest_provision="+other.String()+" (was "+big.String()+")" {
		t.Fatalf("full scope detail truncated or wrong (%d bytes)", len(last))
	}
}

// TestPveGuestProvisionRejectsInvalid: malformed or incomplete scopes are
// refused with ErrInvalid and change nothing.
func TestPveGuestProvisionRejectsInvalid(t *testing.T) {
	db := pveDB(t)
	rm := addPveRemote(t, db, pveClusterRemote("pve-a", pinOf("ca-a")))
	with := func(f func(*PveGuestProvision)) PveGuestProvision {
		s := testGuestProvision
		s.Storages, s.Bridges = append([]string(nil), s.Storages...), append([]string(nil), s.Bridges...)
		f(&s)
		return s
	}
	tooManyStorages := with(func(s *PveGuestProvision) {
		s.Storages = nil
		for i := range MaxPveGuestStorages + 1 {
			s.Storages = append(s.Storages, fmt.Sprintf("s%02d", i))
		}
	})
	tooManyBridges := with(func(s *PveGuestProvision) {
		s.Bridges = nil
		for i := range MaxPveGuestBridges + 1 {
			s.Bridges = append(s.Bridges, fmt.Sprintf("vmbr%02d", i))
		}
	})
	for name, s := range map[string]PveGuestProvision{
		"no pool":              with(func(s *PveGuestProvision) { s.TemplatePool = "" }),
		"pool with slash":      with(func(s *PveGuestProvision) { s.TemplatePool = "a/b" }),
		"pool too long":        with(func(s *PveGuestProvision) { s.TemplatePool = strings.Repeat("p", MaxPveGuestIDBytes+1) }),
		"no range":             with(func(s *PveGuestProvision) { s.MinVMID, s.MaxVMID = 0, 0 }),
		"range inverted":       with(func(s *PveGuestProvision) { s.MinVMID, s.MaxVMID = 9200, 9100 }),
		"range below min":      with(func(s *PveGuestProvision) { s.MinVMID = 99 }),
		"no storages":          with(func(s *PveGuestProvision) { s.Storages = nil }),
		"too many storages":    tooManyStorages,
		"duplicate storage":    with(func(s *PveGuestProvision) { s.Storages = []string{"tank", "tank"} }),
		"storage with comma":   with(func(s *PveGuestProvision) { s.Storages = []string{"a,b"} }),
		"storage with slash":   with(func(s *PveGuestProvision) { s.Storages = []string{"a/b"} }),
		"storage dotdot":       with(func(s *PveGuestProvision) { s.Storages = []string{".."} }),
		"no bridges":           with(func(s *PveGuestProvision) { s.Bridges = nil }),
		"too many bridges":     tooManyBridges,
		"duplicate bridge":     with(func(s *PveGuestProvision) { s.Bridges = []string{"vmbr0", "vmbr0"} }),
		"bridge two slashes":   with(func(s *PveGuestProvision) { s.Bridges = []string{"a/b/c"} }),
		"bridge dotdot zone":   with(func(s *PveGuestProvision) { s.Bridges = []string{"../vmbr0"} }),
		"bridge leading slash": with(func(s *PveGuestProvision) { s.Bridges = []string{"/vmbr0"} }),
		"bridge with comma":    with(func(s *PveGuestProvision) { s.Bridges = []string{"vmbr0,vmbr1"} }),
		"bridge too long":      with(func(s *PveGuestProvision) { s.Bridges = []string{strings.Repeat("b", MaxPveGuestIDBytes+1)} }),
		"storages only":        {Storages: []string{"tank"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := db.SetRemoteGuestProvision(rm, s, false, "admin"); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
	got, _, err := db.GetRemote("pve-a")
	if err != nil || got.GuestProvision.Enabled() {
		t.Fatalf("scope changed by refused writes: %+v %v", got.GuestProvision, err)
	}
}

// TestPveGuestProvisionStaleOrRemoved: a write against a changed or
// removed remote is refused, a stale image preparation write is refused
// after a guest scope change, and a re-added remote starts off.
func TestPveGuestProvisionStaleOrRemoved(t *testing.T) {
	db := pveDB(t)
	rm := addPveRemote(t, db, pveClusterRemote("pve-a", pinOf("ca-a")))
	if _, err := db.SetRemoteGuestProvision(rm, testGuestProvision, false, "admin"); err != nil {
		t.Fatal(err)
	}
	// rm still carries the old (off) scope: stale for both setters.
	if _, err := db.SetRemoteGuestProvision(rm, PveGuestProvision{}, false, "admin"); !errors.Is(err, ErrSecretVersion) {
		t.Fatalf("stale write: err = %v, want ErrSecretVersion", err)
	}
	if _, err := db.SetRemoteImagePrepare(rm, testImagePrepare, false, "admin"); !errors.Is(err, ErrSecretVersion) {
		t.Fatalf("stale image prepare write: err = %v, want ErrSecretVersion", err)
	}
	if _, err := db.SetRemoteGuestProvision(PveRemote{RemoteID: "nope"}, PveGuestProvision{}, false, "admin"); !errors.Is(err, ErrRemoteNotFound) {
		t.Fatalf("missing: err = %v", err)
	}
	if _, err := db.RemoveRemote("pve-a", "admin"); err != nil {
		t.Fatal(err)
	}
	cur, _, err := db.GetRemote("pve-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetRemoteGuestProvision(cur, PveGuestProvision{}, false, "admin"); !errors.Is(err, ErrRemoteState) {
		t.Fatalf("removed: err = %v, want ErrRemoteState", err)
	}
	re, err := db.AddRemote(pveClusterRemote("pve-a", pinOf("ca-a")), PveRemoteCredentials{ReadRef: "pve-a-read", ReadVersion: 1}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if re.GuestProvision.Enabled() {
		t.Fatalf("re-added remote kept scope %+v", re.GuestProvision)
	}
	assertPveRemotePersisted(t, db, re)
}
