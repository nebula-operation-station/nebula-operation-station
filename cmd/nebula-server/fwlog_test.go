// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/auditlog"
	"github.com/nebula-operation-station/nebula-operation-station/internal/backup"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fwlogstore"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcollect"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevinventory"
)

const fwlogExternal = "8.8.4.4"

func fwlogTestHour(hour time.Time) netdevcontract.FWLogHour {
	set := func(v string) netdevcontract.FWLogAttrSet { return netdevcontract.FWLogAttrSet{Values: []string{v}} }
	return netdevcontract.FWLogHour{DeviceID: "fw1", Type: netdevcontract.FWLogThreat, Hour: hour,
		Reasons: []netdevcontract.FWLogReason{}, PagesRead: 1, RecordsRead: 1,
		Threats: []netdevcontract.FWThreatAggregate{{Src: netip.MustParseAddr(fwlogExternal), Dst: netip.MustParseAddr("192.168.1.20"),
			ThreatID: 40001, Action: "alert", Sessions: 4, Bytes: 400, FirstSeen: hour.Add(time.Minute), LastSeen: hour.Add(time.Minute),
			RuleNames: set("web"), Applications: set("ssl"), SrcZones: set("untrust"), DstZones: set("trust"), ThreatNames: set("Bad"),
			Severities: []string{"critical"}, Directions: []string{"client-to-server"}}}}
}

type fwlogEnv struct {
	*netdevTestEnv
	dataDir string
	store   *fwlogstore.Store
	sink    *fwlogSink
	imp     *netdevcollect.FWLogImporter
}

func newFWLogEnv(t *testing.T) *fwlogEnv {
	t.Helper()
	e := newNetDevTestEnv(t)
	if err := os.Chmod(e.root, os.ModeDir|0o770|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	e.publish(t, "fw1", netdevcollect.ReadDeviceMetadata, 3,
		`{"device_id":"fw1","family":"panos","label":"Edge","trust_generation":3,"blocked":false,"block_reason":""}`)
	if _, err := e.imp.imp.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	store, err := openFWLogStore(dataDir, nil, e.clock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sink := &fwlogSink{store: store, log: log}
	return &fwlogEnv{netdevTestEnv: e, dataDir: dataDir, store: store, sink: sink, imp: &netdevcollect.FWLogImporter{
		Spool: &netdevcollect.Spool{Dir: e.root, Now: e.clock}, Sink: sink,
		Devices: fwlogDevices{store: netdevinventory.NewWithNow(e.db, e.clock)}, Log: log}}
}

func (e *fwlogEnv) spoolHour(t *testing.T, h netdevcontract.FWLogHour) {
	t.Helper()
	raw, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	e.publish(t, h.DeviceID, netdevcollect.ReadPANOSLogThreat, 3, string(raw))
}

// TestFWLogSpoolTakeoverIsAtomicAndNeverDouble: a spooled hour is stored and
// only then removed; a record redelivered after a crash between the store's
// commit and the spool confirm is a duplicate and counts nothing twice.
func TestFWLogSpoolTakeoverIsAtomicAndNeverDouble(t *testing.T) {
	e := newFWLogEnv(t)
	ctx := context.Background()
	hour := netdevTestNow.Add(-2 * time.Hour)
	h := fwlogTestHour(hour)
	e.spoolHour(t, h)
	// The crash: the hour reached the store, the file is still there.
	if err := e.sink.IngestFWLogHour(ctx, h, e.now); err != nil {
		t.Fatal(err)
	}
	rep, err := e.imp.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Imported != 1 || rep.Kept != 0 {
		t.Fatalf("report %+v", rep)
	}
	names, err := (&netdevcollect.Spool{Dir: e.root, Now: e.clock}).List(ctx)
	if err != nil || len(names) != 0 {
		t.Fatalf("spool left %v %v", names, err)
	}
	_, rows, ok, err := e.store.HourRows(ctx, "fw1", netdevcontract.FWLogThreat, hour)
	if err != nil || !ok || len(rows) != 1 || rows[0].Sessions != 4 {
		t.Fatalf("rows %+v %v %v", rows, ok, err)
	}
	st, err := e.store.Status(ctx)
	if err != nil || len(st.Sources) != 1 || st.Sources[0].Stored != 1 {
		t.Fatalf("status %+v %v", st, err)
	}
}

// TestFWLogHourOfUnknownDeviceIsKept: the server checks the device before
// it writes fwlog.db.
func TestFWLogHourOfUnknownDeviceIsKept(t *testing.T) {
	e := newFWLogEnv(t)
	h := fwlogTestHour(netdevTestNow.Add(-2 * time.Hour))
	h.DeviceID = "ghost"
	e.spoolHour(t, h)
	rep, err := e.imp.Run(context.Background())
	if err != nil || rep.Kept != 1 || rep.Imported != 0 {
		t.Fatalf("report %+v %v", rep, err)
	}
	if st, _ := e.store.Status(context.Background()); len(st.Sources) != 0 {
		t.Fatal("hour of an unknown device stored")
	}
}

// TestFWLogStatusLineIsAdminOnly: the status line answers admins only,
// carries counts and hours, and never an address.
func TestFWLogStatusLineIsAdminOnly(t *testing.T) {
	e := newFWLogEnv(t)
	ctx := context.Background()
	if err := e.sink.IngestFWLogHour(ctx, fwlogTestHour(netdevTestNow.Add(-2*time.Hour)), e.now); err != nil {
		t.Fatal(err)
	}
	inc := fwlogTestHour(netdevTestNow.Add(-4 * time.Hour))
	inc.Reasons = []netdevcontract.FWLogReason{netdevcontract.FWLogReasonJobFailed}
	if err := e.sink.IngestFWLogHour(ctx, inc, e.now); err != nil {
		t.Fatal(err)
	}
	admin := false
	h := fwlogStatusHandler(e.store, func(context.Context) bool { return admin }, slog.New(slog.DiscardHandler))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, fwlogStatusPath, nil))
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "fw1") {
		t.Fatalf("non-admin got %d %q", rec.Code, rec.Body.String())
	}
	admin = true
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, fwlogStatusPath, nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, fwlogStatusPath, nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("admin got %d %v", rec.Code, rec.Header())
	}
	want := "Firewall logs: last hour 2026-11-25 08:00 UTC, 1 incomplete, 1 missing (last 30 days)"
	if !strings.HasPrefix(body, want) || !strings.Contains(body, "fw1 threat:") {
		t.Fatalf("status line:\n%s\nwant prefix %q", body, want)
	}
	if strings.Contains(body, fwlogExternal) || strings.Contains(body, "192.168.1.20") {
		t.Fatalf("address in the status line:\n%s", body)
	}
}

// TestFWLogRetentionOverdueIsAuditedOnce: an overdue episode writes one
// audit entry with counts only.
func TestFWLogRetentionOverdueIsAuditedOnce(t *testing.T) {
	e := newFWLogEnv(t)
	ctx := context.Background()
	for i := range 3 {
		h := fwlogTestHour(netdevTestNow.Add(-time.Duration(2+i) * time.Hour))
		if err := e.sink.IngestFWLogHour(ctx, h, e.now); err != nil {
			t.Fatal(err)
		}
	}
	// A clock that moves 4 minutes on every read leaves hours overdue.
	cur := netdevTestNow.Add(9 * 24 * time.Hour)
	step := func() time.Time { cur = cur.Add(4 * time.Minute); return cur }
	store, err := fwlogstore.Open(filepath.Join(e.dataDir, fwlogDir, fwlogFile), fwlogstore.Options{Now: step})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	audit := auditlog.New(e.db, false)
	f := &fwlogRun{store: store, audit: audit, log: slog.New(slog.DiscardHandler)}
	f.prune(ctx)
	f.prune(ctx)
	entries, err := audit.List(ctx, 0, 100, auditFWLogOverdue)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("%d overdue audit entries, want 1", len(entries))
	}
	a := entries[0].Attrs
	if a["overdue"] == "" || a["oldest_overdue"] == "" || len(a) != 2 {
		t.Fatalf("audit attrs %v", a)
	}
}

// TestFWLogRetentionCoversPreRestoreCopies: the hourly job applies the 7-
// and 30-day rules to fwlog.db in the *.pre-restore-<time> copies of the
// data directory too, never creates a store in a copy that has none, and
// skips a symbolic link.
func TestFWLogRetentionCoversPreRestoreCopies(t *testing.T) {
	parent := t.TempDir()
	data := filepath.Join(parent, "server")
	ctx := context.Background()
	at := netdevTestNow
	clock := func() time.Time { return at }
	// A copy with an old store: one hour 8 days old, one 31 days old.
	aside := data + ".pre-restore-20261101T000000Z"
	old, err := openFWLogStore(aside, nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	for _, age := range []time.Duration{8 * 24 * time.Hour, 31 * 24 * time.Hour} {
		at = netdevTestNow.Add(-age + 2*time.Hour)
		if _, err := old.Ingest(ctx, fwlogTestHour(netdevTestNow.Add(-age)), at); err != nil {
			t.Fatal(err)
		}
	}
	_ = old.Close()
	at = netdevTestNow
	// A copy without a store, a symbolic link and an unrelated sibling.
	empty := data + ".pre-restore-20261102T000000Z"
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(aside, data+".pre-restore-20261103T000000Z"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(data+".other", 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := openFWLogStore(data, nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var buf strings.Builder
	f := &fwlogRun{store: store, dataDir: data, now: clock, log: slog.New(slog.NewTextHandler(&buf, nil))}
	f.prune(ctx)

	copyStore, err := fwlogstore.Open(filepath.Join(aside, fwlogDir, fwlogFile), fwlogstore.Options{Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer copyStore.Close()
	if _, _, ok, err := copyStore.HourRows(ctx, "fw1", netdevcontract.FWLogThreat, netdevTestNow.Add(-31*24*time.Hour)); err != nil || ok {
		t.Fatalf("31-day hour left in the copy: %v %v", ok, err)
	}
	st, err := copyStore.Status(ctx)
	if err != nil || len(st.Sources) != 1 || st.Sources[0].Stored != 1 {
		t.Fatalf("copy status %+v %v", st, err)
	}
	// The 8-day hour is reduced in the stored file, not only on display:
	// the full external address is gone from the file.
	raw, err := os.ReadFile(filepath.Join(aside, fwlogDir, fwlogFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), fwlogExternal) {
		t.Fatal("full external address left in the pre-restore copy")
	}
	if _, err := os.Stat(filepath.Join(empty, fwlogDir)); !os.IsNotExist(err) {
		t.Fatalf("store created in a copy without one: %v", err)
	}
	if !strings.Contains(buf.String(), "pre-restore") || !strings.Contains(buf.String(), "hours_deleted=1") {
		t.Fatalf("copy retention not logged:\n%s", buf.String())
	}
}

// TestFWLogStoreIsPrivateAndOutsideTheBackup: the store is its own private
// file under the data directory, never server.db, and no backup path can
// hold it.
func TestFWLogStoreIsPrivateAndOutsideTheBackup(t *testing.T) {
	data := t.TempDir()
	st, err := openFWLogStore(data, nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dir := filepath.Join(data, fwlogDir)
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir %v %v", fi.Mode(), err)
	}
	if fi, err := os.Stat(filepath.Join(dir, fwlogFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file %v %v", fi.Mode(), err)
	}
	if _, err := os.Stat(filepath.Join(data, "server.db")); !os.IsNotExist(err) {
		t.Fatal("the store touched server.db")
	}
	for _, p := range []string{"server/" + fwlogDir + "/" + fwlogFile, "server/" + fwlogFile} {
		if backup.ValidPath(p) {
			t.Fatalf("backup accepts %s", p)
		}
	}
}
