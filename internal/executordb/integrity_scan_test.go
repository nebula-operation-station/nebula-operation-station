// SPDX-License-Identifier: AGPL-3.0-or-later

package executordb

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const fimHost = "pve-node-01"

func fimSet(id string, created time.Time, mode string) FIMRetainedSet {
	return FIMRetainedSet{HostID: fimHost, ExecutionID: id, ProfileID: "fim-default-v1", Mode: mode, RunCreatedAt: created}
}

func fimID(n int) string { return fmt.Sprintf("00000000-0000-4000-9000-%012d", n) }

// fimRecs returns n records: directories, keyed and plain files and a
// symlink, with paths that sort in creation order.
func fimRecs(n int, tag byte) []FIMRecord {
	out := make([]FIMRecord, n)
	for i := range out {
		r := FIMRecord{Path: fmt.Appendf(nil, "/etc/f%07d", i), Type: FIMTypeDir, Size: int64(i), Mode: 0o755, Inode: 1<<63 + uint64(i), Mtime: 1, Ctime: 2}
		switch i % 4 {
		case 1:
			r.Type, r.HashKind, r.Hash = FIMTypeFile, FIMHashKeyed, [32]byte{tag, byte(i)}
		case 2:
			r.Path = fmt.Appendf(nil, "/usr/bin/f%07d", i)
			r.Type, r.HashKind, r.Hash = FIMTypeFile, FIMHashPlain, [32]byte{tag, 1, byte(i)}
		case 3:
			r.Type, r.Link = FIMTypeSymlink, []byte("target\xff")
		}
		out[i] = r
	}
	return out
}

func writeFIMSet(t *testing.T, db *DB, set FIMRetainedSet, base int64, recs []FIMRecord) FIMRetainedSet {
	t.Helper()
	w, err := db.BeginFIMRetain(set, base)
	if err != nil {
		t.Fatal(err)
	}
	for len(recs) > 0 {
		n := min(len(recs), MaxFIMRetainBatch)
		if err := w.Add(recs[:n]); err != nil {
			t.Fatal(err)
		}
		recs = recs[n:]
	}
	got, err := w.Commit()
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func sameFIMRecords(t *testing.T, got, want []FIMRecord) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%d records, want %d", len(got), len(want))
	}
	idx := map[string]FIMRecord{}
	for _, r := range want {
		idx[string(r.Path)] = r
	}
	for i, g := range got {
		if i > 0 && bytes.Compare(got[i-1].Path, g.Path) >= 0 {
			t.Fatal("records not sorted by path")
		}
		w, ok := idx[string(g.Path)]
		if !ok || g.Type != w.Type || g.Size != w.Size || g.Mode != w.Mode || g.Inode != w.Inode || g.Mtime != w.Mtime ||
			g.Ctime != w.Ctime || g.HashKind != w.HashKind || g.HashSecret != w.HashSecret || g.Hash != w.Hash || !bytes.Equal(g.Link, w.Link) {
			t.Fatalf("record %d differs:\n got %+v\nwant %+v", i, g, w)
		}
	}
}

func TestFIMRetainedSetSurvivesRestartAndIsReplacedWhole(t *testing.T) {
	dir := privateDir(t)
	db := openT(t, dir)
	if _, _, err := db.FIMRetainedRecords(fimHost); !errors.Is(err, ErrNoFIMRetainedSet) {
		t.Fatalf("empty host: %v", err)
	}
	t0 := time.Unix(1_800_000_000, 0)
	first := fimRecs(2*MaxFIMRetainBatch+7, 1)
	set := writeFIMSet(t, db, fimSet(fimID(1), t0, FIMModeFull), 0, first)
	if set.Generation != 1 || set.Records != len(first) {
		t.Fatalf("set %+v", set)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openT(t, dir)
	got, recs, err := db.FIMRetainedRecords(fimHost)
	if err != nil || got.ExecutionID != fimID(1) || got.Mode != FIMModeFull || got.ProfileID != "fim-default-v1" || !got.RunCreatedAt.Equal(t0) {
		t.Fatalf("after restart: %+v %v", got, err)
	}
	sameFIMRecords(t, recs, first)

	second := fimRecs(5, 2)
	set = writeFIMSet(t, db, fimSet(fimID(2), t0.Add(time.Hour), FIMModeIncremental), got.Generation, second)
	_, recs, err = db.FIMRetainedRecords(fimHost)
	if err != nil || set.Generation != 2 {
		t.Fatal(err)
	}
	sameFIMRecords(t, recs, second)
	var rows int
	if err := db.sql.QueryRow(`SELECT count(*) FROM fim_retained_records`).Scan(&rows); err != nil || rows != 5 {
		t.Fatalf("%d rows left after replace (%v), want 5", rows, err)
	}
}

// An unfinished write (abort, error, crash before Commit) replaces nothing,
// and the next write removes its rows.
func TestFIMRetainUnfinishedWriteReplacesNothing(t *testing.T) {
	dir := privateDir(t)
	db := openT(t, dir)
	t0 := time.Unix(1_800_000_000, 0)
	first := fimRecs(9, 1)
	writeFIMSet(t, db, fimSet(fimID(1), t0, FIMModeFull), 0, first)

	// Aborted.
	w, err := db.BeginFIMRetain(fimSet(fimID(2), t0.Add(time.Hour), FIMModeFull), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Add(fimRecs(3, 2)); err != nil {
		t.Fatal(err)
	}
	if err := w.Abort(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Commit(); !errors.Is(err, ErrFIMRetainDone) {
		t.Fatalf("commit after abort: %v", err)
	}
	_, recs, err := db.FIMRetainedRecords(fimHost)
	if err != nil {
		t.Fatal(err)
	}
	sameFIMRecords(t, recs, first)

	// Crash: rows written, no Commit, executor restarts.
	w, err = db.BeginFIMRetain(fimSet(fimID(3), t0.Add(2*time.Hour), FIMModeFull), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Add(fimRecs(4, 3)); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openT(t, dir)
	set, recs, err := db.FIMRetainedRecords(fimHost)
	if err != nil || set.ExecutionID != fimID(1) {
		t.Fatalf("after crash: %+v %v", set, err)
	}
	sameFIMRecords(t, recs, first)
	writeFIMSet(t, db, fimSet(fimID(4), t0.Add(3*time.Hour), FIMModeFull), 1, fimRecs(2, 4))
	var rows int
	if err := db.sql.QueryRow(`SELECT count(*) FROM fim_retained_records`).Scan(&rows); err != nil || rows != 2 {
		t.Fatalf("%d rows (%v), want only the new set's 2", rows, err)
	}
}

func TestFIMRetainRefusesConflictStaleAndLimits(t *testing.T) {
	db := openT(t, privateDir(t))
	t0 := time.Unix(1_800_000_000, 0)
	writeFIMSet(t, db, fimSet(fimID(1), t0, FIMModeFull), 0, fimRecs(3, 1))

	if _, err := db.BeginFIMRetain(fimSet(fimID(2), t0.Add(time.Hour), FIMModeFull), 0); !errors.Is(err, ErrFIMRetainConflict) {
		t.Fatalf("stale base: %v", err)
	}
	if _, err := db.BeginFIMRetain(fimSet(fimID(2), t0.Add(-time.Hour), FIMModeFull), 1); !errors.Is(err, ErrFIMRetainStale) {
		t.Fatalf("older run: %v", err)
	}
	// A set committed by someone else after Begin makes Commit fail.
	w, err := db.BeginFIMRetain(fimSet(fimID(3), t0.Add(time.Hour), FIMModeFull), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Add(make([]FIMRecord, MaxFIMRetainBatch+1)); !errors.Is(err, ErrFIMRetainTooMany) {
		t.Fatalf("oversized batch: %v", err)
	}
	if _, err := db.sql.Exec(`UPDATE fim_retained_sets SET generation = 7 WHERE host_id = ?`, fimHost); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Commit(); !errors.Is(err, ErrFIMRetainConflict) {
		t.Fatalf("commit after concurrent change: %v", err)
	}

	// The record cap.
	w = &FIMRetainWriter{db: db, set: fimSet(fimID(4), t0, FIMModeFull), n: MaxFIMRetainedRecords}
	if err := w.Add(fimRecs(1, 1)); !errors.Is(err, ErrFIMRetainTooMany) {
		t.Fatalf("over %d records: %v", MaxFIMRetainedRecords, err)
	}
}

// Run times are stored in whole seconds. Another run created in the same
// second as the run behind the current set - earlier or later within that
// second - replaces nothing; the current run itself may be retained again
// (a collect repeated after a crash), and a run of a later second may
// replace it.
func TestFIMRetainSameSecondRunIsStale(t *testing.T) {
	db := openT(t, privateDir(t))
	t0 := time.Unix(1_800_000_000, 0)
	want := fimRecs(3, 1)
	writeFIMSet(t, db, fimSet(fimID(1), t0.Add(500*time.Millisecond), FIMModeFull), 0, want)

	for _, at := range []time.Time{t0, t0.Add(999 * time.Millisecond)} {
		if _, err := db.BeginFIMRetain(fimSet(fimID(2), at, FIMModeFull), 1); !errors.Is(err, ErrFIMRetainStale) {
			t.Fatalf("other run in the same second (%s): %v, want ErrFIMRetainStale", at.Format(time.StampMilli), err)
		}
	}
	set, got, err := db.FIMRetainedRecords(fimHost)
	if err != nil || set.ExecutionID != fimID(1) || set.Generation != 1 {
		t.Fatalf("set after refused runs: %+v %v", set, err)
	}
	sameFIMRecords(t, got, want)

	again := writeFIMSet(t, db, fimSet(fimID(1), t0, FIMModeFull), 1, fimRecs(3, 2))
	if again.ExecutionID != fimID(1) || again.Generation != 2 {
		t.Fatalf("same run retained again: %+v", again)
	}
	later := writeFIMSet(t, db, fimSet(fimID(2), t0.Add(time.Second), FIMModeFull), 2, fimRecs(2, 3))
	if later.ExecutionID != fimID(2) || later.Generation != 3 {
		t.Fatalf("run of the next second: %+v", later)
	}
}

func TestFIMRetainRefusesInvalidRecordsWithoutQuotingThem(t *testing.T) {
	db := openT(t, privateDir(t))
	secret := "/etc/\x1b[31mHOSTSECRET"
	base := FIMRecord{Path: []byte(secret), Type: FIMTypeFile}
	cases := map[string]func(r *FIMRecord){
		"relative path":         func(r *FIMRecord) { r.Path = []byte("HOSTSECRET") },
		"long path":             func(r *FIMRecord) { r.Path = append([]byte("/"), strings.Repeat("x", 4096)...) },
		"bad type":              func(r *FIMRecord) { r.Type = 9 },
		"negative size":         func(r *FIMRecord) { r.Size = -1 },
		"mode bits":             func(r *FIMRecord) { r.Mode = 0o170000 },
		"plain hash on dir":     func(r *FIMRecord) { r.Type, r.HashKind = FIMTypeDir, FIMHashPlain },
		"keyed hash on symlink": func(r *FIMRecord) { r.Type, r.HashKind, r.Link = FIMTypeSymlink, FIMHashKeyed, []byte("x") },
		"secret plain hash":     func(r *FIMRecord) { r.HashKind, r.HashSecret = FIMHashPlain, true },
		"secret without hash":   func(r *FIMRecord) { r.HashSecret = true },
		"symlink without link":  func(r *FIMRecord) { r.Type = FIMTypeSymlink },
		"link on file":          func(r *FIMRecord) { r.Link = []byte("HOSTSECRET") },
		"unknown hash kind":     func(r *FIMRecord) { r.HashKind = 3 },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			w, err := db.BeginFIMRetain(fimSet(fimID(1), time.Unix(1, 0), FIMModeFull), 0)
			if err != nil {
				t.Fatal(err)
			}
			defer w.Abort()
			r := base
			mut(&r)
			err = w.Add([]FIMRecord{r})
			if !errors.Is(err, ErrFIMRetainBadRecord) {
				t.Fatalf("err = %v, want ErrFIMRetainBadRecord", err)
			}
			if strings.Contains(err.Error(), "HOSTSECRET") {
				t.Fatalf("error quotes host bytes: %v", err)
			}
		})
	}
	// A duplicate path within one set.
	w, err := db.BeginFIMRetain(fimSet(fimID(1), time.Unix(1, 0), FIMModeFull), 0)
	if err != nil {
		t.Fatal(err)
	}
	err = w.Add([]FIMRecord{base, base})
	if !errors.Is(err, ErrFIMRetainBadRecord) || strings.Contains(err.Error(), "HOSTSECRET") {
		t.Fatalf("duplicate path: %v", err)
	}
	if _, _, err := db.FIMRetainedRecords(fimHost); !errors.Is(err, ErrNoFIMRetainedSet) {
		t.Fatalf("refused records became a set: %v", err)
	}
}

func TestFIMRetainRefusesMalformedSet(t *testing.T) {
	db := openT(t, privateDir(t))
	ok := fimSet(fimID(1), time.Unix(1, 0), FIMModeFull)
	cases := map[string]func(s *FIMRetainedSet){
		"host":      func(s *FIMRetainedSet) { s.HostID = "" },
		"execution": func(s *FIMRetainedSet) { s.ExecutionID = "x" },
		"profile":   func(s *FIMRetainedSet) { s.ProfileID = "Bad Profile" },
		"mode":      func(s *FIMRetainedSet) { s.Mode = "fast" },
		"run time":  func(s *FIMRetainedSet) { s.RunCreatedAt = time.Time{} },
	}
	for name, mut := range cases {
		s := ok
		mut(&s)
		if _, err := db.BeginFIMRetain(s, 0); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}
