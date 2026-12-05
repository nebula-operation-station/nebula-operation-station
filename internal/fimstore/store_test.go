// SPDX-License-Identifier: AGPL-3.0-or-later

package fimstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/fimbaseline"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	"github.com/nebula-operation-station/nebula-operation-station/internal/serverdb"
)

const testProfile = "fim-test-v1"

var testNow = time.Date(2026, 11, 13, 9, 0, 0, 0, time.UTC)

// file returns a hashed regular file record whose content is content.
func file(p string, content byte) fimscan.Record {
	return fimscan.Record{
		Path: []byte(p), Type: fimscan.TypeFile, Size: 10, Mode: 0o644,
		Inode: 100, Mtime: 1000, Ctime: 1000,
		Hash: fimscan.Hash{Kind: fimscan.HashKeyed, Sum: sha256.Sum256([]byte{content})},
	}
}

// scan wraps records in a complete scan result.
func scan(recs ...fimscan.Record) *fimscan.Result {
	return &fimscan.Result{
		ProfileID: testProfile, Mode: fimscan.ModeFull, Records: recs,
		SSHConfigState: fimscan.SSHConfigValid,
	}
}

// partialScan wraps records in a run that did not complete.
func partialScan(recs ...fimscan.Record) *fimscan.Result {
	r := scan(recs...)
	r.Partial = []fimscan.Reason{fimscan.ReasonRootSkipped}
	return r
}

// newTestStore opens a fresh server database with one host and returns the
// store, the database and the host ID.
func newTestStore(t *testing.T, name string) (*Store, *sql.DB, HostID) {
	t.Helper()
	db, err := serverdb.Open(filepath.Join(t.TempDir(), "nebula.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	res, err := db.Exec(`INSERT INTO hosts(name, created_at, updated_at) VALUES (?, '2026-11-13T00:00:00Z', '2026-11-13T00:00:00Z')`, name)
	if err != nil {
		t.Fatalf("insert host: %v", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(db, func() time.Time { return testNow })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s, db, HostID(id)
}

// digestOf is the digest fimbaseline computes for the records of res; in
// these tests it stands for the digest the executor computed and named.
func digestOf(t *testing.T, res *fimscan.Result) fimbaseline.Digest {
	t.Helper()
	b, err := fimbaseline.NewBaseline(res)
	if err != nil {
		t.Fatalf("NewBaseline: %v", err)
	}
	return b.Digest()
}

// executorAnswer is what the executor names for res: its digest and entry
// count, with prev as the approved digest the list replaces.
func executorAnswer(t *testing.T, prev *fimbaseline.Digest, res *fimscan.Result) ExecutorApproval {
	t.Helper()
	return ExecutorApproval{Previous: prev, Digest: digestOf(t, res), Entries: len(res.Records), List: res}
}

// record stores res as approved with the executor's digest and prev as the
// expected previous digest (nil for the first list).
func record(t *testing.T, s *Store, host HostID, prev *fimbaseline.Digest, res *fimscan.Result) Approved {
	t.Helper()
	a, err := s.RecordApproved(context.Background(), host, executorAnswer(t, prev, res))
	if err != nil {
		t.Fatalf("RecordApproved: %v", err)
	}
	return a
}

func countRows(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// requireNothingStored fails unless host has no approved list and no rows.
func requireNothingStored(t *testing.T, s *Store, db *sql.DB, host HostID) {
	t.Helper()
	if _, err := s.GetApproved(context.Background(), host); !errors.Is(err, ErrNoBaseline) {
		t.Errorf("refused list stored as approved: %v", err)
	}
	for _, table := range []string{"fim_baselines", "fim_baseline_entries", "fim_baseline_mounts"} {
		if n := countRows(t, db, `SELECT COUNT(*) FROM `+table+` WHERE host_id = ?`, host); n != 0 {
			t.Errorf("%d rows in %s after a refused list", n, table)
		}
	}
}

// The stored digest is the one the executor named. The store does not hash
// the list: a digest that is not the list's hash is stored as it is, and
// the executor finds the mismatch when it compares the list
// (executor TestRewrittenBaselineListIsTamper).
func TestStoredDigestIsTheExecutorsDigest(t *testing.T) {
	s, _, host := newTestStore(t, "web-1")
	ctx := context.Background()
	res := scan(file("/etc/hosts", 1), file("/etc/passwd", 2))
	named := fimbaseline.Digest(sha256.Sum256([]byte("digest named by the executor")))
	if named == digestOf(t, res) {
		t.Fatal("test digest equals the list hash")
	}
	a, err := s.RecordApproved(ctx, host, ExecutorApproval{Digest: named, Entries: 2, List: res})
	if err != nil {
		t.Fatalf("RecordApproved: %v", err)
	}
	if a.Digest != named || a.Version != 1 || a.Entries != 2 || a.ProfileID != testProfile || !a.ApprovedAt.Equal(testNow) {
		t.Errorf("approved %+v, want version 1 with the executor's digest %s", a, named)
	}
	got, err := s.GetApproved(ctx, host)
	if err != nil || got != a {
		t.Errorf("stored %+v, %v; want %+v", got, err, a)
	}
}

// fimstore offers no way to store a list as approved without an executor
// digest: the only writer of approved lists is RecordApproved, and it
// refuses the zero digest.
func TestListWithoutExecutorDigestIsNeverApproved(t *testing.T) {
	s, db, host := newTestStore(t, "web-1")
	res := scan(file("/etc/hosts", 1))
	_, err := s.RecordApproved(context.Background(), host, ExecutorApproval{Entries: 1, List: res})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("list without executor digest: %v, want ErrInvalidInput", err)
	}
	requireNothingStored(t, s, db, host)

	var methods []string
	st := reflect.TypeFor[*Store]()
	for i := range st.NumMethod() {
		methods = append(methods, st.Method(i).Name)
	}
	want := []string{"ApprovedMounts", "ForEachApproved", "GetApproved", "RecordApproved"}
	if !slices.Equal(methods, want) {
		t.Errorf("Store methods %v, want %v (no server-side proposal or approval)", methods, want)
	}
}

// The entry count is the executor's; a list with another count is not the
// one the executor approved and is refused.
func TestEntryCountMustBeTheExecutors(t *testing.T) {
	s, db, host := newTestStore(t, "web-1")
	ap := executorAnswer(t, nil, scan(file("/etc/hosts", 1), file("/etc/motd", 1)))
	for _, n := range []int{-1, 0, 1, 3} {
		ap.Entries = n
		if _, err := s.RecordApproved(context.Background(), host, ap); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("entry count %d for 2 records: %v, want ErrInvalidInput", n, err)
		}
	}
	requireNothingStored(t, s, db, host)
}

func TestRecordNeedsTheExpectedPreviousDigest(t *testing.T) {
	s, _, host := newTestStore(t, "web-1")
	ctx := context.Background()
	first := scan(file("/etc/hosts", 1))
	// A first list named on a previous digest the host does not have.
	somePrev := digestOf(t, scan(file("/etc/hosts", 7)))
	if _, err := s.RecordApproved(ctx, host, executorAnswer(t, &somePrev, first)); !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("first list with a previous digest: %v, want ErrDigestMismatch", err)
	}
	a1 := record(t, s, host, nil, first)

	second := scan(file("/etc/hosts", 2))
	// An approved list exists, so "no previous digest" is refused.
	if _, err := s.RecordApproved(ctx, host, executorAnswer(t, nil, second)); !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("record without previous digest: %v", err)
	}
	if _, err := s.RecordApproved(ctx, host, executorAnswer(t, &somePrev, second)); !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("record with wrong previous digest: %v", err)
	}
	cur, err := s.GetApproved(ctx, host)
	if err != nil || cur != a1 {
		t.Fatalf("refused records changed the stored list: %+v, %v", cur, err)
	}
	a2, err := s.RecordApproved(ctx, host, executorAnswer(t, &a1.Digest, second))
	if err != nil {
		t.Fatalf("record with expected previous digest refused: %v", err)
	}
	if a2.Version != 2 || a2.Digest != digestOf(t, second) || a2.Entries != 1 {
		t.Errorf("approved %+v, want version 2", a2)
	}
}

func TestRecordedListReplacesTheStoredEntries(t *testing.T) {
	s, db, host := newTestStore(t, "web-1")
	a := record(t, s, host, nil, scan(file("/etc/hosts", 1), file("/etc/motd", 1)))
	record(t, s, host, &a.Digest, scan(file("/etc/hosts", 2)))
	if n := countRows(t, db, `SELECT COUNT(*) FROM fim_baseline_entries WHERE host_id = ?`, host); n != 1 {
		t.Errorf("%d entries after replacement, want 1", n)
	}
}

func TestPartialScanIsNeverStored(t *testing.T) {
	s, db, host := newTestStore(t, "web-1")
	res := partialScan(file("/etc/hosts", 1))
	ap := ExecutorApproval{Digest: digestOf(t, scan(file("/etc/hosts", 1))), Entries: 1, List: res}
	if _, err := s.RecordApproved(context.Background(), host, ap); !errors.Is(err, fimbaseline.ErrPartialScan) {
		t.Fatalf("partial scan: %v, want ErrPartialScan", err)
	}
	requireNothingStored(t, s, db, host)
}

func TestPartialScanReplacesNothing(t *testing.T) {
	s, _, host := newTestStore(t, "web-1")
	a := record(t, s, host, nil, scan(file("/etc/hosts", 1)))
	ap := ExecutorApproval{Previous: &a.Digest, Digest: digestOf(t, scan(file("/etc/hosts", 2))), Entries: 1,
		List: partialScan(file("/etc/hosts", 2))}
	if _, err := s.RecordApproved(context.Background(), host, ap); !errors.Is(err, fimbaseline.ErrPartialScan) {
		t.Fatalf("partial scan: %v", err)
	}
	cur, err := s.GetApproved(context.Background(), host)
	if err != nil || cur != a {
		t.Errorf("stored list changed after a refused partial scan: %+v, %v", cur, err)
	}
}

func TestUnhashedFileIsNeverStored(t *testing.T) {
	s, db, host := newTestStore(t, "web-1")
	unhashed := file("/etc/hosts", 1)
	unhashed.Hash = fimscan.Hash{}
	ap := ExecutorApproval{Digest: digestOf(t, scan(file("/etc/hosts", 1))), Entries: 1, List: scan(unhashed)}
	if _, err := s.RecordApproved(context.Background(), host, ap); !errors.Is(err, fimbaseline.ErrUnhashedFile) {
		t.Errorf("unhashed file: %v, want ErrUnhashedFile", err)
	}
	requireNothingStored(t, s, db, host)
}

func TestRecordLimitRefusesWithReason(t *testing.T) {
	s, db, host := newTestStore(t, "web-1")
	recs := make([]fimscan.Record, MaxRecordsPerHost+1)
	ap := ExecutorApproval{Digest: digestOf(t, scan()), Entries: len(recs), List: scan(recs...)}
	_, err := s.RecordApproved(context.Background(), host, ap)
	if !errors.Is(err, fimbaseline.ErrLimit) {
		t.Fatalf("over the record limit: %v, want ErrLimit", err)
	}
	if !strings.Contains(err.Error(), "300001") || !strings.Contains(err.Error(), "300000") {
		t.Errorf("refusal does not give the reason: %v", err)
	}
	requireNothingStored(t, s, db, host)
}

func TestLongPathRefusedAsLimit(t *testing.T) {
	s, db, host := newTestStore(t, "web-1")
	long := file("/"+strings.Repeat("a", fimbaseline.MaxPathBytes), 1)
	ap := ExecutorApproval{Digest: digestOf(t, scan()), Entries: 1, List: scan(long)}
	if _, err := s.RecordApproved(context.Background(), host, ap); !errors.Is(err, fimbaseline.ErrLimit) {
		t.Errorf("path over the limit: %v, want ErrLimit", err)
	}
	deep := file("/"+strings.Repeat("a/", fimbaseline.MaxPathDepth)+"b", 1)
	ap.List = scan(deep)
	if _, err := s.RecordApproved(context.Background(), host, ap); !errors.Is(err, fimbaseline.ErrLimit) {
		t.Errorf("path over the depth limit: %v, want ErrLimit", err)
	}
	requireNothingStored(t, s, db, host)
}

// A malformed list is refused before anything is written, whatever digest
// the executor named.
func TestMalformedListIsRefused(t *testing.T) {
	cases := map[string]func(r *fimscan.Result){
		"empty profile":     func(r *fimscan.Result) { r.ProfileID = "" },
		"long profile":      func(r *fimscan.Result) { r.ProfileID = strings.Repeat("p", fimbaseline.MaxProfileIDBytes+1) },
		"profile not utf-8": func(r *fimscan.Result) { r.ProfileID = "p\xff" },
		"duplicate path":    func(r *fimscan.Result) { r.Records[1].Path = []byte("/etc/a") },
		"relative path":     func(r *fimscan.Result) { r.Records[0].Path = []byte("etc/a") },
		"root path":         func(r *fimscan.Result) { r.Records[0].Path = []byte("/") },
		"trailing slash":    func(r *fimscan.Result) { r.Records[0].Path = []byte("/etc/a/") },
		"dot component":     func(r *fimscan.Result) { r.Records[0].Path = []byte("/etc/../a") },
		"empty component":   func(r *fimscan.Result) { r.Records[0].Path = []byte("/etc//a") },
		"nul in path":       func(r *fimscan.Result) { r.Records[0].Path = []byte("/etc/\x00a") },
		"bad type":          func(r *fimscan.Result) { r.Records[0].Type = 0 },
		"mode out of range": func(r *fimscan.Result) { r.Records[0].Mode = fimscan.MaxMode + 1 },
		"negative size":     func(r *fimscan.Result) { r.Records[0].Size = -1 },
		"link on a file":    func(r *fimscan.Result) { r.Records[0].Link = []byte("/x") },
		"symlink no link": func(r *fimscan.Result) {
			r.Records[0].Type, r.Records[0].Hash = fimscan.TypeSymlink, fimscan.Hash{}
		},
		"nul in link": func(r *fimscan.Result) {
			r.Records[0] = fimscan.Record{Path: []byte("/etc/a"), Type: fimscan.TypeSymlink, Link: []byte("/x\x00")}
		},
		"long link": func(r *fimscan.Result) {
			r.Records[0] = fimscan.Record{Path: []byte("/etc/a"), Type: fimscan.TypeSymlink,
				Link: bytes.Repeat([]byte("l"), fimbaseline.MaxLinkBytes+1)}
		},
		"hash on a dir": func(r *fimscan.Result) { r.Records[0].Type = fimscan.TypeDir },
		"bad hash kind": func(r *fimscan.Result) { r.Records[0].Hash.Kind = fimscan.HashKeyed + 1 },
		"bad mount path": func(r *fimscan.Result) {
			r.Mounts = []fimscan.Mount{{Path: []byte("boot"), FSType: "vfat"}}
		},
		"empty fstype": func(r *fimscan.Result) {
			r.Mounts = []fimscan.Mount{{Path: []byte("/boot"), FSType: ""}}
		},
		"long fstype": func(r *fimscan.Result) {
			r.Mounts = []fimscan.Mount{{Path: []byte("/boot"), FSType: strings.Repeat("f", fimbaseline.MaxFSTypeBytes+1)}}
		},
		"fstype not utf-8": func(r *fimscan.Result) {
			r.Mounts = []fimscan.Mount{{Path: []byte("/boot"), FSType: "f\xff"}}
		},
		"duplicate mount": func(r *fimscan.Result) {
			r.Mounts = []fimscan.Mount{{Path: []byte("/boot"), FSType: "vfat"}, {Path: []byte("/boot"), FSType: "ext4"}}
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			s, db, host := newTestStore(t, "web-1")
			res := scan(file("/etc/a", 1), file("/etc/b", 2))
			ap := executorAnswer(t, nil, res)
			mut(res)
			_, err := s.RecordApproved(context.Background(), host, ap)
			if !errors.Is(err, ErrInvalidInput) && !errors.Is(err, fimbaseline.ErrLimit) {
				t.Fatalf("malformed list: %v, want ErrInvalidInput or ErrLimit", err)
			}
			requireNothingStored(t, s, db, host)
		})
	}
}

func TestHostsKeepSeparateBaselines(t *testing.T) {
	s, db, h1 := newTestStore(t, "web-1")
	res, err := db.Exec(`INSERT INTO hosts(name, created_at, updated_at) VALUES ('web-2', '2026-11-13T00:00:00Z', '2026-11-13T00:00:00Z')`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	h2 := HostID(id)
	ctx := context.Background()

	a1 := record(t, s, h1, nil, scan(file("/etc/hosts", 1)))
	second := scan(file("/etc/hosts", 2), file("/etc/motd", 2))
	if _, err := s.RecordApproved(ctx, h2, executorAnswer(t, &a1.Digest, second)); !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("host 2 recorded on host 1's digest: %v", err)
	}
	if _, err := s.RecordApproved(ctx, h2, executorAnswer(t, nil, second)); err != nil {
		t.Fatalf("host 2 record: %v", err)
	}
	cur, err := s.GetApproved(ctx, h1)
	if err != nil || cur.Digest != a1.Digest || cur.Entries != 1 {
		t.Errorf("host 1 baseline %+v, %v", cur, err)
	}
	cur2, err := s.GetApproved(ctx, h2)
	if err != nil || cur2.Entries != 2 || cur2.Version != 1 {
		t.Errorf("host 2 baseline %+v, %v", cur2, err)
	}
}

func TestApprovedBaselineStreamsRawBytesInPathOrder(t *testing.T) {
	s, _, host := newTestStore(t, "web-1")
	raw := []byte{'/', 'e', 't', 'c', '/', 0xff, 0xfe}
	link := fimscan.Record{Path: []byte("/etc/alt"), Type: fimscan.TypeSymlink, Size: 7, Mode: 0o777,
		Inode: 1 << 63, Mtime: 5, Ctime: 6, Link: []byte("/etc/x\xff")}
	plain := fimscan.Record{Path: []byte("/etc/a"), Type: fimscan.TypeFile, Size: 3, Mode: 0o640,
		UID: 1000, GID: 1000, Inode: 42, Mtime: 1, Ctime: 2,
		Hash: fimscan.Hash{Kind: fimscan.HashPlain, Sum: sha256.Sum256([]byte("a"))}}
	unhashed := fimscan.Record{Path: raw, Type: fimscan.TypeDir, Size: 4096, Mode: 0o755, Inode: 2, Mtime: 1, Ctime: 1}
	res := scan(link, plain, unhashed)
	record(t, s, host, nil, res)

	var got []fimscan.Record
	err := s.ForEachApproved(context.Background(), host, func(r fimscan.Record) error {
		got = append(got, r)
		return nil
	})
	if err != nil {
		t.Fatalf("ForEachApproved: %v", err)
	}
	// Byte order: "/etc/a" < "/etc/alt" < "/etc/\xff\xfe".
	want := []fimscan.Record{plain, link, unhashed}
	if len(got) != len(want) {
		t.Fatalf("streamed %d records, want %d", len(got), len(want))
	}
	for i := range want {
		if !recordsEqual(got[i], want[i]) {
			t.Errorf("record %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestStreamingStopsAtTheFirstError(t *testing.T) {
	s, _, host := newTestStore(t, "web-1")
	record(t, s, host, nil, scan(file("/etc/a", 1), file("/etc/b", 2)))
	stop := errors.New("stop")
	calls := 0
	err := s.ForEachApproved(context.Background(), host, func(fimscan.Record) error {
		calls++
		return stop
	})
	if !errors.Is(err, stop) || calls != 1 {
		t.Errorf("err %v after %d calls, want stop after 1", err, calls)
	}
}

func TestNoApprovedListBeforeTheFirstRecord(t *testing.T) {
	s, _, host := newTestStore(t, "web-1")
	ctx := context.Background()
	if _, err := s.GetApproved(ctx, host); !errors.Is(err, ErrNoBaseline) {
		t.Errorf("GetApproved: %v, want ErrNoBaseline", err)
	}
	if _, err := s.ApprovedMounts(ctx, host); !errors.Is(err, ErrNoBaseline) {
		t.Errorf("ApprovedMounts: %v, want ErrNoBaseline", err)
	}
	if err := s.ForEachApproved(ctx, host, func(fimscan.Record) error { return nil }); !errors.Is(err, ErrNoBaseline) {
		t.Errorf("ForEachApproved: %v, want ErrNoBaseline", err)
	}
}

func TestInvalidInputIsRefused(t *testing.T) {
	s, _, host := newTestStore(t, "web-1")
	ctx := context.Background()
	ap := executorAnswer(t, nil, scan(file("/etc/a", 1)))
	if _, err := s.RecordApproved(ctx, host, ExecutorApproval{Digest: ap.Digest}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("nil list: %v", err)
	}
	if _, err := s.RecordApproved(ctx, 0, ap); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("host 0: %v", err)
	}
	if _, err := s.RecordApproved(ctx, 999, ap); !errors.Is(err, ErrUnknownHost) {
		t.Errorf("unknown host: %v", err)
	}
	if _, err := New(nil, nil); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("nil database: %v", err)
	}
}

// recordsEqual compares every field of two records, bytes included.
func recordsEqual(a, b fimscan.Record) bool {
	return bytes.Equal(a.Path, b.Path) && a.Type == b.Type && a.Size == b.Size &&
		a.Mode == b.Mode && a.UID == b.UID && a.GID == b.GID && a.Inode == b.Inode &&
		a.Mtime == b.Mtime && a.Ctime == b.Ctime && a.Hash == b.Hash && bytes.Equal(a.Link, b.Link) &&
		(a.Link == nil) == (b.Link == nil)
}
