// SPDX-License-Identifier: AGPL-3.0-or-later

package fimstore

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/fimbaseline"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
)

// mount returns a mount entry of a scan.
func mount(p, fstype string) fimscan.Mount {
	return fimscan.Mount{Path: []byte(p), FSType: fstype}
}

// scanWithMounts wraps records and mounts in a complete scan result.
func scanWithMounts(ms []fimscan.Mount, recs ...fimscan.Record) *fimscan.Result {
	r := scan(recs...)
	r.Mounts = ms
	return r
}

// rebuildFromStore rebuilds the approved baseline of host from the stored
// rows only (entries and mounts) and returns its digest, as the executor
// does with the list the server sends it.
func rebuildFromStore(t *testing.T, s *Store, host HostID) fimbaseline.Digest {
	t.Helper()
	ctx := context.Background()
	a, err := s.GetApproved(ctx, host)
	if err != nil {
		t.Fatalf("GetApproved: %v", err)
	}
	var recs []fimscan.Record
	if err := s.ForEachApproved(ctx, host, func(r fimscan.Record) error {
		recs = append(recs, r)
		return nil
	}); err != nil {
		t.Fatalf("ForEachApproved: %v", err)
	}
	mounts, err := s.ApprovedMounts(ctx, host)
	if err != nil {
		t.Fatalf("ApprovedMounts: %v", err)
	}
	b, err := fimbaseline.NewBaseline(&fimscan.Result{
		ProfileID: a.ProfileID, Mode: fimscan.ModeFull, Records: recs, Mounts: mounts,
		SSHConfigState: fimscan.SSHConfigValid,
	})
	if err != nil {
		t.Fatalf("rebuild NewBaseline: %v", err)
	}
	return b.Digest()
}

// The stored rows are exactly the list the executor approved: rebuilt from
// them, the list hashes to the executor's digest, so the executor's later
// comparison of the server list matches.
func TestStoredRowsRebuildTheExecutorsDigest(t *testing.T) {
	s, _, host := newTestStore(t, "efi-1")
	res := scanWithMounts([]fimscan.Mount{mount("/var", "ext4"), mount("/boot/efi", "vfat")},
		file("/etc/passwd", 2), file("/etc/hosts", 1))
	a := record(t, s, host, nil, res)
	if got := rebuildFromStore(t, s, host); got != a.Digest {
		t.Errorf("rebuilt digest %s, stored executor digest %s", got, a.Digest)
	}
}

func TestMountFSTypeIsPartOfTheDigest(t *testing.T) {
	recs := []fimscan.Record{file("/etc/hosts", 1)}
	vfat := digestOf(t, scanWithMounts([]fimscan.Mount{mount("/boot/efi", "vfat")}, recs...))
	ext4 := digestOf(t, scanWithMounts([]fimscan.Mount{mount("/boot/efi", "ext4")}, recs...))
	if vfat == ext4 {
		t.Fatal("digest does not change with the mount file-system type")
	}
}

func TestApprovedMountsAreTheRecordedOnes(t *testing.T) {
	s, _, host := newTestStore(t, "efi-2")
	// Stored and returned in raw path byte order: /boot/efi sorts before /var.
	want := []fimscan.Mount{mount("/boot/efi", "vfat"), mount("/var", "ext4")}
	record(t, s, host, nil, scanWithMounts([]fimscan.Mount{want[1], want[0]}, file("/etc/hosts", 1)))
	got, err := s.ApprovedMounts(context.Background(), host)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("approved mounts %d, want %d", len(got), len(want))
	}
	for i := range want {
		if string(got[i].Path) != string(want[i].Path) || got[i].FSType != want[i].FSType {
			t.Errorf("mount %d: got %q %q, want %q %q", i, got[i].Path, got[i].FSType, want[i].Path, want[i].FSType)
		}
	}
}

func TestRecordedListReplacesTheStoredMounts(t *testing.T) {
	s, db, host := newTestStore(t, "efi-3")
	a := record(t, s, host, nil, scanWithMounts([]fimscan.Mount{mount("/var", "ext4"), mount("/boot/efi", "vfat")}, file("/etc/hosts", 1)))
	record(t, s, host, &a.Digest, scanWithMounts([]fimscan.Mount{mount("/var", "ext4")}, file("/etc/hosts", 1)))
	if n := countRows(t, db, `SELECT COUNT(*) FROM fim_baseline_mounts WHERE host_id = ?`, host); n != 1 {
		t.Errorf("approved mounts = %d, want 1", n)
	}
}

func TestMountLimitRefusesWithReason(t *testing.T) {
	s, db, host := newTestStore(t, "efi-4")
	ms := make([]fimscan.Mount, fimscan.MaxMounts+1)
	for i := range ms {
		ms[i] = mount(fmt.Sprintf("/m%d", i), "ext4")
	}
	ap := ExecutorApproval{Digest: digestOf(t, scan()), Entries: 1, List: scanWithMounts(ms, file("/etc/hosts", 1))}
	_, err := s.RecordApproved(context.Background(), host, ap)
	if !errors.Is(err, fimbaseline.ErrLimit) {
		t.Fatalf("RecordApproved with %d mounts: %v, want ErrLimit", len(ms), err)
	}
	requireNothingStored(t, s, db, host)
}

// A refused replacement leaves the stored list, its rows and the executor's
// digest exactly as they were.
func TestRefusedRecordKeepsTheStoredRows(t *testing.T) {
	s, _, host := newTestStore(t, "keep-1")
	ctx := context.Background()
	a := record(t, s, host, nil, scanWithMounts([]fimscan.Mount{mount("/boot/efi", "vfat")}, file("/etc/hosts", 1)))
	other := scanWithMounts([]fimscan.Mount{mount("/boot/efi", "ext4")}, file("/etc/hosts", 2), file("/etc/motd", 2))
	stale := fimbaseline.Digest{1}
	if _, err := s.RecordApproved(ctx, host, executorAnswer(t, &stale, other)); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("stale previous digest: %v, want ErrDigestMismatch", err)
	}
	cur, err := s.GetApproved(ctx, host)
	if err != nil || cur != a {
		t.Fatalf("stored list changed: %+v, %v", cur, err)
	}
	if got := rebuildFromStore(t, s, host); got != a.Digest {
		t.Errorf("stored rows changed: rebuilt %s, want %s", got, a.Digest)
	}
}
