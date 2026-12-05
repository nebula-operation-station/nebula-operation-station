// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/fimstore"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

// A CLI approval reported to the server is stored only after the executor
// confirmed exactly the reported list (match); the next comparison then
// sends the stored list and the executor confirms it again. A later
// one-entry CLI approval is reported and stored the same way.
func TestBaselineReportedCLIApprovalStoredOnMatch(t *testing.T) {
	r := newBaselineRig(t)
	ctx := testContext(t)
	recs := scanRecords(60, nil)
	r.retain(t, recs, time.Now().Add(-time.Hour))
	p := r.approve(t, &pb.ProposeBaselineRequest{HostId: fimHost, Initial: true})

	a, err := r.sync.recordReportedApproval(ctx, fimHost, p)
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	if a.Entries != len(recs) || a.Version != 1 || a.Digest.String() != p.GetProposalDigest() {
		t.Fatalf("stored %+v, want %d entries at version 1 with the approved digest", a, len(recs))
	}
	if n := len(storedRows(t, r.sdb)); n != len(recs) {
		t.Fatalf("%d list rows stored, want %d", n, len(recs))
	}
	if got, ok := r.sync.answer(fimHost); !ok || got.outcome != baselineMatch {
		t.Fatalf("answer %+v, %v; want match", got, ok)
	}
	mustCompare(t, r, baselineMatch)

	r.retain(t, scanRecords(60, map[int]int64{9: 3}), time.Now())
	p2 := r.approve(t, &pb.ProposeBaselineRequest{HostId: fimHost, Paths: [][]byte{[]byte("/etc/fim/f009")}})
	a2, err := r.sync.recordReportedApproval(ctx, fimHost, p2)
	if err != nil {
		t.Fatalf("report change: %v", err)
	}
	if a2.Version != 2 || storedRows(t, r.sdb)["/etc/fim/f009"] != 100+9+3 {
		t.Fatalf("stored %+v, want version 2 with the approved entry", a2)
	}
	mustCompare(t, r, baselineMatch)
	if f := r.tamper(t); len(f) != 0 {
		t.Fatalf("tamper findings: %v", f)
	}
}

// A reported list that is not the approved one is a mismatch at the
// executor: the server stores nothing and returns an error. (The executor
// opens a tamper finding: the reported list is not the approved one.)
func TestBaselineReportedListThatDiffersIsNotStored(t *testing.T) {
	r := newBaselineRig(t)
	ctx := testContext(t)
	r.retain(t, scanRecords(20, nil), time.Now().Add(-time.Hour))
	p := r.approve(t, &pb.ProposeBaselineRequest{HostId: fimHost, Initial: true})
	p.Entries[4].NewRecord.Size = 4242

	if _, err := r.sync.recordReportedApproval(ctx, fimHost, p); !errors.Is(err, errBaselineReportNotConfirmed) {
		t.Fatalf("report: %v, want errBaselineReportNotConfirmed", err)
	}
	if _, err := r.sync.store.GetApproved(ctx, r.hostID(t)); !errors.Is(err, fimstore.ErrNoBaseline) {
		t.Fatalf("baseline stored after a mismatch: %v", err)
	}
	if n := len(storedRows(t, r.sdb)); n != 0 {
		t.Fatalf("%d list rows stored after a mismatch", n)
	}
	if !strings.Contains(r.logs.String(), baselineReportMismatchMsg) {
		t.Fatalf("mismatch not logged:\n%s", r.logs)
	}
	if f := r.tamper(t); len(f) != 1 || f[0].GetHostId() != fimHost {
		t.Fatalf("tamper findings %v, want the executor's finding for %s", f, fimHost)
	}
}

// A report about a proposal the executor never approved is answered NONE:
// nothing is stored and no tamper finding is opened.
func TestBaselineReportWithoutExecutorApprovalIsNotStored(t *testing.T) {
	r := newBaselineRig(t)
	ctx := testContext(t)
	if _, err := r.sync.recordReportedApproval(ctx, fimHost, renderInitial(t, scanRecords(6, nil))); !errors.Is(err, errBaselineReportNotConfirmed) {
		t.Fatalf("report: %v, want errBaselineReportNotConfirmed", err)
	}
	if _, err := r.sync.store.GetApproved(ctx, r.hostID(t)); !errors.Is(err, fimstore.ErrNoBaseline) {
		t.Fatalf("baseline stored: %v", err)
	}
	if f := r.tamper(t); len(f) != 0 {
		t.Fatalf("tamper findings: %v", f)
	}
}

// With the executor not reachable nothing is stored and the error says the
// executor could not confirm the list; it is no mismatch.
func TestBaselineReportExecutorUnavailableIsNotStored(t *testing.T) {
	r := newBaselineRig(t)
	ctx := testContext(t)
	b, err := newBaselineSync(r.sdb, new(lazyExecutor), slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.recordReportedApproval(ctx, fimHost, renderInitial(t, scanRecords(6, nil))); !errors.Is(err, errBaselineReportUnavailable) {
		t.Fatalf("report: %v, want errBaselineReportUnavailable", err)
	}
	if n := len(storedRows(t, r.sdb)); n != 0 {
		t.Fatalf("%d list rows stored", n)
	}
}

// A malformed report or one for another host is refused before anything
// is sent to the executor.
func TestBaselineReportMalformedSendsNothing(t *testing.T) {
	sdb := openBaselineServerDB(t)
	send := &baselineRecorder{res: pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH}
	b, err := newBaselineSync(sdb, send, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := testContext(t)
	cases := map[string]func(p *pb.BaselineProposal){
		"other host":  func(p *pb.BaselineProposal) { p.HostId = "otherhost" },
		"no digest":   func(p *pb.BaselineProposal) { p.ProposalDigest = "" },
		"count":       func(p *pb.BaselineProposal) { p.EntryCount++ },
		"no record":   func(p *pb.BaselineProposal) { p.Entries[0].NewRecord = nil },
		"not added":   func(p *pb.BaselineProposal) { p.Entries[1].Change = pb.BaselineChange_BASELINE_CHANGE_REMOVED },
		"not initial": func(p *pb.BaselineProposal) { p.Initial = false },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			p := renderInitial(t, scanRecords(4, nil))
			mut(p)
			if _, err := b.recordReportedApproval(ctx, fimHost, p); !errors.Is(err, errBaselineNotAsApproved) {
				t.Fatalf("report: %v, want errBaselineNotAsApproved", err)
			}
		})
	}
	if got := send.seen(); len(got) != 0 {
		t.Fatalf("sent to the executor: %v", got)
	}
	if n := len(storedRows(t, sdb)); n != 0 {
		t.Fatalf("%d list rows stored", n)
	}
}
