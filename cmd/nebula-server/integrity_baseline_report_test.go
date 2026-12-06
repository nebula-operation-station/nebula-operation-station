// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/fimstore"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

// Confirming a CLI approval on the baseline page (designfragen #12 B, #15
// C): the admin approves with `nebula integrity approve` on the executor
// host, then presses the page's button; the server sends the list of the
// proposal the page held to CompareBaselineList and stores it only on a
// match (recordReportedApproval).

const confirmCLIPath = "/integrity/host/" + fimHost + "/confirm-cli"

func confirmForm(digest string) string { return url.Values{"digest": {digest}}.Encode() }

// post posts a form as formpost.js does: with the server's Origin, the
// admin's session, redirects not followed.
func (r *baselineUIRig) post(t *testing.T, path, form string) (int, http.Header, string) {
	t.Helper()
	return r.send(t, http.MethodPost, path, "application/x-www-form-urlencoded", swOrigin, form)
}

// hostPage reads the host page as the admin.
func (r *baselineUIRig) hostPage(t *testing.T) string {
	t.Helper()
	code, _, body := r.send(t, http.MethodGet, "/integrity/host/"+fimHost, "", "", "")
	if code != http.StatusOK {
		t.Fatalf("host page: %d", code)
	}
	return body
}

// pendingDigest is the digest of the executor's pending proposal.
func (r *baselineRig) pendingDigest(t *testing.T) string {
	t.Helper()
	list, err := r.client.ListPendingBaselines(testContext(t), &pb.ListPendingBaselinesRequest{HostId: fimHost})
	if err != nil || len(list.GetProposals()) != 1 {
		t.Fatalf("pending: %v (%d proposals)", err, len(list.GetProposals()))
	}
	return list.GetProposals()[0].GetProposalDigest()
}

// cliApprove is `nebula integrity approve [--initial] HOST DIGEST` on the
// executor host (admin role, in-process).
func (r *baselineRig) cliApprove(t *testing.T, digest string, initial bool) {
	t.Helper()
	if _, err := r.svc.ApproveBaselineCLI(context.Background(), &pb.ApproveBaselineCLIRequest{
		HostId: fimHost, ProposalDigest: digest, Initial: initial,
	}); err != nil {
		t.Fatalf("CLI approval: %v", err)
	}
}

// TestBaselineUICLIApprovalConfirmedOnPageOverHTTP: through the real HTTP
// chain and a real executor, the admin requests the initial proposal on
// the page, approves it with the CLI and confirms it on the page; the
// server stores the list on the executor's match and the next comparison
// sends it (match). A later change, requested outside the page, is read
// by digest when the host page shows it, approved with the CLI and
// confirmed the same way.
func TestBaselineUICLIApprovalConfirmedOnPageOverHTTP(t *testing.T) {
	r := newBaselineRig(t)
	rig := newBaselineUIRigOn(t, r.sync, r.lazy)
	ctx := testContext(t)
	recs := scanRecords(20, nil)
	r.retain(t, recs, time.Now().Add(-time.Hour))

	if code, hdr, body := rig.post(t, "/integrity/host/"+fimHost+"/propose", url.Values{"initial": {"1"}}.Encode()); code != http.StatusSeeOther {
		t.Fatalf("propose initial: %d %q %s", code, hdr.Get("Location"), body)
	}
	d1 := r.pendingDigest(t)
	page := rig.hostPage(t)
	if !strings.Contains(page, "nebula integrity approve --initial "+fimHost+" "+d1) {
		t.Fatal("the host page does not point to the CLI approval")
	}
	if strings.Contains(page, `id="baseline-cli-confirm"`) {
		t.Fatal("confirmation offered while the proposal is still pending")
	}
	// Before the CLI approval the confirmation is refused before anything
	// is sent to the executor.
	if code, _, body := rig.post(t, confirmCLIPath, confirmForm(d1)); code != http.StatusConflict || !strings.Contains(body, "still pending") {
		t.Fatalf("confirm before the CLI approval: %d %s", code, body)
	}
	if strings.Contains(r.logs.String(), baselineReportNoneMsg) || len(storedRows(t, r.sdb)) != 0 {
		t.Fatal("a confirmation of a pending proposal reached the executor or stored a list")
	}

	r.cliApprove(t, d1, true)
	page = rig.hostPage(t)
	if !strings.Contains(page, `id="baseline-cli-confirm"`) || !strings.Contains(page, `value="`+d1+`"`) || !strings.Contains(page, "#12 B, #15 C") {
		t.Fatal("after the CLI approval the host page offers no confirmation of it")
	}
	code, hdr, body := rig.post(t, confirmCLIPath, confirmForm(d1))
	if code != http.StatusSeeOther || hdr.Get("Location") != "/integrity/host/"+fimHost {
		t.Fatalf("confirm: %d %q %s, want 303 to the host page", code, hdr.Get("Location"), body)
	}
	page = rig.hostPage(t)
	if !strings.Contains(page, `id="baseline-cli-confirmed"`) || strings.Contains(page, `id="baseline-cli-confirm"`) {
		t.Fatal("the host page does not show the taken-over list, or still offers the confirmation")
	}
	if n := len(storedRows(t, r.sdb)); n != len(recs) {
		t.Fatalf("%d list rows stored, want %d", n, len(recs))
	}
	a, err := r.sync.store.GetApproved(ctx, r.hostID(t))
	if err != nil || a.Digest.String() != d1 || a.Version != 1 {
		t.Fatalf("stored %+v, %v; want version 1 with digest %s", a, err, d1)
	}
	mustCompare(t, r, baselineMatch)

	// A change proposal requested outside this page (another session, or
	// before a server restart): the host page reads its full rendering.
	r.retain(t, scanRecords(20, map[int]int64{3: 7}), time.Now())
	if _, err := r.client.ProposeBaseline(ctx, &pb.ProposeBaselineRequest{HostId: fimHost, Paths: [][]byte{[]byte("/etc/fim/f003")}}); err != nil {
		t.Fatal(err)
	}
	d2 := r.pendingDigest(t)
	page = rig.hostPage(t)
	if !strings.Contains(page, "/etc/fim/f003") || !strings.Contains(page, "nebula integrity approve "+fimHost+" "+d2) {
		t.Fatal("the host page does not show the full pending change")
	}
	r.cliApprove(t, d2, false)
	if !strings.Contains(rig.hostPage(t), `value="`+d2+`"`) {
		t.Fatal("no confirmation offered for the CLI-approved change")
	}
	if code, _, body := rig.post(t, confirmCLIPath, confirmForm(d2)); code != http.StatusSeeOther {
		t.Fatalf("confirm change: %d %s", code, body)
	}
	if got := storedRows(t, r.sdb)["/etc/fim/f003"]; got != 100+3+7 {
		t.Fatalf("stored size %d for the changed entry, want %d", got, 100+3+7)
	}
	if a, err := r.sync.store.GetApproved(ctx, r.hostID(t)); err != nil || a.Version != 2 || a.Digest.String() != d2 {
		t.Fatalf("stored %+v, %v; want version 2 with digest %s", a, err, d2)
	}
	mustCompare(t, r, baselineMatch)
	if f := r.tamper(t); len(f) != 0 {
		t.Fatalf("tamper findings: %v", f)
	}
}

// TestBaselineUICLIConfirmOfAnotherListStoresNothing: the page holds
// proposal A, but the admin approved another proposal B with the CLI.
// Confirming A sends A's list, the executor answers mismatch (and opens its
// tamper finding), and the server stores nothing.
func TestBaselineUICLIConfirmOfAnotherListStoresNothing(t *testing.T) {
	r := newBaselineRig(t)
	rig := newBaselineUIRigOn(t, r.sync, r.lazy)
	ctx := testContext(t)
	r.retain(t, scanRecords(12, nil), time.Now().Add(-2*time.Hour))
	if code, _, body := rig.post(t, "/integrity/host/"+fimHost+"/propose", url.Values{"initial": {"1"}}.Encode()); code != http.StatusSeeOther {
		t.Fatalf("propose initial: %d %s", code, body)
	}
	dA := r.pendingDigest(t)
	r.retain(t, scanRecords(12, map[int]int64{0: 5}), time.Now().Add(-time.Hour))
	if _, err := r.client.ProposeBaseline(ctx, &pb.ProposeBaselineRequest{HostId: fimHost, Initial: true}); err != nil {
		t.Fatal(err)
	}
	dB := r.pendingDigest(t)
	if dA == dB {
		t.Fatal("the two proposals have the same digest")
	}
	r.cliApprove(t, dB, true)

	if !strings.Contains(rig.hostPage(t), `value="`+dA+`"`) {
		t.Fatal("the page does not offer the held proposal for confirmation")
	}
	code, _, body := rig.post(t, confirmCLIPath, confirmForm(dA))
	if code != http.StatusConflict || !strings.Contains(body, "did not confirm") || !strings.Contains(body, "Nothing was taken over") {
		t.Fatalf("confirm another list: %d %s", code, body)
	}
	if n := len(storedRows(t, r.sdb)); n != 0 {
		t.Fatalf("%d list rows stored after a mismatch", n)
	}
	if _, err := r.sync.store.GetApproved(ctx, r.hostID(t)); !errors.Is(err, fimstore.ErrNoBaseline) {
		t.Fatalf("baseline stored after a mismatch: %v", err)
	}
	if f := r.tamper(t); len(f) != 1 {
		t.Fatalf("tamper findings %v, want the executor's finding", f)
	}
}

// cliOnlyInitial is an initial proposal as the executor renders it for the
// server (every entry, CLI-only).
func cliOnlyInitial(t *testing.T) *pb.ProposeBaselineResponse {
	t.Helper()
	p := renderInitial(t, scanRecords(4, nil))
	now := time.Now()
	p.RunId, p.CreatedUnix, p.ExpiryUnix = "00000000-0000-4000-8000-000000000007", now.Unix(), now.Add(time.Hour).Unix()
	p.CriticalClassEntryCount = p.EntryCount
	return &pb.ProposeBaselineResponse{Proposal: p}
}

// TestBaselineUICLIConfirmNotConfirmedStoresNothing: when the executor
// answers none or mismatch, or cannot be asked, the page says so as text
// and the server stores nothing. A digest the page does not hold is
// refused before anything is sent.
func TestBaselineUICLIConfirmNotConfirmedStoresNothing(t *testing.T) {
	cases := []struct {
		name string
		res  pb.BaselineDigestComparison
		err  error
		code int
		text string
	}{
		{"none", pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_NONE, nil, http.StatusConflict, "holds no approved baseline"},
		{"mismatch", pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MISMATCH, nil, http.StatusConflict, "did not confirm"},
		{"unavailable", 0, status.Error(codes.Unavailable, "busy"), http.StatusServiceUnavailable, "not available"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp := cliOnlyInitial(t)
			digest := resp.GetProposal().GetProposalDigest()
			f := &baselineUIFake{resp: resp, cmpRes: c.res, cmpErr: c.err}
			rig := newBaselineUIRig(t, baselineUILazy(t, f))
			if code, _, body := rig.post(t, "/integrity/host/"+fimHost+"/propose", url.Values{"initial": {"1"}}.Encode()); code != http.StatusSeeOther {
				t.Fatalf("propose: %d %s", code, body)
			}
			f.mu.Lock()
			f.pending = nil // approved with the CLI (or expired)
			f.mu.Unlock()
			if !strings.Contains(rig.hostPage(t), `value="`+digest+`"`) {
				t.Fatal("no confirmation offered")
			}
			if code, _, body := rig.post(t, confirmCLIPath, confirmForm(strings.Repeat("b", 64))); code != http.StatusConflict {
				t.Fatalf("confirm of a digest the page does not hold: %d %s", code, body)
			}
			if n := len(f.comparisons()); n != 0 {
				t.Fatalf("a confirmation of an unknown digest sent %d messages", n)
			}
			code, _, body := rig.post(t, confirmCLIPath, confirmForm(digest))
			if code != c.code || !strings.Contains(body, c.text) || !strings.Contains(body, "Nothing was taken over") {
				t.Fatalf("confirm: %d %s, want %d with %q", code, body, c.code, c.text)
			}
			if len(f.comparisons()) == 0 {
				t.Fatal("the list was not sent to the executor")
			}
			if n := len(storedRows(t, rig.sync.db)); n != 0 {
				t.Fatalf("%d list rows stored", n)
			}
			if a, ok := rig.sync.answer(fimHost); ok && a.outcome == baselineMatch {
				t.Fatal("match recorded without the executor's match")
			}
		})
	}
}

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
