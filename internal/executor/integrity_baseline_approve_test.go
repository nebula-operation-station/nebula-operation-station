// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimbaseline"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	"github.com/nebula-operation-station/nebula-operation-station/internal/peercred"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

var adminRole = []peercred.Role{peercred.RoleAdmin}

const testRunID = "0b5c2c1e-6a43-4d0b-9a1e-3f8a54f1c001"

func keyedSum(s string) [32]byte { return sha256.Sum256([]byte(s)) }

// retainedRun is the executor's retained run for web-1 against the
// approved list of approvedList: /etc/passwd changed, /etc/shadow absent,
// /etc/hosts new, /etc/motd with changed metadata seen only by an
// incremental run (no current content hash).
func retainedRun() []fimscan.Record {
	return []fimscan.Record{
		{Path: []byte("/etc"), Type: fimscan.TypeDir, Mode: 0o755, Inode: 2},
		{Path: []byte("/etc/hosts"), Type: fimscan.TypeFile, Size: 220, Mode: 0o644, Inode: 7, Mtime: 1700000200, Ctime: 1700000200,
			Hash: fimscan.Hash{Kind: fimscan.HashKeyed, Sum: keyedSum("hosts")}},
		{Path: []byte("/etc/localtime"), Type: fimscan.TypeSymlink, Mode: 0o777, Inode: 5, Link: []byte("/usr/share/zoneinfo/UTC")},
		{Path: []byte("/etc/motd"), Type: fimscan.TypeFile, Size: 10, Mode: 0o644, Inode: 8, Mtime: 1700000300, Ctime: 1700000300},
		{Path: []byte("/etc/passwd"), Type: fimscan.TypeFile, Size: 1300, Mode: 0o644, Inode: 3, Mtime: 1700000100, Ctime: 1700000100,
			Hash: fimscan.Hash{Kind: fimscan.HashKeyed, Sum: keyedSum("passwd2")}},
	}
}

func retain(t *testing.T, db *executordb.DB, host, mode string, recs []fimscan.Record) {
	t.Helper()
	w, err := db.BeginFIMRetain(executordb.FIMRetainedSet{HostID: host, ExecutionID: testRunID, ProfileID: testProfile,
		Mode: mode, RunCreatedAt: time.Unix(1700000400, 0)}, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := make([]executordb.FIMRecord, len(recs))
	for i := range recs {
		store[i] = fimRecordToStore(&recs[i])
	}
	if err := w.Add(store); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Commit(); err != nil {
		t.Fatal(err)
	}
}

// newApproveEnv is newBaselineEnv plus the retained run, on a clock the
// test controls.
func newApproveEnv(t *testing.T) (*baselineEnv, *time.Time) {
	t.Helper()
	e := newBaselineEnv(t)
	retain(t, e.db, "web-1", executordb.FIMModeIncremental, retainedRun())
	now := time.Unix(1800000000, 0).UTC()
	e.svc.Now = func() time.Time { return now }
	return e, &now
}

func (e *baselineEnv) client(t *testing.T, roles []peercred.Role) (pb.ExecutorServiceClient, context.Context) {
	t.Helper()
	conn := integrityRPCConn(t, e.svc, roles...)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return pb.NewExecutorServiceClient(conn), ctx
}

// verifyApproved streams the server's approved list and expects a match.
func (e *baselineEnv) verifyApproved(t *testing.T) {
	t.Helper()
	h, b := approvedList()
	res, err := e.stream(t, serverRole, append([]*pb.CompareBaselineListRequest{h}, b...)...)
	if err != nil || res.GetResult() != pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH {
		t.Fatalf("approved list: %v, %v; want MATCH", res.GetResult(), err)
	}
}

func (e *baselineEnv) propose(t *testing.T, roles []peercred.Role, req *pb.ProposeBaselineRequest) (*pb.ProposeBaselineResponse, error) {
	t.Helper()
	c, ctx := e.client(t, roles)
	return c.ProposeBaseline(ctx, req)
}

func (e *baselineEnv) approveCLI(t *testing.T, roles []peercred.Role, digest string, initial bool) (*pb.ApproveBaselineCLIResponse, error) {
	t.Helper()
	c, ctx := e.client(t, roles)
	return c.ApproveBaselineCLI(ctx, &pb.ApproveBaselineCLIRequest{HostId: "web-1", ProposalDigest: digest, Initial: initial})
}

func requireCode(t *testing.T, what string, err error, want codes.Code) {
	t.Helper()
	if status.Code(err) != want {
		t.Fatalf("%s: err = %v, want %s", what, err, want)
	}
}

// listEntries flattens the entries of a streamed list.
func listEntries(body []*pb.CompareBaselineListRequest) ([]*pb.BaselineListEntry, []*pb.BaselineListMount) {
	var es []*pb.BaselineListEntry
	var ms []*pb.BaselineListMount
	for _, c := range body {
		for _, x := range c.GetEntries() {
			es = append(es, proto.Clone(x).(*pb.BaselineListEntry))
		}
		ms = append(ms, c.GetMounts()...)
	}
	return es, ms
}

// applyProposal is what the server does after an approval: it applies the
// rendered difference to its approved list.
func applyProposal(es []*pb.BaselineListEntry, p *pb.BaselineProposal) []*pb.BaselineListEntry {
	for _, d := range p.GetEntries() {
		es = slices.DeleteFunc(es, func(x *pb.BaselineListEntry) bool { return bytes.Equal(x.GetPath(), d.GetPath()) })
		if d.GetChange() != pb.BaselineChange_BASELINE_CHANGE_REMOVED {
			es = append(es, d.GetNewRecord())
		}
	}
	return es
}

func listChunks(host string, es []*pb.BaselineListEntry, ms []*pb.BaselineListMount) []*pb.CompareBaselineListRequest {
	out := []*pb.CompareBaselineListRequest{{Header: &pb.CompareBaselineListHeader{
		HostId: host, ProfileId: testProfile, EntryCount: uint32(len(es)), MountCount: uint32(len(ms)),
	}}}
	if len(es) > 0 || len(ms) > 0 {
		out = append(out, &pb.CompareBaselineListRequest{Entries: es, Mounts: ms})
	}
	return out
}

// expectedDigest computes, independently of the code under test, the
// digest of the approved list with path replaced by rec (nil: removed).
func expectedDigest(t *testing.T, path string, rec *fimscan.Record) string {
	t.Helper()
	h, body := approvedList()
	es, ms := listEntries(body)
	es = slices.DeleteFunc(es, func(x *pb.BaselineListEntry) bool { return string(x.GetPath()) == path })
	chunks := []*pb.CompareBaselineListRequest{{Entries: es, Mounts: ms}}
	d := digestOfChunks(t, h, chunks)
	if rec == nil {
		return d
	}
	res := &fimscan.Result{ProfileID: testProfile, Mode: fimscan.ModeFull}
	for _, c := range chunks {
		for _, x := range c.GetEntries() {
			r, err := baselineRecord(x)
			if err != nil {
				t.Fatal(err)
			}
			res.Records = append(res.Records, r)
		}
		for _, m := range c.GetMounts() {
			res.Mounts = append(res.Mounts, fimscan.Mount{Path: m.GetPath(), FSType: m.GetFsType()})
		}
	}
	res.Records = append(res.Records, *rec)
	b, err := fimbaseline.NewBaseline(res)
	if err != nil {
		t.Fatal(err)
	}
	return b.Digest().String()
}

func recordAt(path string) *fimscan.Record {
	for _, r := range retainedRun() {
		if string(r.Path) == path {
			return &r
		}
	}
	return nil
}

func TestBaselineApprovalBindsExecutorComputedDigest(t *testing.T) {
	e, _ := newApproveEnv(t)
	e.verifyApproved(t)
	resp, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/passwd")}})
	if err != nil {
		t.Fatal(err)
	}
	p := resp.GetProposal()
	want := expectedDigest(t, "/etc/passwd", recordAt("/etc/passwd"))
	if p.GetProposalDigest() != want {
		t.Fatalf("proposal digest = %s, want the executor digest %s", p.GetProposalDigest(), want)
	}
	if p.GetInitial() || p.GetRunId() != testRunID || p.GetHostId() != "web-1" || p.GetEntryCount() != 4 {
		t.Fatalf("proposal = %+v", p)
	}
	// No usable derived set: every changed entry is critical-class and only
	// the CLI approves; no browser challenge is issued.
	if !p.GetCliOnly() || p.GetCriticalClassEntryCount() != 1 || len(resp.GetChallenge()) != 0 || len(resp.GetRequestOptionsJson()) != 0 {
		t.Fatalf("proposal must be CLI-only without challenge: %+v", resp)
	}
	if len(p.GetEntries()) != 1 {
		t.Fatalf("entries = %d, want 1", len(p.GetEntries()))
	}
	d := p.GetEntries()[0]
	if d.GetChange() != pb.BaselineChange_BASELINE_CHANGE_CHANGED || !d.GetCriticalClass() ||
		d.GetOldRecord().GetSize() != 1200 || d.GetNewRecord().GetSize() != 1300 {
		t.Fatalf("entry = %+v", d)
	}
	if p.GetExpiryUnix()-p.GetCreatedUnix() != int64(baselineProposalTTL/time.Second) {
		t.Fatalf("expiry = %d, created = %d", p.GetExpiryUnix(), p.GetCreatedUnix())
	}

	// pending lists the stored proposal without entries and renders it in
	// full when selected.
	c, ctx := e.client(t, adminRole)
	list, err := c.ListPendingBaselines(ctx, &pb.ListPendingBaselinesRequest{HostId: "web-1"})
	if err != nil || len(list.GetProposals()) != 1 || len(list.GetProposals()[0].GetEntries()) != 0 ||
		list.GetProposals()[0].GetProposalDigest() != want {
		t.Fatalf("pending = %+v, %v", list, err)
	}
	full, err := c.ListPendingBaselines(ctx, &pb.ListPendingBaselinesRequest{HostId: "web-1", ProposalDigest: want})
	if err != nil || len(full.GetProposals()) != 1 || !proto.Equal(full.GetProposals()[0], p) {
		t.Fatalf("pending render = %+v, %v; want %+v", full, err, p)
	}

	got, err := e.approveCLI(t, adminRole, want, false)
	if err != nil || got.GetDigest() != want {
		t.Fatalf("approve: %+v, %v", got, err)
	}
	stored, err := e.db.ApprovedBaselineDigest("web-1")
	if err != nil || stored.Digest != want || stored.PreviousDigest != e.approved || stored.Kind != executordb.BaselineApprovalCLI {
		t.Fatalf("stored = %+v, %v", stored, err)
	}
	// Approved proposals are gone.
	if _, err := e.approveCLI(t, adminRole, want, false); status.Code(err) != codes.NotFound {
		t.Fatalf("second approve: err = %v, want NotFound", err)
	}
	if !slices.Contains(e.log.kinds(), "integrity_baseline_approved") {
		t.Fatal("approval not audited")
	}

	// The server applies the rendered difference; the executor finds the
	// new list equal to the digest it now holds.
	_, body := approvedList()
	es, ms := listEntries(body)
	res, err := e.stream(t, serverRole, listChunks("web-1", applyProposal(es, p), ms)...)
	if err != nil || res.GetResult() != pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH {
		t.Fatalf("new list: %v, %v; want MATCH", res.GetResult(), err)
	}
	// The old list is now tamper.
	h, b := approvedList()
	res, err = e.stream(t, serverRole, append([]*pb.CompareBaselineListRequest{h}, b...)...)
	if err != nil || res.GetResult() != pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MISMATCH {
		t.Fatalf("old list after approval: %v, %v; want MISMATCH", res.GetResult(), err)
	}
}

func TestBaselineProposalRemovesAbsentPath(t *testing.T) {
	e, _ := newApproveEnv(t)
	e.verifyApproved(t)
	resp, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/shadow")}})
	if err != nil {
		t.Fatal(err)
	}
	want := expectedDigest(t, "/etc/shadow", nil)
	p := resp.GetProposal()
	if p.GetProposalDigest() != want || len(p.GetEntries()) != 1 ||
		p.GetEntries()[0].GetChange() != pb.BaselineChange_BASELINE_CHANGE_REMOVED || p.GetEntries()[0].GetNewRecord() != nil {
		t.Fatalf("proposal = %+v", p)
	}
	if _, err := e.approveCLI(t, adminRole, want, false); err != nil {
		t.Fatal(err)
	}
	_, body := approvedList()
	es, ms := listEntries(body)
	res, err := e.stream(t, serverRole, listChunks("web-1", applyProposal(es, p), ms)...)
	if err != nil || res.GetResult() != pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH {
		t.Fatalf("new list: %v, %v; want MATCH", res.GetResult(), err)
	}
}

func TestBaselineApprovalRejectsStalePreviousDigest(t *testing.T) {
	e, _ := newApproveEnv(t)
	e.verifyApproved(t)
	resp, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/hosts")}})
	if err != nil {
		t.Fatal(err)
	}
	digest := resp.GetProposal().GetProposalDigest()
	if digest != expectedDigest(t, "/etc/hosts", recordAt("/etc/hosts")) {
		t.Fatal("unexpected proposal digest")
	}
	// The baseline changes meanwhile (another approval).
	other := dgx('7')
	if _, err := e.db.StoreApprovedBaselineDigest(executordb.BaselineDigest{HostID: "web-1", Digest: other,
		PreviousDigest: e.approved, Kind: executordb.BaselineApprovalCLI}); err != nil {
		t.Fatal(err)
	}
	_, err = e.approveCLI(t, adminRole, digest, false)
	requireCode(t, "approve on stale previous digest", err, codes.FailedPrecondition)
	if cur, err := e.db.ApprovedBaselineDigest("web-1"); err != nil || cur.Digest != other {
		t.Fatalf("approved = %+v, %v; want %s unchanged", cur, err, other)
	}
	// The proposal could never be approved and is gone.
	_, err = e.approveCLI(t, adminRole, digest, false)
	requireCode(t, "approve again", err, codes.NotFound)
}

func dgx(c byte) string { return string(bytes.Repeat([]byte{c}, 64)) }

func TestBaselineApprovalIgnoresServerValuesAndDigest(t *testing.T) {
	e, _ := newApproveEnv(t)
	e.verifyApproved(t)
	// A server-computed digest of a list with its own values for
	// /etc/passwd selects nothing.
	h, body := approvedList()
	es, ms := listEntries(body)
	for _, x := range es {
		if string(x.GetPath()) == "/etc/passwd" {
			x.Size = 1
			x.HashSum = bytes.Repeat([]byte{0xee}, 32)
		}
	}
	serverDigest := digestOfChunks(t, h, []*pb.CompareBaselineListRequest{{Entries: es, Mounts: ms}})
	_, err := e.approveCLI(t, adminRole, serverDigest, false)
	requireCode(t, "approve server digest without proposal", err, codes.NotFound)

	resp, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/passwd")}})
	if err != nil {
		t.Fatal(err)
	}
	got := resp.GetProposal()
	if got.GetProposalDigest() == serverDigest {
		t.Fatal("proposal took the server's values")
	}
	nr := got.GetEntries()[0].GetNewRecord()
	want := keyedSum("passwd2")
	if nr.GetSize() != 1300 || !bytes.Equal(nr.GetHashSum(), want[:]) {
		t.Fatalf("new record = %+v; want the retained run's values", nr)
	}
	// A server digest still selects nothing while a proposal is stored.
	_, err = e.approveCLI(t, adminRole, serverDigest, false)
	requireCode(t, "approve server digest", err, codes.NotFound)
	// Malformed digests are refused before any lookup.
	_, err = e.approveCLI(t, adminRole, "ABC", false)
	requireCode(t, "approve malformed digest", err, codes.InvalidArgument)
	e.requireApproved(t)
}

func TestTamperedBaselineListBlocksProposal(t *testing.T) {
	e, _ := newApproveEnv(t)
	// Without a verified approved list there is no proposal.
	_, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/passwd")}})
	requireCode(t, "propose without verified list", err, codes.FailedPrecondition)

	e.verifyApproved(t)
	h, body := approvedList()
	body = cloneChunks(body)
	body[0].Entries[1].Size = 9999
	res, err := e.stream(t, serverRole, append([]*pb.CompareBaselineListRequest{h}, body...)...)
	if err != nil || res.GetResult() != pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MISMATCH {
		t.Fatalf("tampered list: %v, %v; want MISMATCH", res.GetResult(), err)
	}
	if len(e.tamperFindings(t)) != 1 {
		t.Fatal("no tamper finding")
	}
	// The tamper drops the verified list: no proposal, no approval.
	_, err = e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/passwd")}})
	requireCode(t, "propose after tamper", err, codes.FailedPrecondition)
	_, err = e.approveCLI(t, adminRole, expectedDigest(t, "/etc/passwd", recordAt("/etc/passwd")), false)
	requireCode(t, "approve after tamper", err, codes.NotFound)
	e.requireApproved(t)
}

func TestTamperDropsPendingProposal(t *testing.T) {
	e, _ := newApproveEnv(t)
	e.verifyApproved(t)
	resp, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/passwd")}})
	if err != nil {
		t.Fatal(err)
	}
	h, body := approvedList()
	body = cloneChunks(body)
	body[1].Mounts[0].FsType = "ext4"
	if res, _ := e.stream(t, serverRole, append([]*pb.CompareBaselineListRequest{h}, body...)...); res.GetResult() != pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MISMATCH {
		t.Fatalf("tampered list: %v; want MISMATCH", res.GetResult())
	}
	_, err = e.approveCLI(t, adminRole, resp.GetProposal().GetProposalDigest(), false)
	requireCode(t, "approve after tamper", err, codes.NotFound)
	e.requireApproved(t)
}

func TestBaselineProposalRefusesPathWithoutHash(t *testing.T) {
	e, _ := newApproveEnv(t)
	e.verifyApproved(t)
	_, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/motd")}})
	requireCode(t, "propose unhashed path", err, codes.FailedPrecondition)
	c, ctx := e.client(t, adminRole)
	list, err := c.ListPendingBaselines(ctx, &pb.ListPendingBaselinesRequest{HostId: "web-1"})
	if err != nil || len(list.GetProposals()) != 0 {
		t.Fatalf("pending = %+v, %v; want none", list, err)
	}
}

func TestBaselineProposalRejectsMalformedRequests(t *testing.T) {
	e, _ := newApproveEnv(t)
	e.verifyApproved(t)
	long := append([]byte("/"), bytes.Repeat([]byte("a"), fimbaseline.MaxPathBytes)...)
	tooMany := make([][]byte, maxProposalPaths+1)
	for i := range tooMany {
		tooMany[i] = []byte("/etc/passwd")
	}
	for name, tc := range map[string]struct {
		req  *pb.ProposeBaselineRequest
		code codes.Code
	}{
		"bad host":            {&pb.ProposeBaselineRequest{HostId: "Web 1", Paths: [][]byte{[]byte("/etc/passwd")}}, codes.InvalidArgument},
		"no paths":            {&pb.ProposeBaselineRequest{HostId: "web-1"}, codes.InvalidArgument},
		"relative path":       {&pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("etc/passwd")}}, codes.InvalidArgument},
		"dot dot":             {&pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/../passwd")}}, codes.InvalidArgument},
		"nul":                 {&pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/pa\x00sswd")}}, codes.InvalidArgument},
		"too long":            {&pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{long}}, codes.InvalidArgument},
		"duplicate":           {&pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/passwd"), []byte("/etc/passwd")}}, codes.InvalidArgument},
		"too many":            {&pb.ProposeBaselineRequest{HostId: "web-1", Paths: tooMany}, codes.InvalidArgument},
		"initial with paths":  {&pb.ProposeBaselineRequest{HostId: "web-1", Initial: true, Paths: [][]byte{[]byte("/etc/passwd")}}, codes.InvalidArgument},
		"initial with digest": {&pb.ProposeBaselineRequest{HostId: "web-1", Initial: true}, codes.FailedPrecondition},
		"unknown path":        {&pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/nothing")}}, codes.FailedPrecondition},
		"no change":           {&pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/localtime")}}, codes.FailedPrecondition},
		// Every entry is critical-class: one entry per proposal (ADR 0015 D7).
		"two changes": {&pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/passwd"), []byte("/etc/hosts")}}, codes.FailedPrecondition},
	} {
		_, err := e.propose(t, serverRole, tc.req)
		if status.Code(err) != tc.code {
			t.Errorf("%s: err = %v, want %s", name, err, tc.code)
		}
	}
	// A named path without change next to one change is fine.
	if _, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1",
		Paths: [][]byte{[]byte("/etc/localtime"), []byte("/etc/passwd")}}); err != nil {
		t.Fatal(err)
	}
}

func TestServerRoleCannotApproveBaselineCLI(t *testing.T) {
	e, _ := newApproveEnv(t)
	e.verifyApproved(t)
	resp, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/passwd")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []peercred.Role{peercred.RoleServer, peercred.RolePVECollector, peercred.RoleNetDevCollector} {
		_, err := e.approveCLI(t, []peercred.Role{r}, resp.GetProposal().GetProposalDigest(), false)
		requireCode(t, string(r)+" approve", err, codes.PermissionDenied)
	}
	e.requireApproved(t)
}

func TestBrowserCommitRefusesCriticalClassProposal(t *testing.T) {
	e, _ := newApproveEnv(t)
	e.verifyApproved(t)
	if _, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/passwd")}}); err != nil {
		t.Fatal(err)
	}
	c, ctx := e.client(t, serverRole)
	assertion := []byte(`{"id":"x","response":{}}`)
	_, err := c.CommitBaselineProposal(ctx, &pb.CommitBaselineProposalRequest{HostId: "web-1", AssertionJson: assertion})
	requireCode(t, "browser commit of a critical-class proposal", err, codes.FailedPrecondition)
	for name, req := range map[string]*pb.CommitBaselineProposalRequest{
		"bad host":      {HostId: "web 1", AssertionJson: assertion},
		"no assertion":  {HostId: "web-1"},
		"big assertion": {HostId: "web-1", AssertionJson: bytes.Repeat([]byte("a"), maxBaselineAssertionBytes+1)},
		"non-utf8":      {HostId: "web-1", AssertionJson: []byte{0xff, 0xfe}},
	} {
		_, err := c.CommitBaselineProposal(ctx, req)
		requireCode(t, name, err, codes.InvalidArgument)
	}
	_, err = c.CommitBaselineProposal(ctx, &pb.CommitBaselineProposalRequest{HostId: "web-2", AssertionJson: assertion})
	requireCode(t, "commit without proposal", err, codes.NotFound)
	e.requireApproved(t)
}

func TestOneBaselineProposalPerHost(t *testing.T) {
	e, _ := newApproveEnv(t)
	e.verifyApproved(t)
	first, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/passwd")}})
	if err != nil {
		t.Fatal(err)
	}
	second, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/hosts")}})
	if err != nil {
		t.Fatal(err)
	}
	c, ctx := e.client(t, adminRole)
	list, err := c.ListPendingBaselines(ctx, &pb.ListPendingBaselinesRequest{HostId: "web-1"})
	if err != nil || len(list.GetProposals()) != 1 || list.GetProposals()[0].GetProposalDigest() != second.GetProposal().GetProposalDigest() {
		t.Fatalf("pending = %+v, %v; want only the second proposal", list, err)
	}
	_, err = e.approveCLI(t, adminRole, first.GetProposal().GetProposalDigest(), false)
	requireCode(t, "approve replaced proposal", err, codes.NotFound)
	_, err = c.ListPendingBaselines(ctx, &pb.ListPendingBaselinesRequest{HostId: "web-1", ProposalDigest: first.GetProposal().GetProposalDigest()})
	requireCode(t, "render replaced proposal", err, codes.NotFound)
	if _, err := e.approveCLI(t, adminRole, second.GetProposal().GetProposalDigest(), false); err != nil {
		t.Fatal(err)
	}
}

func TestBaselineProposalExpires(t *testing.T) {
	e, now := newApproveEnv(t)
	e.verifyApproved(t)
	resp, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/passwd")}})
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(baselineProposalTTL + time.Second)
	_, err = e.approveCLI(t, adminRole, resp.GetProposal().GetProposalDigest(), false)
	requireCode(t, "approve expired proposal", err, codes.NotFound)
	e.requireApproved(t)
}

func TestBaselineProposalsAreRateLimited(t *testing.T) {
	e, now := newApproveEnv(t)
	e.verifyApproved(t)
	req := &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/passwd")}}
	for i := 0; i < maxProposalsPerHostHour; i++ {
		if _, err := e.propose(t, serverRole, req); err != nil {
			t.Fatalf("proposal %d: %v", i, err)
		}
	}
	_, err := e.propose(t, serverRole, req)
	requireCode(t, "proposal above the hourly limit", err, codes.ResourceExhausted)
	*now = now.Add(time.Hour + time.Second)
	if _, err := e.propose(t, serverRole, req); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

// buildSlots returns the hosts with an entry in the hourly build limiter.
func buildSlots(s *Service) int {
	st := s.baselineApprovalState()
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.built)
}

func TestUnknownHostProposalsUseNoBuildSlot(t *testing.T) {
	e, _ := newApproveEnv(t)
	// Hosts without a retained run, initial and non-initial: refused before
	// the limiter, so they neither grow it nor use a slot.
	for i := 0; i < 10000; i++ {
		req := &pb.ProposeBaselineRequest{HostId: fmt.Sprintf("ghost-%05d", i), Initial: i%2 == 0}
		if !req.Initial {
			req.Paths = [][]byte{[]byte("/etc/passwd")}
		}
		_, err := e.svc.proposeBaseline(req, "server")
		requireCode(t, "unknown host", err, codes.FailedPrecondition)
	}
	// The real host before its list is verified, and an initial request for
	// it although it has an approved digest: refused before the limiter too.
	req := &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/passwd")}}
	for i := 0; i < 2*maxProposalsPerHostHour; i++ {
		_, err := e.svc.proposeBaseline(req, "server")
		requireCode(t, "unverified list", err, codes.FailedPrecondition)
		_, err = e.svc.proposeBaseline(&pb.ProposeBaselineRequest{HostId: "web-1", Initial: true}, "server")
		requireCode(t, "initial with approved digest", err, codes.FailedPrecondition)
	}
	if n := buildSlots(e.svc); n != 0 {
		t.Fatalf("limiter holds %d hosts after refused pre-checks; want 0", n)
	}
	e.verifyApproved(t)
	for i := 0; i < maxProposalsPerHostHour; i++ {
		if _, err := e.svc.proposeBaseline(req, "server"); err != nil {
			t.Fatalf("real host proposal %d: %v", i, err)
		}
	}
	if n := buildSlots(e.svc); n != 1 {
		t.Fatalf("limiter holds %d hosts; want 1", n)
	}
}

func TestExpiredBuildSlotsArePruned(t *testing.T) {
	st := &baselineApprovalState{built: make(map[string][]time.Time)}
	t0 := time.Unix(1800000000, 0)
	for _, h := range []string{"a", "b", "c"} {
		if !st.admitBuild(h, t0) {
			t.Fatalf("first build of %s refused", h)
		}
	}
	if !st.admitBuild("a", t0.Add(30*time.Minute)) {
		t.Fatal("second build of a refused")
	}
	// One hour after t0 only a's second build is inside the window; b and c
	// are removed although they are not the host being admitted.
	if !st.admitBuild("d", t0.Add(time.Hour)) {
		t.Fatal("build of d refused")
	}
	if len(st.built) != 2 || len(st.built["a"]) != 1 || len(st.built["d"]) != 1 {
		t.Fatalf("built = %v; want a and d with one build each", st.built)
	}
	if !st.admitBuild("d", t0.Add(3*time.Hour)) || len(st.built) != 1 {
		t.Fatalf("built = %v; want only d", st.built)
	}
}

// newInitialEnv is a host without an approved digest whose retained run is
// a complete full run.
func newInitialEnv(t *testing.T, recs []fimscan.Record) *baselineEnv {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db := openTestDB(t, dir)
	retain(t, db, "web-1", executordb.FIMModeFull, recs)
	rh := &recordingHandler{}
	return &baselineEnv{dir: dir, db: db, svc: &Service{db: db, log: slog.New(rh)}, log: rh}
}

func hashedRun() []fimscan.Record {
	return slices.DeleteFunc(retainedRun(), func(r fimscan.Record) bool { return string(r.Path) == "/etc/motd" })
}

func TestInitialBaselineOnlyThroughCLIInitial(t *testing.T) {
	e := newInitialEnv(t, hashedRun())
	// Without an approved digest a non-initial proposal is refused.
	_, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/passwd")}})
	requireCode(t, "non-initial without baseline", err, codes.FailedPrecondition)

	resp, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Initial: true})
	if err != nil {
		t.Fatal(err)
	}
	p := resp.GetProposal()
	res := &fimscan.Result{ProfileID: testProfile, Mode: fimscan.ModeFull, Records: hashedRun()}
	b, err := fimbaseline.NewBaseline(res)
	if err != nil {
		t.Fatal(err)
	}
	want := b.Digest().String()
	if p.GetProposalDigest() != want || !p.GetInitial() || !p.GetCliOnly() || p.GetEntryCount() != 4 ||
		p.GetCriticalClassEntryCount() != 4 || len(p.GetEntries()) != 4 || len(resp.GetChallenge()) != 0 {
		t.Fatalf("initial proposal = %+v", resp)
	}
	for _, d := range p.GetEntries() {
		if d.GetChange() != pb.BaselineChange_BASELINE_CHANGE_ADDED || !d.GetCriticalClass() || d.GetOldRecord() != nil {
			t.Fatalf("initial entry = %+v", d)
		}
	}
	// The browser never approves an initial proposal.
	c, ctx := e.client(t, serverRole)
	_, err = c.CommitBaselineProposal(ctx, &pb.CommitBaselineProposalRequest{HostId: "web-1", AssertionJson: []byte(`{}`)})
	requireCode(t, "browser initial", err, codes.FailedPrecondition)
	// The CLI without --initial refuses it.
	_, err = e.approveCLI(t, adminRole, want, false)
	requireCode(t, "approve initial without --initial", err, codes.FailedPrecondition)
	if _, err := e.db.ApprovedBaselineDigest("web-1"); !errors.Is(err, executordb.ErrNoBaselineDigest) {
		t.Fatalf("digest stored without --initial: %v", err)
	}
	got, err := e.approveCLI(t, adminRole, want, true)
	if err != nil || got.GetDigest() != want {
		t.Fatalf("approve --initial: %+v, %v", got, err)
	}
	stored, err := e.db.ApprovedBaselineDigest("web-1")
	if err != nil || stored.Digest != want || stored.Kind != executordb.BaselineApprovalInitial || stored.PreviousDigest != "" {
		t.Fatalf("stored = %+v, %v", stored, err)
	}
	// The server's list built from the rendered entries matches.
	var es []*pb.BaselineListEntry
	for _, d := range p.GetEntries() {
		es = append(es, d.GetNewRecord())
	}
	cmp, err := e.stream(t, serverRole, listChunks("web-1", es, nil)...)
	if err != nil || cmp.GetResult() != pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH {
		t.Fatalf("initial list: %v, %v; want MATCH", cmp.GetResult(), err)
	}
	// A second initial proposal is refused now.
	_, err = e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Initial: true})
	requireCode(t, "second initial", err, codes.FailedPrecondition)
}

func TestInitialProposalNeedsHashedRun(t *testing.T) {
	e := newInitialEnv(t, retainedRun())
	_, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Initial: true})
	requireCode(t, "initial with unhashed file", err, codes.FailedPrecondition)
}

func TestNonInitialApprovalRefusesInitialFlag(t *testing.T) {
	e, _ := newApproveEnv(t)
	e.verifyApproved(t)
	resp, err := e.propose(t, serverRole, &pb.ProposeBaselineRequest{HostId: "web-1", Paths: [][]byte{[]byte("/etc/passwd")}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.approveCLI(t, adminRole, resp.GetProposal().GetProposalDigest(), true)
	requireCode(t, "--initial on a non-initial proposal", err, codes.FailedPrecondition)
	e.requireApproved(t)
}
