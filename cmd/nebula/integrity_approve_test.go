// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executor"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/keyring"
	"github.com/nebula-operation-station/nebula-operation-station/internal/peercred"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/riskpolicy"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnreg"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnverify"
)

const (
	baselineTestHost    = "web-1"
	baselineTestProfile = "fim-default-v1"
	baselineTestRun     = "0b5c2c1e-6a43-4d0b-9a1e-3f8a54f1c001"
	baselineTestRun2    = "0b5c2c1e-6a43-4d0b-9a1e-3f8a54f1c002"
	// baselineEvilPath carries a terminal escape, a newline, a bidi
	// override, a backslash and an invalid UTF-8 byte: host data that must
	// never reach the terminal raw.
	baselineEvilPath = "/etc/ev\x1b[31mil\nfake line\u202e\\\xff"
)

// baselineExecutor is a real executor service on Unix sockets in temporary
// directories: one where the test's UID is the local admin and one where it
// holds only the server role.
type baselineExecutor struct {
	db                        *executordb.DB
	admin, server             pb.ExecutorServiceClient
	adminSocket, serverSocket string
}

func newBaselineExecutor(t *testing.T) *baselineExecutor {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := executordb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	keysDir := filepath.Join(dir, "keys")
	if err := os.Mkdir(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	verifier, err := webauthnverify.New(webauthnverify.Config{RPID: "fim.test", Origins: []string{"https://fim.test"}, Counters: db}, nil)
	if err != nil {
		t.Fatal(err)
	}
	risk, err := riskpolicy.New(db)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := permit.New(permit.Options{Verifier: verifier, Store: db, RiskPolicy: risk, Schedules: db, Leases: db})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := webauthnreg.New(webauthnreg.Config{RPID: "fim.test", Origins: []string{"https://fim.test"}}, verifier, db)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := executor.NewService(auth, keyring.New(keysDir), db, reg, log)
	e := &baselineExecutor{
		db:           db,
		adminSocket:  leaseServe(t, svc, log, []peercred.Role{peercred.RoleAdmin}),
		serverSocket: leaseServe(t, svc, log, []peercred.Role{peercred.RoleServer}),
	}
	var done func()
	if e.admin, done, err = leaseDialSocket(e.adminSocket)(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(done)
	if e.server, done, err = leaseDialSocket(e.serverSocket)(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(done)
	return e
}

func fileRecord(path, content string, size int64) executordb.FIMRecord {
	return executordb.FIMRecord{Path: []byte(path), Type: executordb.FIMTypeFile, Size: size, Mode: 0o644, Inode: uint64(size),
		Mtime: 1700000000 + size, Ctime: 1700000000 + size, HashKind: executordb.FIMHashKeyed, Hash: sha256.Sum256([]byte(content))}
}

// firstRun is the host's first complete run; it contains a path with
// control characters.
func firstRun() []executordb.FIMRecord {
	return []executordb.FIMRecord{
		{Path: []byte("/etc"), Type: executordb.FIMTypeDir, Mode: 0o755, Inode: 2},
		{Path: []byte(baselineEvilPath), Type: executordb.FIMTypeSymlink, Mode: 0o777, Inode: 9, Link: []byte("/tmp/\x1b]0;owned\x07")},
		fileRecord("/etc/passwd", "passwd1", 1200),
		{Path: []byte("/etc/shadow"), Type: executordb.FIMTypeFile, Size: 900, Mode: 0o640, Inode: 4, Mtime: 1700000000, Ctime: 1700000000,
			HashKind: executordb.FIMHashKeyed, HashSecret: true, Hash: sha256.Sum256([]byte("shadow1"))},
	}
}

func (e *baselineExecutor) retain(t *testing.T, run string, recs []executordb.FIMRecord) {
	t.Helper()
	cur, err := e.db.FIMRetainedSetOf(baselineTestHost)
	if err != nil && !errors.Is(err, executordb.ErrNoFIMRetainedSet) {
		t.Fatal(err)
	}
	w, err := e.db.BeginFIMRetain(executordb.FIMRetainedSet{HostID: baselineTestHost, ExecutionID: run, ProfileID: baselineTestProfile,
		Mode: executordb.FIMModeFull, RunCreatedAt: time.Unix(1700000400+cur.Generation, 0)}, cur.Generation)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Add(recs); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Commit(); err != nil {
		t.Fatal(err)
	}
}

// proposeInitial retains the first run and has the server role request the
// initial proposal; it returns the executor's rendering.
func (e *baselineExecutor) proposeInitial(t *testing.T) *pb.BaselineProposal {
	t.Helper()
	e.retain(t, baselineTestRun, firstRun())
	resp, err := e.server.ProposeBaseline(leaseCtx(t), &pb.ProposeBaselineRequest{HostId: baselineTestHost, Initial: true})
	if err != nil {
		t.Fatalf("propose initial: %v", err)
	}
	return resp.GetProposal()
}

func (e *baselineExecutor) approved(t *testing.T) (executordb.BaselineDigest, bool) {
	t.Helper()
	d, err := e.db.ApprovedBaselineDigest(baselineTestHost)
	if errors.Is(err, executordb.ErrNoBaselineDigest) {
		return executordb.BaselineDigest{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return d, true
}

func (e *baselineExecutor) pendingCount(t *testing.T) int {
	t.Helper()
	r, err := e.admin.ListPendingBaselines(leaseCtx(t), &pb.ListPendingBaselinesRequest{HostId: baselineTestHost})
	if err != nil {
		t.Fatal(err)
	}
	return len(r.GetProposals())
}

func runIntegrity(t *testing.T, c pb.ExecutorServiceClient, stdin string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := integrityExecutorCmd(leaseCtx(t), c, args, strings.NewReader(stdin), &out)
	return out.String(), err
}

func requireEscaped(t *testing.T, out string) {
	t.Helper()
	for _, raw := range []string{"\x1b", "\x07", "\u202e", "\xff", "\nfake line"} {
		if strings.Contains(out, raw) {
			t.Fatalf("host bytes %q reached the output raw:\n%q", raw, out)
		}
	}
	if !strings.Contains(out, `/etc/ev\x1b[31mil\x0afake line\xe2\x80\xae\x5c\xff`) {
		t.Fatalf("escaped display form missing:\n%s", out)
	}
}

func TestIntegrityPendingListsAndRendersExecutorProposal(t *testing.T) {
	e := newBaselineExecutor(t)
	p := e.proposeInitial(t)
	digest := p.GetProposalDigest()

	out, err := runIntegrity(t, e.admin, "", "pending", baselineTestHost)
	if err != nil {
		t.Fatalf("pending: %v\n%s", err, out)
	}
	for _, want := range []string{"host " + baselineTestHost, "new digest      " + digest, "previous digest none (initial baseline)",
		"run " + baselineTestRun, "entries 4", "critical-class 4", "nebula integrity pending " + baselineTestHost + " " + digest} {
		if !strings.Contains(out, want) {
			t.Fatalf("pending lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "/etc/passwd") {
		t.Fatalf("listing renders entries:\n%s", out)
	}

	out, err = runIntegrity(t, e.admin, "", "pending", baselineTestHost, digest)
	if err != nil {
		t.Fatalf("pending digest: %v\n%s", err, out)
	}
	for _, want := range []string{"new digest      " + digest, "added    critical  /etc/passwd", "/etc/shadow",
		"secret-bearing path", "symlink -> /tmp/\\x1b]0;owned\\x07"} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendering lacks %q:\n%s", want, out)
		}
	}
	// The secret-bearing path's keyed hash is not shown.
	shadow := sha256.Sum256([]byte("shadow1"))
	if strings.Contains(out, hex.EncodeToString(shadow[:8])) {
		t.Fatalf("hash of a secret-bearing path shown:\n%s", out)
	}
	requireEscaped(t, out)
	if _, ok := e.approved(t); ok || e.pendingCount(t) != 1 {
		t.Fatal("pending approved something")
	}
}

func TestIntegrityApproveInitialStoresShownDigest(t *testing.T) {
	e := newBaselineExecutor(t)
	digest := e.proposeInitial(t).GetProposalDigest()
	out, err := runIntegrity(t, e.admin, "yes\n", "approve", "--initial", baselineTestHost, digest)
	if err != nil {
		t.Fatalf("approve: %v\n%s", err, out)
	}
	for _, want := range []string{"Approve this baseline proposal? (as seen by the executor)", digest, "Type 'yes'",
		"approved: " + baselineTestHost + " baseline digest " + digest} {
		if !strings.Contains(out, want) {
			t.Fatalf("approve output lacks %q:\n%s", want, out)
		}
	}
	requireEscaped(t, out)
	got, ok := e.approved(t)
	if !ok || got.Digest != digest || got.PreviousDigest != "" || got.Kind != executordb.BaselineApprovalInitial {
		t.Fatalf("stored = %+v, %v; want %s", got, ok, digest)
	}
	if e.pendingCount(t) != 0 {
		t.Fatal("approved proposal still pending")
	}
}

// TestIntegrityApproveChangeAfterVerifiedList runs the non-initial path:
// the server's list is verified against the approved digest, the executor
// builds a one-entry proposal from a newer run, and the CLI approves it.
func TestIntegrityApproveChangeAfterVerifiedList(t *testing.T) {
	e := newBaselineExecutor(t)
	initial := e.proposeInitial(t)
	if _, err := runIntegrity(t, e.admin, "yes\n", "approve", "--initial", baselineTestHost, initial.GetProposalDigest()); err != nil {
		t.Fatal(err)
	}
	full, err := e.admin.ListPendingBaselines(leaseCtx(t), &pb.ListPendingBaselinesRequest{HostId: baselineTestHost})
	if err != nil || len(full.GetProposals()) != 0 {
		t.Fatalf("pending after approval: %v, %v", full, err)
	}
	// The server streams the approved list (every entry of the initial
	// proposal, all critical-class and so all rendered).
	var entries []*pb.BaselineListEntry
	for _, x := range e.renderInitial(t, initial) {
		entries = append(entries, x.GetNewRecord())
	}
	st, err := e.server.CompareBaselineList(leaseCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Send(&pb.CompareBaselineListRequest{Header: &pb.CompareBaselineListHeader{HostId: baselineTestHost,
		ProfileId: baselineTestProfile, EntryCount: uint32(len(entries))}}); err != nil {
		t.Fatal(err)
	}
	if err := st.Send(&pb.CompareBaselineListRequest{Entries: entries}); err != nil {
		t.Fatal(err)
	}
	if res, err := st.CloseAndRecv(); err != nil || res.GetResult() != pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH {
		t.Fatalf("compare: %v, %v", res.GetResult(), err)
	}
	run := firstRun()
	run[2] = fileRecord("/etc/passwd", "passwd2", 1300)
	e.retain(t, baselineTestRun2, run)
	resp, err := e.server.ProposeBaseline(leaseCtx(t), &pb.ProposeBaselineRequest{HostId: baselineTestHost, Paths: [][]byte{[]byte("/etc/passwd")}})
	if err != nil {
		t.Fatal(err)
	}
	digest := resp.GetProposal().GetProposalDigest()

	out, err := runIntegrity(t, e.admin, "", "pending", baselineTestHost, digest)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"changed  critical  /etc/passwd", "old: file size 1200", "new: file size 1300",
		"previous digest the approved baseline the executor holds"} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendering lacks %q:\n%s", want, out)
		}
	}
	// --initial is refused for a non-initial proposal before any prompt.
	out, err = runIntegrity(t, e.admin, "yes\n", "approve", "--initial", baselineTestHost, digest)
	if err == nil || strings.Contains(out, "Type 'yes'") {
		t.Fatalf("--initial accepted for a change: %v\n%s", err, out)
	}
	out, err = runIntegrity(t, e.admin, "yes\n", "approve", baselineTestHost, digest)
	if err != nil {
		t.Fatalf("approve: %v\n%s", err, out)
	}
	got, ok := e.approved(t)
	if !ok || got.Digest != digest || got.PreviousDigest != initial.GetProposalDigest() || got.Kind != executordb.BaselineApprovalCLI {
		t.Fatalf("stored = %+v", got)
	}
}

func (e *baselineExecutor) renderInitial(t *testing.T, p *pb.BaselineProposal) []*pb.BaselineProposalEntry {
	t.Helper()
	if len(p.GetEntries()) != int(p.GetEntryCount()) {
		t.Fatalf("initial proposal renders %d of %d entries", len(p.GetEntries()), p.GetEntryCount())
	}
	return p.GetEntries()
}

func TestIntegrityApproveRefusesStalePreviousDigest(t *testing.T) {
	e := newBaselineExecutor(t)
	digest := e.proposeInitial(t).GetProposalDigest()
	// Another approval stores a baseline after the proposal was built.
	other := strings.Repeat("7", 64)
	if _, err := e.db.StoreApprovedBaselineDigest(executordb.BaselineDigest{HostID: baselineTestHost, Digest: other,
		Kind: executordb.BaselineApprovalInitial}); err != nil {
		t.Fatal(err)
	}
	out, err := runIntegrity(t, e.admin, "yes\n", "approve", "--initial", baselineTestHost, digest)
	if err == nil || grpcstatus.Code(errors.Unwrap(err)) != codes.FailedPrecondition {
		t.Fatalf("stale approval: err = %v\n%s", err, out)
	}
	if strings.Contains(out, "approved:") {
		t.Fatalf("stale approval reported as approved:\n%s", out)
	}
	if got, ok := e.approved(t); !ok || got.Digest != other {
		t.Fatalf("approved = %+v; want %s unchanged", got, other)
	}
}

func TestIntegrityApproveNeedsTypedConfirmation(t *testing.T) {
	e := newBaselineExecutor(t)
	digest := e.proposeInitial(t).GetProposalDigest()
	for _, input := range []string{"", "no\n", "y\n", "YES\n", "yes" + strings.Repeat(" ", 300) + "\n", digest + "\n"} {
		out, err := runIntegrity(t, e.admin, input, "approve", "--initial", baselineTestHost, digest)
		if err == nil || !strings.Contains(err.Error(), "not approved") {
			t.Fatalf("input %q: err = %v\n%s", input, err, out)
		}
		if !strings.Contains(out, "Type 'yes'") {
			t.Fatalf("no typed confirmation asked:\n%s", out)
		}
	}
	if _, ok := e.approved(t); ok || e.pendingCount(t) != 1 {
		t.Fatal("approved without a typed yes")
	}
}

func TestIntegrityApproveSelectsOnlyTheShownProposal(t *testing.T) {
	e := newBaselineExecutor(t)
	digest := e.proposeInitial(t).GetProposalDigest()
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"unknown digest", []string{"--initial", baselineTestHost, strings.Repeat("a", 64)}},
		{"uppercase digest", []string{"--initial", baselineTestHost, strings.ToUpper(digest)}},
		{"digest prefix", []string{"--initial", baselineTestHost, digest[:16]}},
		{"other host", []string{"--initial", "web-2", digest}},
		{"malformed host", []string{"--initial", "web 1", digest}},
		{"initial without --initial", []string{baselineTestHost, digest}},
		{"unknown flag", []string{"--force", baselineTestHost, digest}},
		{"extra argument", []string{"--initial", baselineTestHost, digest, "x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runIntegrity(t, e.admin, "yes\n", append([]string{"approve"}, tc.args...)...)
			if err == nil {
				t.Fatalf("accepted:\n%s", out)
			}
			if strings.Contains(out, "Type 'yes'") {
				t.Fatalf("asked for confirmation of a proposal that was not selected:\n%s", out)
			}
		})
	}
	if _, ok := e.approved(t); ok || e.pendingCount(t) != 1 {
		t.Fatal("a refused approval stored something")
	}
}

func TestIntegrityApproveNonAdminPeerRefused(t *testing.T) {
	e := newBaselineExecutor(t)
	digest := e.proposeInitial(t).GetProposalDigest()
	out, err := runIntegrity(t, e.server, "yes\n", "approve", "--initial", baselineTestHost, digest)
	if err == nil || grpcstatus.Code(errors.Unwrap(err)) != codes.PermissionDenied {
		t.Fatalf("server-role peer: err = %v\n%s", err, out)
	}
	if strings.Contains(out, "approved:") {
		t.Fatalf("refusal reported as approval:\n%s", out)
	}
	if _, ok := e.approved(t); ok || e.pendingCount(t) != 1 {
		t.Fatal("non-admin peer approved a baseline")
	}
}

func TestIntegrityPendingUsageAndInputChecks(t *testing.T) {
	e := newBaselineExecutor(t)
	for _, args := range [][]string{{"pending"}, {"pending", "web 1"}, {"pending", baselineTestHost, "xyz"},
		{"pending", baselineTestHost, strings.Repeat("a", 64), "x"}, {"approve"}, {"approve", baselineTestHost}} {
		if out, err := runIntegrity(t, e.admin, "yes\n", args...); err == nil {
			t.Fatalf("%q accepted:\n%s", args, out)
		}
	}
	out, err := runIntegrity(t, e.admin, "", "pending", baselineTestHost)
	if err != nil || !strings.Contains(out, "no pending baseline proposal for "+baselineTestHost) {
		t.Fatalf("empty pending: %v\n%s", err, out)
	}
	if _, err := runIntegrity(t, e.admin, "", "pending", baselineTestHost, strings.Repeat("a", 64)); err == nil {
		t.Fatal("unknown digest rendered")
	}
}

func TestBaselinePathDisplayIsBounded(t *testing.T) {
	long := "/" + strings.Repeat("\x1b", 4000)
	got := displayHostBytes([]byte(long))
	if len(got) > maxDisplayPathBytes+64 || strings.Contains(got, "\x1b") || !strings.Contains(got, "truncated") {
		t.Fatalf("display of a long path: %d bytes %q", len(got), got[len(got)-60:])
	}
	if displayHostBytes([]byte("/etc/passwd")) != "/etc/passwd" {
		t.Fatal("plain path changed")
	}
	// Many entries are cut at the line bound and the rest is counted.
	p := &pb.BaselineProposal{HostId: baselineTestHost, ProposalDigest: strings.Repeat("b", 64), Initial: true}
	for i := 0; i < maxRenderedEntries+5; i++ {
		p.Entries = append(p.Entries, &pb.BaselineProposalEntry{Path: []byte("/x"), Change: pb.BaselineChange_BASELINE_CHANGE_ADDED,
			NewRecord: &pb.BaselineListEntry{Path: []byte("/x"), Type: pb.BaselineEntryType_BASELINE_ENTRY_TYPE_DIR}})
	}
	var out bytes.Buffer
	printBaselineProposal(&out, p, true)
	if n := strings.Count(out.String(), "\n"); n > maxRenderedEntries*3+20 {
		t.Fatalf("%d lines printed", n)
	}
	if !strings.Contains(out.String(), "5 more entries not shown") {
		t.Fatalf("omission not stated:\n%s", out.String()[len(out.String())-200:])
	}
}
