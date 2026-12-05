// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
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

// runIntegrity runs the command with stdin treated as a terminal.
func runIntegrity(t *testing.T, c pb.ExecutorServiceClient, stdin string, args ...string) (string, error) {
	t.Helper()
	saved := stdinIsTerminal
	stdinIsTerminal = func(io.Reader) bool { return true }
	defer func() { stdinIsTerminal = saved }()
	var out bytes.Buffer
	err := integrityExecutorCmd(leaseCtx(t), c, args, strings.NewReader(stdin), &out)
	return out.String(), err
}

// typeHost is the typed confirmation of an initial approval.
const typeHost = baselineTestHost + "\n"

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
	out, err := runIntegrity(t, e.admin, typeHost, "approve", "--initial", baselineTestHost, digest)
	if err != nil {
		t.Fatalf("approve: %v\n%s", err, out)
	}
	for _, want := range []string{"Approve this baseline proposal? (as seen by the executor)", "WARNING: trust on first scan",
		"host " + baselineTestHost, "run " + baselineTestRun, "new digest      " + digest,
		"previous digest keiner (Initial-Baseline)", "critical-class 4, not critical-class 0",
		"-- all 4 entries shown.", "Type the host ID (" + baselineTestHost + ") to approve",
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
	if _, err := runIntegrity(t, e.admin, typeHost, "approve", "--initial", baselineTestHost, initial.GetProposalDigest()); err != nil {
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
		"previous digest shown by `nebula integrity approve`"} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendering lacks %q:\n%s", want, out)
		}
	}
	// --initial is refused for a non-initial proposal before any prompt.
	out, err = runIntegrity(t, e.admin, typeHost, "approve", "--initial", baselineTestHost, digest)
	if err == nil || strings.Contains(out, "Type ") {
		t.Fatalf("--initial accepted for a change: %v\n%s", err, out)
	}
	// A change is confirmed with 'yes'; the host ID does not confirm it.
	out, err = runIntegrity(t, e.admin, typeHost, "approve", baselineTestHost, digest)
	if err == nil || !strings.Contains(out, "Type 'yes' to approve") {
		t.Fatalf("change approved without 'yes': %v\n%s", err, out)
	}
	out, err = runIntegrity(t, e.admin, "yes\n", "approve", baselineTestHost, digest)
	if err != nil {
		t.Fatalf("approve: %v\n%s", err, out)
	}
	// The approval screen shows the host ID and both digests (ADR 0015 D7,
	// Entscheidung 04.12.2026 #11), before the confirmation.
	for _, want := range []string{"proposal for host " + baselineTestHost, "new digest      " + digest,
		"previous digest " + initial.GetProposalDigest(), "changed  critical  /etc/passwd", "-- all 1 entries shown."} {
		if !strings.Contains(out, want) {
			t.Fatalf("approval screen lacks %q:\n%s", want, out)
		}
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
	out, err := runIntegrity(t, e.admin, typeHost, "approve", "--initial", baselineTestHost, digest)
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
	for _, input := range []string{"", "no\n", "yes\n", "y\n", "WEB-1\n", "web-2\n", baselineTestHost, // no newline
		baselineTestHost + strings.Repeat(" ", 300) + "\n", digest + "\n"} {
		out, err := runIntegrity(t, e.admin, input, "approve", "--initial", baselineTestHost, digest)
		if err == nil || !strings.Contains(err.Error(), "not approved") {
			t.Fatalf("input %q: err = %v\n%s", input, err, out)
		}
		if !strings.Contains(out, "Type the host ID ("+baselineTestHost+") to approve") {
			t.Fatalf("no typed host ID asked:\n%s", out)
		}
	}
	if _, ok := e.approved(t); ok || e.pendingCount(t) != 1 {
		t.Fatal("initial baseline approved without the typed host ID")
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
			out, err := runIntegrity(t, e.admin, typeHost, append([]string{"approve"}, tc.args...)...)
			if err == nil {
				t.Fatalf("accepted:\n%s", out)
			}
			if strings.Contains(out, "Type ") {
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
	out, err := runIntegrity(t, e.server, typeHost, "approve", "--initial", baselineTestHost, digest)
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
}

// manyCriticalRun is a first run with n critical-class files besides the
// entries of firstRun.
func manyCriticalRun(n int) []executordb.FIMRecord {
	run := firstRun()
	for i := 0; i < n; i++ {
		run = append(run, fileRecord(fmt.Sprintf("/boot/many-%04d", i), fmt.Sprint(i), int64(2000+i)))
	}
	return run
}

// proposeLarge retains a first run with more critical-class entries than
// `pending` prints and returns the executor's full rendering.
func (e *baselineExecutor) proposeLarge(t *testing.T) *pb.BaselineProposal {
	t.Helper()
	e.retain(t, baselineTestRun, manyCriticalRun(maxRenderedEntries+60))
	resp, err := e.server.ProposeBaseline(leaseCtx(t), &pb.ProposeBaselineRequest{HostId: baselineTestHost, Initial: true})
	if err != nil {
		t.Fatalf("propose initial: %v", err)
	}
	p, err := executorProposal(leaseCtx(t), e.admin, baselineTestHost, resp.GetProposal().GetProposalDigest())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.GetEntries()) <= maxRenderedEntries || len(p.GetEntries()) != int(p.GetCriticalClassEntryCount()) {
		t.Fatalf("large proposal renders %d entries, critical-class %d", len(p.GetEntries()), p.GetCriticalClassEntryCount())
	}
	return p
}

func TestIntegrityPendingStatesOmittedEntries(t *testing.T) {
	e := newBaselineExecutor(t)
	p := e.proposeLarge(t)
	out, err := runIntegrity(t, e.admin, "", "pending", baselineTestHost, p.GetProposalDigest())
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%d more entries not shown here; `nebula integrity approve` shows every entry", len(p.GetEntries())-maxRenderedEntries)
	if !strings.Contains(out, want) {
		t.Fatalf("pending lacks %q", want)
	}
	if _, ok := e.approved(t); ok {
		t.Fatal("pending approved something")
	}
}

// TestIntegrityApproveShowsEveryEntryOfLargeProposal approves an initial
// proposal with more critical-class entries than `pending` prints: every
// entry is shown, page by page, before the host ID is asked for.
func TestIntegrityApproveShowsEveryEntryOfLargeProposal(t *testing.T) {
	e := newBaselineExecutor(t)
	p := e.proposeLarge(t)
	digest := p.GetProposalDigest()
	n := len(p.GetEntries())
	pages := (n + approvePageEntries - 1) / approvePageEntries
	out, err := runIntegrity(t, e.admin, strings.Repeat("\n", pages-1)+typeHost, "approve", "--initial", baselineTestHost, digest)
	if err != nil {
		t.Fatalf("approve: %v\n%s", err, out)
	}
	prompt := strings.Index(out, "Type the host ID")
	if prompt < 0 {
		t.Fatalf("no confirmation asked:\n%s", out)
	}
	shown := out[:prompt]
	for _, entry := range p.GetEntries() {
		line := "added    critical  " + displayHostBytes(entry.GetPath()) + "\n"
		if !strings.Contains(shown, line) {
			t.Fatalf("approved entry %q not shown before the confirmation", line)
		}
	}
	if strings.Contains(shown, "more entries not shown") || !strings.Contains(shown, fmt.Sprintf("-- all %d entries shown.", n)) ||
		strings.Count(shown, "Press Enter for the next page") != pages-1 {
		t.Fatalf("approval screen is not the complete paged listing:\n%s", shown)
	}
	if got, ok := e.approved(t); !ok || got.Digest != digest {
		t.Fatalf("stored = %+v, %v; want %s", got, ok, digest)
	}
}

func TestIntegrityApproveAbortedListingApprovesNothing(t *testing.T) {
	e := newBaselineExecutor(t)
	p := e.proposeLarge(t)
	pages := (len(p.GetEntries()) + approvePageEntries - 1) / approvePageEntries
	for _, input := range []string{
		"",                                     // end of input at the first page break
		strings.Repeat("\n", pages-2),          // one page short
		"q\n" + typeHost,                       // abort on the first page break
		"\n" + typeHost + typeHost,             // the host ID typed at a page break
		strings.Repeat("\n", pages-1),          // every page, no confirmation
		strings.Repeat("\n", pages) + typeHost, // an extra Enter as confirmation
	} {
		out, err := runIntegrity(t, e.admin, input, "approve", "--initial", baselineTestHost, p.GetProposalDigest())
		if err == nil || !strings.Contains(err.Error(), "not approved") {
			t.Fatalf("input %q: err = %v", input, err)
		}
		if strings.Contains(out, "approved:") {
			t.Fatalf("input %q reported approved", input)
		}
	}
	if _, ok := e.approved(t); ok || e.pendingCount(t) != 1 {
		t.Fatal("an aborted listing approved the baseline")
	}
}

// TestIntegrityApproveRefusesNonTerminalStdin uses the real terminal check:
// a pipe (as in `echo web-1 | nebula integrity approve ...`) and a plain
// reader are refused before anything is rendered.
func TestIntegrityApproveRefusesNonTerminalStdin(t *testing.T) {
	e := newBaselineExecutor(t)
	digest := e.proposeInitial(t).GetProposalDigest()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if _, err := w.WriteString(typeHost); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	for name, in := range map[string]io.Reader{"pipe": r, "reader": strings.NewReader(typeHost), "nil": nil} {
		var out bytes.Buffer
		err := integrityExecutorCmd(leaseCtx(t), e.admin, []string{"approve", "--initial", baselineTestHost, digest}, in, &out)
		if !errors.Is(err, errApproveNoTerminal) {
			t.Fatalf("%s: err = %v\n%s", name, err, out.String())
		}
		if out.Len() != 0 {
			t.Fatalf("%s: rendered before refusing:\n%s", name, out.String())
		}
	}
	if _, ok := e.approved(t); ok || e.pendingCount(t) != 1 {
		t.Fatal("approved from a non-terminal stdin")
	}
}

func TestApprovalRenderingMustCarryEveryEntry(t *testing.T) {
	crit := func(change pb.BaselineChange, critical bool) *pb.BaselineProposalEntry {
		return &pb.BaselineProposalEntry{Path: []byte("/x"), Change: change, CriticalClass: critical}
	}
	added := pb.BaselineChange_BASELINE_CHANGE_ADDED
	for _, tc := range []struct {
		name string
		p    *pb.BaselineProposal
		ok   bool
	}{
		{"initial complete", &pb.BaselineProposal{Initial: true, EntryCount: 5, CriticalClassEntryCount: 2,
			Entries: []*pb.BaselineProposalEntry{crit(added, true), crit(added, true)}}, true},
		{"initial missing critical entries", &pb.BaselineProposal{Initial: true, EntryCount: 5000, CriticalClassEntryCount: 3000,
			Entries: []*pb.BaselineProposalEntry{crit(added, true), crit(added, true)}}, false},
		{"initial with extra entry", &pb.BaselineProposal{Initial: true, EntryCount: 5, CriticalClassEntryCount: 1,
			Entries: []*pb.BaselineProposalEntry{crit(added, true), crit(added, true)}}, false},
		{"initial non-critical entry", &pb.BaselineProposal{Initial: true, EntryCount: 5, CriticalClassEntryCount: 1,
			Entries: []*pb.BaselineProposalEntry{crit(added, false)}}, false},
		{"initial changed entry", &pb.BaselineProposal{Initial: true, EntryCount: 5, CriticalClassEntryCount: 1,
			Entries: []*pb.BaselineProposalEntry{crit(pb.BaselineChange_BASELINE_CHANGE_CHANGED, true)}}, false},
		{"critical count above entry count", &pb.BaselineProposal{EntryCount: 1, CriticalClassEntryCount: 2,
			Entries: []*pb.BaselineProposalEntry{crit(added, true)}}, false},
		{"change without entries", &pb.BaselineProposal{EntryCount: 4, CriticalClassEntryCount: 4}, false},
		{"change with entries", &pb.BaselineProposal{EntryCount: 4, CriticalClassEntryCount: 4,
			Entries: []*pb.BaselineProposalEntry{crit(pb.BaselineChange_BASELINE_CHANGE_REMOVED, true)}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkApprovalRenderingComplete(tc.p)
			if tc.ok != (err == nil) || (err != nil && !errors.Is(err, errApproveIncomplete)) {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

// approvedDigestFake passes every call to the real executor except
// GetApprovedBaselineDigest, which answers resp, err and counts calls.
type approvedDigestFake struct {
	pb.ExecutorServiceClient
	resp  *pb.GetApprovedBaselineDigestResponse
	err   error
	calls int
}

func (f *approvedDigestFake) GetApprovedBaselineDigest(context.Context, *pb.GetApprovedBaselineDigestRequest, ...grpc.CallOption) (*pb.GetApprovedBaselineDigestResponse, error) {
	f.calls++
	return f.resp, f.err
}

// TestIntegrityApproveFailsClosedWithoutPreviousDigest (ADR 0015 D7,
// Entscheidung 04.12.2026 #11): when the previous digest cannot be read,
// or the answer is malformed, for another host, or does not fit the
// proposal, approve refuses before it asks for a confirmation and the
// executor stores nothing.
func TestIntegrityApproveFailsClosedWithoutPreviousDigest(t *testing.T) {
	e := newBaselineExecutor(t)
	digest := e.proposeInitial(t).GetProposalDigest()
	for _, tc := range []struct {
		name string
		resp *pb.GetApprovedBaselineDigestResponse
		err  error
	}{
		{"rpc error", nil, grpcstatus.Error(codes.Unavailable, "executor gone")},
		{"permission denied", nil, grpcstatus.Error(codes.PermissionDenied, "admin only")},
		{"other host", &pb.GetApprovedBaselineDigestResponse{HostId: "web-2"}, nil},
		{"malformed digest", &pb.GetApprovedBaselineDigestResponse{HostId: baselineTestHost, ApprovedDigest: "ABC"}, nil},
		{"uppercase digest", &pb.GetApprovedBaselineDigestResponse{HostId: baselineTestHost, ApprovedDigest: strings.Repeat("A", 64)}, nil},
		{"digest with escape", &pb.GetApprovedBaselineDigestResponse{HostId: baselineTestHost,
			ApprovedDigest: "\x1b[2J" + strings.Repeat("a", 60)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &approvedDigestFake{ExecutorServiceClient: e.admin, resp: tc.resp, err: tc.err}
			out, err := runIntegrity(t, f, typeHost, "approve", "--initial", baselineTestHost, digest)
			if err == nil || !strings.Contains(err.Error(), "not approved") {
				t.Fatalf("err = %v\n%s", err, out)
			}
			if f.calls != 1 {
				t.Fatalf("GetApprovedBaselineDigest calls = %d, want 1", f.calls)
			}
			if tc.err != nil && grpcstatus.Code(errors.Unwrap(err)) != grpcstatus.Code(tc.err) {
				t.Fatalf("err = %v, want the RPC error wrapped", err)
			}
			if strings.Contains(out, "Type ") || strings.Contains(out, "approved:") {
				t.Fatalf("asked or approved without the previous digest:\n%s", out)
			}
		})
	}
	if _, ok := e.approved(t); ok || e.pendingCount(t) != 1 {
		t.Fatal("an approval without the previous digest stored something")
	}
}

// TestIntegrityApproveShowsExecutorPreviousDigest: the approval screen
// shows the previous digest exactly as the executor answers it, before
// the confirmation; when it is not the one the proposal was built on, the
// executor refuses the approval and stores nothing.
func TestIntegrityApproveShowsExecutorPreviousDigest(t *testing.T) {
	e := newBaselineExecutor(t)
	digest := e.proposeInitial(t).GetProposalDigest()
	// Another approval stores a baseline after the proposal was built.
	other := strings.Repeat("7", 64)
	if _, err := e.db.StoreApprovedBaselineDigest(executordb.BaselineDigest{HostID: baselineTestHost, Digest: other,
		Kind: executordb.BaselineApprovalInitial}); err != nil {
		t.Fatal(err)
	}
	out, err := runIntegrity(t, e.admin, typeHost, "approve", "--initial", baselineTestHost, digest)
	if err == nil {
		t.Fatalf("approved over a previous digest the proposal was not built on:\n%s", out)
	}
	prompt := strings.Index(out, "Type the host ID")
	shown := strings.Index(out, "previous digest "+other)
	if shown < 0 || prompt < 0 || shown > prompt || !strings.Contains(out, "new digest      "+digest) {
		t.Fatalf("both digests not shown before the confirmation:\n%s", out)
	}
	if got, ok := e.approved(t); !ok || got.Digest != other {
		t.Fatalf("approved = %+v; want %s unchanged", got, other)
	}
}
