// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executor"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executorclient"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimbaseline"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimstore"
	"github.com/nebula-operation-station/nebula-operation-station/internal/keyring"
	"github.com/nebula-operation-station/nebula-operation-station/internal/peercred"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/riskpolicy"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/serverdb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnreg"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnverify"
)

const fimHost = "fimhost"

// lockedBuffer is a log sink safe for the comparison and the test.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// baselineRig is the real path: a real executor Service on a Unix socket
// under executor.MethodRoles for a peer that holds only the server role,
// reached through lazyExecutor and executorclient, and a real server
// database. What the executor-local admin does (the CLI approval) is
// called in-process.
type baselineRig struct {
	svc    *executor.Service
	edb    *executordb.DB
	client *executorclient.Client
	lazy   *lazyExecutor
	sdb    *sql.DB
	sync   *baselineSync
	logs   *lockedBuffer
	gen    int64
}

func newBaselineRig(t *testing.T) *baselineRig {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.DiscardHandler)
	edb, err := executordb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := webauthnverify.New(webauthnverify.Config{RPID: "fim.test", Origins: []string{"https://fim.test"}, Counters: edb}, nil)
	if err != nil {
		t.Fatal(err)
	}
	risk, err := riskpolicy.New(edb)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := permit.New(permit.Options{Verifier: verifier, Store: edb, RiskPolicy: risk})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := webauthnreg.New(webauthnreg.Config{RPID: "fim.test", Origins: []string{"https://fim.test"}}, verifier, edb)
	if err != nil {
		t.Fatal(err)
	}
	svc := executor.NewService(auth, keyring.New(filepath.Join(dir, "keys")), edb, reg, quiet)
	policy := peercred.NewPolicy(map[uint32][]peercred.Role{uint32(os.Getuid()): {peercred.RoleServer}}, executor.MethodRoles())
	sockDir, err := os.MkdirTemp("", "nos")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "executor.sock")
	lis, err := peercred.Listen(peercred.ListenOptions{Path: sock, Mode: 0o600})
	if err != nil {
		t.Fatal(err)
	}
	srv := executor.NewGRPCServer(svc, policy, quiet)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() { srv.Stop(); _ = edb.Close() })
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	client, err := executorclient.New(testContext(t), executorclient.Options{SocketPath: sock, ExecutorUser: me.Username})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	lazy := new(lazyExecutor)
	lazy.c.Store(client)

	sdb := openBaselineServerDB(t)
	logs := &lockedBuffer{}
	b, err := newBaselineSync(sdb, lazy, slog.New(slog.NewTextHandler(logs, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	return &baselineRig{svc: svc, edb: edb, client: client, lazy: lazy, sdb: sdb, sync: b, logs: logs}
}

func openBaselineServerDB(t *testing.T) *sql.DB {
	t.Helper()
	sdb, err := serverdb.Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sdb.Close() })
	if _, err := sdb.Exec(`INSERT INTO hosts (name, created_at, updated_at) VALUES (?, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')`, fimHost); err != nil {
		t.Fatal(err)
	}
	return sdb
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// scanRecords returns n keyed file records; bump changes the size of
// record i (the content a later scan sees).
func scanRecords(n int, bump map[int]int64) []executordb.FIMRecord {
	recs := make([]executordb.FIMRecord, n)
	for i := range recs {
		p := fmt.Appendf(nil, "/etc/fim/f%03d", i)
		recs[i] = executordb.FIMRecord{
			Path: p, Type: executordb.FIMTypeFile, Size: 100 + int64(i) + bump[i], Mode: 0o644, Inode: uint64(i + 1),
			Mtime: 1_700_000_000, Ctime: 1_700_000_000, HashKind: executordb.FIMHashKeyed,
			Hash: sha256.Sum256(fmt.Appendf(nil, "%s:%d", p, bump[i])),
		}
	}
	return recs
}

// retain stores a complete run as the executor's retained set, as the
// executor's fim.scan collect does.
func (r *baselineRig) retain(t *testing.T, recs []executordb.FIMRecord, created time.Time) {
	t.Helper()
	w, err := r.edb.BeginFIMRetain(executordb.FIMRetainedSet{
		HostID: fimHost, ExecutionID: fmt.Sprintf("00000000-0000-4000-8000-%012d", r.gen+1),
		ProfileID: fimscan.DefaultProfileID, Mode: executordb.FIMModeFull, RunCreatedAt: created,
	}, r.gen)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Add(recs); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Commit(); err != nil {
		t.Fatal(err)
	}
	r.gen++
}

// approve proposes on the executor, reads the full rendering the server
// sees (server role, over the socket), approves as the local admin and
// returns that rendering.
func (r *baselineRig) approve(t *testing.T, req *pb.ProposeBaselineRequest) *pb.BaselineProposal {
	t.Helper()
	ctx := testContext(t)
	prop, err := r.client.ProposeBaseline(ctx, req)
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	digest := prop.GetProposal().GetProposalDigest()
	list, err := r.client.ListPendingBaselines(ctx, &pb.ListPendingBaselinesRequest{HostId: fimHost, ProposalDigest: digest})
	if err != nil || len(list.GetProposals()) != 1 {
		t.Fatalf("pending: %v (%d proposals)", err, len(list.GetProposals()))
	}
	if _, err := r.svc.ApproveBaselineCLI(context.Background(), &pb.ApproveBaselineCLIRequest{
		HostId: fimHost, ProposalDigest: digest, Initial: req.GetInitial(),
	}); err != nil {
		t.Fatalf("approve: %v", err)
	}
	return list.GetProposals()[0]
}

// approveInitial runs the initial approval and stores its list on the
// server.
func (r *baselineRig) approveInitial(t *testing.T, recs []executordb.FIMRecord) fimstore.Approved {
	t.Helper()
	r.retain(t, recs, time.Now().Add(-time.Hour))
	p := r.approve(t, &pb.ProposeBaselineRequest{HostId: fimHost, Initial: true})
	a, err := r.sync.recordApprovedProposal(testContext(t), fimHost, p)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	return a
}

func (r *baselineRig) tamper(t *testing.T) []*pb.BaselineTamperFinding {
	t.Helper()
	st, err := r.client.GetIntegrityStatus(testContext(t), &pb.GetIntegrityStatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	return st.GetBaselineTamperFindings()
}

func (r *baselineRig) hostID(t *testing.T) fimstore.HostID {
	t.Helper()
	id, err := r.sync.hostRow(testContext(t), fimHost)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func storedRows(t *testing.T, db *sql.DB) map[string]int64 {
	t.Helper()
	rows, err := db.Query(`SELECT path, size FROM fim_baseline_entries ORDER BY path`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var (
			p    []byte
			size int64
		)
		if err := rows.Scan(&p, &size); err != nil {
			t.Fatal(err)
		}
		out[string(p)] = size
	}
	return out
}

func mustCompare(t *testing.T, r *baselineRig, want baselineOutcome) {
	t.Helper()
	got, err := r.sync.compareHost(testContext(t), fimHost)
	if err != nil || got != want {
		t.Fatalf("compare: %q, %v; want %q", got, err, want)
	}
}

// The list the server stores after an approval is the list the executor
// approved: streamed back in full, the executor confirms it. A later
// one-entry approval is applied to the stored list the same way.
func TestBaselineStoredAsApprovedMatchesAtExecutor(t *testing.T) {
	r := newBaselineRig(t)
	recs := scanRecords(700, nil)
	a := r.approveInitial(t, recs)
	if a.Entries != len(recs) || a.Version != 1 {
		t.Fatalf("stored %+v, want %d entries at version 1", a, len(recs))
	}
	mustCompare(t, r, baselineMatch)
	if !strings.Contains(r.logs.String(), baselineMatchMsg) {
		t.Fatalf("match not logged:\n%s", r.logs)
	}

	// A later full run changes one file; the admin approves that entry.
	r.retain(t, scanRecords(700, map[int]int64{42: 7}), time.Now())
	p := r.approve(t, &pb.ProposeBaselineRequest{HostId: fimHost, Paths: [][]byte{[]byte("/etc/fim/f042")}})
	if p.GetInitial() || len(p.GetEntries()) != 1 {
		t.Fatalf("proposal %v, want one changed entry", p)
	}
	a2, err := r.sync.recordApprovedProposal(testContext(t), fimHost, p)
	if err != nil {
		t.Fatal(err)
	}
	if a2.Version != 2 || a2.Entries != len(recs) {
		t.Fatalf("stored %+v, want version 2 with %d entries", a2, len(recs))
	}
	if got := storedRows(t, r.sdb)["/etc/fim/f042"]; got != 100+42+7 {
		t.Fatalf("stored size %d, want the approved one", got)
	}
	mustCompare(t, r, baselineMatch)
	if f := r.tamper(t); len(f) != 0 {
		t.Fatalf("tamper findings: %v", f)
	}
}

// A host ID without a host row is the error path for both the comparison
// and the recording; nothing is sent to the executor.
func TestBaselineHostWithoutHostRowFails(t *testing.T) {
	r := newBaselineRig(t)
	ctx := testContext(t)
	out, err := r.sync.compareHost(ctx, "ghost")
	if !errors.Is(err, errBaselineUnknownHost) || out != "" {
		t.Fatalf("compare: %q, %v; want errBaselineUnknownHost", out, err)
	}
	if _, err := r.sync.recordApprovedProposal(ctx, "ghost", &pb.BaselineProposal{HostId: "ghost", Initial: true}); !errors.Is(err, errBaselineUnknownHost) {
		t.Fatalf("record: %v, want errBaselineUnknownHost", err)
	}
	if _, err := r.sync.compareHost(ctx, "Not A Host"); !errors.Is(err, errBaselineUnknownHost) {
		t.Fatalf("malformed host: %v", err)
	}
	if !strings.Contains(r.logs.String(), baselineErrorMsg) {
		t.Fatalf("error not logged:\n%s", r.logs)
	}
}

// A list changed in the server database is a mismatch at the executor:
// the executor holds the finding, /integrity/status shows it over HTTP,
// and the server replaces nothing (its rows, its digest and the
// executor's digest stay as they were).
func TestBaselineChangedServerListIsExecutorMismatch(t *testing.T) {
	r := newBaselineRig(t)
	approved := r.approveInitial(t, scanRecords(50, nil))
	held, err := r.edb.ApprovedBaselineDigest(fimHost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.sdb.Exec(`UPDATE fim_baseline_entries SET size = 9999 WHERE path = ?`, []byte("/etc/fim/f007")); err != nil {
		t.Fatal(err)
	}
	before := storedRows(t, r.sdb)

	mustCompare(t, r, baselineMismatch)
	mustCompare(t, r, baselineMismatch)

	if !strings.Contains(r.logs.String(), baselineMismatchMsg) {
		t.Fatalf("mismatch not logged:\n%s", r.logs)
	}
	after := storedRows(t, r.sdb)
	if len(after) != len(before) || after["/etc/fim/f007"] != 9999 {
		t.Fatalf("the server changed its list after a mismatch")
	}
	cur, err := r.sync.store.GetApproved(testContext(t), r.hostID(t))
	if err != nil || cur.Version != approved.Version || cur.Digest != approved.Digest {
		t.Fatalf("stored baseline %+v (%v), want unchanged %+v", cur, err, approved)
	}
	if now, err := r.edb.ApprovedBaselineDigest(fimHost); err != nil || now.Digest != held.Digest {
		t.Fatalf("executor digest changed: %v", err)
	}
	f := r.tamper(t)
	if len(f) != 1 || f[0].GetHostId() != fimHost || f[0].GetCount() != 2 {
		t.Fatalf("tamper findings %v, want one for %s seen twice", f, fimHost)
	}

	page := integrityHTML(t, releaseMonitorRun(t), lazyIntegrityStatus(r.lazy))
	code, body := fetchIntegrityPage(t, page.URL, "application/json")
	if code != http.StatusOK || !strings.Contains(body, `"baseline_tamper_findings"`) || !strings.Contains(body, `"host_id":"`+fimHost+`"`) {
		t.Fatalf("status %d, body without the finding:\n%s", code, body)
	}
}

// A host without a stored list sends nothing; the executor sees no
// comparison and opens no finding.
func TestBaselineWithoutServerListSendsNothing(t *testing.T) {
	r := newBaselineRig(t)
	if _, err := r.edb.StoreApprovedBaselineDigest(executordb.BaselineDigest{
		HostID: fimHost, Digest: strings.Repeat("a", 64), Kind: executordb.BaselineApprovalInitial,
	}); err != nil {
		t.Fatal(err)
	}
	mustCompare(t, r, baselineNoList)
	if f := r.tamper(t); len(f) != 0 {
		t.Fatalf("tamper findings: %v", f)
	}
	if !strings.Contains(r.logs.String(), baselineNoListMsg) {
		t.Fatalf("no-list not logged:\n%s", r.logs)
	}
}

// renderInitial is an initial proposal as the executor renders it, for a
// list the executor has not approved.
func renderInitial(t *testing.T, recs []executordb.FIMRecord) *pb.BaselineProposal {
	t.Helper()
	res := &fimscan.Result{ProfileID: fimscan.DefaultProfileID, Mode: fimscan.ModeFull}
	p := &pb.BaselineProposal{HostId: fimHost, Initial: true, CliOnly: true}
	for _, s := range recs {
		r := fimscan.Record{Path: s.Path, Type: fimscan.Type(s.Type), Size: s.Size, Mode: s.Mode, UID: s.UID, GID: s.GID,
			Inode: s.Inode, Mtime: s.Mtime, Ctime: s.Ctime}
		r.Hash.Kind, r.Hash.Secret, r.Hash.Sum = fimscan.HashKind(s.HashKind), s.HashSecret, s.Hash
		res.Records = append(res.Records, r)
		p.Entries = append(p.Entries, &pb.BaselineProposalEntry{Path: s.Path, Change: pb.BaselineChange_BASELINE_CHANGE_ADDED,
			NewRecord: baselineEntryOf(r), CriticalClass: true})
	}
	b, err := fimbaseline.NewBaseline(res)
	if err != nil {
		t.Fatal(err)
	}
	p.ProposalDigest, p.EntryCount = b.Digest().String(), uint32(b.Len())
	return p
}

// The executor without an approved digest answers NONE; that is neither a
// match nor a mismatch.
func TestBaselineExecutorWithoutDigestIsNone(t *testing.T) {
	r := newBaselineRig(t)
	if _, err := r.sync.recordApprovedProposal(testContext(t), fimHost, renderInitial(t, scanRecords(30, nil))); err != nil {
		t.Fatal(err)
	}
	mustCompare(t, r, baselineNone)
	if f := r.tamper(t); len(f) != 0 {
		t.Fatalf("tamper findings: %v", f)
	}
	if !strings.Contains(r.logs.String(), baselineNoneMsg) {
		t.Fatalf("none not logged:\n%s", r.logs)
	}
}

// An executor that is not connected is "not available", never a mismatch,
// and the stored list stays.
func TestBaselineExecutorNotConnectedIsUnavailable(t *testing.T) {
	r := newBaselineRig(t)
	if _, err := r.sync.recordApprovedProposal(testContext(t), fimHost, renderInitial(t, scanRecords(5, nil))); err != nil {
		t.Fatal(err)
	}
	logs := &lockedBuffer{}
	b, err := newBaselineSync(r.sdb, new(lazyExecutor), slog.New(slog.NewTextHandler(logs, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := b.compareHost(testContext(t), fimHost)
	if err != nil || out != baselineUnavailable {
		t.Fatalf("compare: %q, %v; want unavailable", out, err)
	}
	if s := logs.String(); !strings.Contains(s, baselineUnavailableMsg) || strings.Contains(s, baselineMismatchMsg) {
		t.Fatalf("log:\n%s", s)
	}
	due := map[string]bool{fimHost: true}
	b.tick(testContext(t), due, newScanWatch(time.Now().Unix()))
	if !due[fimHost] {
		t.Fatal("an unavailable host was dropped from the due set")
	}
	if len(storedRows(t, r.sdb)) != 5 {
		t.Fatal("stored list changed")
	}
}

// A rendering that is malformed, has no usable executor digest, or names
// another entry count than its list is refused and stores nothing. (A
// well-formed digest is not compared with the list here: see
// TestBaselineRecordStoresTheExecutorDigestAsRendered.)
func TestBaselineRecordRefusesAListThatIsNotTheApprovedOne(t *testing.T) {
	r := newBaselineRig(t)
	ctx := testContext(t)
	cases := map[string]func(p *pb.BaselineProposal){
		"no digest":       func(p *pb.BaselineProposal) { p.ProposalDigest = "" },
		"zero digest":     func(p *pb.BaselineProposal) { p.ProposalDigest = strings.Repeat("0", 64) },
		"short digest":    func(p *pb.BaselineProposal) { p.ProposalDigest = strings.Repeat("b", 62) },
		"upper digest":    func(p *pb.BaselineProposal) { p.ProposalDigest = strings.Repeat("B", 64) },
		"non-hex digest":  func(p *pb.BaselineProposal) { p.ProposalDigest = strings.Repeat("g", 64) },
		"count":           func(p *pb.BaselineProposal) { p.EntryCount++ },
		"count too small": func(p *pb.BaselineProposal) { p.EntryCount-- },
		"other host":      func(p *pb.BaselineProposal) { p.HostId = "otherhost" },
		"not added":       func(p *pb.BaselineProposal) { p.Entries[0].Change = pb.BaselineChange_BASELINE_CHANGE_CHANGED },
		"path differs":    func(p *pb.BaselineProposal) { p.Entries[1].NewRecord.Path = []byte("/etc/other") },
		"hash kind":       func(p *pb.BaselineProposal) { p.Entries[2].NewRecord.HashKind = 9 },
		"short hash":      func(p *pb.BaselineProposal) { p.Entries[2].NewRecord.HashSum = []byte{1} },
		"entry type":      func(p *pb.BaselineProposal) { p.Entries[3].NewRecord.Type = 0 },
		"no record":       func(p *pb.BaselineProposal) { p.Entries[3].NewRecord = nil },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			p := renderInitial(t, scanRecords(8, nil))
			mut(p)
			if _, err := r.sync.recordApprovedProposal(ctx, fimHost, p); !errors.Is(err, errBaselineNotAsApproved) {
				t.Fatalf("record: %v, want errBaselineNotAsApproved", err)
			}
			if _, err := r.sync.store.GetApproved(ctx, r.hostID(t)); !errors.Is(err, fimstore.ErrNoBaseline) {
				t.Fatalf("baseline stored: %v", err)
			}
			if n := len(storedRows(t, r.sdb)); n != 0 {
				t.Fatalf("%d list rows stored", n)
			}
		})
	}
}

// The server stores the digest the executor rendered and does not hash the
// list: a list that does not hash to it is stored as rendered, and the
// executor reports it as a mismatch when the server sends it (the server
// holds no digest check of its own any more).
func TestBaselineRecordStoresTheExecutorDigestAsRendered(t *testing.T) {
	r := newBaselineRig(t)
	ctx := testContext(t)
	p := renderInitial(t, scanRecords(8, nil))
	named := strings.Repeat("b", 64)
	if p.ProposalDigest == named {
		t.Fatal("test digest equals the list hash")
	}
	p.ProposalDigest = named
	a, err := r.sync.recordApprovedProposal(ctx, fimHost, p)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if a.Digest.String() != named || a.Entries != 8 || a.Version != 1 {
		t.Fatalf("stored %+v, want the executor's digest %s", a, named)
	}
	cur, err := r.sync.store.GetApproved(ctx, r.hostID(t))
	if err != nil || cur.Digest.String() != named {
		t.Fatalf("stored digest %v, %v; want %s", cur.Digest, err, named)
	}
	if n := len(storedRows(t, r.sdb)); n != 8 {
		t.Fatalf("%d list rows stored, want 8", n)
	}
}

// A non-initial rendering must apply to the stored list: an old record
// that is not the stored one is refused and nothing is replaced.
func TestBaselineRecordRefusesAProposalOnAnotherList(t *testing.T) {
	r := newBaselineRig(t)
	ctx := testContext(t)
	approved := r.approveInitial(t, scanRecords(10, nil))
	other := baselineEntryOf(fimscan.Record{Path: []byte("/etc/fim/f003"), Type: fimscan.TypeFile, Size: 1, Mode: 0o644,
		Hash: fimscan.Hash{Kind: fimscan.HashKeyed}})
	p := &pb.BaselineProposal{HostId: fimHost, ProposalDigest: strings.Repeat("c", 64), EntryCount: 10, Entries: []*pb.BaselineProposalEntry{{
		Path: []byte("/etc/fim/f003"), Change: pb.BaselineChange_BASELINE_CHANGE_CHANGED, OldRecord: other, NewRecord: other,
	}}}
	if _, err := r.sync.recordApprovedProposal(ctx, fimHost, p); !errors.Is(err, errBaselineNotAsApproved) {
		t.Fatalf("record: %v, want errBaselineNotAsApproved", err)
	}
	p.Initial = true
	if _, err := r.sync.recordApprovedProposal(ctx, fimHost, p); !errors.Is(err, errBaselineNotAsApproved) {
		t.Fatalf("initial over a stored list: %v, want errBaselineNotAsApproved", err)
	}
	cur, err := r.sync.store.GetApproved(ctx, r.hostID(t))
	if err != nil || cur.Digest != approved.Digest {
		t.Fatalf("stored baseline changed: %v", err)
	}
}

// baselineRecorder answers every comparison with res and records the hosts.
type baselineRecorder struct {
	mu    sync.Mutex
	hosts []string
	res   pb.BaselineDigestComparison
	err   error
}

func (s *baselineRecorder) SendBaselineList(_ context.Context, h *pb.CompareBaselineListHeader, _ []*pb.BaselineListMount, entries executorclient.BaselineListEntries) (pb.BaselineDigestComparison, error) {
	s.mu.Lock()
	s.hosts = append(s.hosts, h.GetHostId())
	s.mu.Unlock()
	if err := entries(func(*pb.BaselineListEntry) error { return nil }); err != nil {
		return 0, err
	}
	return s.res, s.err
}

func (s *baselineRecorder) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.hosts...)
}

func insertScanRun(t *testing.T, db *sql.DB, n int, action, host, class string, finished int64) {
	t.Helper()
	id := fmt.Sprintf("00000000-0000-4000-9000-%012d", n)
	if _, err := db.Exec(`INSERT INTO executions (id, action_id, module_version, artifact_sha256, risk, state, durable, timeout_s, created_by, created_at, finished_at)
		VALUES (?, ?, '1.0.0', ?, 'low', 'finished', 1, 2400, 'lease', ?, ?)`, id, action, strings.Repeat("0", 64), finished-60, finished); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO execution_hosts (execution_id, host_id, fingerprint, credential_ref, endpoints, state, class, started_at, finished_at)
		VALUES (?, ?, 'SHA256:x', 'ref', '[]', 'finished', ?, ?, ?)`, id, host, class, finished-60, finished); err != nil {
		t.Fatal(err)
	}
}

// The start compares every stored list once; afterwards a host is compared
// again only after a successful fim.scan run that finished since the last
// tick. Failed runs and other actions do not trigger a comparison.
func TestBaselineComparedAtStartAndAfterEachScan(t *testing.T) {
	sdb := openBaselineServerDB(t)
	if _, err := sdb.Exec(`INSERT INTO hosts (name, created_at, updated_at) VALUES ('otherhost', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	send := &baselineRecorder{res: pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH}
	b, err := newBaselineSync(sdb, send, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := testContext(t)
	storeEmptyLists(t, b, fimHost, "otherhost")

	start := int64(1_800_000_000)
	due, err := b.storedHosts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	w := newScanWatch(start)
	b.tick(ctx, due, w)
	if got := send.seen(); len(got) != 2 || len(due) != 0 || w.since != start {
		t.Fatalf("start: compared %v, due %v, since %d", got, due, w.since)
	}

	insertScanRun(t, sdb, 1, permit.FimScanActionID, fimHost, "success", start+30)
	insertScanRun(t, sdb, 2, permit.FimScanActionID, "otherhost", "failure", start+40)
	insertScanRun(t, sdb, 3, "package.list_installed", "otherhost", "success", start+50)
	b.tick(ctx, due, w)
	if got := send.seen(); len(got) != 3 || got[2] != fimHost || w.since != start+30 {
		t.Fatalf("after scan: compared %v, since %d", got, w.since)
	}
	b.tick(ctx, due, w)
	if got := send.seen(); len(got) != 3 || w.since != start+30 {
		t.Fatalf("no new scan: compared %v, since %d", got, w.since)
	}
}

// storeEmptyLists stores an approved empty list for each host.
func storeEmptyLists(t *testing.T, b *baselineSync, hosts ...string) {
	t.Helper()
	ctx := testContext(t)
	for _, h := range hosts {
		id, err := b.hostRow(ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := storeAsExecutorApproved(ctx, b, id, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
}

// storeAsExecutorApproved stores recs as the approved list of id with the
// digest the executor would name for it (computed here in the test, as the
// executor computes it), replacing prev.
func storeAsExecutorApproved(ctx context.Context, b *baselineSync, id fimstore.HostID, prev *fimbaseline.Digest, recs []fimscan.Record) (fimstore.Approved, error) {
	res := &fimscan.Result{ProfileID: fimscan.DefaultProfileID, Mode: fimscan.ModeFull, Records: recs}
	base, err := fimbaseline.NewBaseline(res)
	if err != nil {
		return fimstore.Approved{}, err
	}
	return b.store.RecordApproved(ctx, id, fimstore.ExecutorApproval{Previous: prev, Digest: base.Digest(), Entries: base.Len(), List: res})
}

// A fim.scan run committed after a tick whose finish time is at or below
// the latest one already seen (the same second, or a concurrent execution
// that committed later) still triggers a comparison, exactly once. A run
// that finished before the overlap window is not looked at again.
func TestBaselineLateCommittedScanIsCompared(t *testing.T) {
	sdb := openBaselineServerDB(t)
	if _, err := sdb.Exec(`INSERT INTO hosts (name, created_at, updated_at) VALUES ('otherhost', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	send := &baselineRecorder{res: pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH}
	b, err := newBaselineSync(sdb, send, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := testContext(t)
	storeEmptyLists(t, b, fimHost, "otherhost")
	start := int64(1_800_000_000)
	w := newScanWatch(start)
	due := map[string]bool{}

	insertScanRun(t, sdb, 1, permit.FimScanActionID, fimHost, "success", start+30)
	b.tick(ctx, due, w)
	if got := send.seen(); len(got) != 1 || got[0] != fimHost {
		t.Fatalf("first scan: compared %v", got)
	}

	// Committed after the tick: the same second as the seen run, and an
	// earlier finish time inside the overlap window.
	insertScanRun(t, sdb, 2, permit.FimScanActionID, "otherhost", "success", start+30)
	insertScanRun(t, sdb, 3, permit.FimScanActionID, fimHost, "success", start+10)
	b.tick(ctx, due, w)
	if got := send.seen(); len(got) != 3 || got[1] != fimHost || got[2] != "otherhost" {
		t.Fatalf("late scans: compared %v", got)
	}
	b.tick(ctx, due, w)
	if got := send.seen(); len(got) != 3 {
		t.Fatalf("seen runs compared again: %v", got)
	}

	// Older than the overlap window behind the latest seen finish time.
	insertScanRun(t, sdb, 4, permit.FimScanActionID, fimHost, "success", start+30-baselineScanOverlap-1)
	b.tick(ctx, due, w)
	if got := send.seen(); len(got) != 3 {
		t.Fatalf("run before the window compared: %v", got)
	}
	for k := range w.seen {
		if k.finishedAt < w.since-baselineScanOverlap {
			t.Fatalf("seen set keeps a run before the window: %+v", k)
		}
	}
}

// baselineSwapper approves another list for the host after the header was
// built and before the entries are streamed, as a concurrent approval would.
type baselineSwapper struct {
	t        *testing.T
	b        *baselineSync
	recs     []fimscan.Record
	streamd  int
	abortErr error
}

func (s *baselineSwapper) SendBaselineList(ctx context.Context, h *pb.CompareBaselineListHeader, _ []*pb.BaselineListMount, entries executorclient.BaselineListEntries) (pb.BaselineDigestComparison, error) {
	id, err := s.b.hostRow(ctx, h.GetHostId())
	if err != nil {
		s.t.Fatal(err)
	}
	cur, err := s.b.store.GetApproved(ctx, id)
	if err != nil {
		s.t.Fatal(err)
	}
	prev := cur.Digest
	if _, err := storeAsExecutorApproved(ctx, s.b, id, &prev, s.recs); err != nil {
		s.t.Fatal(err)
	}
	s.abortErr = entries(func(*pb.BaselineListEntry) error { s.streamd++; return nil })
	if s.abortErr != nil {
		// The real client cancels the stream; the executor never judges it.
		return 0, fmt.Errorf("send baseline list: %w", s.abortErr)
	}
	return pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH, nil
}

func fimRecords(n int, size int64) []fimscan.Record {
	out := make([]fimscan.Record, 0, n)
	for i := range n {
		p := fmt.Appendf(nil, "/etc/fim/f%03d", i)
		out = append(out, fimscan.Record{Path: p, Type: fimscan.TypeFile, Size: size, Mode: 0o644, Inode: uint64(i + 1),
			Hash: fimscan.Hash{Kind: fimscan.HashKeyed, Sum: sha256.Sum256(fmt.Appendf(nil, "%s:%d", p, size))}})
	}
	return out
}

// An approval that lands between building the header and streaming the
// entries aborts the stream before the executor judges it (more or fewer
// entries than the header declares, or the same count but another list) and
// leaves the host due for the next tick; it is neither a mismatch nor an
// error, and the new list stays stored.
func TestBaselineListChangedDuringComparisonIsRetried(t *testing.T) {
	cases := map[string][]fimscan.Record{
		"more entries":  fimRecords(9, 1),
		"fewer entries": fimRecords(2, 1),
		"same count":    fimRecords(5, 2),
	}
	for name, recs := range cases {
		t.Run(name, func(t *testing.T) {
			sdb := openBaselineServerDB(t)
			logs := &lockedBuffer{}
			swap := &baselineSwapper{t: t, recs: recs}
			b, err := newBaselineSync(sdb, swap, slog.New(slog.NewTextHandler(logs, nil)), nil)
			if err != nil {
				t.Fatal(err)
			}
			swap.b = b
			ctx := testContext(t)
			id, err := b.hostRow(ctx, fimHost)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := storeAsExecutorApproved(ctx, b, id, nil, fimRecords(5, 1)); err != nil {
				t.Fatal(err)
			}
			out, err := b.compareHost(ctx, fimHost)
			if err != nil || out != baselineChanged {
				t.Fatalf("compare: %q, %v; want %q", out, err, baselineChanged)
			}
			if !errors.Is(swap.abortErr, errBaselineListChanged) {
				t.Fatalf("stream not aborted: %v", swap.abortErr)
			}
			if swap.streamd > 5 {
				t.Fatalf("streamed %d entries past the header's 5", swap.streamd)
			}
			if s := logs.String(); !strings.Contains(s, baselineChangedMsg) || strings.Contains(s, baselineMismatchMsg) || strings.Contains(s, baselineErrorMsg) {
				t.Fatalf("log:\n%s", s)
			}
			cur, err := b.store.GetApproved(ctx, id)
			if err != nil || cur.Entries != len(recs) {
				t.Fatalf("stored list: %+v, %v", cur, err)
			}
			due := map[string]bool{fimHost: true}
			send := &baselineRecorder{res: pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH}
			b.exec = send
			b.tick(ctx, due, newScanWatch(time.Now().Unix()))
			if got := send.seen(); len(got) != 1 || len(due) != 0 {
				t.Fatalf("retry: compared %v, due %v", got, due)
			}
		})
	}
}

// A run loop that is cancelled returns.
func TestBaselineRunStopsWithContext(t *testing.T) {
	sdb := openBaselineServerDB(t)
	b, err := newBaselineSync(sdb, &baselineRecorder{}, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { b.run(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("run did not stop")
	}
}
