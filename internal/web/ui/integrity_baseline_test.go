// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Tests of the I2 baseline approval page (ADR 0015 D7, IG-06) over real
// HTTP with an executor stand-in: the page shows the executor's digest and
// entries; the server's requests name host and paths only, never a record
// value or a digest; a refused approval (stale previous digest) is shown
// and changes nothing; critical-class proposals get no approve button;
// paths stay text; non-admins are refused; an unreachable executor is
// "not available".

package ui_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
)

const (
	ibHost   = "web01"
	ibDigest = "6f1ed002ab5595859014ebf0951522d9f5a6ee8f1a0bb4e5b2a8e3bfa4e4c3d1"
	ibOpts   = `{"publicKey":{"challenge":"Y2hhbGxlbmdl","userVerification":"required"}}`
)

// ibExecutor is the executor stand-in. It records every request.
type ibExecutor struct {
	mu        sync.Mutex
	propose   *pb.ProposeBaselineResponse
	proposeEr error
	pending   []*pb.BaselineProposal
	pendingEr error
	commitEr  error
	requests  []proto.Message
}

func (f *ibExecutor) record(m proto.Message) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, proto.Clone(m))
}

func (f *ibExecutor) seen() []proto.Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]proto.Message(nil), f.requests...)
}

func (f *ibExecutor) ProposeBaseline(_ context.Context, in *pb.ProposeBaselineRequest, _ ...grpc.CallOption) (*pb.ProposeBaselineResponse, error) {
	f.record(in)
	if f.proposeEr != nil {
		return nil, f.proposeEr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending = []*pb.BaselineProposal{listing(f.propose.GetProposal())}
	return f.propose, nil
}

func (f *ibExecutor) ListPendingBaselines(_ context.Context, in *pb.ListPendingBaselinesRequest, _ ...grpc.CallOption) (*pb.ListPendingBaselinesResponse, error) {
	f.record(in)
	if f.pendingEr != nil {
		return nil, f.pendingEr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return &pb.ListPendingBaselinesResponse{Proposals: f.pending}, nil
}

func (f *ibExecutor) CommitBaselineProposal(_ context.Context, in *pb.CommitBaselineProposalRequest, _ ...grpc.CallOption) (*pb.CommitBaselineProposalResponse, error) {
	f.record(in)
	if f.commitEr != nil {
		return nil, f.commitEr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending = nil
	return &pb.CommitBaselineProposalResponse{HostId: in.GetHostId()}, nil
}

// listing is p as ListPendingBaselines lists it: without entries.
func listing(p *pb.BaselineProposal) *pb.BaselineProposal {
	c := proto.Clone(p).(*pb.BaselineProposal)
	c.Entries = nil
	return c
}

// ibProposal is a browser-approvable proposal with one changed entry.
func ibProposal(path string) *pb.ProposeBaselineResponse {
	now := time.Now()
	old := &pb.BaselineListEntry{Path: []byte(path), Type: pb.BaselineEntryType_BASELINE_ENTRY_TYPE_FILE, Size: 10, Mode: 0o644,
		HashKind: pb.BaselineHashKind_BASELINE_HASH_KIND_KEYED, HashSum: make([]byte, 32)}
	nw := proto.Clone(old).(*pb.BaselineListEntry)
	nw.Size = 11
	nw.HashSum[0] = 1
	return &pb.ProposeBaselineResponse{
		Proposal: &pb.BaselineProposal{HostId: ibHost, ProposalDigest: ibDigest, RunId: "00000000-0000-4000-8000-000000000001",
			CreatedUnix: now.Unix(), ExpiryUnix: now.Add(time.Hour).Unix(), EntryCount: 5,
			Entries: []*pb.BaselineProposalEntry{{Path: []byte(path), Change: pb.BaselineChange_BASELINE_CHANGE_CHANGED, OldRecord: old, NewRecord: nw}}},
		Challenge: []byte("challenge"), ChallengeExpiryUnix: now.Add(5 * time.Minute).Unix(), RequestOptionsJson: []byte(ibOpts),
	}
}

type ibRig struct {
	exec     *ibExecutor
	srv      *httptest.Server
	admin    bool
	mu       sync.Mutex
	approved []*pb.BaselineProposal
	// noList makes the server hold no approved list for the host;
	// approveEr is what the Approved callback returns.
	noList    bool
	approveEr error
	logs      bytes.Buffer
}

func (r *ibRig) setNoList(v bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.noList = v
}

func (r *ibRig) logText() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.logs.String()
}

// ibLogWriter writes into the rig's log buffer under its lock.
type ibLogWriter struct{ r *ibRig }

func (w ibLogWriter) Write(p []byte) (int, error) {
	w.r.mu.Lock()
	defer w.r.mu.Unlock()
	return w.r.logs.Write(p)
}

func newIBRig(t *testing.T, exec *ibExecutor) *ibRig {
	t.Helper()
	rig := &ibRig{exec: exec, admin: true}
	page, err := ui.NewIntegrityBaseline(ui.IntegrityBaselineOptions{
		Executor: exec,
		Hosts: func(context.Context) ([]ui.IntegrityBaselineHost, error) {
			rig.mu.Lock()
			defer rig.mu.Unlock()
			if rig.noList {
				return []ui.IntegrityBaselineHost{{ID: ibHost, NoServerList: true}}, nil
			}
			return []ui.IntegrityBaselineHost{{ID: ibHost, Comparison: ui.IntegrityComparisonMatch, ComparedAt: time.Now()}}, nil
		},
		ServerList: func(_ context.Context, host string) (bool, error) {
			rig.mu.Lock()
			defer rig.mu.Unlock()
			return !rig.noList, nil
		},
		Approved: func(_ context.Context, host string, p *pb.BaselineProposal) error {
			rig.mu.Lock()
			defer rig.mu.Unlock()
			rig.approved = append(rig.approved, p)
			return rig.approveEr
		},
		Authorize: func(*http.Request) bool { return rig.admin },
		Log:       slog.New(slog.NewTextHandler(ibLogWriter{rig}, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	page.Register(mux)
	rig.srv = httptest.NewServer(mux)
	t.Cleanup(rig.srv.Close)
	return rig
}

func (r *ibRig) do(t *testing.T, method, path, ctype, body string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, r.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	// Redirects are not followed: the tests check them.
	c := *r.srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(b)
}

// postPropose posts the propose form. A successful proposal answers 303
// to the host page (Post/Redirect/Get), which postPropose then reads, as
// formpost.js does; the returned code is the POST's.
func (r *ibRig) postPropose(t *testing.T, form string) (int, string) {
	t.Helper()
	code, hdr, body := r.do(t, http.MethodPost, "/integrity/host/"+ibHost+"/propose", "application/x-www-form-urlencoded", form)
	if code != http.StatusSeeOther {
		if strings.Contains(body, "<html") || !strings.HasPrefix(hdr.Get("Content-Type"), "text/plain") {
			t.Errorf("a refused proposal is answered as %q, want plain text for formpost.js", hdr.Get("Content-Type"))
		}
		return code, body
	}
	if loc := hdr.Get("Location"); loc != "/integrity/host/"+ibHost {
		t.Fatalf("propose redirects to %q, want the host page", loc)
	}
	gc, _, page := r.do(t, http.MethodGet, "/integrity/host/"+ibHost, "", "")
	if gc != http.StatusOK {
		t.Fatalf("host page after propose: %d", gc)
	}
	return code, page
}

func (r *ibRig) propose(t *testing.T, paths string) (int, string) {
	t.Helper()
	return r.postPropose(t, url.Values{"paths": {paths}}.Encode())
}

func (r *ibRig) approve(t *testing.T) (int, string) {
	t.Helper()
	code, _, body := r.do(t, http.MethodPost, "/integrity/host/"+ibHost+"/approve", "application/json",
		`{"assertion":{"id":"cred","type":"public-key"}}`)
	return code, body
}

func (r *ibRig) approvedCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.approved)
}

// setFields returns the names of the populated fields of m.
func setFields(m proto.Message) []string {
	var out []string
	m.ProtoReflect().Range(func(fd protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
		out = append(out, string(fd.Name()))
		return true
	})
	return out
}

// assertRequestsNameOnly fails when any request of the page carries more
// than the host, path names, the initial flag and the relayed assertion:
// no record value, no list and no digest.
func assertRequestsNameOnly(t *testing.T, reqs []proto.Message) {
	t.Helper()
	allowed := map[string]bool{"host_id": true, "paths": true, "initial": true, "assertion_json": true}
	for _, m := range reqs {
		for _, f := range setFields(m) {
			if !allowed[f] {
				t.Errorf("%T carries field %s; the server must only name host and paths", m, f)
			}
		}
		if strings.Contains(string(mustMarshal(t, m)), ibDigest) {
			t.Errorf("%T carries the proposal digest", m)
		}
	}
}

func mustMarshal(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestIntegrityBaselinePageShowsExecutorDigestAndNamesOnlyPaths(t *testing.T) {
	exec := &ibExecutor{propose: ibProposal("/etc/hosts")}
	rig := newIBRig(t, exec)
	code, hdr, _ := rig.do(t, http.MethodPost, "/integrity/host/"+ibHost+"/propose", "application/x-www-form-urlencoded",
		url.Values{"paths": {"/etc/hosts\r\n/etc/hosts\n\n"}}.Encode())
	if code != http.StatusSeeOther || hdr.Get("Location") != "/integrity/host/"+ibHost {
		t.Fatalf("propose: %d to %q, want 303 to the host page", code, hdr.Get("Location"))
	}
	code, hdr, body := rig.do(t, http.MethodGet, "/integrity/host/"+ibHost, "", "")
	if code != http.StatusOK {
		t.Fatalf("host page after propose: %d", code)
	}
	if !strings.Contains(body, `action="/integrity/host/web01/propose" id="baseline-propose" data-fetch`) || !strings.Contains(body, `src="/static/formpost.js"`) {
		t.Error("the propose form is not posted by formpost.js (a plain form post sends Origin: null)")
	}
	if !strings.Contains(body, ibDigest) {
		t.Error("the page does not show the executor's digest")
	}
	if !strings.Contains(body, `id="baseline-approve"`) || !strings.Contains(body, `data-approve="/integrity/host/web01/approve"`) {
		t.Error("an approvable proposal has no approve button")
	}
	if !strings.Contains(body, "keyed:01") {
		t.Error("the page does not show the executor's new record")
	}
	if got := hdr.Get("Content-Security-Policy"); !strings.Contains(got, "script-src 'self'") || strings.Contains(got, "unsafe-inline") {
		t.Errorf("CSP %q", got)
	}
	if strings.Contains(body, "<script>") {
		t.Error("the page carries an inline script")
	}
	// The POST asked the executor once; the GET after the redirect only
	// lists its pending proposal.
	reqs := exec.seen()
	if len(reqs) != 2 {
		t.Fatalf("requests %d, want 2", len(reqs))
	}
	p, ok := reqs[0].(*pb.ProposeBaselineRequest)
	if !ok || p.GetHostId() != ibHost || len(p.GetPaths()) != 1 || string(p.GetPaths()[0]) != "/etc/hosts" || p.GetInitial() {
		t.Fatalf("propose request %v", reqs[0])
	}
	if _, ok := reqs[1].(*pb.ListPendingBaselinesRequest); !ok {
		t.Fatalf("second request %T, want the pending listing", reqs[1])
	}

	// The host page shows the held proposal in full with its button.
	code, _, body = rig.do(t, http.MethodGet, "/integrity/host/"+ibHost, "", "")
	if code != http.StatusOK || !strings.Contains(body, ibDigest) || !strings.Contains(body, `id="baseline-approve"`) {
		t.Fatalf("host page: %d", code)
	}
	code, body = rig.approve(t)
	if code != http.StatusOK || !strings.Contains(body, ibDigest) {
		t.Fatalf("approve: %d %s", code, body)
	}
	if rig.approvedCount() != 1 {
		t.Fatalf("approved callbacks %d, want 1", rig.approvedCount())
	}
	_, _, body = rig.do(t, http.MethodGet, "/integrity", "", "")
	if !strings.Contains(body, "<code>"+ibDigest+"</code>") {
		t.Error("the overview does not show the approved digest")
	}
	assertRequestsNameOnly(t, exec.seen())
}

func TestIntegrityBaselineStalePreviousDigestIsShownAsRefusal(t *testing.T) {
	exec := &ibExecutor{propose: ibProposal("/etc/hosts"),
		commitEr: status.Error(codes.FailedPrecondition, "commit baseline proposal: the approved digest is no longer the proposal's previous digest")}
	rig := newIBRig(t, exec)
	if code, body := rig.propose(t, "/etc/hosts"); code != http.StatusSeeOther {
		t.Fatalf("propose: %d %s", code, body)
	}
	code, body := rig.approve(t)
	if code != http.StatusConflict || !strings.Contains(body, "refused") || !strings.Contains(body, "previous digest") || !strings.Contains(body, "Nothing was approved") {
		t.Fatalf("approve: %d %s", code, body)
	}
	if rig.approvedCount() != 0 {
		t.Fatal("a refused approval was recorded")
	}
	_, _, body = rig.do(t, http.MethodGet, "/integrity", "", "")
	if strings.Contains(body, "<code>"+ibDigest+"</code></td>\n        <td>") {
		t.Error("a refused approval shows as approved")
	}
	if !strings.Contains(body, "not disclosed to the server") {
		t.Error("the approved digest changed after a refusal")
	}
	assertRequestsNameOnly(t, exec.seen())
}

func TestIntegrityBaselineChangedPendingProposalIsNotCommitted(t *testing.T) {
	exec := &ibExecutor{propose: ibProposal("/etc/hosts")}
	rig := newIBRig(t, exec)
	if code, body := rig.propose(t, "/etc/hosts"); code != http.StatusSeeOther {
		t.Fatalf("propose: %d %s", code, body)
	}
	other := listing(exec.propose.GetProposal())
	other.ProposalDigest = strings.Repeat("a", 64)
	exec.mu.Lock()
	exec.pending = []*pb.BaselineProposal{other}
	exec.mu.Unlock()
	if code, body := rig.approve(t); code != http.StatusConflict {
		t.Fatalf("approve: %d %s", code, body)
	}
	for _, m := range exec.seen() {
		if _, ok := m.(*pb.CommitBaselineProposalRequest); ok {
			t.Fatal("the assertion was relayed for a proposal the admin did not see")
		}
	}
}

func TestIntegrityBaselinePathIsEscaped(t *testing.T) {
	exec := &ibExecutor{propose: ibProposal("/etc/<script>alert(1)</script>\x1b[31m")}
	rig := newIBRig(t, exec)
	code, body := rig.propose(t, "/etc/x")
	if code != http.StatusSeeOther {
		t.Fatalf("propose: %d %s", code, body)
	}
	if strings.Contains(body, "<script>alert") {
		t.Fatal("a host path reached the page as markup")
	}
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;\\x1b[31m") {
		t.Error("the path is not shown in its escaped display form")
	}
}

func TestIntegrityBaselineNonAdminIsRefused(t *testing.T) {
	exec := &ibExecutor{propose: ibProposal("/etc/hosts")}
	rig := newIBRig(t, exec)
	rig.admin = false
	for _, c := range []struct{ method, path, ctype, body string }{
		{http.MethodGet, "/integrity", "", ""},
		{http.MethodGet, "/integrity/host/" + ibHost, "", ""},
		{http.MethodPost, "/integrity/host/" + ibHost + "/propose", "application/x-www-form-urlencoded", "paths=%2Fetc%2Fhosts"},
		{http.MethodPost, "/integrity/host/" + ibHost + "/approve", "application/json", `{"assertion":{}}`},
	} {
		if code, _, _ := rig.do(t, c.method, c.path, c.ctype, c.body); code != http.StatusForbidden {
			t.Errorf("%s %s: %d, want 403", c.method, c.path, code)
		}
	}
	if n := len(exec.seen()); n != 0 {
		t.Fatalf("a refused request reached the executor (%d calls)", n)
	}
}

// TestIntegrityBaselineCriticalClassHasNoApproveButton: each critical
// signal of the executor's rendering on its own suppresses the approve
// button and points to the CLI. Only the "all" case sets CliOnly, so a
// page that trusted CliOnly alone fails the other cases.
func TestIntegrityBaselineCriticalClassHasNoApproveButton(t *testing.T) {
	for _, c := range []struct {
		name           string
		cliOnly, entry bool
		count          uint32
	}{
		{name: "entry count only", count: 1},
		{name: "entry flag only", entry: true},
		{name: "all", cliOnly: true, entry: true, count: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			resp := ibProposal("/etc/ssh/sshd_config")
			resp.Proposal.CliOnly = c.cliOnly
			resp.Proposal.CriticalClassEntryCount = c.count
			resp.Proposal.Entries[0].CriticalClass = c.entry
			exec := &ibExecutor{propose: resp}
			rig := newIBRig(t, exec)
			code, body := rig.propose(t, "/etc/ssh/sshd_config")
			if code != http.StatusSeeOther {
				t.Fatalf("propose: %d %s", code, body)
			}
			if strings.Contains(body, `id="baseline-approve"`) || strings.Contains(body, "data-options") {
				t.Fatal("a critical-class proposal has an approve button")
			}
			if !strings.Contains(body, `id="baseline-cli-only"`) || !strings.Contains(body, "nebula integrity approve "+ibHost+" "+ibDigest) {
				t.Error("the page does not point to nebula integrity approve")
			}
			if !strings.Contains(body, "/etc/ssh/sshd_config") {
				t.Error("the host page does not show the executor's entries of the proposal")
			}
			if code, _ := rig.approve(t); code != http.StatusConflict {
				t.Fatalf("approve of a critical-class proposal: %d, want 409", code)
			}
			for _, m := range exec.seen() {
				if _, ok := m.(*pb.CommitBaselineProposalRequest); ok {
					t.Fatal("a critical-class proposal was sent for browser approval")
				}
			}
		})
	}
}

// TestIntegrityBaselineSecretBearingHashIsNotShown: for a secret-bearing
// path the page says only whether the content changed, never the hash.
func TestIntegrityBaselineSecretBearingHashIsNotShown(t *testing.T) {
	secret := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	for _, c := range []struct {
		name     string
		old, new []byte
		want     []string
	}{
		{name: "changed", old: secret(0xab), new: secret(0xcd), want: []string{"content changed (secret-bearing path; hash not shown)"}},
		{name: "unchanged", old: secret(0xab), new: secret(0xab), want: []string{"content unchanged (secret-bearing path; hash not shown)"}},
		{name: "added", new: secret(0xcd), want: []string{"keyed content hash (secret-bearing path; not shown)"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			resp := ibProposal("/etc/shadow")
			e := resp.Proposal.Entries[0]
			e.NewRecord.SecretBearingPath = true
			e.NewRecord.HashSum = c.new
			if c.old == nil {
				e.OldRecord = nil
				e.Change = pb.BaselineChange_BASELINE_CHANGE_ADDED
			} else {
				e.OldRecord.SecretBearingPath = true
				e.OldRecord.HashSum = c.old
			}
			rig := newIBRig(t, &ibExecutor{propose: resp})
			code, body := rig.propose(t, "/etc/shadow")
			if code != http.StatusSeeOther {
				t.Fatalf("propose: %d %s", code, body)
			}
			for _, h := range [][]byte{c.old, c.new} {
				if h != nil && strings.Contains(body, hex.EncodeToString(h)) {
					t.Fatal("the content hash of a secret-bearing path is shown")
				}
			}
			for _, w := range c.want {
				if !strings.Contains(body, w) {
					t.Errorf("the page does not say %q", w)
				}
			}
		})
	}
}

func TestIntegrityBaselineInitialPointsToCLI(t *testing.T) {
	resp := ibProposal("/etc/hosts")
	resp.Proposal.Initial = true
	resp.Proposal.Entries = nil
	exec := &ibExecutor{propose: resp}
	rig := newIBRig(t, exec)
	code, body := rig.postPropose(t, "initial=1")
	if code != http.StatusSeeOther {
		t.Fatalf("propose: %d %s", code, body)
	}
	if strings.Contains(body, `id="baseline-approve"`) || !strings.Contains(body, "nebula integrity approve --initial "+ibHost+" "+ibDigest) {
		t.Fatal("an initial proposal must point to the CLI only")
	}
	p := exec.seen()[0].(*pb.ProposeBaselineRequest)
	if !p.GetInitial() || len(p.GetPaths()) != 0 {
		t.Fatalf("propose request %v", p)
	}
}

func TestIntegrityBaselineExecutorUnavailableIsNotAvailable(t *testing.T) {
	down := status.Error(codes.Unavailable, "executor not connected")
	exec := &ibExecutor{pendingEr: down, proposeEr: down}
	rig := newIBRig(t, exec)
	code, _, body := rig.do(t, http.MethodGet, "/integrity", "", "")
	if code != http.StatusOK || !strings.Contains(body, "not available") {
		t.Fatalf("overview: %d", code)
	}
	code, _, body = rig.do(t, http.MethodGet, "/integrity/host/"+ibHost, "", "")
	if code != http.StatusOK || !strings.Contains(body, "Executor not available") {
		t.Fatalf("host page: %d", code)
	}
	if code, body := rig.propose(t, "/etc/hosts"); code != http.StatusServiceUnavailable || !strings.Contains(body, "Executor not available") {
		t.Fatalf("propose: %d", code)
	}
}

func TestIntegrityBaselineRejectsMalformedPathsBeforeTheExecutor(t *testing.T) {
	exec := &ibExecutor{propose: ibProposal("/etc/hosts")}
	rig := newIBRig(t, exec)
	for _, paths := range []string{"etc/hosts", "", "/" + strings.Repeat("a", 5000), strings.Repeat("/p\n", 1) + "/a\x00b"} {
		if code, _ := rig.propose(t, paths); code != http.StatusBadRequest {
			t.Errorf("paths %q: %d, want 400", paths[:min(len(paths), 20)], code)
		}
	}
	var many strings.Builder
	for i := range 257 {
		many.WriteString("/p/" + strings.Repeat("x", i%7+1) + string(rune('a'+i%26)) + "/" + strings.Repeat("y", i) + "\n")
	}
	if code, _ := rig.propose(t, many.String()); code != http.StatusBadRequest {
		t.Errorf("257 paths: %d, want 400", code)
	}
	if n := len(exec.seen()); n != 0 {
		t.Fatalf("malformed requests reached the executor (%d calls)", n)
	}
	if code, _, _ := rig.do(t, http.MethodGet, "/integrity/host/..bad", "", ""); code != http.StatusNotFound {
		t.Errorf("malformed host: %d, want 404", code)
	}
}

func TestIntegrityBaselineApproveScriptIsServedAsScript(t *testing.T) {
	rig := newIBRig(t, &ibExecutor{})
	code, hdr, body := rig.do(t, http.MethodGet, "/integrity/approve.js", "", "")
	if code != http.StatusOK || !strings.Contains(hdr.Get("Content-Type"), "javascript") || !strings.Contains(body, "nebulaWebAuthn") {
		t.Fatalf("script: %d %q", code, hdr.Get("Content-Type"))
	}
}

// TestIntegrityBaselineWithoutServerListOffersNoBrowserApproval: when the
// server holds no approved list for the host (the initial baseline and CLI
// approvals are not recorded on the server; designfragen #12), the page
// says so, offers no approve button and refuses an approval before it
// reaches the executor: no approval past the server's list.
func TestIntegrityBaselineWithoutServerListOffersNoBrowserApproval(t *testing.T) {
	exec := &ibExecutor{propose: ibProposal("/etc/hosts")}
	rig := newIBRig(t, exec)
	rig.setNoList(true)
	code, body := rig.propose(t, "/etc/hosts")
	if code != http.StatusSeeOther {
		t.Fatalf("propose: %d %s", code, body)
	}
	if !strings.Contains(body, ibDigest) {
		t.Error("the page does not show the executor's proposal")
	}
	if strings.Contains(body, `id="baseline-approve"`) || strings.Contains(body, "data-options") {
		t.Fatal("an approve button is offered although the server holds no list")
	}
	if !strings.Contains(body, `id="baseline-no-server-list"`) || !strings.Contains(body, "designfragen #12") {
		t.Error("the host page does not say that the server holds no approved list")
	}
	code, body = rig.approve(t)
	if code != http.StatusConflict || !strings.Contains(body, "holds no approved list") || strings.Contains(body, "record_error") {
		t.Fatalf("approve without a server list: %d %s", code, body)
	}
	for _, m := range exec.seen() {
		if _, ok := m.(*pb.CommitBaselineProposalRequest); ok {
			t.Fatal("an approval without a server list reached the executor")
		}
	}
	if rig.approvedCount() != 0 {
		t.Fatal("the Approved callback ran without an approval")
	}
	_, _, body = rig.do(t, http.MethodGet, "/integrity", "", "")
	if !strings.Contains(body, "server holds no approved list") {
		t.Error("the overview does not say that the server holds no approved list")
	}
	assertRequestsNameOnly(t, exec.seen())
}

// TestIntegrityBaselineApprovedWithoutServerListIsNotARecordError: if the
// server's list is missing when the approval is recorded, the answer names
// that state honestly, not as a failure to store the list.
func TestIntegrityBaselineApprovedWithoutServerListIsNotARecordError(t *testing.T) {
	exec := &ibExecutor{propose: ibProposal("/etc/hosts")}
	rig := newIBRig(t, exec)
	rig.approveEr = fmt.Errorf("record baseline of %s: %w", ibHost, ui.ErrIntegrityNoServerList)
	if code, body := rig.propose(t, "/etc/hosts"); code != http.StatusSeeOther {
		t.Fatalf("propose: %d %s", code, body)
	}
	code, body := rig.approve(t)
	if code != http.StatusOK || strings.Contains(body, "record_error") || !strings.Contains(body, "server_list") || !strings.Contains(body, "designfragen #12") {
		t.Fatalf("approve: %d %s", code, body)
	}
	if l := rig.logText(); !strings.Contains(l, "kind=integrity_baseline_approved") || !strings.Contains(l, "server_list=none") {
		t.Errorf("the approval is not audited with the server list state: %s", l)
	}
}

// TestIntegrityBaselineRecordFailureIsAudited: a failure to store the
// approved list is logged, and the approval's audit event says that the
// list was not stored.
func TestIntegrityBaselineRecordFailureIsAudited(t *testing.T) {
	exec := &ibExecutor{propose: ibProposal("/etc/hosts")}
	rig := newIBRig(t, exec)
	rig.approveEr = errors.New("database is locked")
	if code, body := rig.propose(t, "/etc/hosts"); code != http.StatusSeeOther {
		t.Fatalf("propose: %d %s", code, body)
	}
	code, body := rig.approve(t)
	if code != http.StatusOK || !strings.Contains(body, "record_error") {
		t.Fatalf("approve: %d %s", code, body)
	}
	l := rig.logText()
	if !strings.Contains(l, "record approved list") || !strings.Contains(l, "kind=integrity_baseline_approved") || !strings.Contains(l, "server_list=not_stored") {
		t.Errorf("the record failure is not logged and audited: %s", l)
	}
}

// TestIntegrityBaselineHostPageLogsExecutorFailure: an executor error that
// is neither "unavailable" nor a refusal is logged, as on the other routes.
func TestIntegrityBaselineHostPageLogsExecutorFailure(t *testing.T) {
	exec := &ibExecutor{pendingEr: status.Error(codes.Internal, "boom")}
	rig := newIBRig(t, exec)
	code, _, body := rig.do(t, http.MethodGet, "/integrity/host/"+ibHost, "", "")
	if code != http.StatusOK || !strings.Contains(body, "The executor failed.") {
		t.Fatalf("host page: %d", code)
	}
	if !strings.Contains(rig.logText(), "integrity baselines: list pending") {
		t.Error("the executor failure is not logged")
	}
}

// TestIntegrityBaselineCLIOnlyReasonFollowsTheExecutor: a proposal the
// executor marks CLI-only without a critical-class entry is not described
// as touching one; one with a critical-class entry is.
func TestIntegrityBaselineCLIOnlyReasonFollowsTheExecutor(t *testing.T) {
	for _, c := range []struct {
		name     string
		critical bool
		want     string
		not      string
	}{
		{name: "cli only", want: "marked CLI-only by the executor", not: "touching a critical-class entry"},
		{name: "critical", critical: true, want: "touching a critical-class entry", not: "marked CLI-only by the executor"},
	} {
		t.Run(c.name, func(t *testing.T) {
			resp := ibProposal("/etc/hosts")
			resp.Proposal.CliOnly = true
			resp.Proposal.Entries[0].CriticalClass = c.critical
			rig := newIBRig(t, &ibExecutor{propose: resp})
			code, body := rig.propose(t, "/etc/hosts")
			if code != http.StatusSeeOther {
				t.Fatalf("propose: %d %s", code, body)
			}
			if !strings.Contains(body, `id="baseline-cli-only"`) || !strings.Contains(body, c.want) || strings.Contains(body, c.not) {
				t.Error("the CLI-only notice gives the wrong reason")
			}
		})
	}
}

// TestIntegrityBaselineWithoutConfirmCLIOffersNoConfirmation: without the
// ConfirmCLI option the page reads no pending proposal by digest, offers no
// confirmation of a CLI approval and serves no confirmation route.
func TestIntegrityBaselineWithoutConfirmCLIOffersNoConfirmation(t *testing.T) {
	resp := ibProposal("/etc/hosts")
	resp.Proposal.CliOnly = true
	exec := &ibExecutor{pending: []*pb.BaselineProposal{listing(resp.GetProposal())}}
	rig := newIBRig(t, exec)
	code, _, body := rig.do(t, http.MethodGet, "/integrity/host/"+ibHost, "", "")
	if code != http.StatusOK || !strings.Contains(body, `id="baseline-cli-only"`) || strings.Contains(body, `id="baseline-cli-confirm"`) {
		t.Fatalf("host page: %d, CLI-only notice or a confirmation wrong", code)
	}
	for _, m := range exec.seen() {
		if l, ok := m.(*pb.ListPendingBaselinesRequest); ok && l.GetProposalDigest() != "" {
			t.Fatal("the page read a pending proposal by digest without ConfirmCLI")
		}
	}
	code, _, _ = rig.do(t, http.MethodPost, "/integrity/host/"+ibHost+"/confirm-cli", "application/x-www-form-urlencoded", "digest="+ibDigest)
	if code != http.StatusNotFound {
		t.Fatalf("confirm without ConfirmCLI: %d, want 404", code)
	}
}
