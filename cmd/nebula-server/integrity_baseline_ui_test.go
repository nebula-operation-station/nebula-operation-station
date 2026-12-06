// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executorclient"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimbaseline"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimstore"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/auth"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
)

// The baseline approval page over real HTTP (ADR 0015 D7, IG-06;
// decisions paper section 4, IG-06 "over real HTTP for the UI"): the page
// is mounted by the server's own wiring on a real server database and
// reaches a stand-in executor through lazyExecutor and the real client on
// a Unix socket.

// baselineUIFake is the executor stand-in. It renders one proposal and
// records every request the server sends.
type baselineUIFake struct {
	pb.UnimplementedExecutorServiceServer
	mu       sync.Mutex
	resp     *pb.ProposeBaselineResponse
	pending  *pb.BaselineProposal
	commitEr error
	// full is the rendering ListPendingBaselines answers when it is asked
	// for the pending proposal's digest (the executor's render(true)).
	full *pb.BaselineProposal
	reqs []proto.Message
	// cmpRes answers every comparison; cmp holds the comparison messages
	// the server sent, apart from reqs: a comparison is not an approval
	// request and must not pass the onlyNames checks.
	cmpRes pb.BaselineDigestComparison
	// cmpErr, when set, answers every comparison instead of cmpRes.
	cmpErr error
	cmp    []*pb.CompareBaselineListRequest
}

func (f *baselineUIFake) GetStatus(context.Context, *pb.GetStatusRequest) (*pb.GetStatusResponse, error) {
	return &pb.GetStatusResponse{}, nil
}

func (f *baselineUIFake) note(m proto.Message) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, proto.Clone(m))
}

func (f *baselineUIFake) ProposeBaseline(_ context.Context, in *pb.ProposeBaselineRequest) (*pb.ProposeBaselineResponse, error) {
	f.note(in)
	f.mu.Lock()
	defer f.mu.Unlock()
	p := proto.Clone(f.resp.GetProposal()).(*pb.BaselineProposal)
	f.full = proto.Clone(p).(*pb.BaselineProposal)
	p.Entries = nil
	f.pending = p
	return f.resp, nil
}

func (f *baselineUIFake) ListPendingBaselines(_ context.Context, in *pb.ListPendingBaselinesRequest) (*pb.ListPendingBaselinesResponse, error) {
	f.note(in)
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &pb.ListPendingBaselinesResponse{}
	if d := in.GetProposalDigest(); d != "" {
		if f.pending == nil || f.pending.GetProposalDigest() != d || f.full == nil {
			return nil, status.Error(codes.NotFound, "pending baselines: no stored proposal with this digest")
		}
		out.Proposals = append(out.Proposals, proto.Clone(f.full).(*pb.BaselineProposal))
		return out, nil
	}
	if f.pending != nil {
		out.Proposals = append(out.Proposals, f.pending)
	}
	return out, nil
}

func (f *baselineUIFake) CommitBaselineProposal(_ context.Context, in *pb.CommitBaselineProposalRequest) (*pb.CommitBaselineProposalResponse, error) {
	f.note(in)
	if f.commitEr != nil {
		return nil, f.commitEr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending = nil
	return &pb.CommitBaselineProposalResponse{HostId: in.GetHostId()}, nil
}

// CompareBaselineList captures the streamed list of a comparison and
// answers every comparison with f.cmpRes. The messages are kept apart
// from the approval requests in reqs.
func (f *baselineUIFake) CompareBaselineList(srv grpc.ClientStreamingServer[pb.CompareBaselineListRequest, pb.CompareBaselineListResponse]) error {
	for {
		m, err := srv.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		f.mu.Lock()
		f.cmp = append(f.cmp, proto.Clone(m).(*pb.CompareBaselineListRequest))
		f.mu.Unlock()
	}
	f.mu.Lock()
	res, cerr := f.cmpRes, f.cmpErr
	f.mu.Unlock()
	if cerr != nil {
		return cerr
	}
	return srv.SendAndClose(&pb.CompareBaselineListResponse{Result: res})
}

// comparisons returns the comparison messages the server sent, in order.
func (f *baselineUIFake) comparisons() []*pb.CompareBaselineListRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*pb.CompareBaselineListRequest(nil), f.cmp...)
}

func (f *baselineUIFake) seen() []proto.Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]proto.Message(nil), f.reqs...)
}

// baselineUILazy connects a lazyExecutor to f over a Unix socket.
func baselineUILazy(t *testing.T, f *baselineUIFake) *lazyExecutor {
	t.Helper()
	dir, err := os.MkdirTemp("", "nos-bu-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "e.sock")
	lis, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterExecutorServiceServer(srv, f)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	c, err := executorclient.New(testContext(t), executorclient.Options{SocketPath: sock, ExecutorUser: u.Username})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	l := &lazyExecutor{}
	l.c.Store(c)
	return l
}

// baselineUIRig is the page mounted by wireIntegrityBaseline's own helper
// behind the server's real HTTP chain (webServer: security middleware with
// the origin check and headers, the real session check, then the pages),
// served over real HTTP. A request carries the admin's session cookie and,
// when state-changing, the Origin formpost.js sends (swOrigin).
type baselineUIRig struct {
	srv   *httptest.Server
	sync  *baselineSync
	token string
	admin bool
}

func newBaselineUIRig(t *testing.T, lazy *lazyExecutor) *baselineUIRig {
	t.Helper()
	b, err := newBaselineSync(openBaselineServerDB(t), lazy, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatal(err)
	}
	return newBaselineUIRigOn(t, b, lazy)
}

// newBaselineUIRigOn mounts the page of b, reaching the executor through
// lazy, behind the real HTTP chain (see baselineUIRig).
func newBaselineUIRigOn(t *testing.T, b *baselineSync, lazy *lazyExecutor) *baselineUIRig {
	t.Helper()
	sdb := b.db
	quiet := slog.New(slog.DiscardHandler)
	rig := &baselineUIRig{sync: b, admin: true}
	pages := http.NewServeMux()
	pages.Handle("/", http.NotFoundHandler())
	if err := mountBaselinePage(pages, b, lazy, func(context.Context) bool { return rig.admin }, quiet); err != nil {
		t.Fatal(err)
	}
	// The real login with an executor that is not connected: the session
	// check keeps a session it cannot verify, as in newSWFixture.
	sessions := auth.NewStore(sdb, nil)
	login, err := auth.New(auth.Options{Executor: &lazyExecutor{}, Sessions: sessions, Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	if rig.token, _, err = sessions.Create(testContext(t), "cred-1", "admin"); err != nil {
		t.Fatal(err)
	}
	ws, err := webServer(swOrigin, login, pages, nil)
	if err != nil {
		t.Fatal(err)
	}
	rig.srv = httptest.NewServer(ws.Handler)
	t.Cleanup(rig.srv.Close)
	return rig
}

// do sends a request as the signed-in admin's browser through the full
// chain; a state-changing request carries the server's Origin.
func (r *baselineUIRig) do(t *testing.T, method, path, ctype, body string) (int, string) {
	t.Helper()
	origin := ""
	if method != http.MethodGet {
		origin = swOrigin
	}
	code, _, b := r.send(t, method, path, ctype, origin, body)
	return code, b
}

// send is do with an explicit Origin ("" sends none). Redirects are not
// followed: the tests check them.
func (r *baselineUIRig) send(t *testing.T, method, path, ctype, origin, body string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, r.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: r.token})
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

// propose posts the propose form as formpost.js does (with the server's
// Origin) and, on the 303 to the host page, reads that page. The returned
// code is the POST's.
func (r *baselineUIRig) propose(t *testing.T, paths string) (int, string) {
	t.Helper()
	code, hdr, body := r.send(t, http.MethodPost, "/integrity/host/"+fimHost+"/propose", "application/x-www-form-urlencoded", swOrigin, proposeForm(paths))
	if code != http.StatusSeeOther {
		return code, body
	}
	if loc := hdr.Get("Location"); loc != "/integrity/host/"+fimHost {
		t.Fatalf("propose redirects to %q, want the host page", loc)
	}
	gc, ghdr, page := r.send(t, http.MethodGet, "/integrity/host/"+fimHost, "", "", "")
	if gc != http.StatusOK {
		t.Fatalf("host page after propose: %d", gc)
	}
	if csp := ghdr.Get("Content-Security-Policy"); csp != swStrictCSP {
		t.Errorf("host page CSP %q, want %q", csp, swStrictCSP)
	}
	if ghdr.Get("Referrer-Policy") != "no-referrer" || ghdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("host page headers: Referrer-Policy %q, X-Content-Type-Options %q", ghdr.Get("Referrer-Policy"), ghdr.Get("X-Content-Type-Options"))
	}
	return code, page
}

// approvableProposal is a non-initial proposal that adds one record to
// the empty approved list storeEmptyLists stores, with the digest the
// executor would compute for the resulting list.
func approvableProposal(t *testing.T, path string) *pb.ProposeBaselineResponse {
	t.Helper()
	rec := fimRecords(1, 42)[0]
	rec.Path = []byte(path)
	b, err := fimbaseline.NewBaseline(&fimscan.Result{ProfileID: fimscan.DefaultProfileID, Mode: fimscan.ModeFull, Records: []fimscan.Record{rec}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	return &pb.ProposeBaselineResponse{
		Proposal: &pb.BaselineProposal{HostId: fimHost, ProposalDigest: b.Digest().String(), RunId: "00000000-0000-4000-8000-000000000009",
			CreatedUnix: now.Unix(), ExpiryUnix: now.Add(time.Hour).Unix(), EntryCount: 1,
			Entries: []*pb.BaselineProposalEntry{{Path: rec.Path, Change: pb.BaselineChange_BASELINE_CHANGE_ADDED, NewRecord: baselineEntryOf(rec)}}},
		Challenge: []byte("executor-challenge"), ChallengeExpiryUnix: now.Add(5 * time.Minute).Unix(),
		RequestOptionsJson: []byte(`{"publicKey":{"challenge":"ZXhlY3V0b3ItY2hhbGxlbmdl","userVerification":"required"}}`),
	}
}

// onlyNames fails when a request carries anything but host, path names,
// the initial flag or the relayed assertion; digest is the proposal's.
func onlyNames(t *testing.T, reqs []proto.Message, digest string) {
	t.Helper()
	allowed := map[string]bool{"host_id": true, "paths": true, "initial": true, "assertion_json": true}
	for _, m := range reqs {
		m.ProtoReflect().Range(func(fd protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
			if !allowed[string(fd.Name())] {
				t.Errorf("%T carries %s: the server sends no record value, list or digest", m, fd.Name())
			}
			return true
		})
		b, err := proto.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), digest) {
			t.Errorf("%T carries the proposal digest", m)
		}
	}
}

func proposeForm(paths string) string { return url.Values{"paths": {paths}}.Encode() }

const assertionBody = `{"assertion":{"id":"cred","type":"public-key","response":{}}}`

func TestBaselineUIApprovalBindsExecutorDigestOverHTTP(t *testing.T) {
	resp := approvableProposal(t, "/etc/nos-ui-test")
	digest := resp.GetProposal().GetProposalDigest()
	f := &baselineUIFake{resp: resp}
	rig := newBaselineUIRig(t, baselineUILazy(t, f))
	storeEmptyLists(t, rig.sync, fimHost)

	code, body := rig.propose(t, "/etc/nos-ui-test")
	if code != http.StatusSeeOther || !strings.Contains(body, digest) || !strings.Contains(body, `id="baseline-approve"`) {
		t.Fatalf("propose: %d, digest shown %v", code, strings.Contains(body, digest))
	}
	if !strings.Contains(body, `id="baseline-propose" data-fetch`) || !strings.Contains(body, `src="/static/formpost.js"`) {
		t.Error("the propose form is not posted by formpost.js")
	}
	code, body = rig.do(t, http.MethodPost, "/integrity/host/"+fimHost+"/approve", "application/json", assertionBody)
	if code != http.StatusOK || !strings.Contains(body, digest) || strings.Contains(body, "record_error") {
		t.Fatalf("approve: %d %s", code, body)
	}
	// The server now holds exactly the list the executor rendered.
	id, err := rig.sync.hostRow(testContext(t), fimHost)
	if err != nil {
		t.Fatal(err)
	}
	a, err := rig.sync.store.GetApproved(testContext(t), id)
	if err != nil || a.Digest.String() != digest {
		t.Fatalf("stored approved list %v %v, want digest %s", a.Digest, err, digest)
	}
	onlyNames(t, f.seen(), digest)
	var commits int
	for _, m := range f.seen() {
		if c, ok := m.(*pb.CommitBaselineProposalRequest); ok {
			commits++
			if c.GetHostId() != fimHost || !strings.Contains(string(c.GetAssertionJson()), `"cred"`) {
				t.Errorf("commit request %v", c)
			}
		}
	}
	if commits != 1 {
		t.Fatalf("commits %d, want 1", commits)
	}
}

// TestBaselineUIApprovalFeedsTheNextComparisonOverHTTP: the list a
// browser approval committed to fim_baselines is what the next comparison
// sends to the executor: the header counts the stored rows and the
// streamed entries are exactly them.
func TestBaselineUIApprovalFeedsTheNextComparisonOverHTTP(t *testing.T) {
	resp := approvableProposal(t, "/etc/nos-ui-test")
	digest := resp.GetProposal().GetProposalDigest()
	f := &baselineUIFake{resp: resp, cmpRes: pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH}
	rig := newBaselineUIRig(t, baselineUILazy(t, f))
	storeEmptyLists(t, rig.sync, fimHost)

	code, body := rig.propose(t, "/etc/nos-ui-test")
	if code != http.StatusSeeOther || !strings.Contains(body, digest) {
		t.Fatalf("propose: %d", code)
	}
	code, body = rig.do(t, http.MethodPost, "/integrity/host/"+fimHost+"/approve", "application/json", assertionBody)
	if code != http.StatusOK || strings.Contains(body, "record_error") {
		t.Fatalf("approve: %d %s", code, body)
	}
	// The server holds exactly the approved list ...
	id, err := rig.sync.hostRow(testContext(t), fimHost)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := rig.sync.store.GetApproved(testContext(t), id); err != nil || a.Digest.String() != digest {
		t.Fatalf("stored approved list %v %v, want digest %s", a.Digest, err, digest)
	}
	if rows := storedRows(t, rig.sync.db); len(rows) != 1 || rows["/etc/nos-ui-test"] != 42 {
		t.Fatalf("fim_baseline_entries %v, want the one approved row", rows)
	}
	// ... and the comparison the approval triggered sent exactly that list.
	cmp := f.comparisons()
	if len(cmp) == 0 {
		t.Fatal("the approval triggered no comparison")
	}
	hdr := cmp[0].GetHeader()
	if hdr == nil || hdr.GetHostId() != fimHost || hdr.GetEntryCount() != 1 || hdr.GetMountCount() != 0 {
		t.Fatalf("comparison header %v, want fimhost with one entry and no mounts", hdr)
	}
	var paths []string
	for _, m := range cmp {
		for _, e := range m.GetEntries() {
			paths = append(paths, string(e.GetPath()))
		}
	}
	if len(paths) != 1 || paths[0] != "/etc/nos-ui-test" {
		t.Fatalf("comparison entries %v, want the stored row", paths)
	}
	onlyNames(t, f.seen(), digest)
}

// TestBaselineUIDivergedPendingDigestStoresNothing: the executor's
// pending proposal is no longer the one the page rendered; the approval
// is refused before it reaches the executor's commit and the server
// stores nothing (fail closed).
func TestBaselineUIDivergedPendingDigestStoresNothing(t *testing.T) {
	resp := approvableProposal(t, "/etc/nos-ui-test")
	digest := resp.GetProposal().GetProposalDigest()
	f := &baselineUIFake{resp: resp}
	rig := newBaselineUIRig(t, baselineUILazy(t, f))
	storeEmptyLists(t, rig.sync, fimHost)
	id, err := rig.sync.hostRow(testContext(t), fimHost)
	if err != nil {
		t.Fatal(err)
	}
	was, err := rig.sync.store.GetApproved(testContext(t), id)
	if err != nil {
		t.Fatal(err)
	}

	if code, _ := rig.propose(t, "/etc/nos-ui-test"); code != http.StatusSeeOther {
		t.Fatalf("propose: %d", code)
	}
	// The executor now holds a different proposal than the one shown.
	f.mu.Lock()
	other := proto.Clone(f.pending).(*pb.BaselineProposal)
	other.ProposalDigest = divergedDigest(digest)
	f.pending = other
	f.mu.Unlock()

	code, body := rig.do(t, http.MethodPost, "/integrity/host/"+fimHost+"/approve", "application/json", assertionBody)
	if code != http.StatusConflict || !strings.Contains(body, "not the one shown") {
		t.Fatalf("approve: %d %s", code, body)
	}
	for _, m := range f.seen() {
		if _, ok := m.(*pb.CommitBaselineProposalRequest); ok {
			t.Fatal("a diverged approval reached the executor's commit")
		}
	}
	if rows := storedRows(t, rig.sync.db); len(rows) != 0 {
		t.Fatalf("the server stored %d entries after a divergence", len(rows))
	}
	now, err := rig.sync.store.GetApproved(testContext(t), id)
	if err != nil || now.Digest != was.Digest {
		t.Fatalf("approved list changed after a divergence: %v %v", now.Digest, err)
	}
	onlyNames(t, f.seen(), digest)
}

// divergedDigest returns a different 64-character hex digest than d.
func divergedDigest(d string) string {
	if strings.HasPrefix(d, "0") {
		return "1" + d[1:]
	}
	return "0" + d[1:]
}

func TestBaselineUIStalePreviousDigestChangesNothing(t *testing.T) {
	resp := approvableProposal(t, "/etc/nos-ui-test")
	f := &baselineUIFake{resp: resp,
		commitEr: status.Error(codes.FailedPrecondition, "commit baseline proposal: the approved baseline is no longer the proposal's previous digest")}
	rig := newBaselineUIRig(t, baselineUILazy(t, f))
	storeEmptyLists(t, rig.sync, fimHost)
	before := storedRows(t, rig.sync.db)
	id, err := rig.sync.hostRow(testContext(t), fimHost)
	if err != nil {
		t.Fatal(err)
	}
	was, err := rig.sync.store.GetApproved(testContext(t), id)
	if err != nil {
		t.Fatal(err)
	}

	if code, _ := rig.propose(t, "/etc/nos-ui-test"); code != http.StatusSeeOther {
		t.Fatalf("propose: %d", code)
	}
	code, body := rig.do(t, http.MethodPost, "/integrity/host/"+fimHost+"/approve", "application/json", assertionBody)
	if code != http.StatusConflict || !strings.Contains(body, "previous digest") || !strings.Contains(body, "Nothing was approved") {
		t.Fatalf("approve: %d %s", code, body)
	}
	after := storedRows(t, rig.sync.db)
	for k, v := range before {
		if after[k] != v {
			t.Errorf("rows of %s changed: %d -> %d", k, v, after[k])
		}
	}
	now, err := rig.sync.store.GetApproved(testContext(t), id)
	if err != nil || now.Digest != was.Digest {
		t.Fatalf("approved list changed after a refusal: %v %v", now.Digest, err)
	}
	onlyNames(t, f.seen(), resp.GetProposal().GetProposalDigest())
}

func TestBaselineUICriticalClassPointsToCLIOverHTTP(t *testing.T) {
	resp := approvableProposal(t, "/etc/ssh/sshd_config")
	resp.Proposal.CliOnly = true
	resp.Proposal.CriticalClassEntryCount = 1
	resp.Proposal.Entries[0].CriticalClass = true
	f := &baselineUIFake{resp: resp}
	rig := newBaselineUIRig(t, baselineUILazy(t, f))
	code, body := rig.propose(t, "/etc/ssh/sshd_config")
	if code != http.StatusSeeOther {
		t.Fatalf("propose: %d", code)
	}
	if strings.Contains(body, `id="baseline-approve"`) || !strings.Contains(body, "nebula integrity approve "+fimHost+" "+resp.GetProposal().GetProposalDigest()) {
		t.Fatal("a critical-class proposal must point to nebula integrity approve and have no approve button")
	}
}

func TestBaselineUIEscapesHostPathsOverHTTP(t *testing.T) {
	resp := approvableProposal(t, "/srv/<script>alert(1)</script>")
	f := &baselineUIFake{resp: resp}
	rig := newBaselineUIRig(t, baselineUILazy(t, f))
	code, body := rig.propose(t, "/srv/x")
	if code != http.StatusSeeOther {
		t.Fatalf("propose: %d", code)
	}
	if strings.Contains(body, "<script>alert") || !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("a host path is not rendered as escaped text")
	}
}

// TestBaselineUIProposeChecksOriginOverHTTP: through the real security
// middleware a propose with the server's Origin (formpost.js) is answered
// with a redirect to the host page; with "Origin: null" (what a plain form
// navigation sends under Referrer-Policy: no-referrer), a foreign Origin
// or none it is refused (403) before it reaches the executor. The same
// holds for the approve POST.
func TestBaselineUIProposeChecksOriginOverHTTP(t *testing.T) {
	f := &baselineUIFake{resp: approvableProposal(t, "/etc/nos-ui-test")}
	rig := newBaselineUIRig(t, baselineUILazy(t, f))
	storeEmptyLists(t, rig.sync, fimHost)
	for _, origin := range []string{"null", "https://evil.example", ""} {
		for _, c := range []struct{ path, ctype, body string }{
			{"/integrity/host/" + fimHost + "/propose", "application/x-www-form-urlencoded", proposeForm("/etc/nos-ui-test")},
			{"/integrity/host/" + fimHost + "/approve", "application/json", assertionBody},
			{"/integrity/host/" + fimHost + "/confirm-cli", "application/x-www-form-urlencoded", confirmForm(strings.Repeat("a", 64))},
		} {
			code, hdr, _ := rig.send(t, http.MethodPost, c.path, c.ctype, origin, c.body)
			if code != http.StatusForbidden {
				t.Errorf("POST %s with Origin %q: %d, want 403", c.path, origin, code)
			}
			if hdr.Get("Content-Security-Policy") != swStrictCSP {
				t.Errorf("POST %s with Origin %q: refusal without the strict CSP", c.path, origin)
			}
		}
	}
	if n := len(f.seen()); n != 0 {
		t.Fatalf("a refused request reached the executor (%d calls)", n)
	}
	code, hdr, _ := rig.send(t, http.MethodPost, "/integrity/host/"+fimHost+"/propose", "application/x-www-form-urlencoded", swOrigin, proposeForm("/etc/nos-ui-test"))
	if code != http.StatusSeeOther || hdr.Get("Location") != "/integrity/host/"+fimHost {
		t.Fatalf("propose with the server's Origin: %d to %q, want 303 to the host page", code, hdr.Get("Location"))
	}
}

func TestBaselineUINonAdminIsRefusedOverHTTP(t *testing.T) {
	f := &baselineUIFake{resp: approvableProposal(t, "/etc/x")}
	rig := newBaselineUIRig(t, baselineUILazy(t, f))
	rig.admin = false
	if code, _ := rig.do(t, http.MethodGet, "/integrity", "", ""); code != http.StatusForbidden {
		t.Errorf("overview: %d, want 403", code)
	}
	if code, _ := rig.do(t, http.MethodPost, "/integrity/host/"+fimHost+"/propose", "application/x-www-form-urlencoded", proposeForm("/etc/x")); code != http.StatusForbidden {
		t.Errorf("propose: %d, want 403", code)
	}
	if code, _ := rig.do(t, http.MethodPost, "/integrity/host/"+fimHost+"/approve", "application/json", assertionBody); code != http.StatusForbidden {
		t.Errorf("approve: %d, want 403", code)
	}
	if code, _ := rig.do(t, http.MethodGet, "/integrity/host/"+fimHost, "", ""); code != http.StatusForbidden {
		t.Errorf("host page: %d, want 403", code)
	}
	if code, _ := rig.do(t, http.MethodPost, "/integrity/host/"+fimHost+"/confirm-cli", "application/x-www-form-urlencoded", confirmForm(strings.Repeat("a", 64))); code != http.StatusForbidden {
		t.Errorf("confirm a CLI approval: %d, want 403", code)
	}
	if n := len(f.seen()); n != 0 {
		t.Fatalf("a non-admin request reached the executor (%d calls)", n)
	}
}

// TestBaselineUIWithoutServerListOverHTTP: without a pre-seeded list (as
// in production after an initial or CLI approval, which the server does
// not learn of; designfragen #12) the page says that the server holds no
// approved list, offers no approve button, and an approval is refused
// before it reaches the executor; the server stores nothing.
func TestBaselineUIWithoutServerListOverHTTP(t *testing.T) {
	resp := approvableProposal(t, "/etc/nos-ui-test")
	f := &baselineUIFake{resp: resp}
	rig := newBaselineUIRig(t, baselineUILazy(t, f))

	code, body := rig.do(t, http.MethodGet, "/integrity", "", "")
	if code != http.StatusOK || !strings.Contains(body, "server holds no approved list") {
		t.Fatalf("overview: %d, no-list state shown %v", code, strings.Contains(body, "server holds no approved list"))
	}
	code, body = rig.propose(t, "/etc/nos-ui-test")
	if code != http.StatusSeeOther || !strings.Contains(body, resp.GetProposal().GetProposalDigest()) {
		t.Fatalf("propose: %d", code)
	}
	if strings.Contains(body, `id="baseline-approve"`) || !strings.Contains(body, `id="baseline-no-server-list"`) || !strings.Contains(body, "designfragen #12") {
		t.Fatal("without a server list the page must say so and offer no approve button")
	}
	code, body = rig.do(t, http.MethodPost, "/integrity/host/"+fimHost+"/approve", "application/json", assertionBody)
	if code != http.StatusConflict || !strings.Contains(body, "holds no approved list") || strings.Contains(body, "record_error") {
		t.Fatalf("approve: %d %s", code, body)
	}
	for _, m := range f.seen() {
		if _, ok := m.(*pb.CommitBaselineProposalRequest); ok {
			t.Fatal("an approval without a server list reached the executor")
		}
	}
	if rows := storedRows(t, rig.sync.db); len(rows) != 0 {
		t.Fatalf("the server stored %d entries without an approval", len(rows))
	}
	id, err := rig.sync.hostRow(testContext(t), fimHost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.sync.store.GetApproved(testContext(t), id); !errors.Is(err, fimstore.ErrNoBaseline) {
		t.Fatalf("approved list after a refused approval: %v, want none", err)
	}
	onlyNames(t, f.seen(), resp.GetProposal().GetProposalDigest())
}

// TestBaselineRecordSurvivesCancelledRequest: the executor has committed
// and the browser request is aborted (its context cancelled) before the
// server recorded the list; the list is still stored, on a context of its
// own.
func TestBaselineRecordSurvivesCancelledRequest(t *testing.T) {
	resp := approvableProposal(t, "/etc/nos-ui-test")
	f := &baselineUIFake{resp: resp}
	rig := newBaselineUIRig(t, baselineUILazy(t, f))
	storeEmptyLists(t, rig.sync, fimHost)

	ctx, cancel := context.WithCancel(testContext(t))
	cancel()
	if err := rig.sync.approvedThroughPage(ctx, fimHost, resp.GetProposal()); err != nil {
		t.Fatalf("record after the request was cancelled: %v", err)
	}
	id, err := rig.sync.hostRow(testContext(t), fimHost)
	if err != nil {
		t.Fatal(err)
	}
	a, err := rig.sync.store.GetApproved(testContext(t), id)
	if err != nil || a.Digest.String() != resp.GetProposal().GetProposalDigest() {
		t.Fatalf("stored approved list %v %v, want digest %s", a.Digest, err, resp.GetProposal().GetProposalDigest())
	}
}

// TestBaselineRecordWithoutServerListIsNamed: recording a difference
// proposal without a stored list answers ui.ErrIntegrityNoServerList, so
// the page names that state instead of a record error.
func TestBaselineRecordWithoutServerListIsNamed(t *testing.T) {
	resp := approvableProposal(t, "/etc/nos-ui-test")
	rig := newBaselineUIRig(t, baselineUILazy(t, &baselineUIFake{resp: resp}))
	err := rig.sync.approvedThroughPage(testContext(t), fimHost, resp.GetProposal())
	if !errors.Is(err, ui.ErrIntegrityNoServerList) {
		t.Fatalf("record without a server list: %v, want ui.ErrIntegrityNoServerList", err)
	}
}

func TestBaselineUIExecutorNotConnectedIsNotAvailable(t *testing.T) {
	rig := newBaselineUIRig(t, &lazyExecutor{})
	code, body := rig.do(t, http.MethodGet, "/integrity", "", "")
	if code != http.StatusOK || !strings.Contains(body, fimHost) || !strings.Contains(body, "not available") {
		t.Fatalf("overview: %d", code)
	}
	code, body = rig.do(t, http.MethodPost, "/integrity/host/"+fimHost+"/propose", "application/x-www-form-urlencoded", proposeForm("/etc/x"))
	if code != http.StatusServiceUnavailable || !strings.Contains(body, "Executor not available") {
		t.Fatalf("propose: %d", code)
	}
}
