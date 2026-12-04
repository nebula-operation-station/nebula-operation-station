// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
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
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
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
	reqs     []proto.Message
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
	p.Entries = nil
	f.pending = p
	return f.resp, nil
}

func (f *baselineUIFake) ListPendingBaselines(_ context.Context, in *pb.ListPendingBaselinesRequest) (*pb.ListPendingBaselinesResponse, error) {
	f.note(in)
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &pb.ListPendingBaselinesResponse{}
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

// baselineUIRig is the page mounted by wireIntegrityBaseline's own helper.
type baselineUIRig struct {
	srv   *httptest.Server
	sync  *baselineSync
	admin bool
}

func newBaselineUIRig(t *testing.T, lazy *lazyExecutor) *baselineUIRig {
	t.Helper()
	sdb := openBaselineServerDB(t)
	quiet := slog.New(slog.DiscardHandler)
	b, err := newBaselineSync(sdb, lazy, quiet, nil)
	if err != nil {
		t.Fatal(err)
	}
	rig := &baselineUIRig{sync: b, admin: true}
	mux := http.NewServeMux()
	if err := mountBaselinePage(mux, b, lazy, func(context.Context) bool { return rig.admin }, quiet); err != nil {
		t.Fatal(err)
	}
	rig.srv = httptest.NewServer(mux)
	t.Cleanup(rig.srv.Close)
	return rig
}

func (r *baselineUIRig) do(t *testing.T, method, path, ctype, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, r.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := r.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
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

	code, body := rig.do(t, http.MethodPost, "/integrity/host/"+fimHost+"/propose", "application/x-www-form-urlencoded", proposeForm("/etc/nos-ui-test"))
	if code != http.StatusOK || !strings.Contains(body, digest) || !strings.Contains(body, `id="baseline-approve"`) {
		t.Fatalf("propose: %d, digest shown %v", code, strings.Contains(body, digest))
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

	if code, _ := rig.do(t, http.MethodPost, "/integrity/host/"+fimHost+"/propose", "application/x-www-form-urlencoded", proposeForm("/etc/nos-ui-test")); code != http.StatusOK {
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
	code, body := rig.do(t, http.MethodPost, "/integrity/host/"+fimHost+"/propose", "application/x-www-form-urlencoded", proposeForm("/etc/ssh/sshd_config"))
	if code != http.StatusOK {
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
	code, body := rig.do(t, http.MethodPost, "/integrity/host/"+fimHost+"/propose", "application/x-www-form-urlencoded", proposeForm("/srv/x"))
	if code != http.StatusOK {
		t.Fatalf("propose: %d", code)
	}
	if strings.Contains(body, "<script>alert") || !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("a host path is not rendered as escaped text")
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
	if n := len(f.seen()); n != 0 {
		t.Fatalf("a non-admin request reached the executor (%d calls)", n)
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
