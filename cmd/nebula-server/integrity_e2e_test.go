// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/nebula-operation-station/nebula-operation-station/internal/canonical"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executions"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executor"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executorclient"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/hostrun"
	"github.com/nebula-operation-station/nebula-operation-station/internal/inventory"
	"github.com/nebula-operation-station/nebula-operation-station/internal/keyring"
	"github.com/nebula-operation-station/nebula-operation-station/internal/peercred"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/riskpolicy"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/auth"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnreg"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnverify"
)

// integrityE2ERig is a real executor Service on one Unix socket for the
// server role, and a way to stop that socket while the server keeps
// running. The executor is the one the server would talk to in production:
// same policy, same gRPC server, no fake in between.
type integrityE2ERig struct {
	dir      string // the executor's data directory (keys/ is its keyring)
	db       *executordb.DB
	verifier *webauthnverify.Verifier
	svc      *executor.Service // in-process: what the executor-local admin does
	sock     string
	stop     func()
}

// newIntegrityE2ERig starts the executor. Like newNetDevE2ERig it runs in
// hardened mode with reads resumed, because this test has no keyring unlock.
func newIntegrityE2ERig(t *testing.T) *integrityE2ERig {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	logs := &lockedBuffer{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("executor log:\n%s", logs.String())
		}
	})
	log := slog.New(slog.NewTextHandler(logs, nil))
	db, err := executordb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	const rpID = "integrity.test"
	origins := []string{"https://integrity.test"}
	verifier, err := webauthnverify.New(webauthnverify.Config{RPID: rpID, Origins: origins, Counters: db}, nil)
	if err != nil {
		t.Fatal(err)
	}
	risk, err := riskpolicy.New(db)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := permit.New(permit.Options{Mode: permit.ModeHardened, Verifier: verifier, Store: db, RiskPolicy: risk, Leases: db, Schedules: db})
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.ResumeReadDispatch(); err != nil {
		t.Fatal(err)
	}
	reg, err := webauthnreg.New(webauthnreg.Config{RPID: rpID, Origins: origins}, verifier, db)
	if err != nil {
		t.Fatal(err)
	}
	svc := executor.NewService(auth, keyring.New(filepath.Join(dir, "keys")), db, reg, log)
	// Durable jobs start in directories the test owns (the production
	// defaults are root's, on tmpfs, under systemd): setsid, no sudo.
	jobsDir, err := os.MkdirTemp("", "nos-jobs-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(jobsDir) })
	bootID := filepath.Join(jobsDir, "bootid")
	if err := os.WriteFile(bootID, []byte("00000000-0000-4000-8000-000000000001\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc.SetJobConfig(hostrun.JobConfig{JobRoot: filepath.Join(jobsDir, "jobs"), RunRoot: filepath.Join(jobsDir, "run"),
		BootIDFile: bootID})

	// Short path: Unix socket paths are limited to about 100 bytes.
	sockDir, err := os.MkdirTemp("", "nos-ie-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "server.sock")
	lis, err := peercred.Listen(peercred.ListenOptions{Path: sock, Mode: 0o600})
	if err != nil {
		t.Fatal(err)
	}
	policy := peercred.NewPolicy(map[uint32][]peercred.Role{uint32(os.Getuid()): {peercred.RoleServer}}, executor.MethodRoles())
	srv := executor.NewGRPCServer(svc, policy, log)
	go func() { _ = srv.Serve(lis) }()
	r := &integrityE2ERig{dir: dir, db: db, verifier: verifier, svc: svc, sock: sock, stop: srv.Stop}
	t.Cleanup(srv.Stop)
	return r
}

// TestIntegrityStatusShowsExecutorBlockApartAndUnavailableWhenStopped: the
// server started by runServer serves /integrity/status over loopback HTTP
// with its own self-check block and the executor's GetIntegrityStatus block,
// each labelled with its source. When the executor stops, the executor block
// says "nicht verfügbar" and shows no executor reply; the server block stays.
func TestIntegrityStatusShowsExecutorBlockApartAndUnavailableWhenStopped(t *testing.T) {
	r := newIntegrityE2ERig(t)
	dir := t.TempDir()
	credID := []byte("integrity-session-cred")
	r.verifier.Add(webauthnverify.Credential{ID: credID, PublicKey: []byte{0x01}})
	token := createWebSession(t, dir, base64.RawURLEncoding.EncodeToString(credID), "alice")
	s := startNetDevServer(t, &netdevE2ERig{serverSock: r.sock}, dir)

	// The executor is reachable: its block carries a reply ("Stand der Abfrage").
	code, body := integrityPage(t, s, token)
	if code != 200 {
		t.Fatalf("GET /integrity/status: status %d", code)
	}
	server := pageSection(t, body, "server-self-check", "executor-status")
	exec := pageSection(t, body, "executor-status", "")
	if !strings.Contains(server, "Quelle: Selbstprüfung von nebula-server") {
		t.Errorf("server block lacks its source label:\n%s", server)
	}
	if !strings.Contains(exec, "Quelle: nebula-executor (GetIntegrityStatus)") {
		t.Errorf("executor block lacks its source label:\n%s", exec)
	}
	if !strings.Contains(exec, "Stand der Abfrage") || strings.Contains(exec, "nicht verfügbar") {
		t.Fatalf("a running executor must answer its block:\n%s", exec)
	}
	if strings.Contains(server, "Stand der Abfrage") {
		t.Errorf("executor reply shown in the server block")
	}

	// The executor stops: the next request shows the executor block as unavailable.
	r.stop()
	code, body = integrityPage(t, s, token)
	if code != 200 {
		t.Fatalf("GET /integrity/status after stop: status %d", code)
	}
	exec = pageSection(t, body, "executor-status", "")
	if !strings.Contains(exec, "nicht verfügbar") {
		t.Fatalf("stopped executor not shown as unavailable:\n%s", exec)
	}
	if strings.Contains(exec, "Stand der Abfrage") {
		t.Errorf("stopped executor still shows an executor reply:\n%s", exec)
	}
	if server2 := pageSection(t, body, "server-self-check", "executor-status"); !strings.Contains(server2, "Quelle: Selbstprüfung von nebula-server") {
		t.Errorf("server block lost after executor stop")
	}
}

// TestIntegrityFimScanLeaseRunsAsDurableJobAndRetainsRecords: a read lease
// for fim.scan (full, fim-default-v1) on one host, approved by the local
// admin. The server's lease runner starts the scan; the executor runs it as a
// durable job over SSH, parses the document and keeps every record of it.
func TestIntegrityFimScanLeaseRunsAsDurableJobAndRetainsRecords(t *testing.T) {
	r := newIntegrityE2ERig(t)
	const host = "fim-host-1"
	_, hostPath := integrityScanRoot(t)
	fim, endpoint := r.provisionIntegrityHost(t, host, func(u ssh.PublicKey, hk ssh.Signer) (*integrityFimHost, string) {
		return startIntegrityFimHost(t, hk, u)
	})
	addr, portText, err := net.SplitHostPort(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	client, err := executorclient.New(ctx, executorclient.Options{SocketPath: r.sock, ExecutorUser: me.Username})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	lazy := new(lazyExecutor)
	lazy.c.Store(client)
	hosts := integrityHosts{hosts: []inventory.Host{{ID: host, DisplayName: host, CredentialRef: "cred",
		Endpoints: []inventory.Endpoint{{Address: addr, Port: port}}}}}
	opsLogs := &lockedBuffer{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("server log:\n%s", opsLogs.String())
		}
	})
	ops := executions.New(ctx, lazy, openBaselineServerDB(t), hosts, slog.New(slog.NewTextHandler(opsLogs, nil)))

	v, err := ops.ProposeReadGrant(ctx, "alice", executions.ReadGrantRequest{ScopeKind: executions.ScopeAll,
		Actions: []string{permit.FimScanActionID}, Days: executions.ReadGrantShortDays, FimScanMode: "full"})
	if err != nil {
		t.Fatalf("propose fim.scan lease: %v", err)
	}
	if _, err := r.svc.ApproveReadGrantCLI(ctx, &pb.ApproveReadGrantCLIRequest{GrantDigest: v.Digest}); err != nil {
		t.Fatalf("approve lease: %v", err)
	}

	// Each tick is the lease runner of the server; it starts the scan and
	// collects the finished durable job on the next tick.
	var got executordb.FIMRecord
	waitFor(t, "the scan record of the test file", func() bool {
		ops.RunDueReadGrants(ctx)
		r.svc.ReconcileOnce(ctx) // the executor's durable reconcile pass
		_, recs, err := r.db.FIMRetainedRecords(host)
		if err != nil {
			return false
		}
		for _, rec := range recs {
			if string(rec.Path) == hostPath {
				got = rec
				return true
			}
		}
		return false
	})
	if n := fim.execs.Load(); n < 1 {
		t.Fatalf("the host ran %d commands, want the scan", n)
	}
	if got.Size != int64(len("fim e2e\n")) {
		t.Fatalf("record of %s: size %d, want the file's %d bytes", hostPath, got.Size, len("fim e2e\n"))
	}
}

// integrityFimHost is the loopback SSH host of the scan. It accepts the
// executor's own key and runs every exec with /bin/sh -c, as a host does. The
// scan therefore runs the real fim.scan script, with NEBULA_FIM_TEST_ROOT set
// (the script's test hook): the paths are read below a temporary root, the
// sudo re-execution is skipped, and the script runs as the SSH user.
type integrityFimHost struct {
	execs atomic.Int32
}

// startIntegrityFimHost listens on 127.0.0.1 and returns its endpoint.
func startIntegrityFimHost(t *testing.T, hostKey ssh.Signer, user ssh.PublicKey) (*integrityFimHost, string) {
	t.Helper()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if string(k.Marshal()) == string(user.Marshal()) {
			return &ssh.Permissions{}, nil
		}
		return nil, errors.New("denied")
	}}
	cfg.AddHostKey(hostKey)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &integrityFimHost{}
	var mu sync.Mutex
	var open []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range open {
			_ = c.Close()
		}
		mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			open = append(open, c)
			mu.Unlock()
			go h.serveConn(c, cfg)
		}
	}()
	return h, ln.Addr().String()
}

func (h *integrityFimHost) serveConn(c net.Conn, cfg *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		_ = c.Close()
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		ch, rqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go h.serveSession(ch, rqs)
	}
}

// serveSession runs one exec request with /bin/sh -c and returns its exit
// status to the client. Other requests are refused.
func (h *integrityFimHost) serveSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for r := range reqs {
		if r.Type != "exec" {
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
			continue
		}
		if len(r.Payload) < 4 {
			_ = r.Reply(false, nil)
			continue
		}
		n := binary.BigEndian.Uint32(r.Payload)
		if uint64(len(r.Payload)) < 4+uint64(n) {
			_ = r.Reply(false, nil)
			continue
		}
		h.execs.Add(1)
		cmd := exec.Command("/bin/sh", "-c", string(r.Payload[4:4+n]))
		cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
		if err := cmd.Start(); err != nil {
			_ = r.Reply(false, nil)
			return
		}
		_ = r.Reply(true, nil)
		status := 0
		var ee *exec.ExitError
		err := cmd.Wait()
		if errors.As(err, &ee) {
			status = ee.ExitCode()
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
		return
	}
}

// integrityScanRoot makes a temporary host tree for the scan: one regular
// file under each root of fim-default-v1 that the script does not treat as
// optional, and the test hook NEBULA_FIM_TEST_ROOT pointing at it. It
// returns the root and the host path of the file whose record is checked.
func integrityScanRoot(t *testing.T) (root, hostPath string) {
	t.Helper()
	root = t.TempDir()
	for _, d := range []string{"etc", "etc/systemd/system", "boot", "bin", "sbin", "lib", "usr/bin", "usr/sbin",
		"usr/lib", "usr/lib/systemd/system", "usr/local/bin", "usr/local/sbin", "usr/local/lib"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	hostPath = "/etc/fim-e2e.conf"
	if err := os.WriteFile(filepath.Join(root, hostPath), []byte("fim e2e\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEBULA_FIM_TEST_ROOT", root)
	return root, hostPath
}

// integrityHosts is the server's inventory for the scope of the lease.
type integrityHosts struct{ hosts []inventory.Host }

func (h integrityHosts) Get(_ context.Context, id string) (inventory.Host, error) {
	for _, x := range h.hosts {
		if x.ID == id {
			return x, nil
		}
	}
	return inventory.Host{}, errors.New("no such host")
}

func (h integrityHosts) List(context.Context) ([]inventory.Host, error) { return h.hosts, nil }

// provisionIntegrityHost makes the executor able to scan one loopback host
// through its own admin RPCs: a vault with an SSH key under credential ref
// "cred", the host key pinned from a probe, and criticality low. It returns
// the endpoint of the host that serves the document.
func (r *integrityE2ERig) provisionIntegrityHost(t *testing.T, host string, start func(ssh.PublicKey, ssh.Signer) (*integrityFimHost, string)) (*integrityFimHost, string) {
	t.Helper()
	ctx := t.Context()
	const pass = "integrity-e2e-passphrase-0123456789abcdef" // the vault wants 32+ characters
	// The credential key is an encrypted OpenSSH key in the keyring
	// directory (ref "cred" is keys/cred.key); the keyring unlocks with the
	// same passphrase as the vault here.
	r.svc.SetVaultParams(vault.Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1})
	if _, err := r.svc.InitVault(ctx, &pb.InitVaultRequest{Passphrase: []byte(pass)}); err != nil {
		t.Fatalf("init vault: %v", err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "nebula-e2e", []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	keysDir := filepath.Join(r.dir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keysDir, "cred.key"), pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Unlock(ctx, &pb.UnlockRequest{Passphrase: []byte(pass)}); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	ks, err := r.svc.GetSSHPublicKey(ctx, &pb.GetSSHPublicKeyRequest{CredentialRef: "cred"})
	if err != nil {
		t.Fatalf("ssh public key: %v", err)
	}
	userKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ks.GetAuthorizedKey()))
	if err != nil {
		t.Fatal(err)
	}
	_, hk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hk)
	if err != nil {
		t.Fatal(err)
	}
	fim, endpoint := start(userKey, hostSigner)
	probe, err := r.svc.ProbeHostKey(ctx, &pb.ProbeHostKeyRequest{Endpoint: endpoint})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if _, err := r.svc.PinHostKey(ctx, &pb.PinHostKeyRequest{HostId: host, AuthorizedKey: probe.GetAuthorizedKey(),
		ExpectedFingerprint: probe.GetFingerprint(), SshUser: "nebula", CredentialRef: "cred",
		Source: pb.HostKeySource_HOST_KEY_SOURCE_PROBE}); err != nil {
		t.Fatalf("pin: %v", err)
	}
	if _, err := r.svc.SetHostCriticality(ctx, &pb.SetHostCriticalityRequest{HostId: host,
		Criticality: pb.RiskClass_RISK_CLASS_LOW, HostKeyFingerprint: probe.GetFingerprint()}); err != nil {
		t.Fatalf("criticality: %v", err)
	}
	if err := r.db.TrustArtifact(executordb.TrustedArtifact{SHA256: permit.FimScanArtifactSHA256, ActionID: permit.FimScanActionID,
		ModuleVersion: permit.FimScanModuleVersion, Risk: canonical.RiskLow, TrustedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	return fim, endpoint
}

// integrityPage GETs /integrity/status as HTML with the session token, over
// loopback HTTP. Without Accept: text/html the page answers JSON.
func integrityPage(t *testing.T, s *netdevServer, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, s.base+integrityStatusPath, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/html")
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: token})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", integrityStatusPath, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}
