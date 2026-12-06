// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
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
	"github.com/nebula-operation-station/nebula-operation-station/internal/serverdb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/auth"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnreg"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnverify"
)

// The executor's relying party for security keys. Keys the test enrolls are
// virtual authenticators for this RP ID and origin.
const (
	integrityRPID   = "integrity.test"
	integrityOrigin = "https://integrity.test"
)

// integrityRP is the relying party a virtual security key signs for.
var integrityRP = virtualwebauthn.RelyingParty{Name: "Nebula", ID: integrityRPID, Origin: integrityOrigin}

// integrityHoldLimit bounds how long a held exec (see integrityFimHost.hold)
// waits for its release, so a test with a wrong cleanup order fails instead of
// hanging until the go test timeout.
const integrityHoldLimit = 30 * time.Second

// integrityE2ERig is a real executor Service on one Unix socket for the
// server role, and a way to stop that socket while the server keeps
// running. The executor is the one the server would talk to in production:
// same policy, same gRPC server, no fake in between.
type integrityE2ERig struct {
	dir      string // the executor's data directory (keys/ is its keyring)
	db       *executordb.DB
	verifier *webauthnverify.Verifier
	reg      *webauthnreg.Registrar // enrolls security keys (admin registration)
	svc      *executor.Service      // in-process: what the executor-local admin does
	sock     string
	stop     func()
	// clock is the executor's clock offset from the real time. The executor's
	// read-lease intervals are checked against it, so a test moves time
	// forward by raising it (see integrityScan.advanceClock).
	clock *atomic.Int64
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
	rpID, origins := integrityRPID, []string{integrityOrigin}
	verifier, err := webauthnverify.New(webauthnverify.Config{RPID: rpID, Origins: origins, Counters: db}, nil)
	if err != nil {
		t.Fatal(err)
	}
	risk, err := riskpolicy.New(db)
	if err != nil {
		t.Fatal(err)
	}
	clock := new(atomic.Int64)
	now := func() time.Time { return time.Now().Add(time.Duration(clock.Load())) }
	auth, err := permit.New(permit.Options{Mode: permit.ModeHardened, Verifier: verifier, Store: db, RiskPolicy: risk, Leases: db, Schedules: db, Now: now})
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
	// Cleanups run in reverse registration order: the executor stops first
	// (registered below), then the durable jobs are killed, and only then is
	// their directory removed.
	t.Cleanup(func() {
		killIntegrityDurableJobs(jobsDir)
		_ = os.RemoveAll(jobsDir)
	})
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
	// The test user is both roles: the server's calls (ProposeBaseline,
	// scans) and the admin's CLI calls (ApproveBaselineCLI, revoke) come
	// from the same process here.
	policy := peercred.NewPolicy(map[uint32][]peercred.Role{uint32(os.Getuid()): {peercred.RoleServer, peercred.RoleAdmin}}, executor.MethodRoles())
	srv := executor.NewGRPCServer(svc, policy, log)
	go func() { _ = srv.Serve(lis) }()
	r := &integrityE2ERig{dir: dir, db: db, verifier: verifier, reg: reg, svc: svc, sock: sock, stop: srv.Stop, clock: clock}
	t.Cleanup(srv.Stop)
	return r
}

// killIntegrityDurableJobs kills the process groups of the durable jobs that
// the executor started under jobsDir. A job writes its shell's pid into its
// state.json; setsid makes that process a group leader, so the group is the
// job and everything it started. A job that already ended is skipped by the
// kill error.
func killIntegrityDurableJobs(jobsDir string) {
	_ = filepath.WalkDir(jobsDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "state.json" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		var st struct {
			PID int `json:"pid"`
		}
		if json.Unmarshal(b, &st) == nil && st.PID > 0 {
			_ = syscall.Kill(-st.PID, syscall.SIGKILL)
		}
		return nil
	})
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
	execBlock := pageSection(t, body, "executor-status", "")
	if !strings.Contains(server, "Quelle: Selbstprüfung von nebula-server") {
		t.Errorf("server block lacks its source label:\n%s", server)
	}
	if !strings.Contains(execBlock, "Quelle: nebula-executor (GetIntegrityStatus)") {
		t.Errorf("executor block lacks its source label:\n%s", execBlock)
	}
	if !strings.Contains(execBlock, "Stand der Abfrage") || strings.Contains(execBlock, "nicht verfügbar") {
		t.Fatalf("a running executor must answer its block:\n%s", execBlock)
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
	execBlock = pageSection(t, body, "executor-status", "")
	if !strings.Contains(execBlock, "nicht verfügbar") {
		t.Fatalf("stopped executor not shown as unavailable:\n%s", execBlock)
	}
	if strings.Contains(execBlock, "Stand der Abfrage") {
		t.Errorf("stopped executor still shows an executor reply:\n%s", execBlock)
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
	sc := newIntegrityScan(t, r, "fim-host-1")
	sc.proposeApprove(t, "full")
	got := sc.recordOfTestFile(t)
	if n := sc.fim.execs.Load(); n < 1 {
		t.Fatalf("the host ran %d commands, want the scan", n)
	}
	if got.Size != int64(len("fim e2e\n")) {
		t.Fatalf("record of %s: size %d, want the file's %d bytes", sc.hostPath, got.Size, len("fim e2e\n"))
	}
}

// integrityScan is the fim.scan setup of one test: a loopback SSH host the
// executor has pinned and criticality-set, and the server's lease runner
// (executions.Service) over the real executor socket.
type integrityScan struct {
	r        *integrityE2ERig
	ctx      context.Context
	host     string
	hostPath string // the host path of the file whose record is checked
	fim      *integrityFimHost
	ops      *executions.Service
	client   *executorclient.Client
	serverDB *sql.DB // the server database of ops (its run rows)
}

// jobState returns the server's state of the newest fim.scan run of the host:
// "running" until collectLeaseJobs stores the job's outcome.
func (s *integrityScan) jobState(t *testing.T) string {
	t.Helper()
	var state string
	err := s.serverDB.QueryRow(`SELECT h.state FROM execution_hosts h JOIN executions e ON e.id = h.execution_id
		WHERE e.action_id = ? AND h.host_id = ? ORDER BY h.started_at DESC LIMIT 1`, permit.FimScanActionID, s.host).Scan(&state)
	if err != nil {
		t.Fatalf("state of the fim.scan run of %s: %v", s.host, err)
	}
	return state
}

// newIntegrityScan provisions host on the executor and starts the lease
// runner of the server in this process. The scan root and the test hook
// NEBULA_FIM_TEST_ROOT are set by integrityScanRoot.
func newIntegrityScan(t *testing.T, r *integrityE2ERig, host string) *integrityScan {
	t.Helper()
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
	sdb := openBaselineServerDB(t)
	ops := executions.New(ctx, lazy, sdb, hosts, slog.New(slog.NewTextHandler(opsLogs, nil)))
	return &integrityScan{r: r, ctx: ctx, host: host, hostPath: hostPath, fim: fim, ops: ops, client: client, serverDB: sdb}
}

// proposeApprove proposes a read lease for fim.scan (ScopeAll, the mode
// given) and approves it with the executor's CLI approval. It returns the
// grant ID.
func (s *integrityScan) proposeApprove(t *testing.T, mode string) string {
	t.Helper()
	v, err := s.ops.ProposeReadGrant(s.ctx, "alice", executions.ReadGrantRequest{ScopeKind: executions.ScopeAll,
		Actions: []string{permit.FimScanActionID}, Days: executions.ReadGrantShortDays, FimScanMode: mode})
	if err != nil {
		t.Fatalf("propose fim.scan lease (%s): %v", mode, err)
	}
	resp, err := s.r.svc.ApproveReadGrantCLI(s.ctx, &pb.ApproveReadGrantCLIRequest{GrantDigest: v.Digest})
	if err != nil {
		t.Fatalf("approve lease (%s): %v", mode, err)
	}
	if resp.GetGrant().GetGrantId() == "" {
		t.Fatalf("approved lease (%s) has no grant ID", mode)
	}
	return resp.GetGrant().GetGrantId()
}

// recordOfTestFile ticks the server's lease runner and the executor's durable
// reconcile pass until the executor retains a record of the test file, and
// returns that record.
func (s *integrityScan) recordOfTestFile(t *testing.T) executordb.FIMRecord {
	t.Helper()
	var got executordb.FIMRecord
	waitFor(t, "the scan record of the test file", func() bool {
		s.ops.RunDueReadGrants(s.ctx)
		s.r.svc.ReconcileOnce(s.ctx) // the executor's durable reconcile pass
		_, recs, err := s.r.db.FIMRetainedRecords(s.host)
		if err != nil {
			return false
		}
		for _, rec := range recs {
			if string(rec.Path) == s.hostPath {
				got = rec
				return true
			}
		}
		return false
	})
	return got
}

// integrityFimHost is the loopback SSH host of the scan. It accepts the
// executor's own key and runs every exec with /bin/sh -c, as a host does. The
// scan therefore runs the real fim.scan script, with NEBULA_FIM_TEST_ROOT set
// (the script's test hook): the paths are read below a temporary root, the
// sudo re-execution is skipped, and the script runs as the SSH user.
type integrityFimHost struct {
	execs      atomic.Int32
	dispatches atomic.Int32
	// parked counts the gated execs that are waiting on release right now
	// (they wait, not run, so a test can see that a read has started).
	parked atomic.Int32
	// gated execs wait on release before they run; hold sets it.
	gated       atomic.Bool
	release     chan struct{}
	releaseOnce sync.Once
	// procs are the exec commands still running, each in its own process
	// group, so the test cleanup can kill what a test left behind.
	procsMu sync.Mutex
	procs   map[int]bool
}

// hold makes every exec wait, before it runs, until the returned function is
// called. The function may be called more than once.
func (h *integrityFimHost) hold() func() {
	h.gated.Store(true)
	return func() { h.releaseOnce.Do(func() { close(h.release) }) }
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
	h := &integrityFimHost{release: make(chan struct{}), procs: map[int]bool{}}
	var mu sync.Mutex
	var open []net.Conn
	t.Cleanup(func() {
		h.releaseOnce.Do(func() { close(h.release) }) // no exec stays parked
		_ = ln.Close()
		mu.Lock()
		for _, c := range open {
			_ = c.Close()
		}
		mu.Unlock()
		h.killProcs()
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
		command := string(r.Payload[4 : 4+n])
		if strings.Contains(command, "setsid") {
			h.dispatches.Add(1) // a durable scan dispatch; result reads are not counted
		}
		// Held: the reads of a job's result, not its dispatch (the dispatch
		// returns only after the job is handed over, so it must not wait).
		// The job runs on the host and stays uncollected until release. The
		// hold is bounded, so a wrong cleanup order fails the test.
		if h.gated.Load() && !strings.Contains(command, "setsid") {
			h.parked.Add(1)
			select {
			case <-h.release:
			case <-time.After(integrityHoldLimit):
			}
			h.parked.Add(-1)
		}
		cmd := exec.Command("/bin/sh", "-c", command)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // own group: killProcs reaches its children
		cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
		if err := cmd.Start(); err != nil {
			_ = r.Reply(false, nil)
			return
		}
		h.procsMu.Lock()
		h.procs[cmd.Process.Pid] = true
		h.procsMu.Unlock()
		_ = r.Reply(true, nil)
		status := 0
		var ee *exec.ExitError
		err := cmd.Wait()
		h.procsMu.Lock()
		delete(h.procs, cmd.Process.Pid)
		h.procsMu.Unlock()
		if errors.As(err, &ee) {
			status = ee.ExitCode()
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
		return
	}
}

// killProcs kills the process groups of the exec commands that are still
// running. It is the host's cleanup: a command the test did not wait for must
// not outlive the test.
func (h *integrityFimHost) killProcs() {
	h.procsMu.Lock()
	defer h.procsMu.Unlock()
	for pid := range h.procs {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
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

// pendingDigest is the digest of the executor's one pending proposal of the
// scan host, as the approval CLI reads it.
func (s *integrityScan) pendingDigest(t *testing.T) string {
	t.Helper()
	pl, err := s.client.ListPendingBaselines(s.ctx, &pb.ListPendingBaselinesRequest{HostId: s.host})
	if err != nil || len(pl.GetProposals()) != 1 {
		t.Fatalf("pending proposals: %v (%d)", err, len(pl.GetProposals()))
	}
	return pl.GetProposals()[0].GetProposalDigest()
}

// integrityServer is one runServer process of a test. The data directory
// outlives it, so a later start serves the same server database.
type integrityServer struct {
	base    string
	log     *syncBuffer
	cancel  context.CancelFunc
	done    chan error
	stopped bool
}

// startIntegrityServer runs runServer on dir with the executor socket of r.
// A non-empty webhook is the receiver of the server's notifications.
func startIntegrityServer(t *testing.T, r *integrityE2ERig, dir, webhook string) *integrityServer {
	t.Helper()
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	listen := freeListenAddr(t)
	cfg := map[string]any{"public_origin": netdevE2EOrigin, "data_dir": dir, "listen": listen,
		"executor_socket": r.sock, "executor_user": me.Username}
	if webhook != "" {
		cfg["notifications"] = nrNotifications(webhook, "")["notifications"]
	}
	path := writeConfig(t, dir, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	s := &integrityServer{base: "http://" + listen, log: &syncBuffer{}, cancel: cancel, done: make(chan error, 1)}
	go func() { s.done <- runServer(ctx, []string{"-config", path}, s.log, vulnHooks{}) }()
	t.Cleanup(func() { s.stop(t) })
	waitFor(t, "the server to serve /login", func() bool {
		resp, err := http.Get(s.base + "/login")
		if err != nil {
			return false
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	return s
}

// stop cancels the server and waits until runServer has returned, so its
// database is closed. Calling it again does nothing.
func (s *integrityServer) stop(t *testing.T) {
	t.Helper()
	if s.stopped {
		return
	}
	s.stopped = true
	s.cancel()
	select {
	case err := <-s.done:
		if err != nil {
			t.Errorf("runServer: %v; log: %s", err, s.log.String())
		}
	case <-time.After(15 * time.Second):
		t.Error("runServer did not return after cancel")
	}
}

// integrityReq sends one request over loopback HTTP with the session token.
// A POST carries the server's own origin and a form body. Redirects are not
// followed.
func integrityReq(t *testing.T, base, method, path, token, form string) (int, http.Header, string) {
	t.Helper()
	var body io.Reader = http.NoBody
	if method == http.MethodPost {
		body = strings.NewReader(form)
	}
	req, err := http.NewRequest(method, base+path, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/html")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", netdevE2EOrigin)
	}
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: token})
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(b)
}

// integritySink is the webhook receiver of the notifications: a loopback
// httptest server that keeps every body it gets.
type integritySink struct {
	mu     sync.Mutex
	bodies []string
}

// newIntegritySink starts the receiver and returns it with its URL.
func newIntegritySink(t *testing.T) (*integritySink, string) {
	t.Helper()
	k := &integritySink{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		k.mu.Lock()
		k.bodies = append(k.bodies, string(b))
		k.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return k, srv.URL + "/hook"
}

func (k *integritySink) received() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]string(nil), k.bodies...)
}

// seedServerHost adds the host row the server keeps for a managed host (its
// inventory is outside this test) to the server database in dir. The
// baseline page and the comparisons find the host by that row.
func seedServerHost(t *testing.T, dir, host string) {
	t.Helper()
	db, err := serverdb.Open(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`INSERT INTO hosts (name, created_at, updated_at) VALUES (?, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')`, host); err != nil {
		t.Fatal(err)
	}
}

// tamperServerList changes the size of the entry of path in the stored
// approved list, in the server database of a stopped server, and checks that
// exactly one row changed.
func tamperServerList(t *testing.T, dir, path string) {
	t.Helper()
	db, err := serverdb.Open(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	res, err := db.Exec(`UPDATE fim_baseline_entries SET size = size + 1 WHERE path = ?`, []byte(path))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("changed %d rows for %s (%v), want 1", n, path, err)
	}
}

// integrityAdminEnroll enrolls a security key with the executor's registrar
// (as the admin registration does) and creates alice's web session for it.
// It returns the session token and the key, for the privileged session.
func integrityAdminEnroll(t *testing.T, r *integrityE2ERig, dir string) (string, dexKey) {
	t.Helper()
	key := newDexKey()
	code, _, err := r.reg.CreateCode("alice", "alice key", fmt.Sprintf("admin:uid%d", os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.reg.Begin(code)
	if err != nil {
		t.Fatal(err)
	}
	if b.AuthorizationOptions != nil {
		t.Fatal("the first security key asks for an assertion of an enrolled key")
	}
	opts, err := virtualwebauthn.ParseAttestationOptions(string(b.CreationOptions))
	if err != nil {
		t.Fatal(err)
	}
	att := []byte(virtualwebauthn.CreateAttestationResponse(integrityRP, key.dev, key.cred, *opts))
	if _, err := r.reg.Finish(b.ID, att, nil); err != nil {
		t.Fatalf("enroll the security key: %v", err)
	}
	return createWebSession(t, dir, base64.RawURLEncoding.EncodeToString(key.cred.ID), "alice"), key
}

// integrityPrivilegedSession opens the privileged session of the web session
// over HTTP as the dashboard does: begin, then finish with the key's assertion
// of the options that begin returned. Only then is the session an admin's.
func integrityPrivilegedSession(t *testing.T, base, token string, key dexKey) {
	t.Helper()
	code, body := integrityJSON(t, base, "/privileged/begin", token, `{}`)
	if code != http.StatusOK {
		t.Fatalf("privileged begin: %d %s", code, body)
	}
	var b struct {
		Options json.RawMessage `json:"options"`
	}
	if err := json.Unmarshal([]byte(body), &b); err != nil {
		t.Fatalf("privileged begin body %s: %v", body, err)
	}
	o, err := virtualwebauthn.ParseAssertionOptions(string(b.Options))
	if err != nil {
		t.Fatalf("assertion options: %v", err)
	}
	assertion := virtualwebauthn.CreateAssertionResponse(integrityRP, key.dev, key.cred, *o)
	if code, body := integrityJSON(t, base, "/privileged/finish", token, `{"assertion":`+assertion+`}`); code != http.StatusOK {
		t.Fatalf("privileged finish: %d %s", code, body)
	}
}

// integrityJSON posts a JSON body with the session token and the server's
// origin, and returns the status and the body.
func integrityJSON(t *testing.T, base, path, token, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", netdevE2EOrigin)
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: token})
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// TestIntegrityBaselineChainFromScanToTamperFinding runs the I2 chain over
// runServer, HTTP and the real executor. A leased full fim.scan retains the
// records. The admin requests the initial proposal on the baseline page,
// approves it with the executor's CLI approval (the RPCs of
// `nebula integrity approve --initial`) and confirms it on the page; the
// server stores the list on the executor's match. Then the server's stored
// list is changed: the next comparison makes the executor open a baseline
// tamper finding, which /integrity/status shows in the executor block, and
// the webhook receives an integrity notification without any host path.
func TestIntegrityBaselineChainFromScanToTamperFinding(t *testing.T) {
	r := newIntegrityE2ERig(t)
	dir := t.TempDir()
	token, key := integrityAdminEnroll(t, r, dir)
	sc := newIntegrityScan(t, r, "fim-host-1")
	sc.proposeApprove(t, "full")
	sc.recordOfTestFile(t)
	seedServerHost(t, dir, sc.host)

	page := "/integrity/host/" + sc.host
	srv := startIntegrityServer(t, r, dir, "")
	integrityPrivilegedSession(t, srv.base, token, key)
	if code, hdr, body := integrityReq(t, srv.base, http.MethodPost, page+"/propose", token,
		url.Values{"initial": {"1"}}.Encode()); code != http.StatusSeeOther {
		t.Fatalf("propose the initial baseline on the page: %d %q %s", code, hdr.Get("Location"), body)
	}
	digest := sc.pendingDigest(t)
	_, _, html := integrityReq(t, srv.base, http.MethodGet, page, token, "")
	if !strings.Contains(html, "nebula integrity approve --initial "+sc.host+" "+digest) {
		t.Fatalf("the host page does not show the executor's digest of the proposal:\n%s", html)
	}

	// nebula integrity approve --initial: the previous digest is read first,
	// then the approval is stored by the executor.
	// The admin RPCs are called on the executor's service in-process, as the
	// CLI tests do: the server's client refuses them by design.
	prev, err := r.svc.GetApprovedBaselineDigest(sc.ctx, &pb.GetApprovedBaselineDigestRequest{HostId: sc.host})
	if err != nil || prev.GetApprovedDigest() != "" {
		t.Fatalf("previous approved digest: %q, %v; want none", prev.GetApprovedDigest(), err)
	}
	if _, err := r.svc.ApproveBaselineCLI(sc.ctx, &pb.ApproveBaselineCLIRequest{HostId: sc.host,
		ProposalDigest: digest, Initial: true}); err != nil {
		t.Fatalf("CLI approval: %v", err)
	}

	// The page shows the executor's digest of that approval and offers its
	// confirmation; the confirmation makes the server take the list over.
	_, _, html = integrityReq(t, srv.base, http.MethodGet, page, token, "")
	if !strings.Contains(html, `id="baseline-cli-confirm"`) || !strings.Contains(html, `value="`+digest+`"`) {
		t.Fatalf("no confirmation of the CLI approval on the host page:\n%s", html)
	}
	if code, hdr, body := integrityReq(t, srv.base, http.MethodPost, page+"/confirm-cli", token,
		url.Values{"digest": {digest}}.Encode()); code != http.StatusSeeOther {
		t.Fatalf("confirm on the page: %d %q %s", code, hdr.Get("Location"), body)
	}
	_, _, html = integrityReq(t, srv.base, http.MethodGet, page, token, "")
	if !strings.Contains(html, `id="baseline-cli-confirmed"`) {
		t.Fatalf("the host page does not show the confirmed list:\n%s", html)
	}
	if !strings.Contains(srv.log.String(), baselineReportStoredMsg) {
		t.Fatalf("the server did not store the list on the executor's match; log:\n%s", srv.log.String())
	}
	// Before the change the page must not show this host's finding. The
	// check is on the finding's own line, not on the heading, so it holds
	// whether or not the heading is rendered without findings. The wait
	// below needs that same line, which the restart after the change makes
	// the executor produce.
	_, _, status := integrityReq(t, srv.base, http.MethodGet, integrityStatusPath, token, "")
	if strings.Contains(status, "Host "+sc.host+": berechneter Digest") {
		t.Fatalf("a tamper finding for %s before any change:\n%s", sc.host, status)
	}

	// The server's stored list changes while the server is down. Its first
	// comparison after the start is sent to the executor: a mismatch.
	srv.stop(t)
	tamperServerList(t, dir, sc.hostPath)
	srv = startIntegrityServer(t, r, dir, "")
	waitFor(t, "the executor's tamper finding on /integrity/status", func() bool {
		_, _, body := integrityReq(t, srv.base, http.MethodGet, integrityStatusPath, token, "")
		return strings.Contains(body, "Offene Baseline-Abweichungen (I2)") &&
			strings.Contains(body, "Host "+sc.host+": berechneter Digest")
	})
	if !strings.Contains(srv.log.String(), baselineMismatchMsg) {
		t.Fatalf("no mismatch logged for the changed list; log:\n%s", srv.log.String())
	}
	srv.stop(t)

	// A restart with a webhook: the first notification sync sends the open
	// finding. Every message the receiver gets is checked: the cleanup runs
	// the check again over all of them, after the server has stopped, so a
	// later notification is checked too.
	sink, hook := newIntegritySink(t)
	t.Cleanup(func() { checkIntegrityWebhookBodies(t, sink.received(), sc.hostPath) })
	srv = startIntegrityServer(t, r, dir, hook)
	waitFor(t, "an integrity notification at the webhook", func() bool { return len(sink.received()) > 0 })
	checkIntegrityWebhookBodies(t, sink.received(), sc.hostPath)
}

// checkIntegrityWebhookBodies checks each webhook body: it is a JSON object
// whose kind is an integrity kind, and it names no host path (neither the
// file's path nor any /etc/ path). The kind is read from the parsed object,
// so the check does not depend on the JSON's spacing.
func checkIntegrityWebhookBodies(t *testing.T, bodies []string, hostPath string) {
	t.Helper()
	for _, b := range bodies {
		var p map[string]any
		if err := json.Unmarshal([]byte(b), &p); err != nil {
			t.Errorf("webhook body is not a JSON object (%v): %s", err, b)
			continue
		}
		if k, _ := p["kind"].(string); !strings.HasPrefix(k, "integrity.") {
			t.Errorf("webhook message is not an integrity notification (kind %q): %s", k, b)
		}
		if strings.Contains(b, "/etc/") || strings.Contains(b, hostPath) {
			t.Errorf("webhook message names a host path: %s", b)
		}
	}
}

// TestIntegrityFimScanRevokeDuringJobAndNoRepeatRun: while a durable fim.scan
// job runs (its result read is held at the host), revoking another lease
// returns at once. The held job finishes after release and retains its record.
// After that the lease runner starts no run of the full lease until it is due:
// a clock step past the full interval (advanceClock) makes it due, and the
// tick then starts exactly that run.
func TestIntegrityFimScanRevokeDuringJobAndNoRepeatRun(t *testing.T) {
	r := newIntegrityE2ERig(t)
	sc := newIntegrityScan(t, r, "fim-host-2")
	release := sc.fim.hold()
	t.Cleanup(release)
	sc.proposeApprove(t, "full")
	waitFor(t, "the scan to be dispatched", func() bool {
		sc.ops.RunDueReadGrants(sc.ctx)
		return sc.fim.execs.Load() >= 1
	})
	// The job must be running before the revoke, or the revoke would not
	// wait on anything. The executor's reconcile pass reads the job's result
	// and that read is held at the host, so the read has started (parked) and
	// the job is not collected: the server still shows it as running. The pass
	// blocks on the held read, so it runs in its own goroutine.
	go r.svc.ReconcileOnce(sc.ctx)
	waitFor(t, "the held result read of the running job", func() bool { return sc.fim.parked.Load() >= 1 })
	if st := sc.jobState(t); st != "running" {
		t.Fatalf("the job is %q before the revoke, want running", st)
	}

	// The second lease is approved after the dispatch, so no run of it is
	// ever started. Its revoke must return while the first job is held.
	other := sc.proposeApprove(t, "incremental")
	revoked := make(chan error, 1)
	start := time.Now()
	go func() { revoked <- sc.ops.RevokeReadGrant(sc.ctx, "alice", other) }()
	select {
	case err := <-revoked:
		if err != nil {
			t.Fatalf("revoke while the job runs: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("revoke still waiting after %s while the job is held", time.Since(start))
	}
	if st := sc.jobState(t); st != "running" {
		t.Fatalf("the job is %q after the revoke of another lease, want still running", st)
	}
	if _, recs, err := r.db.FIMRetainedRecords(sc.host); err == nil && len(recs) != 0 {
		t.Fatalf("%d records retained while the job is held", len(recs))
	}

	// Released, the job's result is accepted: the revoked lease was not its
	// lease, so its record is retained.
	release()
	sc.recordOfTestFile(t)

	// Not due yet: the full run has just happened, so ticks start nothing.
	before := sc.fim.dispatches.Load()
	for range 3 {
		sc.ops.RunDueReadGrants(sc.ctx)
	}
	if n := sc.fim.dispatches.Load(); n != before {
		t.Fatalf("%d more fim.scan dispatches after the full run, want none before the next full run is due", n-before)
	}

	// Positive control: move time past the full interval. The lease is now
	// due, so a tick must start the scan. Only with that shown is "no repeat"
	// a property of the schedule rather than of nothing being due.
	sc.advanceClock(t, permit.FimScanFullMinInterval+time.Hour)
	waitFor(t, "the full lease to start its run once it is due", func() bool {
		sc.ops.RunDueReadGrants(sc.ctx)
		return sc.fim.dispatches.Load() > before
	})

	// And again no repeat, now that the new run is the last one.
	before = sc.fim.dispatches.Load()
	for range 3 {
		sc.ops.RunDueReadGrants(sc.ctx)
	}
	if n := sc.fim.dispatches.Load(); n != before {
		t.Fatalf("%d fim.scan dispatches after the due run, want none before the next full run is due", n-before)
	}
}

// advanceClock moves time forward by d for both sides of the scan's
// schedule. The executor reads its clock from the rig (permit.Options.Now).
// The server's scheduler reads its own clock and the run time stored in its
// database, so the stored run time of the host is moved back by d. The step
// must stay inside the lease's lifetime, or the lease expires instead of
// coming due.
func (s *integrityScan) advanceClock(t *testing.T, d time.Duration) {
	t.Helper()
	if life := time.Duration(executions.ReadGrantShortDays) * 24 * time.Hour; d >= life {
		t.Fatalf("a clock step of %s reaches the end of the %s lease", d, life)
	}
	s.r.clock.Add(int64(d))
	res, err := s.serverDB.Exec(`UPDATE execution_hosts SET started_at = started_at - ? WHERE host_id = ? AND started_at > 0`,
		int64(d/time.Second), s.host)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("moved %d run times of %s (%v), want 1", n, s.host, err)
	}
}
