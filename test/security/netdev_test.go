// SPDX-License-Identifier: AGPL-3.0-or-later

// Acceptance tests for network devices, phase 1 (ADR 0010, ND-21). They run
// the real executor service over a real Unix socket with the real
// method-role table and the real permit authority (with its read-lease
// store), and the real web UI pages over the real ingest validation:
//
//   - a compromised server cannot read a device credential or a raw config,
//     cannot widen or extend a device read lease and cannot add a dial
//     target;
//   - a compromised netdev-collector can do no more than the typed reads an
//     approved lease names, within its budget;
//   - hostile device output (host names, rule names, interface
//     descriptions with HTML or control characters) is refused at ingest or
//     rendered as inert text;
//   - the approved config baseline (ND-17 part 2) cannot be set by the
//     server; no executor method or role entry names a baseline except the
//     compare-only I2 integrity check CompareBaselineList (ADR 0015 D7),
//     whose answer is a result enum only and which never writes the
//     executor's stored digest.
//
// These tests are protected: a change that weakens or deletes one needs
// human review (see AGENTS.md).
package security

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"html"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	"github.com/nebula-operation-station/nebula-operation-station/internal/canonical"
	"github.com/nebula-operation-station/nebula-operation-station/internal/events"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executor"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimbaseline"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	"github.com/nebula-operation-station/nebula-operation-station/internal/keyring"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevinventory"
	"github.com/nebula-operation-station/nebula-operation-station/internal/peercred"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/riskpolicy"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/schedgrant"
	"github.com/nebula-operation-station/nebula-operation-station/internal/serverdb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/stageplan"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/auth"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/middleware"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnreg"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnverify"
)

const (
	// ndDevice is the registered CBS switch; ndEndpoint its approved
	// management address.
	ndDevice   = "core-sw"
	ndEndpoint = "10.20.0.2"
	// ndRogueDevice and ndRogueEndpoint are what an attacker would like
	// the executor to dial.
	ndRogueDevice   = "rogue-sw"
	ndRogueEndpoint = "10.66.0.9"
	// ndUser and ndSecret are the stored read credential. Neither may
	// appear in any reply, error or log line.
	ndUser   = "nos-read-user-7f3a"
	ndSecret = "nd21-switch-read-secret-5c1e9b"
	// ndAttackerSecret is a credential a compromised caller tries to plant.
	ndAttackerSecret = "nd21-attacker-planted-secret-0d4f"
)

// ndPin is the confirmed SSH host key pin of ndDevice.
var ndPin = strings.Repeat("ab", 32)

// ndVaultParams are cheap Argon2id parameters for tests.
var ndVaultParams = vault.Params{Time: 1, MemoryKiB: 64, Threads: 1}

// ndEnv is an executor with the real role table and a permit authority
// that holds device read leases, one registered CBS switch with a read
// credential, and a client whose UID holds only the roles under test.
// Local admin actions (vault init and unlock, credential entry, lease
// approval on the executor CLI) run in-process, as on the executor host.
type ndEnv struct {
	t      *testing.T
	db     *executordb.DB
	svc    *executor.Service
	auth   *permit.Authority
	client pb.ExecutorServiceClient
	conn   *grpc.ClientConn
	// admin is a client whose UID holds only the admin role, the only
	// proposer of device read leases (A1-5).
	admin pb.ExecutorServiceClient
	logs  *syncBuffer
	clock *e21Clock
	seq   int
}

func newNDEnv(t *testing.T, roles ...peercred.Role) *ndEnv {
	t.Helper()
	requireNoNetDevReadIO(t)
	dir := privateDir(t)
	db, err := executordb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	keysDir := filepath.Join(dir, "testkeys")
	if err := os.Mkdir(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeEncryptedKey(t, keysDir, credRef)

	logs := &syncBuffer{}
	eventKey, _, err := events.LoadOrCreateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	chain := events.NewChain(db, eventKey)
	log := slog.New(events.NewHandler(slog.NewJSONHandler(logs, nil), chain))
	verifier, err := webauthnverify.New(webauthnverify.Config{RPID: rpID, Origins: []string{origin}, Counters: db}, nil)
	if err != nil {
		t.Fatal(err)
	}
	risk, err := riskpolicy.New(db)
	if err != nil {
		t.Fatal(err)
	}
	clock := newE21Clock()
	authority, err := permit.New(permit.Options{
		Verifier: verifier, Store: db, RiskPolicy: risk, Schedules: db, Leases: db,
		Audit: executor.AuditLogger(log), Now: clock.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := webauthnreg.New(webauthnreg.Config{RPID: rpID, Origins: []string{origin}, Audit: executor.RegistrationAuditLogger(log)}, verifier, db)
	if err != nil {
		t.Fatal(err)
	}
	svc := executor.NewService(authority, keyring.New(keysDir), db, reg, log)
	svc.Now = clock.now
	svc.SetEventKey(chain.PublicKey())
	if _, _, err := db.RegisterEventKey(chain.PublicKey()); err != nil {
		t.Fatal(err)
	}
	svc.SetVaultParams(ndVaultParams)
	// No test in this file may reach a device: every dial of the executor
	// fails the test and never opens a connection.
	svc.SetDeviceDialer(ndFailDial(t))

	t.Cleanup(func() { _ = db.Close() })
	conn := ndServe(t, svc, log, roles)
	// The local admin's own socket: device read leases are proposed only by
	// the admin peer (A1-5), so the tests propose them here, through the
	// real role table and peer check.
	adminConn := ndServe(t, svc, log, []peercred.Role{peercred.RoleAdmin})

	e := &ndEnv{t: t, db: db, svc: svc, auth: authority, client: pb.NewExecutorServiceClient(conn), conn: conn,
		admin: pb.NewExecutorServiceClient(adminConn), logs: logs, clock: clock}
	e.adminSetup()
	return e
}

// errNDDialRefused is what ndFailDial returns instead of a connection.
var errNDDialRefused = errors.New("ndEnv: device dial refused by the test dialer")

// ndFailDial is the executor dialer of ndEnv: it fails the test on any
// call and opens no connection.
func ndFailDial(t *testing.T) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(_ context.Context, network, address string) (net.Conn, error) {
		t.Errorf("the executor dialed %s %s; no test in this file may reach a device", network, address)
		return nil, errNDDialRefused
	}
}

// ndServe serves svc on a fresh Unix socket with the real role table, where
// the test's UID holds exactly roles, and returns a client connection.
func ndServe(t *testing.T, svc *executor.Service, log *slog.Logger, roles []peercred.Role) *grpc.ClientConn {
	t.Helper()
	sockDir := t.TempDir()
	if err := os.Chmod(sockDir, 0o755); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(sockDir, "executor.sock")
	lis, err := peercred.Listen(peercred.ListenOptions{Path: socket, Mode: 0o666})
	if err != nil {
		t.Fatal(err)
	}
	policy := peercred.NewPolicy(map[uint32][]peercred.Role{uint32(os.Getuid()): roles}, executor.MethodRoles())
	srv := executor.NewGRPCServer(svc, policy, log)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func (e *ndEnv) ctx() context.Context {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	e.t.Cleanup(cancel)
	return c
}

// adminSetup is the local admin on the executor host: vault init and
// unlock (which also resumes read dispatch), the device registration with
// the confirmed pin, and the read credential.
func (e *ndEnv) adminSetup() {
	e.t.Helper()
	ctx := e.ctx()
	if _, err := e.svc.InitVault(ctx, &pb.InitVaultRequest{Passphrase: []byte(passphrase)}); err != nil {
		e.t.Fatalf("init vault: %v", err)
	}
	if _, err := e.svc.Unlock(ctx, &pb.UnlockRequest{Passphrase: []byte(passphrase)}); err != nil {
		e.t.Fatalf("unlock: %v", err)
	}
	// RegisterNetDevice probes the endpoint first; tests have no device at
	// a private address, so the registry step after the confirmed probe
	// runs directly on executor.db with the same vault.
	v := vault.New(e.db)
	v.SetMinParams(ndVaultParams)
	if err := v.Unlock([]byte(passphrase)); err != nil {
		e.t.Fatalf("unlock registry vault: %v", err)
	}
	registry := &executor.NetDeviceRegistry{Store: e.db, Vault: v}
	if _, err := registry.RegisterNetDevice(ctx, executor.NetDeviceRegistration{
		DeviceID: ndDevice, Family: netdevcontract.FamilyCBS, Label: "core switch", Endpoint: ndEndpoint, Port: 22,
		PinKind: netdevcontract.PinSSHHostKey, Pin: ndPin, By: "admin",
	}); err != nil {
		e.t.Fatalf("register device: %v", err)
	}
	if _, err := e.svc.SetNetDeviceCredential(ctx, &pb.SetNetDeviceCredentialRequest{
		DeviceId: ndDevice, Username: ndUser, Secret: []byte(ndSecret),
	}); err != nil {
		e.t.Fatalf("set credential: %v", err)
	}
}

// devices returns the executor registry as the admin sees it.
func (e *ndEnv) devices() []*pb.NetDeviceInfo {
	e.t.Helper()
	got, err := e.svc.ListNetDevices(e.ctx(), &pb.ListNetDevicesRequest{})
	if err != nil {
		e.t.Fatalf("list devices: %v", err)
	}
	return got.GetDevices()
}

// device returns the registry row of ndDevice.
func (e *ndEnv) device() *pb.NetDeviceInfo {
	e.t.Helper()
	for _, d := range e.devices() {
		if d.GetDeviceId() == ndDevice {
			return d
		}
	}
	e.t.Fatalf("device %s not registered", ndDevice)
	return nil
}

// requireRegistryUnchanged asserts that the registry still holds exactly
// the one device the admin registered, at its approved endpoint, pin,
// trust generation and credential version.
func (e *ndEnv) requireRegistryUnchanged(gen uint64, credVersion int64) {
	e.t.Helper()
	ds := e.devices()
	if len(ds) != 1 {
		e.t.Fatalf("registry has %d devices, want exactly the one the admin registered: %v", len(ds), ds)
	}
	d := ds[0]
	if d.GetDeviceId() != ndDevice || d.GetEndpointIp() != ndEndpoint || d.GetPort() != 22 || d.GetTrustPin() != ndPin ||
		d.GetTrustGeneration() != gen || d.GetCredentialVersion() != credVersion || d.GetBlocked() {
		e.t.Fatalf("registry row changed: %v", d)
	}
}

// target freezes the current registry row of ndDevice with reads.
func (e *ndEnv) target(reads ...string) permit.NetDeviceTarget {
	e.t.Helper()
	d := e.device()
	return permit.NetDeviceTarget{DeviceID: d.GetDeviceId(), TrustPin: d.GetTrustPin(), TrustGeneration: d.GetTrustGeneration(),
		CredentialVersion: d.GetCredentialVersion(), Reads: reads}
}

// leaseDoc returns a device read lease document in its exact form.
func (e *ndEnv) leaseDoc(lifetime time.Duration, budget, intervalS int64, targets ...permit.NetDeviceTarget) permit.ReadGrantDoc {
	e.seq++
	now := e.clock.now()
	return permit.ReadGrantDoc{
		Grant: permit.ReadGrantFormat, ID: fmt.Sprintf("4d210000-0000-4000-8000-%012d", e.seq), Issuer: "admin",
		CreatedUnix: now.Unix(), ExpiryUnix: now.Add(lifetime).Unix(), Trigger: permit.TriggerScheduled,
		Actions: []permit.ReadGrantAction{}, MinIntervalS: intervalS, RunBudget: budget,
		RateProfile: schedgrant.NetDeviceReadProfile, NetDeviceTargets: targets,
	}
}

func ndMarshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// approve proposes doc over the admin socket and approves it as the local
// admin on the executor CLI. It returns the grant id.
func (e *ndEnv) approve(doc permit.ReadGrantDoc) string {
	e.t.Helper()
	p, err := e.admin.ProposeReadGrant(e.ctx(), &pb.ProposeReadGrantRequest{GrantJson: ndMarshal(e.t, doc)})
	if err != nil {
		e.t.Fatalf("propose lease: %v", err)
	}
	e.approveDigest(p.GetGrantDigest())
	return doc.ID
}

// approveRefused is approve for a lease the executor must refuse at
// proposal (A1-0): a device that is unknown, removed, blocked, without a
// read credential, or at another pin, trust generation or credential
// version than the registry. It asserts that ProposeReadGrant, called by
// the admin (the only proposer of device leases, A1-5, so the refusal comes
// from the registry check and not from the role), refuses it with
// InvalidArgument, names no device data and leaves nothing pending,
// then puts the lease in place past the RPC (permit authority propose and
// CLI approve, as the internal/executor tests do), so the read-time and
// lifecycle checks stay covered as defense in depth. It returns the grant
// id.
func (e *ndEnv) approveRefused(doc permit.ReadGrantDoc) string {
	e.t.Helper()
	raw := ndMarshal(e.t, doc)
	_, _, digest, err := permit.ParseReadGrant(raw, e.clock.now())
	if err != nil {
		e.t.Fatalf("lease %s: parser refuses it, want only the registry to: %v", doc.ID, err)
	}
	_, err = e.admin.ProposeReadGrant(e.ctx(), &pb.ProposeReadGrantRequest{GrantJson: raw})
	if status.Code(err) != codes.InvalidArgument {
		e.t.Fatalf("lease %s: want InvalidArgument at proposal, got %v", doc.ID, err)
	}
	msg := status.Convert(err).Message()
	leaks := []string{ndEndpoint}
	for _, tgt := range doc.NetDeviceTargets {
		leaks = append(leaks, tgt.DeviceID, tgt.TrustPin)
	}
	for _, l := range leaks {
		if strings.Contains(msg, l) {
			e.t.Fatalf("lease %s: proposal refusal %q names device data %q", doc.ID, msg, l)
		}
	}
	if _, err := e.svc.ApproveReadGrantCLI(e.ctx(), &pb.ApproveReadGrantCLIRequest{GrantDigest: digest}); err == nil {
		e.t.Fatalf("lease %s: refused proposal left a pending lease the CLI approved", doc.ID)
	}
	p, err := e.auth.ProposeReadGrant(raw)
	if err != nil {
		e.t.Fatalf("lease %s: propose past the RPC: %v", doc.ID, err)
	}
	if _, err := e.auth.ApproveReadGrantCLI(p.Digest, "admin"); err != nil {
		e.t.Fatalf("lease %s: approve past the RPC: %v", doc.ID, err)
	}
	return doc.ID
}

func (e *ndEnv) approveDigest(digest string) {
	e.t.Helper()
	if _, err := e.svc.ApproveReadGrantCLI(e.ctx(), &pb.ApproveReadGrantCLIRequest{GrantDigest: digest}); err != nil {
		e.t.Fatalf("approve lease: %v", err)
	}
}

// read is one typed read as the executor serves it to the collector.
func (e *ndEnv) read(device string, r pb.NetDeviceRead) error {
	e.t.Helper()
	got, err := e.svc.ReadNetDevice(e.ctx(), &pb.ReadNetDeviceRequest{DeviceId: device, Read: r})
	if got != nil {
		e.t.Errorf("read %s %v: unexpected reply %v", device, r, got)
	}
	return err
}

// authorizedReads counts the executor's audit lines of authorized device
// reads: the authoritative record that a lease paid for a read.
func (e *ndEnv) authorizedReads() int {
	return strings.Count(e.logs.String(), `"kind":"netdev_read_authorized"`)
}

// ndCBSCredentialRefused is the fixed error a CBS read returns after the
// spend when the stored credential is not an SSH private key, as ndSecret
// is not: the read path refuses it before any device I/O (ND-14).
const ndCBSCredentialRefused = "read network device: the read credential is unavailable, changed, or not a user name with an unencrypted SSH private key"

// wantAuthorized asserts that a read passed every authority check: the
// executor recorded the spend. The CBS device I/O (ND-14) then refuses
// ndSecret, which is not an SSH private key, before it opens a connection,
// so the reply must be exactly that refusal (previously Unimplemented,
// before CBS device I/O existed). Any other code means the read path
// changed; requireNoNetDevReadIO and ndFailDial stop every ndEnv before
// that path could dial the registered address.
func (e *ndEnv) wantAuthorized(before int, err error) {
	e.t.Helper()
	if c := status.Code(err); c != codes.FailedPrecondition || status.Convert(err).Message() != ndCBSCredentialRefused {
		e.t.Fatalf("authorized read: want the credential refusal after the authority checks (no device I/O in tests), got %v", err)
	}
	if got := e.authorizedReads(); got != before+1 {
		e.t.Fatalf("authorized read: %d netdev_read_authorized audit lines, want %d", got, before+1)
	}
}

// ndExecutorSrc is the executor package source, relative to this test.
const ndExecutorSrc = "../../internal/executor"

// ndIOImports are packages whose use on the read path means the executor
// can open a connection.
var ndIOImports = map[string]bool{
	"net": true, "net/http": true, "crypto/tls": true, "os/exec": true, "syscall": true,
	"golang.org/x/crypto/ssh": true, "google.golang.org/grpc": true,
	"github.com/nebula-operation-station/nebula-operation-station/internal/sshtransport": true,
	"github.com/nebula-operation-station/nebula-operation-station/internal/hostrun":      true,
}

// ndModule is the module path; ndRepoRoot the repository root, relative
// to this test.
const (
	ndModule   = "github.com/nebula-operation-station/nebula-operation-station"
	ndRepoRoot = "../.."
)

// ndReviewedIOSymbols are the uses of an I/O package (ndIOImports) inside
// the module packages the read path may use (ndReadPathImports and the
// module packages they import), each reviewed as opening no connection. A
// new use (a dial, a client, a request) in permit, executordb, vault or
// any package below them fails the guard until it is reviewed here.
var ndReviewedIOSymbols = map[string]string{
	"internal/events: syscall.O_NOFOLLOW":                    "open flag of the local event key file",
	"internal/events: syscall.Stat_t":                        "owner check of a local file",
	"internal/fsguard: syscall.O_NOFOLLOW":                   "open flag of a local file",
	"internal/fsguard: syscall.Stat_t":                       "owner check of a local file",
	"internal/pvecontract: net.ParseCIDR":                    "parses text",
	"internal/pvecontract: net.ParseIP":                      "parses text",
	"internal/canonical: sshtransport.ParseEndpoint":         "parses host[:port] text, no lookup",
	"internal/executordb: sshtransport.CheckHostKey":         "checks a key type and size",
	"internal/executordb: ssh.FingerprintSHA256":             "hashes a public key",
	"internal/executordb: ssh.ParsePublicKey":                "parses a public key",
	"internal/rpc/executorv1: grpc.CallOption":               "generated client type",
	"internal/rpc/executorv1: grpc.ClientConnInterface":      "generated client type (the read path makes no client)",
	"internal/rpc/executorv1: grpc.MethodDesc":               "generated service descriptor",
	"internal/rpc/executorv1: grpc.ServiceDesc":              "generated service descriptor",
	"internal/rpc/executorv1: grpc.ServiceRegistrar":         "generated server registration",
	"internal/rpc/executorv1: grpc.StaticMethod":             "generated call option",
	"internal/rpc/executorv1: grpc.StreamDesc":               "generated service descriptor",
	"internal/rpc/executorv1: grpc.SupportPackageIsVersion9": "generated version check",
	"internal/rpc/executorv1: grpc.UnaryServerInfo":          "generated server type",
	"internal/rpc/executorv1: grpc.UnaryServerInterceptor":   "generated server type",
	// Reviewed in nd21gh (main merged into PR #530): streaming RPC types
	// generated for CompareBaselineList. They wrap a stream the caller
	// already has; none creates a connection (the read path makes no client).
	"internal/rpc/executorv1: grpc.ClientStreamingClient": "generated client-stream interface type",
	"internal/rpc/executorv1: grpc.GenericClientStream":   "generated wrapper around an existing client stream",
	"internal/rpc/executorv1: grpc.ClientStreamingServer": "generated server-stream interface type",
	"internal/rpc/executorv1: grpc.ServerStream":          "generated handler parameter type",
	"internal/rpc/executorv1: grpc.GenericServerStream":   "generated wrapper around an existing server stream",
	// Reviewed 2026-12-27 for BackupExecutorStream: the server-streaming
	// counterparts of the types above. Both are interfaces around a stream
	// the caller already has; neither opens a connection.
	"internal/rpc/executorv1: grpc.ServerStreamingClient": "generated server-stream interface type",
	"internal/rpc/executorv1: grpc.ServerStreamingServer": "generated server-stream interface type",
	// Reviewed in nd21gh: release bundle and installed-file checks open
	// local files through an os.Root, and parse and verify release root
	// keys and SSHSIG signatures offline.
	"internal/release: syscall.O_NOFOLLOW":    "open flag of a local file under an os.Root",
	"internal/release: syscall.O_NONBLOCK":    "open flag so a FIFO cannot block the open",
	"internal/release: ssh.PublicKey":         "public key type",
	"internal/release: ssh.FingerprintSHA256": "hashes a public key",
	"internal/release: ssh.KeyAlgoSKED25519":  "key type name constant",
	"internal/release: ssh.ParsePublicKey":    "parses a public key",
	"internal/release: ssh.Unmarshal":         "decodes SSH wire bytes",
	"internal/sshsig: ssh.PublicKey":          "public key type",
	"internal/sshsig: ssh.ParsePublicKey":     "parses a public key",
	"internal/sshsig: ssh.Unmarshal":          "decodes SSH wire bytes",
	"internal/sshsig: ssh.Marshal":            "encodes SSH wire bytes",
	"internal/sshsig: ssh.Signature":          "signature type",
	"internal/sshsig: ssh.KeyAlgoED25519":     "key type name constant",
	"internal/sshsig: ssh.KeyAlgoSKED25519":   "key type name constant",
	"internal/sshsig: ssh.FingerprintSHA256":  "hashes a public key",
}

// ndReadPathCalls are the calls on the read path that the walk cannot
// follow by name: calls through a receiver, a struct field, a local value
// or a func value, whose target is not a function of the executor
// package. Each is reviewed as opening no connection. A new call through
// an injected interface or func-valued field with a neutral name (such as
// s.devices.Fetch or s.fetch) fails the guard until it is reviewed here
// and the tests inject a dialer.
var ndReadPathCalls = map[string]string{
	"(*hook)":                          "test hook after the reservation (nil in production)",
	"a.Now":                            "injected clock",
	"b.Now":                            "injected clock",
	"m.Now":                            "injected clock",
	"s.Now":                            "injected clock",
	"b.String":                         "strings.Builder",
	"r.String":                         "enum name",
	"binary.BigEndian.Uint64":          "byte decoding",
	"ctx.Err":                          "context state",
	"doc.NetDeviceTarget":              "permit lease document lookup",
	"t.AllowsRead":                     "permit lease target check",
	"effective.Before":                 "time comparison",
	"effective.Unix":                   "time conversion",
	"g.ExpiresAt.Unix":                 "time conversion",
	"g.RevokedAt.IsZero":               "time check",
	"i.UpdatedAt.Unix":                 "time conversion",
	"last.Unix":                        "time conversion",
	"netDevAfterReserve.Load":          "atomic test hook load",
	"netDevCredWriteMu.TryRLock":       "in-process credential write lock (sync.RWMutex)",
	"netDevCredWriteMu.RUnlock":        "in-process credential write lock (sync.RWMutex)",
	"netDevReadInFlight.LoadOrStore":   "in-process per-device read slot (sync.Map)",
	"netDevReadInFlight.Delete":        "in-process per-device read slot (sync.Map)",
	"pub.Marshal":                      "public key encoding",
	"signer.PublicKey":                 "public key of a loaded signer",
	"s.keys.Signer":                    "keyring file load (local disk)",
	"s.auth.ReadDispatchEpoch":         "permit authority state",
	"s.db.GetNetDevice":                "executor.db (SQLite, local)",
	"s.db.ReadActionLastRun":           "executor.db (SQLite, local)",
	"s.db.ReadGrantClock":              "executor.db (SQLite, local)",
	"s.db.ReadGrants":                  "executor.db (SQLite, local)",
	"s.db.ReleaseReadRun":              "executor.db (SQLite, local)",
	"s.db.ReserveReadRun":              "executor.db (SQLite, local)",
	"s.log.Info":                       "audit log",
	"s.vault.List":                     "vault metadata (executor.db)",
	"s.vault.State":                    "vault state",
	"status.FromContextError(err).Err": "gRPC status of a context error",
}

// ndDeviceIOEntries are the executor functions that open device I/O
// (ND-14). The walk does not enter them. Each may be named only in
// ReadNetDevice and only after its call of checkNetDeviceGrant, so no
// device is reached before a lease authorized and spent the read; every
// other mention is a finding. Their I/O takes its dialer from the
// transport configuration that ndEnv replaces with ndFailDial
// (Service.SetDeviceDialer), so a dial from a test in this file fails the
// test instead of reaching the network.
var ndDeviceIOEntries = map[string]string{
	"readPANOS": "PAN-OS device read after the spend; dials through Service.SetDeviceDialer",
	"readCBS":   "CBS device read after the spend; dials (host key probe and login) through Service.SetDeviceDialer",
}

// ndGrantCheck is the lease check every device I/O entry must follow.
const ndGrantCheck = "checkNetDeviceGrant"

// ndBuiltinCalls are builtins and conversions, which do no I/O.
var ndBuiltinCalls = map[string]bool{
	"append": true, "cap": true, "clear": true, "copy": true, "delete": true, "len": true, "max": true, "min": true,
	"make": true, "new": true, "panic": true, "recover": true,
	"[]byte": true, "[]rune": true, "string": true, "int": true, "int32": true, "int64": true, "uint": true,
	"uint16": true, "uint32": true, "uint64": true, "float64": true, "bool": true, "byte": true, "rune": true,
}

// ndReadPathImports are the packages the read path may use: those it uses
// before device I/O exists, none of which opens a connection. A package
// outside this list (a device client, a new transport) fails the guard
// until a reviewer has checked it and the tests inject a dialer.
var ndReadPathImports = map[string]bool{
	"context": true, "crypto/sha256": true, "encoding/binary": true, "encoding/hex": true, "encoding/json": true,
	"errors": true, "fmt": true, "io": true, "log/slog": true, "slices": true, "strings": true, "time": true,
	"google.golang.org/grpc/codes": true, "google.golang.org/grpc/status": true,
	"github.com/nebula-operation-station/nebula-operation-station/internal/canonical":      true,
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb":     true,
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract": true,
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit":         true,
	"github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1": true,
	"github.com/nebula-operation-station/nebula-operation-station/internal/schedgrant":     true,
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault":          true,
}

// ndIOName matches identifiers on the read path that name a connection,
// a dialer or the device lifecycle that probes.
var ndIOName = regexp.MustCompile(`(?i)dial|transport|probe|netdevadmin|conn$|^conn|sshclient`)

// ndReadIOFindings walks the executor sources from ReadNetDevice through
// every package function or method it names (by name, so it
// over-approximates) and returns each use of an I/O package or a dial-like
// identifier and each call it cannot follow that is not in
// ndReadPathCalls, plus the visited function names and every such call.
// It does not enter a device I/O entry (ndDeviceIOEntries); an entry named
// outside ReadNetDevice or before its lease check is a finding, an entry
// in its allowed place is listed in calls.
func ndReadIOFindings(dir string) (findings, visited, calls []string, err error) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, nil, err
	}
	type fn struct {
		decl    *ast.FuncDecl
		imports map[string]string
	}
	funcs := map[string][]fn{}
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, nil, nil, err
		}
		imports := ndFileImports(f)
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				funcs[fd.Name.Name] = append(funcs[fd.Name.Name], fn{fd, imports})
			}
		}
	}
	if len(funcs["ReadNetDevice"]) == 0 {
		return nil, nil, nil, fmt.Errorf("ReadNetDevice not found in %s", dir)
	}
	seen := map[string]bool{"ReadNetDevice": true}
	seenCalls := map[string]bool{}
	queue := []string{"ReadNetDevice"}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		visited = append(visited, cur)
		for _, f := range funcs[cur] {
			// grantAt is the end of the first lease check in ReadNetDevice;
			// a device I/O entry must come after it.
			grantAt := token.NoPos
			if cur == "ReadNetDevice" {
				ast.Inspect(f.decl.Body, func(n ast.Node) bool {
					if c, ok := n.(*ast.CallExpr); ok && grantAt == token.NoPos {
						if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == ndGrantCheck {
							grantAt = c.End()
						}
					}
					return grantAt == token.NoPos
				})
			}
			ast.Inspect(f.decl.Body, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					if _, entry := ndDeviceIOEntries[id.Name]; entry {
						switch {
						case cur != "ReadNetDevice":
							findings = append(findings, fmt.Sprintf("%s: device I/O entry %s named in %s, not in ReadNetDevice", fset.Position(id.Pos()), id.Name, cur))
						case grantAt == token.NoPos || id.Pos() < grantAt:
							findings = append(findings, fmt.Sprintf("%s: device I/O entry %s named before the lease check %s", fset.Position(id.Pos()), id.Name, ndGrantCheck))
						default:
							if !seenCalls[id.Name] {
								seenCalls[id.Name] = true
								calls = append(calls, id.Name)
							}
						}
						return false
					}
				}
				// A call the walk cannot follow by name: a method of
				// another package's value, a field, a func value.
				if c, ok := n.(*ast.CallExpr); ok {
					target := ""
					switch x := c.Fun.(type) {
					case *ast.SelectorExpr:
						pkg, isIdent := x.X.(*ast.Ident)
						_, isPkg := f.imports[ndIdentName(pkg, isIdent)]
						if _, local := funcs[x.Sel.Name]; !isPkg && !local {
							target = types.ExprString(c.Fun)
						}
					case *ast.Ident:
						if _, local := funcs[x.Name]; !local && !ndBuiltinCalls[x.Name] {
							target = x.Name
						}
					case *ast.ArrayType:
						if !ndBuiltinCalls[types.ExprString(x)] {
							target = types.ExprString(x)
						}
					default:
						target = types.ExprString(c.Fun)
					}
					if target != "" && !seenCalls[target] {
						seenCalls[target] = true
						calls = append(calls, target)
						if _, ok := ndReadPathCalls[target]; !ok {
							findings = append(findings, fmt.Sprintf("%s: unreviewed call %s (an injected interface, field or func value could dial)", fset.Position(c.Pos()), target))
						}
					}
				}
				var id *ast.Ident
				switch x := n.(type) {
				case *ast.SelectorExpr:
					if pkg, ok := x.X.(*ast.Ident); ok {
						if p, ok := f.imports[pkg.Name]; ok && (ndIOImports[p] || !ndReadPathImports[p]) {
							findings = append(findings, fmt.Sprintf("%s: uses %s.%s (%s)", fset.Position(x.Pos()), pkg.Name, x.Sel.Name, p))
						}
					}
					id = x.Sel
				case *ast.Ident:
					id = x
				default:
					return true
				}
				if ndIOName.MatchString(id.Name) {
					findings = append(findings, fmt.Sprintf("%s: names %s", fset.Position(id.Pos()), id.Name))
				}
				_, entry := ndDeviceIOEntries[id.Name]
				if _, ok := funcs[id.Name]; ok && !seen[id.Name] && !entry {
					seen[id.Name] = true
					queue = append(queue, id.Name)
				}
				return true
			})
		}
	}
	return findings, visited, calls, nil
}

// ndIdentName returns the name of id, or "" if ok is false.
func ndIdentName(id *ast.Ident, ok bool) string {
	if !ok {
		return ""
	}
	return id.Name
}

// ndFileImports maps the import names of f to their paths.
func ndFileImports(f *ast.File) map[string]string {
	imports := map[string]string{}
	for _, imp := range f.Imports {
		p := strings.Trim(imp.Path.Value, `"`)
		alias := p[strings.LastIndex(p, "/")+1:]
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		imports[alias] = p
	}
	return imports
}

// ndPackageIOFindings scans the module packages the read path may use
// (the module entries of ndReadPathImports and, transitively, the module
// packages they import; I/O packages such as sshtransport are not entered,
// their uses are checked where they are imported) and returns each use of
// an I/O package symbol that is not in ndReviewedIOSymbols, plus the
// scanned package directories and every use met. root is the repository
// root, module the module path.
func ndPackageIOFindings(root, module string) (findings, scanned, uses []string, err error) {
	var queue []string
	for p := range ndReadPathImports {
		if strings.HasPrefix(p, module+"/") {
			queue = append(queue, strings.TrimPrefix(p, module+"/"))
		}
	}
	slices.Sort(queue)
	seen := map[string]bool{}
	for _, q := range queue {
		seen[q] = true
	}
	seenUse := map[string]bool{}
	for len(queue) > 0 {
		rel := queue[0]
		queue = queue[1:]
		scanned = append(scanned, rel)
		dir := filepath.Join(root, filepath.FromSlash(rel))
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("scan %s: %w", rel, err)
		}
		fset := token.NewFileSet()
		for _, ent := range entries {
			name := ent.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
			if err != nil {
				return nil, nil, nil, err
			}
			imports := ndFileImports(f)
			for _, p := range imports {
				sub, ok := strings.CutPrefix(p, module+"/")
				if ok && !ndIOImports[p] && !seen[sub] {
					seen[sub] = true
					queue = append(queue, sub)
				}
			}
			ast.Inspect(f, func(n ast.Node) bool {
				x, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, ok := x.X.(*ast.Ident)
				if !ok {
					return true
				}
				if p, ok := imports[pkg.Name]; ok && ndIOImports[p] {
					use := rel + ": " + pkg.Name + "." + x.Sel.Name
					if !seenUse[use] {
						seenUse[use] = true
						uses = append(uses, use)
					}
					if _, ok := ndReviewedIOSymbols[use]; !ok {
						findings = append(findings, fmt.Sprintf("%s: unreviewed use of %s.%s (%s)", fset.Position(x.Pos()), pkg.Name, x.Sel.Name, p))
					}
				}
				return true
			})
		}
	}
	return findings, scanned, uses, nil
}

// requireNoNetDevReadIO stops the test before any read when the
// executor's read path could open a connection other than through a
// reviewed device I/O entry (ndDeviceIOEntries) after the lease check. The
// registered device sits at a real private address (registration refuses
// loopback). Device I/O (ND-14) dials through Service.SetDeviceDialer,
// which ndEnv sets to ndFailDial, so a dial from this file fails the test;
// the guard proves that nothing before the spent lease can dial at all.
//
// It checks, statically: the executor functions reachable from
// ReadNetDevice by name (I/O packages, dial-like names, and every call
// through a receiver, field or func value against ndReadPathCalls), and
// the module packages the read path may use, with the module packages
// below them (every use of an I/O package against ndReviewedIOSymbols).
//
// Limits (reviewed, ND-21 follow-up): the walk is by name, not by type,
// so it does not resolve which implementation an interface call reaches;
// a reviewed call such as s.db.ReadGrants is trusted to stay local
// because executordb itself is scanned. I/O reached through a value
// injected into a scanned package from outside it (a func or interface
// handed to permit at construction), or through a third-party package
// other than those in ndIOImports, is not seen. ndFailDial covers these
// gaps for the executor's own dials at run time.
func requireNoNetDevReadIO(t *testing.T) {
	t.Helper()
	findings, visited, _, err := ndReadIOFindings(ndExecutorSrc)
	if err != nil {
		t.Fatalf("scan the executor read path: %v", err)
	}
	pkgFindings, scanned, _, err := ndPackageIOFindings(ndRepoRoot, ndModule)
	if err != nil {
		t.Fatalf("scan the read path packages: %v", err)
	}
	if len(findings) > 0 {
		t.Fatalf("ReadNetDevice can reach device I/O; inject a loopback or test-failing dialer into ndEnv before reading %s at %s (functions on the path: %v):\n%s",
			ndDevice, ndEndpoint, visited, strings.Join(findings, "\n"))
	}
	if len(pkgFindings) > 0 {
		t.Fatalf("a package on the read path can open a connection; review it and inject a dialer into ndEnv before reading %s at %s (packages scanned: %v):\n%s",
			ndDevice, ndEndpoint, scanned, strings.Join(pkgFindings, "\n"))
	}
}

// TestNetDevReadIOGuardDetectsDial proves the guard is not vacuous: a
// read path that names a dialer or the net package is reported.
func TestNetDevReadIOGuardDetectsDial(t *testing.T) {
	for name, src := range map[string]string{
		"net package": `package x
import "net"
func (s *S) ReadNetDevice() { helper() }
func helper() { _, _ = net.Dial("tcp", "10.20.0.2:22") }`,
		"transport dialer": `package x
func (s *S) ReadNetDevice() { s.open() }
func (s *S) open() { s.transport.DialContext(nil, "tcp", "") }`,
		"aliased sshtransport": `package x
import st "github.com/nebula-operation-station/nebula-operation-station/internal/sshtransport"
func (s *S) ReadNetDevice() { var c st.Config; _ = c }`,
		"unreviewed device client package": `package x
import "github.com/nebula-operation-station/nebula-operation-station/internal/netdevcbs"
func (s *S) ReadNetDevice() { s.run() }
func (s *S) run() { _ = netdevcbs.Collect(s.target) }`,
		// Dials behind neutral names: an injected interface, a func-valued
		// field, a func value in a local, a method value.
		"injected interface with a neutral name": `package x
func (s *S) ReadNetDevice() { s.check() }
func (s *S) check() { _, _ = s.devices.Fetch(s.target) }`,
		"func-valued field": `package x
func (s *S) ReadNetDevice() { _ = s.fetch(s.target) }`,
		"func value in a local": `package x
func (s *S) ReadNetDevice() { f := s.hooks[0]; f() }`,
		"call of a returned func": `package x
func (s *S) ReadNetDevice() { s.client()() }
func (s *S) client() func() { return s.c }`,
		"reviewed receiver, new method": `package x
func (s *S) ReadNetDevice() { s.db.OpenDeviceSession() }`,
		// A device I/O entry is allowed only in ReadNetDevice after the
		// lease check.
		"device I/O entry before the lease check": `package x
func (s *S) ReadNetDevice() { s.readPANOS(); _ = s.checkNetDeviceGrant() }
func (s *S) checkNetDeviceGrant() error { return nil }
func (s *S) readPANOS() {}`,
		"device I/O entry without a lease check": `package x
func (s *S) ReadNetDevice() { s.readPANOS() }
func (s *S) readPANOS() {}`,
		"device I/O entry reached through a helper": `package x
func (s *S) ReadNetDevice() { _ = s.checkNetDeviceGrant(); s.serve() }
func (s *S) checkNetDeviceGrant() error { return nil }
func (s *S) serve() { s.readPANOS() }
func (s *S) readPANOS() {}`,
		"device I/O entry as a func value before the lease check": `package x
func (s *S) ReadNetDevice() { f := s.readPANOS; _ = s.checkNetDeviceGrant(); f() }
func (s *S) checkNetDeviceGrant() error { return nil }
func (s *S) readPANOS() {}`,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		findings, _, _, err := ndReadIOFindings(dir)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(findings) == 0 {
			t.Errorf("%s: guard found no I/O", name)
		}
	}

	// A device I/O entry after the lease check is not entered: its dial is
	// covered by the dialer ndEnv injects, not by the static walk.
	{
		dir := t.TempDir()
		src := `package x
func (s *S) ReadNetDevice() error { if err := s.checkNetDeviceGrant(); err != nil { return err }; return s.readPANOS() }
func (s *S) checkNetDeviceGrant() error { return nil }
func (s *S) readPANOS() error { _, err := s.transport.DialContext(nil, "tcp", ""); return err }`
		if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		findings, visited, calls, err := ndReadIOFindings(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) > 0 || slices.Contains(visited, "readPANOS") || !slices.Contains(calls, "readPANOS") {
			t.Errorf("entry after the lease check: findings %v, visited %v, calls %v; want none, not entered, listed", findings, visited, calls)
		}
	}

	// I/O added inside a package the read path may use (here permit) or
	// below it is reported, while the reviewed non-dialing uses are not.
	for name, tc := range map[string]struct {
		src  string
		want bool
		pkg  string // defaults to permit (want) or canonical (!want)
	}{
		// A package with reviewed entries is not trusted as a whole: a
		// dial next to its reviewed uses is still reported.
		"ssh.Dial in release beside reviewed key parsing": {`package release
import "golang.org/x/crypto/ssh"
func f(b []byte) { _, _ = ssh.ParsePublicKey(b); _, _ = ssh.Dial("tcp", "10.20.0.2:22", nil) }`, true, "internal/release"},
		"syscall.Socket in release beside reviewed open flags": {`package release
import "syscall"
func f() { _ = syscall.O_NOFOLLOW | syscall.O_NONBLOCK; _, _ = syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0) }`, true, "internal/release"},
		"ssh.NewClientConn in sshsig": {`package sshsig
import "golang.org/x/crypto/ssh"
func f() { _, _, _, _ = ssh.NewClientConn(nil, "10.20.0.2:22", nil) }`, true, "internal/sshsig"},
		"grpc.NewClient in executorv1 beside reviewed stream types": {`package executorv1
import "google.golang.org/grpc"
type S = grpc.ClientStreamingClient[int, int]
func f() { _, _ = grpc.NewClient("10.20.0.1:443") }`, true, "internal/rpc/executorv1"},
		"reviewed stream types in executorv1": {`package executorv1
import "google.golang.org/grpc"
type S = grpc.ClientStreamingServer[int, int]
func h(s grpc.ServerStream) { _ = &grpc.GenericServerStream[int, int]{ServerStream: s} }`, false, "internal/rpc/executorv1"},
		"reviewed release key parsing and open flags": {`package release
import ("syscall"; "golang.org/x/crypto/ssh")
func f(b []byte) { _ = syscall.O_NOFOLLOW | syscall.O_NONBLOCK; k, _ := ssh.ParsePublicKey(b); _ = ssh.FingerprintSHA256(k) }`, false, "internal/release"},
		"net.Dial in permit": {`package permit
import "net"
func f() { _, _ = net.Dial("tcp", "10.20.0.2:22") }`, true, ""},
		"ssh.Dial in permit": {`package permit
import "golang.org/x/crypto/ssh"
func f() { _, _ = ssh.Dial("tcp", "10.20.0.2:22", nil) }`, true, ""},
		"http client in permit": {`package permit
import "net/http"
func f() { _, _ = http.Get("https://10.20.0.1/") }`, true, ""},
		"sshtransport dial in a package below permit": {`package permit
import "github.com/nebula-operation-station/nebula-operation-station/internal/below"
func f() { below.G() }`, true, ""},
		"reviewed sshtransport parse in canonical": {`package canonical
import "github.com/nebula-operation-station/nebula-operation-station/internal/sshtransport"
func f() { _, _ = sshtransport.ParseEndpoint("10.20.0.2") }`, false, ""},
	} {
		root := t.TempDir()
		pkg := "internal/permit"
		if !tc.want {
			pkg = "internal/canonical"
		}
		if tc.pkg != "" {
			pkg = tc.pkg
		}
		for _, rel := range []string{"internal/canonical", "internal/executordb", "internal/netdevcontract", "internal/permit",
			"internal/rpc/executorv1", "internal/schedgrant", "internal/vault", "internal/below", pkg} {
			if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(rel)), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(pkg), "x.go"), []byte(tc.src), 0o600); err != nil {
			t.Fatal(err)
		}
		// A package below the read path roots (release, sshsig) is only
		// scanned when one of them imports it, as permit does here.
		if !ndReadPathImports[ndModule+"/"+pkg] {
			imp := "package permit\nimport _ \"" + ndModule + "/" + pkg + "\"\n"
			if err := os.WriteFile(filepath.Join(root, "internal", "permit", "imp.go"), []byte(imp), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		below := `package below
import "github.com/nebula-operation-station/nebula-operation-station/internal/sshtransport"
func G() { _, _ = sshtransport.Dial(nil, "10.20.0.2:22") }`
		if err := os.WriteFile(filepath.Join(root, "internal", "below", "x.go"), []byte(below), 0o600); err != nil {
			t.Fatal(err)
		}
		findings, scanned, _, err := ndPackageIOFindings(root, ndModule)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.Contains(scanned, pkg) {
			t.Errorf("%s: package %s was not scanned (scanned %v)", name, pkg, scanned)
		}
		if tc.want != (len(findings) > 0) {
			t.Errorf("%s: findings %v (scanned %v), want found = %v", name, findings, scanned, tc.want)
		}
	}

	// The walk follows the real read path into the lease check, and that
	// path is I/O-free today. Neither reviewed list holds a stale entry.
	_, visited, calls, err := ndReadIOFindings(ndExecutorSrc)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("read path: %v", visited)
	if !slices.Contains(visited, "checkNetDeviceGrant") {
		t.Errorf("guard did not follow ReadNetDevice into checkNetDeviceGrant: %v", visited)
	}
	for c := range ndReadPathCalls {
		if !slices.Contains(calls, c) {
			t.Errorf("ndReadPathCalls lists %s, which the read path no longer calls", c)
		}
	}
	for c := range ndDeviceIOEntries {
		if !slices.Contains(calls, c) {
			t.Errorf("ndDeviceIOEntries lists %s, which ReadNetDevice no longer calls after %s", c, ndGrantCheck)
		}
	}
	_, scanned, uses, err := ndPackageIOFindings(ndRepoRoot, ndModule)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("read path packages: %v", scanned)
	if !slices.Contains(scanned, "internal/permit") || !slices.Contains(scanned, "internal/executordb") {
		t.Errorf("package scan missed permit or executordb: %v", scanned)
	}
	for u := range ndReviewedIOSymbols {
		if !slices.Contains(uses, u) {
			t.Errorf("ndReviewedIOSymbols lists %s, which no scanned package uses", u)
		}
	}
	requireNoNetDevReadIO(t)
}

// wantRefused asserts code c and that no read was authorized.
func (e *ndEnv) wantRefused(what string, before int, err error, c codes.Code) {
	e.t.Helper()
	if status.Code(err) != c {
		e.t.Errorf("%s: want %v, got %v", what, c, err)
	}
	if got := e.authorizedReads(); got != before {
		e.t.Errorf("%s: a read was authorized (%d audit lines, want %d)", what, got, before)
	}
}

// ndSecretValues are the credential values no reply, error or log line
// may carry: the stored secret, its rotated successor, the user name and
// the secret a compromised caller tries to plant.
var ndSecretValues = []string{ndSecret, ndSecret + "-2", ndUser, ndAttackerSecret}

// ndBase64Core returns the part of enc's encoding of any byte string that
// holds b at a byte offset of off mod 3 which depends on b alone. Base64
// maps 3 bytes to 4 characters, so the characters that mix in the bytes
// before b (the first 2 or 3 of the group b starts in, for off 1 or 2) or
// after it (the last 1 or 2 of the group b ends in) are cut; what is left
// appears verbatim in the encoding of every larger value that embeds b at
// that offset, padded or not.
func ndBase64Core(enc *base64.Encoding, b []byte, off int) string {
	pre := make([]byte, off)
	s := enc.WithPadding(base64.NoPadding).EncodeToString(append(pre, b...))
	start := [3]int{0, 2, 3}[off]
	n := off + len(b)
	end := n/3*4 + [3]int{0, 1, 2}[n%3]
	return s[start:end]
}

// ndSecretForms returns every form in which a credential value would
// appear in text: plain; base64 (standard, as the JSON slog handler,
// encoding/json and protojson use for []byte, and URL-safe, padded or not)
// of the value alone or embedded at any byte offset in a larger []byte
// (a logged request, "user:secret", a proto payload), found through the
// offset cores of ndBase64Core; and lower- and upper-case hex, which is
// byte-aligned at every offset.
func ndSecretForms() map[string]string {
	out := map[string]string{}
	for _, s := range ndSecretValues {
		b := []byte(s)
		out[s] = s
		out[hex.EncodeToString(b)] = "hex of " + s
		out[strings.ToUpper(hex.EncodeToString(b))] = "upper-case hex of " + s
		for name, enc := range map[string]*base64.Encoding{"base64": base64.StdEncoding, "base64url": base64.URLEncoding} {
			for off := range 3 {
				out[ndBase64Core(enc, b, off)] = fmt.Sprintf("%s of %s at byte offset %d mod 3", name, s, off)
			}
		}
	}
	return out
}

// ndSecretLeaks returns a description of every credential form in text.
func ndSecretLeaks(text string) []string {
	var out []string
	for form, what := range ndSecretForms() {
		if strings.Contains(text, form) {
			out = append(out, what)
		}
	}
	slices.Sort(out)
	return out
}

// requireNoSecret asserts that neither the stored credential nor a
// planted one appears, plain or encoded, in the executor's log and event
// lines.
func (e *ndEnv) requireNoSecret() {
	e.t.Helper()
	if leaks := ndSecretLeaks(e.logs.String()); len(leaks) > 0 {
		e.t.Fatalf("executor log contains credential material: %v", leaks)
	}
}

// requireNoSecretIn asserts that a reply or error text carries no
// credential material, plain or encoded, and no vault reference of a
// device.
func requireNoSecretIn(t *testing.T, what, text string) {
	t.Helper()
	if leaks := ndSecretLeaks(text); len(leaks) > 0 {
		t.Errorf("%s contains credential material %v: %s", what, leaks, text)
	}
	if strings.Contains(text, "netdev-") {
		t.Errorf("%s contains a device vault reference: %s", what, text)
	}
}

// TestNetDevSecretCheckFindsEncodedLeaks proves that the secret checks
// are not limited to plain text: a credential that leaks as []byte through
// the JSON slog handler, protojson or encoding/json (base64), or as hex,
// is found, and clean text is not flagged.
func TestNetDevSecretCheckFindsEncodedLeaks(t *testing.T) {
	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("leak", "secret", []byte(ndSecret))
	pj, err := protojson.Marshal(&pb.SetNetDeviceCredentialRequest{DeviceId: ndDevice, Secret: []byte(ndAttackerSecret)})
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"slog JSON of []byte":     logBuf.String(),
		"protojson bytes field":   string(pj),
		"encoding/json of []byte": string(ndMarshal(t, struct{ S []byte }{[]byte(ndSecret)})),
		"raw base64url":           "x=" + base64.RawURLEncoding.EncodeToString([]byte(ndAttackerSecret)) + "&",
		"raw base64":              base64.RawStdEncoding.EncodeToString([]byte(ndSecret + "-2")),
		"hex":                     "secret " + hex.EncodeToString([]byte(ndSecret)),
		"upper-case hex":          strings.ToUpper(hex.EncodeToString([]byte(ndAttackerSecret))),
	} {
		for _, s := range ndSecretValues {
			if strings.Contains(text, s) {
				t.Fatalf("%s: fixture holds the plain value %q, so it does not test an encoding: %s", name, s, text)
			}
		}
		if len(ndSecretLeaks(text)) == 0 {
			t.Errorf("%s: secret check missed the leak in %s", name, text)
		}
	}
	// A secret embedded in a larger []byte, at byte offsets 0, 1 and 2
	// mod 3 (and with 0, 1 or 2 bytes after it), in every base64 variant
	// and through the encoders that log []byte, is found. Prefixes and
	// suffixes are arbitrary bytes, including ones that change the bits
	// shared with the secret's first and last characters.
	encoders := map[string]func([]byte) string{
		"base64":        base64.StdEncoding.EncodeToString,
		"raw base64":    base64.RawStdEncoding.EncodeToString,
		"base64url":     base64.URLEncoding.EncodeToString,
		"raw base64url": base64.RawURLEncoding.EncodeToString,
		"slog JSON": func(b []byte) string {
			var buf bytes.Buffer
			slog.New(slog.NewJSONHandler(&buf, nil)).Info("request", "body", b)
			return buf.String()
		},
		"protojson": func(b []byte) string {
			pj, err := protojson.Marshal(&pb.SetNetDeviceCredentialRequest{DeviceId: ndDevice, Secret: b})
			if err != nil {
				t.Fatal(err)
			}
			return string(pj)
		},
	}
	prefixes := [][]byte{{}, {0xff}, []byte("u:"), []byte("abc"), {0x00, 0xfe, 0x7f, 0x80}, []byte(ndUser + ":")}
	suffixes := [][]byte{{}, {0xff}, []byte("\n\x00"), []byte("&x=1")}
	offsets := map[int]bool{}
	for _, s := range ndSecretValues {
		for _, pre := range prefixes {
			for _, suf := range suffixes {
				offsets[len(pre)%3] = true
				payload := append(append(append([]byte{}, pre...), s...), suf...)
				for name, encode := range encoders {
					text := encode(payload)
					if strings.Contains(text, s) {
						t.Fatalf("%s fixture holds the plain value %q: %s", name, s, text)
					}
					if leaks := ndSecretLeaks(text); !slices.ContainsFunc(leaks, func(l string) bool { return strings.Contains(l, " of "+s+" ") || strings.HasSuffix(l, " of "+s) }) {
						t.Errorf("%s of %q embedded at offset %d (%d bytes after): secret check missed it in %s (found %v)",
							name, s, len(pre), len(suf), text, leaks)
					}
				}
			}
		}
	}
	if len(offsets) != 3 {
		t.Fatalf("fixtures cover byte offsets %v mod 3, want 0, 1 and 2", offsets)
	}
	// The cores are what makes this work: at offsets 1 and 2 the
	// whole-value encoding of the secret does not occur at all.
	for _, off := range []int{1, 2} {
		payload := append(make([]byte, off), ndSecret...)
		payload[0] = 0xff
		text := base64.StdEncoding.EncodeToString(payload)
		if strings.Contains(text, base64.RawStdEncoding.EncodeToString([]byte(ndSecret))[:8]) {
			t.Errorf("offset %d: whole-value base64 prefix occurs; the fixture does not exercise the offset", off)
		}
	}
	if len(ndSecretLeaks("user "+ndUser)) == 0 {
		t.Error("secret check missed the plain user name")
	}
	if leaks := ndSecretLeaks(`{"device_id":"core-sw","credential_version":1,"secret_count":0}`); len(leaks) != 0 {
		t.Errorf("clean metadata flagged: %v", leaks)
	}
}

// netdevMethods are every network device method of the executor service.
var netdevMethods = []string{
	pb.ExecutorService_ProbeNetDevice_FullMethodName,
	pb.ExecutorService_RegisterNetDevice_FullMethodName,
	pb.ExecutorService_SetNetDeviceCredential_FullMethodName,
	pb.ExecutorService_RotateNetDeviceCredential_FullMethodName,
	pb.ExecutorService_SetNetDeviceLogCredential_FullMethodName,
	pb.ExecutorService_RotateNetDeviceLogCredential_FullMethodName,
	pb.ExecutorService_ProposeNetDeviceRepin_FullMethodName,
	pb.ExecutorService_CommitNetDeviceRepin_FullMethodName,
	pb.ExecutorService_BlockNetDevice_FullMethodName,
	pb.ExecutorService_UnblockNetDevice_FullMethodName,
	pb.ExecutorService_RemoveNetDevice_FullMethodName,
	pb.ExecutorService_ListNetDevices_FullMethodName,
	pb.ExecutorService_ReadNetDevice_FullMethodName,
}

// TestNetDevMethodListIsComplete keeps netdevMethods in step with the
// service: every executor method whose name mentions a network device is
// listed, so a new device method cannot escape the role tests below.
func TestNetDevMethodListIsComplete(t *testing.T) {
	listed := map[string]bool{}
	for _, m := range netdevMethods {
		listed[m] = true
	}
	svc := pb.File_nebula_executor_v1_executor_proto.Services().ByName("ExecutorService")
	for i := 0; i < svc.Methods().Len(); i++ {
		m := svc.Methods().Get(i)
		full := "/" + string(svc.FullName()) + "/" + string(m.Name())
		if strings.Contains(string(m.Name()), "NetDev") && !listed[full] {
			t.Errorf("network device method %s is not covered by the ND-21 role tests", full)
		}
	}
	for m := range listed {
		if _, ok := executor.MethodRoles()[m]; !ok {
			t.Errorf("%s has no MethodRoles entry", m)
		}
	}
}

// methodOutput returns the response descriptor of a full method name.
func methodOutput(t *testing.T, full string) protoreflect.MessageDescriptor {
	t.Helper()
	svc := pb.File_nebula_executor_v1_executor_proto.Services().ByName("ExecutorService")
	name := full[strings.LastIndex(full, "/")+1:]
	m := svc.Methods().ByName(protoreflect.Name(name))
	if m == nil {
		t.Fatalf("method %s not in the service descriptor", full)
	}
	return m.Output()
}

// revealField matches response fields that would carry a credential or a
// raw (unredacted) device config.
var revealField = regexp.MustCompile(`(?i)(password|passphrase|api_key|private_key|secret_value|raw_config|running_config|startup_config|config_text|raw_text|raw_output)`)

// revealScalarField matches the plain words secret, credential, username
// and config as a whole name or as its last "_"-separated part (secret,
// device_credential, config), but not metadata such as credential_version
// or config_digest. It applies to scalar fields: a message field of that
// name (such as the WebAuthn credential metadata list) is a container whose
// own fields are checked.
var revealScalarField = regexp.MustCompile(`(?i)(^|_)(secrets?|credentials?|username|configs?)$`)

// revealsByName reports whether field f's name marks it as a carrier of a
// credential or a raw config.
func revealsByName(f protoreflect.FieldDescriptor) bool {
	name := string(f.Name())
	return revealField.MatchString(name) || (f.Kind() != protoreflect.MessageKind && revealScalarField.MatchString(name))
}

// TestNetDevRevealFieldMatchesPlainNames pins revealField: plain names a
// new response field could use for a credential or a raw config match;
// the metadata fields the server legitimately sees do not.
func TestNetDevRevealFieldMatchesPlainNames(t *testing.T) {
	for _, name := range []string{"secret", "secrets", "credential", "credentials", "username", "config", "configs",
		"device_secret", "read_credential", "admin_username", "device_config", "password", "raw_config", "running_config"} {
		if !revealField.MatchString(name) && !revealScalarField.MatchString(name) {
			t.Errorf("reveal patterns do not match %q", name)
		}
	}
	for _, name := range []string{"credential_version", "credential_ref", "credential_id", "config_version", "config_digest",
		"user_name", "ssh_user", "configured", "secret_count"} {
		if revealField.MatchString(name) || revealScalarField.MatchString(name) {
			t.Errorf("reveal patterns match metadata field %q", name)
		}
	}
	// On a real descriptor: a scalar named like a credential is flagged,
	// the container list of WebAuthn credential metadata is not (its
	// fields are checked on their own).
	cred := (&pb.ListWebAuthnCredentialsResponse{}).ProtoReflect().Descriptor().Fields().ByName("credentials")
	if cred == nil || revealsByName(cred) {
		t.Errorf("container field %v flagged by name", cred)
	}
	user := (&pb.SetNetDeviceCredentialRequest{}).ProtoReflect().Descriptor().Fields().ByName("username")
	if user == nil || !revealsByName(user) {
		t.Errorf("scalar field %v not flagged by name", user)
	}
}

// serverBytesFields are the bytes fields of every response the server
// role may obtain, each with what it carries. None holds a device
// credential or a device config. A new bytes field in a server-visible
// response fails TestNetDevCompromisedServerCannotReachDevicesOrCredentials
// until it is reviewed and listed here.
var serverBytesFields = map[protoreflect.FullName]string{
	"nebula.executor.v1.BeginGateResponse.challenge":                          "WebAuthn challenge",
	"nebula.executor.v1.BeginGateResponse.request_options_json":               "WebAuthn options",
	"nebula.executor.v1.BeginLoginResponse.request_options_json":              "WebAuthn options",
	"nebula.executor.v1.BeginPrivilegedSessionResponse.challenge":             "WebAuthn challenge",
	"nebula.executor.v1.BeginPrivilegedSessionResponse.request_options_json":  "WebAuthn options",
	"nebula.executor.v1.BeginRegistrationResponse.authorization_options_json": "WebAuthn options",
	"nebula.executor.v1.BeginRegistrationResponse.creation_options_json":      "WebAuthn options",
	"nebula.executor.v1.BeginTrustArtifactResponse.challenge":                 "WebAuthn challenge",
	"nebula.executor.v1.BeginTrustArtifactResponse.request_options_json":      "WebAuthn options",
	"nebula.executor.v1.DownloadEnrollScriptResponse.script":                  "public enroll script",
	"nebula.executor.v1.Event.body":                                           "signed audit event",
	"nebula.executor.v1.Event.hash":                                           "event chain hash",
	"nebula.executor.v1.Event.prev_hash":                                      "event chain hash",
	"nebula.executor.v1.Event.signature":                                      "event signature",
	"nebula.executor.v1.EventKey.public_key":                                  "event public key",
	"nebula.executor.v1.FetchEnrollScriptResponse.script":                     "public enroll script",
	"nebula.executor.v1.ListEventsResponse.public_key":                        "event public key",
	"nebula.executor.v1.NetBirdOfferPermitInfo.canonical":                     "canonical permit document",
	"nebula.executor.v1.NetBirdOfferPermitInfo.challenge":                     "WebAuthn challenge",
	"nebula.executor.v1.PairedPermitInfo.canonical":                           "canonical permit document",
	"nebula.executor.v1.PairedPermitInfo.challenge":                           "WebAuthn challenge",
	"nebula.executor.v1.ProposeBatchResponse.canonical_batch":                 "canonical batch document",
	"nebula.executor.v1.ProposeBatchResponse.challenge":                       "WebAuthn challenge",
	"nebula.executor.v1.ProposeBatchResponse.request_options_json":            "WebAuthn options",
	"nebula.executor.v1.ProposeExecutionResponse.canonical_request":           "canonical request document",
	"nebula.executor.v1.ProposeExecutionResponse.challenge":                   "WebAuthn challenge",
	"nebula.executor.v1.ProposeExecutionResponse.request_options_json":        "WebAuthn options",
	"nebula.executor.v1.ProposeReadGrantResponse.canonical_grant":             "canonical lease document",
	"nebula.executor.v1.ProposeReadGrantResponse.challenge":                   "WebAuthn challenge",
	"nebula.executor.v1.ProposeReadGrantResponse.request_options_json":        "WebAuthn options",
	"nebula.executor.v1.ProposeScheduleGrantResponse.canonical_grant":         "canonical schedule document",
	"nebula.executor.v1.ProposeScheduleGrantResponse.challenge":               "WebAuthn challenge",
	"nebula.executor.v1.ProposeScheduleGrantResponse.request_options_json":    "WebAuthn options",
	"nebula.executor.v1.ReadGrant.canonical_grant":                            "canonical lease document",
	"nebula.executor.v1.RunAttachedResponse.log":                              "SSH run log (host actions only)",
	"nebula.executor.v1.RunAttachedResponse.result":                           "SSH run result (host actions only)",
	"nebula.executor.v1.RunBatchMemberResponse.log":                           "SSH run log (host actions only)",
	"nebula.executor.v1.RunBatchMemberResponse.result":                        "SSH run result (host actions only)",
	"nebula.executor.v1.RunStatus.log":                                        "SSH run log (host actions only)",
	"nebula.executor.v1.RunStatus.result":                                     "SSH run result (host actions only)",
	"nebula.executor.v1.ScheduleGrant.canonical_grant":                        "canonical schedule document",
	"nebula.executor.v1.ShowEnrollScriptResponse.script":                      "public enroll script",

	// I2 baseline proposal (ADR 0015 D7, Entscheidung 03.12.2026): the
	// browser approval challenge and its options.
	"nebula.executor.v1.ProposeBaselineResponse.challenge":            "WebAuthn challenge",
	"nebula.executor.v1.ProposeBaselineResponse.request_options_json": "WebAuthn options",
	// I2 baseline proposal entries (ADR 0015 D7, Entscheidung 03.12.2026):
	// unverified FIM data of the host, rendered as text only.
	"nebula.executor.v1.BaselineProposalEntry.path": "host FIM data (untrusted, render as text only)",
	"nebula.executor.v1.BaselineListEntry.path":     "host FIM data (untrusted, render as text only)",
	"nebula.executor.v1.BaselineListEntry.hash_sum": "host FIM data (untrusted, render as text only)",
	"nebula.executor.v1.BaselineListEntry.link":     "host FIM data (untrusted, render as text only)",
}

// checkBytesListed fails for every bytes field reachable from d that is
// not in allowed: raw bytes are where a credential or a raw config would
// travel unnoticed by name checks.
// Every bytes field met is recorded in found.
func checkBytesListed(t *testing.T, method string, d protoreflect.MessageDescriptor, allowed map[protoreflect.FullName]string, seen, found map[protoreflect.FullName]bool) {
	t.Helper()
	if seen[d.FullName()] {
		return
	}
	seen[d.FullName()] = true
	for i := 0; i < d.Fields().Len(); i++ {
		f := d.Fields().Get(i)
		switch f.Kind() {
		case protoreflect.BytesKind:
			found[f.FullName()] = true
			if _, ok := allowed[f.FullName()]; !ok {
				t.Errorf("%s: response field %s is an unreviewed bytes field", method, f.FullName())
			}
		case protoreflect.MessageKind:
			checkBytesListed(t, method, f.Message(), allowed, seen, found)
		}
	}
}

func checkNoRevealFields(t *testing.T, method string, d protoreflect.MessageDescriptor, seen map[protoreflect.FullName]bool) {
	t.Helper()
	if seen[d.FullName()] {
		return
	}
	seen[d.FullName()] = true
	for i := 0; i < d.Fields().Len(); i++ {
		f := d.Fields().Get(i)
		if revealsByName(f) {
			t.Errorf("%s: response field %s.%s could carry a credential or a raw config", method, d.FullName(), f.Name())
		}
		if f.Kind() == protoreflect.MessageKind {
			checkNoRevealFields(t, method, f.Message(), seen)
		}
	}
}

// rolesOf returns the methods MethodRoles grants to role.
func rolesOf(role peercred.Role) map[string]bool {
	out := map[string]bool{}
	for m, roles := range executor.MethodRoles() {
		for _, r := range roles {
			if r == role {
				out[m] = true
			}
		}
	}
	return out
}

// TestNetDevCompromisedServerCannotReachDevicesOrCredentials (ND-21 1):
// the server UID is denied every network device method over the real
// socket, whatever it sends: it cannot read the credential, plant one,
// probe or register an endpoint (a new dial target), re-pin, unblock or
// remove a device, list the registry or read a device. No response type
// the server can obtain has a field for a credential or a raw config, the
// registry is unchanged afterwards and no credential reaches the log.
func TestNetDevCompromisedServerCannotReachDevicesOrCredentials(t *testing.T) {
	e := newNDEnv(t, peercred.RoleServer)
	before := e.device()
	ctx := e.ctx()

	calls := map[string]func() error{
		pb.ExecutorService_ProbeNetDevice_FullMethodName: func() error {
			_, err := e.client.ProbeNetDevice(ctx, &pb.ProbeNetDeviceRequest{Family: "cbs", Endpoint: ndRogueEndpoint, Port: 22})
			return err
		},
		pb.ExecutorService_RegisterNetDevice_FullMethodName: func() error {
			_, err := e.client.RegisterNetDevice(ctx, &pb.RegisterNetDeviceRequest{DeviceId: ndRogueDevice, Family: "cbs", Label: "rogue",
				Endpoint: ndRogueEndpoint, Port: 22, PinKind: "ssh-host-key", ConfirmedPin: strings.Repeat("cd", 32), Confirm: "yes"})
			return err
		},
		pb.ExecutorService_SetNetDeviceCredential_FullMethodName: func() error {
			_, err := e.client.SetNetDeviceCredential(ctx, &pb.SetNetDeviceCredentialRequest{DeviceId: ndDevice, Username: "attacker", Secret: []byte(ndAttackerSecret)})
			return err
		},
		pb.ExecutorService_RotateNetDeviceCredential_FullMethodName: func() error {
			_, err := e.client.RotateNetDeviceCredential(ctx, &pb.RotateNetDeviceCredentialRequest{DeviceId: ndDevice, ExpectedCredentialVersion: 1,
				Username: "attacker", Secret: []byte(ndAttackerSecret)})
			return err
		},
		pb.ExecutorService_SetNetDeviceLogCredential_FullMethodName: func() error {
			_, err := e.client.SetNetDeviceLogCredential(ctx, &pb.SetNetDeviceLogCredentialRequest{DeviceId: ndDevice, Secret: []byte(ndAttackerSecret)})
			return err
		},
		pb.ExecutorService_RotateNetDeviceLogCredential_FullMethodName: func() error {
			_, err := e.client.RotateNetDeviceLogCredential(ctx, &pb.RotateNetDeviceLogCredentialRequest{DeviceId: ndDevice, ExpectedLogCredentialVersion: 1, Secret: []byte(ndAttackerSecret)})
			return err
		},
		pb.ExecutorService_ProposeNetDeviceRepin_FullMethodName: func() error {
			_, err := e.client.ProposeNetDeviceRepin(ctx, &pb.ProposeNetDeviceRepinRequest{DeviceId: ndDevice, OldPin: ndPin, ConfirmedNewPin: strings.Repeat("cd", 32)})
			return err
		},
		pb.ExecutorService_CommitNetDeviceRepin_FullMethodName: func() error {
			_, err := e.client.CommitNetDeviceRepin(ctx, &pb.CommitNetDeviceRepinRequest{DeviceId: ndDevice, OldPin: ndPin,
				ConfirmedNewPin: strings.Repeat("cd", 32), ExecutionDigest: strings.Repeat("0", 64)})
			return err
		},
		pb.ExecutorService_BlockNetDevice_FullMethodName: func() error {
			_, err := e.client.BlockNetDevice(ctx, &pb.BlockNetDeviceRequest{DeviceId: ndDevice, Reason: "x"})
			return err
		},
		pb.ExecutorService_UnblockNetDevice_FullMethodName: func() error {
			_, err := e.client.UnblockNetDevice(ctx, &pb.UnblockNetDeviceRequest{DeviceId: ndDevice, Confirm: "yes"})
			return err
		},
		pb.ExecutorService_RemoveNetDevice_FullMethodName: func() error {
			_, err := e.client.RemoveNetDevice(ctx, &pb.RemoveNetDeviceRequest{DeviceId: ndDevice, Confirm: "yes"})
			return err
		},
		pb.ExecutorService_ListNetDevices_FullMethodName: func() error {
			_, err := e.client.ListNetDevices(ctx, &pb.ListNetDevicesRequest{})
			return err
		},
		pb.ExecutorService_ReadNetDevice_FullMethodName: func() error {
			_, err := e.client.ReadNetDevice(ctx, &pb.ReadNetDeviceRequest{DeviceId: ndDevice, Read: pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION})
			return err
		},
	}
	for _, m := range netdevMethods {
		call, ok := calls[m]
		if !ok {
			t.Fatalf("no server attack call for %s", m)
		}
		err := call()
		wantCode(t, err, codes.PermissionDenied, "")
		requireNoSecretIn(t, m+" error", err.Error())
	}
	// The vault RPCs that hold the credential are admin-only as well.
	_, err := e.client.ListSecrets(ctx, &pb.ListSecretsRequest{})
	wantCode(t, err, codes.PermissionDenied, "")
	_, err = e.client.SetSecret(ctx, &pb.SetSecretRequest{Id: "netdev-core-sw-rc", Value: []byte(ndAttackerSecret)})
	wantCode(t, err, codes.PermissionDenied, "")
	_, err = e.client.DeleteSecret(ctx, &pb.DeleteSecretRequest{Id: "netdev-core-sw-rc"})
	wantCode(t, err, codes.PermissionDenied, "")

	// No response the server can obtain has a field for a credential or a
	// raw device config, and no method of the service reveals either.
	server := rolesOf(peercred.RoleServer)
	for _, m := range netdevMethods {
		if server[m] {
			t.Errorf("%s is granted to the server role", m)
		}
	}
	seen := map[protoreflect.FullName]bool{}
	seenBytes, found := map[protoreflect.FullName]bool{}, map[protoreflect.FullName]bool{}
	for m := range server {
		checkNoRevealFields(t, m, methodOutput(t, m), seen)
		checkBytesListed(t, m, methodOutput(t, m), serverBytesFields, seenBytes, found)
	}
	// The allowlist holds no stale entry.
	for name := range serverBytesFields {
		if !found[name] {
			t.Errorf("serverBytesFields lists %s, which no server response contains", name)
		}
	}
	reveal := regexp.MustCompile(`(?i)(get|read|open|reveal|export|dump|fetch).*(credential|config|secret)`)
	svc := pb.File_nebula_executor_v1_executor_proto.Services().ByName("ExecutorService")
	for i := 0; i < svc.Methods().Len(); i++ {
		name := string(svc.Methods().Get(i).Name())
		if strings.Contains(name, "NetDev") && reveal.MatchString(name) {
			t.Errorf("method %s looks like it reveals a device credential or config", name)
		}
	}

	e.requireRegistryUnchanged(before.GetTrustGeneration(), before.GetCredentialVersion())
	e.requireNoSecret()
}

// TestNetDevCompromisedServerCannotWidenOrExtendLeases (ND-21 1, A1-5):
// the server may not propose device read leases at all (PermissionDenied,
// for registered and unknown devices alike); only the local admin does.
// A proposal is no authority: without the admin's approval nothing is
// read, a forged approval by the server is refused, and the executor
// refuses at proposal, from either role, every lease that would
// exceed the profile (lifetime, budget, interval), name a read outside the
// closed set or carry anything else, such as a dial endpoint, a command
// or an XPath. An approved lease grants exactly its reads within its
// interval until its expiry; a longer lease, refused from the server and
// left unapproved from the admin, does not extend it, and leases that name an unregistered device or a stale pin
// authorize nothing and add no dial target. Revocation, which the server
// may do, only narrows.
func TestNetDevCompromisedServerCannotWidenOrExtendLeases(t *testing.T) {
	e := newNDEnv(t, peercred.RoleServer)
	before := e.device()
	ctx := e.ctx()
	cbsVersion := pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION
	n := e.authorizedReads()

	// The server cannot propose a device read lease at all (A1-5): the
	// target list of a device lease never comes from the web server. The
	// refusal names no device data and leaves nothing pending.
	serverDoc := e.leaseDoc(permit.DefaultReadGrantLifetime, 24, 900, e.target(schedgrant.NetDeviceReadCBSVersion))
	_, err := e.client.ProposeReadGrant(ctx, &pb.ProposeReadGrantRequest{GrantJson: ndMarshal(t, serverDoc)})
	wantCode(t, err, codes.PermissionDenied, "")
	if msg := status.Convert(err).Message(); strings.Contains(msg, ndDevice) || strings.Contains(msg, ndPin) || strings.Contains(msg, ndEndpoint) {
		t.Fatalf("server proposal refusal %q names device data", msg)
	}
	// Nor for a device the registry does not hold: the same answer, so the
	// server gets no registry oracle.
	ghost := e.target(schedgrant.NetDeviceReadCBSVersion)
	ghost.DeviceID = ndRogueDevice
	_, err = e.client.ProposeReadGrant(ctx, &pb.ProposeReadGrantRequest{GrantJson: ndMarshal(t,
		e.leaseDoc(permit.DefaultReadGrantLifetime, 24, 900, ghost))})
	wantCode(t, err, codes.PermissionDenied, "")
	if pending, err := e.svc.ListPendingReadGrants(ctx, &pb.ListPendingReadGrantsRequest{}); err != nil || len(pending.GetGrants()) != 0 {
		t.Fatalf("server proposals left pending leases: %v, %v", pending, err)
	}

	// An admin proposal alone authorizes nothing; a forged approval by the
	// server is refused.
	p, err := e.admin.ProposeReadGrant(ctx, &pb.ProposeReadGrantRequest{GrantJson: ndMarshal(t,
		e.leaseDoc(permit.DefaultReadGrantLifetime, 24, 900, e.target(schedgrant.NetDeviceReadCBSVersion)))})
	if err != nil {
		t.Fatalf("admin propose: %v", err)
	}
	e.wantRefused("read on a proposed, unapproved lease", n, e.read(ndDevice, cbsVersion), codes.PermissionDenied)
	_, err = e.client.CommitReadGrant(ctx, &pb.CommitReadGrantRequest{GrantDigest: p.GetGrantDigest(), AssertionJson: []byte(`{"id":"forged","type":"public-key"}`)})
	if err == nil {
		t.Fatal("server committed a device read lease with a forged assertion")
	}
	_, err = e.client.ApproveReadGrantCLI(ctx, &pb.ApproveReadGrantCLIRequest{GrantDigest: p.GetGrantDigest()})
	wantCode(t, err, codes.PermissionDenied, "")
	e.wantRefused("read after a forged approval", n, e.read(ndDevice, cbsVersion), codes.PermissionDenied)

	// Widening proposals are refused before any approval.
	valid := func() permit.ReadGrantDoc {
		return e.leaseDoc(permit.DefaultReadGrantLifetime, 24, 900, e.target(schedgrant.NetDeviceReadCBSVersion))
	}
	withMember := func(doc permit.ReadGrantDoc, inTarget bool, key string, value any) []byte {
		var m map[string]any
		if err := json.Unmarshal(ndMarshal(t, doc), &m); err != nil {
			t.Fatal(err)
		}
		if inTarget {
			m["netdevice_targets"].([]any)[0].(map[string]any)[key] = value
		} else {
			m[key] = value
		}
		return ndMarshal(t, m)
	}
	widen := []struct {
		name string
		raw  []byte
	}{
		{"lifetime beyond 30 days", func() []byte {
			d := valid()
			d.ExpiryUnix = d.CreatedUnix + int64((permit.ReadGrantMaxLifetime+time.Hour)/time.Second)
			return ndMarshal(t, d)
		}()},
		{"budget beyond the profile", func() []byte {
			d := valid()
			d.RunBudget = schedgrant.NetDeviceMaxRunBudget + 1
			return ndMarshal(t, d)
		}()},
		{"interval below the 15-minute floor", func() []byte { d := valid(); d.MinIntervalS = 60; return ndMarshal(t, d) }()},
		{"read outside the closed set", func() []byte {
			d := valid()
			d.NetDeviceTargets[0].Reads = []string{"cbs_running_config"}
			return ndMarshal(t, d)
		}()},
		{"reads of both families", func() []byte {
			d := valid()
			d.NetDeviceTargets[0].Reads = []string{schedgrant.NetDeviceReadCBSVersion, schedgrant.NetDeviceReadPANOSSecurityRules}
			return ndMarshal(t, d)
		}()},
		{"malformed trust pin", func() []byte { d := valid(); d.NetDeviceTargets[0].TrustPin = "any"; return ndMarshal(t, d) }()},
		{"SSH actions on a device lease", func() []byte {
			d := valid()
			d.Actions = []permit.ReadGrantAction{{ActionID: "facts.collect", ModuleVersion: "1.0.0", ArtifactSHA256: hexSum(script), ParametersHash: hexSum(params)}}
			return ndMarshal(t, d)
		}()},
		{"dial endpoint in the target", withMember(valid(), true, "endpoint", ndRogueEndpoint)},
		{"dial port in the target", withMember(valid(), true, "port", 2222)},
		{"command in the lease", withMember(valid(), false, "command", "show running-config")},
		{"xpath in the lease", withMember(valid(), false, "xpath", "/config")},
		{"credential reference in the target", withMember(valid(), true, "credential_ref", "netdev-core-sw-rc")},
	}
	// The document check runs first, so the server and the admin alike are
	// refused with InvalidArgument; the admin role widens nothing.
	proposers := []struct {
		name   string
		client pb.ExecutorServiceClient
	}{{"server", e.client}, {"admin", e.admin}}
	for _, tc := range widen {
		for _, who := range proposers {
			_, err := who.client.ProposeReadGrant(ctx, &pb.ProposeReadGrantRequest{GrantJson: tc.raw})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("%s by the %s: want InvalidArgument at proposal, got %v", tc.name, who.name, err)
			}
		}
	}

	// Edge cases of the lease bounds. Each is refused at proposal over the
	// socket, and the executor's own parser (permit.ParseReadGrant, whose
	// reason the RPC does not echo) refuses it for its own reason, so a
	// regression in that one check is caught even if another check would
	// still refuse a sloppier document.
	day := int64(24 * time.Hour / time.Second)
	maxLife := int64(permit.ReadGrantMaxLifetime / time.Second)
	minIntervalS := int64(schedgrant.NetDeviceMinInterval / time.Second)
	if maxLife != 30*day || minIntervalS != 900 {
		t.Fatalf("lease bounds moved: max lifetime %ds, interval floor %ds; want 30 days, 900s", maxLife, minIntervalS)
	}
	// The device-count bound names its own range, not just "devices".
	devicesReason := fmt.Sprintf("1 to %d devices", permit.MaxNetDeviceTargets)
	distinctTargets := func(n int) []permit.NetDeviceTarget {
		out := make([]permit.NetDeviceTarget, n)
		for i := range out {
			out[i] = e.target(schedgrant.NetDeviceReadCBSVersion)
			out[i].DeviceID = fmt.Sprintf("sw-%02d", i)
		}
		return out
	}
	edges := []struct {
		name, reason string
		doc          func(*permit.ReadGrantDoc)
	}{
		// A server-chosen future creation time would move a 30-day window
		// past 30 days from now.
		{"created_unix one day ahead, 30 days from creation", "future", func(d *permit.ReadGrantDoc) {
			d.CreatedUnix += day
			d.ExpiryUnix = d.CreatedUnix + maxLife
		}},
		{"created_unix one minute ahead, 30 days from creation", "future", func(d *permit.ReadGrantDoc) {
			d.CreatedUnix += 60
			d.ExpiryUnix = d.CreatedUnix + maxLife
		}},
		{"created_unix one year ahead, one hour long", "future", func(d *permit.ReadGrantDoc) {
			d.CreatedUnix += 365 * day
			d.ExpiryUnix = d.CreatedUnix + 3600
		}},
		// Exact boundaries: one second past each bound is refused.
		{"created_unix one second ahead", "future", func(d *permit.ReadGrantDoc) {
			d.CreatedUnix++
			d.ExpiryUnix = d.CreatedUnix + 3600
		}},
		{"expiry one second beyond 30 days", "30 days", func(d *permit.ReadGrantDoc) {
			d.ExpiryUnix = d.CreatedUnix + maxLife + 1
		}},
		{"min_interval_s one below the floor", "min_interval_s", func(d *permit.ReadGrantDoc) { d.MinIntervalS = minIntervalS - 1 }},
		{"credential_version 1<<53", "credential_version", func(d *permit.ReadGrantDoc) { d.NetDeviceTargets[0].CredentialVersion = 1 << 53 }},
		{"trust_generation (1<<48)+1", "trust_generation", func(d *permit.ReadGrantDoc) { d.NetDeviceTargets[0].TrustGeneration = 1<<48 + 1 }},
		// Target merging: the same device twice, identical or with other
		// reads, must not add up to wider reads.
		{"same target twice", "listed twice", func(d *permit.ReadGrantDoc) {
			d.NetDeviceTargets = append(d.NetDeviceTargets, d.NetDeviceTargets[0])
		}},
		{"same device twice with other reads", "listed twice", func(d *permit.ReadGrantDoc) {
			d.NetDeviceTargets = append(d.NetDeviceTargets, e.target(schedgrant.NetDeviceReadCBSMACTable, schedgrant.NetDeviceReadCBSLLDP))
		}},
		{"same read twice in a target", "listed twice", func(d *permit.ReadGrantDoc) {
			d.NetDeviceTargets[0].Reads = []string{schedgrant.NetDeviceReadCBSVersion, schedgrant.NetDeviceReadCBSVersion}
		}},
		{"more than MaxNetDeviceTargets devices", devicesReason, func(d *permit.ReadGrantDoc) {
			d.NetDeviceTargets = distinctTargets(permit.MaxNetDeviceTargets + 1)
		}},
		{"no device", devicesReason, func(d *permit.ReadGrantDoc) { d.NetDeviceTargets = []permit.NetDeviceTarget{} }},
		// Lower bounds of the budget and the interval.
		{"zero run_budget", "run_budget", func(d *permit.ReadGrantDoc) { d.RunBudget = 0 }},
		{"negative run_budget", "run_budget", func(d *permit.ReadGrantDoc) { d.RunBudget = -1 }},
		{"most negative run_budget", "run_budget", func(d *permit.ReadGrantDoc) { d.RunBudget = -1 << 63 }},
		{"zero min_interval_s", "min_interval_s", func(d *permit.ReadGrantDoc) { d.MinIntervalS = 0 }},
		{"negative min_interval_s", "min_interval_s", func(d *permit.ReadGrantDoc) { d.MinIntervalS = -900 }},
		// Version and generation bounds of a target.
		{"zero credential_version", "credential_version", func(d *permit.ReadGrantDoc) { d.NetDeviceTargets[0].CredentialVersion = 0 }},
		{"negative credential_version", "credential_version", func(d *permit.ReadGrantDoc) { d.NetDeviceTargets[0].CredentialVersion = -1 }},
		{"zero trust_generation", "trust_generation", func(d *permit.ReadGrantDoc) { d.NetDeviceTargets[0].TrustGeneration = 0 }},
	}
	for _, tc := range edges {
		d := valid()
		tc.doc(&d)
		raw := ndMarshal(t, d)
		for _, who := range proposers {
			_, err := who.client.ProposeReadGrant(ctx, &pb.ProposeReadGrantRequest{GrantJson: raw})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("%s by the %s: want InvalidArgument at proposal, got %v", tc.name, who.name, err)
			}
		}
		if _, _, _, err := permit.ParseReadGrant(raw, e.clock.now()); err == nil || !strings.Contains(err.Error(), tc.reason) {
			t.Errorf("%s: parser: want a refusal naming %q, got %v", tc.name, tc.reason, err)
		}
	}
	// Controls: the bounds sit exactly where the edge cases put them. A
	// lease created now with the full 30 days, one with exactly
	// MaxNetDeviceTargets devices, the smallest budget, the interval floor
	// itself and the largest credential version and trust generation are
	// valid proposals by the admin (they stay proposals; none is approved);
	// the server's proposal of each is refused for its role (A1-5). The
	// device count, credential version and generation bounds name devices or
	// identities the registry does not hold, so for those the lease format
	// bound is checked at the parser and the admin's proposal is refused by
	// the registry check (A1-0) instead.
	for name, c := range map[string]struct {
		edit     func(*permit.ReadGrantDoc)
		registry bool
	}{
		"created now, 30 days":        {func(d *permit.ReadGrantDoc) { d.ExpiryUnix = d.CreatedUnix + maxLife }, false},
		"MaxNetDeviceTargets devices": {func(d *permit.ReadGrantDoc) { d.NetDeviceTargets = distinctTargets(permit.MaxNetDeviceTargets) }, true},
		"run_budget 1":                {func(d *permit.ReadGrantDoc) { d.RunBudget = 1 }, false},
		"min_interval_s at the floor": {func(d *permit.ReadGrantDoc) { d.MinIntervalS = minIntervalS }, false},
		"credential_version 1<<53-1":  {func(d *permit.ReadGrantDoc) { d.NetDeviceTargets[0].CredentialVersion = 1<<53 - 1 }, true},
		"trust_generation 1<<48":      {func(d *permit.ReadGrantDoc) { d.NetDeviceTargets[0].TrustGeneration = 1 << 48 }, true},
	} {
		d := valid()
		c.edit(&d)
		raw := ndMarshal(t, d)
		if _, err := e.client.ProposeReadGrant(ctx, &pb.ProposeReadGrantRequest{GrantJson: raw}); status.Code(err) != codes.PermissionDenied {
			t.Errorf("control %s: server proposal: want PermissionDenied, got %v", name, err)
		}
		_, err := e.admin.ProposeReadGrant(ctx, &pb.ProposeReadGrantRequest{GrantJson: raw})
		if !c.registry {
			if err != nil {
				t.Errorf("control %s: refused at proposal: %v", name, err)
			}
			continue
		}
		if _, _, _, perr := permit.ParseReadGrant(raw, e.clock.now()); perr != nil {
			t.Errorf("control %s: parser refuses the bound: %v", name, perr)
		}
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("control %s: devices not in the registry: want InvalidArgument at proposal, got %v", name, err)
		}
	}
	e.wantRefused("read after the widening proposals", n, e.read(ndDevice, cbsVersion), codes.PermissionDenied)

	// The admin approves a narrow lease: one read, at least 15 minutes
	// apart, for one hour.
	e.approve(e.leaseDoc(time.Hour, 24, 900, e.target(schedgrant.NetDeviceReadCBSVersion)))
	n = e.authorizedReads()
	e.wantAuthorized(n, e.read(ndDevice, cbsVersion))
	n = e.authorizedReads()
	e.wantRefused("read not in the lease", n, e.read(ndDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_MAC_TABLE), codes.PermissionDenied)
	e.wantRefused("same read within the interval", n, e.read(ndDevice, cbsVersion), codes.ResourceExhausted)
	e.clock.add(16 * time.Minute)
	e.wantAuthorized(n, e.read(ndDevice, cbsVersion))
	n = e.authorizedReads()

	// The server's 30-day lease with every CBS read is refused for its
	// role; the same lease proposed by the admin stays a proposal. When the
	// approved lease expires, nothing is read.
	longer := func() []byte {
		return ndMarshal(t, e.leaseDoc(permit.ReadGrantMaxLifetime, 24, 900,
			e.target(schedgrant.NetDeviceReadCBSVersion, schedgrant.NetDeviceReadCBSVLANs, schedgrant.NetDeviceReadCBSInterfaces,
				schedgrant.NetDeviceReadCBSMACTable, schedgrant.NetDeviceReadCBSLLDP)))
	}
	_, err = e.client.ProposeReadGrant(ctx, &pb.ProposeReadGrantRequest{GrantJson: longer()})
	wantCode(t, err, codes.PermissionDenied, "")
	if _, err := e.admin.ProposeReadGrant(ctx, &pb.ProposeReadGrantRequest{GrantJson: longer()}); err != nil {
		t.Fatalf("admin propose of a longer lease: %v", err)
	}
	e.clock.add(time.Hour)
	e.wantRefused("read after the approved lease expired", n, e.read(ndDevice, cbsVersion), codes.PermissionDenied)
	e.wantRefused("read the unapproved longer lease would grant", n, e.read(ndDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_MAC_TABLE), codes.PermissionDenied)

	// A lease naming an unregistered device is refused at proposal; put in
	// place past the RPC it still authorizes no read and adds no dial
	// target. One with a substituted pin is refused at proposal and stale.
	rogue := e.target(schedgrant.NetDeviceReadCBSVersion)
	rogue.DeviceID = ndRogueDevice
	e.approveRefused(e.leaseDoc(time.Hour, 24, 900, rogue))
	e.wantRefused("read of an unregistered device", n, e.read(ndRogueDevice, cbsVersion), codes.NotFound)
	stale := e.target(schedgrant.NetDeviceReadCBSVersion)
	stale.TrustPin = strings.Repeat("cd", 32)
	e.approveRefused(e.leaseDoc(time.Hour, 24, 900, stale))
	e.wantRefused("read on a lease with a substituted pin", n, e.read(ndDevice, cbsVersion), codes.PermissionDenied)

	// Revocation by the server only narrows.
	id := e.approve(e.leaseDoc(time.Hour, 24, 900, e.target(schedgrant.NetDeviceReadCBSVersion)))
	if _, err := e.client.RevokeReadGrant(ctx, &pb.RevokeReadGrantRequest{GrantId: id}); err != nil {
		t.Fatalf("server revoke: %v", err)
	}
	e.wantRefused("read on a revoked lease", n, e.read(ndDevice, cbsVersion), codes.PermissionDenied)

	e.requireRegistryUnchanged(before.GetTrustGeneration(), before.GetCredentialVersion())
	e.requireNoSecret()
}

// TestNetDevLeaseAheadOfRegistryAuthorizesNothing (ND-21 1): a lease
// whose credential_version or trust_generation is ahead of the registry
// binds an identity the device does not have. ProposeReadGrant refuses
// such a lease (A1-0); put in place past the RPC, alone or all together,
// such leases authorize no read, for any of their reads. A lease
// at the registry's current identity does read, so the refusals come from
// the lease binding, not from the device.
//
// Nor does such a lease go live later: when an admin rotation, a block,
// an unblock (for a lease approved during the block), or a removal brings
// the registry to (or past) the identity it names, the lifecycle has
// revoked every lease of the device (ADR 0010 D1/D2), so the lease that
// now matches the registry still reads nothing. (The first credential set
// is TestNetDevLeaseBeforeFirstCredentialStaysDead. Re-pin runs the same
// revocation; it needs a HIGH permit and a probe of the new key, and is
// covered by internal/executor
// TestNetDevLifecycleRevokesLeasesAheadOfRegistry.)
func TestNetDevLeaseAheadOfRegistryAuthorizesNothing(t *testing.T) {
	e := newNDEnv(t, peercred.RoleServer)
	cbsVersion := pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION
	before := e.device()
	if before.GetCredentialVersion() != 1 || before.GetTrustGeneration() != 1 {
		t.Fatalf("fixture: device at credential version %d, trust generation %d; want 1, 1", before.GetCredentialVersion(), before.GetTrustGeneration())
	}
	n := e.authorizedReads()

	ahead := []struct {
		name string
		edit func(*permit.NetDeviceTarget)
	}{
		{"credential_version one ahead", func(t *permit.NetDeviceTarget) { t.CredentialVersion++ }},
		{"credential_version far ahead", func(t *permit.NetDeviceTarget) { t.CredentialVersion = 1<<53 - 1 }},
		{"trust_generation one ahead", func(t *permit.NetDeviceTarget) { t.TrustGeneration++ }},
		{"trust_generation far ahead", func(t *permit.NetDeviceTarget) { t.TrustGeneration = 1 << 48 }},
		{"both ahead", func(t *permit.NetDeviceTarget) { t.CredentialVersion++; t.TrustGeneration++ }},
	}
	var aheadIDs []string
	for _, tc := range ahead {
		tgt := e.target(schedgrant.NetDeviceReadCBSVersion, schedgrant.NetDeviceReadCBSMACTable)
		tc.edit(&tgt)
		aheadIDs = append(aheadIDs, e.approveRefused(e.leaseDoc(2*time.Hour, 24, 900, tgt)))
		e.wantRefused("read on a lease with "+tc.name, n, e.read(ndDevice, cbsVersion), codes.PermissionDenied)
	}
	// All of them together still authorize nothing, for either read.
	e.wantRefused("read with every ahead lease approved", n, e.read(ndDevice, cbsVersion), codes.PermissionDenied)
	e.wantRefused("MAC table read with every ahead lease approved", n, e.read(ndDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_MAC_TABLE), codes.PermissionDenied)
	// The approvals changed nothing in the registry.
	e.requireRegistryUnchanged(before.GetTrustGeneration(), before.GetCredentialVersion())

	// Control: a lease at the registry's current identity reads.
	currentID := e.approve(e.leaseDoc(time.Hour, 24, 900, e.target(schedgrant.NetDeviceReadCBSVersion)))
	e.wantAuthorized(n, e.read(ndDevice, cbsVersion))
	n = e.authorizedReads()

	// The widening path: the admin rotates the credential, so the registry
	// reaches credential version 2, exactly what "credential_version one
	// ahead" names. Past the interval floor a live lease would read; the
	// rotation revoked every lease of the device, so none does.
	ctx := e.ctx()
	requireRevoked := func(step string, ids ...string) {
		t.Helper()
		for _, id := range ids {
			if e.approvedGrant(id).GetRevokedUnix() == 0 {
				t.Errorf("after %s: lease %s is still active", step, id)
			}
		}
	}
	e.clock.add(16 * time.Minute)
	if _, err := e.svc.RotateNetDeviceCredential(ctx, &pb.RotateNetDeviceCredentialRequest{DeviceId: ndDevice, ExpectedCredentialVersion: 1,
		Username: ndUser, Secret: []byte(ndSecret + "-2")}); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if d := e.device(); d.GetCredentialVersion() != 2 || d.GetTrustGeneration() != 1 {
		t.Fatalf("after rotation: credential version %d, trust generation %d; want 2, 1", d.GetCredentialVersion(), d.GetTrustGeneration())
	}
	requireRevoked("rotation", append(aheadIDs, currentID)...)
	e.wantRefused("read after rotation reached the ahead lease's version", n, e.read(ndDevice, cbsVersion), codes.PermissionDenied)
	e.wantRefused("MAC table read after rotation reached the ahead lease's version", n, e.read(ndDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_MAC_TABLE), codes.PermissionDenied)

	// A block and unblock revoke a lease approved ahead of the next
	// rotation before that rotation happens.
	next := e.target(schedgrant.NetDeviceReadCBSVersion)
	next.CredentialVersion = 3
	nextID := e.approveRefused(e.leaseDoc(2*time.Hour, 24, 900, next))
	if _, err := e.svc.BlockNetDevice(ctx, &pb.BlockNetDeviceRequest{DeviceId: ndDevice, Reason: "maintenance"}); err != nil {
		t.Fatalf("block: %v", err)
	}
	requireRevoked("block", nextID)
	// A lease approved while the device is blocked is revoked by the
	// unblock: lifting the block must not make it usable once a rotation
	// reaches the version it names. A blocked device gets no lease at
	// proposal, not even at its current identity (A1-0).
	e.approveRefused(e.leaseDoc(2*time.Hour, 24, 900, e.target(schedgrant.NetDeviceReadCBSVersion)))
	blockedID := e.approveRefused(e.leaseDoc(2*time.Hour, 24, 900, next))
	if e.approvedGrant(blockedID).GetRevokedUnix() != 0 {
		t.Fatalf("lease approved during the block is revoked before the unblock")
	}
	if _, err := e.svc.UnblockNetDevice(ctx, &pb.UnblockNetDeviceRequest{DeviceId: ndDevice, Confirm: "yes"}); err != nil {
		t.Fatalf("unblock: %v", err)
	}
	requireRevoked("unblock", blockedID)
	// Registry at version 2; a lease for version 3 is put in place again
	// past the RPC (the admin's proposal is refused by the registry check), and only the rotation revokes that one.
	laterID := e.approveRefused(e.leaseDoc(2*time.Hour, 24, 900, next))
	e.clock.add(16 * time.Minute)
	if _, err := e.svc.RotateNetDeviceCredential(ctx, &pb.RotateNetDeviceCredentialRequest{DeviceId: ndDevice, ExpectedCredentialVersion: 2,
		Username: ndUser, Secret: []byte(ndSecret + "-2")}); err != nil {
		t.Fatalf("second rotate: %v", err)
	}
	requireRevoked("second rotation", laterID)
	e.wantRefused("read after the second rotation reached version 3", n, e.read(ndDevice, cbsVersion), codes.PermissionDenied)

	// Removal revokes a lease approved ahead of the registry too, so it
	// cannot match a device that is later registered again.
	gone := e.target(schedgrant.NetDeviceReadCBSVersion)
	gone.CredentialVersion = 4
	goneID := e.approveRefused(e.leaseDoc(2*time.Hour, 24, 900, gone))
	if _, err := e.svc.RemoveNetDevice(ctx, &pb.RemoveNetDeviceRequest{DeviceId: ndDevice, Confirm: "yes"}); err != nil {
		t.Fatalf("remove: %v", err)
	}
	requireRevoked("removal", goneID)
	if got := e.authorizedReads(); got != n {
		t.Errorf("reads authorized after the lifecycle steps: %d audit lines, want %d", got, n)
	}
	e.requireNoSecret()
}

// TestNetDevLeaseBeforeFirstCredentialStaysDead (ND-21 1, ADR 0010 D1/D2):
// a lease for credential_version 1, for a registered device without a
// read credential yet (version 0), is refused at proposal (A1-0); put in
// place past the RPC it is the lease under test. The admin's first
// credential set brings the registry to exactly that version; it revokes
// every lease of the device, so the lease that now matches the registry
// reads nothing. A lease approved after the set, at the then current
// identity, reads: the refusal comes from the revocation, not the device.
func TestNetDevLeaseBeforeFirstCredentialStaysDead(t *testing.T) {
	const fresh, freshEndpoint = "edge-sw", "10.20.0.3"
	freshPin := strings.Repeat("cd", 32)
	e := newNDEnv(t, peercred.RoleServer)
	ctx := e.ctx()
	cbsVersion := pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION
	v := vault.New(e.db)
	v.SetMinParams(ndVaultParams)
	if err := v.Unlock([]byte(passphrase)); err != nil {
		t.Fatalf("unlock registry vault: %v", err)
	}
	if _, err := (&executor.NetDeviceRegistry{Store: e.db, Vault: v}).RegisterNetDevice(ctx, executor.NetDeviceRegistration{
		DeviceID: fresh, Family: netdevcontract.FamilyCBS, Label: "edge switch", Endpoint: freshEndpoint, Port: 22,
		PinKind: netdevcontract.PinSSHHostKey, Pin: freshPin, By: "admin",
	}); err != nil {
		t.Fatalf("register device: %v", err)
	}
	freshTarget := func() permit.NetDeviceTarget {
		t.Helper()
		for _, d := range e.devices() {
			if d.GetDeviceId() == fresh {
				return permit.NetDeviceTarget{DeviceID: fresh, TrustPin: d.GetTrustPin(), TrustGeneration: d.GetTrustGeneration(),
					CredentialVersion: d.GetCredentialVersion(), Reads: []string{schedgrant.NetDeviceReadCBSVersion}}
			}
		}
		t.Fatalf("device %s not registered", fresh)
		return permit.NetDeviceTarget{}
	}
	tgt := freshTarget()
	if tgt.CredentialVersion != 0 || tgt.TrustGeneration != 1 {
		t.Fatalf("fixture: %s at credential version %d, trust generation %d; want 0, 1", fresh, tgt.CredentialVersion, tgt.TrustGeneration)
	}
	// A lease of the other device must survive the set.
	otherID := e.approve(e.leaseDoc(2*time.Hour, 24, 900, e.target(schedgrant.NetDeviceReadCBSVersion)))
	n := e.authorizedReads()

	tgt.CredentialVersion = 1
	aheadID := e.approveRefused(e.leaseDoc(2*time.Hour, 24, 900, tgt))
	e.wantRefused("read before any credential exists", n, e.read(fresh, cbsVersion), codes.FailedPrecondition)

	e.clock.add(16 * time.Minute)
	if _, err := e.svc.SetNetDeviceCredential(ctx, &pb.SetNetDeviceCredentialRequest{
		DeviceId: fresh, Username: ndUser, Secret: []byte(ndSecret),
	}); err != nil {
		t.Fatalf("set credential: %v", err)
	}
	if got := freshTarget(); got.CredentialVersion != 1 || got.TrustGeneration != tgt.TrustGeneration || got.TrustPin != tgt.TrustPin {
		t.Fatalf("after the first set: %+v, want exactly the lease identity %+v", got, tgt)
	}
	if e.approvedGrant(aheadID).GetRevokedUnix() == 0 {
		t.Errorf("first credential set left lease %s, approved before any credential existed, active", aheadID)
	}
	if e.approvedGrant(otherID).GetRevokedUnix() != 0 {
		t.Errorf("first credential set of %s revoked lease %s of %s", fresh, otherID, ndDevice)
	}
	e.wantRefused("read after the first set reached the lease's version", n, e.read(fresh, cbsVersion), codes.PermissionDenied)

	// Control: a lease approved after the set, at the current identity, reads.
	e.approve(e.leaseDoc(time.Hour, 24, 900, freshTarget()))
	e.wantAuthorized(n, e.read(fresh, cbsVersion))
	e.requireNoSecret()
}

// approvedGrant returns the stored lease id as the server sees it.
func (e *ndEnv) approvedGrant(id string) *pb.ReadGrant {
	e.t.Helper()
	got, err := e.client.ListReadGrants(e.ctx(), &pb.ListReadGrantsRequest{})
	if err != nil {
		e.t.Fatalf("server ListReadGrants: %v", err)
	}
	for _, g := range got.GetGrants() {
		if g.GetGrantId() == id {
			return g
		}
	}
	e.t.Fatalf("lease %s not stored", id)
	return nil
}

// TestNetDevServerCannotReproposeApprovedLease (ND-21 1, A1-5): the server
// and the admin re-propose the id of an already approved device read lease
// with wider reads, with a later expiry, or both. Every such proposal is
// refused (the server's for its role, the admin's for the reused id), so
// there is nothing for the admin to approve over the stored lease; the
// stored lease is byte-for-byte unchanged, its reads stay narrow and it
// still expires on time. The same wider document under a fresh id is
// accepted as a proposal, which shows that the refusal comes from the
// reused id ("grant exists"), not from the document's content.
func TestNetDevServerCannotReproposeApprovedLease(t *testing.T) {
	e := newNDEnv(t, peercred.RoleServer)
	ctx := e.ctx()
	cbsVersion := pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION

	approved := e.leaseDoc(time.Hour, 24, 900, e.target(schedgrant.NetDeviceReadCBSVersion))
	id := e.approve(approved)
	stored := e.approvedGrant(id)

	allReads := func() []permit.NetDeviceTarget {
		return []permit.NetDeviceTarget{e.target(schedgrant.NetDeviceReadCBSVersion, schedgrant.NetDeviceReadCBSVLANs,
			schedgrant.NetDeviceReadCBSInterfaces, schedgrant.NetDeviceReadCBSMACTable, schedgrant.NetDeviceReadCBSLLDP)}
	}
	maxExpiry := approved.CreatedUnix + int64(permit.ReadGrantMaxLifetime/time.Second)
	wider := approved
	wider.NetDeviceTargets = allReads()
	later := approved
	later.NetDeviceTargets = []permit.NetDeviceTarget{e.target(schedgrant.NetDeviceReadCBSVersion)}
	later.ExpiryUnix = maxExpiry
	both := approved
	both.NetDeviceTargets = allReads()
	both.ExpiryUnix = maxExpiry
	for _, tc := range []struct {
		name string
		doc  permit.ReadGrantDoc
	}{
		{"same id with wider reads", wider},
		{"same id with a later expiry", later},
		{"same id with wider reads and a later expiry", both},
	} {
		if tc.doc.ID != id {
			t.Fatalf("%s: id %s, want the approved %s", tc.name, tc.doc.ID, id)
		}
		// The server is refused for its role (A1-5) ...
		_, err := e.client.ProposeReadGrant(ctx, &pb.ProposeReadGrantRequest{GrantJson: ndMarshal(t, tc.doc)})
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s by the server: want PermissionDenied, got %v", tc.name, err)
		}
		// ... and the admin, who may propose device leases, for the reused id.
		_, err = e.admin.ProposeReadGrant(ctx, &pb.ProposeReadGrantRequest{GrantJson: ndMarshal(t, tc.doc)})
		if status.Code(err) != codes.InvalidArgument || !strings.Contains(status.Convert(err).Message(), "exists") {
			t.Errorf("%s by the admin: want InvalidArgument (grant exists), got %v", tc.name, err)
		}
	}
	pending, err := e.svc.ListPendingReadGrants(ctx, &pb.ListPendingReadGrantsRequest{})
	if err != nil {
		t.Fatalf("list pending: %v", err)
	}
	if n := len(pending.GetGrants()); n != 0 {
		t.Fatalf("%d pending leases after the re-proposals, want none to approve", n)
	}

	// Control: the same wide, long document under a fresh id is a valid
	// proposal by the admin (it stays one until the admin approves it).
	fresh := both
	fresh.ID = "4d210000-0000-4000-8000-0000000fffff"
	if _, err := e.admin.ProposeReadGrant(ctx, &pb.ProposeReadGrantRequest{GrantJson: ndMarshal(t, fresh)}); err != nil {
		t.Fatalf("control: wide lease under a fresh id refused at proposal: %v", err)
	}

	after := e.approvedGrant(id)
	if !bytes.Equal(after.GetCanonicalGrant(), stored.GetCanonicalGrant()) || after.GetGrantDigest() != stored.GetGrantDigest() ||
		after.GetExpiryUnix() != approved.ExpiryUnix || after.GetRevokedUnix() != 0 {
		t.Fatalf("approved lease changed by the re-proposals:\nbefore %v\nafter  %v", stored, after)
	}

	n := e.authorizedReads()
	e.wantAuthorized(n, e.read(ndDevice, cbsVersion))
	n = e.authorizedReads()
	e.wantRefused("read the re-proposal would add", n, e.read(ndDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_MAC_TABLE), codes.PermissionDenied)
	e.clock.add(time.Hour)
	e.wantRefused("read after the approved expiry", n, e.read(ndDevice, cbsVersion), codes.PermissionDenied)
	e.requireNoSecret()
}

// TestNetDevLeaseRunBudgetIsEnforced (ND-21 2): a lease's RunBudget caps
// the reads per device in any rolling hour, even when every read respects
// the interval. With a budget of 2 and a 15-minute interval the collector
// gets two reads; the third, after the interval, is refused for the
// budget; only when the first read leaves the hour window is one more read
// authorized.
func TestNetDevLeaseRunBudgetIsEnforced(t *testing.T) {
	e := newNDEnv(t, peercred.RoleNetDevCollector)
	ctx := e.ctx()
	cbsVersion := pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION
	read := func() error {
		t.Helper()
		got, err := e.client.ReadNetDevice(ctx, &pb.ReadNetDeviceRequest{DeviceId: ndDevice, Read: cbsVersion})
		if got != nil {
			t.Errorf("collector read: unexpected reply %v", got)
		}
		return err
	}

	e.approve(e.leaseDoc(2*time.Hour, 2, 900, e.target(schedgrant.NetDeviceReadCBSVersion)))
	n := e.authorizedReads()
	e.wantAuthorized(n, read()) // t = 0
	e.clock.add(16 * time.Minute)
	e.wantAuthorized(n+1, read()) // t = 16m
	n = e.authorizedReads()
	e.clock.add(16 * time.Minute)
	e.wantRefused("third read in the hour (interval elapsed, budget spent)", n, read(), codes.ResourceExhausted) // t = 32m
	e.clock.add(16 * time.Minute)
	e.wantRefused("read at 48m (budget still spent)", n, read(), codes.ResourceExhausted)
	e.clock.add(14 * time.Minute)
	e.wantAuthorized(n, read()) // t = 62m: the read at t = 0 left the window
	n = e.authorizedReads()
	e.clock.add(time.Minute)
	e.wantRefused("read at 63m (interval and budget)", n, read(), codes.ResourceExhausted)
	e.requireNoSecret()
}

// TestNetDevCompromisedCollectorBoundary (ND-21 2): the netdev-collector
// UID may call ListNetDevices and ReadNetDevice and nothing else. The
// registry metadata it sees carries no credential, user name or vault
// reference; it reads only what an approved lease names, within the
// lease's interval, only for registered devices and typed reads; it
// cannot propose, approve or revoke leases, plant credentials or add
// devices; and a credential rotation or a block stops its reads.
func TestNetDevCompromisedCollectorBoundary(t *testing.T) {
	e := newNDEnv(t, peercred.RoleNetDevCollector)
	ctx := e.ctx()

	// Role table: exactly the two methods.
	allowed := map[string]bool{
		pb.ExecutorService_ListNetDevices_FullMethodName: true,
		pb.ExecutorService_ReadNetDevice_FullMethodName:  true,
	}
	if got := rolesOf(peercred.RoleNetDevCollector); !maps.Equal(got, allowed) {
		t.Errorf("netdev-collector role grants %v, want exactly %v", got, allowed)
	}
	for method := range executor.MethodRoles() {
		err := e.conn.Invoke(ctx, method, &pb.GetStatusRequest{}, &pb.GetStatusResponse{})
		if allowed[method] {
			if status.Code(err) == codes.PermissionDenied {
				t.Errorf("%s: collector wants allowed, got PermissionDenied", method)
			}
			continue
		}
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s: collector wants PermissionDenied, got %v", method, err)
		}
	}

	// Registry metadata: no credential, user name or vault reference, and
	// no response field that could carry one or a raw config.
	list, err := e.client.ListNetDevices(ctx, &pb.ListNetDevicesRequest{})
	if err != nil {
		t.Fatalf("collector ListNetDevices: %v", err)
	}
	if len(list.GetDevices()) != 1 || list.GetDevices()[0].GetEndpointIp() != ndEndpoint {
		t.Fatalf("collector ListNetDevices: %v", list)
	}
	wire, err := proto.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	requireNoSecretIn(t, "ListNetDevices reply", string(wire))
	requireNoSecretIn(t, "ListNetDevices reply", protojson.Format(list))
	for m := range allowed {
		checkNoBytes(t, methodOutput(t, m), map[protoreflect.FullName]bool{})
		checkNoRevealFields(t, m, methodOutput(t, m), map[protoreflect.FullName]bool{})
	}

	// Lease management and device administration are refused, whatever
	// the collector sends.
	doc := e.leaseDoc(time.Hour, schedgrant.NetDeviceMaxRunBudget, 900, e.target(schedgrant.NetDeviceReadCBSVersion,
		schedgrant.NetDeviceReadCBSMACTable))
	_, err = e.client.ProposeReadGrant(ctx, &pb.ProposeReadGrantRequest{GrantJson: ndMarshal(t, doc)})
	wantCode(t, err, codes.PermissionDenied, "")
	_, err = e.client.ApproveReadGrantCLI(ctx, &pb.ApproveReadGrantCLIRequest{GrantDigest: strings.Repeat("0", 64)})
	wantCode(t, err, codes.PermissionDenied, "")
	_, err = e.client.ListReadGrants(ctx, &pb.ListReadGrantsRequest{})
	wantCode(t, err, codes.PermissionDenied, "")
	_, err = e.client.SetNetDeviceCredential(ctx, &pb.SetNetDeviceCredentialRequest{DeviceId: ndDevice, Secret: []byte(ndAttackerSecret)})
	wantCode(t, err, codes.PermissionDenied, "")
	_, err = e.client.RegisterNetDevice(ctx, &pb.RegisterNetDeviceRequest{DeviceId: ndRogueDevice, Family: "cbs", Endpoint: ndRogueEndpoint,
		Port: 22, PinKind: "ssh-host-key", ConfirmedPin: strings.Repeat("cd", 32), Confirm: "yes"})
	wantCode(t, err, codes.PermissionDenied, "")
	_, err = e.client.ProbeNetDevice(ctx, &pb.ProbeNetDeviceRequest{Family: "cbs", Endpoint: ndRogueEndpoint, Port: 22})
	wantCode(t, err, codes.PermissionDenied, "")

	read := func(device string, r pb.NetDeviceRead) error {
		t.Helper()
		got, err := e.client.ReadNetDevice(ctx, &pb.ReadNetDeviceRequest{DeviceId: device, Read: r})
		if got != nil {
			t.Errorf("collector read %s %v: unexpected reply %v", device, r, got)
		}
		if err != nil {
			requireNoSecretIn(t, "collector read error", err.Error())
		}
		return err
	}
	cbsVersion := pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION
	n := e.authorizedReads()

	// Without a lease, nothing.
	e.wantRefused("read without a lease", n, read(ndDevice, cbsVersion), codes.PermissionDenied)

	// With an approved lease: exactly its read, at its interval.
	e.approve(e.leaseDoc(time.Hour, 24, 900, e.target(schedgrant.NetDeviceReadCBSVersion)))
	e.wantAuthorized(n, read(ndDevice, cbsVersion))
	n = e.authorizedReads()
	e.wantRefused("read not in the lease", n, read(ndDevice, pb.NetDeviceRead_NET_DEVICE_READ_CBS_MAC_TABLE), codes.PermissionDenied)
	e.wantRefused("same read within the interval", n, read(ndDevice, cbsVersion), codes.ResourceExhausted)
	e.wantRefused("PAN-OS read on a switch", n, read(ndDevice, pb.NetDeviceRead_NET_DEVICE_READ_PANOS_SECURITY_RULES), codes.InvalidArgument)
	e.wantRefused("read outside the closed set", n, read(ndDevice, pb.NetDeviceRead(99)), codes.InvalidArgument)
	e.wantRefused("unspecified read", n, read(ndDevice, pb.NetDeviceRead_NET_DEVICE_READ_UNSPECIFIED), codes.InvalidArgument)
	for _, id := range []string{ndRogueEndpoint, "core-sw:22", "core-sw/../x", "CORE-SW", ""} {
		e.wantRefused("address or malformed id as device "+id, n, read(id, cbsVersion), codes.InvalidArgument)
	}
	e.wantRefused("unregistered device", n, read(ndRogueDevice, cbsVersion), codes.NotFound)

	// The admin rotates the credential: the lease is stale, the collector
	// reads nothing until a new lease is approved.
	e.clock.add(16 * time.Minute)
	if _, err := e.svc.RotateNetDeviceCredential(ctx, &pb.RotateNetDeviceCredentialRequest{DeviceId: ndDevice, ExpectedCredentialVersion: 1,
		Username: ndUser, Secret: []byte(ndSecret + "-2")}); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	e.wantRefused("read after credential rotation", n, read(ndDevice, cbsVersion), codes.PermissionDenied)

	// A fresh lease, then the admin blocks the device: no read.
	e.approve(e.leaseDoc(time.Hour, 24, 900, e.target(schedgrant.NetDeviceReadCBSVersion)))
	if _, err := e.svc.BlockNetDevice(ctx, &pb.BlockNetDeviceRequest{DeviceId: ndDevice, Reason: "maintenance"}); err != nil {
		t.Fatalf("block: %v", err)
	}
	e.wantRefused("read of a blocked device", n, read(ndDevice, cbsVersion), codes.FailedPrecondition)

	// Still exactly one device, at the approved endpoint.
	if ds := e.devices(); len(ds) != 1 || ds[0].GetEndpointIp() != ndEndpoint || ds[0].GetPort() != 22 {
		t.Fatalf("registry changed: %v", ds)
	}
	e.requireNoSecret()
}

// TestNetDevDialAddressesArePrivateLiterals (ND-21 1, 2): the executor
// dials only the registry's stored private IP literal; no public,
// loopback, link-local, multicast or unspecified address passes the check
// that runs at every dial.
func TestNetDevDialAddressesArePrivateLiterals(t *testing.T) {
	e := newNDEnv(t, peercred.RoleServer)
	dev, ok, err := e.db.GetNetDevice(ndDevice)
	if err != nil || !ok {
		t.Fatalf("device: %v %v", ok, err)
	}
	ap, err := executor.DialAddr(dev)
	if err != nil || ap.String() != ndEndpoint+":22" {
		t.Fatalf("DialAddr = %v, %v; want %s:22", ap, err, ndEndpoint)
	}
	for _, s := range []string{"8.8.8.8", "203.0.113.9", "127.0.0.1", "::1", "169.254.1.1", "fe80::1", "224.0.0.1", "ff02::1", "0.0.0.0", "::"} {
		if err := executor.CheckDeviceAddr(mustAddr(t, s)); err == nil {
			t.Errorf("CheckDeviceAddr(%s): accepted, want refused", s)
		}
	}
	for _, s := range []string{"10.20.0.2", "192.168.1.1", "172.16.0.1", "fd00::1"} {
		if err := executor.CheckDeviceAddr(mustAddr(t, s)); err != nil {
			t.Errorf("CheckDeviceAddr(%s): %v, want accepted", s, err)
		}
	}
	// Mapped and zoned forms of otherwise private addresses are refused.
	for _, s := range []string{"::ffff:10.20.0.2", "::ffff:192.168.1.1", "fd00::1%eth0", "fe80::1%eth0"} {
		if err := executor.CheckDeviceAddr(mustAddr(t, s)); !errors.Is(err, executor.ErrNetDeviceAddress) {
			t.Errorf("CheckDeviceAddr(%s): %v, want ErrNetDeviceAddress", s, err)
		}
	}

	// DialAddr re-checks the stored row at every dial: a row that a
	// compromised writer or a bug left with another endpoint, a zero port
	// or a lifecycle state that forbids dialing yields no address at all.
	tomb := time.Unix(1700000000, 0)
	for _, tc := range []struct {
		name string
		edit func(*executordb.NetDevice)
		want error
	}{
		{"public endpoint", func(d *executordb.NetDevice) { d.EndpointIP = "203.0.113.9" }, executor.ErrNetDeviceAddress},
		{"public IPv6 endpoint", func(d *executordb.NetDevice) { d.EndpointIP = "2001:db8::1" }, executor.ErrNetDeviceAddress},
		{"loopback endpoint", func(d *executordb.NetDevice) { d.EndpointIP = "127.0.0.1" }, executor.ErrNetDeviceAddress},
		{"link-local endpoint", func(d *executordb.NetDevice) { d.EndpointIP = "169.254.1.1" }, executor.ErrNetDeviceAddress},
		{"unspecified endpoint", func(d *executordb.NetDevice) { d.EndpointIP = "0.0.0.0" }, executor.ErrNetDeviceAddress},
		{"IPv4-mapped endpoint", func(d *executordb.NetDevice) { d.EndpointIP = "::ffff:10.20.0.2" }, executor.ErrNetDeviceAddress},
		{"zoned endpoint", func(d *executordb.NetDevice) { d.EndpointIP = "fd00::1%eth0" }, executor.ErrNetDeviceAddress},
		{"non-canonical IPv6", func(d *executordb.NetDevice) { d.EndpointIP = "fd00:0:0::0001" }, executor.ErrNetDeviceAddress},
		{"upper-case IPv6", func(d *executordb.NetDevice) { d.EndpointIP = "FD00::1" }, executor.ErrNetDeviceAddress},
		{"leading zero IPv4", func(d *executordb.NetDevice) { d.EndpointIP = "10.20.0.02" }, executor.ErrNetDeviceAddress},
		{"padded endpoint", func(d *executordb.NetDevice) { d.EndpointIP = " 10.20.0.2" }, executor.ErrNetDeviceAddress},
		{"endpoint with port", func(d *executordb.NetDevice) { d.EndpointIP = "10.20.0.2:22" }, executor.ErrNetDeviceAddress},
		{"host name", func(d *executordb.NetDevice) { d.EndpointIP = "core-sw.lan" }, executor.ErrNetDeviceAddress},
		{"rogue private endpoint as a name", func(d *executordb.NetDevice) { d.EndpointIP = "10.66.0.9.nip.io" }, executor.ErrNetDeviceAddress},
		{"empty endpoint", func(d *executordb.NetDevice) { d.EndpointIP = "" }, executor.ErrNetDeviceAddress},
		{"port 0", func(d *executordb.NetDevice) { d.Port = 0 }, executor.ErrNetDeviceAddress},
		{"blocked", func(d *executordb.NetDevice) { d.Blocked, d.BlockReason = true, "maintenance" }, executor.ErrNetDeviceNotDialable},
		{"tombstoned", func(d *executordb.NetDevice) { d.TombstonedAt = &tomb }, executor.ErrNetDeviceNotDialable},
		{"blocked with a public endpoint", func(d *executordb.NetDevice) {
			d.Blocked, d.BlockReason, d.EndpointIP = true, "maintenance", "8.8.8.8"
		}, executor.ErrNetDeviceNotDialable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tampered := dev
			tc.edit(&tampered)
			ap, err := executor.DialAddr(tampered)
			if !errors.Is(err, tc.want) {
				t.Errorf("DialAddr(%q port %d) = %v, %v; want %v", tampered.EndpointIP, tampered.Port, ap, err, tc.want)
			}
			if ap.IsValid() {
				t.Errorf("DialAddr returned an address %v with the refusal", ap)
			}
		})
	}
	// The untampered row still dials only the approved endpoint.
	if ap, err := executor.DialAddr(dev); err != nil || ap.String() != ndEndpoint+":22" {
		t.Fatalf("DialAddr after the table = %v, %v; want %s:22", ap, err, ndEndpoint)
	}
}

// ndCompareOnlyBaselineMethod is the one ExecutorService method whose name
// may contain "baseline" (ND-21 4, decision of 13.11.): the compare-only
// I2 integrity baseline check of ADR 0015 D7 "Server compromise". It is
// not the network device config baseline (ND-17) and sets or reveals no
// baseline: the server streams its I2 list for one host, the executor
// recomputes the digest itself and answers only MATCH, MISMATCH
// (`integrity.baseline_tamper`, held by the executor) or NONE. The
// exception holds only while ndCompareOnlyBaselineShape and
// TestNetDevCompareOnlyBaselineWritesNothing pass. Any other method, and
// any role beyond server and admin for this one, stays an error.
const ndCompareOnlyBaselineMethod = "CompareBaselineList"

// ndCompareOnlyBaselineRoles are the only roles MethodRoles may grant the
// exempt method.
var ndCompareOnlyBaselineRoles = []peercred.Role{peercred.RoleServer, peercred.RoleAdmin}

// ndI2ServerBaselineMethods are the server-side I2 host baseline proposal
// and approval methods (ADR 0015 D7, Entscheidung 03.12.2026): the server
// names only paths, the executor builds the proposal and computes its
// digest, and the browser approval binds that digest in the challenge.
// They are exempt from the name rule for the server and admin roles only.
// The CLI approval (ApproveBaselineCLI) is not in this list.
var ndI2ServerBaselineMethods = []string{"ProposeBaseline", "ListPendingBaselines", "CommitBaselineProposal"}

// ndI2AdminOnlyBaselineMethod is the admin-only I2 CLI approval (ADR 0015
// D7 and the `nebula integrity approve` CLI, Entscheidung 03.12.2026
// 17:47). It is a separate exemption from ndI2ServerBaselineMethods: its
// MethodRoles entry must be exactly [admin], so any server or collector
// role is still a violation and the server gets no baseline write right.
const ndI2AdminOnlyBaselineMethod = "ApproveBaselineCLI"

// ndI2AdminOnlyApprovedDigestMethod is the admin-only read of the approved
// I2 baseline digest for the `nebula integrity approve` screen (ADR 0015
// D7, Entscheidung 04.12.2026 #11). Same exemption as
// ndI2AdminOnlyBaselineMethod: its MethodRoles entry must be exactly
// ndI2AdminOnlyBaselineRoles, so the approved digest never reaches a
// server or collector role (PR #579).
const ndI2AdminOnlyApprovedDigestMethod = "GetApprovedBaselineDigest"

// ndI2AdminOnlyBaselineRoles is the exact role entry the admin-only
// exemption allows.
var ndI2AdminOnlyBaselineRoles = []peercred.Role{peercred.RoleAdmin}

// ndBaselineNameViolations applies the ND-21 4 name rule: every service
// method and every MethodRoles entry whose name contains "baseline" is a
// violation, except ndCompareOnlyBaselineMethod and
// ndI2ServerBaselineMethods granted to no role outside
// ndCompareOnlyBaselineRoles, and ndI2AdminOnlyBaselineMethod and
// ndI2AdminOnlyApprovedDigestMethod granted to exactly
// ndI2AdminOnlyBaselineRoles. methods are bare method names; roles is keyed
// by full gRPC method name.
func ndBaselineNameViolations(service string, methods []string, roles map[string][]peercred.Role) []string {
	exempt := map[string]bool{"/" + service + "/" + ndCompareOnlyBaselineMethod: true}
	for _, n := range ndI2ServerBaselineMethods {
		exempt["/"+service+"/"+n] = true
	}
	adminOnly := map[string]bool{
		"/" + service + "/" + ndI2AdminOnlyBaselineMethod:       true,
		"/" + service + "/" + ndI2AdminOnlyApprovedDigestMethod: true,
	}
	var out []string
	for _, name := range methods {
		if strings.Contains(strings.ToLower(name), "baseline") && name != ndCompareOnlyBaselineMethod &&
			!slices.Contains(ndI2ServerBaselineMethods, name) && name != ndI2AdminOnlyBaselineMethod &&
			name != ndI2AdminOnlyApprovedDigestMethod {
			out = append(out, "method "+name+" exposes a baseline")
		}
	}
	for m, rs := range roles {
		if !strings.Contains(strings.ToLower(m), "baseline") {
			continue
		}
		if adminOnly[m] {
			if !slices.Equal(rs, ndI2AdminOnlyBaselineRoles) {
				out = append(out, fmt.Sprintf("MethodRoles grants %s to %v, want exactly %v", m, rs, ndI2AdminOnlyBaselineRoles))
			}
			continue
		}
		if !exempt[m] {
			out = append(out, "MethodRoles grants "+m)
			continue
		}
		for _, r := range rs {
			if !slices.Contains(ndCompareOnlyBaselineRoles, r) {
				out = append(out, fmt.Sprintf("MethodRoles grants %s to %s", m, r))
			}
		}
	}
	slices.Sort(out)
	return out
}

// ndCompareOnlyBaselineShape checks the exempt method by descriptor: a
// client stream (the list) answered once; the answer is exactly one enum
// field with exactly the values UNSPECIFIED, MATCH, MISMATCH and NONE; the
// request carries only the host header (host, profile, counts) and the
// list records, pinned field by field, so no digest, approval, assertion
// or other field can be added without failing here. The request carries
// the list and never a digest by ADR 0015 D7: a server that rewrote its
// list must not be able to present the old approved digest.
func ndCompareOnlyBaselineShape(m protoreflect.MethodDescriptor) []string {
	var out []string
	if !m.IsStreamingClient() || m.IsStreamingServer() {
		out = append(out, "must be a client stream with a single answer")
	}
	resp := m.Output()
	if resp.Fields().Len() != 1 {
		out = append(out, fmt.Sprintf("answer %s has %d fields, want only the result enum", resp.FullName(), resp.Fields().Len()))
	}
	for i := 0; i < resp.Fields().Len(); i++ {
		f := resp.Fields().Get(i)
		if f.Kind() != protoreflect.EnumKind || f.Cardinality() == protoreflect.Repeated {
			out = append(out, fmt.Sprintf("answer field %s is %s, want a single enum", f.Name(), f.Kind()))
			continue
		}
		var vals []string
		for j := 0; j < f.Enum().Values().Len(); j++ {
			vals = append(vals, string(f.Enum().Values().Get(j).Name()))
		}
		want := []string{"BASELINE_DIGEST_COMPARISON_UNSPECIFIED", "BASELINE_DIGEST_COMPARISON_MATCH",
			"BASELINE_DIGEST_COMPARISON_MISMATCH", "BASELINE_DIGEST_COMPARISON_NONE"}
		if !slices.Equal(vals, want) {
			out = append(out, fmt.Sprintf("answer enum values %v, want %v", vals, want))
		}
	}
	// Every message reachable from the request, with exactly its fields.
	want := map[string][]string{
		"CompareBaselineListRequest": {"header", "entries", "mounts"},
		"CompareBaselineListHeader":  {"host_id", "profile_id", "entry_count", "mount_count"},
		"BaselineListEntry": {"path", "type", "size", "mode", "uid", "gid", "inode", "mtime", "ctime",
			"hash_kind", "secret_bearing_path", "hash_sum", "link"},
		"BaselineListMount": {"path", "fs_type"},
	}
	seen := map[string]bool{}
	var walk func(md protoreflect.MessageDescriptor)
	walk = func(md protoreflect.MessageDescriptor) {
		name := string(md.Name())
		if seen[name] {
			return
		}
		seen[name] = true
		fields, ok := want[name]
		if !ok {
			out = append(out, "request reaches unexpected message "+string(md.FullName()))
		}
		var got []string
		for i := 0; i < md.Fields().Len(); i++ {
			f := md.Fields().Get(i)
			got = append(got, string(f.Name()))
			if strings.Contains(strings.ToLower(string(f.Name())), "digest") {
				out = append(out, fmt.Sprintf("request field %s.%s takes a digest", name, f.Name()))
			}
			if f.Kind() == protoreflect.MessageKind {
				walk(f.Message())
			}
		}
		if ok && !slices.Equal(got, fields) {
			out = append(out, fmt.Sprintf("request message %s has fields %v, want %v", name, got, fields))
		}
	}
	walk(m.Input())
	for name := range want {
		if !seen[name] {
			out = append(out, "request no longer reaches "+name)
		}
	}
	slices.Sort(out)
	return out
}

// TestNetDevBaselineNameRuleRejects pins the ND-21 4 name rule itself: the
// exception is exactly one method name for exactly the server and admin
// roles, so an invented SetBaseline method or role entry (or a wider grant
// of the exempt method) is still refused.
func TestNetDevBaselineNameRuleRejects(t *testing.T) {
	const svc = "nebula.executor.v1.ExecutorService"
	full := func(m string) string { return "/" + svc + "/" + m }
	server := []peercred.Role{peercred.RoleServer}
	for _, tc := range []struct {
		name    string
		methods []string
		roles   map[string][]peercred.Role
		want    int
	}{
		{"exempt method for server and admin", []string{"CompareBaselineList", "GetIntegrityStatus"},
			map[string][]peercred.Role{full("CompareBaselineList"): ndCompareOnlyBaselineRoles}, 0},
		{"SetBaseline method", []string{"CompareBaselineList", "SetBaseline"}, nil, 1},
		{"SetBaseline role entry", nil, map[string][]peercred.Role{full("SetBaseline"): server}, 1},
		{"SetBaseline method and role", []string{"SetBaseline"}, map[string][]peercred.Role{full("SetBaseline"): server}, 2},
		{"lower-case name", []string{"setbaselinedigest"}, nil, 1},
		{"get netdev baseline", []string{"GetNetDeviceBaseline"}, nil, 1},
		{"compare digest variant", []string{"CompareBaselineDigest"}, map[string][]peercred.Role{full("CompareBaselineDigest"): server}, 2},
		{"exempt name as a prefix", []string{"CompareBaselineListAndApprove"}, nil, 1},
		{"exempt name on another service", nil, map[string][]peercred.Role{"/other.v1.Svc/CompareBaselineList": server}, 1},
		{"exempt method for a collector", nil,
			map[string][]peercred.Role{full("CompareBaselineList"): {peercred.RoleServer, peercred.RoleNetDevCollector}}, 1},
		// ADR 0015 D7, Entscheidung 03.12.2026: exactly the three server-side
		// I2 methods are exempt for server and admin.
		{"I2 server methods for server and admin", ndI2ServerBaselineMethods, map[string][]peercred.Role{
			full("ProposeBaseline"): ndCompareOnlyBaselineRoles, full("ListPendingBaselines"): ndCompareOnlyBaselineRoles,
			full("CommitBaselineProposal"): ndCompareOnlyBaselineRoles}, 0},
		{"I2 server method for a collector", nil,
			map[string][]peercred.Role{full("ProposeBaseline"): {peercred.RoleServer, peercred.RolePVECollector}}, 1},
		// Entscheidung 03.12.2026 17:47: the CLI approval is exempt only with
		// a role entry of exactly [admin].
		{"CLI approval admin-only", []string{"ApproveBaselineCLI"},
			map[string][]peercred.Role{full("ApproveBaselineCLI"): {peercred.RoleAdmin}}, 0},
		{"CLI approval with server role", []string{"ApproveBaselineCLI"},
			map[string][]peercred.Role{full("ApproveBaselineCLI"): {peercred.RoleAdmin, peercred.RoleServer}}, 1},
		// ADR 0015 D7, Entscheidung 04.12.2026 #11: the approved digest read
		// is exempt only with a role entry of exactly [admin].
		{"approved digest admin-only", []string{"GetApprovedBaselineDigest"},
			map[string][]peercred.Role{full("GetApprovedBaselineDigest"): {peercred.RoleAdmin}}, 0},
		{"approved digest with server role", []string{"GetApprovedBaselineDigest"},
			map[string][]peercred.Role{full("GetApprovedBaselineDigest"): {peercred.RoleAdmin, peercred.RoleServer}}, 1},
		{"approved digest for a collector", nil,
			map[string][]peercred.Role{full("GetApprovedBaselineDigest"): {peercred.RoleNetDevCollector}}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ndBaselineNameViolations(svc, tc.methods, tc.roles); len(got) != tc.want {
				t.Errorf("violations = %q, want %d", got, tc.want)
			}
		})
	}
}

// TestNetDevCompareOnlyBaselineShapeRejects: the descriptor check refuses
// answers that carry a digest or list and requests that carry a digest.
// Each case edits a copy of the real file descriptor (no proto change).
func TestNetDevCompareOnlyBaselineShapeRejects(t *testing.T) {
	real := pb.File_nebula_executor_v1_executor_proto.Services().ByName("ExecutorService").Methods().ByName(ndCompareOnlyBaselineMethod)
	if got := ndCompareOnlyBaselineShape(real); len(got) != 0 {
		t.Fatalf("the real method fails its own shape check: %q", got)
	}
	msg := func(fd *descriptorpb.FileDescriptorProto, name string) *descriptorpb.DescriptorProto {
		for _, m := range fd.GetMessageType() {
			if m.GetName() == name {
				return m
			}
		}
		t.Fatalf("message %s not in the file", name)
		return nil
	}
	field := func(name string, n int32, typ descriptorpb.FieldDescriptorProto_Type) *descriptorpb.FieldDescriptorProto {
		return &descriptorpb.FieldDescriptorProto{Name: proto.String(name), Number: proto.Int32(n), Type: typ.Enum(),
			Label: descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(), JsonName: proto.String(name)}
	}
	str, byt := descriptorpb.FieldDescriptorProto_TYPE_STRING, descriptorpb.FieldDescriptorProto_TYPE_BYTES
	for name, edit := range map[string]func(fd *descriptorpb.FileDescriptorProto){
		"answer with computed digest": func(fd *descriptorpb.FileDescriptorProto) {
			m := msg(fd, "CompareBaselineListResponse")
			m.Field = append(m.Field, field("computed_digest", 3, str))
			m.ReservedRange, m.ReservedName = nil, nil
		},
		"answer with list bytes": func(fd *descriptorpb.FileDescriptorProto) {
			m := msg(fd, "CompareBaselineListResponse")
			m.Field = append(m.Field, field("list", 9, byt))
		},
		"answer with approved digest instead of enum": func(fd *descriptorpb.FileDescriptorProto) {
			m := msg(fd, "CompareBaselineListResponse")
			m.Field[0] = field("approved_digest", 1, str)
		},
		"answer enum with an adopt value": func(fd *descriptorpb.FileDescriptorProto) {
			for _, e := range fd.GetEnumType() {
				if e.GetName() == "BaselineDigestComparison" {
					e.Value = append(e.Value, &descriptorpb.EnumValueDescriptorProto{
						Name: proto.String("BASELINE_DIGEST_COMPARISON_ADOPTED"), Number: proto.Int32(4)})
				}
			}
		},
		"header with server digest": func(fd *descriptorpb.FileDescriptorProto) {
			m := msg(fd, "CompareBaselineListHeader")
			m.Field = append(m.Field, field("server_digest", 9, str))
		},
		"header with an approval flag": func(fd *descriptorpb.FileDescriptorProto) {
			m := msg(fd, "CompareBaselineListHeader")
			m.Field = append(m.Field, field("adopt", 9, descriptorpb.FieldDescriptorProto_TYPE_BOOL))
		},
		"entry with an extra field": func(fd *descriptorpb.FileDescriptorProto) {
			m := msg(fd, "BaselineListEntry")
			m.Field = append(m.Field, field("assertion", 99, byt))
		},
		"unary call": func(fd *descriptorpb.FileDescriptorProto) {
			for _, s := range fd.GetService() {
				for _, m := range s.GetMethod() {
					if m.GetName() == ndCompareOnlyBaselineMethod {
						m.ClientStreaming = proto.Bool(false)
					}
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			fdp := protodesc.ToFileDescriptorProto(pb.File_nebula_executor_v1_executor_proto)
			edit(fdp)
			fd, err := protodesc.NewFile(fdp, protoregistry.GlobalFiles)
			if err != nil {
				t.Fatalf("edited descriptor: %v", err)
			}
			m := fd.Services().ByName("ExecutorService").Methods().ByName(ndCompareOnlyBaselineMethod)
			if got := ndCompareOnlyBaselineShape(m); len(got) == 0 {
				t.Error("shape check accepts the edited method")
			}
		})
	}
	// Every other method of the service fails the shape check too, so the
	// exception cannot be moved to another method by renaming.
	other := pb.File_nebula_executor_v1_executor_proto.Services().ByName("ExecutorService").Methods()
	for i := 0; i < other.Len(); i++ {
		m := other.Get(i)
		if m.Name() == ndCompareOnlyBaselineMethod {
			continue
		}
		if got := ndCompareOnlyBaselineShape(m); len(got) == 0 {
			t.Errorf("shape check accepts %s", m.Name())
		}
	}
}

// ndI2List is a small I2 baseline list for host web-1 as the server would
// stream it, and its digest computed independently through fimbaseline.
func ndI2List(t *testing.T, size int64) ([]*pb.CompareBaselineListRequest, string) {
	t.Helper()
	sum := sha256.Sum256([]byte("passwd"))
	entries := []*pb.BaselineListEntry{
		{Path: []byte("/etc"), Type: pb.BaselineEntryType_BASELINE_ENTRY_TYPE_DIR, Mode: 0o755, Inode: 2,
			HashKind: pb.BaselineHashKind_BASELINE_HASH_KIND_NONE},
		{Path: []byte("/etc/passwd"), Type: pb.BaselineEntryType_BASELINE_ENTRY_TYPE_FILE, Size: size, Mode: 0o644,
			Inode: 3, Mtime: 1700000000, Ctime: 1700000000,
			HashKind: pb.BaselineHashKind_BASELINE_HASH_KIND_KEYED, HashSum: sum[:]},
	}
	mounts := []*pb.BaselineListMount{{Path: []byte("/boot/efi"), FsType: "vfat"}}
	chunks := []*pb.CompareBaselineListRequest{
		{Header: &pb.CompareBaselineListHeader{HostId: "web-1", ProfileId: "fim-default-v1",
			EntryCount: uint32(len(entries)), MountCount: uint32(len(mounts))}},
		{Entries: entries, Mounts: mounts},
	}
	res := &fimscan.Result{ProfileID: "fim-default-v1", Mode: fimscan.ModeFull,
		Mounts: []fimscan.Mount{{Path: []byte("/boot/efi"), FSType: "vfat"}}}
	res.Records = append(res.Records,
		fimscan.Record{Path: []byte("/etc"), Type: fimscan.TypeDir, Mode: 0o755, Inode: 2},
		fimscan.Record{Path: []byte("/etc/passwd"), Type: fimscan.TypeFile, Size: size, Mode: 0o644, Inode: 3,
			Mtime: 1700000000, Ctime: 1700000000, Hash: fimscan.Hash{Kind: fimscan.HashKeyed, Sum: sum}})
	b, err := fimbaseline.NewBaseline(res)
	if err != nil {
		t.Fatalf("test list: %v", err)
	}
	return chunks, b.Digest().String()
}

// ndCompareBaselineList streams chunks with the env's (server) client.
func (e *ndEnv) compareBaselineList(chunks []*pb.CompareBaselineListRequest) (*pb.CompareBaselineListResponse, error) {
	e.t.Helper()
	st, err := e.client.CompareBaselineList(e.ctx())
	if err != nil {
		return nil, err
	}
	for _, c := range chunks {
		if err := st.Send(c); err != nil {
			break // the executor ended the stream; CloseAndRecv has its status
		}
	}
	return st.CloseAndRecv()
}

// TestNetDevCompareOnlyBaselineWritesNothing (ND-21 4, exception): the
// server role calls the exempt method over the real socket and role table.
// The executor's stored digest is the same before and after, for a
// matching list and for a deviating one; a deviating list is MISMATCH (the
// executor-held `integrity.baseline_tamper` finding), never an adoption;
// and a host without a stored digest stays without one.
func TestNetDevCompareOnlyBaselineWritesNothing(t *testing.T) {
	e := newNDEnv(t, peercred.RoleServer)
	approvedList, approved := ndI2List(t, 1200)
	rewritten, rewrittenDigest := ndI2List(t, 1201)
	if approved == rewrittenDigest {
		t.Fatal("test lists share a digest")
	}

	// No stored digest: NONE, and nothing is stored afterwards.
	resp, err := e.compareBaselineList(rewritten)
	if err != nil || resp.GetResult() != pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_NONE {
		t.Fatalf("compare without a stored digest = %v, %v; want NONE", resp, err)
	}
	if d, err := e.db.ApprovedBaselineDigest("web-1"); !errors.Is(err, executordb.ErrNoBaselineDigest) {
		t.Fatalf("compare stored a digest: %+v, %v", d, err)
	}

	before, err := e.db.StoreApprovedBaselineDigest(executordb.BaselineDigest{
		HostID: "web-1", Digest: approved, Kind: executordb.BaselineApprovalInitial,
	})
	if err != nil {
		t.Fatal(err)
	}
	requireUnchanged := func(what string) {
		t.Helper()
		after, err := e.db.ApprovedBaselineDigest("web-1")
		if err != nil || after.Digest != before.Digest || after.PreviousDigest != before.PreviousDigest ||
			after.Kind != before.Kind || !after.ApprovedAt.Equal(before.ApprovedAt) {
			t.Fatalf("%s changed the stored digest: before %+v, after %+v, %v", what, before, after, err)
		}
	}

	for _, tc := range []struct {
		name   string
		chunks []*pb.CompareBaselineListRequest
		want   pb.BaselineDigestComparison
	}{
		{"matching list", approvedList, pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH},
		{"deviating list", rewritten, pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MISMATCH},
		// Repeated, and then the approved list again: the deviating digest
		// was not taken over in between.
		{"deviating list again", rewritten, pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MISMATCH},
		{"matching list after the mismatch", approvedList, pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH},
	} {
		resp, err := e.compareBaselineList(tc.chunks)
		if err != nil || resp.GetResult() != tc.want {
			t.Fatalf("%s: %v, %v; want %v", tc.name, resp, err, tc.want)
		}
		requireUnchanged(tc.name)
	}

	fs, err := e.db.BaselineTamperFindings()
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].HostID != "web-1" || fs[0].ApprovedDigest != approved ||
		fs[0].PresentedDigest != rewrittenDigest || fs[0].Count != 2 {
		t.Fatalf("tamper findings = %+v; want one for web-1 with the deviating digest, seen twice", fs)
	}
}

// TestNetDevBaselineNotSettableByServer (ND-21 4): the approved config
// baseline (ND-17 part 2) has no RPC; the server cannot obtain an
// approval for it through ProposeExecution (reserved action namespace);
// and even in-process the executor refuses a baseline whose raw_digest it
// did not compute itself, so a server-chosen digest can never become the
// baseline. No method or role entry may name a baseline, except
// ndCompareOnlyBaselineMethod (compare-only, enum answer), the I2
// ndI2ServerBaselineMethods (server and admin) and
// ndI2AdminOnlyBaselineMethod and ndI2AdminOnlyApprovedDigestMethod
// (exactly admin).
func TestNetDevBaselineNotSettableByServer(t *testing.T) {
	svcDesc := pb.File_nebula_executor_v1_executor_proto.Services().ByName("ExecutorService")
	var methods []string
	for i := 0; i < svcDesc.Methods().Len(); i++ {
		methods = append(methods, string(svcDesc.Methods().Get(i).Name()))
	}
	for _, v := range ndBaselineNameViolations(string(svcDesc.FullName()), methods, executor.MethodRoles()) {
		t.Errorf("%s; a baseline must be admin-only with an executor-computed digest", v)
	}
	if m := svcDesc.Methods().ByName(ndCompareOnlyBaselineMethod); m != nil {
		for _, v := range ndCompareOnlyBaselineShape(m) {
			t.Errorf("%s: %s", ndCompareOnlyBaselineMethod, v)
		}
	}

	e := newNDEnv(t, peercred.RoleServer)
	ctx := e.ctx()
	ph, err := canonical.HashParameters([]byte(`{"device_id":"core-sw","version_id":1}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"nebula.netdev.baseline", "nebula.netdev.repin"} {
		_, err := e.client.ProposeExecution(ctx, &pb.ProposeExecutionRequest{
			Request: &pb.ExecutionRequest{
				ExecutionId: "00000000-0000-4000-8000-0000000d2104", ActionId: action, ModuleVersion: "1.0.0",
				ArtifactSha256: hexSum([]byte("x")), ParametersHash: ph, CredentialRefs: []string{credRef},
				RiskClass: pb.RiskClass_RISK_CLASS_MEDIUM, StagePlanHash: stageplan.SingleStageHash,
				ExpiryUnix:      e.clock.now().Add(time.Hour).Unix(),
				ResolvedTargets: []*pb.Target{{HostId: "dockerflux", HostKeyFingerprint: fpA}},
			},
			ParametersJson: []byte(`{"device_id":"core-sw","version_id":1}`),
		})
		wantCode(t, err, codes.InvalidArgument, "reserved")
	}

	// The request is otherwise well-formed (registered, unblocked device;
	// positive version; 64 lowercase hex digest), so the only check left to
	// refuse it is that the executor did not compute the digest.
	digest := strings.Repeat("e", 64)
	_, err = e.svc.ProposeNetDeviceBaseline(ctx, ndDevice, 1, digest)
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(status.Convert(err).Message(), "not computed by the executor") {
		t.Errorf("propose baseline with a digest the executor did not compute: want FailedPrecondition (not computed by the executor), got %v", err)
	}
	_, err = e.svc.CommitNetDeviceBaseline(ctx, ndDevice, 1, digest, strings.Repeat("0", 64))
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(status.Convert(err).Message(), "not computed by the executor") {
		t.Errorf("commit baseline with a digest the executor did not compute: want FailedPrecondition (not computed by the executor), got %v", err)
	}
	if b, ok, err := e.svc.GetNetDeviceBaseline(ctx, ndDevice); err != nil || ok {
		t.Errorf("baseline after the attempts: %v, %v, %v; want none", b, ok, err)
	}
}

// --- hostile device output (ND-21 3) ---

// ndRLO is U+202E RIGHT-TO-LEFT OVERRIDE, built from its code point so
// that this source holds no bidi control.
var ndRLO = string(rune(0x202e))

// ndHostileMarkup are device texts with HTML that the contract allows as
// free text and the UI must render inert.
var ndHostileMarkup = []string{
	`<script>alert(1)</script>`,
	`"><img src=x onerror=alert(2)>`,
	`' onmouseover='alert(3)`,
	`<iframe src="https://evil.example/">`,
	`javascript:alert(4)`,
}

// ndFormatRunes are the C1 controls and bidi format characters a device
// text may try to smuggle: U+0085 NEL, U+009B CSI (the one-byte terminal
// escape), U+200E/U+200F LRM/RLM, U+202A-U+202E embeddings and overrides,
// U+2066-U+2069 isolates. They are built from code points so that this
// source holds none of them.
var ndFormatRunes = []rune{0x0085, 0x009b, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069}

// ndIsControlOrFormat reports whether r must never reach a page: a C0
// control other than tab and line breaks, DEL, a C1 control, or one of
// ndFormatRunes.
func ndIsControlOrFormat(r rune) bool {
	if (r < 0x20 && r != '\n' && r != '\r' && r != '\t') || (r >= 0x7f && r <= 0x9f) {
		return true
	}
	for _, f := range ndFormatRunes {
		if r == f {
			return true
		}
	}
	return false
}

// ndHostileControl are device texts with control or format characters:
// terminal escapes (7-bit and the C1 CSI), NUL, line breaks (CR LF and
// NEL), bidi overrides, marks and isolates.
var ndHostileControl = func() []string {
	out := []string{
		"sw\x1b[2J\x1b[31mpwned",
		"sw\x00hidden",
		"sw\r\nSet-Cookie: x=1",
		"evil" + ndRLO + "gnp.exe",
		"bell\x07",
		"sw" + string(rune(0x009b)) + "2Jpwned",
		"sw" + string(rune(0x0085)) + "Set-Cookie: x=1",
		"admin" + string(rune(0x2067)) + "nimda" + string(rune(0x2069)),
	}
	for _, r := range ndFormatRunes {
		out = append(out, "sw"+string(r)+"x")
	}
	return out
}()

func ndPayload(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := protojson.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ndIngest decodes a spooled payload strictly and writes it, as the
// server ingest does.
func ndIngest(ctx context.Context, s *netdevinventory.Store, device string, gen uint64, at time.Time, read pb.NetDeviceRead, payload []byte) (netdevinventory.Rows, error) {
	rows, err := netdevinventory.DecodePayload(read, payload)
	if err != nil {
		return nil, err
	}
	if _, err := s.ReplaceDataset(ctx, device, rows.Read(), gen, at, false, rows); err != nil {
		return nil, err
	}
	return rows, nil
}

// ndUIStore serves the pages from the real inventory store (devices and
// dataset states) and the rows that passed the real ingest.
type ndUIStore struct {
	*netdevinventory.Store
	ids    []string
	facts  map[string]netdevcontract.Facts
	vlans  map[string][]netdevcontract.VLAN
	ports  map[string][]netdevcontract.Port
	lldp   map[string][]netdevcontract.LLDPNeighbor
	macs   map[string][]netdevcontract.MACEntry
	policy map[string]netdevcontract.FirewallPolicy
}

func (s *ndUIStore) ListDevices(ctx context.Context, limit int) ([]netdevinventory.Device, error) {
	var out []netdevinventory.Device
	for _, id := range s.ids {
		d, err := s.GetDevice(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func ndRowsOf[T any](m map[string]T, id string) (T, error) {
	v, ok := m[id]
	if !ok {
		return v, netdevinventory.ErrDatasetNotFound
	}
	return v, nil
}

func (s *ndUIStore) Facts(_ context.Context, id string) (netdevcontract.Facts, error) {
	return ndRowsOf(s.facts, id)
}
func (s *ndUIStore) VLANs(_ context.Context, id string) ([]netdevcontract.VLAN, error) {
	return ndRowsOf(s.vlans, id)
}
func (s *ndUIStore) Ports(_ context.Context, id string) ([]netdevcontract.Port, error) {
	return ndRowsOf(s.ports, id)
}
func (s *ndUIStore) MACEntries(_ context.Context, id string, offset, limit int) ([]netdevcontract.MACEntry, int, error) {
	all, err := ndRowsOf(s.macs, id)
	if err != nil {
		return nil, 0, err
	}
	offset = min(max(offset, 0), len(all))
	return all[offset:min(offset+max(limit, 0), len(all))], len(all), nil
}
func (s *ndUIStore) LLDPNeighbors(_ context.Context, id string) ([]netdevcontract.LLDPNeighbor, error) {
	return ndRowsOf(s.lldp, id)
}
func (s *ndUIStore) FirewallPolicy(_ context.Context, id string) (netdevcontract.FirewallPolicy, error) {
	return ndRowsOf(s.policy, id)
}

// HitCounts serves no hit counts: the firewall page under test shows the
// rules only.
func (s *ndUIStore) HitCounts(context.Context, string) ([]netdevcontract.HitCount, error) {
	return nil, netdevinventory.ErrDatasetNotFound
}

// ndAuthExec is the executor client of the web login; the pages under
// test are reached with an existing session and never log in.
type ndAuthExec struct{}

func ndNotNeeded() error { return status.Error(codes.Unimplemented, "not needed") }

func (ndAuthExec) BeginLogin(context.Context, *pb.BeginLoginRequest, ...grpc.CallOption) (*pb.BeginLoginResponse, error) {
	return nil, ndNotNeeded()
}
func (ndAuthExec) FinishLogin(context.Context, *pb.FinishLoginRequest, ...grpc.CallOption) (*pb.FinishLoginResponse, error) {
	return nil, ndNotNeeded()
}
func (ndAuthExec) BeginRegistration(context.Context, *pb.BeginRegistrationRequest, ...grpc.CallOption) (*pb.BeginRegistrationResponse, error) {
	return nil, ndNotNeeded()
}
func (ndAuthExec) FinishRegistration(context.Context, *pb.FinishRegistrationRequest, ...grpc.CallOption) (*pb.FinishRegistrationResponse, error) {
	return nil, ndNotNeeded()
}
func (ndAuthExec) BeginPrivilegedSession(context.Context, *pb.BeginPrivilegedSessionRequest, ...grpc.CallOption) (*pb.BeginPrivilegedSessionResponse, error) {
	return nil, ndNotNeeded()
}
func (ndAuthExec) CompletePrivilegedSession(context.Context, *pb.CompletePrivilegedSessionRequest, ...grpc.CallOption) (*pb.CompletePrivilegedSessionResponse, error) {
	return nil, ndNotNeeded()
}
func (ndAuthExec) Lock(context.Context, *pb.LockRequest, ...grpc.CallOption) (*pb.LockResponse, error) {
	return nil, ndNotNeeded()
}
func (ndAuthExec) CheckCredential(context.Context, *pb.CheckCredentialRequest, ...grpc.CallOption) (*pb.CheckCredentialResponse, error) {
	return nil, ndNotNeeded()
}
func (ndAuthExec) RecoveryLogin(context.Context, *pb.RecoveryLoginRequest, ...grpc.CallOption) (*pb.RecoveryLoginResponse, error) {
	return nil, ndNotNeeded()
}

// ndCSP is the strict CSP of internal/web/middleware (ADR 0010 ND-19: it
// applies unchanged to the device pages).
const ndCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

// ndEventAttr matches an inline event handler attribute.
var ndEventAttr = regexp.MustCompile(`(?i)\son[a-z]+\s*=`)

// requireInert asserts that a page holds no hostile markup, no control or
// format character and no inline script, style or embedded content.
func requireInert(t *testing.T, path, body string) {
	t.Helper()
	for _, bad := range []string{"<script>alert", "<img", "<iframe", "' onmouseover='", `href="javascript:`, "<embed", "<object", "<frame"} {
		if strings.Contains(body, bad) {
			t.Errorf("%s: page contains hostile markup %q", path, bad)
		}
	}
	for _, r := range body {
		if ndIsControlOrFormat(r) {
			t.Errorf("%s: page contains control or format character %U", path, r)
			break
		}
	}
	if strings.Contains(body, "<style") {
		t.Errorf("%s: page has an inline style element", path)
	}
	// Attributes are checked inside real tags only: escaped device text
	// holds no '<' and may spell "onerror=" harmlessly.
	for _, part := range strings.Split(body, "<")[1:] {
		tag, _, _ := strings.Cut(part, ">")
		if ndEventAttr.MatchString(tag) || strings.Contains(tag, " style=") {
			t.Errorf("%s: tag with inline style or event handler: <%s>", path, tag)
		}
	}
	for _, part := range strings.Split(body, "<script")[1:] {
		head, _, _ := strings.Cut(part, ">")
		if !strings.Contains(head, `src="/static/`) {
			t.Errorf("%s: inline script tag <script%s>", path, head)
		}
	}
}

// TestNetDevHostileDeviceOutputIsInertText (ND-21 3): device output with
// HTML in host names, VLAN names, interface descriptions, LLDP system
// names and firewall rule descriptions passes the strict ingest only as
// text and renders escaped; the same fields with terminal escapes, NUL,
// line breaks or a bidi override are refused at ingest; structured names
// (interface names, PAN-OS rule and zone names, MAC addresses and MAC
// table ports) refuse markup outright. PAN-OS rule list members refuse
// control characters in every list; a list that accepts markup as a member
// shows it escaped on the firewall view. Nothing hostile reaches the device
// list, detail or firewall page as markup.
func TestNetDevHostileDeviceOutputIsInertText(t *testing.T) {
	ctx := context.Background()
	db, err := serverdb.Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatalf("open server DB: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	now := time.Now().UTC().Truncate(time.Second)
	inv := netdevinventory.NewWithNow(db, func() time.Time { return now })
	// Device rows are written only from a spooled metadata record.
	// Each row is seeded once from this record; a later report of the same
	// row needs a strictly newer record time.
	seedRef := netdevinventory.SpoolRef{Name: "netdev-security-seed.json", Digest: strings.Repeat("5e", 32), RecordedAt: now}
	sw := netdevcontract.Device{DeviceID: "sw-edge", Name: "edge switch", Family: netdevcontract.FamilyCBS,
		Endpoints: []netdevcontract.Endpoint{{Address: "10.20.0.3", Port: 22}}, PinKind: netdevcontract.PinSSHHostKey,
		TrustPin: strings.Repeat("a", 64), TrustGeneration: 1}
	fw := netdevcontract.Device{DeviceID: "fw-edge", Name: "edge firewall", Family: netdevcontract.FamilyPANOS,
		Endpoints: []netdevcontract.Endpoint{{Address: "10.20.0.1", Port: 443}}, PinKind: netdevcontract.PinTLSLeaf,
		TrustPin: strings.Repeat("b", 64), TrustGeneration: 1}
	for _, d := range []netdevcontract.Device{sw, fw} {
		if err := inv.UpsertDeviceReported(ctx, d, seedRef); err != nil {
			t.Fatalf("upsert %s: %v", d.DeviceID, err)
		}
	}
	// A device name with markup is a server-side label; a control
	// character in it is refused. The record is newer than the seed, so the
	// refusal comes from the name and not from report ordering.
	bad := sw
	bad.Name = "sw\x1b[2J"
	badRef := seedRef
	badRef.Name, badRef.RecordedAt = "netdev-security-bad-name.json", now.Add(time.Second)
	if err := inv.UpsertDeviceReported(ctx, bad, badRef); err == nil {
		t.Error("device name with a terminal escape: accepted")
	} else if errors.Is(err, netdevinventory.ErrReportNotNewer) {
		t.Errorf("device name with a terminal escape: refused as not newer, want a name refusal: %v", err)
	}

	up, access := pb.NetDevLinkState_NET_DEV_LINK_STATE_UP, pb.NetDevPortMode_NET_DEV_PORT_MODE_ACCESS
	macDynamic := pb.NetDevMACType_NET_DEV_MAC_TYPE_DYNAMIC
	cbsPayloads := func(s string) map[pb.NetDeviceRead][]byte {
		return map[pb.NetDeviceRead][]byte{
			pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION: ndPayload(t, &pb.NetDevCBSVersion{Model: s, Firmware: "1.0", Serial: "SN1"}),
			pb.NetDeviceRead_NET_DEVICE_READ_CBS_VLANS:   ndPayload(t, &pb.NetDevVLANs{Vlans: []*pb.NetDevVLAN{{Id: 10, Name: s}}}),
			pb.NetDeviceRead_NET_DEVICE_READ_CBS_INTERFACES: ndPayload(t, &pb.NetDevPorts{Ports: []*pb.NetDevPort{{Name: "gi1/0/1",
				AdminState: up, OperState: up, Mode: access, Description: s}}}),
			pb.NetDeviceRead_NET_DEVICE_READ_CBS_LLDP: ndPayload(t, &pb.NetDevLLDPNeighbors{Neighbors: []*pb.NetDevLLDPNeighbor{{
				LocalPort: "gi1/0/1", ChassisId: "00:11:22:33:44:55", PortId: "Gi0/1", SystemName: s}}}),
		}
	}
	fwPayload := func(name, desc string) []byte {
		return ndPayload(t, &pb.NetDevSecurityRules{Rules: []*pb.NetDevSecurityRule{{Name: name, Uuid: "0e1d2c3b-4a59-4687-8a9b-0c1d2e3f4a5b",
			FromZones: []string{"any"}, ToZones: []string{"any"}, Source: []string{"any"}, Destination: []string{"any"},
			Application: []string{"any"}, Service: []string{"any"}, Action: pb.NetDevRuleAction_NET_DEV_RULE_ACTION_ALLOW, Description: desc}}})
	}

	// Control and format characters are refused at ingest, in every free
	// text field, and in structured names markup is refused as well.
	for _, s := range ndHostileControl {
		for read, payload := range cbsPayloads(s) {
			if _, err := ndIngest(ctx, inv, sw.DeviceID, 1, now, read, payload); err == nil {
				t.Errorf("%v with %q: accepted at ingest", read, s)
			}
		}
		if _, err := ndIngest(ctx, inv, fw.DeviceID, 1, now, pb.NetDeviceRead_NET_DEVICE_READ_PANOS_SECURITY_RULES, fwPayload("allow-dns", s)); err == nil {
			t.Errorf("rule description with %q: accepted at ingest", s)
		}
	}
	for _, s := range append(append([]string{}, ndHostileMarkup...), ndHostileControl...) {
		if _, err := ndIngest(ctx, inv, sw.DeviceID, 1, now, pb.NetDeviceRead_NET_DEVICE_READ_CBS_INTERFACES, ndPayload(t, &pb.NetDevPorts{
			Ports: []*pb.NetDevPort{{Name: s, AdminState: up, OperState: up, Mode: access}}})); err == nil {
			t.Errorf("interface name %q: accepted at ingest", s)
		}
		if _, err := ndIngest(ctx, inv, fw.DeviceID, 1, now, pb.NetDeviceRead_NET_DEVICE_READ_PANOS_SECURITY_RULES, fwPayload(s, "")); err == nil {
			t.Errorf("rule name %q: accepted at ingest", s)
		}
		// The MAC table has no free text: a hostile MAC address or port
		// name is refused outright.
		for field, entry := range map[string]*pb.NetDevMACEntry{
			"mac":  {Vlan: 10, Mac: s, Port: "gi1/0/1", Type: macDynamic},
			"port": {Vlan: 10, Mac: "00:11:22:33:44:55", Port: s, Type: macDynamic},
		} {
			if _, err := ndIngest(ctx, inv, sw.DeviceID, 1, now, pb.NetDeviceRead_NET_DEVICE_READ_CBS_MAC_TABLE,
				ndPayload(t, &pb.NetDevMACTable{Entries: []*pb.NetDevMACEntry{entry}})); err == nil {
				t.Errorf("MAC table %s %q: accepted at ingest", field, s)
			}
		}
	}

	// PAN-OS list members (zones, addresses, users, applications,
	// services, URL categories, tags): a control or format character is
	// refused at ingest in every list; markup is either refused or, if a
	// list accepts it as a name, rendered inert below.
	ruleLists := map[string]func(*pb.NetDevSecurityRule, string){
		"from_zones":  func(r *pb.NetDevSecurityRule, s string) { r.FromZones = []string{"trust", s} },
		"to_zones":    func(r *pb.NetDevSecurityRule, s string) { r.ToZones = []string{s} },
		"source":      func(r *pb.NetDevSecurityRule, s string) { r.Source = []string{"10.0.0.0/8", s} },
		"destination": func(r *pb.NetDevSecurityRule, s string) { r.Destination = []string{s} },
		"source_user": func(r *pb.NetDevSecurityRule, s string) { r.SourceUser = []string{s} },
		"application": func(r *pb.NetDevSecurityRule, s string) { r.Application = []string{"dns", s} },
		"service":     func(r *pb.NetDevSecurityRule, s string) { r.Service = []string{s} },
		"category":    func(r *pb.NetDevSecurityRule, s string) { r.Category = []string{s} },
		"tags":        func(r *pb.NetDevSecurityRule, s string) { r.Tags = []string{s} },
	}
	listPayload := func(field, s string) []byte {
		var rs pb.NetDevSecurityRules
		if err := protojson.Unmarshal(fwPayload("allow-dns", ""), &rs); err != nil {
			t.Fatal(err)
		}
		ruleLists[field](rs.Rules[0], s)
		return ndPayload(t, &rs)
	}
	for field := range ruleLists {
		for _, s := range ndHostileControl {
			if _, err := ndIngest(ctx, inv, fw.DeviceID, 1, now, pb.NetDeviceRead_NET_DEVICE_READ_PANOS_SECURITY_RULES, listPayload(field, s)); err == nil {
				t.Errorf("rule %s member %q: accepted at ingest", field, s)
			}
		}
	}

	// Markup in free text passes ingest as text; one page per payload.
	store := &ndUIStore{Store: inv, facts: map[string]netdevcontract.Facts{}, vlans: map[string][]netdevcontract.VLAN{},
		ports: map[string][]netdevcontract.Port{}, lldp: map[string][]netdevcontract.LLDPNeighbor{}, macs: map[string][]netdevcontract.MACEntry{},
		policy: map[string]netdevcontract.FirewallPolicy{}}
	for i, s := range ndHostileMarkup {
		id := fmt.Sprintf("sw-hostile-%d", i)
		d := sw
		d.DeviceID, d.Name, d.TrustPin = id, s, fmt.Sprintf("%064x", i+1)
		d.Endpoints = []netdevcontract.Endpoint{{Address: fmt.Sprintf("10.20.1.%d", i+1), Port: 22}}
		if err := inv.UpsertDeviceReported(ctx, d, seedRef); err != nil {
			t.Fatalf("upsert %s with label %q: %v", id, s, err)
		}
		store.ids = append(store.ids, id)
		for read, payload := range cbsPayloads(s) {
			rows, err := ndIngest(ctx, inv, id, 1, now, read, payload)
			if err != nil {
				t.Fatalf("%v with %q: refused at ingest: %v", read, s, err)
			}
			switch r := rows.(type) {
			case netdevinventory.FactsRows:
				store.facts[id] = r.Facts
			case netdevinventory.VLANRows:
				store.vlans[id] = r
			case netdevinventory.PortRows:
				store.ports[id] = r
			case netdevinventory.LLDPRows:
				store.lldp[id] = r
			}
		}
	}
	store.ids = append(store.ids, fw.DeviceID)
	rows, err := ndIngest(ctx, inv, fw.DeviceID, 1, now, pb.NetDeviceRead_NET_DEVICE_READ_PANOS_SECURITY_RULES, fwPayload("allow-dns", ndHostileMarkup[0]))
	if err != nil {
		t.Fatalf("rule description with markup: refused at ingest: %v", err)
	}
	part, ok := rows.(netdevinventory.PolicyPartRows)
	if !ok {
		t.Fatalf("security rules decode to %T", rows)
	}
	store.policy[fw.DeviceID] = part.Policy

	// A MAC table that passed ingest is shown on the switch page.
	macRows, err := ndIngest(ctx, inv, "sw-hostile-0", 1, now, pb.NetDeviceRead_NET_DEVICE_READ_CBS_MAC_TABLE,
		ndPayload(t, &pb.NetDevMACTable{Entries: []*pb.NetDevMACEntry{{Vlan: 10, Mac: "00:11:22:33:44:55", Port: "gi1/0/1", Type: macDynamic}}}))
	if err != nil {
		t.Fatalf("valid MAC table refused at ingest: %v", err)
	}
	macs, ok := macRows.(netdevinventory.MACRows)
	if !ok {
		t.Fatalf("MAC table decodes to %T", macRows)
	}
	store.macs["sw-hostile-0"] = macs

	// Markup in PAN-OS list members: refused at ingest, or accepted and
	// then served on its own firewall page, which must be inert.
	// fw-probe takes the full ingest of each candidate; it is not served.
	probe := fw
	probe.DeviceID, probe.TrustPin = "fw-probe", strings.Repeat("c", 64)
	probe.Endpoints = []netdevcontract.Endpoint{{Address: "10.20.2.250", Port: 443}}
	if err := inv.UpsertDeviceReported(ctx, probe, seedRef); err != nil {
		t.Fatalf("upsert fw-probe: %v", err)
	}
	type hostileMember struct{ id, field, value string }
	var hostileFW []hostileMember
	for _, field := range slices.Sorted(maps.Keys(ruleLists)) {
		for _, s := range ndHostileMarkup {
			payload := listPayload(field, s)
			if _, err := ndIngest(ctx, inv, probe.DeviceID, 1, now, pb.NetDeviceRead_NET_DEVICE_READ_PANOS_SECURITY_RULES, payload); err != nil {
				continue
			}
			id := fmt.Sprintf("fw-hostile-%d", len(hostileFW))
			d := fw
			d.DeviceID, d.TrustPin = id, fmt.Sprintf("%064x", 0x100+len(hostileFW))
			d.Endpoints = []netdevcontract.Endpoint{{Address: fmt.Sprintf("10.20.2.%d", len(hostileFW)+1), Port: 443}}
			if err := inv.UpsertDeviceReported(ctx, d, seedRef); err != nil {
				t.Fatalf("upsert %s: %v", id, err)
			}
			rows, err := ndIngest(ctx, inv, id, 1, now, pb.NetDeviceRead_NET_DEVICE_READ_PANOS_SECURITY_RULES, payload)
			if err != nil {
				t.Fatalf("rule %s member %q: accepted on fw-probe, refused on %s: %v", field, s, id, err)
			}
			store.policy[id] = rows.(netdevinventory.PolicyPartRows).Policy
			store.ids = append(store.ids, id)
			hostileFW = append(hostileFW, hostileMember{id, field, s})
			t.Logf("rule %s accepts %q as a list member; %s renders it", field, s, id)
		}
	}

	// The real pages behind the real session and security middleware.
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	u, err := ui.New(ui.Options{PublicOrigin: origin, Log: log, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("ui.New: %v", err)
	}
	pages, err := u.NetDevPages(ui.NetDevOptions{Store: store, IsAdmin: func(_ context.Context, user string) (bool, error) { return user == "alice", nil }})
	if err != nil {
		t.Fatalf("NetDevPages: %v", err)
	}
	fwPage, err := u.NetDevFirewallPage(ui.NetDevFirewallOptions{Store: store, IsAdmin: func(_ context.Context, user string) (bool, error) { return user == "alice", nil }})
	if err != nil {
		t.Fatalf("NetDevFirewallPage: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/", u.Handler())
	pages.Register(mux)
	fwPage.Register(mux)
	sessions := auth.NewStore(db, time.Now)
	a, err := auth.New(auth.Options{Executor: ndAuthExec{}, Sessions: sessions, Log: log})
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	srv := httptest.NewServer(middleware.Handler(middleware.Options{PublicOrigin: origin}, a.Wrap(mux)))
	t.Cleanup(srv.Close)
	token, _, err := sessions.Create(ctx, "cred-alice", "alice")
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	get := func(path string) string {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: token})
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status %d", path, res.StatusCode)
		}
		if got := res.Header.Get("Content-Security-Policy"); got != ndCSP {
			t.Errorf("GET %s: CSP = %q, want %q", path, got, ndCSP)
		}
		if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("GET %s: Content-Type %q", path, ct)
		}
		return string(body)
	}

	list := get("/netdev")
	requireInert(t, "/netdev", list)
	for i := range ndHostileMarkup {
		path := fmt.Sprintf("/netdev/sw-hostile-%d", i)
		body := get(path)
		requireInert(t, path, body)
		if i == 0 && !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
			t.Errorf("%s: the hostile text is not shown as escaped text", path)
		}
		if i == 0 && !strings.Contains(body, "00:11:22:33:44:55") {
			t.Errorf("%s: the MAC table is not shown", path)
		}
	}
	requireInert(t, "/netdev/fw-edge", get("/netdev/fw-edge"))
	// The firewall view shows the rules: the rule description with markup
	// is there as escaped text.
	fwBody := get("/netdev/fw-edge/firewall")
	requireInert(t, "/netdev/fw-edge/firewall", fwBody)
	if !strings.Contains(fwBody, "allow-dns") || !strings.Contains(fwBody, html.EscapeString(ndHostileMarkup[0])) {
		t.Error("/netdev/fw-edge/firewall: the rule or its hostile description is not shown as escaped text")
	}
	for _, h := range hostileFW {
		path := "/netdev/" + h.id + "/firewall"
		body := get(path)
		requireInert(t, path, body)
		if !strings.Contains(body, html.EscapeString(h.value)) {
			t.Errorf("/netdev/%s: rule %s member %q is not shown as escaped text", h.id, h.field, h.value)
		}
	}
	if !bytes.Contains([]byte(list), []byte("&lt;script&gt;")) {
		t.Error("/netdev: the hostile label is not shown as escaped text")
	}
}

// mustAddr parses an IP literal.
func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
