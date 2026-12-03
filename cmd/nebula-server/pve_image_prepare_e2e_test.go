// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/canonical"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executor"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executorclient"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/keyring"
	"github.com/nebula-operation-station/nebula-operation-station/internal/peercred"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/pvecontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/pveinventory"
	"github.com/nebula-operation-station/nebula-operation-station/internal/pvetransport"
	"github.com/nebula-operation-station/nebula-operation-station/internal/release"
	"github.com/nebula-operation-station/nebula-operation-station/internal/riskpolicy"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/serverdb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/auth"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnreg"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnverify"
)

// This file is the end-to-end test of image preparation (ADR 0008 PV-03;
// docs/implementation/pve-image-prepare-wiring.md sections 1 and 4, PV-03b,
// PV-03c, PV-03g "started from the server side" and PV-03h "wizard
// acceptance"): a signed catalog staged in a temporary release bundle, a
// real executor Service on a Unix socket with its vault and the user's
// enrolled security key, a PVE remote on a loopback TLS fake with the image
// preparation extension enabled (spec 06 v23-06-03, pi14s/pi14t), and the
// server started by runServer, driven over loopback HTTP with a session
// from /login. The chain catalog -> prepare -> record -> bind -> clone
// proposal runs through all of them. Nothing leaves the loopback
// interface, and nothing reads /usr/share or a real PVE host.
//
// The release root is a software stand-in for the FIDO key (the same
// construction as cmd/nebula-executor's test root): it signs with the
// sk-ssh-ed25519 algorithm over release.Namespace, and VerifyCatalog
// accepts it because it is passed as the only root.
//
// Synchronisation is by events, never by sleeps: the server is used once
// its log says "started" (after the listener is bound), and a preparation
// is checked once the server has logged its outcome (the commit runs in
// the background of the approval request).

const (
	pveE2EImage = "ubuntu-24.04-amd64"
	pveE2EOther = "debian-12-amd64"
	pveE2ESHA   = "ab"
	pveE2EPass  = "pi14-vault-passphrase-0123456789"
	// pveE2EKeyPass protects the test's automation key file (a fixture
	// passphrase, not a secret of any real system).
	pveE2EKeyPass = "pi14-keyring-passphrase"
	pveE2ERemote  = "pve-lab"
	pveE2ENode    = "pve1"
	pveE2ERead    = "nosread@pve!read=R3ad-Secret-Value"
	pveE2EAction  = "nosact@pve!action=Act-Secret-Value"
	pveE2ETpl     = 9000
	// The enabled image preparation scope of the lab remote (pi14t): the
	// two storages of the preparation and a VMID range around the template.
	pveE2EScopeMin = 9000
	pveE2EScopeMax = 9099
	// pveE2EWait bounds every wait for an event of the server or executor.
	pveE2EWait = 60 * time.Second
)

// pveReleaseStandIn signs release documents as the release root would.
type pveReleaseStandIn struct {
	priv ed25519.PrivateKey
	pub  ssh.PublicKey
}

func newPveReleaseStandIn(t *testing.T) *pveReleaseStandIn {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Type        string
		PubKey      []byte
		Application string
	}{ssh.KeyAlgoSKED25519, pub, release.Application}))
	if err != nil {
		t.Fatal(err)
	}
	return &pveReleaseStandIn{priv: priv, pub: k}
}

// roots returns the release roots a verifier needs: this stand-in only.
func (k *pveReleaseStandIn) roots() []release.Root {
	return []release.Root{{ID: "root-1", Key: k.pub}}
}

// sign returns an SSHSIG over msg in the release namespace.
func (k *pveReleaseStandIn) sign(msg []byte) []byte {
	h := sha512.Sum512(msg)
	var m [6]byte
	copy(m[:], "SSHSIG")
	signed := ssh.Marshal(struct {
		Magic     [6]byte
		Namespace string
		Reserved  string
		HashAlg   string
		Hash      []byte
	}{m, release.Namespace, "", "sha512", h[:]})
	app := sha256.Sum256([]byte(release.Application))
	data := sha256.Sum256(signed)
	fido := ssh.Marshal(struct {
		App     []byte `ssh:"rest"`
		Flags   byte
		Counter uint32
		Data    []byte `ssh:"rest"`
	}{app[:], 1, 0, data[:]})
	sig := ssh.Signature{Format: ssh.KeyAlgoSKED25519, Blob: ed25519.Sign(k.priv, fido),
		Rest: ssh.Marshal(struct {
			Flags   byte
			Counter uint32
		}{1, 0})}
	raw := ssh.Marshal(struct {
		Magic     [6]byte
		Version   uint32
		PublicKey []byte
		Namespace string
		Reserved  string
		HashAlg   string
		Signature []byte
	}{m, 1, k.pub.Marshal(), release.Namespace, "", "sha512", ssh.Marshal(sig)})
	return []byte("-----BEGIN SSH SIGNATURE-----\n" + base64.StdEncoding.EncodeToString(raw) + "\n-----END SSH SIGNATURE-----\n")
}

// pveE2EImageEntry is one catalog entry as the operator's input has it.
func pveE2EImageEntry(id, osName, rel string) map[string]any {
	return map[string]any{"id": id, "os": osName, "release": rel, "arch": "amd64",
		"url": "https://images.example.org/" + id + ".qcow2", "sha256": strings.Repeat(pveE2ESHA, 32), "disk_format": "qcow2"}
}

// stagePveCatalog writes a signed catalog of sequence seq into bundle,
// through release.WriteStagedCatalog, which verifies the pair before it
// writes anything; a failure stops the test.
func stagePveCatalog(t *testing.T, k *pveReleaseStandIn, bundle string, seq int64) {
	t.Helper()
	// Images are sorted by ID in the canonical catalog.
	input, err := json.Marshal(map[string]any{"format": release.CatalogFormat, "sequence": seq,
		"images": []any{pveE2EImageEntry(pveE2EOther, "debian", "12"), pveE2EImageEntry(pveE2EImage, "ubuntu", "24.04")}})
	if err != nil {
		t.Fatal(err)
	}
	canon, _, err := release.PrepareCatalog(input)
	if err != nil {
		t.Fatalf("prepare catalog: %v", err)
	}
	if err := release.WriteStagedCatalog(bundle, k.roots(), canon, k.sign(canon)); err != nil {
		t.Fatalf("stage catalog: %v", err)
	}
}

// pveE2EExecutor is the real executor Service the server talks to: a
// Service on a peercred Unix socket guarded by executor.MethodRoles for a
// peer with the server role only. The in-process Service is what the local
// admin does (vault, remote registration, key enrollment).
type pveE2EExecutor struct {
	svc    *executor.Service
	auth   *permit.Authority
	sock   string
	client *executorclient.Client // the server's client, over the socket
	// key is the user's security key, enrolled with the executor's
	// registrar for the relying party of the test server (dexRP).
	key dexKey
}

func newPveE2EExecutor(t *testing.T) *pveE2EExecutor {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	keysDir := filepath.Join(dir, "keys")
	if err := os.Mkdir(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := executordb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	origins := []string{vrOrigin}
	verifier, err := webauthnverify.New(webauthnverify.Config{RPID: dexRPID, Origins: origins, Counters: db}, nil)
	if err != nil {
		t.Fatal(err)
	}
	risk, err := riskpolicy.New(db)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := permit.New(permit.Options{Mode: permit.ModeStandard, Verifier: verifier, Store: db, RiskPolicy: risk})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := webauthnreg.New(webauthnreg.Config{RPID: dexRPID, Origins: origins}, verifier, db)
	if err != nil {
		t.Fatal(err)
	}
	svc := executor.NewService(authority, keyring.New(keysDir), db, reg, log)
	svc.SetBackupDirs(dir, keysDir)
	svc.SetVaultParams(vault.MinParams)

	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	policy := peercred.NewPolicy(map[uint32][]peercred.Role{uint32(os.Getuid()): {peercred.RoleServer}}, executor.MethodRoles())
	// Short directory: Unix socket paths are limited to about 100 bytes.
	sockDir, err := os.MkdirTemp("", "nos-img-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "executor.sock")
	lis, err := peercred.Listen(peercred.ListenOptions{Path: sock, Mode: 0o600})
	if err != nil {
		t.Fatal(err)
	}
	srv := executor.NewGRPCServer(svc, policy, log)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client, err := executorclient.New(ctx, executorclient.Options{SocketPath: sock, ExecutorUser: me.Username})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })

	// The local admin initialises and unlocks the vault in-process.
	if _, err := svc.InitVault(ctx, &pb.InitVaultRequest{Passphrase: []byte(pveE2EPass)}); err != nil {
		t.Fatalf("init vault: %v", err)
	}
	if _, err := svc.Unlock(ctx, &pb.UnlockRequest{Passphrase: []byte(pveE2EPass), Scope: pb.UnlockScope_UNLOCK_SCOPE_VAULT}); err != nil {
		t.Fatalf("unlock vault: %v", err)
	}
	// The designated NOS automation key (executor.PveAutomationCredentialRef),
	// a passphrase-protected OpenSSH key in the keyring directory as the
	// operator documentation asks; the keyring is unlocked in-process.
	_, autoKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKeyWithPassphrase(autoKey, executor.PveAutomationCredentialRef, []byte(pveE2EKeyPass))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keysDir, executor.PveAutomationCredentialRef+".key"), pem.EncodeToMemory(blk), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Unlock(ctx, &pb.UnlockRequest{Passphrase: []byte(pveE2EKeyPass), Scope: pb.UnlockScope_UNLOCK_SCOPE_KEYS}); err != nil {
		t.Fatalf("unlock keyring: %v", err)
	}
	// The user's security key, enrolled as the registration ceremony does:
	// a one-time code from the admin, then the key's attestation.
	key := newDexKey()
	code, _, err := reg.CreateCode("alice", "alice key", "admin:uid1000")
	if err != nil {
		t.Fatalf("registration code: %v", err)
	}
	b, err := reg.Begin(code)
	if err != nil {
		t.Fatalf("begin registration: %v", err)
	}
	opts, err := virtualwebauthn.ParseAttestationOptions(string(b.CreationOptions))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Finish(b.ID, []byte(virtualwebauthn.CreateAttestationResponse(dexRP, key.dev, key.cred, *opts)), nil); err != nil {
		t.Fatalf("finish registration: %v", err)
	}
	return &pveE2EExecutor{svc: svc, auth: authority, sock: sock, client: client, key: key}
}

// loadBundle loads the signed catalog staged in bundle into the executor,
// as the executor's start does: the two files are read from the bundle and
// verified with roots by LoadPVEImageCatalog.
func (e *pveE2EExecutor) loadBundle(t *testing.T, bundle string, roots []release.Root) error {
	t.Helper()
	cat, err := os.Open(filepath.Join(bundle, release.CatalogFile))
	if err != nil {
		t.Fatal(err)
	}
	defer cat.Close()
	sig, err := os.Open(filepath.Join(bundle, release.CatalogSignatureFile))
	if err != nil {
		t.Fatal(err)
	}
	defer sig.Close()
	return e.svc.LoadPVEImageCatalog(roots, cat, sig)
}

// assertion signs challenge as the user's security key: a verified
// (user-verifying) assertion, the kind a HIGH approval needs.
func (e *pveE2EExecutor) assertion(challenge []byte) []byte {
	return []byte(virtualwebauthn.CreateAssertionResponse(dexRP, e.key.dev, e.key.cred,
		virtualwebauthn.AssertionOptions{Challenge: challenge, RelyingPartyID: dexRPID}))
}

// listImages reads the catalog through the server's socket client.
func (e *pveE2EExecutor) listImages(t *testing.T) *pb.ListPVEImagesResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	got, err := e.client.ListPVEImages(ctx, &pb.ListPVEImagesRequest{})
	if err != nil {
		t.Fatalf("ListPVEImages: %v", err)
	}
	return got
}

// permitState returns the executor's state of the permit with digest, as
// the authority holds it (not as the server reports it).
func (e *pveE2EExecutor) permitState(t *testing.T, digest string) (permit.State, bool) {
	t.Helper()
	d, err := canonical.ParseDigest(digest)
	if err != nil {
		t.Fatalf("digest %q: %v", digest, err)
	}
	return e.auth.PermitState(d)
}

// pveSignedImage returns the catalog entry with ID id, if the listing has it.
func pveSignedImage(list *pb.ListPVEImagesResponse, id string) (*pb.PVEImage, bool) {
	for _, img := range list.GetImages() {
		if img.GetImage().GetId() == id {
			return img, true
		}
	}
	return nil, false
}

// pveE2ESpec is the preparation of the Ubuntu image on the lab remote.
func pveE2ESpec() *pb.PVEImagePrepareSpec {
	return &pb.PVEImagePrepareSpec{RemoteId: pveE2ERemote, Node: pveE2ENode, Storage: "local-lvm",
		ImageId: pveE2EImage, ImportStorage: "local", Vmid: pveE2ETpl}
}

// TestSignedCatalogFromBundleReachesTheServer: a catalog staged and signed
// in a temporary bundle loads into the real executor, and the server's
// socket client lists its entries as signed, with the catalog sequence and
// digest the executor verified.
func TestSignedCatalogFromBundleReachesTheServer(t *testing.T) {
	k := newPveReleaseStandIn(t)
	bundle := t.TempDir()
	stagePveCatalog(t, k, bundle, 1)
	e := newPveE2EExecutor(t)
	if err := e.loadBundle(t, bundle, k.roots()); err != nil {
		t.Fatalf("load signed catalog: %v", err)
	}
	list := e.listImages(t)
	if list.GetCatalogSequence() != 1 || list.GetCatalogDigest() == "" {
		t.Fatalf("catalog sequence %d digest %q, want sequence 1 and a digest", list.GetCatalogSequence(), list.GetCatalogDigest())
	}
	img, ok := pveSignedImage(list, pveE2EImage)
	if !ok {
		t.Fatalf("listing %v has no %s", list.GetImages(), pveE2EImage)
	}
	if img.GetTrust() != "signed" || img.GetCatalogSequence() != 1 {
		t.Fatalf("entry %+v: want trust signed from sequence 1", img)
	}
	if img.GetImage().GetSha256() != strings.Repeat(pveE2ESHA, 32) {
		t.Fatalf("entry digest %q is not the catalog's", img.GetImage().GetSha256())
	}
}

// TestUnsignedExecutorShowsNoPreparableImage: an executor that has no
// signed catalog lists no signed entry, and a preparation proposal for a
// catalog ID is refused as an unknown image.
func TestUnsignedExecutorShowsNoPreparableImage(t *testing.T) {
	k := newPveReleaseStandIn(t)
	bundle := t.TempDir()
	stagePveCatalog(t, k, bundle, 1)
	// A different root: the staged catalog does not verify against it.
	other := newPveReleaseStandIn(t)
	e := newPveE2EExecutor(t)
	if err := e.loadBundle(t, bundle, other.roots()); err == nil {
		t.Fatal("a catalog signed by another root loaded")
	}
	list := e.listImages(t)
	if _, ok := pveSignedImage(list, pveE2EImage); ok || list.GetCatalogSequence() != 0 {
		t.Fatalf("listing %v shows a signed catalog although none loaded", list)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, err := e.client.ProposePVEImagePrepare(ctx, &pb.ProposePVEImagePrepareRequest{Spec: pveE2ESpec()})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("proposal for an image of no loaded catalog: %v, want NotFound (image unknown)", err)
	}
}

// ---- PVE fake ---------------------------------------------------------------

// Answers of the PVE fake's template config read.
const (
	pveConfigServe = iota // the template's config once it was converted, else 404
	pveConfigFail         // 500 on every config read
)

// pveE2EBaselinePerms is the action token's permission tree with the
// baseline only: VM.PowerMgmt on the template's VMID (spec 06 v23-06-03).
var pveE2EBaselinePerms = fmt.Sprintf(`{"data":{"/vms/%d":{"VM.PowerMgmt":1}}}`, pveE2ETpl)

// pveE2EExtensionPerms is the action token's permission tree with the image
// preparation extension (spec 06 v23-06-03 "Image preparation extension"):
// the baseline plus the extension's VM privileges on the template's VMID
// (inside the enabled range) and its datastore privileges on exactly the
// two enabled storages.
var pveE2EExtensionPerms = fmt.Sprintf(`{"data":{`+
	`"/vms/%d":{"VM.PowerMgmt":1,"VM.Allocate":1,"VM.Config.CPU":1,"VM.Config.Memory":1,"VM.Config.Disk":1,"VM.Config.HWType":1,"VM.Config.Options":1},`+
	`"/storage/local":{"Datastore.AllocateTemplate":1,"Datastore.AllocateSpace":1},`+
	`"/storage/local-lvm":{"Datastore.AllocateTemplate":1,"Datastore.AllocateSpace":1}}}`, pveE2ETpl)

// pveE2EHost is the PVE host of the lab remote: a TLS fake on loopback that
// answers the registration reads, the writes of an image preparation and
// their task reads, and the template config read. It records every write
// and the token it came with. Like PVE, it refuses a write that does not
// carry the action token (403); such a write, a create outside the enabled
// scope and a status read of a task it never started are recorded as
// violations, which every success test checks are absent.
// Its leaf is the remote's pinned identity.
type pveE2EHost struct {
	pin string // leaf fingerprint, the trust pin the admin confirms
	ep  *pb.PVEEndpoint

	mu          sync.Mutex
	actionPerms string          // the action token's /access/permissions answer
	writes      []string        // "METHOD /path" of every write, in order
	writeTokens []string        // "action" or "read": the token of each write
	violations  []string        // requests a correct executor never sends
	unknown     []string        // requests the fake has no answer for
	upids       map[string]bool // tasks started by a write
	download    string          // file name of the last download-url write
	template    bool            // the template VM exists (created and converted)
	created     bool            // the VM exists (created, maybe not converted)
	config      int             // pveConfigServe or pveConfigFail
	tasks       int             // tasks started, for unique UPIDs
}

// newPveE2EHost starts the PVE fake and returns it with its endpoint.
func newPveE2EHost(t *testing.T, actionPerms string) *pveE2EHost {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pve-e2e"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	h := &pveE2EHost{actionPerms: actionPerms, upids: map[string]bool{}}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(h.serve))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var p uint32
	if _, err := fmt.Sscanf(port, "%d", &p); err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	fp := pvetransport.Fingerprint(leaf)
	h.pin = hex.EncodeToString(fp[:])
	h.ep = &pb.PVEEndpoint{Host: host, Port: p}
	return h
}

// writesSeen returns the writes received so far.
func (h *pveE2EHost) writesSeen() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.writes...)
}

// unknownSeen returns the requests the fake could not answer.
func (h *pveE2EHost) unknownSeen() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.unknown...)
}

// writesErr returns an error unless every write the fake received carried
// the action token, no violation was recorded and every request had an
// answer: the check every success test makes, so an executor that sent a
// preparation write with the read-only token, created the template
// outside the enabled scope, polled a task it never started or sent a
// request the fake does not know (an extra or unexpected read) fails it.
func (h *pveE2EHost) writesErr() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.violations) > 0 {
		return fmt.Errorf("PVE fake violations: %v", h.violations)
	}
	if len(h.unknown) > 0 {
		return fmt.Errorf("PVE fake got requests it has no answer for: %v", h.unknown)
	}
	for i, tok := range h.writeTokens {
		if tok != "action" {
			return fmt.Errorf("PVE write %q came with the %s token, want the action token", h.writes[i], tok)
		}
	}
	return nil
}

// checkWrites fails the test if writesErr reports an error.
func (h *pveE2EHost) checkWrites(t *testing.T) {
	t.Helper()
	if err := h.writesErr(); err != nil {
		t.Fatal(err)
	}
}

// deleteTemplate removes the template VM, as an operator does in PVE: the
// config read answers 404 from now on.
func (h *pveE2EHost) deleteTemplate() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.template, h.created = false, false
}

// setConfig sets the answer of the template config read.
func (h *pveE2EHost) setConfig(mode int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.config = mode
}

func (h *pveE2EHost) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	auth := r.Header.Get("Authorization")
	if auth != "PVEAPIToken="+pveE2ERead && auth != "PVEAPIToken="+pveE2EAction {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	action := auth == "PVEAPIToken="+pveE2EAction
	if r.Method != http.MethodGet {
		tok := "read"
		if action {
			tok = "action"
		}
		h.writes = append(h.writes, r.Method+" "+path)
		h.writeTokens = append(h.writeTokens, tok)
		if !action {
			// PVE refuses a write the token has no privilege for.
			h.violations = append(h.violations, fmt.Sprintf("%s %s with the %s token", r.Method, path, tok))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"data":null,"message":"Permission check failed"}`)
			return
		}
	}
	code, body := h.route(r, path, action)
	if code == http.StatusNotFound && body == "" {
		h.unknown = append(h.unknown, r.Method+" "+r.URL.RequestURI())
		body = `{"data":null}`
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}

// upid returns a new task ID of a write whose task target is id; each task
// gets its own process ID, as on PVE. h.mu is held.
func (h *pveE2EHost) upid(kind, id string) string {
	h.tasks++
	u := fmt.Sprintf("UPID:%s:%08X:00000001:6A000000:%s:%s:nosact@pve!action:", pveE2ENode, h.tasks, kind, id)
	h.upids[u] = true
	return u
}

// violation records a request a correct executor never sends and answers
// it as PVE would refuse it; h.mu is held.
func (h *pveE2EHost) violation(code int, format string, args ...any) (int, string) {
	h.violations = append(h.violations, fmt.Sprintf(format, args...))
	return code, `{"data":null}`
}

// pveE2ETemplateConfig is the template's config as PVE reports it after the
// conversion: the name the executor gives it, template, the cloud-init
// drive and the agent.
func pveE2ETemplateConfig() string {
	return fmt.Sprintf(`{"data":{"digest":%q,"name":"tpl-ubuntu-24-04-amd64","template":1,"cores":2,"memory":"2048","agent":"1",`+
		`"ide2":"local-lvm:cloudinit,media=cdrom","scsi0":"local-lvm:base-%d-disk-0,size=3584M"}}`, strings.Repeat("4b", 20), pveE2ETpl)
}

// route answers one request; h.mu is held. An empty body with 404 marks a
// request the fake does not know.
func (h *pveE2EHost) route(r *http.Request, path string, action bool) (int, string) {
	const ok = http.StatusOK
	node := "/nodes/" + pveE2ENode
	vm := fmt.Sprintf("%s/qemu/%d", node, pveE2ETpl)
	get := r.Method == http.MethodGet
	switch {
	case get && path == "/version":
		return ok, `{"data":{"version":"8.2"}}`
	case get && path == "/access/users":
		return ok, `{"data":[{"userid":"nosact@pve","tokens":[{"tokenid":"action","privsep":1,"expire":2000000000}]},{"userid":"nosread@pve","tokens":[{"tokenid":"read","privsep":1,"expire":2000000000}]}]}`
	case get && path == "/access/permissions":
		if action {
			return ok, h.actionPerms
		}
		return ok, `{"data":{"/":{"Sys.Audit":1},"/vms":{"VM.Audit":1},"/storage":{"Datastore.Audit":1},"/pool":{"Pool.Audit":1}}}`
	case get && path == "/nodes":
		return ok, `{"data":[{"node":"pve1","status":"online"}]}`
	case get && path == node+"/tasks":
		return ok, `{"data":[]}`
	case get && path == node+"/storage/local-lvm/status":
		// The guest's target storage: active, with room for the clone.
		return ok, `{"data":{"storage":"local-lvm","type":"lvmthin","content":"images,rootdir","active":1,"shared":0,"used":1073741824,"total":549755813888}}`
	case get && path == node+"/lxc":
		return ok, `{"data":[]}`
	case get && path == node+"/qemu":
		// The guest list the executor proves a free VMID with: the
		// template once it exists.
		if !h.created {
			return ok, `{"data":[]}`
		}
		return ok, fmt.Sprintf(`{"data":[{"vmid":%d,"name":"tpl-ubuntu-24-04-amd64","status":"stopped","template":1}]}`, pveE2ETpl)
	case get && strings.HasPrefix(path, node+"/tasks/") && strings.HasSuffix(path, "/status"):
		upid := strings.TrimSuffix(strings.TrimPrefix(path, node+"/tasks/"), "/status")
		if !h.upids[upid] {
			return h.violation(http.StatusNotFound, "status read of task %q the fake never started", upid)
		}
		return ok, fmt.Sprintf(`{"data":{"upid":%q,"status":"stopped","exitstatus":"OK"}}`, upid)
	case get && path == vm+"/config":
		switch {
		case h.config == pveConfigFail:
			return http.StatusInternalServerError, `{"data":null}`
		case !h.template:
			return http.StatusNotFound, `{"data":null,"errors":{"vmid":"does not exist"}}`
		}
		return ok, pveE2ETemplateConfig()
	case r.Method == http.MethodPost && path == node+"/storage/local/download-url":
		// PVE downloads only the catalog's URL with the catalog's
		// checksum; the task's ID is the file name.
		if err := r.ParseForm(); err != nil {
			return http.StatusBadRequest, `{"data":null}`
		}
		f := r.PostForm
		if f.Get("url") != "https://images.example.org/"+pveE2EImage+".qcow2" || f.Get("checksum") != strings.Repeat(pveE2ESHA, 32) ||
			f.Get("checksum-algorithm") != "sha256" || f.Get("content") != "import" || f.Get("filename") == "" {
			return h.violation(http.StatusBadRequest, "download-url with form %v", f)
		}
		h.download = f.Get("filename")
		return ok, fmt.Sprintf(`{"data":%q}`, h.upid("download", f.Get("filename")))
	case r.Method == http.MethodPost && path == node+"/qemu":
		if h.created {
			return http.StatusInternalServerError, `{"data":null}`
		}
		// The create must name the template's VMID (inside the enabled
		// range), the enabled target storage, and import exactly the file
		// the download-url write brought to the enabled import storage.
		if err := r.ParseForm(); err != nil {
			return http.StatusBadRequest, `{"data":null}`
		}
		f := r.PostForm
		if h.download == "" || f.Get("vmid") != fmt.Sprint(pveE2ETpl) ||
			f.Get("scsi0") != "local-lvm:0,import-from=local:import/"+h.download || f.Get("ide2") != "local-lvm:cloudinit" {
			return h.violation(http.StatusBadRequest, "qemu create outside the enabled scope or of another import (download %q): %v", h.download, f)
		}
		h.created = true
		return ok, fmt.Sprintf(`{"data":%q}`, h.upid("qmcreate", fmt.Sprint(pveE2ETpl)))
	case r.Method == http.MethodPost && path == vm+"/template":
		if !h.created {
			return http.StatusInternalServerError, `{"data":null}`
		}
		h.template = true
		return ok, fmt.Sprintf(`{"data":%q}`, h.upid("qmtemplate", fmt.Sprint(pveE2ETpl)))
	}
	return http.StatusNotFound, ""
}

// pveE2EPrepareWrites are the writes of one preparation, in order.
var pveE2EPrepareWrites = []string{
	"POST /nodes/pve1/storage/local/download-url",
	"POST /nodes/pve1/qemu",
	fmt.Sprintf("POST /nodes/pve1/qemu/%d/template", pveE2ETpl),
}

// pveE2EScope is the lab remote's enabled image preparation scope.
func pveE2EScope() *pb.PVEImagePrepareScope {
	return &pb.PVEImagePrepareScope{Storages: []string{"local", "local-lvm"}, MinVmid: pveE2EScopeMin, MaxVmid: pveE2EScopeMax}
}

// addLabRemote probes the PVE fake's pin and registers it as the lab
// remote with the read and action tokens and the image preparation scope
// (nil: off), as the local admin does.
func (e *pveE2EExecutor) addLabRemote(t *testing.T, h *pveE2EHost, scope *pb.PVEImagePrepareScope) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	probe, err := e.svc.ProbePVERemote(ctx, &pb.ProbePVERemoteRequest{Kind: "standalone", Endpoints: []*pb.PVEEndpoint{h.ep}})
	if err != nil {
		t.Fatalf("probe remote: %v", err)
	}
	if probe.GetTrustPin() != h.pin {
		t.Fatalf("probed pin %s, want the fake's leaf %s", probe.GetTrustPin(), h.pin)
	}
	_, err = e.svc.AddPVERemote(ctx, &pb.AddPVERemoteRequest{RemoteId: pveE2ERemote, Name: "lab", Kind: "standalone",
		Endpoints: []*pb.PVEEndpoint{h.ep}, ConfirmedPin: h.pin,
		ReadToken: []byte(pveE2ERead), ActionToken: []byte(pveE2EAction), ImagePrepare: scope})
	return err
}

// pveE2ESetup is the catalog staged and loaded (signed is false: the
// catalog does not verify and nothing loads) and the lab remote added
// with the given action token profile and scope: the state the Images
// page shows before a preparation.
func pveE2ESetup(t *testing.T, signed bool, perms string, scope *pb.PVEImagePrepareScope) (*pveE2EExecutor, *pveE2EHost) {
	t.Helper()
	k := newPveReleaseStandIn(t)
	bundle := t.TempDir()
	stagePveCatalog(t, k, bundle, 1)
	e := newPveE2EExecutor(t)
	roots := k.roots()
	if !signed {
		roots = newPveReleaseStandIn(t).roots()
	}
	if err := e.loadBundle(t, bundle, roots); (err == nil) != signed {
		t.Fatalf("load catalog (signed %v): %v", signed, err)
	}
	h := newPveE2EHost(t, perms)
	if err := e.addLabRemote(t, h, scope); err != nil {
		t.Fatalf("add remote: %v", err)
	}
	return e, h
}

// propose asks the executor, through the server's socket, to prepare the
// image; the permit it returns is pending and needs the user's assertion.
func (e *pveE2EExecutor) propose(t *testing.T) *pb.ProposePVEImagePrepareResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	prop, err := e.client.ProposePVEImagePrepare(ctx, &pb.ProposePVEImagePrepareRequest{Spec: pveE2ESpec()})
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	return prop
}

// approve gives the user's verified assertion for the permit: a
// privileged session first, then the assertion on the permit's challenge.
func (e *pveE2EExecutor) approve(t *testing.T, prop *pb.ProposePVEImagePrepareResponse) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	b, err := e.client.BeginPrivilegedSession(ctx, &pb.BeginPrivilegedSessionRequest{})
	if err != nil {
		t.Fatalf("begin privileged session: %v", err)
	}
	if _, err := e.client.CompletePrivilegedSession(ctx, &pb.CompletePrivilegedSessionRequest{AssertionJson: e.assertion(b.GetChallenge())}); err != nil {
		t.Fatalf("privileged session: %v", err)
	}
	pm := prop.GetPermit()
	if _, err := e.client.SubmitAssertion(ctx, &pb.SubmitAssertionRequest{ExecutionDigest: pm.GetExecutionDigest(), AssertionJson: e.assertion(pm.GetChallenge())}); err != nil {
		t.Fatalf("submit assertion: %v", err)
	}
}

// commit runs the approved preparation through the server's socket.
func (e *pveE2EExecutor) commit(t *testing.T, digest string) (*pb.CommitPVEImagePrepareResponse, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	return e.client.CommitPVEImagePrepare(ctx, &pb.CommitPVEImagePrepareRequest{Spec: pveE2ESpec(), ExecutionDigest: digest})
}

// templateRecord returns the executor's record of the prepared template of
// the Ubuntu image on the lab remote, if the listing has one.
func templateRecord(list *pb.ListPVEImagesResponse) (*pb.PVETemplateRecord, bool) {
	for _, rec := range list.GetTemplates() {
		if rec.GetRemoteId() == pveE2ERemote && rec.GetImageId() == pveE2EImage {
			return rec, true
		}
	}
	return nil, false
}

// checkPendingHigh fails unless pm is a pending HIGH permit that needs the
// user's verified assertion.
func checkPendingHigh(t *testing.T, pm *pb.ProposeExecutionResponse) {
	t.Helper()
	if pm.GetRiskClass() != pb.RiskClass_RISK_CLASS_HIGH || pm.GetState() != pb.PermitState_PERMIT_STATE_PENDING ||
		pm.GetApprovalRequirement() != pb.ApprovalRequirement_APPROVAL_REQUIREMENT_ASSERTION_VERIFIED {
		t.Fatalf("permit risk %v state %v requirement %v, want pending HIGH with user verification",
			pm.GetRiskClass(), pm.GetState(), pm.GetApprovalRequirement())
	}
}

// TestApprovedPrepareWithoutImageScopeIsRefused: without the per-remote
// image preparation extension (pi14t) the result is the refusal of before.
// An action token that carries the extension's privileges is refused when
// the remote is added; with the baseline token the user's verified
// approval does not help: the commit is refused before the first PVE
// write, and no template is recorded.
func TestApprovedPrepareWithoutImageScopeIsRefused(t *testing.T) {
	t.Run("extension token without scope", func(t *testing.T) {
		e := newPveE2EExecutor(t)
		h := newPveE2EHost(t, pveE2EExtensionPerms)
		// The executor's fixed refusal of an action token outside its
		// profile (it does not say which check failed).
		err := e.addLabRemote(t, h, nil)
		if status.Code(err) != codes.InvalidArgument || status.Convert(err).Message() != "pve token, profile, trust confirmation or remote is invalid" {
			t.Fatalf("an action token with the image preparation privileges on a remote without the extension: %v, want the InvalidArgument token refusal", err)
		}
		// Control: the same registration differing only in the action
		// token's privileges (baseline) is accepted, so the refusal above
		// is the extension privileges and not the endpoint, pin or tokens.
		ctl := newPveE2EExecutor(t)
		if err := ctl.addLabRemote(t, newPveE2EHost(t, pveE2EBaselinePerms), nil); err != nil {
			t.Fatalf("control registration with the baseline token: %v", err)
		}
		if got := h.writesSeen(); len(got) != 0 {
			t.Fatalf("PVE writes %v while adding a remote", got)
		}
	})
	t.Run("baseline token, approved commit", func(t *testing.T) {
		e, h := pveE2ESetup(t, true, pveE2EBaselinePerms, nil)
		prop := e.propose(t)
		checkPendingHigh(t, prop.GetPermit())
		e.approve(t, prop)
		if _, err := e.commit(t, prop.GetPermit().GetExecutionDigest()); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("approved commit on a remote without the extension: %v, want FailedPrecondition", err)
		}
		if got := h.writesSeen(); len(got) != 0 {
			t.Fatalf("PVE writes %v, want none: the scope check comes before the first write", got)
		}
		if _, ok := templateRecord(e.listImages(t)); ok {
			t.Fatal("a template record exists although the preparation was refused")
		}
	})
}

// TestApprovedPrepareWithImageScopeSucceeds: with the extension enabled
// for the lab remote (scope: the two storages and the VMID range), the
// approved commit runs download, create and template conversion on PVE
// and records the template with generation 1.
func TestApprovedPrepareWithImageScopeSucceeds(t *testing.T) {
	e, h := pveE2ESetup(t, true, pveE2EExtensionPerms, pveE2EScope())
	prop := e.propose(t)
	checkPendingHigh(t, prop.GetPermit())
	if got := h.writesSeen(); len(got) != 0 {
		t.Fatalf("the proposal reached PVE before any approval: %v", got)
	}
	e.approve(t, prop)
	res, err := e.commit(t, prop.GetPermit().GetExecutionDigest())
	if err != nil {
		t.Fatalf("approved commit: %v (PVE writes %v, unknown PVE requests %v)", err, h.writesSeen(), h.unknownSeen())
	}
	if got := h.writesSeen(); fmt.Sprint(got) != fmt.Sprint(pveE2EPrepareWrites) {
		t.Fatalf("PVE writes %v, want %v", got, pveE2EPrepareWrites)
	}
	h.checkWrites(t)
	rec, ok := templateRecord(e.listImages(t))
	if !ok || rec.GetGeneration() != 1 || rec.GetVmid() != pveE2ETpl || rec.GetExecutionId() != res.GetExecutionId() {
		t.Fatalf("template record %+v, want VMID %d generation 1 of execution %s", rec, pveE2ETpl, res.GetExecutionId())
	}
}

// pveE2EFakeCall sends one request to the PVE fake with token, as a
// misbehaving executor would, and returns the status.
func pveE2EFakeCall(t *testing.T, h *pveE2EHost, token, method, path string, form url.Values) int {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(t.Context(), method,
		fmt.Sprintf("https://%s/api2/json%s", net.JoinHostPort(h.ep.GetHost(), fmt.Sprint(h.ep.GetPort())), path), body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "PVEAPIToken="+token)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	// The fake's self-signed loopback leaf; this client only probes the
	// fake itself.
	client := &http.Client{Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// TestPveFakeFlagsWritesTheExecutorMustNotSend is the counter-check of the
// success tests' writesErr: a preparation write with the read-only token
// is refused with 403 and fails the check, and so do a create outside the
// enabled scope, a status read of a task the fake never started and a read
// the fake has no answer for.
func TestPveFakeFlagsWritesTheExecutorMustNotSend(t *testing.T) {
	node := "/nodes/" + pveE2ENode
	download := url.Values{"url": {"https://images.example.org/" + pveE2EImage + ".qcow2"}, "checksum": {strings.Repeat(pveE2ESHA, 32)},
		"checksum-algorithm": {"sha256"}, "content": {"import"}, "filename": {"img.qcow2"}}
	create := func(vmid int, storage string) url.Values {
		return url.Values{"vmid": {fmt.Sprint(vmid)}, "scsi0": {storage + ":0,import-from=local:import/img.qcow2"}, "ide2": {storage + ":cloudinit"}}
	}
	for _, tc := range []struct {
		name  string
		token string
		path  string
		form  url.Values
		code  int
	}{
		{"download with the read token", pveE2ERead, node + "/storage/local/download-url", download, http.StatusForbidden},
		{"create with the read token", pveE2ERead, node + "/qemu", create(pveE2ETpl, "local-lvm"), http.StatusForbidden},
		{"template with the read token", pveE2ERead, fmt.Sprintf("%s/qemu/%d/template", node, pveE2ETpl), url.Values{}, http.StatusForbidden},
		{"create outside the VMID range", pveE2EAction, node + "/qemu", create(pveE2EScopeMax+1, "local-lvm"), http.StatusBadRequest},
		{"create on another storage", pveE2EAction, node + "/qemu", create(pveE2ETpl, "other"), http.StatusBadRequest},
		{"status of a task never started", pveE2EAction, node + "/tasks/UPID:pve1:0000FFFF:00000001:6A000000:qmcreate:9000:x:/status", nil, http.StatusNotFound},
		{"read the fake does not know", pveE2ERead, node + "/qemu/" + fmt.Sprint(pveE2ETpl) + "/rrddata", nil, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newPveE2EHost(t, pveE2EExtensionPerms)
			// A correct download first, so the creates differ in scope only.
			if code := pveE2EFakeCall(t, h, pveE2EAction, http.MethodPost, node+"/storage/local/download-url", download); code != http.StatusOK {
				t.Fatalf("correct download = %d", code)
			}
			if err := h.writesErr(); err != nil {
				t.Fatalf("a correct write was flagged: %v", err)
			}
			method := http.MethodPost
			if tc.form == nil {
				method = http.MethodGet
			}
			if code := pveE2EFakeCall(t, h, tc.token, method, tc.path, tc.form); code != tc.code {
				t.Fatalf("status %d, want %d", code, tc.code)
			}
			if err := h.writesErr(); err == nil {
				t.Fatal("the fake did not flag the request; a success test would pass with it")
			}
		})
	}
}

// TestCommitWithoutAssertionIsRefusedAndSendsNothing: a commit of a
// proposal the user has not approved, forwarded by the server's client, is
// refused, and the PVE fake sees no write at all.
func TestCommitWithoutAssertionIsRefusedAndSendsNothing(t *testing.T) {
	e, h := pveE2ESetup(t, true, pveE2EExtensionPerms, pveE2EScope())
	prop := e.propose(t)
	if _, err := e.commit(t, prop.GetPermit().GetExecutionDigest()); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("commit without approval: %v, want PermissionDenied", err)
	}
	if got := h.writesSeen(); len(got) != 0 {
		t.Fatalf("PVE received writes without an approval: %v", got)
	}
	if _, ok := templateRecord(e.listImages(t)); ok {
		t.Fatal("a template record exists without an approved preparation")
	}
}

// ---- Server over HTTP ---------------------------------------------------------

// pveLogWatch is the server's log writer: it keeps every JSON line and wakes
// the waiters on each write, so a test waits for an event of the server
// instead of sleeping.
type pveLogWatch struct {
	mu      sync.Mutex
	buf     *bytes.Buffer // the whole log, for failure messages
	lines   []map[string]any
	partial []byte
	changed chan struct{}
}

func newPveLogWatch(buf *bytes.Buffer) *pveLogWatch {
	return &pveLogWatch{buf: buf, changed: make(chan struct{})}
}

// Write implements io.Writer.
func (w *pveLogWatch) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	w.partial = append(w.partial, p...)
	for {
		i := bytes.IndexByte(w.partial, '\n')
		if i < 0 {
			break
		}
		var line map[string]any
		if json.Unmarshal(w.partial[:i], &line) == nil {
			w.lines = append(w.lines, line)
		}
		w.partial = w.partial[i+1:]
	}
	close(w.changed)
	w.changed = make(chan struct{})
	return len(p), nil
}

// text returns the log so far.
func (w *pveLogWatch) text() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// count returns the number of lines that match.
func (w *pveLogWatch) count(match func(map[string]any) bool) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, l := range w.lines {
		if match(l) {
			n++
		}
	}
	return n
}

// waitFor blocks until n lines match, woken by each write, or returns an
// error after pveE2EWait.
func (w *pveLogWatch) waitFor(n int, match func(map[string]any) bool) error {
	timeout := time.NewTimer(pveE2EWait)
	defer timeout.Stop()
	for {
		w.mu.Lock()
		got := 0
		for _, l := range w.lines {
			if match(l) {
				got++
			}
		}
		ch := w.changed
		w.mu.Unlock()
		if got >= n {
			return nil
		}
		select {
		case <-ch:
		case <-timeout.C:
			return fmt.Errorf("timed out (%d of %d lines)", got, n)
		}
	}
}

// logIs matches a line with message msg whose attributes include attrs.
func logIs(msg string, attrs map[string]string) func(map[string]any) bool {
	return func(l map[string]any) bool {
		if l["msg"] != msg {
			return false
		}
		for k, v := range attrs {
			if fmt.Sprint(l[k]) != v {
				return false
			}
		}
		return true
	}
}

// pveE2EServer is runServer on a free loopback port, with the session of
// the user who logged in with the enrolled key.
type pveE2EServer struct {
	*vrServer
	log  *pveLogWatch
	sess string
}

// seedPveInventory writes the lab remote and its node into dir's server.db
// before the server starts, as the PVE collector's import would: the
// wizard offers the nodes of the server's PVE inventory.
func seedPveInventory(t *testing.T, dir string, h *pveE2EHost) {
	t.Helper()
	db, err := serverdb.Open(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	store := pveinventory.New(db)
	if err := store.UpsertRemote(ctx, pvecontract.Remote{RemoteID: pveE2ERemote, Name: "lab", Kind: pvecontract.KindStandalone,
		Endpoints: []pvecontract.Endpoint{{Host: h.ep.GetHost(), Port: uint16(h.ep.GetPort())}}, TrustPin: h.pin, TrustGeneration: 1}); err != nil {
		t.Fatalf("seed remote: %v", err)
	}
	obs := pvecontract.Observation{RemoteID: pveE2ERemote, ObservedAt: time.Now(), Source: "test-collector", CollectionGeneration: 1, Complete: true,
		Nodes: pvecontract.AvailableDataset([]pvecontract.NodeObservation{{Node: pveE2ENode, Status: pvecontract.NodeOnline, CPUCount: 8,
			RAMTotalBytes: 32 << 30, Details: pvecontract.UnavailableDataset[pvecontract.NodeDetails]("not read")}}),
		Guests:   pvecontract.AvailableDataset([]pvecontract.GuestObservation{}),
		Storages: pvecontract.UnavailableDataset[[]pvecontract.StorageObservation]("not read"),
		Cluster:  pvecontract.UnavailableDataset[pvecontract.ClusterObservation]("not read"),
		Tasks:    pvecontract.UnavailableDataset[[]pvecontract.TaskObservation]("not read")}
	if _, err := store.IngestObservation(ctx, obs); err != nil {
		t.Fatalf("seed node: %v", err)
	}
}

// startPveE2EServer seeds server.db, starts runServer with e's socket as
// its executor, waits for its "started" line, logs the user in over /login
// with the enrolled key and opens the privileged session with it, as the
// browser does.
func startPveE2EServer(t *testing.T, e *pveE2EExecutor, h *pveE2EHost) *pveE2EServer {
	t.Helper()
	dir := t.TempDir()
	seedPveInventory(t, dir, h)
	cfg := vrConfig(t, dir, e.sock, nil)
	listen := freeListenAddr(t)
	cfg["listen"] = listen
	path := writeConfig(t, dir, cfg)
	buf := &bytes.Buffer{}
	watch := newPveLogWatch(buf)
	s := &pveE2EServer{vrServer: &vrServer{base: "http://" + listen, stderr: buf}, log: watch}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runServer(ctx, []string{"-config", path}, watch, vulnHooks{}) }()
	stopped := false
	s.stop = func() {
		t.Helper()
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("runServer: %v", err)
			}
		case <-time.After(15 * time.Second):
			t.Error("runServer did not return after cancel")
		}
	}
	t.Cleanup(s.stop)
	// The listener is bound before "started" is logged.
	started := logIs("started", nil)
	timeout := time.NewTimer(pveE2EWait)
	defer timeout.Stop()
	for {
		// Take the wake-up channel before the check, so a line written in
		// between still wakes the select.
		watch.mu.Lock()
		ch := watch.changed
		watch.mu.Unlock()
		if watch.count(started) > 0 {
			break
		}
		select {
		case <-ch:
		case err := <-done:
			t.Fatalf("runServer returned before it started: %v; log: %s", err, watch.text())
		case <-timeout.C:
			t.Fatalf("server did not start; log: %s", watch.text())
		}
	}
	s.sess = dexLogin(t, s.vrServer, e.key)
	code, body, _ := dexCall(t, s.base, http.MethodPost, "/privileged/begin", s.sess, map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("privileged begin = %d %s", code, body)
	}
	var b struct {
		Options json.RawMessage `json:"options"`
	}
	if err := json.Unmarshal(body, &b); err != nil {
		t.Fatalf("privileged begin body %s: %v", body, err)
	}
	code, body, _ = dexCall(t, s.base, http.MethodPost, "/privileged/finish", s.sess, map[string]any{"assertion": e.key.sign(t, b.Options)})
	if code != http.StatusOK {
		t.Fatalf("privileged finish = %d %s", code, body)
	}
	return s
}

// page returns GET path with the user's session; it must answer 200.
func (s *pveE2EServer) page(t *testing.T, path string) string {
	t.Helper()
	code, body, _ := dexCall(t, s.base, http.MethodGet, path, s.sess, nil)
	if code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, code, body)
	}
	return string(body)
}

// postForm posts form to path with the user's session as the page's form
// does (same origin, url-encoded). It returns the status, the body and the
// redirect target.
func (s *pveE2EServer) postForm(t *testing.T, path string, form url.Values) (int, string, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, s.base+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: s.sess})
	req.Header.Set("Origin", vrOrigin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{Timeout: dexCallTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, dexMaxBody))
	if err != nil {
		t.Fatalf("POST %s: read body: %v", path, err)
	}
	return resp.StatusCode, string(b), resp.Header.Get("Location")
}

// prepareForm is the Images page's preparation form for the Ubuntu image.
func prepareForm() url.Values {
	return url.Values{"remote": {pveE2ERemote}, "node": {pveE2ENode}, "storage": {"local-lvm"}, "import_storage": {"local"},
		"image": {pveE2EImage}, "vmid": {fmt.Sprint(pveE2ETpl)}}
}

var (
	// prepareCardRe finds an open preparation's approve button.
	prepareCardRe = regexp.MustCompile(`data-id="([^"]+)" data-options="([^"]*)" data-commit="/deploy/images/approve"`)
	// prepareDigestRe finds a preparation's execution digest on the page.
	prepareDigestRe = regexp.MustCompile(`execution digest <span class="mono">([^<]+)</span>`)
	// prepareArticleRe finds the start of a preparation's card and its ID.
	prepareArticleRe = regexp.MustCompile(`<article class="card" data-prepare="([^"]+)">`)
)

// openPrepare is one preparation card on the Images page that offers an
// approval: its ID, request options and execution digest, all read from
// the same card.
type openPrepare struct {
	id, digest string
	options    []byte
}

// openPrepares returns the Images page's preparation cards that offer an
// approval, in page order. Each card's approve button and digest are read
// from that card only, and the button must name the card's own ID, so a
// card is never paired with another preparation's digest.
func openPrepares(t *testing.T, pg string) []openPrepare {
	t.Helper()
	var out []openPrepare
	starts := prepareArticleRe.FindAllStringSubmatchIndex(pg, -1)
	for i, st := range starts {
		end := len(pg)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		card := pg[st[0]:end]
		if j := strings.Index(card, "</article>"); j >= 0 {
			card = card[:j]
		}
		btn := prepareCardRe.FindAllStringSubmatch(card, -1)
		if len(btn) == 0 {
			continue
		}
		dg := prepareDigestRe.FindAllStringSubmatch(card, -1)
		id := pg[st[2]:st[3]]
		if len(btn) != 1 || len(dg) != 1 || btn[0][1] != id {
			t.Fatalf("preparation card %q has %d approve buttons (first for %v) and %d digests, want one of each for the card:\n%s", id, len(btn), btn, len(dg), card)
		}
		out = append(out, openPrepare{id: id, digest: html.UnescapeString(dg[0][1]), options: []byte(html.UnescapeString(btn[0][2]))})
	}
	return out
}

// templateRowRe matches the Images page's template row of the Ubuntu
// image on the lab remote with the given VMID and generation.
func templateRowRe(vmid, generation int) *regexp.Regexp {
	return regexp.MustCompile(`<td>` + pveE2ERemote + `</td>\s*<td>` + pveE2ENode + `</td>\s*<td>local-lvm</td>\s*<td>` +
		regexp.QuoteMeta(pveE2EImage) + `</td>\s*<td>signed</td>\s*<td>` + fmt.Sprint(vmid) + `</td>\s*<td>` + fmt.Sprint(generation) + `</td>`)
}

// proposePrepare proposes the preparation on the Images page and returns
// the approval button's preparation ID, request options and the permit's
// execution digest. The server only proposes: the executor's permit is
// pending afterwards and PVE has seen no new write.
func (s *pveE2EServer) proposePrepare(t *testing.T, e *pveE2EExecutor, h *pveE2EHost) (id string, options []byte, digest string) {
	t.Helper()
	before := len(h.writesSeen())
	code, body, loc := s.postForm(t, "/deploy/images/prepare", prepareForm())
	if code != http.StatusSeeOther || loc != "/deploy/images" {
		t.Fatalf("propose preparation = %d to %q: %s; log: %s", code, loc, body, s.log.text())
	}
	pg := s.page(t, "/deploy/images")
	open := openPrepares(t, pg)
	if len(open) != 1 {
		t.Fatalf("the Images page offers %d approvals, want exactly the proposed preparation:\n%s", len(open), pg)
	}
	p := open[0]
	if st, ok := e.permitState(t, p.digest); !ok || st != permit.StatePending {
		t.Fatalf("executor permit of the proposal: %v %v, want registered and pending (the server never approves)", st, ok)
	}
	if got := h.writesSeen(); len(got) != before {
		t.Fatalf("the proposal reached PVE with writes %v", got[before:])
	}
	return p.id, p.options, p.digest
}

// approvePrepare approves the preparation id with the user's key over the
// page's approve endpoint and waits until the server has logged n
// completed preparations in total.
func (s *pveE2EServer) approvePrepare(t *testing.T, e *pveE2EExecutor, id string, options []byte, n int) {
	t.Helper()
	code, body, _ := dexCall(t, s.base, http.MethodPost, "/deploy/images/approve", s.sess,
		map[string]any{"id": id, "assertion": e.key.sign(t, options)})
	if code != http.StatusOK {
		t.Fatalf("approve preparation = %d %s; log: %s", code, body, s.log.text())
	}
	if err := s.log.waitFor(n, logIs("audit", map[string]string{"kind": "image_prepared"})); err != nil {
		// A refused commit is shown on the page only.
		t.Fatalf("waiting for the preparation to finish: %v; Images page:\n%s\nlog: %s", err, s.page(t, "/deploy/images"), s.log.text())
	}
}

// TestImagePrepareEndToEndFromImagesPageToWizard is the acceptance run of
// PV-03g ("started from the server side") and PV-03h ("wizard
// acceptance"): runServer, the real executor with the signed catalog and
// the lab remote with the image preparation extension, the PVE fake. Over
// HTTP: the Images page shows the signed entry; the preparation is
// proposed (pending, nothing sent), approved with the user's key, and
// committed with every write carrying the action token; the page then
// shows the record with generation 1. A replay of the committed
// preparation (page approve, page run, socket commit of the same digest)
// is refused and sends nothing. The wizard offers that template, and its
// provisioning proposal over HTTP (PV-03h) binds the record: a 303 to the
// run page, the provisioning permit registered and pending in the
// executor, a VMID other than the template's, and no PVE write.
func TestImagePrepareEndToEndFromImagesPageToWizard(t *testing.T) {
	e, h := pveE2ESetup(t, true, pveE2EExtensionPerms, pveE2EScope())
	s := startPveE2EServer(t, e, h)
	sha := strings.Repeat(pveE2ESHA, 32)

	pg := s.page(t, "/deploy/images")
	for _, want := range []string{"<td>" + pveE2EImage + "</td>", "<td>signed</td>", sha, `<option value="` + pveE2EImage + `">`, "No prepared templates yet."} {
		if !strings.Contains(pg, want) {
			t.Fatalf("the Images page lacks %q before the preparation:\n%s", want, pg)
		}
	}

	id, options, digest := s.proposePrepare(t, e, h)
	s.approvePrepare(t, e, id, options, 1)
	if got := h.writesSeen(); fmt.Sprint(got) != fmt.Sprint(pveE2EPrepareWrites) {
		t.Fatalf("PVE writes %v, want %v (unknown requests %v)", got, pveE2EPrepareWrites, h.unknownSeen())
	}
	h.checkWrites(t)
	// The user's assertion (not the server) approved the permit; it stays
	// approved in the authority until its request expires.
	if st, ok := e.permitState(t, digest); !ok || st != permit.StateApproved {
		t.Fatalf("the preparation's permit after the commit: %v %v, want registered and approved", st, ok)
	}
	pg = s.page(t, "/deploy/images")
	if !templateRowRe(pveE2ETpl, 1).MatchString(pg) {
		t.Fatalf("the Images page does not show the record with VMID %d and generation 1:\n%s", pveE2ETpl, pg)
	}
	if !strings.Contains(pg, fmt.Sprintf("Template record: VMID %d, generation 1", pveE2ETpl)) {
		t.Fatalf("the user's preparation does not show its record:\n%s", pg)
	}

	// Replay of the committed preparation: its permit is still approved,
	// but neither the page nor the executor's socket runs it a second time.
	if code, body, _ := dexCall(t, s.base, http.MethodPost, "/deploy/images/approve", s.sess,
		map[string]any{"id": id, "assertion": e.key.sign(t, options)}); code != http.StatusNotFound {
		t.Fatalf("second approval of the committed preparation = %d %s, want 404", code, body)
	}
	if code, body, _ := s.postForm(t, "/deploy/images/run", url.Values{"id": {id}}); code != http.StatusNotFound {
		t.Fatalf("run of the committed preparation = %d %s, want 404", code, body)
	}
	if _, err := e.commit(t, digest); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("second commit of the approved digest over the socket: %v, want PermissionDenied", err)
	}
	if got := h.writesSeen(); fmt.Sprint(got) != fmt.Sprint(pveE2EPrepareWrites) {
		t.Fatalf("PVE writes after the replays %v, want the one preparation's only", got)
	}
	if n := s.log.count(logIs("audit", map[string]string{"kind": "image_prepared"})); n != 1 {
		t.Fatalf("%d preparations logged as done after the replays, want 1", n)
	}
	if rec, ok := templateRecord(e.listImages(t)); !ok || rec.GetGeneration() != 1 {
		t.Fatalf("executor record after the replays %+v, want generation 1", rec)
	}

	// The wizard offers exactly the prepared record for the node.
	wz := s.page(t, "/deployments/new?remote="+pveE2ERemote+"&node="+pveE2ENode)
	for _, want := range []string{fmt.Sprintf(`<option value="%d"`, pveE2ETpl), `<option value="` + pveE2EImage + `"`, `<option value="` + sha + `"`} {
		if !strings.Contains(wz, want) {
			t.Fatalf("the wizard does not offer %q:\n%s", want, wz)
		}
	}
	h.checkWrites(t)

	// PV-03h "wizard acceptance" over HTTP: the wizard's proposal (with the
	// executor's automation credential ref nos-automation) binds the record
	// and succeeds, a 303 to its run page with a provisioning permit
	// registered and pending in the executor, a VMID reserved other than
	// the template's, and no PVE write.
	code, body, loc := s.postForm(t, "/deployments/propose", wizardForm(sha))
	if code != http.StatusSeeOther || !strings.HasPrefix(loc, "/deployments/") {
		t.Fatalf("wizard provisioning proposal = %d to %q: %s; log: %s", code, loc, body, s.log.text())
	}
	run := s.page(t, loc)
	m := regexp.MustCompile(`<dt>Digest</dt><dd class="mono">([0-9a-f]{64})</dd>`).FindStringSubmatch(run)
	if m == nil {
		t.Fatalf("the run page shows no execution digest:\n%s", run)
	}
	if st, ok := e.permitState(t, m[1]); !ok || st != permit.StatePending {
		t.Fatalf("provisioning permit %v %v, want registered and pending (the server never approves)", st, ok)
	}
	rec, ok := templateRecord(e.listImages(t))
	if !ok {
		t.Fatal("no template record")
	}
	if n := s.log.count(logIs("audit", map[string]string{"kind": "deployment_proposed"})); n != 1 {
		t.Fatalf("%d deployment proposals logged, want 1; log: %s", n, s.log.text())
	}
	if s.log.count(logIs("audit", map[string]string{"kind": "deployment_proposed", "vmid": fmt.Sprint(rec.GetVmid())})) != 0 {
		t.Fatal("the wizard reserved the template's VMID for the guest")
	}
	if got := h.writesSeen(); len(got) != len(pveE2EPrepareWrites) {
		t.Fatalf("PVE writes after the provisioning proposal %v", got)
	}
	h.checkWrites(t)
}

// wizardForm is the wizard's form for one guest from the prepared template.
func wizardForm(sha string) url.Values {
	return url.Values{"remote": {pveE2ERemote}, "node": {pveE2ENode}, "storage": {"local-lvm"}, "image": {pveE2EImage},
		"template_vmid": {fmt.Sprint(pveE2ETpl)}, "template_sha256": {sha}, "size": {"S"}, "name": {"web1"},
		"environment": {"DEV"}, "bridge": {"vmbr0"}, "ip_mode": {"dhcp"}}
}

// TestImagePrepareWithoutAssertionOverHTTPSendsNothing: over the server's
// pages a proposal that needs the security key cannot be run without its
// assertion: the run endpoint refuses it, an approval without an
// assertion is refused, and an assertion of a key the executor does not
// know is refused by the executor. The permit stays pending, PVE sees no
// write, and no record appears.
func TestImagePrepareWithoutAssertionOverHTTPSendsNothing(t *testing.T) {
	e, h := pveE2ESetup(t, true, pveE2EExtensionPerms, pveE2EScope())
	s := startPveE2EServer(t, e, h)
	id, options, digest := s.proposePrepare(t, e, h)

	if code, body, _ := s.postForm(t, "/deploy/images/run", url.Values{"id": {id}}); code != http.StatusNotFound {
		t.Fatalf("run of a key-approved preparation without approval = %d %s, want 404", code, body)
	}
	if code, body, _ := dexCall(t, s.base, http.MethodPost, "/deploy/images/approve", s.sess, map[string]any{"id": id, "assertion": nil}); code != http.StatusNotFound {
		t.Fatalf("approval without an assertion = %d %s, want 404", code, body)
	}
	stranger := newDexKey()
	if code, body, _ := dexCall(t, s.base, http.MethodPost, "/deploy/images/approve", s.sess,
		map[string]any{"id": id, "assertion": stranger.sign(t, options)}); code == http.StatusOK {
		t.Fatalf("approval with an unknown key = %d %s, want a refusal", code, body)
	}
	if st, ok := e.permitState(t, digest); !ok || st != permit.StatePending {
		t.Fatalf("permit %v %v after the refused attempts, want pending", st, ok)
	}
	if got := h.writesSeen(); len(got) != 0 {
		t.Fatalf("PVE received writes without an approval: %v", got)
	}
	if n := s.log.count(logIs("audit", map[string]string{"kind": "image_prepared"})); n != 0 {
		t.Fatalf("%d preparations logged as done without an approval", n)
	}
	if pg := s.page(t, "/deploy/images"); !strings.Contains(pg, "No prepared templates yet.") {
		t.Fatalf("the Images page shows a record without an approval:\n%s", pg)
	}
}

// TestImagePrepareAfterTemplateDeletedIsGeneration2: the template is
// deleted in PVE (the config read answers 404). The same Images page
// proposes the preparation again, the user approves it, and the record
// is generation 2.
func TestImagePrepareAfterTemplateDeletedIsGeneration2(t *testing.T) {
	e, h := pveE2ESetup(t, true, pveE2EExtensionPerms, pveE2EScope())
	s := startPveE2EServer(t, e, h)
	id, options, _ := s.proposePrepare(t, e, h)
	s.approvePrepare(t, e, id, options, 1)

	h.deleteTemplate()
	id, options, _ = s.proposePrepare(t, e, h)
	s.approvePrepare(t, e, id, options, 2)
	want := append(append([]string(nil), pveE2EPrepareWrites...), pveE2EPrepareWrites...)
	if got := h.writesSeen(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("PVE writes %v, want two preparations %v", got, want)
	}
	h.checkWrites(t)
	pg := s.page(t, "/deploy/images")
	if !templateRowRe(pveE2ETpl, 2).MatchString(pg) || templateRowRe(pveE2ETpl, 1).MatchString(pg) {
		t.Fatalf("the Images page does not show the record as generation 2 only:\n%s", pg)
	}
	if rec, ok := templateRecord(e.listImages(t)); !ok || rec.GetGeneration() != 2 {
		t.Fatalf("executor record %+v, want generation 2", rec)
	}
}

// TestImagePrepareConfigReadFailureRefusesProposal: after a preparation,
// PVE answers 500 on the template's config read. A new proposal on the
// Images page is refused with no permit and no PVE write, and the record
// stays generation 1.
func TestImagePrepareConfigReadFailureRefusesProposal(t *testing.T) {
	e, h := pveE2ESetup(t, true, pveE2EExtensionPerms, pveE2EScope())
	s := startPveE2EServer(t, e, h)
	id, options, _ := s.proposePrepare(t, e, h)
	s.approvePrepare(t, e, id, options, 1)
	before := e.listImages(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	// Control: while PVE answers the config read, the proposal is refused
	// because the record still binds. The server's forwarding maps it.
	if _, err := proposeImagePrepare(ctx, e.client, &pb.ProposePVEImagePrepareRequest{Spec: pveE2ESpec()}); !errors.Is(err, ErrImageAlreadyPrepared) {
		t.Fatalf("proposal with a readable, unchanged template: %v, want ErrImageAlreadyPrepared", err)
	}

	h.setConfig(pveConfigFail)
	// The executor cannot read the template and refuses; the server's
	// forwarding reports it as "try again", not as a missing template.
	if _, err := proposeImagePrepare(ctx, e.client, &pb.ProposePVEImagePrepareRequest{Spec: pveE2ESpec()}); !errors.Is(err, ErrImageTryAgain) {
		t.Fatalf("proposal while the config read fails: %v, want ErrImageTryAgain", err)
	}
	// The Images page refuses the same proposal. Today it answers every
	// executor Unavailable through guestPowerRefusal
	// (internal/web/ui/guestactions.go) as 502 "executor unavailable",
	// although the executor answered and "try again" would be right. That
	// is an open product defect outside this test's path (pi14f2 report);
	// its fix changes this exact status and adds the "try again" text.
	code, body, _ := s.postForm(t, "/deploy/images/prepare", prepareForm())
	if code != http.StatusBadGateway {
		t.Fatalf("proposal while the template could not be read = %d %s, want 502 (current behaviour, see pi14f2 report)", code, body)
	}
	if got := h.writesSeen(); fmt.Sprint(got) != fmt.Sprint(pveE2EPrepareWrites) {
		t.Fatalf("PVE writes %v, want the first preparation's only", got)
	}
	h.checkWrites(t)
	pg := s.page(t, "/deploy/images")
	if n := len(prepareCardRe.FindAllString(pg, -1)); n != 0 {
		t.Fatalf("the Images page offers %d approvals after the refused proposal", n)
	}
	if !templateRowRe(pveE2ETpl, 1).MatchString(pg) {
		t.Fatalf("the Images page does not show the unchanged record (generation 1):\n%s", pg)
	}
	after := e.listImages(t)
	if b, a := fmt.Sprint(before.GetTemplates()), fmt.Sprint(after.GetTemplates()); b != a {
		t.Fatalf("template records changed by the refused proposal:\nbefore %s\nafter  %s", b, a)
	}
}

// TestUnsignedCatalogImageIsNotPreparableOverHTTP: an executor whose
// catalog did not verify loads no signed catalog; the Images page shows no
// signed entry and offers no such image, and a preparation of it is
// refused by the server before anything is proposed or sent.
func TestUnsignedCatalogImageIsNotPreparableOverHTTP(t *testing.T) {
	e, h := pveE2ESetup(t, false, pveE2EExtensionPerms, pveE2EScope())
	s := startPveE2EServer(t, e, h)
	pg := s.page(t, "/deploy/images")
	if !strings.Contains(pg, "(no signed catalog is loaded)") || strings.Contains(pg, pveE2EImage) {
		t.Fatalf("the Images page shows a signed catalog or the image:\n%s", pg)
	}
	code, body, _ := s.postForm(t, "/deploy/images/prepare", prepareForm())
	if code != http.StatusBadRequest || !strings.Contains(body, "not in the executor's catalog") {
		t.Fatalf("preparation of an unsigned image = %d %s, want 400 not in the catalog", code, body)
	}
	if got := h.writesSeen(); len(got) != 0 {
		t.Fatalf("PVE writes %v", got)
	}
	if n := len(prepareCardRe.FindAllString(s.page(t, "/deploy/images"), -1)); n != 0 {
		t.Fatalf("%d approvals offered for an image that is not preparable", n)
	}
}
