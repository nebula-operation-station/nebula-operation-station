// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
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
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executor"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executorclient"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/keyring"
	"github.com/nebula-operation-station/nebula-operation-station/internal/peercred"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/pvetransport"
	"github.com/nebula-operation-station/nebula-operation-station/internal/release"
	"github.com/nebula-operation-station/nebula-operation-station/internal/riskpolicy"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnreg"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnverify"
)

// This file is the end-to-end test of image preparation (ADR 0008 PV-03;
// docs/implementation/pve-image-prepare-wiring.md sections 1 and 4): a
// signed catalog staged in a temporary release bundle, a real executor
// Service on a Unix socket with its vault, a PVE remote on a loopback TLS
// fake, and the server's own client, role and socket. Nothing leaves the
// loopback interface, and nothing reads /usr/share or a real PVE host.
//
// The release root is a software stand-in for the FIDO key (the same
// construction as cmd/nebula-executor's test root): it signs with the
// sk-ssh-ed25519 algorithm over release.Namespace, and VerifyCatalog
// accepts it because it is passed as the only root.

const (
	pveE2EImage  = "ubuntu-24.04-amd64"
	pveE2EOther  = "debian-12-amd64"
	pveE2ESHA    = "ab"
	pveE2EPass   = "pi14-vault-passphrase-0123456789"
	pveE2ERemote = "pve-lab"
	pveE2ERead   = "nosread@pve!read=R3ad-Secret-Value"
	pveE2EAction = "nosact@pve!action=Act-Secret-Value"
	pveE2ETpl    = 9000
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
// admin does (vault, remote registration, the user's security key).
type pveE2EExecutor struct {
	svc    *executor.Service
	client *executorclient.Client // the server's client, over the socket
	// key is the user's security key, registered with the executor.
	key    virtualwebauthn.Credential
	device virtualwebauthn.Authenticator // user-verifying device holding key
	rp     virtualwebauthn.RelyingParty
}

const pveE2ERPID = "image.test"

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
	origins := []string{"https://" + pveE2ERPID}
	// The user's security key: a virtual authenticator, registered with the
	// executor's verifier as its one credential.
	key := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	verifier, err := webauthnverify.New(webauthnverify.Config{RPID: pveE2ERPID, Origins: origins, Counters: db},
		[]webauthnverify.Credential{{ID: key.ID, PublicKey: key.Key.AttestationData()}})
	if err != nil {
		t.Fatal(err)
	}
	risk, err := riskpolicy.New(db)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := permit.New(permit.Options{Verifier: verifier, Store: db, RiskPolicy: risk})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := webauthnreg.New(webauthnreg.Config{RPID: pveE2ERPID, Origins: origins}, verifier, db)
	if err != nil {
		t.Fatal(err)
	}
	svc := executor.NewService(auth, keyring.New(keysDir), db, reg, log)
	svc.SetBackupDirs(dir, keysDir)
	svc.SetVaultParams(vault.MinParams)

	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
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
	device := virtualwebauthn.NewAuthenticator()
	device.AddCredential(key)
	return &pveE2EExecutor{svc: svc, client: client, key: key, device: device,
		rp: virtualwebauthn.RelyingParty{Name: "NOS", ID: pveE2ERPID, Origin: "https://" + pveE2ERPID}}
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
	return []byte(virtualwebauthn.CreateAssertionResponse(e.rp, e.device, e.key,
		virtualwebauthn.AssertionOptions{Challenge: challenge, RelyingPartyID: pveE2ERPID}))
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
	return &pb.PVEImagePrepareSpec{RemoteId: pveE2ERemote, Node: "pve1", Storage: "local-lvm",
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

// pveE2EHost is the PVE host of the lab remote: a TLS fake on loopback that
// answers the registration reads and the writes of an image preparation,
// and records every write. Its leaf is the remote's pinned identity.
type pveE2EHost struct {
	pin string // leaf fingerprint, the trust pin the admin confirms
	ep  *pb.PVEEndpoint

	mu     sync.Mutex
	writes []string // "METHOD /path" of every write, in order
}

// newPveE2EHost starts the PVE fake and returns it with its endpoint.
func newPveE2EHost(t *testing.T) *pveE2EHost {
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
	h := &pveE2EHost{}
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

func (h *pveE2EHost) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	auth := r.Header.Get("Authorization")
	if auth != "PVEAPIToken="+pveE2ERead && auth != "PVEAPIToken="+pveE2EAction {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	if r.Method != http.MethodGet {
		h.writes = append(h.writes, r.Method+" "+path)
	}
	code, body := h.route(r, path)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}

// route answers one request; h.mu is held.
func (h *pveE2EHost) route(r *http.Request, path string) (int, string) {
	const ok = http.StatusOK
	switch {
	case r.Method == http.MethodGet && path == "/version":
		return ok, `{"data":{"version":"8.2"}}`
	case r.Method == http.MethodGet && path == "/access/users":
		return ok, `{"data":[{"userid":"nosact@pve","tokens":[{"tokenid":"action","privsep":1,"expire":2000000000}]},{"userid":"nosread@pve","tokens":[{"tokenid":"read","privsep":1,"expire":2000000000}]}]}`
	case r.Method == http.MethodGet && path == "/access/permissions":
		if r.Header.Get("Authorization") == "PVEAPIToken="+pveE2EAction {
			// The action token's profile as the executor's profile check
			// accepts it: the power-management baseline on one VMID.
			return ok, fmt.Sprintf(`{"data":{"/vms/%d":{"VM.PowerMgmt":1}}}`, pveE2ETpl)
		}
		return ok, `{"data":{"/":{"Sys.Audit":1},"/vms":{"VM.Audit":1},"/storage":{"Datastore.Audit":1},"/pool":{"Pool.Audit":1}}}`
	case r.Method == http.MethodGet && path == "/nodes":
		return ok, `{"data":[{"node":"pve1","status":"online"}]}`
	case r.Method == http.MethodGet && path == "/nodes/pve1/tasks":
		return ok, `{"data":[]}`
	case r.Method != http.MethodGet:
		// Every write needs privileges beyond the baseline the action
		// profile carries (VM.Allocate, Datastore.AllocateTemplate and the
		// VM.Config.* set of a template); PVE refuses it, as its ACL check
		// does for the token.
		return http.StatusForbidden, `{"data":null}`
	}
	return http.StatusNotFound, `{"data":null}`
}

// addLabRemote starts the PVE fake, probes its pin and registers it as the
// lab remote with the read and action tokens, as the admin does.
func (e *pveE2EExecutor) addLabRemote(t *testing.T, h *pveE2EHost) {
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
	if _, err := e.svc.AddPVERemote(ctx, &pb.AddPVERemoteRequest{RemoteId: pveE2ERemote, Name: "lab", Kind: "standalone",
		Endpoints: []*pb.PVEEndpoint{h.ep}, ConfirmedPin: h.pin,
		ReadToken: []byte(pveE2ERead), ActionToken: []byte(pveE2EAction)}); err != nil {
		t.Fatalf("add remote: %v", err)
	}
}

// pveE2ESetup is the catalog staged and loaded and the lab remote added:
// the state the Images page shows before a preparation.
func pveE2ESetup(t *testing.T) (*pveE2EExecutor, *pveE2EHost) {
	t.Helper()
	k := newPveReleaseStandIn(t)
	bundle := t.TempDir()
	stagePveCatalog(t, k, bundle, 1)
	e := newPveE2EExecutor(t)
	if err := e.loadBundle(t, bundle, k.roots()); err != nil {
		t.Fatalf("load signed catalog: %v", err)
	}
	h := newPveE2EHost(t)
	e.addLabRemote(t, h)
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

// approve gives the user's verified assertion for the permit as the
// browser does: a privileged session first, then the assertion on the
// permit's challenge.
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
func (e *pveE2EExecutor) commit(t *testing.T, digest string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	_, err := e.client.CommitPVEImagePrepare(ctx, &pb.CommitPVEImagePrepareRequest{Spec: pveE2ESpec(), ExecutionDigest: digest})
	return err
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

// TestApprovedPrepareStopsAtThePVEPrivileges: the server proposes the
// preparation, the user's verified assertion approves it, and the commit
// reaches PVE with its first write (download-url) and is refused there, so
// no template is recorded. The action token the executor accepts carries
// only VM.PowerMgmt on one VMID (validatePvePermissions, spec 06 "Action
// baseline"); the download, the VM creation and the template conversion
// need more. This pins the blocker of the success path, see the report:
// the path cannot succeed until the action profile of a preparation is
// decided and the executor's profile check is changed to allow it.
func TestApprovedPrepareStopsAtThePVEPrivileges(t *testing.T) {
	e, h := pveE2ESetup(t)
	prop := e.propose(t)
	pm := prop.GetPermit()
	if pm.GetRiskClass() != pb.RiskClass_RISK_CLASS_HIGH || pm.GetState() != pb.PermitState_PERMIT_STATE_PENDING ||
		pm.GetApprovalRequirement() != pb.ApprovalRequirement_APPROVAL_REQUIREMENT_ASSERTION_VERIFIED {
		t.Fatalf("permit risk %v state %v requirement %v, want pending HIGH with user verification",
			pm.GetRiskClass(), pm.GetState(), pm.GetApprovalRequirement())
	}
	if got := h.writesSeen(); len(got) != 0 {
		t.Fatalf("the proposal reached PVE before any approval: %v", got)
	}
	e.approve(t, prop)
	if err := e.commit(t, pm.GetExecutionDigest()); err == nil {
		t.Fatal("the commit succeeded although the PVE action token lacks the preparation privileges")
	}
	if got := h.writesSeen(); fmt.Sprint(got) != fmt.Sprint([]string{"POST /nodes/pve1/storage/local/download-url"}) {
		t.Fatalf("PVE writes %v, want the refused download only", got)
	}
	if _, ok := templateRecord(e.listImages(t)); ok {
		t.Fatal("a template record exists although PVE refused the preparation")
	}
}

// TestCommitWithoutAssertionIsRefusedAndSendsNothing: a commit of a
// proposal the user has not approved is refused, and the PVE fake sees no
// write at all.
func TestCommitWithoutAssertionIsRefusedAndSendsNothing(t *testing.T) {
	e, h := pveE2ESetup(t)
	prop := e.propose(t)
	if err := e.commit(t, prop.GetPermit().GetExecutionDigest()); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("commit without approval: %v, want PermissionDenied", err)
	}
	if got := h.writesSeen(); len(got) != 0 {
		t.Fatalf("PVE received writes without an approval: %v", got)
	}
	if _, ok := templateRecord(e.listImages(t)); ok {
		t.Fatal("a template record exists without an approved preparation")
	}
}
