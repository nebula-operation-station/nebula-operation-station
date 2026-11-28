// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executor"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executorclient"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/keyring"
	"github.com/nebula-operation-station/nebula-operation-station/internal/peercred"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/release"
	"github.com/nebula-operation-station/nebula-operation-station/internal/riskpolicy"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnreg"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnverify"
)

// This file is the end-to-end test of image preparation (ADR 0008 PV-03;
// docs/implementation/pve-image-prepare-wiring.md sections 1 and 4): a
// signed catalog staged in a temporary release bundle, loaded by a real
// executor Service on a Unix socket, and read and proposed through the
// server's own client, role and socket. Nothing here touches the network
// beyond loopback, and nothing reads /usr/share or a real PVE host.
//
// The release root is a software stand-in for the FIDO key (the same
// construction as cmd/nebula-executor's test root): it signs with the
// sk-ssh-ed25519 algorithm over release.Namespace, and VerifyCatalog
// accepts it because it is passed as the only root.

const (
	pveE2EImage = "ubuntu-24.04-amd64"
	pveE2EOther = "debian-12-amd64"
	pveE2ELocal = "local-alpine-3.20-amd64"
	pveE2ESHA   = "ab"
)

// pveReleaseStandIn signs release documents as the release root would.
type pveReleaseStandIn struct {
	priv ed25519.PrivateKey
	pub  ssh.PublicKey
}

func newReleaseStandIn(t *testing.T) *pveReleaseStandIn {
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
// writes anything. Returns nothing; a failure stops the test.
func stagePveCatalog(t *testing.T, k *pveReleaseStandIn, bundle string, seq int64) {
	t.Helper()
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

// pveE2EExecutor is the real executor Service the server talks to: the
// same construction as newProviderRig (a Service on a peercred Unix
// socket, guarded by executor.MethodRoles), with the state directories
// set so that the image catalog has its store.
type pveE2EExecutor struct {
	svc    *executor.Service // in-process, for what the local admin does
	db     *executordb.DB
	client *executorclient.Client // the server's client, over the socket
	dir    string
}

func newImageE2EExecutor(t *testing.T) *pveE2EExecutor {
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
	const rpID = "image.test"
	origins := []string{"https://image.test"}
	verifier, err := webauthnverify.New(webauthnverify.Config{RPID: rpID, Origins: origins, Counters: db}, nil)
	if err != nil {
		t.Fatal(err)
	}
	risk, err := riskpolicy.New(db)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := permit.New(permit.Options{Mode: permit.ModeHardened, Verifier: verifier, Store: db, RiskPolicy: risk, Schedules: db})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := webauthnreg.New(webauthnreg.Config{RPID: rpID, Origins: origins}, verifier, db)
	if err != nil {
		t.Fatal(err)
	}
	svc := executor.NewService(auth, keyring.New(keysDir), db, reg, log)
	svc.SetBackupDirs(dir, keysDir)

	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	// The server's role only: the socket peer may call the server RPCs and
	// nothing the admin role alone grants.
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
	return &pveE2EExecutor{svc: svc, db: db, client: client, dir: dir}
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

// signedImage returns the catalog entry with ID id, if the listing has it.
func pveSignedImage(list *pb.ListPVEImagesResponse, id string) (*pb.PVEImage, bool) {
	for _, img := range list.GetImages() {
		if img.GetImage().GetId() == id {
			return img, true
		}
	}
	return nil, false
}

// TestSignedCatalogFromBundleReachesTheServer: a catalog staged and signed
// in a temporary bundle loads into the real executor, and the server's
// socket client lists its entries as signed, with the catalog sequence and
// digest the executor verified.
func TestSignedCatalogFromBundleReachesTheServer(t *testing.T) {
	k := newReleaseStandIn(t)
	bundle := t.TempDir()
	stagePveCatalog(t, k, bundle, 1)
	e := newImageE2EExecutor(t)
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
// catalog ID is refused, so the image cannot be prepared from it.
func TestUnsignedExecutorShowsNoPreparableImage(t *testing.T) {
	k := newReleaseStandIn(t)
	bundle := t.TempDir()
	stagePveCatalog(t, k, bundle, 1)
	// A wrong root: the staged catalog does not verify against it.
	other := newReleaseStandIn(t)
	e := newImageE2EExecutor(t)
	if err := e.loadBundle(t, bundle, other.roots()); err == nil {
		t.Fatal("a catalog signed by another root loaded")
	}
	list := e.listImages(t)
	if _, ok := pveSignedImage(list, pveE2EImage); ok || list.GetCatalogSequence() != 0 {
		t.Fatalf("listing %v shows a signed catalog although none loaded", list)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	spec := &pb.PVEImagePrepareSpec{RemoteId: "pve-lab", Node: "pve1", Storage: "local-lvm",
		ImageId: pveE2EImage, ImportStorage: "local", Vmid: 9000}
	_, err := e.client.ProposePVEImagePrepare(ctx, &pb.ProposePVEImagePrepareRequest{Spec: spec})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("proposal for an image of no loaded catalog: %v, want NotFound (image unknown)", err)
	}
}
