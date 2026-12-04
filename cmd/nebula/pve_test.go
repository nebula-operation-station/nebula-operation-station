// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executor"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/keyring"
	"github.com/nebula-operation-station/nebula-operation-station/internal/peercred"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/pvecontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/pvetransport"
	"github.com/nebula-operation-station/nebula-operation-station/internal/riskpolicy"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnreg"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnverify"
)

const pveTestToken = "pveadmin@pve!custody=S3cr3t-Token-Value"

const pveTestPassphrase = "test-vault-passphrase-0123456789-abcdef"

// pveSelfSignedCert builds a self-signed ECDSA certificate for 127.0.0.1.
func pveSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pve-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// pvePinningServer starts a TLS server that presents the given
// certificate and answers GET /version with 200 only for the pinned
// test token. It returns the endpoint host:port and the leaf
// fingerprint.
func pvePinningServer(t *testing.T, cert tls.Certificate) (string, string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "PVEAPIToken="+pveTestToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api2/json/version":
			io.WriteString(w, `{"data":{"version":"8.2"}}`)
		case "/api2/json/access/users":
			if r.URL.Query().Get("full") != "1" {
				w.WriteHeader(400)
				return
			}
			io.WriteString(w, `{"data":[{"userid":"pveadmin@pve","tokens":[{"tokenid":"custody","privsep":1,"expire":2000000000}]}]}`)
		case "/api2/json/access/permissions":
			io.WriteString(w, `{"data":{"/":{"Sys.Audit":1},"/vms":{"VM.Audit":1},"/storage":{"Datastore.Audit":1},"/pool":{"Pool.Audit":1}}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split host:port: %v", err)
	}
	fp := pvetransport.Fingerprint(mustParseCert(t, cert.Certificate[0]))
	return net.JoinHostPort(host, port), hex.EncodeToString(fp[:])
}

// mustParseCert parses a DER certificate; test-only.
func mustParseCert(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return c
}

// The CLI tests retain a live executor and its exclusive database lock.
var pveTestExecutors sync.Map

func pveTestDataDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := executordb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(); pveTestExecutors.Delete(dir) })
	pveTestExecutors.Store(dir, db)
	keysDir := filepath.Join(dir, "keys")
	if err := os.Mkdir(keysDir, 0700); err != nil {
		t.Fatal(err)
	}
	verifier, err := webauthnverify.New(webauthnverify.Config{RPID: "pve.test", Origins: []string{"https://pve.test"}, Counters: db}, nil)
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
	reg, err := webauthnreg.New(webauthnreg.Config{RPID: "pve.test", Origins: []string{"https://pve.test"}}, verifier, db)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := executor.NewService(auth, keyring.New(keysDir), db, reg, log)
	svc.SetVaultParams(vault.MinParams)
	policy := peercred.NewPolicy(map[uint32][]peercred.Role{uint32(os.Getuid()): {peercred.RoleAdmin}}, executor.MethodRoles())
	server := executor.NewGRPCServer(svc, policy, log)
	socketDir := t.TempDir()
	socket := filepath.Join(socketDir, "executor.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); _ = listener.Close() })
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEBULA_EXECUTOR_USER", u.Username)
	t.Setenv("NEBULA_EXECUTOR_SOCKET", socket)
	// A nonexistent client-side data directory demonstrates RPC custody.
	t.Setenv("NEBULA_EXECUTOR_DATA_DIR", filepath.Join(dir, "not-client-accessible"))
	conn, err := dialExecutor()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := pb.NewExecutorServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.InitVault(ctx, &pb.InitVaultRequest{Passphrase: []byte(pveTestPassphrase)}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Unlock(ctx, &pb.UnlockRequest{Passphrase: []byte(pveTestPassphrase), Scope: pb.UnlockScope_UNLOCK_SCOPE_VAULT}); err != nil {
		t.Fatal(err)
	}
	return dir
}

func pveTestDB(t *testing.T, dir string) *executordb.DB {
	t.Helper()
	db, ok := pveTestExecutors.Load(dir)
	if !ok {
		t.Fatal("test executor unavailable")
	}
	return db.(*executordb.DB)
}

// pveTestAsk answers the CLI prompts: the vault passphrase and the
// token prompt. Anything else is a bug in the test.
func pveTestAsk(t *testing.T) prompter {
	t.Helper()
	return func(prompt string) ([]byte, error) {
		switch {
		case strings.Contains(prompt, "passphrase"):
			return []byte(pveTestPassphrase), nil
		case strings.Contains(prompt, "token"):
			return []byte(pveTestToken), nil
		}
		return nil, fmt.Errorf("unexpected prompt %q", prompt)
	}
}

func TestPveCmdUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"bogus"},
		{"remote"},
		{"remote", "bogus"},
		{"remote", "add"},
		{"remote", "add", "id1", "--kind", "wrong", "--endpoint", "h:8006"},
	} {
		var out bytes.Buffer
		err := pveCmd(args, strings.NewReader(""), func(string) ([]byte, error) {
			return nil, errors.New("no prompts in usage test")
		}, &out)
		if err == nil {
			t.Fatalf("args %v: expected an error", args)
		}
	}
}

func TestPveRemoteListEmpty(t *testing.T) {
	pveTestDataDir(t)
	var out bytes.Buffer
	if err := pveCmd([]string{"remote", "list"}, strings.NewReader(""), pveTestAsk(t), &out); err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(out.String(), "no pve remotes") {
		t.Fatalf("list output %q", out.String())
	}
}

func TestPveRemoteAddWrongConfirmationAborts(t *testing.T) {
	dir := pveTestDataDir(t)
	endpoint, _ := pvePinningServer(t, pveSelfSignedCert(t))
	stdin := "deadbeef\n"
	var out bytes.Buffer
	err := pveCmd([]string{"remote", "add", "testlab", "--kind", "standalone", "--endpoint", endpoint},
		strings.NewReader(stdin), pveTestAsk(t), &out)
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("want confirmation mismatch, got %v", err)
	}
	db := pveTestDB(t, dir)
	if _, ok, _ := db.GetRemote("testlab"); ok {
		t.Fatal("remote stored although the fingerprint confirmation was wrong")
	}
}

func TestPveRemoteAddStoresMetadataOnly(t *testing.T) {
	dir := pveTestDataDir(t)
	endpoint, pin := pvePinningServer(t, pveSelfSignedCert(t))
	stdin := pin + "\n"
	var out bytes.Buffer
	err := pveCmd([]string{"remote", "add", "testlab", "--kind", "standalone", "--endpoint", endpoint, "--name", "Test Lab"},
		strings.NewReader(stdin), pveTestAsk(t), &out)
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	got := out.String()
	if strings.Contains(got, "S3cr3t-Token-Value") {
		t.Fatalf("token secret in CLI output: %s", got)
	}
	db := pveTestDB(t, dir)
	rm, ok, err := db.GetRemote("testlab")
	if err != nil || !ok {
		t.Fatalf("remote not stored: ok=%v err=%v", ok, err)
	}
	if rm.Credentials.ReadRef == "" || rm.Credentials.ReadVersion == 0 {
		t.Fatalf("read credential ref missing: %+v", rm.Credentials)
	}
	if rm.TrustPin != pin {
		t.Fatalf("stored pin %s != presented %s", rm.TrustPin, pin)
	}
	// The secret must not appear in any file of the data directory.
	err = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte("S3cr3t-Token-Value")) {
			t.Fatalf("token secret found in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk data dir: %v", err)
	}
}

func TestPveRemoteRemoveRequiresYes(t *testing.T) {
	dir := pveTestDataDir(t)
	endpoint, pin := pvePinningServer(t, pveSelfSignedCert(t))
	var out bytes.Buffer
	err := pveCmd([]string{"remote", "add", "testlab", "--kind", "standalone", "--endpoint", endpoint},
		strings.NewReader(pin+"\n"), pveTestAsk(t), &out)
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	// Refused without the typed yes.
	if err := pveCmd([]string{"remote", "remove", "testlab"}, strings.NewReader("no\n"), pveTestAsk(t), &out); err == nil {
		t.Fatal("remove accepted a 'no' confirmation")
	}
	if rm, ok := pvePeekRemote(t, dir); !ok || rm.State != executordb.StateActive {
		t.Fatalf("remote removed although not confirmed: %+v", rm)
	}
	// Confirmed.
	if err := pveCmd([]string{"remote", "remove", "testlab"}, strings.NewReader("yes\n"), pveTestAsk(t), &out); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if rm, ok := pvePeekRemote(t, dir); !ok || rm.State != executordb.StateRemoved {
		t.Fatalf("remote not tombstoned: %+v", rm)
	}
	// The list must not show secrets.
	var listOut bytes.Buffer
	if err := pveCmd([]string{"remote", "list"}, strings.NewReader(""), pveTestAsk(t), &listOut); err != nil {
		t.Fatalf("list: %v", err)
	}
	if strings.Contains(listOut.String(), "S3cr3t-Token-Value") {
		t.Fatalf("secret in list output: %s", listOut.String())
	}
}

// pvePeekRemote reads from the executor's live database for assertions.
func pvePeekRemote(t *testing.T, dir string) (executordb.PveRemote, bool) {
	t.Helper()
	rm, ok, err := pveTestDB(t, dir).GetRemote("testlab")
	if err != nil {
		t.Fatal(err)
	}
	return rm, ok
}

func TestPveRepinReadsPipedConfirmations(t *testing.T) {
	dir := pveTestDataDir(t)
	endpoint, newPin := pvePinningServer(t, pveSelfSignedCert(t))
	oldCert := pveSelfSignedCert(t)
	oldFP := pvetransport.Fingerprint(mustParseCert(t, oldCert.Certificate[0]))
	oldPin := hex.EncodeToString(oldFP[:])
	ep, err := parsePveEndpoint(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	// Seed the old identity while the endpoint now presents the replacement.
	db := pveTestDB(t, dir)
	remote, err := pvecontract.ValidateRemote(pvecontract.Remote{RemoteID: "testlab", Kind: pvecontract.KindStandalone, Endpoints: []pvecontract.Endpoint{ep}, TrustPin: oldPin, TrustGeneration: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddRemote(remote, executordb.PveRemoteCredentials{ReadRef: executor.PveVaultID("testlab", executor.PvePurposeRead), ReadVersion: 1}, "test"); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	// Both fingerprints and approval arrive in one write to the pipe.
	err = pveCmd([]string{"remote", "repin", "testlab"}, strings.NewReader(oldPin+"\n"+newPin+"\nyes\n"), pveTestAsk(t), &out)
	if err != nil {
		t.Fatalf("piped re-pin: %v", err)
	}
	rm, ok := pvePeekRemote(t, dir)
	if !ok || rm.TrustPin != newPin || rm.TrustGeneration != 2 {
		t.Fatalf("re-pin did not commit: %+v", rm)
	}
}

func TestPveConfirmationInputIsBounded(t *testing.T) {
	for _, input := range []string{strings.Repeat("x", maxPveConfirmationBytes+2) + "\n", strings.Repeat("x", maxPveConfirmationBytes+2)} {
		if _, err := pveAskLine(strings.NewReader(input), "", "fingerprint"); err == nil {
			t.Fatal("oversized confirmation accepted")
		}
	}
}

func TestPveRemoteSetSite(t *testing.T) {
	dir := pveTestDataDir(t)
	endpoint, pin := pvePinningServer(t, pveSelfSignedCert(t))
	var out bytes.Buffer
	if err := pveCmd([]string{"remote", "add", "testlab", "--kind", "standalone", "--endpoint", endpoint},
		strings.NewReader(pin+"\n"), pveTestAsk(t), &out); err != nil {
		t.Fatalf("add: %v", err)
	}
	for _, args := range [][]string{{"remote", "set-site", "testlab"}, {"remote", "set-site", "testlab", "elsewhere"}, {"remote", "set-site", "--x", "onsite"}} {
		if err := pveCmd(args, strings.NewReader("yes\n"), pveTestAsk(t), &out); err == nil {
			t.Fatalf("%v accepted", args)
		}
	}
	if err := pveCmd([]string{"remote", "set-site", "testlab", "offsite"}, strings.NewReader("no\n"), pveTestAsk(t), &out); err == nil {
		t.Fatal("set-site accepted a 'no' confirmation")
	}
	if rm, ok := pvePeekRemote(t, dir); !ok || rm.Site != executordb.SiteUnset {
		t.Fatalf("site changed although not confirmed: %+v", rm)
	}
	if err := pveCmd([]string{"remote", "set-site", "testlab", "offsite"}, strings.NewReader("yes\n"), pveTestAsk(t), &out); err != nil {
		t.Fatalf("set-site: %v", err)
	}
	if rm, ok := pvePeekRemote(t, dir); !ok || rm.Site != executordb.SiteOffsite {
		t.Fatalf("site not recorded: %+v", rm)
	}
	var listOut bytes.Buffer
	if err := pveCmd([]string{"remote", "list"}, strings.NewReader(""), pveTestAsk(t), &listOut); err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(listOut.String(), "SITE") || !strings.Contains(listOut.String(), "offsite") {
		t.Fatalf("list output: %s", listOut.String())
	}
}

// TestPveImageScopeFlags checks the CLI's early scope check: no flags is
// off, a VMID range must be MIN-MAX within the 32-bit range, and every
// malformed scope is the executor's ErrPveImageScopeInvalid.
func TestPveImageScopeFlags(t *testing.T) {
	if s, err := parsePveImageScope(nil, "", ""); s != nil || err != nil {
		t.Fatalf("no flags: %v %v", s, err)
	}
	s, err := parsePveImageScope([]string{"local-lvm", "import1"}, "tpl", "9000-9099")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(s.GetStorages(), ",") != "import1,local-lvm" || s.GetPool() != "tpl" || s.GetMinVmid() != 9000 || s.GetMaxVmid() != 9099 {
		t.Fatalf("scope = %v", s)
	}
	if got := pveImageScopeText(s); got != "storages=import1,local-lvm pool=tpl vmids=9000-9099" {
		t.Fatalf("text = %q", got)
	}
	if s, err := parsePveImageScope([]string{"local-lvm"}, "", "100-4294967295"); err != nil || s.GetMaxVmid() != 4294967295 {
		t.Fatalf("top of the 32-bit range: %v %v", s, err)
	}
	for name, tc := range map[string]struct {
		storages    []string
		pool, vmids string
		scopeErr    bool
	}{
		"single vmid":        {[]string{"s"}, "", "9000", false},
		"open range":         {[]string{"s"}, "", "9000-", false},
		"letters":            {[]string{"s"}, "", "a-b", false},
		"negative":           {[]string{"s"}, "", "-1-5", false},
		"above 32 bit":       {[]string{"s"}, "", "100-4294967296", true},
		"inverted":           {[]string{"s"}, "", "9100-9000", true},
		"below 100":          {[]string{"s"}, "", "1-200", true},
		"storage only":       {[]string{"s"}, "", "", true},
		"pool only":          {nil, "tpl", "", true},
		"repeated storage":   {[]string{"s", "s"}, "tpl", "", true},
		"storage with slash": {[]string{"a/b"}, "tpl", "", true},
	} {
		_, err := parsePveImageScope(tc.storages, tc.pool, tc.vmids)
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if errors.Is(err, executor.ErrPveImageScopeInvalid) != tc.scopeErr {
			t.Fatalf("%s: err = %v, scope error %v", name, err, tc.scopeErr)
		}
	}
	var f pveStorageFlag
	for i := range executor.MaxPveImageScopeStorages {
		if err := f.Set(fmt.Sprintf("s%02d", i)); err != nil {
			t.Fatalf("storage %d refused: %v", i, err)
		}
	}
	if err := f.Set("one-more"); err == nil {
		t.Fatal("storage flag accepted more than the limit")
	}
}

// TestPveRemoteAddWithImagePrepare: add stores the given scope; an
// invalid scope is refused before anything is probed, asked or stored.
func TestPveRemoteAddWithImagePrepare(t *testing.T) {
	dir := pveTestDataDir(t)
	endpoint, pin := pvePinningServer(t, pveSelfSignedCert(t))
	var out bytes.Buffer
	err := pveCmd([]string{"remote", "add", "badlab", "--kind", "standalone", "--endpoint", endpoint, "--image-storage", "local-lvm", "--image-vmids", "9000-4294967296"},
		strings.NewReader(""), func(string) ([]byte, error) { t.Fatal("asked although the scope is invalid"); return nil, nil }, &out)
	if !errors.Is(err, executor.ErrPveImageScopeInvalid) {
		t.Fatalf("invalid scope: %v", err)
	}
	if _, ok, _ := pveTestDB(t, dir).GetRemote("badlab"); ok {
		t.Fatal("remote stored with an invalid scope")
	}
	err = pveCmd([]string{"remote", "add", "testlab", "--kind", "standalone", "--endpoint", endpoint, "--image-storage", "local-lvm", "--image-storage", "local", "--image-vmids", "9000-9099"},
		strings.NewReader(pin+"\n"), pveTestAsk(t), &out)
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	rm, ok := pvePeekRemote(t, dir)
	if !ok || rm.ImagePrepare.String() != "storages=local,local-lvm vmids=9000-9099" {
		t.Fatalf("stored scope: %+v", rm.ImagePrepare)
	}
	if !strings.Contains(out.String(), "image preparation storages=local,local-lvm vmids=9000-9099") {
		t.Fatalf("add output: %s", out.String())
	}
}

// TestPveRemoteImagePrepareCommand enables, narrows and turns off the
// scope of an existing remote; it needs a typed 'yes', refuses mixed or
// missing arguments, and list shows the scope.
func TestPveRemoteImagePrepareCommand(t *testing.T) {
	dir := pveTestDataDir(t)
	endpoint, pin := pvePinningServer(t, pveSelfSignedCert(t))
	var out bytes.Buffer
	if err := pveCmd([]string{"remote", "add", "testlab", "--kind", "standalone", "--endpoint", endpoint},
		strings.NewReader(pin+"\n"), pveTestAsk(t), &out); err != nil {
		t.Fatalf("add: %v", err)
	}
	if rm, ok := pvePeekRemote(t, dir); !ok || rm.ImagePrepare.Enabled() {
		t.Fatalf("new remote not off: %+v", rm.ImagePrepare)
	}
	for _, args := range [][]string{
		{"remote", "image-prepare", "testlab"},
		{"remote", "image-prepare", "testlab", "--off", "--storage", "local-lvm", "--vmids", "9000-9099"},
		{"remote", "image-prepare", "testlab", "--storage", "local-lvm"},
		{"remote", "image-prepare", "--off"},
		{"remote", "image-prepare", "testlab", "--storage", "local-lvm", "--vmids", "1-4294967296"},
	} {
		if err := pveCmd(args, strings.NewReader("yes\n"), pveTestAsk(t), &out); err == nil {
			t.Fatalf("%v accepted", args)
		}
	}
	enable := []string{"remote", "image-prepare", "testlab", "--storage", "local-lvm", "--vmids", "9000-9099"}
	if err := pveCmd(enable, strings.NewReader("no\n"), pveTestAsk(t), &out); err == nil {
		t.Fatal("accepted a 'no' confirmation")
	}
	if rm, _ := pvePeekRemote(t, dir); rm.ImagePrepare.Enabled() {
		t.Fatalf("scope changed although not confirmed: %+v", rm.ImagePrepare)
	}
	if err := pveCmd(enable, strings.NewReader("yes\n"), pveTestAsk(t), &out); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if rm, _ := pvePeekRemote(t, dir); rm.ImagePrepare.String() != "storages=local-lvm vmids=9000-9099" {
		t.Fatalf("enabled scope: %+v", rm.ImagePrepare)
	}
	var listOut bytes.Buffer
	if err := pveCmd([]string{"remote", "list"}, strings.NewReader(""), pveTestAsk(t), &listOut); err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(listOut.String(), "IMAGE PREPARATION") || !strings.Contains(listOut.String(), "storages=local-lvm vmids=9000-9099") {
		t.Fatalf("list output: %s", listOut.String())
	}
	// No action token: turning it off needs no check.
	if err := pveCmd([]string{"remote", "image-prepare", "testlab", "--off"}, strings.NewReader("yes\n"), pveTestAsk(t), &out); err != nil {
		t.Fatalf("off: %v", err)
	}
	if rm, _ := pvePeekRemote(t, dir); rm.ImagePrepare.Enabled() {
		t.Fatalf("scope still on: %+v", rm.ImagePrepare)
	}
	changes, err := pveTestDB(t, dir).RemoteChanges("testlab")
	if err != nil {
		t.Fatal(err)
	}
	var trail []string
	for _, c := range changes {
		if c.ChangeType == executordb.ChangeImagePrepare {
			trail = append(trail, c.Detail)
			if !strings.Contains(c.Actor, "uid") {
				t.Fatalf("actor %q is not the admin UID", c.Actor)
			}
		}
	}
	if strings.Join(trail, "|") != "image_prepare=storages=local-lvm vmids=9000-9099 (was off)|image_prepare=off (was storages=local-lvm vmids=9000-9099)" {
		t.Fatalf("trail: %q", trail)
	}
}

// TestPveRemoteGuestProvisionCommand: guest provisioning is off for a new
// remote; guest-provision enables and turns it off with a typed 'yes',
// refuses mixed, incomplete or malformed arguments before asking, list
// shows it, and the trail names the admin UID.
func TestPveRemoteGuestProvisionCommand(t *testing.T) {
	dir := pveTestDataDir(t)
	endpoint, pin := pvePinningServer(t, pveSelfSignedCert(t))
	var out bytes.Buffer
	if err := pveCmd([]string{"remote", "add", "testlab", "--kind", "standalone", "--endpoint", endpoint},
		strings.NewReader(pin+"\n"), pveTestAsk(t), &out); err != nil {
		t.Fatalf("add: %v", err)
	}
	if rm, ok := pvePeekRemote(t, dir); !ok || rm.GuestProvision.Enabled() {
		t.Fatalf("new remote not off: %+v", rm.GuestProvision)
	}
	full := []string{"remote", "guest-provision", "testlab", "--template-pool", "nos-templates", "--vmids", "9100-9199",
		"--storage", "local-lvm", "--bridge", "vmbr0", "--bridge", "zone1/vnet1"}
	for _, args := range [][]string{
		{"remote", "guest-provision", "testlab"},
		{"remote", "guest-provision", "--off"},
		append(slices.Clone(full), "--off"),
		{"remote", "guest-provision", "testlab", "--template-pool", "nos-templates", "--vmids", "9100-9199", "--storage", "local-lvm"},
		{"remote", "guest-provision", "testlab", "--template-pool", "nos-templates", "--vmids", "9100-4294967296", "--storage", "local-lvm", "--bridge", "vmbr0"},
		{"remote", "guest-provision", "testlab", "--template-pool", "nos-templates", "--vmids", "9100", "--storage", "local-lvm", "--bridge", "vmbr0"},
		{"remote", "guest-provision", "testlab", "--template-pool", "nos-templates", "--vmids", "9100-9199", "--storage", "local-lvm", "--bridge", "a/b/c"},
	} {
		// An empty stdin: a refused argument list must fail before asking.
		if err := pveCmd(args, strings.NewReader(""), pveTestAsk(t), &out); err == nil {
			t.Fatalf("%v accepted", args)
		}
	}
	if err := pveCmd(full, strings.NewReader("no\n"), pveTestAsk(t), &out); err == nil {
		t.Fatal("accepted a 'no' confirmation")
	}
	if rm, _ := pvePeekRemote(t, dir); rm.GuestProvision.Enabled() {
		t.Fatalf("scope changed although not confirmed: %+v", rm.GuestProvision)
	}
	out.Reset()
	if err := pveCmd(full, strings.NewReader("yes\n"), pveTestAsk(t), &out); err != nil {
		t.Fatalf("enable: %v", err)
	}
	const want = "pool=nos-templates vmids=9100-9199 storages=local-lvm bridges=vmbr0,zone1/vnet1"
	if rm, _ := pvePeekRemote(t, dir); rm.GuestProvision.String() != want {
		t.Fatalf("enabled scope: %+v", rm.GuestProvision)
	}
	if !strings.Contains(out.String(), "guest provisioning: "+want) {
		t.Fatalf("output: %s", out.String())
	}
	var listOut bytes.Buffer
	if err := pveCmd([]string{"remote", "list"}, strings.NewReader(""), pveTestAsk(t), &listOut); err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(listOut.String(), "GUEST PROVISIONING") || !strings.Contains(listOut.String(), want) {
		t.Fatalf("list output: %s", listOut.String())
	}
	if err := pveCmd([]string{"remote", "guest-provision", "testlab", "--off"}, strings.NewReader("yes\n"), pveTestAsk(t), &out); err != nil {
		t.Fatalf("off: %v", err)
	}
	if rm, _ := pvePeekRemote(t, dir); rm.GuestProvision.Enabled() {
		t.Fatalf("scope still on: %+v", rm.GuestProvision)
	}
	changes, err := pveTestDB(t, dir).RemoteChanges("testlab")
	if err != nil {
		t.Fatal(err)
	}
	var trail []string
	for _, c := range changes {
		if c.ChangeType == executordb.ChangeGuestProvision {
			trail = append(trail, c.Detail)
			if !strings.Contains(c.Actor, "uid") {
				t.Fatalf("actor %q is not the admin UID", c.Actor)
			}
		}
	}
	if strings.Join(trail, "|") != "guest_provision="+want+" (was off)|guest_provision=off (was "+want+")" {
		t.Fatalf("trail: %q", trail)
	}
}
