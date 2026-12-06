// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executor"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/keyring"
	"github.com/nebula-operation-station/nebula-operation-station/internal/peercred"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/riskpolicy"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnreg"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/auth"
	"github.com/nebula-operation-station/nebula-operation-station/internal/webauthnverify"
)

// integrityE2ERig is a real executor Service on one Unix socket for the
// server role, and a way to stop that socket while the server keeps
// running. The executor is the one the server would talk to in production:
// same policy, same gRPC server, no fake in between.
type integrityE2ERig struct {
	db       *executordb.DB
	verifier *webauthnverify.Verifier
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
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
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
	r := &integrityE2ERig{db: db, verifier: verifier, sock: sock, stop: srv.Stop}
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
