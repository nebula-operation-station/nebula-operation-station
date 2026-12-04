// SPDX-License-Identifier: AGPL-3.0-or-later

package cryptopolicy

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
)

// TestDefaultTLSConfigNegotiatesHybridPostQuantum pins the assumption NOS is
// built on: with a tls.Config that leaves the curves at their default and
// requires TLS 1.3, the toolchain in use negotiates the hybrid
// X25519MLKEM768 key exchange (Go default since 1.24). It fails if the Go
// version, a GODEBUG setting (tlsmlkem=0) or a changed default drops it.
// The server listens on loopback only.
func TestDefaultTLSConfigNegotiatesHybridPostQuantum(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()

	client := srv.Client()
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("httptest client transport is %T, want *http.Transport", client.Transport)
	}
	defer tr.CloseIdleConnections()
	tr.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    tr.TLSClientConfig.RootCAs,
	}

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET over TLS 1.3: %v", err)
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.TLS == nil {
		t.Fatal("response carries no TLS connection state")
	}
	if resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated %s, want TLS 1.3", tls.VersionName(resp.TLS.Version))
	}
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("%s negotiated key exchange %s, want %s (hybrid post-quantum default); see docs/implementation/crypto-inventory.md",
			runtime.Version(), resp.TLS.CurveID, tls.X25519MLKEM768)
	}
	t.Logf("%s negotiates %s by default under TLS 1.3", runtime.Version(), resp.TLS.CurveID)
}
