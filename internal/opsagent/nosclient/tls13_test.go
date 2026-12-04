// SPDX-License-Identifier: AGPL-3.0-or-later

package nosclient

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// versionServer starts a TLS server with its own certificate whose highest
// version is maxVersion; it answers agent-config and records the
// negotiated version.
func versionServer(t *testing.T, maxVersion uint16, seen *atomic.Uint32) *httptest.Server {
	t.Helper()
	cert := newTLSAPIServer(t).TLS.Certificates
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(uint32(r.TLS.Version))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(agentConfigAnswer))
	}))
	srv.TLS = &tls.Config{Certificates: cert, MaxVersion: maxVersion}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestDefaultTransportRequiresTLS13(t *testing.T) {
	var seen atomic.Uint32
	srv := versionServer(t, tls.VersionTLS13, &seen)
	c, err := New(Config{BaseURL: srv.URL, TokenFile: tokenFileFor(t), CAFile: serverCAFile(t, srv, "ca.pem")})
	if err != nil {
		t.Fatal(err)
	}
	cfg := c.http.Transport.(*http.Transport).TLSClientConfig
	if cfg.MinVersion != tls.VersionTLS13 || cfg.CurvePreferences != nil {
		t.Fatalf("MinVersion %x, CurvePreferences %v; want TLS 1.3 and Go's defaults", cfg.MinVersion, cfg.CurvePreferences)
	}
	if _, err := c.AgentConfig(context.Background()); err != nil {
		t.Fatalf("TLS 1.3 server: %v", err)
	}
	if seen.Load() != tls.VersionTLS13 {
		t.Fatalf("negotiated %x, want TLS 1.3", seen.Load())
	}
}

func TestServerWithoutTLS13IsRefusedWithAClearMessage(t *testing.T) {
	var seen atomic.Uint32
	srv := versionServer(t, tls.VersionTLS12, &seen)
	c, err := New(Config{BaseURL: srv.URL, TokenFile: tokenFileFor(t), CAFile: serverCAFile(t, srv, "ca.pem")})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.AgentConfig(context.Background())
	if !errors.Is(err, ErrTLSVersion) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("got %v, want ErrTLSVersion and ErrUnavailable", err)
	}
	if !strings.Contains(err.Error(), "reverse proxy must offer TLS 1.3") {
		t.Fatalf("message %q does not name the fix", err)
	}
	for _, secret := range []string{testAPIToken, strings.TrimPrefix(srv.URL, "https://")} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error %q carries %q", err, secret)
		}
	}
	if seen.Load() != 0 {
		t.Fatal("request reached the handler over TLS 1.2")
	}
}

func TestForeignCAIsNotAVersionFailure(t *testing.T) {
	srv := newTLSAPIServer(t)
	other := newTLSAPIServer(t)
	c, err := New(Config{BaseURL: srv.URL, TokenFile: tokenFileFor(t), CAFile: serverCAFile(t, other, "foreign.pem")})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.AgentConfig(context.Background())
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrTLSVersion) {
		t.Fatalf("certificate failure: %v", err)
	}
}

func TestIsTLSVersionError(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"remote protocol_version alert": {&url.Error{Op: "Get", URL: "https://nos", Err: &net.OpError{Op: "remote error", Err: alertText("tls: protocol version not supported")}}, true},
		"server picked TLS 1.2":         {&url.Error{Op: "Get", URL: "https://nos", Err: errors.New("tls: server selected unsupported protocol version 303")}, true},
		"remote handshake failure":      {&net.OpError{Op: "remote error", Err: alertText("tls: handshake failure")}, false},
		"local protocol version alert":  {&net.OpError{Op: "local error", Err: alertText("tls: protocol version not supported")}, false},
		"certificate":                   {&tls.CertificateVerificationError{Err: errors.New("x509: unknown authority")}, false},
		"refused":                       {errors.New("dial tcp: connection refused"), false},
		"nil":                           {nil, false},
	} {
		if got := isTLSVersionError(tc.err); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}

// alertText stands in for crypto/tls's unexported alert type.
type alertText string

func (a alertText) Error() string { return string(a) }
