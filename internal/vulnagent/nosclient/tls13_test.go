// SPDX-License-Identifier: AGPL-3.0-or-later

package nosclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// tlsServer starts a TLS test server whose highest protocol version is max.
func tlsServer(t *testing.T, maxVersion uint16, h http.Handler) Config {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{MaxVersion: maxVersion}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return Config{BaseURL: srv.URL, TokenFile: writeToken(t, testToken, 0o600), CAFile: writeCA(t, srv),
		Sleep: func(ctx context.Context, _ time.Duration) error { return ctx.Err() }}
}

func TestTLSConfigRequiresTLS13(t *testing.T) {
	cfg, err := tlsConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %x, want TLS 1.3", cfg.MinVersion)
	}
	if cfg.CurvePreferences != nil {
		t.Fatalf("CurvePreferences set: %v; the Go default carries the hybrid ML-KEM group", cfg.CurvePreferences)
	}
}

func TestServerWithoutTLS13IsRefusedWithAClearMessage(t *testing.T) {
	var reached atomic.Int32
	cfg := tlsServer(t, tls.VersionTLS12, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	var sleeps int
	cfg.Sleep = func(ctx context.Context, _ time.Duration) error { sleeps++; return ctx.Err() }
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Export(context.Background(), func(Page) error { return nil })
	if !errors.Is(err, ErrTLSVersion) {
		t.Fatalf("got %v, want ErrTLSVersion", err)
	}
	if !strings.Contains(err.Error(), "reverse proxy must offer TLS 1.3") {
		t.Fatalf("message %q does not name the fix", err)
	}
	if errors.Is(err, ErrCertificate) {
		t.Fatalf("version failure reported as a certificate failure: %v", err)
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatal("token in error")
	}
	if reached.Load() != 0 {
		t.Fatal("request reached the handler over TLS 1.2")
	}
	if sleeps != 0 {
		t.Fatalf("version failure retried %d times", sleeps)
	}
}

func TestServerWithTLS13IsAccepted(t *testing.T) {
	var version atomic.Uint32
	cfg := tlsServer(t, tls.VersionTLS13, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		version.Store(uint32(r.TLS.Version))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte(`{"error":"reached"}`))
	}))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Export(context.Background(), func(Page) error { return nil })
	var se *StatusError
	if !errors.As(err, &se) || se.Status != http.StatusTeapot {
		t.Fatalf("got %v, want the handler's answer", err)
	}
	if version.Load() != tls.VersionTLS13 {
		t.Fatalf("negotiated %x, want TLS 1.3", version.Load())
	}
}

func TestOtherTLSFailuresAreNotReportedAsVersionFailures(t *testing.T) {
	e := newEnv(t)
	cfg := e.config()
	cfg.CAFile = otherCA(t)
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Export(context.Background(), func(Page) error { return nil })
	if !errors.Is(err, ErrCertificate) || errors.Is(err, ErrTLSVersion) {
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
		"refused":                       {fmt.Errorf("dial: %w", errors.New("connection refused")), false},
		"nil":                           {nil, false},
	} {
		if got := IsTLSVersionError(tc.err); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}

// alertText stands in for crypto/tls's unexported alert type.
type alertText string

func (a alertText) Error() string { return string(a) }
