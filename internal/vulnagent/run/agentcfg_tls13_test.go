// SPDX-License-Identifier: AGPL-3.0-or-later

package run

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/vulnagent/nosclient"
)

// agentConfigServer starts a TLS server whose highest version is maxVersion
// and returns a settings reader pinned to it.
func agentConfigServer(t *testing.T, maxVersion uint16) *HTTPAgentConfig {
	t.Helper()
	srv := httptest.NewUnstartedServer(jsonAnswer(`{"llm_enabled":true}`))
	srv.TLS = &tls.Config{MaxVersion: maxVersion}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c, err := NewHTTPAgentConfig(AgentConfigOptions{BaseURL: srv.URL, TokenFile: writeSecret(t, "token", testToken), CAFile: writeCA(t, srv)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAgentConfigRequiresTLS13(t *testing.T) {
	c := agentConfigServer(t, tls.VersionTLS13)
	cfg := c.http.Transport.(*http.Transport).TLSClientConfig
	if cfg.MinVersion != tls.VersionTLS13 || cfg.CurvePreferences != nil {
		t.Fatalf("MinVersion %x, CurvePreferences %v; want TLS 1.3 and Go's defaults", cfg.MinVersion, cfg.CurvePreferences)
	}
	if rc, err := c.AgentConfig(context.Background()); err != nil || !rc.Enabled {
		t.Fatalf("TLS 1.3 server: %+v, %v", rc, err)
	}
}

func TestAgentConfigServerWithoutTLS13IsRefusedWithAClearMessage(t *testing.T) {
	c := agentConfigServer(t, tls.VersionTLS12)
	_, err := c.AgentConfig(context.Background())
	if !errors.Is(err, nosclient.ErrTLSVersion) {
		t.Fatalf("got %v, want ErrTLSVersion", err)
	}
	if !strings.Contains(err.Error(), "reverse proxy must offer TLS 1.3") || strings.Contains(err.Error(), testToken) {
		t.Fatalf("message %q", err)
	}
	if errors.Is(err, ErrNoRemoteSettings) {
		t.Fatal("version failure read as an old NOS without settings")
	}
}

func TestAgentConfigCertificateFailureIsNotAVersionFailure(t *testing.T) {
	srv := httptest.NewTLSServer(jsonAnswer(`{"llm_enabled":true}`))
	defer srv.Close()
	c, err := NewHTTPAgentConfig(AgentConfigOptions{BaseURL: srv.URL, TokenFile: writeSecret(t, "token", testToken)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.AgentConfig(context.Background())
	if err == nil || errors.Is(err, nosclient.ErrTLSVersion) {
		t.Fatalf("unpinned test server: %v", err)
	}
}
