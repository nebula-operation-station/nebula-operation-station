// SPDX-License-Identifier: AGPL-3.0-or-later

package llmclient

// AS-07 acceptance items and the tests that cover them (docs/implementation/
// help-assistant.md, row AS-07; ADR 0014 reuses the shared client):
//
//   - loopback fake LLM only: every test in this package talks to an
//     httptest server or an injected dialer; nothing else is reachable.
//   - dialer connects only to the configured host:port:
//     TestLabEndpointAcceptsLabAddress ("rfc1918 via injected dialer"
//     asserts the dialed AddrPort is exactly the resolved address and the
//     endpoint's port).
//   - public literal refused: TestLabEndpointRefusesNonLabAddress
//     ("public ip literal").
//   - public DNS answer refused: TestLabEndpointRefusesNonLabAddress
//     ("host name to public address", "host name with one public address")
//     and TestLabEndpointRefusesDNSChangeOnConnection.
//   - redirects refused: TestLabEndpointDoesNotFollowRedirect and
//     TestChatFailuresHideKeyAndBody ("redirect").
//   - proxy variables ignored: TestLabEndpointIgnoresProxyVariables and
//     TestNewUsesProxyFreeTransport.
//   - IPv4-mapped public address refused:
//     TestLabEndpointRefusesNonLabAddress ("ipv4-mapped public") and
//     TestLabAddressRanges ("::ffff:8.8.8.8").
//   - NAT64 refused: TestLabEndpointRefusesNonLabAddress ("nat64 with
//     rfc1918", "local-use nat64"), TestParseNetworksRefusesOutsideLabRanges
//     and TestLabAddressRanges.
//   - RFC 1918 via an injected dialer accepted:
//     TestLabEndpointAcceptsLabAddress ("rfc1918 via injected dialer").
//   - plain http only with AllowPlainHTTP and never with a credential:
//     TestPlainHTTPNeedsPermissionAndNoCredential and
//     TestNewRejectsBadOptions ("plain http not allowed", "key over plain
//     http").
//   - response size limit applies before parsing:
//     TestChatResponseSizeLimit and TestChatFailuresHideKeyAndBody
//     ("oversized"); Chat reads at most MaxResponseBytes+1 bytes and
//     refuses before decoding.
//   - context cancellation aborts the call:
//     TestChatCancellationAbortsCall (below) and
//     TestChatHonoursContextDeadline.
//   - credential never appears in errors or logs: errors are covered by
//     TestChatFailuresHideKeyAndBody, TestKeyFileRejectedUnlessOwnerOnly
//     and TestNewRejectsBadOptions; logs by
//     TestCredentialNeverAppearsInLogs (below).
//
// The two tests below cover the items that had no dedicated test: context
// cancellation (only a deadline was tested) and the "never in logs" half of
// the credential rule (the package logs nothing today; the test keeps it
// that way).

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestChatCancellationAbortsCall: an explicit context cancellation (not a
// deadline) aborts a call in flight; the error wraps context.Canceled, so
// callers can branch with errors.Is, and it never carries the credential.
func TestChatCancellationAbortsCall(t *testing.T) {
	arrived := make(chan struct{})
	var once sync.Once
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(arrived) })
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	c, err := New(Options{LabOnly: true, BaseURL: srv.URL + "/v1", Model: "m",
		Timeout: 10 * time.Second, AllowPlainHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, err := c.Chat(ctx, Request{MaxTokens: 1})
		errc <- err
	}()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the call never reached the endpoint")
	}
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if strings.Contains(err.Error(), testKey) {
			t.Fatal("error leaks the credential")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the call outlived its cancellation")
	}
}

// capturingHandler collects log records so a test can assert what the
// package logs.
type capturingHandler struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (h *capturingHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.b.WriteString(r.Level.String() + " " + r.Message)
	r.Attrs(func(a slog.Attr) bool {
		h.b.WriteString(" " + a.String())
		return true
	})
	return nil
}

func (*capturingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (*capturingHandler) WithAttrs([]slog.Attr) slog.Handler       { return nil }
func (*capturingHandler) WithGroup(string) slog.Handler            { return nil }

// TestCredentialNeverAppearsInLogs: the package logs nothing at all, so no
// credential can reach the logs. The test fails if a future change adds a
// log record that carries the bearer token.
func TestCredentialNeverAppearsInLogs(t *testing.T) {
	h := &capturingHandler{}
	old := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(old) })

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream says "+testKey, http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	c := tlsClient(t, srv, writeKeyFile(t, testKey+"\n"))
	if _, err := c.Chat(context.Background(), Request{MaxTokens: 1}); !errors.Is(err, ErrCall) {
		t.Fatalf("err = %v, want ErrCall", err)
	}
	if strings.Contains(h.b.String(), testKey) {
		t.Fatal("the credential appears in the logs")
	}
	// A refused configuration must not leak it into the error either.
	if _, err := New(Options{BaseURL: "http://127.0.0.1:1/v1", Model: "m",
		Timeout: time.Second, CredentialFile: writeKeyFile(t, testKey+"\n")}); !errors.Is(err, ErrConfig) {
		t.Fatalf("plain http with credential = %v, want ErrConfig", err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if strings.Contains(h.b.String(), testKey) {
		t.Fatal("the credential appears in the logs")
	}
}

// TestAS07DialerRefusesPublicHostAtChatTime: the refusal of a public
// literal endpoint holds on the Chat path too, not only in CheckEndpoint:
// the connection is never made and the error is an ErrCall.
func TestAS07DialerRefusesPublicHostAtChatTime(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(okHandler))
	t.Cleanup(srv.Close)
	d := &dialLog{target: srv.Listener.Addr().String()}
	o := labOpts(srv, "https://203.0.113.7/v1", Network{Dial: d.dial})
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	// The injected dialer would forward to the loopback server; the lab
	// check must refuse before any connection is made.
	_, err = c.Chat(context.Background(), Request{MaxTokens: 1})
	if err == nil {
		t.Fatal("a public endpoint was accepted")
	}
	if !errors.Is(err, ErrCall) && !errors.Is(err, ErrNotLabAddress) {
		t.Fatalf("err = %v", err)
	}
	if got := d.dialed(); len(got) != 0 {
		t.Fatalf("dialed %v for a refused public endpoint", got)
	}
}
