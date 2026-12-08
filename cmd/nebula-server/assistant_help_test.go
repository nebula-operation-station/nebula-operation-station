// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/inventory"
	"github.com/nebula-operation-station/nebula-operation-station/internal/llmclient"
	"github.com/nebula-operation-station/nebula-operation-station/internal/serverconfig"
	"github.com/nebula-operation-station/nebula-operation-station/internal/serverdb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/auth"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
)

// countingClient counts the calls of the client constructor.
type countingClient struct {
	calls atomic.Int32
	last  llmclient.Options
}

func (c *countingClient) New(o llmclient.Options) (*llmclient.Client, error) {
	c.calls.Add(1)
	c.last = o
	return llmclient.New(o)
}

func discardLog() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, nil)), &buf
}

// fakeLLM is a loopback OpenAI-compatible endpoint; it counts requests.
func fakeLLM(t *testing.T, content string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		body := `{"choices":[{"message":{"role":"assistant","content":` + jsonString(content) + `},"finish_reason":"stop"}]}`
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func jsonString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

const assistantTestAnswer = `{"in_scope":true,"language":"en","summary":"Use the handbook.","steps":[],"citations":[]}`

// assistantChain serves the UI with the wiring through the server's chain.
type assistantChain struct {
	srv   *http.Server
	token string
}

func newAssistantChain(t *testing.T, w helpAssistantWiring) *assistantChain {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	db, err := serverdb.Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	opts := ui.Options{PublicOrigin: swOrigin, Log: log}
	if w.Service != nil { // as run does: never a typed nil in the interface
		opts.HelpAssistant = w.Service
	}
	h, err := ui.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(db, nil)
	login, err := auth.New(auth.Options{Executor: &lazyExecutor{}, Sessions: sessions, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := sessions.Create(context.Background(), "cred-1", "alice")
	if err != nil {
		t.Fatal(err)
	}
	var gate sessionGate = login
	if w.Turns != nil {
		gate = logoutClearGate{next: login, peek: sessions.Peek, clear: w.Turns.ClearUser}
	}
	srv, err := webServerPublic(swOrigin, gate, h.Handler(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &assistantChain{srv: srv, token: token}
}

func (c *assistantChain) post(t *testing.T, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, swOrigin+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", swOrigin)
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: c.token})
	rec := httptest.NewRecorder()
	c.srv.Handler.ServeHTTP(rec, req)
	return rec
}

func loopbackSettings(u string) serverconfig.AssistantSettings {
	return serverconfig.AssistantSettings{URL: u, Model: "test-model", AllowPlainHTTP: true, Enabled: true}
}

// A disabled configuration builds no client and no LLM call can happen.
func TestAssistantDisabledBuildsNoClient(t *testing.T) {
	llm, hits := fakeLLM(t, assistantTestAnswer)
	cc := &countingClient{}
	s := loopbackSettings(llm.URL)
	s.Enabled = false
	log, _ := discardLog()
	w := newHelpAssistant(s, t.TempDir(), cc.New, nil, log)
	if cc.calls.Load() != 0 {
		t.Fatalf("client constructor called %d times for a disabled assistant", cc.calls.Load())
	}
	if w.On || w.Turns != nil || w.Service == nil {
		t.Fatalf("disabled wiring: on=%v turns=%v service nil=%v", w.On, w.Turns != nil, w.Service == nil)
	}
	f := newAssistantChain(t, w)
	rec := f.post(t, "/assistant/help/ask", url.Values{"question": {"How do I add a host?"}, "lang": {"en"}})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("question to a disabled assistant: status %d, want 404", rec.Code)
	}
	if hits.Load() != 0 {
		t.Fatalf("LLM got %d requests while the assistant is disabled", hits.Load())
	}
}

// Without a service in the options the route does not exist for users.
func TestAssistantNilServiceAnswers404(t *testing.T) {
	f := newAssistantChain(t, helpAssistantWiring{})
	rec := f.post(t, "/assistant/help/ask", url.Values{"question": {"hello"}})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404", rec.Code)
	}
}

// An enabled configuration answers one question through the panel route
// from a loopback fake LLM, with the lab-only dialer selected.
func TestAssistantEnabledAnswersThroughPanelRoute(t *testing.T) {
	llm, hits := fakeLLM(t, assistantTestAnswer)
	cc := &countingClient{}
	log, _ := discardLog()
	w := newHelpAssistant(loopbackSettings(llm.URL), t.TempDir(), cc.New, nil, log)
	if !w.On || cc.calls.Load() != 1 {
		t.Fatalf("enabled wiring: on=%v, client calls=%d", w.On, cc.calls.Load())
	}
	if !cc.last.LabOnly || cc.last.UnrestrictedEgress {
		t.Fatalf("client options: LabOnly=%v UnrestrictedEgress=%v, want the lab-only dialer", cc.last.LabOnly, cc.last.UnrestrictedEgress)
	}
	f := newAssistantChain(t, w)
	rec := f.post(t, "/assistant/help/ask", url.Values{"question": {"How do I add a host?"}, "lang": {"en"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, body %q", rec.Code, rec.Body.String())
	}
	if hits.Load() != 1 {
		t.Fatalf("LLM requests = %d, want 1", hits.Load())
	}
	if !strings.Contains(rec.Body.String(), "generated by an LLM") {
		t.Errorf("answer lacks the AI label: %q", rec.Body.String())
	}
	// The turn is stored, and logout clears it.
	if n := len(w.Service.History("panel:alice", "alice")); n != 1 {
		t.Fatalf("turns before logout = %d, want 1", n)
	}
	out := f.post(t, "/logout", url.Values{})
	if out.Code != http.StatusOK {
		t.Fatalf("logout status %d", out.Code)
	}
	if n := len(w.Service.History("panel:alice", "alice")); n != 0 {
		t.Fatalf("turns after logout = %d, want 0", n)
	}
}

// Bad settings keep the assistant off and build no client; the call does
// not return an error, so the server still starts.
func TestAssistantBadSettingsKeepItOff(t *testing.T) {
	cases := map[string]serverconfig.AssistantSettings{
		"no url":            {Enabled: true, Model: "m"},
		"plain http denied": {Enabled: true, Model: "m", URL: "http://127.0.0.1:1/v1"},
		"bad credref":       {Enabled: true, Model: "m", URL: "https://127.0.0.1:1/v1", CredentialRef: "../etc/passwd"},
		"missing cred file": {Enabled: true, Model: "m", URL: "https://127.0.0.1:1/v1", CredentialRef: "nokey"},
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			cc := &countingClient{}
			log, logs := discardLog()
			w := newHelpAssistant(s, t.TempDir(), cc.New, nil, log)
			if w.On || w.Turns != nil || w.Service == nil {
				t.Fatalf("on=%v turns=%v service nil=%v, want off with a disabled service", w.On, w.Turns != nil, w.Service == nil)
			}
			if strings.Contains(logs.String(), "nokey") || strings.Contains(logs.String(), "passwd") {
				t.Errorf("log holds the credential reference: %q", logs.String())
			}
			if !strings.Contains(logs.String(), "stays off") {
				t.Errorf("no fixed log line: %q", logs.String())
			}
		})
	}
}

// A client constructor that fails keeps the assistant off.
func TestAssistantClientErrorKeepsItOff(t *testing.T) {
	log, _ := discardLog()
	w := newHelpAssistant(loopbackSettings("http://127.0.0.1:1/v1"), t.TempDir(),
		func(llmclient.Options) (*llmclient.Client, error) { return nil, errors.New("boom secret-value") }, nil, log)
	if w.On || w.Service == nil {
		t.Fatalf("on=%v, want off", w.On)
	}
}

func TestAssistantCredentialRefIsAPlainFileName(t *testing.T) {
	for _, ref := range []string{"", ".hidden", "a/b", "../x", "vault:llm", "a b", "k\x00"} {
		if _, err := assistantCredentialFile("/d", ref); err == nil {
			t.Errorf("ref %q accepted", ref)
		}
	}
	got, err := assistantCredentialFile("/d", "llm-key_1.txt")
	if err != nil || got != "/d/assistant-credentials/llm-key_1.txt" {
		t.Errorf("got %q, %v", got, err)
	}
}

// The facts see the inventory hosts and only those; no credential
// reference leaves the store.
func TestAssistantFactsListInventoryOnly(t *testing.T) {
	hosts := []inventory.Host{{ID: "h1", DisplayName: "web", CredentialRef: "secret-ref",
		Endpoints: []inventory.Endpoint{{Address: "10.0.0.5", Port: 22}}}}
	f := inventoryFacts{list: func(context.Context) ([]inventory.Host, error) { return hosts, nil }}
	src, visible, err := f.Input(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	recs, err := src.Hosts(context.Background())
	if err != nil || len(recs) != 1 || recs[0].ID != "h1" || len(recs[0].Endpoints) != 1 {
		t.Fatalf("records %+v, %v", recs, err)
	}
	if ok, _ := visible(context.Background(), "h1"); !ok {
		t.Error("listed host not visible")
	}
	if ok, _ := visible(context.Background(), "h2"); ok {
		t.Error("unlisted host visible")
	}
	if _, _, err := f.Input(context.Background(), ""); err == nil {
		t.Error("empty user accepted")
	}
	listErr := errors.New("db down")
	bad := inventoryFacts{list: func(context.Context) ([]inventory.Host, error) { return nil, listErr }}
	_, vis, _ := bad.Input(context.Background(), "alice")
	if ok, err := vis(context.Background(), "h1"); ok || err == nil {
		t.Error("failing list must not make a host visible")
	}
}
