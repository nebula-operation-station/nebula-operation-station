// SPDX-License-Identifier: AGPL-3.0-or-later

package ui_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/serverconfig"
	"github.com/nebula-operation-station/nebula-operation-station/internal/serverdb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vulnstore"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
)

// assistantRef is the credential reference the stored settings carry; no
// rendered page may ever contain it.
const assistantRef = "vault/nebula/assistant-llm-credential"

type fakeAssistantSettings struct {
	mu         sync.Mutex
	cfg        serverconfig.AssistantSettings
	admin      bool
	getErr     error
	commitErr  error
	challenges int
	begun      []ui.AssistantChange
	committed  []ui.AssistantChange
	assertions []string
}

func (f *fakeAssistantSettings) AssistantConfig(context.Context) (serverconfig.AssistantSettings, error) {
	return f.cfg, f.getErr
}

func (f *fakeAssistantSettings) AssistantAdmin(context.Context, string) (bool, error) {
	return f.admin, nil
}

func (f *fakeAssistantSettings) BeginAssistantChange(_ context.Context, _ string, c ui.AssistantChange) (ui.VulnChallenge, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.begun = append(f.begun, c)
	f.challenges++
	return ui.VulnChallenge{ID: fmt.Sprintf("assistant-challenge-%06d", f.challenges), Options: []byte(`{"publicKey":{"challenge":"AAAA"}}`)}, nil
}

func (f *fakeAssistantSettings) CommitAssistantChange(_ context.Context, _ string, _ string, c ui.AssistantChange, assertion []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.commitErr != nil {
		return f.commitErr
	}
	f.committed = append(f.committed, c)
	f.assertions = append(f.assertions, string(assertion))
	return nil
}

// assistantFixture stores a credential reference over https: the model
// refuses plain http together with a credential, so the stored settings
// and every default begin body must be https.
func assistantFixture(admin bool) *fakeAssistantSettings {
	return &fakeAssistantSettings{admin: admin, cfg: serverconfig.AssistantSettings{
		Enabled: true, URL: "https://llm.lab/v1", Model: "qwen3.5-9b-64k",
		CredentialRef: assistantRef, AllowPlainHTTP: false, SourceAddresses: []string{"10.77.0.0/24"}}}
}

func assistantHandler(t *testing.T, f *fakeAssistantSettings, vuln *fakeVulnAgent) http.Handler {
	t.Helper()
	opts := ui.Options{PublicOrigin: leaseOrigin, Assistant: f,
		Now: func() time.Time { return vulnNow }}
	if vuln != nil {
		// Assigning a nil *fakeVulnAgent to the interface field would
		// make the handler see a non-nil interface with a nil pointer.
		opts.VulnAgent = vuln
	}
	return newTestHandler(t, opts).Handler()
}

func assistantBody(mod func(m map[string]any)) string {
	m := map[string]any{"enabled": true, "url": "https://llm.lab/v1", "model": "llama3.1-8b",
		"credential_ref": "", "allow_plain_http": false, "source_addresses": []string{"10.77.0.0/24"},
		"confirm_url_change": false}
	if mod != nil {
		mod(m)
	}
	b, _ := json.Marshal(m)
	return string(b)
}

const (
	assistantBegin  = "/settings/assistant/begin"
	assistantCommit = "/settings/assistant/commit"
)

func TestAssistantSettingsHiddenWithoutBackend(t *testing.T) {
	h := newTestHandler(t, ui.Options{PublicOrigin: leaseOrigin}).Handler()
	if body := getBody(t, h, "/settings"); strings.Contains(body, "assistant-form") {
		t.Fatal("settings page shows the assistant section without a backend")
	}
	for _, p := range []string{assistantBegin, assistantCommit} {
		if code, _ := vulnPost(t, h, p, `{}`); code != http.StatusNotFound {
			t.Errorf("POST %s without backend = %d, want 404", p, code)
		}
	}
}

func TestAssistantSettingsRenderedWithoutTheCredential(t *testing.T) {
	f := assistantFixture(true)
	h := assistantHandler(t, f, agentFixture(true))
	body := getBody(t, h, "/settings")
	for _, want := range []string{
		"Help assistant – LLM", `id="assistant-form"`, `value="https://llm.lab/v1"`, `value="qwen3.5-9b-64k"`,
		`id="assistant-enabled"`, `id="assistant-plain"`, `id="assistant-sources"`,
		`id="assistant-submit"`, "at most 4",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page lacks %q", want)
		}
	}
	if !strings.Contains(body, "10.77.0.0/24") {
		t.Error("settings page lacks the stored source address")
	}
	// The credential reference is never rendered back: the credential
	// input starts empty.
	if strings.Contains(body, assistantRef) {
		t.Fatal("the stored credential reference is rendered")
	}
	if !strings.Contains(body, `id="assistant-credential"`) || !strings.Contains(body, `value=""`) {
		t.Error("the credential input is missing or carries a value")
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, `<b>`) {
		t.Fatal("untrusted text rendered as HTML")
	}
}

func TestAssistantSettingsCopyButtonMirrorsVulnAgent(t *testing.T) {
	f := assistantFixture(true)
	h := assistantHandler(t, f, agentFixture(true))
	body := getBody(t, h, "/settings")
	if !strings.Contains(body, "Vom Schwachstellen-Agenten übernehmen / Copy from vulnerability agent") {
		t.Error("settings page lacks the copy button label")
	}
	if !strings.Contains(body, `data-copy-path="/settings/assistant/copy"`) {
		t.Error("copy button does not fetch the server-side copy")
	}
	if len(f.begun)+len(f.committed) != 0 {
		t.Fatal("rendering the page reached the backend for a write")
	}
	// Without a vulnerability agent there is nothing to copy.
	h2 := assistantHandler(t, f, nil)
	if body := getBody(t, h2, "/settings"); strings.Contains(body, "assistant-copy") {
		t.Error("copy button shown without a vulnerability agent backend")
	}
}

// getStatus serves a GET and returns the status and the decoded JSON body.
func getStatus(t *testing.T, h http.Handler, path string) (int, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestAssistantSettingsCopyAnswersURLAndModelOnly(t *testing.T) {
	f := assistantFixture(true)
	vuln := agentFixture(true)
	h := assistantHandler(t, f, vuln)
	code, out := getStatus(t, h, "/settings/assistant/copy")
	if code != http.StatusOK {
		t.Fatalf("copy = %d %v", code, out)
	}
	if len(out) != 2 || out["url"] != "http://llm.lab:11434/v1" || out["model"] != "qwen3.5-9b-64k" {
		t.Fatalf("copy answer %v, want exactly the vulnerability agent's url and model", out)
	}
	if strings.Contains(fmt.Sprint(out), assistantRef) || strings.Contains(fmt.Sprint(out), "enabled") {
		t.Fatalf("copy answer carries a switch or the credential: %v", out)
	}
	if len(f.begun)+len(f.committed) != 0 || f.cfg.URL != "https://llm.lab/v1" {
		t.Fatal("copying wrote the assistant settings")
	}
	if !vuln.cfg.LLMEnabled {
		t.Fatal("copying changed the vulnerability agent switch")
	}
}

func TestAssistantSettingsCopyNeedsAdminAndBackends(t *testing.T) {
	// Non-admins get 403, and a copy without a vulnerability agent backend
	// or without an assistant backend is not found.
	if code, _ := getStatus(t, assistantHandler(t, assistantFixture(false), agentFixture(true)), "/settings/assistant/copy"); code != http.StatusForbidden {
		t.Errorf("copy as non-admin = %d, want 403", code)
	}
	if code, _ := getStatus(t, assistantHandler(t, assistantFixture(true), nil), "/settings/assistant/copy"); code != http.StatusNotFound {
		t.Errorf("copy without vulnerability agent = %d, want 404", code)
	}
	noAssistant := newTestHandler(t, ui.Options{PublicOrigin: leaseOrigin, VulnAgent: agentFixture(true)}).Handler()
	if code, _ := getStatus(t, noAssistant, "/settings/assistant/copy"); code != http.StatusNotFound {
		t.Errorf("copy without assistant backend = %d, want 404", code)
	}
	failing := agentFixture(true)
	failing.getErr = errors.New("db: /var/lib/nebula/vuln.db locked")
	code, out := getStatus(t, assistantHandler(t, assistantFixture(true), failing), "/settings/assistant/copy")
	if code != http.StatusBadGateway || strings.Contains(fmt.Sprint(out), "vuln.db") {
		t.Errorf("copy on read error = %d %v, want 502 without the detail", code, out)
	}
}

func TestAssistantSettingsReadOnlyAndForbiddenForNonAdmin(t *testing.T) {
	f := assistantFixture(false)
	h := assistantHandler(t, f, nil)
	body := getBody(t, h, "/settings")
	if strings.Contains(body, `id="assistant-submit"`) {
		t.Error("non-admin sees the save button")
	}
	if strings.Contains(body, "Only the admin") {
		// The hint explains why the section is read-only.
	} else {
		t.Error("non-admin is not told why the section is read-only")
	}
	if code, _ := vulnPost(t, h, assistantBegin, assistantBody(nil)); code != http.StatusForbidden {
		t.Errorf("begin as non-admin = %d, want 403", code)
	}
	if code, _ := vulnPost(t, h, assistantCommit, `{"id":"assistant-challenge-000001","assertion":{"id":"cred"}}`); code != http.StatusForbidden {
		t.Errorf("commit as non-admin = %d, want 403", code)
	}
	if len(f.begun)+len(f.committed) != 0 {
		t.Fatal("backend reached for a non-admin")
	}
}

func TestAssistantSettingsNeedFreshSingleUseAssertion(t *testing.T) {
	f := assistantFixture(true)
	h := assistantHandler(t, f, nil)
	code, out := vulnPost(t, h, assistantBegin, assistantBody(nil))
	if code != http.StatusOK {
		t.Fatalf("begin = %d %v", code, out)
	}
	id, _ := out["id"].(string)
	if id == "" || out["options"] == nil {
		t.Fatalf("begin answer %v", out)
	}
	for _, body := range []string{`{"id":"` + id + `"}`, `{"id":"` + id + `","assertion":null}`} {
		if code, _ := vulnPost(t, h, assistantCommit, body); code != http.StatusForbidden {
			t.Errorf("commit %s = %d, want 403", body, code)
		}
	}
	if len(f.committed) != 0 {
		t.Fatal("change committed without an assertion")
	}
	if code, out := vulnPost(t, h, assistantCommit, `{"id":"`+id+`","assertion":{"id":"cred"}}`); code != http.StatusOK {
		t.Fatalf("commit = %d %v", code, out)
	}
	if len(f.committed) != 1 || f.committed[0].Digest() != f.begun[0].Digest() || f.assertions[0] != `{"id":"cred"}` {
		t.Fatalf("committed %+v (begun %+v), assertions %v", f.committed, f.begun, f.assertions)
	}
	if code, _ := vulnPost(t, h, assistantCommit, `{"id":"`+id+`","assertion":{"id":"cred"}}`); code != http.StatusNotFound {
		t.Errorf("replayed commit = %d, want 404", code)
	}
	// A begun change expires.
	now := vulnNow
	h2 := newTestHandler(t, ui.Options{PublicOrigin: leaseOrigin, Assistant: f, Now: func() time.Time { return now }}).Handler()
	_, out = vulnPost(t, h2, assistantBegin, assistantBody(nil))
	now = now.Add(6 * time.Minute)
	if code, _ := vulnPost(t, h2, assistantCommit, `{"id":"`+out["id"].(string)+`","assertion":{"id":"cred"}}`); code != http.StatusNotFound {
		t.Errorf("expired commit = %d, want 404", code)
	}
}

func TestAssistantSettingsRejectInvalidInput(t *testing.T) {
	for name, mod := range map[string]func(m map[string]any){
		"javascript url": func(m map[string]any) {
			m["url"] = "javascript:alert(1)"
			m["allow_plain_http"] = false
			m["confirm_url_change"] = true
		},
		"file url": func(m map[string]any) {
			m["url"] = "file:///etc/shadow"
			m["allow_plain_http"] = false
			m["confirm_url_change"] = true
		},
		"userinfo": func(m map[string]any) { m["url"] = "http://u:***@llm.lab/v1"; m["confirm_url_change"] = true },
		"query":    func(m map[string]any) { m["url"] = "http://llm.lab/v1?x=1"; m["confirm_url_change"] = true },
		"overlong url": func(m map[string]any) {
			m["url"] = "http://llm.lab/" + strings.Repeat("a", vulnstore.MaxAgentLLMURL)
			m["confirm_url_change"] = true
		},
		"plain http needs flag": func(m map[string]any) {
			m["url"] = "http://llm.lab:11434/v1"
			m["allow_plain_http"] = false
			m["confirm_url_change"] = true
		},
		"plain http with credential": func(m map[string]any) {
			m["url"] = "http://llm.lab:11434/v1"
			m["credential_ref"] = "vault/x"
			m["allow_plain_http"] = true
			m["confirm_url_change"] = true
		},
		"model":            func(m map[string]any) { m["model"] = strings.Repeat("m", vulnstore.MaxAgentLLMModel+1) },
		"model with space": func(m map[string]any) { m["model"] = "a b" },
		"credential long": func(m map[string]any) {
			m["credential_ref"] = strings.Repeat("c", serverconfig.MaxAssistantCredentialRef+1)
		},
		"credential chars": func(m map[string]any) { m["credential_ref"] = "ref with spaces!" },
		"too many sources": func(m map[string]any) {
			m["source_addresses"] = []string{"10.77.0.0/24", "10.78.0.0/24", "10.79.0.0/24", "10.80.0.0/24", "10.81.0.0/24"}
		},
		"duplicate source": func(m map[string]any) {
			m["source_addresses"] = []string{"10.77.0.0/24", "10.77.0.0/24"}
		},
		"contained source": func(m map[string]any) {
			m["source_addresses"] = []string{"10.77.0.0/24", "10.77.0.128/25"}
		},
		"malformed source":  func(m map[string]any) { m["source_addresses"] = []string{"not-an-address"} },
		"unknown field":     func(m map[string]any) { m["api_key"] = "sk-123" },
		"missing enable":    func(m map[string]any) { delete(m, "enabled") },
		"missing sources":   func(m map[string]any) { delete(m, "source_addresses") },
		"enabled needs url": func(m map[string]any) { m["url"] = "" },
	} {
		t.Run(name, func(t *testing.T) {
			f := assistantFixture(true)
			code, out := vulnPost(t, assistantHandler(t, f, nil), assistantBegin, assistantBody(mod))
			if code != http.StatusBadRequest {
				t.Fatalf("status %d %v, want 400", code, out)
			}
			if msg, _ := out["error"].(string); msg == "" || strings.Contains(msg, "sk-123") || strings.Contains(msg, assistantRef) {
				t.Fatalf("error message %q", msg)
			}
			if len(f.begun) != 0 {
				t.Fatal("backend reached with invalid input")
			}
		})
	}
}

func TestAssistantSettingsURLChangeNeedsExplicitConfirmation(t *testing.T) {
	f := assistantFixture(true)
	h := assistantHandler(t, f, nil)
	changed := func(confirm bool) string {
		return assistantBody(func(m map[string]any) { m["url"] = "https://other.lab/v1"; m["confirm_url_change"] = confirm })
	}
	code, out := vulnPost(t, h, assistantBegin, changed(false))
	if code != http.StatusBadRequest || !strings.Contains(out["error"].(string), "security-relevant") {
		t.Fatalf("unconfirmed URL change = %d %v", code, out)
	}
	if code, _ := vulnPost(t, h, assistantBegin, changed(true)); code != http.StatusOK {
		t.Fatalf("confirmed URL change = %d", code)
	}
	if len(f.begun) != 1 || !f.begun[0].URLChanged {
		t.Fatalf("begun %+v", f.begun)
	}
	// An unchanged URL needs no confirmation.
	if code, _ := vulnPost(t, h, assistantBegin, assistantBody(nil)); code != http.StatusOK {
		t.Fatalf("unchanged URL = %d", code)
	}
}

// assistantSave begins and commits a change; it returns the commit status.
func assistantSave(t *testing.T, h http.Handler, body string) int {
	t.Helper()
	code, out := vulnPost(t, h, assistantBegin, body)
	if code != http.StatusOK {
		return code
	}
	code, _ = vulnPost(t, h, assistantCommit, `{"id":"`+out["id"].(string)+`","assertion":{"id":"cred"}}`)
	return code
}

func TestAssistantSettingsUnrelatedSaveKeepsStoredCredentialReference(t *testing.T) {
	// The credential input is empty, as the page always renders it. Saving
	// an unrelated change must not wipe the stored reference.
	for name, mod := range map[string]func(m map[string]any){
		"enabled only": func(m map[string]any) { m["enabled"] = false },
		"model only":   func(m map[string]any) { m["model"] = "llama3.1-8b-instruct" },
		"sources only": func(m map[string]any) { m["source_addresses"] = []string{"10.78.0.0/24"} },
	} {
		t.Run(name, func(t *testing.T) {
			f := assistantFixture(true)
			h := assistantHandler(t, f, nil)
			if code := assistantSave(t, h, assistantBody(mod)); code != http.StatusOK {
				t.Fatalf("save = %d", code)
			}
			if len(f.committed) != 1 {
				t.Fatalf("committed %d changes, want 1", len(f.committed))
			}
			if got := f.committed[0].Settings.CredentialRef; got != assistantRef {
				t.Fatalf("stored credential reference became %q, want it kept", got)
			}
		})
	}
}

func TestAssistantSettingsRemoveControlClearsCredentialReference(t *testing.T) {
	f := assistantFixture(true)
	h := assistantHandler(t, f, nil)
	body := assistantBody(func(m map[string]any) { m["clear_credential"] = true })
	if code := assistantSave(t, h, body); code != http.StatusOK {
		t.Fatalf("remove save = %d", code)
	}
	if len(f.committed) != 1 || f.committed[0].Settings.CredentialRef != "" {
		t.Fatalf("committed %+v, want the reference removed", f.committed)
	}
	if f.committed[0].URLChanged {
		t.Error("removing the credential reference reported a URL change")
	}
}

func TestAssistantSettingsRemoveAndNewNameTogetherAreRejected(t *testing.T) {
	f := assistantFixture(true)
	h := assistantHandler(t, f, nil)
	body := assistantBody(func(m map[string]any) {
		m["clear_credential"] = true
		m["credential_ref"] = "vault/new-llm-key"
	})
	code, out := vulnPost(t, h, assistantBegin, body)
	if code != http.StatusBadRequest {
		t.Fatalf("status %d %v, want 400", code, out)
	}
	if msg, _ := out["error"].(string); strings.Contains(msg, "vault/") || strings.Contains(msg, assistantRef) {
		t.Fatalf("error message quotes a credential name: %q", msg)
	}
	if len(f.begun) != 0 {
		t.Fatal("backend reached with conflicting credential input")
	}
}

func TestAssistantSettingsNewCredentialNameReplacesStoredOne(t *testing.T) {
	f := assistantFixture(true)
	h := assistantHandler(t, f, nil)
	if code := assistantSave(t, h, assistantBody(func(m map[string]any) { m["credential_ref"] = "vault/new-llm-key" })); code != http.StatusOK {
		t.Fatalf("replace save = %d", code)
	}
	if len(f.committed) != 1 || f.committed[0].Settings.CredentialRef != "vault/new-llm-key" {
		t.Fatalf("committed %+v, want the new reference", f.committed)
	}
}

func TestAssistantSettingsRemoveControlShownOnlyWhenStored(t *testing.T) {
	// The page offers the remove control only while a reference is stored.
	withRef := getBody(t, assistantHandler(t, assistantFixture(true), nil), "/settings")
	if !strings.Contains(withRef, `id="assistant-clear-credential"`) || !strings.Contains(withRef, "A credential reference is stored") {
		t.Error("stored reference has no remove control or hint")
	}
	f := assistantFixture(true)
	f.cfg.CredentialRef = ""
	without := getBody(t, assistantHandler(t, f, nil), "/settings")
	if strings.Contains(without, `id="assistant-clear-credential"`) {
		t.Error("remove control shown without a stored reference")
	}
}

// storeVulnAgent is the vulnerability agent backend over the real settings
// store (serverdb and vulnstore): its config reads and its commits go to
// the database. Begin and the assertion check stay in the fake.
type storeVulnAgent struct {
	*fakeVulnAgent
	db    *sql.DB
	store *vulnstore.AgentConfigStore
}

func (s storeVulnAgent) VulnAgentConfig(ctx context.Context) (vulnstore.AgentConfig, error) {
	return s.store.Get(ctx)
}

func (s storeVulnAgent) CommitVulnAgentChange(ctx context.Context, user, _ string, c ui.VulnAgentChange, _ []byte) error {
	_, _, err := s.store.Change(ctx, vulnstore.AgentChange{Settings: c.Settings, BaseVersion: c.BaseVersion, Actor: user}, txAuditor{s.db})
	return err
}

// txAuditor runs a change in a transaction on the real database.
type txAuditor struct{ db *sql.DB }

func (a txAuditor) WithTx(ctx context.Context, fn func(*sql.Tx, func(string, map[string]string) error) error) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx, func(string, map[string]string) error { return nil }); err != nil {
		return err
	}
	return tx.Commit()
}

func TestAssistantSettingsSwitchesStayIndependentOnRealStore(t *testing.T) {
	// The two enable switches live in different stores: the assistant's in
	// the backend, the vulnerability agent's in the real serverdb table.
	// Changing either leaves the other stored value as it was, both ways.
	db, err := serverdb.Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatalf("serverdb.Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	store, err := vulnstore.NewAgentConfigStore(db, func() time.Time { return vulnNow })
	if err != nil {
		t.Fatal(err)
	}
	vuln := &storeVulnAgent{fakeVulnAgent: agentFixture(true), db: db, store: store}
	asst := assistantFixture(true)
	h := newTestHandler(t, ui.Options{PublicOrigin: leaseOrigin, Assistant: asst, VulnAgent: vuln,
		Now: func() time.Time { return vulnNow }}).Handler()

	before, err := store.Get(context.Background())
	if err != nil || !before.LLMEnabled || before.Version != 0 {
		t.Fatalf("stored agent config before any change = %+v, %v", before, err)
	}

	// The assistant switch off: the vulnerability agent row is untouched.
	if code := assistantSave(t, h, assistantBody(func(m map[string]any) { m["enabled"] = false })); code != http.StatusOK {
		t.Fatalf("assistant save = %d", code)
	}
	if len(asst.committed) != 1 || asst.committed[0].Settings.Enabled {
		t.Fatalf("assistant committed %+v", asst.committed)
	}
	if len(vuln.begun)+len(vuln.committed) != 0 {
		t.Fatal("an assistant change reached the vulnerability agent backend")
	}
	after, _ := store.Get(context.Background())
	if after != before {
		t.Fatalf("assistant change altered the stored agent config: %+v (was %+v)", after, before)
	}

	// The vulnerability agent switch off: the assistant's stored setting
	// (off, from above) is untouched.
	body := agentBody(func(m map[string]any) {
		m["llm_enabled"] = false
		m["llm_base_url"] = ""
		m["llm_model"] = "qwen3.5-9b-64k"
		m["base_version"] = 0
	})
	if code := agentSave(t, h, body); code != http.StatusOK {
		t.Fatalf("vulnerability agent save = %d", code)
	}
	stored, _ := store.Get(context.Background())
	if stored.LLMEnabled || stored.Version != 1 {
		t.Fatalf("stored agent config after the switch = %+v, want switch off at version 1", stored)
	}
	if len(asst.committed) != 1 || asst.committed[0].Settings.Enabled || len(asst.begun) != 1 {
		t.Fatalf("a vulnerability agent change reached the assistant backend: committed %+v begun %d", asst.committed, len(asst.begun))
	}

	// And back: the assistant switch on leaves the agent's switch off.
	if code := assistantSave(t, h, assistantBody(nil)); code != http.StatusOK {
		t.Fatalf("assistant save back on = %d", code)
	}
	if stored, _ := store.Get(context.Background()); stored.LLMEnabled || stored.Version != 1 {
		t.Fatalf("assistant switch changed the agent config: %+v", stored)
	}
}

// agentSave begins and commits a vulnerability agent change.
func agentSave(t *testing.T, h http.Handler, body string) int {
	t.Helper()
	code, out := vulnPost(t, h, agentBegin, body)
	if code != http.StatusOK {
		return code
	}
	code, _ = vulnPost(t, h, agentCommit, `{"id":"`+out["id"].(string)+`","assertion":{"id":"cred"}}`)
	return code
}

func TestAssistantSettingsBeginRefusedBeforeChallengeWhenPendingFull(t *testing.T) {
	// maxAssistantPending begun changes fill the table; the next begin is
	// refused before the backend issues a challenge.
	f := assistantFixture(true)
	h := assistantHandler(t, f, nil)
	for i := 0; i < 16; i++ {
		if code, out := vulnPost(t, h, assistantBegin, assistantBody(nil)); code != http.StatusOK {
			t.Fatalf("begin %d = %d %v", i, code, out)
		}
	}
	challenges := f.challenges
	code, out := vulnPost(t, h, assistantBegin, assistantBody(nil))
	if code != http.StatusTooManyRequests {
		t.Fatalf("begin with a full table = %d %v, want 429", code, out)
	}
	if f.challenges != challenges {
		t.Fatalf("backend issued %d challenges for a refused begin", f.challenges-challenges)
	}
}

func TestAssistantSettingsCommitRetriesAfterRefusedAssertion(t *testing.T) {
	// A refused assertion consumes the begun change: the same challenge
	// cannot be retried, but a fresh begin and commit succeed.
	f := assistantFixture(true)
	h := assistantHandler(t, f, nil)
	_, out := vulnPost(t, h, assistantBegin, assistantBody(nil))
	oldID := out["id"].(string)
	f.commitErr = ui.ErrAssistantAssertionRefused
	if code, _ := vulnPost(t, h, assistantCommit, `{"id":"`+oldID+`","assertion":{"id":"bad"}}`); code != http.StatusForbidden {
		t.Fatalf("refused commit = %d, want 403", code)
	}
	f.commitErr = nil
	if code, _ := vulnPost(t, h, assistantCommit, `{"id":"`+oldID+`","assertion":{"id":"good"}}`); code != http.StatusNotFound {
		t.Fatalf("retry on the consumed challenge = %d, want 404", code)
	}
	if code := assistantSave(t, h, assistantBody(nil)); code != http.StatusOK {
		t.Fatalf("fresh begin and commit = %d, want 200", code)
	}
	if len(f.committed) != 1 {
		t.Fatalf("committed %d changes, want 1", len(f.committed))
	}
}

func TestAssistantSettingsBackendErrorMapping(t *testing.T) {
	f := assistantFixture(true)
	h := assistantHandler(t, f, nil)
	for _, tc := range []struct {
		err  error
		want int
	}{
		{ui.ErrAssistantAssertionRefused, http.StatusForbidden},
		{ui.ErrAssistantNotAdmin, http.StatusForbidden},
		{errors.New("audit log /var/lib/nebula/audit.log: disk full"), http.StatusBadGateway},
	} {
		f.commitErr = tc.err
		_, out := vulnPost(t, h, assistantBegin, assistantBody(nil))
		code, out := vulnPost(t, h, assistantCommit, `{"id":"`+out["id"].(string)+`","assertion":{"id":"cred"}}`)
		if code != tc.want || strings.Contains(fmt.Sprint(out), "audit.log") {
			t.Errorf("%v: %d %v, want %d", tc.err, code, out, tc.want)
		}
	}
	f.commitErr = nil
	f.getErr = errors.New("db")
	if code, _ := vulnPost(t, h, assistantBegin, assistantBody(nil)); code != http.StatusBadGateway {
		t.Fatalf("config read error = %d", code)
	}
	if body := getBody(t, h, "/settings"); !strings.Contains(body, "could not be loaded") {
		t.Fatal("page hides the read error")
	}
}

func TestAssistantChangeDigestCoversEveryField(t *testing.T) {
	base := ui.AssistantChange{Settings: serverconfig.AssistantSettings{Enabled: true,
		URL: "http://a/v1", Model: "m", CredentialRef: "ref", AllowPlainHTTP: false,
		SourceAddresses: []string{"10.77.0.0/24"}}}
	seen := map[string]bool{base.Digest(): true}
	for _, mod := range []func(c *ui.AssistantChange){
		func(c *ui.AssistantChange) { c.Settings.Enabled = false },
		func(c *ui.AssistantChange) { c.Settings.URL = "http://b/v1" },
		func(c *ui.AssistantChange) { c.Settings.Model = "n" },
		func(c *ui.AssistantChange) { c.Settings.CredentialRef = "ref2" },
		func(c *ui.AssistantChange) { c.Settings.AllowPlainHTTP = true },
		func(c *ui.AssistantChange) { c.Settings.SourceAddresses = []string{"10.78.0.0/24"} },
		func(c *ui.AssistantChange) { c.URLChanged = true },
	} {
		c := base
		mod(&c)
		d := c.Digest()
		if seen[d] {
			t.Fatalf("digest does not cover %+v", c)
		}
		seen[d] = true
	}
}

func TestAssistantSettingsCSRFThroughMiddleware(t *testing.T) {
	f := assistantFixture(true)
	u := newTestHandler(t, ui.Options{PublicOrigin: leaseOrigin, Assistant: f, Now: func() time.Time { return vulnNow }})
	srv, err := u.Server()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler)
	t.Cleanup(ts.Close)
	for _, tc := range []struct {
		name, origin, ctype string
		want                int
	}{
		{"no origin", "", "application/json", http.StatusForbidden},
		{"foreign origin", "https://evil.example", "application/json", http.StatusForbidden},
		{"form post", leaseOrigin, "application/x-www-form-urlencoded", http.StatusUnsupportedMediaType},
		{"same origin json", leaseOrigin, "application/json", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, ts.URL+assistantBegin, strings.NewReader(assistantBody(nil)))
			req.Header.Set("Content-Type", tc.ctype)
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if res.StatusCode != tc.want {
				t.Errorf("status %d, want %d", res.StatusCode, tc.want)
			}
		})
	}
	if len(f.begun) != 1 {
		t.Errorf("backend saw %d begins, want 1", len(f.begun))
	}
}
