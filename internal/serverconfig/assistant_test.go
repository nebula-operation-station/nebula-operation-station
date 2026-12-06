// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Tests for the help assistant's LLM settings model (ADR 0014 D5,
// autopilot ha02 / AS-08): defaults (enabled false), the validation
// table, CopyFromVulnAgent leaving both enable switches untouched, and
// the load/save round trip of the "assistant" section of server.json.

package serverconfig

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/vulnstore"
)

// TestAssistantDefaultsEnabledFalse: the assistant is off unless the
// admin switches it on (ADR 0014 D5).
func TestAssistantDefaultsEnabledFalse(t *testing.T) {
	cfg, err := Parse([]byte(validJSON))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Assistant.Enabled {
		t.Error("Assistant.Enabled = true by default, want false")
	}
	if !reflect.DeepEqual(cfg.Assistant, AssistantSettings{}) {
		t.Errorf("default Assistant = %+v, want the zero value", cfg.Assistant)
	}
}

// assistantValid is a settings value that passes every rule.
func assistantValid() AssistantSettings {
	return AssistantSettings{
		URL:             "https://192.168.0.26:11434/v1",
		Model:           "qwen3.5-9b-64k",
		CredentialRef:   "vault:llm:hermes",
		AllowPlainHTTP:  false,
		Enabled:         true,
		SourceAddresses: []string{"192.168.0.5", "10.0.0.5"},
	}
}

func TestAssistantValidation(t *testing.T) {
	tests := []struct {
		name     string
		settings AssistantSettings
		// wantProblem is a substring the problems must contain, or ""
		// when the settings must be valid.
		wantProblem string
	}{
		{"valid https", assistantValid(), ""},
		{"valid disabled with empty url and model", AssistantSettings{}, ""},
		{"disabled may keep an empty model", AssistantSettings{Enabled: false}, ""},
		{"scheme must be http or https", AssistantSettings{URL: "ftp://192.168.0.26/v1"}, "scheme"},
		{"no scheme", AssistantSettings{URL: "192.168.0.26:11434/v1"}, "scheme"},
		{"http needs allow_plain_http", AssistantSettings{URL: "http://192.168.0.26:11434/v1"}, "allow_plain_http"},
		{"http with allow_plain_http and no credential", AssistantSettings{URL: "http://192.168.0.26:11434/v1", AllowPlainHTTP: true}, ""},
		{"plain http never with a credential", AssistantSettings{URL: "http://192.168.0.26:11434/v1", AllowPlainHTTP: true, CredentialRef: "vault:llm:x"}, "credential"},
		{"https with a credential", AssistantSettings{URL: "https://192.168.0.26:11434/v1", CredentialRef: "vault:llm:x"}, ""},
		{"userinfo refused", AssistantSettings{URL: "https://user:pw@192.168.0.26/v1"}, "userinfo"},
		{"query refused", AssistantSettings{URL: "https://192.168.0.26/v1?a=b"}, "query"},
		{"model required while enabled", AssistantSettings{Enabled: true, URL: "https://192.168.0.26/v1"}, "model"},
		{"model may be empty while disabled", AssistantSettings{Enabled: false}, ""},
		{"model with a space refused", AssistantSettings{Enabled: true, Model: "qwen 3.5", URL: "https://192.168.0.26/v1"}, "model"},
		{"model too long", AssistantSettings{Enabled: true, Model: strings.Repeat("m", MaxAssistantModel+1), URL: "https://192.168.0.26/v1"}, "model"},
		{"url too long", AssistantSettings{URL: "https://192.168.0.26/v1/" + strings.Repeat("a", MaxAssistantURL)}, "url"},
		{"source addresses: at most four", AssistantSettings{SourceAddresses: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"}}, "source_addresses"},
		{"source addresses: four are fine", AssistantSettings{SourceAddresses: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}}, ""},
		{"source addresses: not an address", AssistantSettings{SourceAddresses: []string{"10.0.0.1", "nope"}}, "source_addresses"},
		{"source addresses: a zone is refused", AssistantSettings{SourceAddresses: []string{"fe80::1%eth0"}}, "source_addresses"},
		{"source addresses: a prefix is refused", AssistantSettings{SourceAddresses: []string{"10.0.0.0/24"}}, "source_addresses"},
		{"source addresses: v4-in-v6 is fine", AssistantSettings{SourceAddresses: []string{"::ffff:10.0.0.1"}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			problems := tt.settings.Problems()
			joined := strings.Join(problems, "; ")
			if tt.wantProblem == "" {
				if len(problems) != 0 {
					t.Fatalf("Problems() = %v, want none", problems)
				}
				return
			}
			if !strings.Contains(joined, tt.wantProblem) {
				t.Fatalf("Problems() = %v, want a problem mentioning %q", problems, tt.wantProblem)
			}
		})
	}
}

// TestAssistantURLQueryIsRefused checks the query case the table above
// cannot express as a substring: a query or fragment in the URL is a
// problem whatever the substring says.
func TestAssistantURLQueryIsRefused(t *testing.T) {
	s := assistantValid()
	s.URL = "https://192.168.0.26/v1?a=b"
	if problems := s.Problems(); len(problems) == 0 {
		t.Fatal("a URL with a query must be refused")
	}
	s.URL = "https://192.168.0.26/v1#f"
	if problems := s.Problems(); len(problems) == 0 {
		t.Fatal("a URL with a fragment must be refused")
	}
}

// TestCopyFromVulnAgentLeavesBothSwitchesUntouched: the copy takes the
// URL and the model of the vulnerability agent's settings and never
// changes the Enabled switch of either side (ADR 0014 D5).
func TestCopyFromVulnAgentLeavesBothSwitchesUntouched(t *testing.T) {
	vuln := vulnstore.AgentSettings{
		LLMEnabled: true,
		LLMBaseURL: "http://192.168.0.26:11434/v1",
		LLMModel:   "qwen3.5-9b-64k",
		Language:   vulnstore.AgentLanguageDE,
	}
	assistant := AssistantSettings{
		Enabled:         false,
		CredentialRef:   "vault:llm:assistant",
		AllowPlainHTTP:  true,
		SourceAddresses: []string{"10.0.0.1"},
	}
	got := assistant.CopyFromVulnAgent(vuln)
	if got.Enabled {
		t.Error("CopyFromVulnAgent changed the assistant switch to true")
	}
	if !vuln.LLMEnabled {
		t.Error("CopyFromVulnAgent changed the vulnerability agent switch")
	}
	if got.URL != vuln.LLMBaseURL || got.Model != vuln.LLMModel {
		t.Errorf("copy = %+v, want URL %q and model %q", got, vuln.LLMBaseURL, vuln.LLMModel)
	}
	// The vulnerability agent settings carry no credential reference and
	// no plain-HTTP switch, so the copy keeps the assistant's own values.
	if got.CredentialRef != assistant.CredentialRef || got.AllowPlainHTTP != assistant.AllowPlainHTTP {
		t.Errorf("copy = %+v, want credential ref %q and allow_plain_http %v", got, assistant.CredentialRef, assistant.AllowPlainHTTP)
	}
	if !slicesEqual(got.SourceAddresses, assistant.SourceAddresses) {
		t.Errorf("copy source addresses = %v, want %v", got.SourceAddresses, assistant.SourceAddresses)
	}
	// The other direction: an enabled assistant stays enabled, the vuln
	// switch stays as it is.
	assistant.Enabled = true
	vuln.LLMEnabled = false
	got = assistant.CopyFromVulnAgent(vuln)
	if !got.Enabled || vuln.LLMEnabled {
		t.Errorf("switches not independent: assistant %v, vuln %v", got.Enabled, vuln.LLMEnabled)
	}
}

// TestAssistantLoadSaveRoundTrip: the "assistant" section survives a
// load/save cycle of server.json.
func TestAssistantLoadSaveRoundTrip(t *testing.T) {
	in := AssistantSettings{
		URL:             "https://192.168.0.26:11434/v1",
		Model:           "qwen3.5-9b-64k",
		CredentialRef:   "vault:llm:assistant",
		AllowPlainHTTP:  true,
		Enabled:         true,
		SourceAddresses: []string{"192.168.0.5", "::1"},
	}
	doc := map[string]any{}
	if err := json.Unmarshal([]byte(validJSON), &doc); err != nil {
		t.Fatal(err)
	}
	doc["assistant"] = in
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.Assistant, in) {
		t.Errorf("round trip: got %+v, want %+v", cfg.Assistant, in)
	}
	// Saving again and loading again keeps the value.
	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg2, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg2.Assistant, in) {
		t.Errorf("second round trip: got %+v, want %+v", cfg2.Assistant, in)
	}
	// An invalid assistant section is refused by the whole config.
	doc["assistant"] = AssistantSettings{URL: "ftp://x/v1"}
	data, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(data); err == nil {
		t.Fatal("Parse accepted an assistant section with a bad URL")
	}
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
