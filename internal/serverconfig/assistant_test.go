// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Tests for the help assistant's LLM settings model (ADR 0014 D5,
// autopilot ha02 / AS-08): defaults (enabled false), the validation
// table with exact problem texts, CopyFromVulnAgent leaving both enable
// switches untouched, and the load/save round trip of the "assistant"
// section of server.json.

package serverconfig

import (
	"encoding/json"
	"reflect"
	"slices"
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

// TestAssistantValidation pins every rule with its exact problem text.
// The URL and model rules come from vulnstore (MaxAgentLLMURL,
// MaxAgentLLMModel, ValidateAgentLLMURL), so their problem texts are the
// vulnerability agent's; the assistant's own rules (plain HTTP, the model
// requirement, the credential reference, the source addresses) use the
// "assistant.<field>:" style of this package.
func TestAssistantValidation(t *testing.T) {
	tests := []struct {
		name         string
		settings     AssistantSettings
		wantProblems []string
	}{
		// Valid settings.
		{"valid https", assistantValid(), nil},
		{"valid disabled with empty url and model", AssistantSettings{}, nil},
		{"disabled may keep an empty model", AssistantSettings{Enabled: false}, nil},
		// An empty URL is valid even while the settings are enabled —
		// exactly like the vulnerability agent's settings, where the
		// empty URL leaves the agent's own configuration in charge.
		{"enabled with an empty url is fine, like the vuln agent", AssistantSettings{Enabled: true, Model: "qwen3.5-9b-64k"}, nil},
		{"http needs allow_plain_http", AssistantSettings{URL: "http://192.168.0.26:11434/v1"}, []string{"assistant.url: plain http requires allow_plain_http"}},
		{"http with allow_plain_http and no credential", AssistantSettings{URL: "http://192.168.0.26:11434/v1", AllowPlainHTTP: true}, nil},
		{"plain http never with a credential", AssistantSettings{URL: "http://192.168.0.26:11434/v1", AllowPlainHTTP: true, CredentialRef: "vault:llm:x"}, []string{"assistant.url: plain http must not be combined with a credential reference"}},
		{"https with a credential", AssistantSettings{URL: "https://192.168.0.26:11434/v1", CredentialRef: "vault:llm:x"}, nil},
		{"model may be empty while disabled", AssistantSettings{Enabled: false}, nil},
		{"source addresses: four are fine", AssistantSettings{SourceAddresses: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}}, nil},
		{"source addresses: v4-in-v6 is fine", AssistantSettings{SourceAddresses: []string{"::ffff:10.0.0.1"}}, nil},
		{"credential ref at the boundary length", AssistantSettings{CredentialRef: strings.Repeat("r", MaxAssistantCredentialRef)}, nil},
		// URL rules (vulnstore.ValidateAgentLLMURL).
		{"scheme must be http or https", AssistantSettings{URL: "ftp://192.168.0.26/v1"}, []string{"llm base url: scheme must be http or https: invalid input"}},
		{"no scheme", AssistantSettings{URL: "192.168.0.26:11434/v1"}, []string{"llm base url: does not parse: invalid input"}},
		{"userinfo refused", AssistantSettings{URL: "https://user:pw@192.168.0.26/v1"}, []string{"llm base url: userinfo, query or fragment: invalid input"}},
		{"query refused", AssistantSettings{URL: "https://192.168.0.26/v1?a=b"}, []string{"llm base url: userinfo, query or fragment: invalid input"}},
		{"fragment refused", AssistantSettings{URL: "https://192.168.0.26/v1#f"}, []string{"llm base url: userinfo, query or fragment: invalid input"}},
		{"backslash refused", AssistantSettings{URL: "https://192.168.0.26\\v1"}, []string{"llm base url: not printable ASCII: invalid input"}},
		{"non-ascii url refused", AssistantSettings{URL: "https://192.168.0.26/mödel"}, []string{"llm base url: not printable ASCII: invalid input"}},
		{"control character in url refused", AssistantSettings{URL: "https://192.168.0.26\x01/v1"}, []string{"llm base url: not printable ASCII: invalid input"}},
		{"port 0 refused", AssistantSettings{URL: "https://192.168.0.26:0/v1"}, []string{"llm base url: bad port: invalid input"}},
		{"port 65536 refused", AssistantSettings{URL: "https://192.168.0.26:65536/v1"}, []string{"llm base url: bad port: invalid input"}},
		{"non-numeric port refused", AssistantSettings{URL: "https://192.168.0.26:port/v1"}, []string{"llm base url: does not parse: invalid input"}},
		{"missing host refused", AssistantSettings{URL: "https:///v1"}, []string{"llm base url: needs a host and no userinfo, query or fragment: invalid input"}},
		{"url too long", AssistantSettings{URL: "https://192.168.0.26/v1/" + strings.Repeat("a", vulnstore.MaxAgentLLMURL)}, []string{"llm base url longer than 512 bytes: invalid input"}},
		// Model rules.
		{"model required while enabled", AssistantSettings{Enabled: true, URL: "https://192.168.0.26/v1"}, []string{"assistant.model: required while the assistant is enabled"}},
		{"model with a space refused", AssistantSettings{Enabled: true, Model: "qwen 3.5", URL: "https://192.168.0.26/v1"}, []string{"assistant.model: must be printable ASCII without spaces"}},
		{"non-ascii model refused", AssistantSettings{Enabled: true, Model: "qwen3.5-härte", URL: "https://192.168.0.26/v1"}, []string{"assistant.model: must be printable ASCII without spaces"}},
		{"model too long", AssistantSettings{Enabled: true, Model: strings.Repeat("m", vulnstore.MaxAgentLLMModel+1), URL: "https://192.168.0.26/v1"}, []string{"assistant.model: at most 128 bytes"}},
		// Credential reference rules.
		{"credential ref one over the bound", AssistantSettings{CredentialRef: strings.Repeat("r", MaxAssistantCredentialRef+1)}, []string{"assistant.credential_ref: at most 64 bytes"}},
		{"credential ref with a space refused", AssistantSettings{CredentialRef: "vault:llm:my ref"}, []string{"assistant.credential_ref: must be printable ASCII without spaces"}},
		{"credential ref with a control character refused", AssistantSettings{CredentialRef: "vault:llm:\x01"}, []string{"assistant.credential_ref: must be printable ASCII without spaces"}},
		{"credential ref non-ascii refused", AssistantSettings{CredentialRef: "vault:llm:härte"}, []string{"assistant.credential_ref: must be printable ASCII without spaces"}},
		{"credential ref invalid utf-8 refused", AssistantSettings{CredentialRef: "vault:llm:\xff\xfe"}, []string{"assistant.credential_ref: must be printable ASCII without spaces"}},
		{"credential ref too long and with a space", AssistantSettings{CredentialRef: strings.Repeat("r", MaxAssistantCredentialRef+1) + " x"}, []string{"assistant.credential_ref: at most 64 bytes", "assistant.credential_ref: must be printable ASCII without spaces"}},
		// Source address rules.
		{"source addresses: at most four", AssistantSettings{SourceAddresses: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"}}, []string{"assistant.source_addresses: at most 4 addresses"}},
		{"source addresses: not an address", AssistantSettings{SourceAddresses: []string{"10.0.0.1", "nope"}}, []string{"assistant.source_addresses[1]: is not an IP address"}},
		{"source addresses: a zone is refused", AssistantSettings{SourceAddresses: []string{"fe80::1%eth0"}}, []string{"assistant.source_addresses[0]: must not carry a zone"}},
		{"source addresses: a prefix is refused", AssistantSettings{SourceAddresses: []string{"10.0.0.0/24"}}, []string{"assistant.source_addresses[0]: is not an IP address"}},
		{"source addresses: v4-in-v6 duplicates the plain form", AssistantSettings{SourceAddresses: []string{"10.0.0.1", "::ffff:10.0.0.1"}}, []string{"assistant.source_addresses[1]: duplicates [0]"}},
		{"source addresses: the reverse order is a duplicate too", AssistantSettings{SourceAddresses: []string{"::ffff:10.0.0.1", "10.0.0.1"}}, []string{"assistant.source_addresses[1]: duplicates [0]"}},
		{"source addresses: an exact duplicate is refused", AssistantSettings{SourceAddresses: []string{"10.0.0.1", "10.0.0.1"}}, []string{"assistant.source_addresses[1]: duplicates [0]"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			problems := tt.settings.Problems()
			if !slices.Equal(problems, tt.wantProblems) {
				t.Fatalf("Problems() = %q, want %q", problems, tt.wantProblems)
			}
		})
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
