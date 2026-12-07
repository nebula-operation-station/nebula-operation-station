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

// credRefCharProblem is the problem text for a credential reference with a
// character outside the name charset.
const credRefCharProblem = "assistant.credential_ref: may only contain letters, digits and . _ / : -"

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
		// An enabled assistant needs its own URL: ADR 0014 D5 gives it no
		// fallback endpoint (the vulnerability agent's URL is not one).
		{"enabled with an empty url is refused", AssistantSettings{Enabled: true, Model: "qwen3.5-9b-64k"}, []string{"assistant.url: required while the assistant is enabled"}},
		{"enabled with an empty url and an empty model", AssistantSettings{Enabled: true}, []string{"assistant.url: required while the assistant is enabled", "assistant.model: required while the assistant is enabled"}},
		{"http needs allow_plain_http", AssistantSettings{URL: "http://192.168.0.26:11434/v1"}, []string{"assistant.url: plain http requires allow_plain_http"}},
		{"http with allow_plain_http and no credential", AssistantSettings{URL: "http://192.168.0.26:11434/v1", AllowPlainHTTP: true}, nil},
		{"plain http never with a credential", AssistantSettings{URL: "http://192.168.0.26:11434/v1", AllowPlainHTTP: true, CredentialRef: "vault:llm:x"}, []string{"assistant.url: plain http must not be combined with a credential reference"}},
		{"https with a credential", AssistantSettings{URL: "https://192.168.0.26:11434/v1", CredentialRef: "vault:llm:x"}, nil},
		{"model may be empty while disabled", AssistantSettings{Enabled: false}, nil},
		{"source addresses: four are fine", AssistantSettings{SourceAddresses: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}}, nil},
		{"source addresses: the spec's accepted set", AssistantSettings{SourceAddresses: []string{"192.168.22.0/24", "192.168.23.5", "fd00:1::/64", "fd00:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"}}, nil},
		{"source addresses: a /24 IPv4 prefix is the shortest allowed", AssistantSettings{SourceAddresses: []string{"10.0.0.0/24"}}, nil},
		{"source addresses: a /64 IPv6 prefix is the shortest allowed", AssistantSettings{SourceAddresses: []string{"fd00:1::/64"}}, nil},
		{"source addresses: an IPv6 host address is fine", AssistantSettings{SourceAddresses: []string{"::1"}}, nil},
		{"credential ref at the boundary length", AssistantSettings{CredentialRef: strings.Repeat("r", MaxAssistantCredentialRef)}, nil},
		{"credential ref with dots, dashes and slashes is fine", AssistantSettings{CredentialRef: "vault/llm.host_1-a"}, nil},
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
		{"credential ref with a space refused", AssistantSettings{CredentialRef: "vault:llm:my ref"}, []string{credRefCharProblem}},
		{"credential ref with a control character refused", AssistantSettings{CredentialRef: "vault:llm:\x01"}, []string{credRefCharProblem}},
		{"credential ref non-ascii refused", AssistantSettings{CredentialRef: "vault:llm:härte"}, []string{credRefCharProblem}},
		{"credential ref invalid utf-8 refused", AssistantSettings{CredentialRef: "vault:llm:\xff\xfe"}, []string{credRefCharProblem}},
		{"credential ref key-like characters refused", AssistantSettings{CredentialRef: "sk-ab=cd+ef%12"}, []string{credRefCharProblem}},
		{"credential ref with an at sign refused", AssistantSettings{CredentialRef: "vault@llm"}, []string{credRefCharProblem}},
		{"credential ref too long and with a space", AssistantSettings{CredentialRef: strings.Repeat("r", MaxAssistantCredentialRef+1) + " x"}, []string{"assistant.credential_ref: at most 64 bytes", credRefCharProblem}},
		// Source address rules: count, then one case per rule of spec 03.
		{"source addresses: at most four", AssistantSettings{SourceAddresses: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"}}, []string{"assistant.source_addresses: at most 4 addresses"}},
		// Shape: not an address, zone, canonical form, length.
		{"source addresses: not an address", AssistantSettings{SourceAddresses: []string{"10.0.0.1", "nope"}}, []string{"assistant.source_addresses[1]: is not an IP address or CIDR prefix"}},
		{"source addresses: a zone is refused", AssistantSettings{SourceAddresses: []string{"fe80::1%eth0"}}, []string{"assistant.source_addresses[0]: must not carry a zone"}},
		{"source addresses: a zone in a prefix is refused", AssistantSettings{SourceAddresses: []string{"fe80::%eth0/64"}}, []string{"assistant.source_addresses[0]: is not an IP address or CIDR prefix"}},
		{"source addresses: 44 bytes is refused before parsing", AssistantSettings{SourceAddresses: []string{"fd00:ffff:ffff:ffff:ffff:ffff:ffff:ffff/1280"}}, []string{"assistant.source_addresses[0]: is longer than 43 bytes"}},
		{"source addresses: leading space refused", AssistantSettings{SourceAddresses: []string{" 192.168.22.0/24"}}, []string{"assistant.source_addresses[0]: is not an IP address or CIDR prefix"}},
		{"source addresses: leading zero refused", AssistantSettings{SourceAddresses: []string{"192.168.022.0/24"}}, []string{"assistant.source_addresses[0]: is not an IP address or CIDR prefix"}},
		{"source addresses: upper-case IPv6 is not canonical", AssistantSettings{SourceAddresses: []string{"FD00:1::/64"}}, []string{"assistant.source_addresses[0]: is not in canonical form"}},
		{"source addresses: zero group is not canonical", AssistantSettings{SourceAddresses: []string{"fd00:1:0::/64"}}, []string{"assistant.source_addresses[0]: is not in canonical form"}},
		{"source addresses: IPv4-mapped prefix is refused", AssistantSettings{SourceAddresses: []string{"::ffff:192.168.22.0/120"}}, []string{"assistant.source_addresses[0]: is not in canonical form (IPv4-mapped IPv6)"}},
		{"source addresses: IPv4-mapped address is refused", AssistantSettings{SourceAddresses: []string{"::ffff:10.0.0.1"}}, []string{"assistant.source_addresses[0]: is not in canonical form (IPv4-mapped IPv6)"}},
		// Host bits.
		{"source addresses: IPv4 host bits refused", AssistantSettings{SourceAddresses: []string{"192.168.22.1/24"}}, []string{"assistant.source_addresses[0]: has host bits set"}},
		{"source addresses: IPv6 host bits refused", AssistantSettings{SourceAddresses: []string{"fd00:1::1/64"}}, []string{"assistant.source_addresses[0]: has host bits set"}},
		// Prefix minimums.
		{"source addresses: zero IPv4 prefix refused", AssistantSettings{SourceAddresses: []string{"0.0.0.0/0"}}, []string{"assistant.source_addresses[0]: IPv4 prefix shorter than /24"}},
		{"source addresses: zero IPv6 prefix refused", AssistantSettings{SourceAddresses: []string{"::/0"}}, []string{"assistant.source_addresses[0]: IPv6 prefix shorter than /64"}},
		{"source addresses: IPv4 /8 refused", AssistantSettings{SourceAddresses: []string{"10.0.0.0/8"}}, []string{"assistant.source_addresses[0]: IPv4 prefix shorter than /24"}},
		{"source addresses: IPv4 /23 refused", AssistantSettings{SourceAddresses: []string{"192.168.0.0/23"}}, []string{"assistant.source_addresses[0]: IPv4 prefix shorter than /24"}},
		{"source addresses: IPv6 /48 refused", AssistantSettings{SourceAddresses: []string{"fd00:1::/48"}}, []string{"assistant.source_addresses[0]: IPv6 prefix shorter than /64"}},
		{"source addresses: IPv6 /63 refused", AssistantSettings{SourceAddresses: []string{"fd00:1::/63"}}, []string{"assistant.source_addresses[0]: IPv6 prefix shorter than /64"}},
		// Unspecified.
		{"source addresses: 0.0.0.0 is unspecified", AssistantSettings{SourceAddresses: []string{"0.0.0.0"}}, []string{"assistant.source_addresses[0]: is unspecified"}},
		{"source addresses: :: is unspecified", AssistantSettings{SourceAddresses: []string{"::"}}, []string{"assistant.source_addresses[0]: is unspecified"}},
		// Multicast.
		{"source addresses: IPv4 multicast prefix refused", AssistantSettings{SourceAddresses: []string{"224.0.0.0/24"}}, []string{"assistant.source_addresses[0]: is multicast"}},
		{"source addresses: IPv4 multicast address refused", AssistantSettings{SourceAddresses: []string{"239.1.2.3"}}, []string{"assistant.source_addresses[0]: is multicast"}},
		{"source addresses: IPv6 multicast refused", AssistantSettings{SourceAddresses: []string{"ff02::1"}}, []string{"assistant.source_addresses[0]: is multicast"}},
		// Limited broadcast and 0.0.0.0/8.
		{"source addresses: limited broadcast refused", AssistantSettings{SourceAddresses: []string{"255.255.255.255"}}, []string{"assistant.source_addresses[0]: is or contains the limited broadcast address 255.255.255.255"}},
		{"source addresses: prefix containing broadcast refused", AssistantSettings{SourceAddresses: []string{"255.255.255.0/24"}}, []string{"assistant.source_addresses[0]: is or contains the limited broadcast address 255.255.255.255"}},
		{"source addresses: 0.0.0.0/8 prefix refused", AssistantSettings{SourceAddresses: []string{"0.1.2.0/24"}}, []string{"assistant.source_addresses[0]: is inside 0.0.0.0/8"}},
		{"source addresses: 0.0.0.1 refused", AssistantSettings{SourceAddresses: []string{"0.0.0.1"}}, []string{"assistant.source_addresses[0]: is inside 0.0.0.0/8"}},
		// Duplicates and containment.
		{"source addresses: an exact duplicate is refused", AssistantSettings{SourceAddresses: []string{"10.0.0.1", "10.0.0.1"}}, []string{"assistant.source_addresses[1]: duplicates [0]"}},
		{"source addresses: a duplicate prefix is refused", AssistantSettings{SourceAddresses: []string{"192.168.22.0/24", "192.168.22.0/24"}}, []string{"assistant.source_addresses[1]: duplicates [0]"}},
		{"source addresses: host inside a prefix is refused", AssistantSettings{SourceAddresses: []string{"192.168.22.0/24", "192.168.22.5"}}, []string{"assistant.source_addresses[1]: is contained in [0]"}},
		{"source addresses: host inside a prefix, reverse order", AssistantSettings{SourceAddresses: []string{"192.168.22.5", "192.168.22.0/24"}}, []string{"assistant.source_addresses[1]: contains [0]"}},
		{"source addresses: sub-prefix inside a prefix is refused", AssistantSettings{SourceAddresses: []string{"192.168.22.0/24", "192.168.22.128/25"}}, []string{"assistant.source_addresses[1]: is contained in [0]"}},
		{"source addresses: IPv6 host inside a prefix is refused", AssistantSettings{SourceAddresses: []string{"fd00:1::/64", "fd00:1::5"}}, []string{"assistant.source_addresses[1]: is contained in [0]"}},
		{"source addresses: IPv6 host inside a prefix, reverse order", AssistantSettings{SourceAddresses: []string{"fd00:1::5", "fd00:1::/64"}}, []string{"assistant.source_addresses[1]: contains [0]"}},
		{"source addresses: a refused entry does not count as a duplicate", AssistantSettings{SourceAddresses: []string{"0.0.0.0", "0.0.0.0"}}, []string{"assistant.source_addresses[0]: is unspecified", "assistant.source_addresses[1]: is unspecified"}},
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
