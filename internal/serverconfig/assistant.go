// SPDX-License-Identifier: AGPL-3.0-or-later

package serverconfig

// Help assistant LLM settings (ADR 0014 D5, docs/implementation/help-
// assistant.md row AS-08). The model mirrors the vulnerability agent's
// LLM settings of va09 (internal/vulnstore/agentcfg.go): the same
// fields. The URL and model rules and their bounds come from that package
// itself — vulnstore.ValidateAgentLLMURL, vulnstore.MaxAgentLLMURL and
// vulnstore.MaxAgentLLMModel — not from copies here, with deliberate
// differences that the ADR fixes:
//
//   - the assistant's Enabled switch defaults to false (the vulnerability
//     agent defaults to true), and the two switches never affect each
//     other: disabling one leaves the other untouched;
//   - the settings carry only a credential reference, never the credential
//     itself, and a plain-HTTP URL is refused whenever a credential
//     reference is set.

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"

	"github.com/nebula-operation-station/nebula-operation-station/internal/vulnstore"
)

const (
	// MaxAssistantCredentialRef bounds the credential reference in
	// bytes; the executor's credential references carry the same bound
	// (internal/executordb: at most 64 bytes). A reference is not a
	// secret, so its charset rule is the one the URL and model rules
	// apply: printable ASCII without spaces.
	MaxAssistantCredentialRef = 64
	// MaxAssistantSourceAddresses bounds the NOS source addresses the
	// assistant may present with --from (ADR 0014 Q6: at most four).
	MaxAssistantSourceAddresses = 4
)

// AssistantSettings are the LLM settings of the advisory help assistant
// (ADR 0014 D5, AS-08): the base URL of the OpenAI-compatible endpoint,
// the model name, a reference to the stored credential, the plain-HTTP
// switch, the assistant's own enable switch and the NOS source addresses
// it presents with --from. The zero value is the default: the assistant
// is off, nothing is configured. The settings are validated as a whole by
// Config.Validate; the credential itself never lives here.
type AssistantSettings struct {
	// URL is the OpenAI-compatible base URL of the assistant's LLM, e.g.
	// "https://192.168.0.26:11434/v1". Empty means no endpoint is set;
	// like the vulnerability agent's settings, an empty URL is valid even
	// while the settings are enabled, and the consumer's own configuration
	// then wins. See Problems for the rules.
	URL string `json:"url"`
	// Model is the model name the assistant asks for. It must not be
	// empty while Enabled is true.
	Model string `json:"model"`
	// CredentialRef is a reference to the stored credential (for example
	// a vault path), never the credential itself. Empty means no
	// credential is configured; otherwise at most
	// MaxAssistantCredentialRef bytes of printable ASCII without spaces.
	// A plain-HTTP URL is refused together with a credential reference.
	CredentialRef string `json:"credential_ref,omitempty"`
	// AllowPlainHTTP permits an http:// URL. Like the ops agent's
	// setting of the same name (ADR 0016), it is off by default and only
	// for a lab network that has no TLS endpoint.
	AllowPlainHTTP bool `json:"allow_plain_http"`
	// Enabled turns the assistant on. Default false: the admin switches
	// it on deliberately. The switch is independent of the vulnerability
	// agent's LLMEnabled (ADR 0014 D5).
	Enabled bool `json:"enabled"`
	// SourceAddresses are the NOS source addresses the assistant presents
	// with --from (ADR 0014 Q6: admin-set, never inferred, at most
	// MaxAssistantSourceAddresses of them). Each entry is a bare IP
	// address, validated with net/netip; duplicates are refused after
	// canonicalising with netip.Addr.Unmap.
	SourceAddresses []string `json:"source_addresses,omitempty"`
}

// Problems lists every problem with the assistant settings, one string
// per problem, in the style of the other section validators of this
// package. An empty result means the settings are valid.
func (a AssistantSettings) Problems() []string {
	var problems []string
	problems = append(problems, a.urlProblems()...)
	problems = append(problems, a.modelProblems()...)
	problems = append(problems, a.credentialRefProblems()...)
	problems = append(problems, a.sourceAddressProblems()...)
	return problems
}

// urlProblems validates the base URL. Empty is allowed — exactly like the
// vulnerability agent's settings, where an empty URL is valid even while
// the agent is enabled and the agent's own configuration then wins; the
// assistant does the same, so an empty URL is fine while the assistant is
// enabled too. Otherwise the vulnerability agent's rules apply verbatim
// (vulnstore.ValidateAgentLLMURL): at most vulnstore.MaxAgentLLMURL
// bytes, printable ASCII without spaces or backslashes, no userinfo,
// query or fragment, an absolute http or https URL with a host and an
// optional port of 1-65535. On top of that, the assistant's own rules:
// plain HTTP needs AllowPlainHTTP and is never combined with a
// CredentialRef.
func (a AssistantSettings) urlProblems() []string {
	if a.URL == "" {
		return nil
	}
	var problems []string
	if err := vulnstore.ValidateAgentLLMURL(a.URL); err != nil {
		return append(problems, err.Error())
	}
	// The shared validator passed, so the URL parsed and its scheme is
	// http or https; only the assistant's own plain-HTTP rules follow.
	if u, err := url.Parse(a.URL); err == nil && u.Scheme == "http" {
		if !a.AllowPlainHTTP {
			problems = append(problems, "assistant.url: plain http requires allow_plain_http")
		}
		if a.CredentialRef != "" {
			problems = append(problems, "assistant.url: plain http must not be combined with a credential reference")
		}
	}
	return problems
}

// modelProblems validates the model name: empty while the assistant is
// disabled, otherwise at most vulnstore.MaxAgentLLMModel bytes of
// printable ASCII without spaces. The bound is the vulnerability agent's
// (vulnstore.MaxAgentLLMModel); its charset rule lives in the unexported
// vulnstore.validateAgentModel, so the check stays local but uses the
// shared bound.
func (a AssistantSettings) modelProblems() []string {
	if a.Model == "" {
		if a.Enabled {
			return []string{"assistant.model: required while the assistant is enabled"}
		}
		return nil
	}
	if len(a.Model) > vulnstore.MaxAgentLLMModel {
		return []string{fmt.Sprintf("assistant.model: at most %d bytes", vulnstore.MaxAgentLLMModel)}
	}
	if !isPrintableASCII(a.Model) {
		return []string{"assistant.model: must be printable ASCII without spaces"}
	}
	return nil
}

// credentialRefProblems validates the credential reference: empty means
// no credential is configured; otherwise at most
// MaxAssistantCredentialRef bytes of printable ASCII without spaces —
// the same charset rule the vulnerability agent's URL and model rules
// apply. The problem texts are fixed; the value itself never appears in
// one (a reference must stay a short, fixed-shape token, and secrets
// never appear in problems, errors or logs).
func (a AssistantSettings) credentialRefProblems() []string {
	if a.CredentialRef == "" {
		return nil
	}
	var problems []string
	if len(a.CredentialRef) > MaxAssistantCredentialRef {
		problems = append(problems, fmt.Sprintf("assistant.credential_ref: at most %d bytes", MaxAssistantCredentialRef))
	}
	if !isPrintableASCII(a.CredentialRef) {
		problems = append(problems, "assistant.credential_ref: must be printable ASCII without spaces")
	}
	return problems
}

// sourceAddressProblems validates the NOS source addresses (ADR 0014 Q6):
// at most MaxAssistantSourceAddresses of them, each a bare IP address
// parsed with net/netip; a zone ID and a network prefix are refused.
// Every address is canonicalised with netip.Addr.Unmap for the duplicate
// check, so "10.0.0.1" plus "::ffff:10.0.0.1" is refused as a duplicate.
func (a AssistantSettings) sourceAddressProblems() []string {
	if len(a.SourceAddresses) > MaxAssistantSourceAddresses {
		return []string{fmt.Sprintf("assistant.source_addresses: at most %d addresses", MaxAssistantSourceAddresses)}
	}
	var problems []string
	seen := make(map[netip.Addr]int, len(a.SourceAddresses))
	for i, s := range a.SourceAddresses {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			problems = append(problems, fmt.Sprintf("assistant.source_addresses[%d]: is not an IP address", i))
			continue
		}
		if addr.Zone() != "" {
			problems = append(problems, fmt.Sprintf("assistant.source_addresses[%d]: must not carry a zone", i))
		}
		addr = addr.Unmap()
		if first, dup := seen[addr]; dup {
			problems = append(problems, fmt.Sprintf("assistant.source_addresses[%d]: duplicates [%d]", i, first))
			continue
		}
		seen[addr] = i
	}
	return problems
}

// CopyFromVulnAgent returns the assistant settings seeded from the
// vulnerability agent's LLM settings (ADR 0014 D5: the assistant has its
// own values, and the settings page offers a "copy from the vulnerability
// agent" button). It copies the URL and the model. The vulnerability
// agent's server-side settings carry no credential reference and no
// plain-HTTP switch (the vulnerability agent's LLM API key stays on the
// agent host), so the copy keeps the assistant's own CredentialRef and
// AllowPlainHTTP. The Enabled switch of the assistant and the LLMEnabled
// switch of the vulnerability agent are never touched: the two switches
// are independent (ADR 0014 D5). The source addresses are the assistant's
// own and are copied by value, not shared.
func (a AssistantSettings) CopyFromVulnAgent(v vulnstore.AgentSettings) AssistantSettings {
	out := a
	out.URL = v.LLMBaseURL
	out.Model = v.LLMModel
	out.SourceAddresses = slices.Clone(a.SourceAddresses)
	return out
}

// isPrintableASCII reports whether s consists only of printable ASCII
// characters without spaces: the same rule the vulnerability agent's URL
// and model validators apply (internal/vulnstore).
func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}
