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
	"strings"

	"github.com/nebula-operation-station/nebula-operation-station/internal/vulnstore"
)

const (
	// MaxAssistantCredentialRef bounds the credential reference in bytes.
	// A reference is a name (ADR 0014 D5, spec 03 settings row), never the
	// credential: see assistantCredentialRefChar for its charset.
	MaxAssistantCredentialRef = 64
	// MaxAssistantSourceAddresses bounds the NOS source addresses the
	// assistant may present with --from (ADR 0014 Q6: at most four).
	MaxAssistantSourceAddresses = 4
	// MaxAssistantSourceAddressLen bounds one source address entry in
	// bytes; it is checked before parsing (spec 03, NOS source addresses:
	// 43 bytes, enough for a full IPv6 address with a /128 prefix).
	MaxAssistantSourceAddressLen = 43
	// MinSourcePrefixIPv4 is the shortest IPv4 prefix a NOS source
	// address entry may use (spec 03: /24). Single addresses are /32.
	MinSourcePrefixIPv4 = 24
	// MinSourcePrefixIPv6 is the shortest IPv6 prefix a NOS source
	// address entry may use (spec 03: /64). Single addresses are /128.
	MinSourcePrefixIPv6 = 64
)

var (
	// ipv4ThisNetwork is 0.0.0.0/8, which no NOS source address may touch.
	ipv4ThisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	// ipv4LimitedBroadcast is 255.255.255.255.
	ipv4LimitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})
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
	// "https://192.168.0.26:11434/v1". Empty means no endpoint is set and
	// is refused while Enabled is true: the assistant has no fallback
	// endpoint of its own (ADR 0014 D5). See Problems for the rules.
	URL string `json:"url"`
	// Model is the model name the assistant asks for. It must not be
	// empty while Enabled is true.
	Model string `json:"model"`
	// CredentialRef is a reference to the stored credential (for example
	// a vault path), never the credential itself. Empty means no
	// credential is configured; otherwise at most
	// MaxAssistantCredentialRef bytes from the name charset (see
	// assistantCredentialRefChar). A plain-HTTP URL is refused together
	// with a credential reference.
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
	// MaxAssistantSourceAddresses of them). Each entry is a single IP
	// address or a CIDR prefix in canonical form; the rules are in
	// sourceAddressProblems.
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

// urlProblems validates the base URL. Empty is allowed only while the
// assistant is disabled: ADR 0014 D5 gives the assistant its own endpoint
// and no fallback, so an enabled assistant without a URL has no endpoint
// and is refused. Otherwise the vulnerability agent's rules apply verbatim
// (vulnstore.ValidateAgentLLMURL): at most vulnstore.MaxAgentLLMURL
// bytes, printable ASCII without spaces or backslashes, no userinfo,
// query or fragment, an absolute http or https URL with a host and an
// optional port of 1-65535. On top of that, the assistant's own rules:
// plain HTTP needs AllowPlainHTTP and is never combined with a
// CredentialRef.
func (a AssistantSettings) urlProblems() []string {
	if a.URL == "" {
		if a.Enabled {
			return []string{"assistant.url: required while the assistant is enabled"}
		}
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
// MaxAssistantCredentialRef bytes, each from the name charset
// (assistantCredentialRefChar). A key pasted by mistake usually carries
// characters such as '=', '+' or '%', which the charset refuses. The
// problem texts are fixed; the value itself never appears in one (secrets
// never appear in problems, errors or logs).
func (a AssistantSettings) credentialRefProblems() []string {
	if a.CredentialRef == "" {
		return nil
	}
	var problems []string
	if len(a.CredentialRef) > MaxAssistantCredentialRef {
		problems = append(problems, fmt.Sprintf("assistant.credential_ref: at most %d bytes", MaxAssistantCredentialRef))
	}
	for i := 0; i < len(a.CredentialRef); i++ {
		if !assistantCredentialRefChar(a.CredentialRef[i]) {
			problems = append(problems, "assistant.credential_ref: may only contain letters, digits and . _ / : -")
			break
		}
	}
	return problems
}

// assistantCredentialRefChar reports whether c may appear in a credential
// reference: ASCII letters, digits and the separators . _ / : -. That
// covers vault-style names such as "vault:llm:assistant" and excludes
// spaces, control characters, non-ASCII bytes and key-like characters.
func assistantCredentialRefChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	case c == '.', c == '_', c == '/', c == ':', c == '-':
		return true
	}
	return false
}

// sourceAddressProblems validates the NOS source addresses (ADR 0014 Q6,
// spec 03 "NOS source addresses"): at most MaxAssistantSourceAddresses
// entries. Each entry is checked by checkSourceAddress, which applies the
// per-entry rules. Entries that pass are then compared with the earlier
// valid entries: an exact duplicate, or one entry contained in another, is
// refused. A refused entry does not take part in the later comparisons.
// Every problem names the entry index and the rule.
func (a AssistantSettings) sourceAddressProblems() []string {
	if len(a.SourceAddresses) > MaxAssistantSourceAddresses {
		return []string{fmt.Sprintf("assistant.source_addresses: at most %d addresses", MaxAssistantSourceAddresses)}
	}
	var problems []string
	type accepted struct {
		prefix netip.Prefix
		index  int
	}
	var ok []accepted
	for i, s := range a.SourceAddresses {
		p, rule := checkSourceAddress(s)
		if rule != "" {
			problems = append(problems, fmt.Sprintf("assistant.source_addresses[%d]: %s", i, rule))
			continue
		}
		dup := false
		for _, q := range ok {
			switch {
			case q.prefix == p:
				problems = append(problems, fmt.Sprintf("assistant.source_addresses[%d]: duplicates [%d]", i, q.index))
			case q.prefix.Overlaps(p) && q.prefix.Bits() <= p.Bits():
				problems = append(problems, fmt.Sprintf("assistant.source_addresses[%d]: is contained in [%d]", i, q.index))
			case q.prefix.Overlaps(p):
				problems = append(problems, fmt.Sprintf("assistant.source_addresses[%d]: contains [%d]", i, q.index))
			default:
				continue
			}
			dup = true
			break
		}
		if !dup {
			ok = append(ok, accepted{prefix: p, index: i})
		}
	}
	return problems
}

// checkSourceAddress applies the per-entry rules of spec 03 to one NOS
// source address entry, which is a single IP address or a CIDR prefix. It
// returns the entry as a prefix (a single address becomes a /32 or /128)
// and the first broken rule, or an empty rule when the entry is valid. The
// rule text does not repeat the entry; the caller adds the index.
//
// The rules, in order: at most MaxAssistantSourceAddressLen bytes (checked
// before parsing); parseable by net/netip; no zone; canonical form (the
// text must equal netip's own rendering, which refuses leading zeros,
// upper-case hex, non-canonical zero compression and IPv4-mapped IPv6);
// no host bits; the prefix length minimum; not unspecified; not multicast;
// not inside 0.0.0.0/8; not the limited broadcast address 255.255.255.255
// and not a prefix that contains it. The duplicate and containment checks
// run in sourceAddressProblems.
func checkSourceAddress(s string) (netip.Prefix, string) {
	if len(s) > MaxAssistantSourceAddressLen {
		return netip.Prefix{}, fmt.Sprintf("is longer than %d bytes", MaxAssistantSourceAddressLen)
	}
	isPrefix := strings.Contains(s, "/")
	var p netip.Prefix
	if isPrefix {
		pp, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, "is not an IP address or CIDR prefix"
		}
		p = pp
	} else {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, "is not an IP address or CIDR prefix"
		}
		// Checked here, before PrefixFrom: it drops the zone.
		if addr.Zone() != "" {
			return netip.Prefix{}, "must not carry a zone"
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	if p.Addr().Zone() != "" {
		return netip.Prefix{}, "must not carry a zone"
	}
	// Canonical form: the text must equal netip's rendering. This refuses
	// IPv4-mapped IPv6 ("::ffff:10.0.0.1" renders the same, so it is refused
	// explicitly), upper-case hex and any other non-canonical spelling.
	if p.Addr().Is4In6() {
		return netip.Prefix{}, "is not in canonical form (IPv4-mapped IPv6)"
	}
	want := p.Addr().String()
	if isPrefix {
		want = p.String()
	}
	if s != want {
		return netip.Prefix{}, "is not in canonical form"
	}
	if isPrefix && p.Masked() != p {
		return netip.Prefix{}, "has host bits set"
	}
	if p.Addr().Is4() && p.Bits() < MinSourcePrefixIPv4 {
		return netip.Prefix{}, fmt.Sprintf("IPv4 prefix shorter than /%d", MinSourcePrefixIPv4)
	}
	if p.Addr().Is6() && p.Bits() < MinSourcePrefixIPv6 {
		return netip.Prefix{}, fmt.Sprintf("IPv6 prefix shorter than /%d", MinSourcePrefixIPv6)
	}
	if p.Contains(netip.IPv4Unspecified()) || p.Contains(netip.IPv6Unspecified()) {
		return netip.Prefix{}, "is unspecified"
	}
	if p.Addr().IsMulticast() {
		return netip.Prefix{}, "is multicast"
	}
	if ipv4ThisNetwork.Overlaps(p) {
		return netip.Prefix{}, "is inside 0.0.0.0/8"
	}
	if p.Contains(ipv4LimitedBroadcast) {
		return netip.Prefix{}, "is or contains the limited broadcast address 255.255.255.255"
	}
	return p, ""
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
