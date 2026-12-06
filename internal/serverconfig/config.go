// SPDX-License-Identifier: AGPL-3.0-or-later

// Package serverconfig loads and validates the nebula-server configuration
// from a JSON file, with command-line flags that override the file, and
// provides a structured JSON logger that never logs secrets.
package serverconfig

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/nebula-operation-station/nebula-operation-station/internal/web/clientaddr"
)

// redacted is what a Token prints in every formatting, logging, and
// serialization context.
const redacted = "[redacted]"

// Token is the server's secret token. It is a dedicated type so that no
// formatting, logging, or serialization path can print the value: String,
// GoString, Format, MarshalJSON, and slog's LogValue all print
// "[redacted]".
type Token string

// String always redacts the token.
func (t Token) String() string { return redacted }

// GoString always redacts the token.
func (t Token) GoString() string { return redacted }

// Format always redacts the token, for every verb.
func (t Token) Format(s fmt.State, verb rune) {
	switch verb {
	case 'v':
		if s.Flag('#') {
			fmt.Fprint(s, "serverconfig.Token("+redacted+")")
			return
		}
		fmt.Fprint(s, redacted)
	case 's':
		fmt.Fprint(s, redacted)
	case 'q':
		fmt.Fprint(s, `"`+redacted+`"`)
	default:
		fmt.Fprintf(s, "%%!%c(serverconfig.Token)", verb)
	}
}

// MarshalJSON redacts the token so it never appears in serialized output.
func (t Token) MarshalJSON() ([]byte, error) {
	return []byte(`"` + redacted + `"`), nil
}

// LogValue implements slog.LogValuer and always redacts the token.
func (t Token) LogValue() slog.Value {
	return slog.StringValue(redacted)
}

// DefaultDiscoveryDir is the default discovery spool.
const DefaultDiscoveryDir = "/var/lib/nebula/discovery"

// DefaultPVESpoolDir is the default PVE spool root, the default -spool of
// nebula-pve-collector.
const DefaultPVESpoolDir = "/var/lib/nebula/pve"

// DefaultTrafficRetentionDays is the default traffic.retention_days: how
// many days of flow data the traffic map keeps. ADR 0009 D3: the
// retention may only be shortened, never extended past the store's
// 21-day default.
const DefaultTrafficRetentionDays = 21

// DefaultListen is the default listen address.
const DefaultListen = "127.0.0.1:8080"

// Config is the nebula-server configuration.
type Config struct {
	// Listen is the address to listen on. Default "127.0.0.1:8080".
	Listen string `json:"listen"`
	// AllowRemoteListen permits a non-loopback listen address.
	AllowRemoteListen bool `json:"allow_remote_listen"`
	// PublicOrigin is the https origin the browser uses, e.g.
	// "https://nebula.example.org". It must be lowercase: browsers send
	// the Origin header lowercased and the middleware compares exactly.
	PublicOrigin string `json:"public_origin"`
	// DataDir is where the server stores its data.
	DataDir string `json:"data_dir"`
	// ExecutorSocket is the path to the executor's unix socket.
	ExecutorSocket string `json:"executor_socket"`
	// ExecutorUser is the OS user the executor runs as.
	ExecutorUser string `json:"executor_user"`
	// DiscoveryDir is the discovery spool (jobs/ and results/) shared
	// with nebula-discovery. Default "/var/lib/nebula/discovery"; without
	// it discovery shows as not installed.
	DiscoveryDir string `json:"discovery_dir"`
	// PVESpoolDir is the root of the spool shared with
	// nebula-pve-collector; it must match the collector's -spool. The
	// server imports results/ and guestnet/ below it (it needs to list,
	// read and unlink there) and exchanges the live chart data through
	// requests/ and live/. Default "/var/lib/nebula/pve"; while the spool
	// is unavailable the server logs that once and keeps trying, and the
	// PVE pages stay empty. install.sh provisions and opens only the
	// default path for the server (ReadWritePaths), so another root needs
	// the same directories, modes and write access set up by hand.
	PVESpoolDir string `json:"pve_spool_dir"`
	// AuditHashChain links each stored server audit line to the one
	// before by hash (M10-1); off by default. The executor's own events are
	// always signed and chained.
	AuditHashChain bool `json:"audit_hash_chain"`
	// TrustedProxies is the "trusted proxies" setting of ADR 0013 D7:
	// single addresses (bare, /32 or /128) of reverse proxies whose
	// X-Forwarded-For header names the client of the enrollment routes.
	// Empty (the default) trusts no proxy: the TCP peer is the client.
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
	// TrustedProxyNetworks is the "trusted proxy networks" setting of ADR
	// 0013 D7: networks that contain reverse proxies and no clients, each
	// logged at startup with that statement. Default empty.
	TrustedProxyNetworks []string `json:"trusted_proxy_networks,omitempty"`
	// Traffic configures the traffic map (section "traffic").
	Traffic TrafficConfig `json:"traffic"`
	// Notifications configures the providers (spec 13). Their tokens are
	// low-privilege and live here, not in the executor vault; a config
	// with any of them must not be readable by others.
	Notifications Notifications `json:"notifications"`
	// API configures the read-only API (spec 13); disabled by default.
	API APIConfig `json:"api"`
	// Assistant configures the advisory help assistant's LLM (ADR 0014
	// D5, AS-08); disabled by default and independent of the
	// vulnerability agent's settings.
	Assistant AssistantSettings `json:"assistant"`
	// Token is the server's secret token. The Token type redacts the
	// value in every formatting, logging, and serialization path.
	Token Token `json:"token"`
}

// Load reads the config from path, applies defaults, and validates it.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("serverconfig: read %s: %w", path, err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return Config{}, err
	}
	if err := checkSecretFileMode(path, cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Parse parses the JSON config, applies defaults, and validates it.
// Unknown keys and trailing data after the JSON object are errors.
func Parse(data []byte) (Config, error) {
	cfg, err := decode(data)
	if err != nil {
		return Config{}, err
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// decode parses the JSON config. Unknown keys and any trailing data after
// the JSON object are errors.
func decode(data []byte) (Config, error) {
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("serverconfig: parse: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Config{}, fmt.Errorf("serverconfig: parse: trailing data after JSON object")
	}
	return cfg, nil
}

func (c *Config) applyDefaults() {
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if c.DiscoveryDir == "" {
		c.DiscoveryDir = DefaultDiscoveryDir
	}
	if c.PVESpoolDir == "" {
		c.PVESpoolDir = DefaultPVESpoolDir
	}
}

// Validate checks the configuration and returns a single error listing
// every problem found, or nil if the config is valid.
func (c Config) Validate() error {
	var problems []string

	if c.Listen == "" {
		problems = append(problems, "listen: required")
	} else {
		host, _, err := net.SplitHostPort(c.Listen)
		if err != nil {
			problems = append(problems, fmt.Sprintf("listen: %q is not a valid host:port: %v", c.Listen, err))
		} else if !isLoopback(host) && !c.AllowRemoteListen {
			problems = append(problems, fmt.Sprintf("listen: non-loopback address %q requires allow_remote_listen", host))
		}
	}

	if !isValidHTTPSOrigin(c.PublicOrigin) {
		if strings.ToLower(c.PublicOrigin) != c.PublicOrigin {
			problems = append(problems, fmt.Sprintf("public_origin: %q must be lowercase (browsers send the Origin header lowercased and the middleware compares exactly)", c.PublicOrigin))
		} else {
			problems = append(problems, fmt.Sprintf("public_origin: %q must be a bare https origin (scheme, host, optional port)", c.PublicOrigin))
		}
	}

	if c.DataDir == "" {
		problems = append(problems, "data_dir: required")
	} else if !filepath.IsAbs(c.DataDir) {
		problems = append(problems, fmt.Sprintf("data_dir: %q must be an absolute path", c.DataDir))
	}
	if c.ExecutorSocket == "" {
		problems = append(problems, "executor_socket: required")
	} else if !filepath.IsAbs(c.ExecutorSocket) {
		problems = append(problems, fmt.Sprintf("executor_socket: %q must be an absolute path", c.ExecutorSocket))
	}
	if c.ExecutorUser == "" {
		problems = append(problems, "executor_user: required")
	}
	if c.DiscoveryDir != "" && !filepath.IsAbs(c.DiscoveryDir) {
		problems = append(problems, fmt.Sprintf("discovery_dir: %q must be an absolute path", c.DiscoveryDir))
	}
	if c.PVESpoolDir != "" && !filepath.IsAbs(c.PVESpoolDir) {
		problems = append(problems, fmt.Sprintf("pve_spool_dir: %q must be an absolute path", c.PVESpoolDir))
	}

	problems = append(problems, c.trustedProxyProblems()...)
	problems = append(problems, c.Notifications.problems()...)
	problems = append(problems, c.API.Problems()...)
	problems = append(problems, c.Assistant.Problems()...)
	if d := c.Traffic.RetentionDays; d != nil && (*d < 1 || *d > DefaultTrafficRetentionDays) {
		problems = append(problems, fmt.Sprintf("traffic.retention_days: %d is outside 1-%d", *d, DefaultTrafficRetentionDays))
	}

	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("serverconfig: invalid config: %s", strings.Join(problems, "; "))
}

// MaxTrustedProxies bounds each of trusted_proxies and
// trusted_proxy_networks. A reverse-proxy setup has a handful of proxies;
// a longer list is a configuration mistake.
const MaxTrustedProxies = 16

// ClientAddrConfig returns the trusted-proxy configuration of the
// enrollment routes' client-address resolver (ADR 0013 D7). The lists are
// copied, so the resolver cannot change the loaded configuration.
func (c Config) ClientAddrConfig() clientaddr.Config {
	return clientaddr.Config{
		TrustedProxies:       slices.Clone(c.TrustedProxies),
		TrustedProxyNetworks: slices.Clone(c.TrustedProxyNetworks),
	}
}

// trustedProxyProblems checks trusted_proxies and trusted_proxy_networks:
// at most MaxTrustedProxies entries each; every trusted_proxies entry a
// single address (bare, /32 or /128, normalised as ADR 0013 D7 says); every
// trusted_proxy_networks entry a network prefix without host bits, no
// broader than MinTrustedNetworkBitsIPv4/IPv6 and neither the unspecified
// address nor multicast; no entry
// twice after normalisation. A list the loader accepts must also build the
// resolver, so the server cannot start with a list the resolver reads
// differently.
func (c Config) trustedProxyProblems() []string {
	var out []string
	if n := len(c.TrustedProxies); n > MaxTrustedProxies {
		out = append(out, fmt.Sprintf("trusted_proxies: at most %d entries (got %d)", MaxTrustedProxies, n))
	} else {
		seen := map[netip.Addr]int{}
		for i, s := range c.TrustedProxies {
			a, problem := parseTrustedProxy(s)
			if problem != "" {
				out = append(out, fmt.Sprintf("trusted_proxies[%d]: %q %s", i, s, problem))
				continue
			}
			if j, dup := seen[a]; dup {
				out = append(out, fmt.Sprintf("trusted_proxies[%d]: %q is a duplicate of trusted_proxies[%d]", i, s, j))
				continue
			}
			seen[a] = i
		}
	}
	if n := len(c.TrustedProxyNetworks); n > MaxTrustedProxies {
		out = append(out, fmt.Sprintf("trusted_proxy_networks: at most %d entries (got %d)", MaxTrustedProxies, n))
	} else {
		seen := map[netip.Prefix]int{}
		for i, s := range c.TrustedProxyNetworks {
			p, problem := parseTrustedNetwork(s)
			if problem != "" {
				out = append(out, fmt.Sprintf("trusted_proxy_networks[%d]: %q %s", i, s, problem))
				continue
			}
			if j, dup := seen[p]; dup {
				out = append(out, fmt.Sprintf("trusted_proxy_networks[%d]: %q is a duplicate of trusted_proxy_networks[%d]", i, s, j))
				continue
			}
			seen[p] = i
		}
	}
	if len(out) == 0 {
		if _, err := clientaddr.New(c.ClientAddrConfig(), nil); err != nil {
			out = append(out, fmt.Sprintf("trusted_proxies/trusted_proxy_networks: %v", err))
		}
	}
	return out
}

// parseTrustedProxy parses one trusted_proxies entry and returns the
// normalised address, or a problem text. A bare address is normalised like
// the TCP peer (port, zone ID and IPv4 mapping stripped); a prefix must be
// /32 or /128 (after unmapping).
func parseTrustedProxy(s string) (netip.Addr, string) {
	if !strings.Contains(s, "/") {
		a, err := clientaddr.Normalize(s)
		if err != nil {
			return netip.Addr{}, "is not an IP address"
		}
		return a, ""
	}
	p, ok := parseUnmappedPrefix(s)
	if !ok {
		return netip.Addr{}, "is not an IP address (bare, /32 or /128)"
	}
	if p.Bits() != p.Addr().BitLen() {
		return netip.Addr{}, "is a network: an entry must be a single address (bare, /32 or /128); a network that contains reverse proxies and no clients belongs in trusted_proxy_networks"
	}
	return p.Addr(), ""
}

// parseTrustedNetwork parses one trusted_proxy_networks entry and returns
// the prefix (IPv4-mapped prefixes unmapped), or a problem text.
func parseTrustedNetwork(s string) (netip.Prefix, string) {
	p, ok := parseUnmappedPrefix(s)
	if !ok {
		return netip.Prefix{}, "is not a network prefix (address/bits, for example 172.18.0.0/16)"
	}
	if m := p.Masked(); m != p {
		return netip.Prefix{}, fmt.Sprintf("has host bits set (the network is %s; a single proxy belongs in trusted_proxies)", m)
	}
	minBits := MinTrustedNetworkBitsIPv6
	if p.Addr().Is4() {
		minBits = MinTrustedNetworkBitsIPv4
	}
	if p.Bits() < minBits {
		return netip.Prefix{}, fmt.Sprintf("is too broad: a trusted network must be at least /%d for %s; every address in it may set X-Forwarded-For", minBits, ipFamily(p.Addr()))
	}
	// With the length limits above, a prefix that contains the unspecified
	// address or overlaps the multicast range starts with such an address.
	if p.Addr().IsUnspecified() {
		return netip.Prefix{}, "contains the unspecified address; no proxy connects from it"
	}
	if p.Addr().IsMulticast() {
		return netip.Prefix{}, "is a multicast network; no proxy connects from it"
	}
	return p, ""
}

// MinTrustedNetworkBitsIPv4 and MinTrustedNetworkBitsIPv6 are the shortest
// prefixes trusted_proxy_networks accepts. Every address in a trusted network
// may set X-Forwarded-For, so a catch-all such as 0.0.0.0/0 or ::/0 (or any
// network broader than a /8 or a /32 site allocation) would let any client
// pick its own rate-limit bucket and forge the client address in audit
// records (ADR 0013 D7). Proxy networks are far narrower in practice.
const (
	MinTrustedNetworkBitsIPv4 = 8
	MinTrustedNetworkBitsIPv6 = 32
)

// ipFamily names the address family of a for problem texts.
func ipFamily(a netip.Addr) string {
	if a.Is4() {
		return "IPv4"
	}
	return "IPv6"
}

// parseUnmappedPrefix parses s as address/bits and unmaps an IPv4-mapped
// IPv6 prefix of at least /96 to its IPv4 form, as the resolver does.
func parseUnmappedPrefix(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	a, bits := p.Addr(), p.Bits()
	if a.Is4In6() {
		if bits < 96 {
			return netip.Prefix{}, false
		}
		a, bits = a.Unmap(), bits-96
	}
	return netip.PrefixFrom(a, bits), true
}

// isLoopback reports whether host names a loopback address. Only explicit
// loopback IPs and the literal "localhost" are treated as loopback; any
// other hostname is treated as non-loopback (no DNS resolution).
// Notifications are the notification providers. Each is optional.
type Notifications struct {
	Webhook  *WebhookConfig  `json:"webhook,omitempty"`
	Ntfy     *NtfyConfig     `json:"ntfy,omitempty"`
	Telegram *TelegramConfig `json:"telegram,omitempty"`
	// DailyDigest is the optional daily digest (ADR 0016 D10). Off by default.
	DailyDigest DailyDigest `json:"daily_digest"`
}

// providerCount returns how many providers are configured.
func (n Notifications) providerCount() int {
	c := 0
	if n.Webhook != nil {
		c++
	}
	if n.Ntfy != nil {
		c++
	}
	if n.Telegram != nil {
		c++
	}
	return c
}

// WebhookConfig sends JSON, HMAC-SHA256 signed with Secret.
type WebhookConfig struct {
	URL    string `json:"url"`
	Secret Token  `json:"secret"`
}

// NtfyConfig publishes to Topic on the ntfy server URL, with an optional
// access token.
type NtfyConfig struct {
	URL   string `json:"url"`
	Topic string `json:"topic"`
	Token Token  `json:"token,omitempty"`
}

// TelegramConfig sends through a bot to one chat.
type TelegramConfig struct {
	BotToken Token  `json:"bot_token"`
	ChatID   string `json:"chat_id"`
}

// HasSecrets reports whether any provider carries a token or secret.
func (n Notifications) HasSecrets() bool {
	return (n.Webhook != nil && n.Webhook.Secret != "") || (n.Ntfy != nil && n.Ntfy.Token != "") ||
		(n.Telegram != nil && n.Telegram.BotToken != "")
}

var (
	ntfyTopicRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	chatIDRe     = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z0-9_]{5,32})$`)
	botTokenRe   = regexp.MustCompile(`^[0-9]{1,20}:[A-Za-z0-9_-]{20,64}$`)
	minSecretLen = 32
)

func (n Notifications) problems() []string {
	var p []string
	p = append(p, n.DailyDigest.problems(n.providerCount())...)
	if w := n.Webhook; w != nil {
		if !isHTTPURL(w.URL) {
			p = append(p, "notifications.webhook.url: must be an absolute http(s) URL without credentials")
		}
		if len(w.Secret) < minSecretLen {
			p = append(p, fmt.Sprintf("notifications.webhook.secret: at least %d characters", minSecretLen))
		}
	}
	if t := n.Ntfy; t != nil {
		if !isHTTPURL(t.URL) {
			p = append(p, "notifications.ntfy.url: must be an absolute http(s) URL without credentials")
		}
		if !ntfyTopicRe.MatchString(t.Topic) {
			p = append(p, "notifications.ntfy.topic: 1-64 characters A-Z, a-z, 0-9, '_' or '-'")
		}
	}
	if t := n.Telegram; t != nil {
		if !botTokenRe.MatchString(string(t.BotToken)) {
			p = append(p, "notifications.telegram.bot_token: not a bot token (digits:characters)")
		}
		if !chatIDRe.MatchString(t.ChatID) {
			p = append(p, "notifications.telegram.chat_id: a numeric chat ID or @channelname")
		}
	}
	return p
}

func isHTTPURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil && u.Fragment == ""
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// isValidHTTPSOrigin reports whether s is a bare https origin: scheme
// https, a host, and an optional port — with no path (not even "/"),
// query, fragment, userinfo, or uppercase character (browsers send the
// Origin header with a lowercase scheme and host and the middleware
// compares exactly).
func isValidHTTPSOrigin(s string) bool {
	if s == "" {
		return false
	}
	// A bare origin never contains a query or fragment delimiter, not
	// even with an empty query or fragment ("https://n.example?").
	if strings.ContainsAny(s, "?#") {
		return false
	}
	// url.Parse lowercases the scheme, so "HTTPS://..." would pass a
	// u.Scheme check; require the literal lowercase prefix.
	if !strings.HasPrefix(s, "https://") {
		return false
	}
	// Browsers send the Origin header lowercased and the middleware
	// compares exactly, so any uppercase character is invalid.
	if strings.ToLower(s) != s {
		return false
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && u.Host != "" && u.User == nil && u.Path == ""
}

// TrafficConfig configures the traffic map (the "traffic" section of
// server.json).
type TrafficConfig struct {
	// RetentionDays is how many days of flow data the traffic map
	// keeps, 1-21. Absent (nil) means the default of 21 days; an
	// explicit value outside 1-21 is a validation error.
	RetentionDays *int `json:"retention_days,omitempty"`
}

// EffectiveRetentionDays returns the configured retention in days, or
// the default when the key is absent.
func (t TrafficConfig) EffectiveRetentionDays() int {
	if t.RetentionDays != nil {
		return *t.RetentionDays
	}
	return DefaultTrafficRetentionDays
}

// API scopes (spec 13; the vuln scopes from ADR 0011 D3 and D5).
const (
	ScopeInventoryRead     = "inventory.read"
	ScopeOperationsRead    = "operations.read"
	ScopeExecutionLogsRead = "execution_logs.read"
	// ScopeVulnInventoryRead reads the vuln-inventory-v1 export (D3).
	ScopeVulnInventoryRead = "vuln.inventory.read"
	// ScopeVulnFindingsWrite writes Hermes runs and findings (D5); the
	// only write scope of /api/v1, and it writes only into the findings
	// store.
	ScopeVulnFindingsWrite = "vuln.findings.write"
	// ScopeOpsRead reads the ops agent's work list and config (ADR 0016 D2).
	ScopeOpsRead = "ops.read"
	// ScopeOpsNotesWrite writes the ops agent's notes and last-run status
	// (ADR 0016 D2); it writes only into the notes store and the status.
	ScopeOpsNotesWrite = "ops.notes.write"
)

// DefaultVulnTokenName is the default name of the one dedicated agent
// token that may hold the vuln scopes (ADR 0011 D3).
const DefaultVulnTokenName = "hermes-vuln"

// DefaultOpsTokenName is the default name of the one dedicated token that
// may hold the ops scopes (ADR 0016 D2).
const DefaultOpsTokenName = "ops-agent"

// MaxSourceAddresses bounds the source-address allowlist of the vuln token.
const MaxSourceAddresses = 16

// APIConfig configures the read-only API under /api/v1 (spec 13). It is
// disabled by default; when enabled, every request needs a token.
type APIConfig struct {
	Enabled bool       `json:"enabled"`
	Tokens  []APIToken `json:"tokens,omitempty"`
}

// APIToken is one API token. Only the SHA-256 of the token is stored, so
// the configuration does not contain the token itself.
type APIToken struct {
	// Name identifies the token in the audit log.
	Name string `json:"name"`
	// SHA256 is the lowercase hex SHA-256 of the token string.
	SHA256 string   `json:"sha256"`
	Scopes []string `json:"scopes"`
	// SourceAddresses optionally restricts the vuln token or the ops token
	// to these client addresses (IP addresses or prefixes, ADR 0011 D3 and
	// ADR 0016 D2; set it to the address of hermes or loopback). Allowed
	// only on those two tokens: the read-only API does not check it on
	// another token, so there it would mislead.
	SourceAddresses []string `json:"source_addresses,omitempty"`
}

// IsVulnScope reports whether s is one of the ADR 0011 vuln scopes.
func IsVulnScope(s string) bool { return s == ScopeVulnInventoryRead || s == ScopeVulnFindingsWrite }

// IsOpsScope reports whether s is one of the ADR 0016 ops scopes.
func IsOpsScope(s string) bool { return s == ScopeOpsRead || s == ScopeOpsNotesWrite }

// HasVulnScope reports whether the token holds a vuln scope.
func (t APIToken) HasVulnScope() bool {
	for _, s := range t.Scopes {
		if IsVulnScope(s) {
			return true
		}
	}
	return false
}

// HasOpsScope reports whether the token holds an ops scope.
func (t APIToken) HasOpsScope() bool {
	for _, s := range t.Scopes {
		if IsOpsScope(s) {
			return true
		}
	}
	return false
}

// SourcePrefixes parses SourceAddresses; a single address becomes a full
// length prefix. A prefix with host bits set is an error.
func (t APIToken) SourcePrefixes() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(t.SourceAddresses))
	for i, a := range t.SourceAddresses {
		if addr, err := netip.ParseAddr(a); err == nil && addr.Zone() == "" {
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(a)
		if err != nil || p != p.Masked() {
			return nil, fmt.Errorf("source_addresses[%d]: not an IP address or prefix", i)
		}
		out = append(out, p)
	}
	return out, nil
}

// VulnToken returns the one token holding a vuln scope, if any. Problems
// guarantees there is at most one.
func (a APIConfig) VulnToken() (APIToken, bool) {
	for _, t := range a.Tokens {
		if t.HasVulnScope() {
			return t, true
		}
	}
	return APIToken{}, false
}

// OpsToken returns the one token holding an ops scope, if any. Problems
// guarantees there is at most one.
func (a APIConfig) OpsToken() (APIToken, bool) {
	for _, t := range a.Tokens {
		if t.HasOpsScope() {
			return t, true
		}
	}
	return APIToken{}, false
}

var (
	apiTokenNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	apiHashRe      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	apiScopes      = map[string]bool{ScopeInventoryRead: true, ScopeOperationsRead: true, ScopeExecutionLogsRead: true,
		ScopeVulnInventoryRead: true, ScopeVulnFindingsWrite: true, ScopeOpsRead: true, ScopeOpsNotesWrite: true}
)

// ValidAPIScope reports whether s is a known API scope.
func ValidAPIScope(s string) bool { return apiScopes[s] }

// Problems lists what is wrong with the API configuration.
func (a APIConfig) Problems() []string {
	var out []string
	if a.Enabled && len(a.Tokens) == 0 {
		out = append(out, "api: enabled needs at least one token")
	}
	names, hashes := map[string]bool{}, map[string]bool{}
	vulnTokens, opsTokens := 0, 0
	for i, t := range a.Tokens {
		if !apiTokenNameRe.MatchString(t.Name) {
			out = append(out, fmt.Sprintf("api.tokens[%d].name: %q must match %s", i, t.Name, apiTokenNameRe))
		} else if names[t.Name] {
			out = append(out, fmt.Sprintf("api.tokens[%d].name: %q is used twice", i, t.Name))
		}
		names[t.Name] = true
		if !apiHashRe.MatchString(t.SHA256) {
			out = append(out, fmt.Sprintf("api.tokens[%d].sha256: must be 64 lowercase hex digits (nebula-server -api-token prints it)", i))
		} else if hashes[t.SHA256] {
			out = append(out, fmt.Sprintf("api.tokens[%d].sha256: the same token is listed twice", i))
		}
		hashes[t.SHA256] = true
		if len(t.Scopes) == 0 {
			out = append(out, fmt.Sprintf("api.tokens[%d].scopes: at least one scope", i))
		}
		seen := map[string]bool{}
		for _, s := range t.Scopes {
			if !apiScopes[s] {
				out = append(out, fmt.Sprintf("api.tokens[%d].scopes: unknown scope %q", i, s))
			} else if seen[s] {
				out = append(out, fmt.Sprintf("api.tokens[%d].scopes: %q listed twice", i, s))
			}
			seen[s] = true
		}
		out = append(out, vulnTokenProblems(i, t, &vulnTokens)...)
		out = append(out, opsTokenProblems(i, t, &opsTokens)...)
		if t.HasVulnScope() || t.HasOpsScope() {
			out = append(out, sourceAddressProblems(i, t)...)
		} else if len(t.SourceAddresses) > 0 {
			out = append(out, fmt.Sprintf("api.tokens[%d].source_addresses: allowed only on the vuln token and the ops token", i))
		}
	}
	return out
}

// vulnTokenProblems checks the ADR 0011 D3/D5 rules: the vuln scopes are
// held by one dedicated token that carries no other scope (never
// operations.read, execution_logs.read or an ops scope).
func vulnTokenProblems(i int, t APIToken, vulnTokens *int) []string {
	var out []string
	if !t.HasVulnScope() {
		return out
	}
	*vulnTokens++
	if *vulnTokens > 1 {
		out = append(out, fmt.Sprintf("api.tokens[%d].scopes: only one token may hold the vuln scopes", i))
	}
	for _, s := range t.Scopes {
		if apiScopes[s] && !IsVulnScope(s) {
			out = append(out, fmt.Sprintf("api.tokens[%d].scopes: a token with a vuln scope carries no other scope (%q)", i, s))
		}
	}
	return out
}

// opsTokenProblems checks the ADR 0016 D2 rules: the ops scopes are held
// by one dedicated token that carries no other scope (never
// inventory.read, operations.read, execution_logs.read or a vuln scope).
func opsTokenProblems(i int, t APIToken, opsTokens *int) []string {
	var out []string
	if !t.HasOpsScope() {
		return out
	}
	*opsTokens++
	if *opsTokens > 1 {
		out = append(out, fmt.Sprintf("api.tokens[%d].scopes: only one token may hold the ops scopes", i))
	}
	for _, s := range t.Scopes {
		if apiScopes[s] && !IsOpsScope(s) {
			out = append(out, fmt.Sprintf("api.tokens[%d].scopes: a token with an ops scope carries no other scope (%q)", i, s))
		}
	}
	return out
}

// sourceAddressProblems checks the source-address allowlist of the vuln
// token and the ops token: at most MaxSourceAddresses entries, each an IP
// address or a prefix without host bits.
func sourceAddressProblems(i int, t APIToken) []string {
	if len(t.SourceAddresses) > MaxSourceAddresses {
		return []string{fmt.Sprintf("api.tokens[%d].source_addresses: at most %d", i, MaxSourceAddresses)}
	}
	if _, err := t.SourcePrefixes(); err != nil {
		return []string{fmt.Sprintf("api.tokens[%d].%v", i, err)}
	}
	return nil
}
