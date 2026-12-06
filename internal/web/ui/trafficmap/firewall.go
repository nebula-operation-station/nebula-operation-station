// SPDX-License-Identifier: AGPL-3.0-or-later

package trafficmap

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nebula-operation-station/nebula-operation-station/internal/flowagg"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fwlogstore"
)

// The Firewall layer (ADR 0009 D1 "Firewall layer", ADR 0012 D5 amendment
// 2026-12-01, spec 12 v31-12-05). Rules this file enforces:
//
//   - Admin-only on the server: without FirewallOptions or for a request
//     that IsAdmin refuses, the layer does not exist. The page shows no
//     switch and refuses the parameter like any unknown one, the layer
//     frame answers 404, and the firewall log store is never read. The
//     layer is never part of GET /api/v1/trafficmap: its data travels only
//     inside the layer frame document.
//   - External addresses never leave the store (fwlogstore.TrafficLayer
//     folds them into one external end); here that end is the collective
//     node "Internet/extern" (null in the JSON). Internal ends are drawn
//     only on map nodes, matched through the node addresses from the
//     server's own records; an address claimed by more than one node, or
//     by none, is not drawn and is counted. No address is in the layer
//     data at all, so there is nothing to copy out.
//   - Allowed and denied keys never merge: an edge is either allowed or
//     denied, and the renderer labels denied edges by text, not by colour
//     alone.
//   - The windows are the map's (at most 21 days), ending now.
//   - Bounded like the map (ADR 0009 D7): MaxFirewallEdges and
//     MaxFirewallBytes; a cut is counted and flagged, never silent.

// Layer limits, next to the code that enforces them.
const (
	// MaxFirewallEdges bounds the edges of one layer.
	MaxFirewallEdges = 1000
	// MaxFirewallBytes bounds the encoded layer embedded in the frame; it
	// equals the renderer's FIREWALL_LIMITS.bytes.
	MaxFirewallBytes = 512 << 10
	// maxRulesPerEdge and maxSourcesPerEdge bound the rule names and
	// firewall device IDs listed per edge; more are flagged.
	maxRulesPerEdge   = 4
	maxSourcesPerEdge = 4
	// maxRuleBytes bounds one rule name (device text, spec 09).
	maxRuleBytes = 128
	// maxAddrsPerNode bounds the addresses of one node used for matching.
	maxAddrsPerNode = 64
	// maxJSONInt is the largest integer a JavaScript number holds exactly.
	maxJSONInt = 1<<53 - 1
)

// FirewallParam is the page and frame query parameter of the layer.
const FirewallParam = "firewall"

// firewallDefaultOn is the layer state when the map opens. Spec 12
// v31-12-05: "it is off when the map opens (spec choice, most
// restrictive)".
const firewallDefaultOn = false

// firewallBootPath is the boot module of the layer frame
// (web/templates/trafficmap/firewall_frame.html). It is a renderer module
// under ModulePrefix, not a page script under /static/.
const firewallBootPath = "/static/trafficmap/firewall-boot.js"

// layerVersion is the schema version of the layer data (renderer
// FIREWALL_VERSION).
const layerVersion = 1

// layerSource is the source label of every layer edge.
const layerSource = "Firewall log"

// FirewallSource reads the traffic aggregates of a window
// (*fwlogstore.Store).
type FirewallSource interface {
	TrafficLayer(ctx context.Context, q fwlogstore.TrafficLayerQuery) (fwlogstore.TrafficLayer, error)
}

// FirewallNode is a traffic map node with the addresses that identify it
// in the server's own records (inventory hosts, IPAM assets); ID is the
// map's node ID.
type FirewallNode struct {
	ID    string
	Addrs []netip.Addr
}

// FirewallOptions enable the Firewall layer.
type FirewallOptions struct {
	// IsAdmin decides whether the request belongs to an admin web
	// session. Required; the layer exists only where it returns true.
	IsAdmin func(r *http.Request) bool
	// Source is the firewall log store. Required.
	Source FirewallSource
	// Nodes returns the map's nodes with their addresses, from the same
	// server records the map API uses. Required.
	Nodes func(ctx context.Context) ([]FirewallNode, error)
	// Now is the injected clock; nil means time.Now.
	Now func() time.Time
}

func (o *FirewallOptions) check() error {
	switch {
	case o.IsAdmin == nil:
		return errors.New("the admin rule is required")
	case o.Source == nil:
		return errors.New("the firewall log store is required")
	case o.Nodes == nil:
		return errors.New("the node source is required")
	}
	return nil
}

// firewallLayer is the layer data embedded into the layer frame
// (renderer web/static/trafficmap/firewall.js validateFirewall).
type firewallLayer struct {
	Version int    `json:"version"`
	Window  string `json:"window"`
	// Source is the label of every edge of the layer.
	Source string         `json:"source"`
	Edges  []firewallEdge `json:"edges"`
	// Hours and IncompleteHours count the stored log hours of the window.
	Hours           int `json:"hours"`
	IncompleteHours int `json:"incomplete_hours"`
	// UnmatchedAddresses counts internal addresses that match no map node
	// or more than one; NotDrawn counts the store edges that form no layer
	// edge (unmatched end, both ends external, both ends one node).
	UnmatchedAddresses int `json:"unmatched_addresses"`
	NotDrawn           int `json:"not_drawn"`
	// Omitted counts map edges a cap here left out; OmittedLogKeys counts
	// the folded log keys (internal ends, action, rule) the store left out
	// before the mapping, a different unit (previously: both added into
	// Omitted). Truncated is set when any cap (here or in the store, also
	// a store read stopped early) cut the layer.
	Omitted        int  `json:"omitted"`
	OmittedLogKeys int  `json:"omitted_log_keys"`
	Truncated      bool `json:"truncated"`
}

// firewallEdge is one layer edge from From to To; a nil end is the
// collective node "Internet/extern".
type firewallEdge struct {
	From   *string `json:"from"`
	To     *string `json:"to"`
	Denied bool    `json:"denied"`
	// Actions are the logged actions, sorted.
	Actions []string `json:"actions"`
	// Rules are the logged rule names (device text), largest edge first;
	// RulesMore is set when more were logged than are listed.
	Rules     []string `json:"rules"`
	RulesMore bool     `json:"rules_more"`
	// Sources are the firewall device IDs that logged the edge.
	Sources     []string `json:"sources"`
	SourcesMore bool     `json:"sources_more"`
	Sessions    int64    `json:"sessions"`
	Bytes       int64    `json:"bytes"`
	// Incomplete is set when any log hour of the edge is incomplete.
	Incomplete bool `json:"incomplete"`
}

// fwKey identifies a layer edge; "" is the external end.
type fwKey struct {
	from, to string
	denied   bool
}

// nodeOwners maps every node address to its node; an address claimed by
// more than one node maps to none.
func nodeOwners(nodes []FirewallNode) map[netip.Addr]string {
	owner := make(map[netip.Addr]string)
	ambiguous := make(map[netip.Addr]bool)
	for _, n := range nodes {
		if len(n.ID) > maxIDBytes || !idRE.MatchString(n.ID) {
			continue
		}
		for i, ad := range n.Addrs {
			if i >= maxAddrsPerNode {
				break
			}
			ad = ad.Unmap()
			if !ad.IsValid() {
				continue
			}
			if prev, ok := owner[ad]; ok && prev != n.ID {
				ambiguous[ad] = true
			}
			owner[ad] = n.ID
		}
	}
	for ad := range ambiguous {
		delete(owner, ad)
	}
	return owner
}

// buildFirewallLayer maps the store edges onto map nodes and folds them
// per (from, to, allowed/denied).
func buildFirewallLayer(window string, in fwlogstore.TrafficLayer, nodes []FirewallNode) firewallLayer {
	l := firewallLayer{
		Version: layerVersion, Window: window, Source: layerSource, Edges: []firewallEdge{},
		Hours: in.Hours, IncompleteHours: in.IncompleteHours, OmittedLogKeys: in.OmittedEdges, Truncated: in.Truncated(),
	}
	owner := nodeOwners(nodes)
	unmatched := make(map[netip.Addr]bool)
	end := func(ad netip.Addr) (string, bool) {
		if !ad.IsValid() {
			return "", true // external
		}
		id, ok := owner[ad.Unmap()]
		if !ok {
			unmatched[ad] = true
		}
		return id, ok
	}
	acc := make(map[fwKey]*firewallEdge)
	var order []fwKey
	for _, e := range in.Edges {
		from, okFrom := end(e.Src)
		to, okTo := end(e.Dst)
		if !okFrom || !okTo || from == to {
			// An unmatched internal end, both ends external ("" == ""), or
			// both ends on one node.
			l.NotDrawn++
			continue
		}
		k := fwKey{from: from, to: to, denied: e.Action != "allow"}
		fe, ok := acc[k]
		if !ok {
			fe = &firewallEdge{Denied: k.denied, Actions: []string{}, Rules: []string{}, Sources: []string{}}
			if from != "" {
				fe.From = &from
			}
			if to != "" {
				fe.To = &to
			}
			acc[k] = fe
			order = append(order, k)
		}
		fe.Sessions = min(fe.Sessions+min(e.Sessions, maxJSONInt), maxJSONInt)
		fe.Bytes = min(fe.Bytes+min(e.Bytes, maxJSONInt), maxJSONInt)
		fe.Incomplete = fe.Incomplete || e.Incomplete
		if validAction(e.Action) && !slices.Contains(fe.Actions, e.Action) {
			fe.Actions = append(fe.Actions, e.Action)
		}
		fe.RulesMore = fe.RulesMore || e.RuleNamesOther > 0
		for _, r := range e.RuleNames {
			switch {
			case slices.Contains(fe.Rules, r):
			case len(fe.Rules) < maxRulesPerEdge && cleanRule(r):
				fe.Rules = append(fe.Rules, r)
			default:
				fe.RulesMore = true
			}
		}
		fe.SourcesMore = fe.SourcesMore || e.MoreDevices
		for _, d := range e.Devices {
			switch {
			case slices.Contains(fe.Sources, d):
			case len(fe.Sources) < maxSourcesPerEdge && len(d) <= maxIDBytes && idRE.MatchString(d):
				fe.Sources = append(fe.Sources, d)
			default:
				fe.SourcesMore = true
			}
		}
	}
	l.UnmatchedAddresses = len(unmatched)
	for _, k := range order {
		fe := acc[k]
		slices.Sort(fe.Actions)
		slices.Sort(fe.Sources)
		l.Edges = append(l.Edges, *fe)
	}
	slices.SortStableFunc(l.Edges, func(x, y firewallEdge) int {
		return cmp.Or(cmp.Compare(y.Sessions, x.Sessions), cmp.Compare(y.Bytes, x.Bytes))
	})
	if len(l.Edges) > MaxFirewallEdges {
		l.Omitted += len(l.Edges) - MaxFirewallEdges
		l.Edges = l.Edges[:MaxFirewallEdges]
	}
	if l.Omitted > 0 {
		l.Truncated = true
	}
	return l
}

// validAction reports whether a is a closed-set traffic action name.
func validAction(a string) bool {
	switch a {
	case "allow", "deny", "drop", "drop-icmp", "reset-both", "reset-client", "reset-server":
		return true
	}
	return false
}

// cleanRule reports whether a rule name is drawable text (spec 09):
// valid UTF-8, printable only, bounded. Others are not listed.
func cleanRule(s string) bool {
	if s == "" || len(s) > maxRuleBytes || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// encodeFirewallLayer encodes the layer within MaxFirewallBytes, dropping
// the smallest edges (and counting them) until it fits.
func encodeFirewallLayer(l firewallLayer) (string, error) {
	for {
		b, err := json.Marshal(l)
		if err != nil {
			return "", fmt.Errorf("encode firewall layer: %w", err)
		}
		if len(b) <= MaxFirewallBytes {
			return string(b), nil
		}
		if len(l.Edges) == 0 {
			return "", errors.New("encode firewall layer: envelope exceeds the limit")
		}
		cut := max(1, len(l.Edges)/4)
		l.Omitted += cut
		l.Truncated = true
		l.Edges = l.Edges[:len(l.Edges)-cut]
	}
}

// firewallAllowed reports whether the layer exists for r.
func (h *Handler) firewallAllowed(r *http.Request) bool {
	return h.fw != nil && h.fw.IsAdmin(r)
}

// firewallToggle is the layer switch on the page.
type firewallToggle struct {
	On   bool
	Href string
}

// pageHref is the page URL for a window, focus and layer state; the
// layer parameter is written only when it differs from the default.
func pageHref(window, focus string, layer bool) string {
	v := url.Values{"window": {window}}
	if focus != "" {
		v.Set("focus", focus)
	}
	if (layer && !firewallDefaultOn) || (!layer && firewallDefaultOn) {
		v.Set(FirewallParam, onOff(layer))
	}
	return PagePath + "?" + v.Encode()
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// layerFrameSrc is the frame document of the layer for a window.
func layerFrameSrc(window string) string {
	return FramePath + "?" + url.Values{FirewallParam: {"on"}, "window": {window}}.Encode()
}

// parseFrameQuery accepts exactly firewall=on and an allowed window.
func parseFrameQuery(raw string, windows []string) (string, error) {
	if len(raw) > maxRawQuery {
		return "", errors.New("query too long")
	}
	v, err := url.ParseQuery(raw)
	if err != nil {
		return "", errors.New("malformed query")
	}
	if len(v) != 2 || len(v[FirewallParam]) != 1 || v.Get(FirewallParam) != "on" || len(v["window"]) != 1 {
		return "", errors.New("want exactly firewall=on and window")
	}
	w := v.Get("window")
	if !slices.Contains(windows, w) {
		return "", errors.New("window must be one of " + strings.Join(windows, ", "))
	}
	return w, nil
}

// handleFirewallFrame serves the layer frame: the renderer document with
// the layer data, for admins only.
func (h *Handler) handleFirewallFrame(w http.ResponseWriter, r *http.Request) {
	if !h.firewallAllowed(r) {
		http.NotFound(w, r)
		return
	}
	window, err := parseFrameQuery(r.URL.RawQuery, h.allowedWindows())
	if err != nil {
		http.Error(w, "query: "+err.Error(), http.StatusBadRequest)
		return
	}
	qw, ok := flowagg.LookupQueryWindow(window, flowagg.Retention)
	if !ok {
		http.Error(w, "query: unknown window", http.StatusBadRequest)
		return
	}
	now := h.fw.Now()
	layer, err := h.fw.Source.TrafficLayer(r.Context(), fwlogstore.TrafficLayerQuery{From: now.Add(-qw.Dur), To: now})
	if err != nil {
		h.log.Error("trafficmap firewall layer", "error", err)
		http.Error(w, "firewall layer unavailable", http.StatusInternalServerError)
		return
	}
	nodes, err := h.fw.Nodes(r.Context())
	if err != nil {
		h.log.Error("trafficmap firewall layer nodes", "error", err)
		http.Error(w, "firewall layer unavailable", http.StatusInternalServerError)
		return
	}
	data, err := encodeFirewallLayer(buildFirewallLayer(window, layer, nodes))
	if err != nil {
		h.log.Error("trafficmap firewall layer", "error", err)
		http.Error(w, "firewall layer unavailable", http.StatusInternalServerError)
		return
	}
	var b strings.Builder
	if err := h.fwFrame.Execute(&b, data); err != nil {
		h.log.Error("trafficmap firewall frame", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	hd := w.Header()
	hd.Set("Content-Security-Policy", h.fwFrameCSP)
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(b.String()))
}

// parseFirewallFrame parses the layer frame template and its policy.
func parseFirewallFrame(raw []byte, origin string) (*template.Template, string, error) {
	styleHash, err := inlineStyleHash(raw)
	if err != nil {
		return nil, "", err
	}
	t, err := template.New("firewall-frame").Parse(string(raw))
	if err != nil {
		return nil, "", err
	}
	return t, frameCSP(origin, styleHash), nil
}
