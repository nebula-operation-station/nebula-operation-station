// SPDX-License-Identifier: AGPL-3.0-or-later

// Package netdevredact removes everything outside a reviewed allowlist
// from network device output before it leaves the executor (ADR 0010 D4
// "Redaction", N7; ND-07).
//
// This file holds the PAN-OS part for the typed reads of ND-14: an
// element-path allowlist per read, applied to the XML API reply before it
// is parsed. cbs.go holds the keyword rule for the free-text fields of
// the typed CBS reads. CBS configuration redaction and the keyed config
// digests and fingerprints of ND-07 are not part of it yet.
package netdevredact

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
)

// MaxPANOSInputBytes caps the reply RedactPANOS accepts: the largest PAN-OS
// reply (a configuration subtree, ADR 0010 D3).
const MaxPANOSInputBytes = netdevcontract.MaxPANOSConfigResponseBytes

// droppedMarker is the element that replaces the dropped children of one
// kept element (one marker per parent, however many children were
// dropped). It carries no device text. A parser that does not know it
// skips it; at the <result> level it keeps a reply whose content was all
// dropped distinguishable from an empty reply (the parsers mark that
// incomplete).
const droppedMarker = "dropped"

// Sentinel errors. Errors never contain device text.
var (
	// ErrMalformed is returned for input that is not one well-formed
	// UTF-8 XML document with a <response status="success"> root, or that
	// carries a DTD.
	ErrMalformed = errors.New("netdevredact: malformed PAN-OS reply")
	// ErrOverLimit is returned for input over the byte, depth, element or
	// text limits of ADR 0010 D3; it also wraps
	// netdevcontract.ErrOverLimit.
	ErrOverLimit = errors.New("netdevredact: PAN-OS reply over limit")
	// ErrUnknownView is returned for a view outside the closed set.
	ErrUnknownView = errors.New("netdevredact: unknown PAN-OS view")
)

// keywordRule is the fail-closed keyword rule of ADR 0010 D4: a dropped
// element whose name matches it is counted as redacted:unknown, so the
// allowlist gets reviewed.
var keywordRule = regexp.MustCompile(`(?i)key|pass|secret|community|hash|psk|private|token|cert`)

// PANOSView names one typed PAN-OS read and with it its allowlist.
type PANOSView int

// The PAN-OS views, one per typed read (NET_DEVICE_READ_PANOS_*).
const (
	// PANOSZones is the vsys1 zone subtree: zone names and member
	// interfaces per network type.
	PANOSZones PANOSView = iota + 1
	// PANOSObjects is address, address-group, service, service-group and
	// tag objects.
	PANOSObjects
	// PANOSSecurityRules is the vsys1 security rulebase.
	PANOSSecurityRules
	// PANOSNATRules is the vsys1 NAT rulebase.
	PANOSNATRules
	// PANOSRuleHitCounts is the reply of the rule-hit-count operation.
	PANOSRuleHitCounts
)

// PANOSReport counts what RedactPANOS removed. It holds numbers only.
type PANOSReport struct {
	// Dropped counts the elements dropped with their subtree (outermost
	// dropped element only).
	Dropped int
	// Unknown counts the dropped elements whose name matches the
	// fail-closed keyword rule (redacted:unknown).
	Unknown int
}

// nodeKind says how an allowlisted element is emitted.
type nodeKind int

const (
	// nodeKeep keeps the element: its kids per the allowlist, its text if
	// it has no kids.
	nodeKeep nodeKind = iota
	// nodePresence keeps the element empty: no attributes, no text, no
	// children. The parser learns that it is there, nothing else.
	nodePresence
	// nodeIgnore drops the element with its subtree like any element off
	// the allowlist (it is counted), but without the <dropped/> marker:
	// it is reviewed as not changing what the read reports (for a rule:
	// not narrowing its match), so the parser need not learn of it.
	nodeIgnore
)

// allow is one node of an element-path allowlist. A node without kids is
// a leaf: its text is kept. A node with kids keeps no text.
type allow struct {
	kind nodeKind
	kids map[string]*allow
}

// add inserts the slash-separated path below a as a kept element.
func (a *allow) add(path string) { a.addKind(path, nodeKeep) }

// addKind inserts the slash-separated path below a; the last element gets
// kind.
func (a *allow) addKind(path string, kind nodeKind) {
	n := a
	for seg := range strings.SplitSeq(path, "/") {
		if n.kids == nil {
			n.kids = map[string]*allow{}
		}
		next, ok := n.kids[seg]
		if !ok {
			next = &allow{}
			n.kids[seg] = next
		}
		n = next
	}
	n.kind = kind
}

// configForms prefixes every subtree path with both reply forms the
// ND-09 parsers accept: the subtree read itself (<result><X>) and the read
// of the whole vsys (<result><vsys><entry name="vsys1"><X>).
func configForms(paths ...string) []string {
	out := make([]string, 0, 2*len(paths))
	for _, p := range paths {
		out = append(out, "result/"+p, "result/vsys/entry/"+p)
	}
	return out
}

// members expands a list of member-list element names below prefix.
func members(prefix string, names ...string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, prefix+n+"/member")
	}
	return out
}

// leaves expands a list of leaf element names below prefix.
func leaves(prefix string, names ...string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, prefix+n)
	}
	return out
}

// securityMemberConditions are the member-list match conditions of a
// security rule that the reply has no field for; they mirror
// panapi.RuleMemberConditions.
var securityMemberConditions = []string{"source-hip", "destination-hip", "hip-profiles",
	"source-imsi", "source-imei", "source-nw-slice"}

// securityIgnored are the security rule elements reviewed as not narrowing
// the match (security profiles, log forwarding, QoS marking, the
// server-response-inspection option, the display group tag, the ICMP
// unreachable reply of a deny). They are dropped without a marker; they
// mirror panapi.RuleIgnoredElements.
var securityIgnored = []string{"profile-setting", "log-setting", "qos", "option", "group-tag", "icmp-unreachable"}

// natIgnored are the NAT rule elements reviewed as changing neither the
// match nor the translation (the display group tag). They are dropped
// without a marker; they mirror panapi.NATRuleIgnoredElements. Every other
// element off the NAT allowlist leaves the <dropped/> marker, which the
// parser reports (fail closed).
var natIgnored = []string{"group-tag"}

// panosAllowlists are the reviewed element paths per view, below the
// <response> root. They mirror the element allowlist of the ND-09 parsers
// (internal/panapi) and nothing more; exact paths *verify* against the
// lab firewall (ND-03). Attributes other than name and uuid never pass.
var panosAllowlists = func() map[PANOSView]*allow {
	zones := configForms(members("zone/entry/network/", "layer3", "layer2", "virtual-wire", "tap")...)

	var objects []string
	objects = append(objects, leaves("address/entry/", "ip-netmask", "ip-range", "ip-wildcard", "fqdn", "description")...)
	objects = append(objects, members("address/entry/", "tag")...)
	objects = append(objects, members("address-group/entry/", "static", "tag")...)
	objects = append(objects, leaves("address-group/entry/", "dynamic/filter", "description")...)
	for _, proto := range []string{"tcp", "udp", "sctp"} {
		objects = append(objects, leaves("service/entry/protocol/"+proto+"/", "port", "source-port")...)
	}
	objects = append(objects, leaves("service/entry/", "description")...)
	objects = append(objects, members("service/entry/", "tag")...)
	objects = append(objects, members("service-group/entry/", "members", "tag")...)
	objects = append(objects, "tag/entry")
	objects = configForms(objects...)

	var security []string
	security = append(security, leaves("", "rule-type", "negate-source", "negate-destination", "action",
		"disabled", "log-start", "log-end", "description")...)
	security = append(security, members("", "from", "to", "source", "destination", "source-user",
		"application", "service", "category", "tag")...)
	// Match conditions the reply has no field for (ND-14 round 2). The
	// parser reports a rule that uses one (panapi.Rule.Unmapped), so the
	// read is marked incomplete instead of the rule reading as matching
	// unconditionally. Member lists are kept so that "any" (no condition)
	// is told apart; the rest is presence only.
	security = append(security, members("", securityMemberConditions...)...)
	security = append(security, "target/negate")
	securityPresence := []string{"schedule", "target/devices", "target/tags"}

	var nat []string
	nat = append(nat, leaves("", "service", "disabled", "description")...)
	nat = append(nat, members("", "from", "to", "source", "destination", "tag")...)
	nat = append(nat,
		"source-translation/dynamic-ip-and-port/translated-address/member",
		"source-translation/dynamic-ip-and-port/interface-address/interface",
		"source-translation/dynamic-ip-and-port/interface-address/ip",
		// presence only: the parser marks the translation partial
		"source-translation/dynamic-ip-and-port/interface-address/floating-ip",
		"source-translation/dynamic-ip/translated-address/member",
		"source-translation/dynamic-ip/fallback",
		"source-translation/static-ip/translated-address",
		"source-translation/static-ip/bi-directional",
	)
	// Elements that change the match or the translation without a reply
	// field (nd23ag). The parser reports a rule that uses one
	// (panapi.NATRule.Unmapped), so the read is marked incomplete instead
	// of the rule reading as complete. to-interface, nat-type and
	// target/negate keep their text so that the defaults (any, ipv4, no)
	// are told apart; the rest is presence only.
	nat = append(nat, leaves("", "to-interface", "nat-type", "target/negate")...)
	natPresence := []string{"target/devices", "target/tags", "active-active-device-binding"}
	for _, dt := range []string{"destination-translation", "dynamic-destination-translation"} {
		nat = append(nat, leaves(dt+"/", "translated-address", "translated-port")...)
		natPresence = append(natPresence, dt+"/dns-rewrite")
	}

	hits := leaves("result/rule-hit-count/vsys/entry/rule-base/entry/rules/entry/", "hit-count",
		"last-hit-timestamp", "first-hit-timestamp", "last-reset-timestamp",
		"rule-creation-timestamp", "rule-modification-timestamp")

	build := func(paths []string) *allow {
		root := &allow{}
		for _, p := range paths {
			root.add(p)
		}
		return root
	}
	withKind := func(root *allow, kind nodeKind, paths []string) *allow {
		for _, p := range paths {
			root.addKind(p, kind)
		}
		return root
	}
	rulebase := func(base string, entry []string) []string {
		var out []string
		for _, p := range entry {
			out = append(out, "result/rules/entry/"+p, "result/vsys/entry/rulebase/"+base+"/rules/entry/"+p)
		}
		return out
	}
	return map[PANOSView]*allow{
		PANOSZones:   build(zones),
		PANOSObjects: build(objects),
		PANOSSecurityRules: withKind(withKind(build(rulebase("security", security)),
			nodePresence, rulebase("security", securityPresence)), nodeIgnore, rulebase("security", securityIgnored)),
		PANOSNATRules: withKind(withKind(build(rulebase("nat", nat)),
			nodePresence, rulebase("nat", natPresence)), nodeIgnore, rulebase("nat", natIgnored)),
		PANOSRuleHitCounts: build(hits),
	}
}()

// keptAttr reports whether an attribute passes: name and uuid only, and
// only without a namespace.
func keptAttr(a xml.Attr) bool {
	return a.Name.Space == "" && (a.Name.Local == "name" || a.Name.Local == "uuid")
}

// RedactPANOS returns the PAN-OS XML API reply data reduced to the
// allowlist of view. It
//
//  1. refuses input over the byte, depth, element or text limits
//     (ErrOverLimit) and input that is not UTF-8 XML without a DTD
//     (ErrMalformed), before decoding anything;
//  2. requires one <response status="success"> root, re-emitted with that
//     attribute only;
//  3. keeps an element only if its full path is on the allowlist, with
//     its name and uuid attributes only, and text only in leaf elements;
//  4. keeps a presence-only element (a match condition the reply has no
//     field for) empty, without attributes, text or children;
//  5. drops every other element with its subtree, replacing the dropped
//     children of one parent by a single <dropped/> marker (none for an
//     element reviewed as not changing the read, such as a rule's
//     profile-setting), and drops comments, processing instructions and
//     directives.
//
// The output is a new, well-formed document with minimal escaping (see
// writer), refused as ErrOverLimit if it would still exceed
// MaxPANOSInputBytes, the parsers' input cap; data is not modified. On
// error the output is nil. Errors never contain input text.
func RedactPANOS(view PANOSView, data []byte) ([]byte, PANOSReport, error) {
	tree, ok := panosAllowlists[view]
	if !ok {
		return nil, PANOSReport{}, fmt.Errorf("%w: %d", ErrUnknownView, int(view))
	}
	if err := netdevcontract.CheckXML(data, MaxPANOSInputBytes); err != nil {
		if errors.Is(err, netdevcontract.ErrOverLimit) {
			// the limit error carries numbers only
			return nil, PANOSReport{}, fmt.Errorf("%w: %w", ErrOverLimit, err)
		}
		return nil, PANOSReport{}, fmt.Errorf("%w: XML check failed", ErrMalformed)
	}
	out, rep, err := redact(tree, data)
	if err != nil {
		return nil, PANOSReport{}, err
	}
	return out, rep, nil
}

// frame is one open kept element.
type frame struct {
	name   string
	node   *allow
	marked bool
}

// writer emits the redacted document. It escapes only what XML requires,
// so that the output stays at or below the input size for every reply the
// allowlist keeps whole: an element without content is written
// self-closing, and quotes, apostrophes, tabs and newlines in text are
// written as they are (xml.Encoder would expand them, and a reply near the
// byte cap would then exceed the parser's cap). Names come from the
// allowlist only.
type writer struct {
	buf bytes.Buffer
	// open is set while the last start tag still lacks its closing '>'.
	open bool
}

// start writes a start tag, left open so an empty element can be
// self-closed.
func (w *writer) start(name string, attrs []xml.Attr) {
	w.close()
	w.buf.WriteByte('<')
	w.buf.WriteString(name)
	for _, a := range attrs {
		w.buf.WriteByte(' ')
		w.buf.WriteString(a.Name.Local)
		w.buf.WriteString(`="`)
		for _, r := range a.Value {
			switch r {
			case '&':
				w.buf.WriteString("&amp;")
			case '<':
				w.buf.WriteString("&lt;")
			case '"':
				w.buf.WriteString("&quot;")
			case '\t':
				w.buf.WriteString("&#x9;")
			case '\n':
				w.buf.WriteString("&#xA;")
			case '\r':
				w.buf.WriteString("&#xD;")
			default:
				w.buf.WriteRune(r)
			}
		}
		w.buf.WriteByte('"')
	}
	w.open = true
}

// close finishes a start tag left open.
func (w *writer) close() {
	if w.open {
		w.buf.WriteByte('>')
		w.open = false
	}
}

// end writes the end tag of name, or self-closes the element if it had no
// content.
func (w *writer) end(name string) {
	if w.open {
		w.buf.WriteString("/>")
		w.open = false
		return
	}
	w.buf.WriteString("</")
	w.buf.WriteString(name)
	w.buf.WriteByte('>')
}

// text writes character data. '&' and '<' are always escaped, '>' only
// where it would complete "]]>", and '\r' as a reference (a raw one would
// be read back as '\n').
func (w *writer) text(s []byte) {
	if len(s) == 0 {
		return
	}
	w.close()
	for _, r := range string(s) {
		switch {
		case r == '&':
			w.buf.WriteString("&amp;")
		case r == '<':
			w.buf.WriteString("&lt;")
		case r == '>' && bytes.HasSuffix(w.buf.Bytes(), []byte("]]")):
			w.buf.WriteString("&gt;")
		case r == '\r':
			w.buf.WriteString("&#xD;")
		default:
			w.buf.WriteRune(r)
		}
	}
}

func redact(tree *allow, data []byte) ([]byte, PANOSReport, error) {
	var rep PANOSReport
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	// Entity and CharsetReader stay nil: only the predefined entities and
	// UTF-8 are accepted.
	w := &writer{}
	w.buf.Grow(len(data))
	var stack []frame
	rootDone := false
	malformed := func(what string) ([]byte, PANOSReport, error) {
		return nil, PANOSReport{}, fmt.Errorf("%w: %s", ErrMalformed, what)
	}
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return malformed("decode failed")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) == 0 {
				if rootDone || t.Name.Space != "" || t.Name.Local != "response" {
					return malformed("root is not one response element")
				}
				status := ""
				for _, a := range t.Attr {
					if a.Name.Space == "" && a.Name.Local == "status" {
						status = a.Value
					}
				}
				if status != "success" {
					return malformed("status is not success")
				}
				w.start("response", []xml.Attr{{Name: xml.Name{Local: "status"}, Value: "success"}})
				stack = append(stack, frame{name: "response", node: tree})
				continue
			}
			top := &stack[len(stack)-1]
			var next *allow
			if t.Name.Space == "" {
				next = top.node.kids[t.Name.Local]
			}
			if next != nil && next.kind == nodePresence {
				if err := dec.Skip(); err != nil {
					return malformed("decode failed")
				}
				w.start(t.Name.Local, nil)
				w.end(t.Name.Local)
				continue
			}
			if next == nil || next.kind == nodeIgnore {
				rep.Dropped++
				if keywordRule.MatchString(t.Name.Local) {
					rep.Unknown++
				}
				if err := dec.Skip(); err != nil {
					return malformed("decode failed")
				}
				if next == nil && !top.marked {
					top.marked = true
					w.start(droppedMarker, nil)
					w.end(droppedMarker)
				}
				continue
			}
			var attrs []xml.Attr
			for _, a := range t.Attr {
				if keptAttr(a) {
					attrs = append(attrs, xml.Attr{Name: xml.Name{Local: a.Name.Local}, Value: a.Value})
				}
			}
			w.start(t.Name.Local, attrs)
			stack = append(stack, frame{name: t.Name.Local, node: next})
		case xml.EndElement:
			if len(stack) == 0 {
				return malformed("unbalanced end element")
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			w.end(top.name)
			if len(stack) == 0 {
				rootDone = true
			}
		case xml.CharData:
			if len(stack) > 0 && len(stack[len(stack)-1].node.kids) == 0 {
				w.text(t)
			}
		}
		// Comments, processing instructions and directives are dropped;
		// CheckXML has already refused a DTD.
	}
	if !rootDone || len(stack) != 0 {
		return malformed("no complete response element")
	}
	// The parsers cap their input at the same size. Escaping and the
	// <dropped/> marker can still grow a pathological reply (many CDATA
	// '<', one tiny dropped child per kept parent); such output is refused
	// here, with the input limit, instead of by the parser.
	if w.buf.Len() > MaxPANOSInputBytes {
		return nil, PANOSReport{}, fmt.Errorf("%w: redacted output exceeds %d bytes", ErrOverLimit, MaxPANOSInputBytes)
	}
	return w.buf.Bytes(), rep, nil
}
