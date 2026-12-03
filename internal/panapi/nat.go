// SPDX-License-Identifier: AGPL-3.0-or-later

package panapi

import (
	"encoding/xml"
	"fmt"
	"slices"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
)

// SourceTranslationType is the kind of source translation of a NAT rule.
type SourceTranslationType string

// Source translation types. SourceNone means the rule has no
// source-translation element. SourceUnknown means it has one whose content
// is outside the allowlist (a type NOS does not read): the translation is
// then unknown, never "none", and the rule set is marked incomplete.
const (
	SourceNone             SourceTranslationType = ""
	SourceDynamicIPAndPort SourceTranslationType = "dynamic-ip-and-port"
	SourceDynamicIP        SourceTranslationType = "dynamic-ip"
	SourceStaticIP         SourceTranslationType = "static-ip"
	SourceUnknown          SourceTranslationType = "unknown"
)

// SourceTranslation is the source translation of a NAT rule.
// TranslatedAddresses holds address members (names or IP, prefix or range
// literals) in device order; dynamic-ip-and-port uses either them or
// Interface with an optional InterfaceIP; static-ip has exactly one
// translated address and may be BiDirectional.
//
// Partial is set when the translation holds content NOS does not read: a
// dynamic-ip <fallback> pool or an interface-address <floating-ip>. The
// read fields are then only part of the translation, and the rule set is
// marked incomplete as for SourceUnknown.
type SourceTranslation struct {
	Type                SourceTranslationType
	TranslatedAddresses []string
	Interface           string
	InterfaceIP         string
	BiDirectional       bool
	Partial             bool
}

// DestinationTranslation is the destination translation of a NAT rule.
// Enabled is false when the rule has none. Dynamic marks a
// dynamic-destination-translation (FQDN or group based). TranslatedAddress
// is an address member; TranslatedPort is a single port or empty.
type DestinationTranslation struct {
	Enabled           bool
	Dynamic           bool
	TranslatedAddress string
	TranslatedPort    string
}

// NATRule is one PAN-OS NAT rule of the supported vsys. Index is the
// position in the NAT rulebase (document order, from 0); disabled rules
// are kept in place with Disabled set. Members are validated as in Rule;
// unknown object names are kept as configured.
type NATRule struct {
	Index                  int
	Name                   string
	UUID                   string
	From                   []string
	To                     []string
	Source                 []string
	Destination            []string
	Service                string
	SourceTranslation      SourceTranslation
	DestinationTranslation DestinationTranslation
	Disabled               bool
	Description            string
	Tags                   []string
	// Unmapped lists, as fixed labels in a fixed order without duplicates,
	// the parts of the rule's match or translation that no field above
	// carries: UnmappedToInterface, UnmappedNATType, UnmappedTarget,
	// UnmappedActiveActiveBinding, UnmappedDNSRewrite and UnmappedUnknown
	// (any other element, including the redaction marker <dropped/>, in the
	// rule, a match list, a translation or one of their leaves). A rule
	// with Unmapped set matches or translates other than its fields say; a
	// reader that presents it as complete misrepresents the NAT policy.
	// Default values (to-interface any, nat-type ipv4, target negate no)
	// and NATRuleIgnoredElements are not listed.
	Unmapped []string
}

// Labels of NATRule.Unmapped besides UnmappedTarget and UnmappedUnknown.
// They are fixed strings, never device text.
const (
	// UnmappedToInterface is an egress interface other than "any": the
	// rule matches only traffic leaving through it.
	UnmappedToInterface = "to-interface"
	// UnmappedNATType is a NAT type other than ipv4 (nat64, nptv6): the
	// translation is not the one the translation fields describe.
	UnmappedNATType = "nat-type"
	// UnmappedActiveActiveBinding is an active/active HA device binding:
	// the rule applies on one HA peer only.
	UnmappedActiveActiveBinding = "active-active-device-binding"
	// UnmappedDNSRewrite is DNS rewriting of a destination translation:
	// DNS answers are translated as well.
	UnmappedDNSRewrite = "dns-rewrite"
)

// NATRuleIgnoredElements are the NAT rule elements reviewed as changing
// neither the match nor the translation: the display group tag. They are
// skipped without a trace. (description and tag are read into NATRule.)
var NATRuleIgnoredElements = []string{"group-tag"}

// natLabelOrder is the fixed order of NATRule.Unmapped.
var natLabelOrder = []string{UnmappedToInterface, UnmappedNATType, UnmappedTarget,
	UnmappedActiveActiveBinding, UnmappedDNSRewrite, UnmappedUnknown}

// xmlLeaf is a single-valued element: its name, text and any child
// element. A leaf has neither a namespace (the decoder matches a field tag
// in any namespace) nor children; either, the redaction marker included,
// makes it odd.
type xmlLeaf struct {
	XMLName xml.Name
	Text    string    `xml:",chardata"`
	Other   []xmlElem `xml:",any"`
}

// leafTexts returns the texts of ls and whether any of them is odd: in a
// namespace or with a child element.
func leafTexts(ls []xmlLeaf) (texts []string, odd bool) {
	if ls == nil {
		return nil, false
	}
	texts = make([]string, len(ls))
	for i, l := range ls {
		texts[i] = l.Text
		odd = odd || l.XMLName.Space != "" || len(l.Other) > 0
	}
	return texts, odd
}

// natLabels collects the NATRule.Unmapped labels of one rule.
type natLabels map[string]bool

// leaves returns the texts of ls; an odd leaf (leafTexts) marks
// UnmappedUnknown.
func (u natLabels) leaves(ls []xmlLeaf) []string {
	out, odd := leafTexts(ls)
	if odd {
		u[UnmappedUnknown] = true
	}
	return out
}

// members marks UnmappedUnknown for an unknown child of a member list.
func (u natLabels) members(ms []xmlMembers) {
	for _, m := range ms {
		if len(m.Other) > 0 {
			u[UnmappedUnknown] = true
		}
	}
}

// others marks UnmappedUnknown when es holds any element.
func (u natLabels) others(es []xmlElem) {
	if len(es) > 0 {
		u[UnmappedUnknown] = true
	}
}

// list returns the labels in natLabelOrder, nil for none.
func (u natLabels) list() []string {
	var out []string
	for _, l := range natLabelOrder {
		if u[l] {
			out = append(out, l)
		}
	}
	return out
}

// NATRuleSet is the parsed NAT rulebase of the supported vsys in rule
// order. Incomplete has the meaning of RuleSet.Incomplete and is also set
// when a source translation of unknown type or a partial one (see
// SourceTranslation.Partial) was seen.
type NATRuleSet struct {
	Rules      []NATRule
	Incomplete bool
}

// xmlNATRule is one <entry> of rulebase/nat/rules: the element allowlist
// of ADR 0010 D4 for NAT rules. Elements that change the match or the
// translation without a NATRule field (to-interface, nat-type, target,
// active-active binding, dns-rewrite) are read only to be reported in
// NATRule.Unmapped; NATRuleIgnoredElements are skipped; every other
// element, at any level, is UnmappedUnknown (fail closed).
type xmlNATRule struct {
	Name                          string                 `xml:"name,attr"`
	UUID                          string                 `xml:"uuid,attr"`
	From                          []xmlMembers           `xml:"from"`
	To                            []xmlMembers           `xml:"to"`
	Source                        []xmlMembers           `xml:"source"`
	Destination                   []xmlMembers           `xml:"destination"`
	Service                       []xmlLeaf              `xml:"service"`
	SourceTranslation             []xmlSourceTranslation `xml:"source-translation"`
	DestinationTranslation        []xmlDestTranslation   `xml:"destination-translation"`
	DynamicDestinationTranslation []xmlDestTranslation   `xml:"dynamic-destination-translation"`
	Disabled                      []xmlLeaf              `xml:"disabled"`
	Description                   []xmlLeaf              `xml:"description"`
	Tag                           []xmlMembers           `xml:"tag"`

	// Elements without a NATRule field (reported in NATRule.Unmapped).
	ToInterface         []xmlLeaf   `xml:"to-interface"`
	NATType             []xmlLeaf   `xml:"nat-type"`
	Target              []xmlTarget `xml:"target"`
	ActiveActiveBinding []struct{}  `xml:"active-active-device-binding"`
	// Other holds every other element: NATRuleIgnoredElements are
	// skipped, anything else is UnmappedUnknown.
	Other []xmlElem `xml:",any"`
}

// xmlSourceTranslation holds the allowlisted source translation types.
// FloatingIP and Fallback are not read; their presence only marks the
// translation partial, so their content is decoded into empty structs.
// Other catches every other child at each level (UnmappedUnknown).
type xmlSourceTranslation struct {
	DynamicIPAndPort []struct {
		TranslatedAddress []xmlMembers `xml:"translated-address"`
		InterfaceAddress  []struct {
			Interface  []xmlLeaf  `xml:"interface"`
			IP         []xmlLeaf  `xml:"ip"`
			FloatingIP []struct{} `xml:"floating-ip"`
			Other      []xmlElem  `xml:",any"`
		} `xml:"interface-address"`
		Other []xmlElem `xml:",any"`
	} `xml:"dynamic-ip-and-port"`
	DynamicIP []struct {
		TranslatedAddress []xmlMembers `xml:"translated-address"`
		Fallback          []struct{}   `xml:"fallback"`
		Other             []xmlElem    `xml:",any"`
	} `xml:"dynamic-ip"`
	StaticIP []struct {
		TranslatedAddress []xmlLeaf `xml:"translated-address"`
		BiDirectional     []xmlLeaf `xml:"bi-directional"`
		Other             []xmlElem `xml:",any"`
	} `xml:"static-ip"`
	Other []xmlElem `xml:",any"`
}

// xmlDestTranslation is a static or dynamic destination translation.
// DNSRewrite is not read; its presence is reported (UnmappedDNSRewrite).
type xmlDestTranslation struct {
	TranslatedAddress []xmlLeaf  `xml:"translated-address"`
	TranslatedPort    []xmlLeaf  `xml:"translated-port"`
	DNSRewrite        []struct{} `xml:"dns-rewrite"`
	Other             []xmlElem  `xml:",any"`
}

// unmapped adds to u the NATRule.Unmapped labels of the parts of e that
// parseNATRule does not read. The leaves it reads are checked for child
// elements where they are read (natLabels.leaves).
func (e xmlNATRule) unmapped(u natLabels) {
	if len(e.ToInterface) > 0 {
		v, kids := leafTexts(e.ToInterface)
		if kids || len(v) != 1 || v[0] != "any" {
			u[UnmappedToInterface] = true
		}
	}
	if len(e.NATType) > 0 {
		v, kids := leafTexts(e.NATType)
		if kids || len(v) != 1 || v[0] != "ipv4" {
			u[UnmappedNATType] = true
		}
	}
	for _, t := range e.Target {
		negate, kids := leafTexts(t.Negate)
		if kids || len(negate) > 1 || (len(negate) == 1 && negate[0] != "no") ||
			len(t.Devices) > 0 || len(t.Tags) > 0 || len(t.Other) > 0 {
			u[UnmappedTarget] = true
		}
	}
	if len(e.ActiveActiveBinding) > 0 {
		u[UnmappedActiveActiveBinding] = true
	}
	for _, o := range e.Other {
		if o.XMLName.Space != "" || !slices.Contains(NATRuleIgnoredElements, o.XMLName.Local) {
			u[UnmappedUnknown] = true
		}
	}
	// An unknown child of a match list (the redaction marker included) may
	// narrow that field; the tag list does not change the match.
	for _, ms := range [][]xmlMembers{e.From, e.To, e.Source, e.Destination} {
		u.members(ms)
	}
	for _, x := range e.SourceTranslation {
		u.others(x.Other)
		for _, p := range x.DynamicIPAndPort {
			u.others(p.Other)
			u.members(p.TranslatedAddress)
			for _, ia := range p.InterfaceAddress {
				u.others(ia.Other)
			}
		}
		for _, d := range x.DynamicIP {
			u.others(d.Other)
			u.members(d.TranslatedAddress)
		}
		for _, s := range x.StaticIP {
			u.others(s.Other)
		}
	}
	for _, ds := range [][]xmlDestTranslation{e.DestinationTranslation, e.DynamicDestinationTranslation} {
		for _, d := range ds {
			u.others(d.Other)
			if len(d.DNSRewrite) > 0 {
				u[UnmappedDNSRewrite] = true
			}
		}
	}
}

// ParseNATRules parses the NAT rulebase of a configuration response: a
// read of rulebase/nat/rules of vsys1 (SubtreeNATRules) or of the whole
// vsys. It performs no I/O and applies the same decoding, limits and
// validation rules as ParseSecurityRules. Errors never contain device
// text.
func ParseNATRules(data []byte) (NATRuleSet, error) {
	entries, incomplete, err := decodeRules[xmlNATRule](data, "nat")
	if err != nil {
		return NATRuleSet{}, fmt.Errorf("parse nat rules: %w", err)
	}
	set := NATRuleSet{Incomplete: incomplete}
	if netdevcontract.CheckCount("nat rules", len(entries), MaxNATRules) != nil {
		entries, set.Incomplete = entries[:MaxNATRules], true
	}
	names := make(map[string]struct{}, len(entries))
	set.Rules = make([]NATRule, 0, len(entries))
	for i, e := range entries {
		r, partial, err := parseNATRule(e)
		if err != nil {
			return NATRuleSet{}, fmt.Errorf("parse nat rules: rule %d: %w", i, err)
		}
		if _, dup := names[r.Name]; dup {
			return NATRuleSet{}, fmt.Errorf("parse nat rules: rule %d: %w: name duplicated", i, ErrInvalidConfig)
		}
		names[r.Name] = struct{}{}
		r.Index = i
		set.Incomplete = set.Incomplete || partial
		set.Rules = append(set.Rules, r)
	}
	return set, nil
}

// parseNATRule validates one NAT rule entry. partial reports a list cut at
// its limit or a source translation of unknown type.
func parseNATRule(e xmlNATRule) (NATRule, bool, error) {
	if ValidateName(e.Name) != nil {
		return NATRule{}, false, fmt.Errorf("%w: invalid name", ErrInvalidConfig)
	}
	r := NATRule{Name: e.Name}
	var err error
	if r.UUID, err = ruleUUID(e.UUID); err != nil {
		return NATRule{}, false, err
	}
	u := natLabels{}
	e.unmapped(u)
	var partial bool
	for _, f := range []struct {
		dst  *[]string
		src  []xmlMembers
		kind memberKind
		what string
	}{
		{&r.From, e.From, memberName, "from"},
		{&r.To, e.To, memberName, "to"},
		{&r.Source, e.Source, memberAddress, "source"},
		{&r.Destination, e.Destination, memberAddress, "destination"},
	} {
		ms, cut, err := ruleMembers(f.src, f.kind, f.what)
		if err != nil {
			return NATRule{}, false, err
		}
		if len(ms) == 0 {
			return NATRule{}, false, fmt.Errorf("%w: %s has no members", ErrInvalidConfig, f.what)
		}
		*f.dst, partial = ms, partial || cut
	}
	svc, err := atMostOne(u.leaves(e.Service), "service")
	if err != nil {
		return NATRule{}, false, err
	}
	if ValidateName(svc) != nil {
		return NATRule{}, false, fmt.Errorf("%w: service is missing or invalid", ErrInvalidConfig)
	}
	r.Service = svc

	st, cut, err := sourceTranslation(e.SourceTranslation, u)
	if err != nil {
		return NATRule{}, false, err
	}
	r.SourceTranslation = st
	partial = partial || cut || st.Type == SourceUnknown || st.Partial

	if r.DestinationTranslation, err = destinationTranslation(e.DestinationTranslation, e.DynamicDestinationTranslation, u); err != nil {
		return NATRule{}, false, err
	}
	if r.Disabled, err = yesNo(u.leaves(e.Disabled), "disabled", false); err != nil {
		return NATRule{}, false, err
	}
	if r.Description, err = description(u.leaves(e.Description)); err != nil {
		return NATRule{}, false, err
	}
	tags, cut, err := nameList(e.Tag, netdevcontract.MaxTagsPerObject, "tag")
	if err != nil {
		return NATRule{}, false, err
	}
	r.Tags = tags
	r.Unmapped = u.list()
	return r, partial || cut, nil
}

// singleAddress validates the single-valued address member of a
// translation; it is required.
func singleAddress(vs []string, what string) (string, error) {
	v, err := atMostOne(vs, what)
	if err != nil {
		return "", err
	}
	if v == "" {
		return "", fmt.Errorf("%w: %s missing", ErrInvalidConfig, what)
	}
	a, ok := memberValue(memberAddress, v)
	if !ok {
		return "", fmt.Errorf("%w: %s invalid", ErrInvalidConfig, what)
	}
	return a, nil
}

// sourceTranslation validates the optional source-translation element.
// truncated reports a translated address list cut at MaxRuleMembers.
// A child element of a leaf it reads is reported in u.
func sourceTranslation(xs []xmlSourceTranslation, u natLabels) (st SourceTranslation, truncated bool, err error) {
	switch len(xs) {
	case 0:
		return SourceTranslation{}, false, nil
	case 1:
	default:
		return SourceTranslation{}, false, errRepeated("source-translation")
	}
	x := xs[0]
	kinds := 0
	for _, n := range []int{len(x.DynamicIPAndPort), len(x.DynamicIP), len(x.StaticIP)} {
		if n > 1 {
			return SourceTranslation{}, false, fmt.Errorf("%w: source translation type repeated", ErrInvalidConfig)
		}
		kinds += n
	}
	switch {
	case kinds == 0:
		return SourceTranslation{Type: SourceUnknown}, false, nil
	case kinds > 1:
		return SourceTranslation{}, false, fmt.Errorf("%w: more than one source translation type", ErrInvalidConfig)
	}

	translated := func(ms []xmlMembers) ([]string, bool, error) {
		addrs, cut, err := ruleMembers(ms, memberAddress, "translated-address")
		if err == nil && len(addrs) == 0 {
			err = fmt.Errorf("%w: translated-address missing", ErrInvalidConfig)
		}
		return addrs, cut, err
	}
	switch {
	case len(x.DynamicIPAndPort) == 1:
		p := x.DynamicIPAndPort[0]
		st.Type = SourceDynamicIPAndPort
		switch {
		case len(p.TranslatedAddress) > 0 && len(p.InterfaceAddress) > 0:
			return SourceTranslation{}, false, fmt.Errorf("%w: translated-address and interface-address are exclusive", ErrInvalidConfig)
		case len(p.InterfaceAddress) > 1:
			return SourceTranslation{}, false, errRepeated("interface-address")
		case len(p.InterfaceAddress) == 1:
			ia := p.InterfaceAddress[0]
			itf, err := atMostOne(u.leaves(ia.Interface), "interface")
			if err != nil {
				return SourceTranslation{}, false, err
			}
			if !netdevcontract.ValidInterfaceName(itf) {
				return SourceTranslation{}, false, fmt.Errorf("%w: interface missing or invalid", ErrInvalidConfig)
			}
			st.Interface = itf
			st.Partial = len(ia.FloatingIP) > 0
			if len(ia.IP) > 0 {
				if st.InterfaceIP, err = singleAddress(u.leaves(ia.IP), "ip"); err != nil {
					return SourceTranslation{}, false, err
				}
			}
		default:
			if st.TranslatedAddresses, truncated, err = translated(p.TranslatedAddress); err != nil {
				return SourceTranslation{}, false, err
			}
		}
	case len(x.DynamicIP) == 1:
		st.Type = SourceDynamicIP
		st.Partial = len(x.DynamicIP[0].Fallback) > 0
		if st.TranslatedAddresses, truncated, err = translated(x.DynamicIP[0].TranslatedAddress); err != nil {
			return SourceTranslation{}, false, err
		}
	default:
		s := x.StaticIP[0]
		st.Type = SourceStaticIP
		a, err := singleAddress(u.leaves(s.TranslatedAddress), "translated-address")
		if err != nil {
			return SourceTranslation{}, false, err
		}
		st.TranslatedAddresses = []string{a}
		if st.BiDirectional, err = yesNo(u.leaves(s.BiDirectional), "bi-directional", false); err != nil {
			return SourceTranslation{}, false, err
		}
	}
	return st, truncated, nil
}

// destinationTranslation validates the optional static or dynamic
// destination translation; a rule has at most one of them. A child element
// of a leaf it reads is reported in u.
func destinationTranslation(static, dynamic []xmlDestTranslation, u natLabels) (DestinationTranslation, error) {
	if len(static) > 1 || len(dynamic) > 1 {
		return DestinationTranslation{}, errRepeated("destination-translation")
	}
	if len(static)+len(dynamic) == 0 {
		return DestinationTranslation{}, nil
	}
	if len(static) == 1 && len(dynamic) == 1 {
		return DestinationTranslation{}, fmt.Errorf("%w: static and dynamic destination translation are exclusive", ErrInvalidConfig)
	}
	dt := DestinationTranslation{Enabled: true}
	x := static
	if len(dynamic) == 1 {
		dt.Dynamic, x = true, dynamic
	}
	var err error
	if dt.TranslatedAddress, err = singleAddress(u.leaves(x[0].TranslatedAddress), "translated-address"); err != nil {
		return DestinationTranslation{}, err
	}
	port, err := atMostOne(u.leaves(x[0].TranslatedPort), "translated-port")
	if err != nil {
		return DestinationTranslation{}, err
	}
	if port != "" {
		if _, ok := portNumber(port); !ok {
			return DestinationTranslation{}, fmt.Errorf("%w: translated-port is malformed", ErrInvalidConfig)
		}
	}
	dt.TranslatedPort = port
	return dt, nil
}
