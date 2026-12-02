// SPDX-License-Identifier: AGPL-3.0-or-later

package panapi

import (
	"reflect"
	"strings"
	"testing"
)

// unmappedNATCases are NAT rule extras with the NATRule.Unmapped labels
// they must yield: every element that changes the match or the translation
// without a NATRule field, unknown elements and the redaction marker
// anywhere in the rule (fail closed), and the counter-probes that set
// nothing. The netdevredact tests reuse the inputs through the exported
// labels.
var unmappedNATCases = []struct {
	name  string
	extra string
	want  []string
}{
	{"no extra", "", nil},
	{"to-interface any", `<to-interface>any</to-interface>`, nil},
	{"to-interface", `<to-interface>ethernet1/2</to-interface>`, []string{UnmappedToInterface}},
	{"empty to-interface", `<to-interface/>`, []string{UnmappedToInterface}},
	{"to-interface repeated", `<to-interface>any</to-interface><to-interface>any</to-interface>`, []string{UnmappedToInterface}},
	{"nat-type ipv4", `<nat-type>ipv4</nat-type>`, nil},
	{"nat-type nat64", `<nat-type>nat64</nat-type>`, []string{UnmappedNATType}},
	{"nat-type nptv6", `<nat-type>nptv6</nat-type>`, []string{UnmappedNATType}},
	{"empty nat-type", `<nat-type/>`, []string{UnmappedNATType}},
	{"target devices", `<target><devices><entry name="007951000012345"/></devices><negate>no</negate></target>`, []string{UnmappedTarget}},
	{"target tags", `<target><tags><member>branch</member></tags></target>`, []string{UnmappedTarget}},
	{"target negate", `<target><negate>yes</negate></target>`, []string{UnmappedTarget}},
	{"target negate no", `<target><negate>no</negate></target>`, nil},
	{"target unknown child", `<target><negate>no</negate><x/></target>`, []string{UnmappedTarget}},
	{"target negate with child", `<target><negate>no<dropped/></negate></target>`, []string{UnmappedTarget}},
	{"active-active binding", `<active-active-device-binding>primary</active-active-device-binding>`, []string{UnmappedActiveActiveBinding}},
	{"active-active binding both", `<active-active-device-binding>both</active-active-device-binding>`, []string{UnmappedActiveActiveBinding}},
	{"dns-rewrite", `<destination-translation><translated-address>web-1</translated-address>` +
		`<dns-rewrite><direction>reverse</direction></dns-rewrite></destination-translation>`, []string{UnmappedDNSRewrite}},
	{"dynamic dns-rewrite", `<dynamic-destination-translation><translated-address>web-1</translated-address>` +
		`<dns-rewrite/></dynamic-destination-translation>`, []string{UnmappedDNSRewrite}},
	{"unknown element", `<future-nat-condition><member>x</member></future-nat-condition>`, []string{UnmappedUnknown}},
	{"redaction marker", `<dropped/>`, []string{UnmappedUnknown}},
	{"ignored elements", `<group-tag>g</group-tag><description>d</description><tag><member>t</member></tag>`, nil},
	{"namespaced ignored name", `<n:group-tag xmlns:n="urn:x"/>`, []string{UnmappedUnknown}},
	{"namespaced to-interface any", `<n:to-interface xmlns:n="urn:x">any</n:to-interface>`, []string{UnmappedToInterface}},
	{"namespaced nat-type ipv4", `<n:nat-type xmlns:n="urn:x">ipv4</n:nat-type>`, []string{UnmappedNATType}},
	{"namespaced description", `<n:description xmlns:n="urn:x">d</n:description>`, []string{UnmappedUnknown}},
	{"marker in tag list", `<tag><member>t</member><dropped/></tag>`, nil},
	{"marker in source-translation", `<source-translation><static-ip><translated-address>b</translated-address></static-ip>` +
		`<dropped/></source-translation>`, []string{UnmappedUnknown}},
	{"marker in dynamic-ip-and-port", `<source-translation><dynamic-ip-and-port><translated-address><member>a</member></translated-address>` +
		`<dropped/></dynamic-ip-and-port></source-translation>`, []string{UnmappedUnknown}},
	{"marker in pat translated-address", `<source-translation><dynamic-ip-and-port><translated-address><member>a</member>` +
		`<dropped/></translated-address></dynamic-ip-and-port></source-translation>`, []string{UnmappedUnknown}},
	{"marker in interface-address", `<source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface>` +
		`<dropped/></interface-address></dynamic-ip-and-port></source-translation>`, []string{UnmappedUnknown}},
	{"marker in interface", `<source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1<dropped/></interface>` +
		`</interface-address></dynamic-ip-and-port></source-translation>`, []string{UnmappedUnknown}},
	{"marker in interface ip", `<source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface>` +
		`<ip>203.0.113.1/24<dropped/></ip></interface-address></dynamic-ip-and-port></source-translation>`, []string{UnmappedUnknown}},
	{"marker in dynamic-ip", `<source-translation><dynamic-ip><translated-address><member>a</member></translated-address>` +
		`<dropped/></dynamic-ip></source-translation>`, []string{UnmappedUnknown}},
	{"marker in dynamic-ip translated-address", `<source-translation><dynamic-ip><translated-address><member>a</member>` +
		`<dropped/></translated-address></dynamic-ip></source-translation>`, []string{UnmappedUnknown}},
	{"marker in static-ip", `<source-translation><static-ip><translated-address>b</translated-address>` +
		`<dropped/></static-ip></source-translation>`, []string{UnmappedUnknown}},
	{"marker in static translated-address", `<source-translation><static-ip><translated-address>b<dropped/></translated-address>` +
		`</static-ip></source-translation>`, []string{UnmappedUnknown}},
	{"marker in bi-directional", `<source-translation><static-ip><translated-address>b</translated-address>` +
		`<bi-directional>yes<dropped/></bi-directional></static-ip></source-translation>`, []string{UnmappedUnknown}},
	{"marker in destination-translation", `<destination-translation><translated-address>web-1</translated-address>` +
		`<dropped/></destination-translation>`, []string{UnmappedUnknown}},
	{"marker in dst translated-address", `<destination-translation><translated-address>web-1<dropped/></translated-address>` +
		`</destination-translation>`, []string{UnmappedUnknown}},
	{"marker in dst translated-port", `<destination-translation><translated-address>web-1</translated-address>` +
		`<translated-port>80<dropped/></translated-port></destination-translation>`, []string{UnmappedUnknown}},
	{"marker in dynamic-destination-translation", `<dynamic-destination-translation><translated-address>web-1</translated-address>` +
		`<dropped/></dynamic-destination-translation>`, []string{UnmappedUnknown}},
	{"distribution", `<dynamic-destination-translation><translated-address>web-1</translated-address>` +
		`<distribution>round-robin</distribution></dynamic-destination-translation>`, []string{UnmappedUnknown}},
	{"marker in disabled", `<disabled>no<dropped/></disabled>`, []string{UnmappedUnknown}},
	{"several, fixed order without duplicates", `<x1/><dns-rewrite-not-here/><active-active-device-binding>0</active-active-device-binding>` +
		`<target><negate>yes</negate></target><nat-type>nat64</nat-type><to-interface>ethernet1/3</to-interface><x2/>` +
		`<destination-translation><translated-address>web-1</translated-address><dns-rewrite/></destination-translation>`,
		[]string{UnmappedToInterface, UnmappedNATType, UnmappedTarget, UnmappedActiveActiveBinding, UnmappedDNSRewrite, UnmappedUnknown}},
}

// TestParseNATRulesReportsUnmappedElements: every NAT rule element that
// changes the match or the translation without a NATRule field is reported
// in Unmapped with a fixed label; absent or default values (to-interface
// any, nat-type ipv4, target negate no) and the reviewed elements without
// effect are not. An unmapped element marks the rule, not the rule set.
func TestParseNATRulesReportsUnmappedElements(t *testing.T) {
	for _, tc := range unmappedNATCases {
		t.Run(tc.name, func(t *testing.T) {
			set, err := ParseNATRules(natBody(minimalNAT("n", tc.extra)))
			if err != nil {
				t.Fatal(err)
			}
			if len(set.Rules) != 1 {
				t.Fatalf("rules %+v", set.Rules)
			}
			if got := set.Rules[0].Unmapped; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Unmapped = %q, want %q", got, tc.want)
			}
			if set.Incomplete {
				t.Fatal("an unmapped element marks the rule, not the rule set")
			}
		})
	}
}

// TestParseNATRulesUnknownChildOfMatchListIsUnmapped: an unknown child (or
// the redaction marker) inside a NAT match list may narrow that field and
// is reported; the service leaf as well.
func TestParseNATRulesUnknownChildOfMatchListIsUnmapped(t *testing.T) {
	for _, field := range []string{"from", "to", "source", "destination"} {
		entry := minimalNAT("n", "")
		i := strings.Index(entry, "<"+field+"><member>")
		j := strings.Index(entry[i:], "</"+field+">")
		if i < 0 || j < 0 {
			t.Fatalf("%s: not in minimalNAT", field)
		}
		entry = entry[:i+j] + "<dropped/>" + entry[i+j:]
		set, err := ParseNATRules(natBody(entry))
		if err != nil {
			t.Fatalf("%s: %v", field, err)
		}
		if got := set.Rules[0].Unmapped; !reflect.DeepEqual(got, []string{UnmappedUnknown}) {
			t.Errorf("%s: Unmapped = %q", field, got)
		}
	}
	entry := strings.Replace(minimalNAT("n", ""), "<service>any</service>", "<service>any<dropped/></service>", 1)
	set, err := ParseNATRules(natBody(entry))
	if err != nil {
		t.Fatal(err)
	}
	if got := set.Rules[0].Unmapped; !reflect.DeepEqual(got, []string{UnmappedUnknown}) {
		t.Errorf("service: Unmapped = %q", got)
	}
	if set.Rules[0].Service != "any" {
		t.Errorf("service = %q", set.Rules[0].Service)
	}
}

// TestParseNATRulesUnmappedKeepsTranslation: an unmapped element is
// reported next to the read translation; it neither drops the rule nor
// changes the fields that were read.
func TestParseNATRulesUnmappedKeepsTranslation(t *testing.T) {
	set, err := ParseNATRules(natBody(minimalNAT("n", `<to-interface>ethernet1/2</to-interface>`+
		`<destination-translation><translated-address>web-1</translated-address><translated-port>80</translated-port>`+
		`<dns-rewrite><direction>reverse</direction></dns-rewrite></destination-translation>`)))
	if err != nil {
		t.Fatal(err)
	}
	r := set.Rules[0]
	want := DestinationTranslation{Enabled: true, TranslatedAddress: "web-1", TranslatedPort: "80"}
	if r.DestinationTranslation != want || !reflect.DeepEqual(r.Unmapped, []string{UnmappedToInterface, UnmappedDNSRewrite}) {
		t.Fatalf("rule %+v", r)
	}
}

// TestParseNATRulesUnmappedLabelsCarryNoDeviceText: the labels are fixed
// strings; the element values never appear in them.
func TestParseNATRulesUnmappedLabelsCarryNoDeviceText(t *testing.T) {
	set, err := ParseNATRules(natBody(minimalNAT("n", `<to-interface>IFVAL</to-interface><nat-type>TYPEVAL</nat-type>`+
		`<active-active-device-binding>AAVAL</active-active-device-binding><FUTVAL/>`)))
	if err != nil {
		t.Fatal(err)
	}
	labels := strings.Join(set.Rules[0].Unmapped, ",")
	for _, v := range []string{"IFVAL", "TYPEVAL", "AAVAL", "FUTVAL"} {
		if strings.Contains(labels, v) {
			t.Errorf("labels %q carry %q", labels, v)
		}
	}
}
