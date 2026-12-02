// SPDX-License-Identifier: AGPL-3.0-or-later

package netdevredact

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/panapi"
)

// TestRedactPANOSKeepsRuleConditionsVisible: for every security rule
// condition the reply has no field for, the parser reports the same
// Unmapped labels on the redacted reply as on the original, so redaction
// never turns a narrowed rule into one that reads as unconditional. The
// condition values (schedule, target device names, unknown content) do not
// survive; member lists stay because the parser must tell "any" apart. The
// reviewed non-narrowing elements leave no trace, not even the marker.
func TestRedactPANOSKeepsRuleConditionsVisible(t *testing.T) {
	rule := func(extra string) string {
		return `<response status="success"><result><rules><entry name="r1">` +
			`<from><member>any</member></from><to><member>any</member></to>` +
			`<source><member>any</member></source><destination><member>any</member></destination>` +
			`<application><member>any</member></application><service><member>any</member></service>` +
			`<action>allow</action>` + extra + `</entry></rules></result></response>`
	}
	for _, tc := range []struct {
		name, in string
		want     []string
		gone     []string
	}{
		{"schedule", rule(`<schedule>SCHED-NAME</schedule>`), []string{panapi.UnmappedSchedule}, []string{"SCHED-NAME"}},
		{"source-hip", rule(`<source-hip><member>corp</member></source-hip>`), []string{panapi.UnmappedSourceHIP}, nil},
		{"source-hip any", rule(`<source-hip><member>any</member></source-hip>`), nil, nil},
		{"destination-hip", rule(`<destination-hip><member>corp</member></destination-hip>`), []string{panapi.UnmappedDestinationHIP}, nil},
		{"hip-profiles", rule(`<hip-profiles><member>corp</member></hip-profiles>`), []string{panapi.UnmappedHIPProfiles}, nil},
		{"source-imsi", rule(`<source-imsi><member>001010123456789</member></source-imsi>`), []string{panapi.UnmappedSourceIMSI}, nil},
		{"source-imei", rule(`<source-imei><member>490154203237518</member></source-imei>`), []string{panapi.UnmappedSourceIMEI}, nil},
		{"source-nw-slice", rule(`<source-nw-slice><member>a</member></source-nw-slice>`), []string{panapi.UnmappedSourceNWSlice}, nil},
		{"target devices", rule(`<target><devices><entry name="SERIAL-123"/></devices></target>`), []string{panapi.UnmappedTarget}, []string{"SERIAL-123"}},
		{"target negate no", rule(`<target><negate>no</negate></target>`), nil, nil},
		{"target unknown child", rule(`<target><foo>X-VAL</foo></target>`), []string{panapi.UnmappedTarget}, []string{"X-VAL", "foo"}},
		{"unknown element", rule(`<future-condition>FUT-VAL</future-condition>`), []string{panapi.UnmappedUnknown},
			[]string{"FUT-VAL", "future-condition"}},
		{"unknown in match list", strings.Replace(rule(""), "<from><member>any</member>", "<from><member>any</member><x>X-VAL</x>", 1),
			[]string{panapi.UnmappedUnknown}, []string{"X-VAL"}},
		{"ignored elements", rule(`<profile-setting><group><member>PROF</member></group></profile-setting><log-setting>LOGFWD</log-setting>` +
			`<qos><marking/></qos><option><x>y</x></option><group-tag>GTAG</group-tag><icmp-unreachable>yes</icmp-unreachable>`),
			nil, []string{"PROF", "LOGFWD", "GTAG", "profile-setting", "log-setting", "group-tag", "icmp-unreachable", "<dropped"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := panapi.ParseSecurityRules([]byte(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			out, _, err := RedactPANOS(PANOSSecurityRules, []byte(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			red, err := panapi.ParseSecurityRules(out)
			if err != nil {
				t.Fatalf("redacted output does not parse: %v\n%s", err, out)
			}
			if !reflect.DeepEqual(raw.Rules[0].Unmapped, tc.want) || !reflect.DeepEqual(red.Rules[0].Unmapped, tc.want) {
				t.Fatalf("Unmapped original %q, redacted %q, want %q\n%s", raw.Rules[0].Unmapped, red.Rules[0].Unmapped, tc.want, out)
			}
			for _, g := range tc.gone {
				if bytes.Contains(out, []byte(g)) {
					t.Errorf("output keeps %q:\n%s", g, out)
				}
			}
		})
	}
}

// TestRedactPANOSKeepsNATElementsVisible: for every NAT rule element that
// changes the match or the translation without a field, the parser reports
// the same Unmapped labels on the redacted reply as on the original, so
// redaction never turns such a rule into one that reads as complete. Only
// the values the parser compares against a default (to-interface,
// nat-type, target negate) survive; the rest is presence only or dropped.
// The reviewed group-tag leaves no trace, not even the marker.
func TestRedactPANOSKeepsNATElementsVisible(t *testing.T) {
	rule := func(extra string) string {
		return `<response status="success"><result><rules><entry name="n1">` +
			`<from><member>any</member></from><to><member>untrust</member></to>` +
			`<source><member>any</member></source><destination><member>any</member></destination>` +
			`<service>any</service>` + extra + `</entry></rules></result></response>`
	}
	vsys := func(extra string) string {
		return `<response status="success"><result><vsys><entry name="vsys1"><rulebase><nat><rules><entry name="n1">` +
			`<from><member>any</member></from><to><member>untrust</member></to>` +
			`<source><member>any</member></source><destination><member>any</member></destination>` +
			`<service>any</service>` + extra + `</entry></rules></nat></rulebase></entry></vsys></result></response>`
	}
	dnat := func(inner string) string {
		return `<destination-translation><translated-address>web-1</translated-address>` + inner + `</destination-translation>`
	}
	for _, tc := range []struct {
		name, in string
		want     []string
		gone     []string
	}{
		{"none", rule(""), nil, []string{"<dropped"}},
		{"to-interface any", rule(`<to-interface>any</to-interface>`), nil, []string{"<dropped"}},
		{"to-interface", rule(`<to-interface>ethernet1/2</to-interface>`), []string{panapi.UnmappedToInterface}, nil},
		{"nat-type ipv4", rule(`<nat-type>ipv4</nat-type>`), nil, []string{"<dropped"}},
		{"nat-type nat64", rule(`<nat-type>nat64</nat-type>`), []string{panapi.UnmappedNATType}, nil},
		{"nat-type nptv6 in vsys form", vsys(`<nat-type>nptv6</nat-type>`), []string{panapi.UnmappedNATType}, nil},
		{"target devices", rule(`<target><devices><entry name="SERIAL-123"/></devices></target>`), []string{panapi.UnmappedTarget}, []string{"SERIAL-123"}},
		{"target tags", rule(`<target><tags><member>TAG-VAL</member></tags></target>`), []string{panapi.UnmappedTarget}, []string{"TAG-VAL"}},
		{"target negate no", rule(`<target><negate>no</negate></target>`), nil, []string{"<dropped"}},
		{"target unknown child", rule(`<target><foo>X-VAL</foo></target>`), []string{panapi.UnmappedTarget}, []string{"X-VAL", "foo"}},
		{"active-active binding", rule(`<active-active-device-binding>AA-VAL</active-active-device-binding>`),
			[]string{panapi.UnmappedActiveActiveBinding}, []string{"AA-VAL"}},
		{"dns-rewrite", rule(dnat(`<dns-rewrite><direction>DIR-VAL</direction></dns-rewrite>`)), []string{panapi.UnmappedDNSRewrite}, []string{"DIR-VAL"}},
		{"dynamic dns-rewrite", rule(`<dynamic-destination-translation><translated-address>web-1</translated-address>` +
			`<dns-rewrite><direction>DIR-VAL</direction></dns-rewrite></dynamic-destination-translation>`), []string{panapi.UnmappedDNSRewrite}, []string{"DIR-VAL"}},
		{"distribution", rule(`<dynamic-destination-translation><translated-address>web-1</translated-address>` +
			`<distribution>DIST-VAL</distribution></dynamic-destination-translation>`), []string{panapi.UnmappedUnknown}, []string{"DIST-VAL"}},
		{"unknown element", rule(`<future-nat>FUT-VAL</future-nat>`), []string{panapi.UnmappedUnknown}, []string{"FUT-VAL", "future-nat"}},
		{"keyword element", rule(`<secret-hint>SEC-VAL</secret-hint>`), []string{panapi.UnmappedUnknown}, []string{"SEC-VAL", "secret-hint"}},
		{"unknown in match list", strings.Replace(rule(""), "<from><member>any</member>", "<from><member>any</member><x>X-VAL</x>", 1),
			[]string{panapi.UnmappedUnknown}, []string{"X-VAL"}},
		{"unknown in service leaf", strings.Replace(rule(""), "<service>any</service>", "<service>any<x>X-VAL</x></service>", 1),
			[]string{panapi.UnmappedUnknown}, []string{"X-VAL"}},
		{"unknown in source-translation", rule(`<source-translation><static-ip><translated-address>b</translated-address>` +
			`<x>X-VAL</x></static-ip></source-translation>`), []string{panapi.UnmappedUnknown}, []string{"X-VAL"}},
		{"unknown in interface-address", rule(`<source-translation><dynamic-ip-and-port><interface-address>` +
			`<interface>ethernet1/1</interface><x>X-VAL</x></interface-address></dynamic-ip-and-port></source-translation>`),
			[]string{panapi.UnmappedUnknown}, []string{"X-VAL"}},
		{"unknown in destination-translation", rule(dnat(`<x>X-VAL</x>`)), []string{panapi.UnmappedUnknown}, []string{"X-VAL"}},
		{"unknown in translated-port", rule(dnat(`<translated-port>80<x>X-VAL</x></translated-port>`)), []string{panapi.UnmappedUnknown}, []string{"X-VAL"}},
		{"namespaced to-interface", rule(`<n:to-interface xmlns:n="urn:x">any</n:to-interface>`), []string{panapi.UnmappedToInterface}, nil},
		{"group-tag", rule(`<group-tag>GTAG</group-tag><description>d</description><tag><member>t</member></tag>`),
			nil, []string{"GTAG", "group-tag", "<dropped"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := panapi.ParseNATRules([]byte(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			out, _, err := RedactPANOS(PANOSNATRules, []byte(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			red, err := panapi.ParseNATRules(out)
			if err != nil {
				t.Fatalf("redacted output does not parse: %v\n%s", err, out)
			}
			if len(raw.Rules) != 1 || len(red.Rules) != 1 {
				t.Fatalf("rules original %d, redacted %d\n%s", len(raw.Rules), len(red.Rules), out)
			}
			if tc.name != "namespaced to-interface" && !reflect.DeepEqual(raw.Rules[0].Unmapped, tc.want) {
				t.Fatalf("Unmapped original %q, want %q", raw.Rules[0].Unmapped, tc.want)
			}
			// the redactor drops the namespaced element: it is unknown there
			wantRed := tc.want
			if tc.name == "namespaced to-interface" {
				wantRed = []string{panapi.UnmappedUnknown}
			}
			if !reflect.DeepEqual(red.Rules[0].Unmapped, wantRed) {
				t.Fatalf("Unmapped redacted %q, want %q\n%s", red.Rules[0].Unmapped, wantRed, out)
			}
			for _, g := range tc.gone {
				if bytes.Contains(out, []byte(g)) {
					t.Errorf("output keeps %q:\n%s", g, out)
				}
			}
		})
	}
}

// TestRedactPANOSIgnoredRuleElementsAreCounted: an element reviewed as not
// narrowing the match is still dropped and counted, like any other.
func TestRedactPANOSIgnoredRuleElementsAreCounted(t *testing.T) {
	in := `<response status="success"><result><rules><entry name="r1"><action>allow</action>` +
		`<profile-setting><group><member>p</member></group></profile-setting><log-setting>l</log-setting></entry></rules></result></response>`
	_, rep, err := RedactPANOS(PANOSSecurityRules, []byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Dropped != 2 {
		t.Fatalf("Dropped = %d, want 2", rep.Dropped)
	}
}

// TestRedactPANOSRuleListsMatchParser: the condition and ignore lists of
// the allowlist are the parser's, so neither drops a condition the other
// reports.
func TestRedactPANOSRuleListsMatchParser(t *testing.T) {
	if !reflect.DeepEqual(securityMemberConditions, panapi.RuleMemberConditions) {
		t.Errorf("member conditions %q, parser %q", securityMemberConditions, panapi.RuleMemberConditions)
	}
	if !reflect.DeepEqual(securityIgnored, panapi.RuleIgnoredElements) {
		t.Errorf("ignored elements %q, parser %q", securityIgnored, panapi.RuleIgnoredElements)
	}
	if !reflect.DeepEqual(natIgnored, panapi.NATRuleIgnoredElements) {
		t.Errorf("NAT ignored elements %q, parser %q", natIgnored, panapi.NATRuleIgnoredElements)
	}
}
