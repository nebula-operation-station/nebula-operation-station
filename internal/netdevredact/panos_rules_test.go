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
}
