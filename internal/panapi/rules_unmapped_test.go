// SPDX-License-Identifier: AGPL-3.0-or-later

package panapi

import (
	"reflect"
	"strings"
	"testing"
)

// unmappedRuleCases are rule extras with the Rule.Unmapped labels they must
// yield: every match condition without a Rule field, unknown elements
// (fail closed), and the counter-probes that set no condition. The
// netdevredact tests reuse the inputs through the exported labels.
var unmappedRuleCases = []struct {
	name  string
	extra string
	want  []string
}{
	{"no extra", "", nil},
	{"schedule", `<schedule>office-hours</schedule>`, []string{UnmappedSchedule}},
	{"empty schedule", `<schedule/>`, []string{UnmappedSchedule}},
	{"source-hip", `<source-hip><member>corp-laptop</member></source-hip>`, []string{UnmappedSourceHIP}},
	{"source-hip any", `<source-hip><member>any</member></source-hip>`, nil},
	{"source-hip any and more", `<source-hip><member>any</member><member>corp-laptop</member></source-hip>`, []string{UnmappedSourceHIP}},
	{"source-hip repeated", `<source-hip><member>any</member></source-hip><source-hip><member>any</member></source-hip>`, []string{UnmappedSourceHIP}},
	{"source-hip unknown child", `<source-hip><member>any</member><x/></source-hip>`, []string{UnmappedSourceHIP}},
	{"destination-hip", `<destination-hip><member>no-hip</member></destination-hip>`, []string{UnmappedDestinationHIP}},
	{"destination-hip any", `<destination-hip><member>any</member></destination-hip>`, nil},
	{"hip-profiles", `<hip-profiles><member>no-hip</member></hip-profiles>`, []string{UnmappedHIPProfiles}},
	{"hip-profiles any", `<hip-profiles><member>any</member></hip-profiles>`, nil},
	{"source-imsi", `<source-imsi><member>001010123456789</member></source-imsi>`, []string{UnmappedSourceIMSI}},
	{"source-imei", `<source-imei><member>490154203237518</member></source-imei>`, []string{UnmappedSourceIMEI}},
	{"source-nw-slice", `<source-nw-slice><member>slice-a</member></source-nw-slice>`, []string{UnmappedSourceNWSlice}},
	{"5G any", `<source-imsi><member>any</member></source-imsi><source-imei><member>any</member></source-imei>` +
		`<source-nw-slice><member>any</member></source-nw-slice>`, nil},
	{"target devices", `<target><devices><entry name="007951000012345"/></devices><negate>no</negate></target>`, []string{UnmappedTarget}},
	{"target tags", `<target><tags><member>branch</member></tags></target>`, []string{UnmappedTarget}},
	{"target negate", `<target><negate>yes</negate></target>`, []string{UnmappedTarget}},
	{"target negate no", `<target><negate>no</negate></target>`, nil},
	{"target unknown child", `<target><negate>no</negate><x/></target>`, []string{UnmappedTarget}},
	{"unknown element", `<future-condition><member>x</member></future-condition>`, []string{UnmappedUnknown}},
	{"redaction marker", `<dropped/>`, []string{UnmappedUnknown}},
	{"namespaced ignored name", `<n:profile-setting xmlns:n="urn:x"/>`, []string{UnmappedUnknown}},
	{"ignored elements", `<profile-setting><group><member>default</member></group></profile-setting>` +
		`<log-setting>fwd</log-setting><qos><marking/></qos><option><disable-server-response-inspection>no</disable-server-response-inspection></option>` +
		`<group-tag>g</group-tag><icmp-unreachable>yes</icmp-unreachable>`, nil},
	{"several, fixed order without duplicates", `<x1/><target><negate>yes</negate></target><schedule>s</schedule><x2/>` +
		`<destination-hip><member>h</member></destination-hip>`, []string{UnmappedSchedule, UnmappedDestinationHIP, UnmappedTarget, UnmappedUnknown}},
}

// TestParseSecurityRulesReportsUnmappedConditions: every match condition
// the Rule has no field for is reported in Unmapped with a fixed label;
// absent or "any" conditions and the reviewed non-narrowing elements are
// not. Labels never carry device text.
func TestParseSecurityRulesReportsUnmappedConditions(t *testing.T) {
	for _, tc := range unmappedRuleCases {
		t.Run(tc.name, func(t *testing.T) {
			set, err := ParseSecurityRules(rulesBody(minimalRule("r1", tc.extra)))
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
				t.Fatal("an unmapped condition marks the rule, not the rule set")
			}
		})
	}
}

// TestParseSecurityRulesUnknownChildOfMatchListIsUnmapped: an unknown child
// (or the redaction marker) inside a mapped match list may narrow that
// field and is reported; inside the tag list it does not change the match.
func TestParseSecurityRulesUnknownChildOfMatchListIsUnmapped(t *testing.T) {
	for _, field := range []string{"from", "to", "source", "destination", "application", "service"} {
		entry := strings.Replace(minimalRule("r1", ""), "<"+field+"><member>any</member>", "<"+field+"><member>any</member><dropped/>", 1)
		set, err := ParseSecurityRules(rulesBody(entry))
		if err != nil {
			t.Fatalf("%s: %v", field, err)
		}
		if got := set.Rules[0].Unmapped; !reflect.DeepEqual(got, []string{UnmappedUnknown}) {
			t.Errorf("%s: Unmapped = %q", field, got)
		}
	}
	for _, field := range []string{"source-user", "category"} {
		set, err := ParseSecurityRules(rulesBody(minimalRule("r1", "<"+field+"><member>any</member><x/></"+field+">")))
		if err != nil {
			t.Fatalf("%s: %v", field, err)
		}
		if got := set.Rules[0].Unmapped; !reflect.DeepEqual(got, []string{UnmappedUnknown}) {
			t.Errorf("%s: Unmapped = %q", field, got)
		}
	}
	set, err := ParseSecurityRules(rulesBody(minimalRule("r1", "<tag><member>nos</member><x/></tag>")))
	if err != nil {
		t.Fatal(err)
	}
	if got := set.Rules[0].Unmapped; got != nil {
		t.Errorf("tag list: Unmapped = %q, want none", got)
	}
}

// TestParseSecurityRulesFixtureUnmapped: in the fixture only the rule with
// an unreviewed element is reported; profile-setting is not.
func TestParseSecurityRulesFixtureUnmapped(t *testing.T) {
	set, err := ParseSecurityRules(readFixture(t, "rules.xml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range set.Rules {
		want := []string(nil)
		if r.Name == "hostile-text" {
			want = []string{UnmappedUnknown}
		}
		if !reflect.DeepEqual(r.Unmapped, want) {
			t.Errorf("%s: Unmapped = %q, want %q", r.Name, r.Unmapped, want)
		}
	}
}
