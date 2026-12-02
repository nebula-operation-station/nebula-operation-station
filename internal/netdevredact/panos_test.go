// SPDX-License-Identifier: AGPL-3.0-or-later

package netdevredact

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/panapi"
)

// hostileRules is a security rulebase reply with content outside the
// allowlist at every level: secret-looking elements, a namespaced element,
// foreign attributes, comments and a processing instruction.
const hostileRules = `<?xml version="1.0" encoding="UTF-8"?>
<!-- comment with password=hunter2 -->
<response status="success" code="19">
  <msg>debug output with token abc</msg>
  <result total-count="1" count="1" admin="someone">
    <rules dirtyId="7">
      <entry name="allow-web" uuid="00000000-0000-4000-8000-000000000001" loc="vsys1" secret-attr="s3cr3t-attr">
        <from><member>trust</member><private-key>PRIVKEY-MATERIAL</private-key></from>
        <to><member>untrust</member></to>
        <source><member>any</member></source>
        <destination><member>any</member></destination>
        <application><member>web-browsing</member></application>
        <service><member>application-default</member></service>
        <action>allow</action>
        <description>web out</description>
        <profile-setting><group><member>strict</member></group></profile-setting>
        <pre-shared-key>PSK-VALUE</pre-shared-key>
        <x:extra xmlns:x="urn:example">NAMESPACED-VALUE</x:extra>
        <?pi PI-VALUE?>
      </entry>
    </rules>
  </result>
</response>`

// TestRedactPANOSDropsEverythingOutsideTheAllowlist: elements, attributes
// and text outside the allowlist never reach the output; the allowlisted
// fields survive and still parse; the drop and the keyword rule are
// counted.
func TestRedactPANOSDropsEverythingOutsideTheAllowlist(t *testing.T) {
	out, rep, err := RedactPANOS(PANOSSecurityRules, []byte(hostileRules))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"hunter2", "debug output", "someone", "dirtyId", "loc=", "s3cr3t-attr",
		"PRIVKEY-MATERIAL", "private-key", "strict", "profile-setting", "PSK-VALUE", "pre-shared-key",
		"NAMESPACED-VALUE", "urn:example", "PI-VALUE", "code=", "total-count"} {
		if bytes.Contains(out, []byte(leak)) {
			t.Errorf("output contains %q:\n%s", leak, out)
		}
	}
	for _, keep := range []string{`name="allow-web"`, `uuid="00000000-0000-4000-8000-000000000001"`, "<member>trust</member>",
		"<action>allow</action>", "<description>web out</description>", "web-browsing"} {
		if !bytes.Contains(out, []byte(keep)) {
			t.Errorf("output lacks %q:\n%s", keep, out)
		}
	}
	// msg, private-key, profile-setting, pre-shared-key, x:extra
	if rep.Dropped != 5 {
		t.Errorf("Dropped = %d, want 5", rep.Dropped)
	}
	// private-key and pre-shared-key match the keyword rule
	if rep.Unknown != 2 {
		t.Errorf("Unknown = %d, want 2", rep.Unknown)
	}
	set, err := panapi.ParseSecurityRules(out)
	if err != nil {
		t.Fatalf("redacted output does not parse: %v", err)
	}
	if len(set.Rules) != 1 || set.Rules[0].Name != "allow-web" || set.Incomplete {
		t.Fatalf("parsed %+v", set)
	}
}

// TestRedactPANOSKeepsParserResultsOnFixtures: for every view the parser
// result of the redacted fixture equals the parser result of the original
// one, so redaction removes nothing the typed read needs.
func TestRedactPANOSKeepsParserResultsOnFixtures(t *testing.T) {
	for _, tc := range []struct {
		view    PANOSView
		fixture string
		parse   func([]byte) (any, error)
	}{
		{PANOSZones, "zones.xml", func(b []byte) (any, error) { return panapi.ParseZones(b) }},
		{PANOSObjects, "objects.xml", func(b []byte) (any, error) {
			o, err := panapi.ParseObjects(b)
			return o.Policy(), err
		}},
		{PANOSSecurityRules, "rules.xml", func(b []byte) (any, error) { return panapi.ParseSecurityRules(b) }},
		{PANOSNATRules, "nat.xml", func(b []byte) (any, error) { return panapi.ParseNATRules(b) }},
		{PANOSRuleHitCounts, "hitcount.xml", func(b []byte) (any, error) { return panapi.ParseRuleHitCounts(b) }},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "panapi", "testdata", tc.fixture))
			if err != nil {
				t.Fatal(err)
			}
			want, err := tc.parse(raw)
			if err != nil {
				t.Fatalf("parse original: %v", err)
			}
			red, _, err := RedactPANOS(tc.view, raw)
			if err != nil {
				t.Fatalf("redact: %v", err)
			}
			got, err := tc.parse(red)
			if err != nil {
				t.Fatalf("parse redacted: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("redacted parse differs:\n got %+v\nwant %+v", got, want)
			}
			if bytes.Contains(red, []byte("secret-hint")) || bytes.Contains(red, []byte("should-be-dropped")) {
				t.Errorf("redacted output keeps dropped content:\n%s", red)
			}
		})
	}
}

// TestRedactPANOSKeepsForeignResultIncomplete: a result whose only child is
// outside the allowlist stays distinguishable from an empty result, so the
// parser still reports it incomplete instead of "nothing configured".
func TestRedactPANOSKeepsForeignResultIncomplete(t *testing.T) {
	in := `<response status="success"><result><unknown-subtree><entry name="a"/></unknown-subtree></result></response>`
	out, _, err := RedactPANOS(PANOSZones, []byte(in))
	if err != nil {
		t.Fatal(err)
	}
	set, err := panapi.ParseZones(out)
	if err != nil {
		t.Fatal(err)
	}
	if !set.Incomplete || len(set.List) != 0 {
		t.Fatalf("got %+v, want incomplete and empty", set)
	}
	empty, _, err := RedactPANOS(PANOSZones, []byte(`<response status="success"><result/></response>`))
	if err != nil {
		t.Fatal(err)
	}
	if set, err := panapi.ParseZones(empty); err != nil || set.Incomplete {
		t.Fatalf("empty result: %+v %v, want complete", set, err)
	}
}

// TestRedactPANOSRefusesBadInput: over-limit, malformed, DTD-bearing,
// non-success and foreign-root inputs are refused with a sentinel and the
// error never repeats input text.
func TestRedactPANOSRefusesBadInput(t *testing.T) {
	deep := strings.Repeat("<a>", netdevcontract.MaxXMLDepth+1) + strings.Repeat("</a>", netdevcontract.MaxXMLDepth+1)
	for _, tc := range []struct {
		name string
		in   string
		want error
	}{
		{"empty", "", ErrMalformed},
		{"not xml", "SECRET-TEXT not xml", ErrMalformed},
		{"unclosed", `<response status="success"><result>SECRET-TEXT`, ErrMalformed},
		{"mismatched", `<response status="success"><result></rules></response>`, ErrMalformed},
		{"dtd", `<!DOCTYPE r [<!ENTITY x "SECRET-TEXT">]><response status="success"><result>&x;</result></response>`, ErrMalformed},
		{"error status", `<response status="error"><msg>SECRET-TEXT</msg></response>`, ErrMalformed},
		{"foreign root", `<config>SECRET-TEXT</config>`, ErrMalformed},
		{"two roots", `<response status="success"/><response status="success"/>`, ErrMalformed},
		{"too deep", `<response status="success"><result>` + deep + `</result></response>`, ErrOverLimit},
		{"too large", `<response status="success"><result>` + strings.Repeat("x", netdevcontract.MaxPANOSConfigResponseBytes) + `</result></response>`, ErrOverLimit},
		{"invalid utf8", "<response status=\"success\"><result>\xff</result></response>", ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := RedactPANOS(PANOSZones, []byte(tc.in))
			if !errors.Is(err, tc.want) || out != nil {
				t.Fatalf("got %q, %v; want %v and no output", out, err, tc.want)
			}
			if strings.Contains(err.Error(), "SECRET-TEXT") {
				t.Fatalf("error repeats input: %v", err)
			}
		})
	}
}

// TestRedactPANOSRefusesUnknownView: a view outside the closed set has no
// allowlist and is refused.
func TestRedactPANOSRefusesUnknownView(t *testing.T) {
	for _, v := range []PANOSView{0, PANOSRuleHitCounts + 1, -1} {
		if _, _, err := RedactPANOS(v, []byte(`<response status="success"><result/></response>`)); !errors.Is(err, ErrUnknownView) {
			t.Errorf("view %d: %v, want ErrUnknownView", v, err)
		}
	}
}

// TestRedactPANOSViewsAreDisjoint: the allowlist of one read does not pass
// the subtree of another (a hit-count view never passes rule content).
func TestRedactPANOSViewsAreDisjoint(t *testing.T) {
	out, rep, err := RedactPANOS(PANOSRuleHitCounts, []byte(hostileRules))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("allow-web")) || rep.Dropped == 0 {
		t.Fatalf("hit-count view passed rule content: %s (%+v)", out, rep)
	}
}

// nearCapRules is a security rulebase reply of at least minBytes made of
// rules whose descriptions are mostly quotes and apostrophes, with
// self-closing elements (xml.Encoder wrote each quote as a 5-byte
// reference and expanded every self-closing tag).
func nearCapRules(minBytes int) (string, int, string) {
	desc := strings.Repeat(`"'`, 400) + " ok"
	var b strings.Builder
	b.WriteString(`<response status="success"><result><rules>`)
	n := 0
	for b.Len() < minBytes {
		fmt.Fprintf(&b, `<entry name="r%d"><from><member>trust</member></from><to><member>untrust</member></to>`+
			`<source><member>any</member></source><destination><member>any</member></destination>`+
			`<application><member>any</member></application><service><member>any</member></service>`+
			`<action>allow</action><description>%s</description><tag/><x-dropped/></entry>`, n, desc)
		n++
	}
	b.WriteString(`</rules></result></response>`)
	return b.String(), n, desc
}

// TestRedactPANOSNearCapReplyStaysParseable: a reply just under the byte
// cap whose kept text is full of quotes and whose elements are
// self-closing comes out no larger than it went in, so the parser (same
// cap) accepts it with every rule and description intact.
func TestRedactPANOSNearCapReplyStaysParseable(t *testing.T) {
	in, n, desc := nearCapRules(MaxPANOSInputBytes - 4<<10)
	if len(in) > MaxPANOSInputBytes {
		t.Fatalf("fixture %d bytes over the cap", len(in))
	}
	out, _, err := RedactPANOS(PANOSSecurityRules, []byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(out) > len(in) {
		t.Fatalf("redacted output grew: %d > %d bytes", len(out), len(in))
	}
	set, err := panapi.ParseSecurityRules(out)
	if err != nil {
		t.Fatalf("parser refused the redacted near-cap reply: %v", err)
	}
	if len(set.Rules) != n || set.Rules[n-1].Description != desc {
		t.Fatalf("%d rules (want %d), last description %q", len(set.Rules), n, set.Rules[n-1].Description)
	}
}

// TestRedactPANOSOutputOverCapIsRefused: a reply whose escaping still
// grows it past the cap (CDATA full of '<', each re-escaped as &lt;) is
// refused as over limit with no output, never handed on larger than the
// parser accepts.
func TestRedactPANOSOutputOverCapIsRefused(t *testing.T) {
	cdata := `<![CDATA[` + strings.Repeat("<", 4000) + `]]>`
	var b strings.Builder
	b.WriteString(`<response status="success"><result><rules>`)
	for i := 0; b.Len() < MaxPANOSInputBytes-8<<10; i++ {
		fmt.Fprintf(&b, `<entry name="r%d"><description>%s</description></entry>`, i, cdata)
	}
	b.WriteString(`</rules></result></response>`)
	if err := netdevcontract.CheckXML([]byte(b.String()), MaxPANOSInputBytes); err != nil {
		t.Fatalf("fixture refused by the input check: %v", err)
	}
	out, _, err := RedactPANOS(PANOSSecurityRules, []byte(b.String()))
	if !errors.Is(err, ErrOverLimit) || out != nil {
		t.Fatalf("got %d bytes, %v; want ErrOverLimit and no output", len(out), err)
	}
}

// TestRedactPANOSEscapingRoundTrips: the minimal escaping keeps every
// kept text and attribute value exactly as the decoder read it, and never
// lets text close a CDATA section or open markup.
func TestRedactPANOSEscapingRoundTrips(t *testing.T) {
	const text = "a \"q\" 'a'\tb\nc &amp; &lt;x&gt; ]]&gt; &#13;d<![CDATA[]]]]><![CDATA[>]]>"
	in := `<response status="success"><result><rules><entry name='n"1' uuid="u&amp;1"><description>` + text +
		`</description><tag><member/></tag></entry></rules></result></response>`
	type entry struct {
		Name        string `xml:"name,attr"`
		UUID        string `xml:"uuid,attr"`
		Description string `xml:"description"`
	}
	type doc struct {
		Entries []entry `xml:"result>rules>entry"`
	}
	var want, got doc
	if err := xml.Unmarshal([]byte(in), &want); err != nil {
		t.Fatal(err)
	}
	out, _, err := RedactPANOS(PANOSSecurityRules, []byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(out, &got); err != nil {
		t.Fatalf("output does not decode: %v\n%s", err, out)
	}
	if !reflect.DeepEqual(got, want) || len(want.Entries) != 1 || !strings.Contains(want.Entries[0].Description, "]]>") ||
		!strings.Contains(want.Entries[0].Description, "\r") {
		t.Fatalf("round trip differs:\n got %+v\nwant %+v\n%s", got, want, out)
	}
	if !bytes.Contains(out, []byte("<member/>")) || bytes.Contains(out, []byte("]]>")) {
		t.Fatalf("output not minimal or contains a raw ]]>: %s", out)
	}
}

func FuzzRedactPANOS(f *testing.F) {
	f.Add([]byte(hostileRules))
	f.Add([]byte(`<response status="success"><result><zone><entry name="a"><network><layer3><member>e1</member></layer3></network></entry></zone></result></response>`))
	f.Fuzz(func(t *testing.T, in []byte) {
		for v := PANOSZones; v <= PANOSRuleHitCounts; v++ {
			out, _, err := RedactPANOS(v, in)
			if err != nil {
				if out != nil {
					t.Fatal("output on error")
				}
				continue
			}
			if err := netdevcontract.CheckXML(out, 4*netdevcontract.MaxPANOSConfigResponseBytes); err != nil {
				t.Fatalf("redacted output is not well-formed: %v", err)
			}
			// Idempotent: redacting the output again changes nothing.
			again, _, err := RedactPANOS(v, out)
			if err != nil || !bytes.Equal(again, out) {
				t.Fatalf("not idempotent: %v\n%s\n%s", err, out, again)
			}
		}
	})
}
