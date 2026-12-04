// SPDX-License-Identifier: AGPL-3.0-or-later

package netdevredact

import (
	"strings"
	"testing"
)

// TestRedactCBSFieldsReplacesKeywordMatches: every free-text field whose
// value matches the fail-closed keyword rule (any case, anywhere in the
// value) is replaced by the fixed marker and counted; other values,
// including empty ones, pass unchanged.
func TestRedactCBSFieldsReplacesKeywordMatches(t *testing.T) {
	for _, tc := range []struct {
		in     string
		redact bool
	}{
		{"", false},
		{"uplink to core", false},
		{"gi1/0/24", false},
		{"00:11:22:33:44:55", false},
		{"CBS350-24T-4G", false},
		{"pw=Pass1234", true},
		{"wifi PSK hunter2", true},
		{"SECRET vlan", true},
		{"snmp community public", true},
		{"api-token abc", true},
		{"cert-host", true},
		{"private-net", true},
		{"hash 5f4dcc3b", true},
		{"monkey island", true}, // fail closed: "key" inside a word
	} {
		v := tc.in
		rep := RedactCBSFields(&v)
		if tc.redact {
			if v != CBSRedactedMarker || rep.Unknown != 1 {
				t.Errorf("%q: got %q, unknown %d; want the marker and 1", tc.in, v, rep.Unknown)
			}
			if strings.Contains(v, tc.in) {
				t.Errorf("%q: redacted value still holds the input", tc.in)
			}
			continue
		}
		if v != tc.in || rep.Unknown != 0 {
			t.Errorf("%q: got %q, unknown %d; want unchanged", tc.in, v, rep.Unknown)
		}
	}
}

// TestRedactCBSFieldsCountsEachFieldAndSkipsNil: several fields are
// handled in one call, a nil pointer is skipped, and the count covers
// only the replaced fields.
func TestRedactCBSFieldsCountsEachFieldAndSkipsNil(t *testing.T) {
	a, b, c := "password here", "plain", "Community x"
	rep := RedactCBSFields(&a, nil, &b, &c)
	if a != CBSRedactedMarker || b != "plain" || c != CBSRedactedMarker || rep.Unknown != 2 {
		t.Fatalf("got %q %q %q unknown %d", a, b, c, rep.Unknown)
	}
	if got := RedactCBSFields(); got.Unknown != 0 {
		t.Fatalf("empty call counted %d", got.Unknown)
	}
}

// TestCBSRedactedMarkerIsInert: the marker itself does not match the
// keyword rule (a second pass leaves it alone) and is plain printable
// ASCII, so it passes the contract text rule.
func TestCBSRedactedMarkerIsInert(t *testing.T) {
	v := CBSRedactedMarker
	if rep := RedactCBSFields(&v); rep.Unknown != 0 || v != CBSRedactedMarker {
		t.Fatalf("marker re-redacted: %q %d", v, rep.Unknown)
	}
	for _, r := range CBSRedactedMarker {
		if r < 0x20 || r > 0x7e {
			t.Fatalf("marker holds %U", r)
		}
	}
}

func FuzzRedactCBSFields(f *testing.F) {
	for _, s := range []string{"", "plain", "Password", "kEy", "écert"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v := s
		rep := RedactCBSFields(&v)
		match := keywordRule.MatchString(s)
		switch {
		case match && (v != CBSRedactedMarker || rep.Unknown != 1):
			t.Fatalf("%q matched but got %q %d", s, v, rep.Unknown)
		case !match && (v != s || rep.Unknown != 0):
			t.Fatalf("%q did not match but got %q %d", s, v, rep.Unknown)
		}
	})
}
