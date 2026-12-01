// SPDX-License-Identifier: AGPL-3.0-or-later

package theme

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDefaultThemeIsDarkWithoutValidCookie(t *testing.T) {
	if Default != Dark {
		t.Fatalf("Default = %q, want %q", Default, Dark)
	}
	cases := []struct {
		name   string
		cookie *http.Cookie
		want   string
	}{
		{"no cookie", nil, Dark},
		{"empty", &http.Cookie{Name: CookieName, Value: ""}, Dark},
		{"unknown", &http.Cookie{Name: CookieName, Value: "neon"}, Dark},
		{"hostile", &http.Cookie{Name: CookieName, Value: `dark"onload=x`}, Dark},
		{"case differs", &http.Cookie{Name: CookieName, Value: "Light"}, Dark},
		{"system kept", &http.Cookie{Name: CookieName, Value: System}, System},
		{"light kept", &http.Cookie{Name: CookieName, Value: Light}, Light},
		{"dark kept", &http.Cookie{Name: CookieName, Value: Dark}, Dark},
		{"other cookie ignored", &http.Cookie{Name: "nebula_nav", Value: Light}, Dark},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if c.cookie != nil {
				r.AddCookie(c.cookie)
			}
			if got := FromRequest(r); got != c.want {
				t.Errorf("FromRequest = %q, want %q", got, c.want)
			}
		})
	}
}

func TestNormalizeKeepsOnlyAcceptedValues(t *testing.T) {
	for _, v := range []string{System, Light, Dark} {
		if got := Normalize(v); got != v {
			t.Errorf("Normalize(%q) = %q", v, got)
		}
	}
	for _, v := range []string{"", "auto", "DARK", " dark", "<script>"} {
		if got := Normalize(v); got != Default {
			t.Errorf("Normalize(%q) = %q, want %q", v, got, Default)
		}
	}
}
