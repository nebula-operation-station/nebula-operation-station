// SPDX-License-Identifier: AGPL-3.0-or-later

package ui

import (
	"strings"
	"testing"
	"time"
)

// The visible text is the short form; the full UTC time stays in the title
// (the format itself is tested in package present).
func TestTimeTag(t *testing.T) {
	tests := []struct {
		name string
		in   time.Time
		want string
	}{
		{"zero renders nothing", time.Time{}, ""},
		{"nonzero renders RFC3339 datetime, short text and full UTC title",
			time.Date(2016, 10, 20, 12, 34, 56, 0, time.UTC),
			`<time datetime="2016-10-20T12:34:56Z"><span class="ts" title="2016-10-20 12:34:56 UTC">20.10.2016 12:34</span></time>`},
		{"non-UTC is converted to UTC",
			time.Date(2016, 10, 20, 14, 34, 56, 0, time.FixedZone("UTC+2", 7200)),
			`<time datetime="2016-10-20T12:34:56Z"><span class="ts" title="2016-10-20 12:34:56 UTC">20.10.2016 12:34</span></time>`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := string(timeTag(tt.in)); got != tt.want {
				t.Errorf("timeTag(%v) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestEventTimeParsesNanosAndCapsBadText(t *testing.T) {
	at, raw := eventTime("2026-11-30T23:48:29.186856494Z")
	if raw != "" || !at.Equal(time.Date(2026, 11, 30, 23, 48, 29, 186856494, time.UTC)) {
		t.Errorf("eventTime nanos = %v, %q", at, raw)
	}
	tests := []struct{ name, in, want string }{
		{"not a time", "yesterday", "yesterday"},
		{"invalid UTF-8", "bad\xff", "bad�"},
		{"too long", strings.Repeat("9", 100), strings.Repeat("9", maxEventTimeText) + "…"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			at, raw := eventTime(tt.in)
			if !at.IsZero() || raw != tt.want {
				t.Errorf("eventTime(%q) = %v, %q; want zero, %q", tt.in, at, raw, tt.want)
			}
		})
	}
}
