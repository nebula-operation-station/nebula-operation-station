// SPDX-License-Identifier: AGPL-3.0-or-later

package present

import (
	"html/template"
	"strings"
	"testing"
	"time"
)

var presentNow = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// timeFunc returns the named time template function as a string function.
func timeFunc(f template.FuncMap, name string) func(time.Time) string {
	g := f[name].(func(time.Time) template.HTML)
	return func(t time.Time) string { return string(g(t)) }
}

// pillFunc returns the pill template function as a string function.
func pillFunc() func(any) string {
	g := Funcs(nil)["pill"].(func(any) template.HTML)
	return func(v any) string { return string(g(v)) }
}

func TestShortTimeBoundaries(t *testing.T) {
	tests := []struct {
		name string
		in   time.Time
		want string
	}{
		{"zero is empty", time.Time{}, ""},
		{"same year", time.Date(2026, 11, 30, 23, 48, 29, 186856494, time.UTC), "30.11. 23:48"},
		{"previous year within twelve months has no year", time.Date(2025, 12, 24, 8, 5, 0, 0, time.UTC), "24.12. 08:05"},
		{"exactly one year ago has no year", presentNow.AddDate(-1, 0, 0), "01.12. 10:00"},
		{"one second more than a year ago shows the year", presentNow.AddDate(-1, 0, 0).Add(-time.Second), "01.12.2025 09:59"},
		{"long ago shows the year", time.Date(2019, 3, 4, 5, 6, 0, 0, time.UTC), "04.03.2019 05:06"},
		{"exactly one year ahead has no year", presentNow.AddDate(1, 0, 0), "01.12. 10:00"},
		{"more than a year ahead shows the year", presentNow.AddDate(1, 0, 1), "02.12.2027 10:00"},
		{"non-UTC is shown in UTC", time.Date(2026, 12, 1, 1, 30, 0, 0, time.FixedZone("UTC+2", 7200)), "30.11. 23:30"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ShortTime(tt.in, presentNow); got != tt.want {
				t.Errorf("ShortTime(%v) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestFullTimeIsUTCWithSeconds(t *testing.T) {
	in := time.Date(2026, 12, 1, 1, 48, 29, 186856494, time.FixedZone("UTC+2", 7200))
	if got, want := FullTime(in), "2026-11-30 23:48:29 UTC"; got != want {
		t.Errorf("FullTime = %q, want %q", got, want)
	}
	if FullTime(time.Time{}) != "" {
		t.Error("zero time must render empty")
	}
}

func TestAgo(t *testing.T) {
	tests := []struct {
		d    time.Duration
		want string
	}{
		{0, "just now"},
		{59 * time.Second, "just now"},
		{time.Minute, "1m ago"},
		{59 * time.Minute, "59m ago"},
		{time.Hour, "1h ago"},
		{23 * time.Hour, "23h ago"},
		{24 * time.Hour, "1d ago"},
		{-5 * time.Minute, "in 5m"},
	}
	for _, tt := range tests {
		if got := Ago(presentNow.Add(-tt.d), presentNow); got != tt.want {
			t.Errorf("Ago(-%v) = %q, want %q", tt.d, got, tt.want)
		}
	}
	if Ago(time.Time{}, presentNow) != "" {
		t.Error("zero time must render empty")
	}
}

func TestTimeTagKeepsFullUTCInTitle(t *testing.T) {
	funcs := Funcs(func() time.Time { return presentNow })
	tag := timeFunc(funcs, "timeTag")
	in := time.Date(2026, 11, 30, 23, 48, 29, 186856494, time.UTC)
	got := tag(in)
	want := `<time datetime="2026-11-30T23:48:29Z"><span class="ts" title="2026-11-30 23:48:29 UTC">30.11. 23:48</span></time>`
	if got != want {
		t.Errorf("timeTag = %q\nwant      %q", got, want)
	}
	if tag(time.Time{}) != "" {
		t.Error("zero time must render nothing")
	}
	ago := timeFunc(funcs, "agoTag")
	if got, want := ago(presentNow.Add(-2*time.Hour)), `<time class="ago" datetime="2026-12-01T08:00:00Z"><span class="ts" title="2026-12-01 08:00:00 UTC">2h ago</span></time>`; got != want {
		t.Errorf("agoTag = %q\nwant     %q", got, want)
	}
}

func TestToneForEveryStatus(t *testing.T) {
	tests := map[string]Tone{
		"ok": ToneOK, "OK": ToneOK, "ready": ToneOK, "READY": ToneOK, "succeeded": ToneOK, "success": ToneOK,
		"done": ToneOK, "completed": ToneOK, "healthy": ToneOK, "active": ToneOK, "approved": ToneOK, "verified": ToneOK,
		"applied": ToneOK, "up": ToneOK, "online": ToneOK, "current": ToneOK, "imported": ToneOK,

		"warning": ToneWarn, "warn": ToneWarn, "WARNING": ToneWarn, "degraded": ToneWarn, "stale": ToneWarn,
		"partial": ToneWarn, "outdated": ToneWarn, "update": ToneWarn, "aborted": ToneWarn, "paused": ToneWarn,

		"critical": ToneCritical, "error": ToneCritical, "failed": ToneCritical, "failure": ToneCritical,
		"unreachable": ToneCritical, "UNREACHABLE": ToneCritical, "down": ToneCritical, "dead": ToneCritical,
		"unhealthy": ToneCritical, "offline": ToneCritical, "denied": ToneCritical, "mismatch": ToneCritical,

		"running": ToneRunning, "pending": ToneRunning, "queued": ToneRunning, "in progress": ToneRunning,
		"in_progress": ToneRunning, "in-progress": ToneRunning, "waiting": ToneRunning, "starting": ToneRunning,
		"restarting": ToneRunning, "scheduled": ToneRunning, "awaiting approval": ToneRunning, "dispatched": ToneRunning,

		"unknown": ToneUnknown, "UNKNOWN": ToneUnknown, "": ToneUnknown, "expired": ToneUnknown, "rejected": ToneUnknown,
		"revoked": ToneUnknown, "skipped": ToneUnknown, "something new": ToneUnknown, "ignored": ToneUnknown, "stopped": ToneUnknown,
		"sent": ToneOK, "known": ToneOK, "held": ToneWarn, "observed": ToneWarn,
	}
	for in, want := range tests {
		if got := ToneOf(in); got != want {
			t.Errorf("ToneOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPillRendersToneAndEscapesLabel(t *testing.T) {
	pill := pillFunc()
	tests := []struct{ in, want string }{
		{"ok", `<span class="pill pill--ok">ok</span>`},
		{"warning", `<span class="pill pill--warn">warning</span>`},
		{"failed", `<span class="pill pill--critical">failed</span>`},
		{"unknown", `<span class="pill pill--unknown">unknown</span>`},
		{"running", `<span class="pill pill--running">running</span>`},
		{"", `<span class="pill pill--unknown">unknown</span>`},
		{`<b>"x"</b>`, `<span class="pill pill--unknown">&lt;b&gt;&#34;x&#34;&lt;/b&gt;</span>`},
	}
	for _, tt := range tests {
		if got := pill(tt.in); got != tt.want {
			t.Errorf("pill(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestPillCapsLongAndInvalidLabels(t *testing.T) {
	pill := pillFunc()
	got := pill(strings.Repeat("x", 500))
	if strings.Count(got, "x") > maxPillLabel+1 {
		t.Errorf("label not capped: %d runes", strings.Count(got, "x"))
	}
	if got := pill("ok\xff"); strings.Contains(got, "\xff") {
		t.Errorf("invalid UTF-8 kept: %q", got)
	}
}

func TestShortIDKeepsFullValueInTitle(t *testing.T) {
	id := func(s string) string { return string(Funcs(nil)["shortID"].(func(string) template.HTML)(s)) }
	tests := []struct{ in, want string }{
		{"", ""},
		{"abc123", `<span class="id">abc123</span>`},
		{"0123456789abcdef0123", `<span class="id" title="0123456789abcdef0123">0123456789ab…</span>`},
		{`<script>"0123456789"</script>`, `<span class="id" title="&lt;script&gt;&#34;0123456789&#34;&lt;/script&gt;">&lt;script&gt;&#34;012…</span>`},
	}
	for _, tt := range tests {
		if got := id(tt.in); got != tt.want {
			t.Errorf("shortID(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
