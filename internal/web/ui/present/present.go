// SPDX-License-Identifier: AGPL-3.0-or-later

// Package present holds the template functions every web UI page shares for
// showing values: short times with the full UTC time in the title, relative
// ages, status pills with a tone, and shortened IDs (docs/design/ui-patterns.md).
//
// Every function escapes the text it is given, so values that come from a
// managed host can be passed in directly; the result is still text only.
package present

import (
	"fmt"
	"html/template"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// shortLayout is the visible time inside a year of now: "30.11. 23:48".
	shortLayout = "02.01. 15:04"
	// yearLayout is the visible time further away: "30.11.2025 23:48".
	yearLayout = "02.01.2006 15:04"
	// fullLayout is the full UTC time in the title.
	fullLayout = "2006-01-02 15:04:05 UTC"

	// maxPillLabel caps the visible label of a status pill in runes.
	maxPillLabel = 40
	// shortIDLen is how many runes of an ID or hash stay visible.
	shortIDLen = 12
)

// ShortTime renders t in UTC as "30.11. 23:48"; a time more than one year
// before or after now also shows the year ("30.11.2025 23:48"). A zero t
// renders "".
func ShortTime(t, now time.Time) string {
	if t.IsZero() {
		return ""
	}
	u := t.UTC()
	if u.Before(now.AddDate(-1, 0, 0)) || u.After(now.AddDate(1, 0, 0)) {
		return u.Format(yearLayout)
	}
	return u.Format(shortLayout)
}

// FullTime renders t as the full UTC time with seconds, "2026-11-30 23:48:29
// UTC". A zero t renders "".
func FullTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(fullLayout)
}

// Ago renders how far t is from now: "just now", "5m ago", "2h ago", "3d
// ago", or "in 5m" for a time ahead. A zero t renders "".
func Ago(t, now time.Time) string {
	if t.IsZero() {
		return ""
	}
	d := now.Sub(t)
	future := d < 0
	if future {
		d = -d
	}
	var n string
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		n = strconv.Itoa(int(d.Minutes())) + "m"
	case d < 24*time.Hour:
		n = strconv.Itoa(int(d.Hours())) + "h"
	default:
		n = strconv.Itoa(int(d.Hours()/24)) + "d"
	}
	if future {
		return "in " + n
	}
	return n + " ago"
}

// Tone is the colour family of a status pill.
type Tone string

// The five tones a status pill can have.
const (
	ToneOK       Tone = "ok"
	ToneWarn     Tone = "warn"
	ToneCritical Tone = "critical"
	ToneUnknown  Tone = "unknown"
	ToneRunning  Tone = "running"
)

var tones = map[string]Tone{
	"ok": ToneOK, "ready": ToneOK, "succeeded": ToneOK, "success": ToneOK, "done": ToneOK,
	"completed": ToneOK, "healthy": ToneOK, "active": ToneOK, "approved": ToneOK, "verified": ToneOK,
	"applied": ToneOK, "up": ToneOK, "online": ToneOK, "current": ToneOK, "imported": ToneOK,
	"finished": ToneOK, "enabled": ToneOK, "green": ToneOK, "sent": ToneOK, "known": ToneOK,

	"warning": ToneWarn, "warn": ToneWarn, "degraded": ToneWarn, "stale": ToneWarn, "partial": ToneWarn,
	"outdated": ToneWarn, "update": ToneWarn, "aborted": ToneWarn, "paused": ToneWarn, "expiring": ToneWarn,
	"amber": ToneWarn, "held": ToneWarn, "observed": ToneWarn,

	"critical": ToneCritical, "error": ToneCritical, "failed": ToneCritical, "failure": ToneCritical,
	"unreachable": ToneCritical, "down": ToneCritical, "dead": ToneCritical, "unhealthy": ToneCritical,
	"offline": ToneCritical, "denied": ToneCritical, "mismatch": ToneCritical, "red": ToneCritical,

	"running": ToneRunning, "pending": ToneRunning, "queued": ToneRunning, "in_progress": ToneRunning,
	"waiting": ToneRunning, "starting": ToneRunning, "restarting": ToneRunning, "scheduled": ToneRunning,
	"awaiting_approval": ToneRunning, "dispatched": ToneRunning, "started": ToneRunning, "blue": ToneRunning,
}

// ToneOf maps a status word to its tone. Case, spaces and hyphens do not
// matter ("In progress" = "in_progress"); an unknown word is ToneUnknown.
func ToneOf(status string) Tone {
	k := strings.ToLower(strings.TrimSpace(status))
	k = strings.NewReplacer(" ", "_", "-", "_").Replace(k)
	if t, ok := tones[k]; ok {
		return t
	}
	return ToneUnknown
}

// cleanText makes s valid UTF-8 and caps it at max runes (with "…").
func cleanText(s string, max int) string {
	s = strings.ToValidUTF8(s, "�")
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max]) + "…"
}

// Pill renders a status as a pill whose tone follows ToneOf. An empty
// status shows "unknown".
func Pill(status any) template.HTML {
	label := strings.TrimSpace(fmt.Sprint(status))
	if label == "" {
		label = "unknown"
	}
	label = cleanText(label, maxPillLabel)
	return template.HTML(`<span class="pill pill--` + string(ToneOf(label)) + `">` + template.HTMLEscapeString(label) + `</span>`)
}

// ShortID renders an ID or hash shortened to its first runes; the full value
// is in the title. A short value is shown whole without a title.
func ShortID(id string) template.HTML {
	if id == "" {
		return ""
	}
	id = strings.ToValidUTF8(id, "�")
	if utf8.RuneCountInString(id) <= shortIDLen+2 {
		return template.HTML(`<span class="id">` + template.HTMLEscapeString(id) + `</span>`)
	}
	return template.HTML(`<span class="id" title="` + template.HTMLEscapeString(id) + `">` +
		template.HTMLEscapeString(string([]rune(id)[:shortIDLen])) + `…</span>`)
}

func timeElement(t time.Time, class, text string) template.HTML {
	if t.IsZero() {
		return ""
	}
	cls := ""
	if class != "" {
		cls = ` class="` + class + `"`
	}
	// Built from the time value only, never from host data. The title sits
	// on the inner span so time.js can rewrite the text and keep it.
	return template.HTML(`<time` + cls + ` datetime="` + t.UTC().Format(time.RFC3339) + `"><span class="ts" title="` +
		FullTime(t) + `">` + text + `</span></time>`)
}

// Funcs returns the shared template functions; now is the clock for the
// one-year rule and relative ages (nil uses time.Now):
//
//	timeTag  short time, full UTC time in the title
//	agoTag   relative age ("2h ago"), full UTC time in the title
//	pill     status pill with a tone
//	shortID  shortened ID or hash, full value in the title
func Funcs(now func() time.Time) template.FuncMap {
	if now == nil {
		now = time.Now
	}
	return template.FuncMap{
		"timeTag": func(t time.Time) template.HTML { return timeElement(t, "", ShortTime(t, now())) },
		"agoTag":  func(t time.Time) template.HTML { return timeElement(t, "ago", Ago(t, now())) },
		"pill":    Pill,
		"shortID": ShortID,
	}
}
