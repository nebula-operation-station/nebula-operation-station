// SPDX-License-Identifier: AGPL-3.0-or-later

// Package theme is the single source of the web UI theme rules: the
// accepted values of the nebula_theme cookie and the default for a browser
// without a stored choice. Every page (the main UI and the subpackage pages
// such as software, attack paths, connections, crown jewels and the traffic
// map) takes its <html data-theme> value from here, so a new install shows
// the same theme on every page (nl01, docs/design/nebula-look.md).
package theme

import "net/http"

// CookieName is the cookie that stores the per-browser theme preference.
const CookieName = "nebula_theme"

// The accepted theme values.
const (
	// System follows the OS colour scheme (prefers-color-scheme).
	System = "system"
	// Light is the light palette.
	Light = "light"
	// Dark is the dark Nebula palette.
	Dark = "dark"
)

// Default is the theme of a browser without a stored choice (no or an
// invalid nebula_theme cookie): dark, the Nebula look (before nl01 the
// default was System). A stored choice, including System, is always kept.
const Default = Dark

// Valid reports whether t is an accepted theme value.
func Valid(t string) bool {
	return t == System || t == Light || t == Dark
}

// Normalize returns t when it is an accepted theme value and Default
// otherwise (empty, unknown or hostile values).
func Normalize(t string) string {
	if Valid(t) {
		return t
	}
	return Default
}

// FromRequest reads the theme from the nebula_theme cookie, defaulting to
// Default when the cookie is absent or holds an invalid value.
func FromRequest(r *http.Request) string {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return Default
	}
	return Normalize(c.Value)
}
