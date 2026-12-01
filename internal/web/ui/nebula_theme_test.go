// SPDX-License-Identifier: AGPL-3.0-or-later

package ui_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/web/middleware"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
	"github.com/nebula-operation-station/nebula-operation-station/web/static"
)

// nebulaFonts are the self-hosted woff2 files of docs/design/nebula-look.md.
var nebulaFonts = []string{
	"fonts/space-grotesk-latin-500-normal.woff2",
	"fonts/space-grotesk-latin-700-normal.woff2",
	"fonts/jetbrains-mono-latin-400-normal.woff2",
	"fonts/jetbrains-mono-latin-500-normal.woff2",
}

// fontsourceVersion is the @fontsource package version the fonts come from
// (web/static/VENDORED.md).
const fontsourceVersion = "5.3.0"

// fontPackage returns the @fontsource package name of a font file:
// fonts/space-grotesk-latin-500-normal.woff2 -> space-grotesk.
func fontPackage(name string) string {
	base := strings.TrimPrefix(name, "fonts/")
	if i := strings.Index(base, "-latin-"); i > 0 {
		return base[:i]
	}
	return base
}

// vendoredRow returns the table row of VENDORED.md that starts with the
// file name in backticks, or "".
func vendoredRow(doc, name string) string {
	for _, l := range strings.Split(doc, "\n") {
		if strings.HasPrefix(l, "| `"+name+"` |") {
			return l
		}
	}
	return ""
}

// readAppCSS returns web/static/app.css as shipped in the binary.
func readAppCSS(t *testing.T) string {
	t.Helper()
	b, err := static.FS.ReadFile("app.css")
	if err != nil {
		t.Fatalf("read embedded app.css: %v", err)
	}
	return string(b)
}

// cssBlock returns the body of the first rule whose selector is exactly
// sel, searching from the first occurrence of within (empty: whole file).
// Comments are stripped first so a selector in a comment never matches.
func cssBlock(t *testing.T, css, within, sel string) string {
	t.Helper()
	css = regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(css, "")
	if within != "" {
		i := strings.Index(css, within)
		if i < 0 {
			t.Fatalf("app.css: %q not found", within)
		}
		css = css[i+len(within):]
	}
	re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(sel) + `\s*\{`)
	loc := re.FindStringIndex(css)
	if loc == nil {
		t.Fatalf("app.css: rule %q not found", sel)
	}
	body := css[loc[1]:]
	end := strings.Index(body, "}")
	if end < 0 {
		t.Fatalf("app.css: rule %q not closed", sel)
	}
	return body[:end]
}

// cssVars parses the custom properties of a rule body.
func cssVars(body string) map[string]string {
	vars := map[string]string{}
	for _, m := range regexp.MustCompile(`(--[a-z0-9-]+)\s*:\s*([^;]+);`).FindAllStringSubmatch(body, -1) {
		vars[m[1]] = strings.TrimSpace(m[2])
	}
	return vars
}

// rgba is a colour with straight (non-premultiplied) alpha, 0..1 channels.
type rgba struct{ r, g, b, a float64 }

var (
	hexRE  = regexp.MustCompile(`^#([0-9a-fA-F]{6})$`)
	rgbaRE = regexp.MustCompile(`^rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([0-9.]+)\s*\)$`)
)

// parseColor reads #rrggbb or rgba(r, g, b, a).
func parseColor(s string) (rgba, error) {
	if m := hexRE.FindStringSubmatch(s); m != nil {
		v, err := strconv.ParseUint(m[1], 16, 32)
		if err != nil {
			return rgba{}, err
		}
		return rgba{float64(v>>16&0xff) / 255, float64(v>>8&0xff) / 255, float64(v&0xff) / 255, 1}, nil
	}
	if m := rgbaRE.FindStringSubmatch(s); m != nil {
		var c [4]float64
		for i := range 4 {
			f, err := strconv.ParseFloat(m[i+1], 64)
			if err != nil {
				return rgba{}, err
			}
			c[i] = f
		}
		if c[3] < 0 || c[3] > 1 {
			return rgba{}, fmt.Errorf("alpha out of range in %q", s)
		}
		return rgba{c[0] / 255, c[1] / 255, c[2] / 255, c[3]}, nil
	}
	return rgba{}, fmt.Errorf("unsupported colour %q", s)
}

// over composites c over an opaque base.
func (c rgba) over(base rgba) rgba {
	return rgba{
		c.r*c.a + base.r*(1-c.a),
		c.g*c.a + base.g*(1-c.a),
		c.b*c.a + base.b*(1-c.a),
		1,
	}
}

// luminance is the WCAG 2.x relative luminance of an opaque colour.
func (c rgba) luminance() float64 {
	lin := func(v float64) float64 {
		if v <= 0.04045 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(c.r) + 0.7152*lin(c.g) + 0.0722*lin(c.b)
}

// contrast is the WCAG 2.x contrast ratio of two opaque colours.
func contrast(a, b rgba) float64 {
	la, lb := a.luminance(), b.luminance()
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// Minimum contrast ratios of WCAG 2.x AA.
const (
	minTextContrast = 4.5 // body text
	minUIContrast   = 3.0 // large text and UI parts (icons, fills, input borders)
)

// TestNebulaThemeContrast recomputes, from the shipped app.css, the
// contrast of every text/surface pair the components use, in the light
// theme (:root), the dark theme and the system theme under a dark OS
// preference. Translucent surfaces and the background glows are
// composited over the page background first, so the check holds for
// what the browser really paints.
func TestNebulaThemeContrast(t *testing.T) {
	css := readAppCSS(t)
	themes := map[string]map[string]string{
		"light": cssVars(cssBlock(t, css, "", ":root")),
		"dark":  cssVars(cssBlock(t, css, "", `[data-theme="dark"]`)),
	}
	// The system theme under a dark OS preference must be the dark theme
	// exactly, otherwise the two drift apart unnoticed.
	sysDark := cssVars(cssBlock(t, css, "@media (prefers-color-scheme: dark)", `[data-theme="system"]`))
	for k, v := range themes["dark"] {
		if sysDark[k] != v {
			t.Errorf("system theme (dark OS) %s = %q, dark theme has %q", k, sysDark[k], v)
		}
	}
	for k := range sysDark {
		if _, ok := themes["dark"][k]; !ok {
			t.Errorf("system theme (dark OS) sets %s, dark theme does not", k)
		}
	}

	// Pairs are {foreground, background, minimum}. Backgrounds named
	// "glass@bg" / "bg+glow" are composites computed below.
	pairs := []struct {
		fg, bg string
		min    float64
	}{
		{"--text", "--bg", minTextContrast},
		{"--text", "bg+glow", minTextContrast},
		{"--text", "--surface", minTextContrast},
		{"--text", "--surface-2", minTextContrast},
		{"--text", "--surface-3", minTextContrast},
		{"--text", "glass@bg", minTextContrast},
		{"--text", "glass@bg+glow", minTextContrast},
		{"--text-muted", "--bg", minTextContrast},
		{"--text-muted", "bg+glow", minTextContrast},
		{"--text-muted", "--surface", minTextContrast},
		{"--text-muted", "--surface-2", minTextContrast},
		{"--text-muted", "--surface-3", minTextContrast},
		{"--text-muted", "glass@bg", minTextContrast},
		{"--text-muted", "glass@bg+glow", minTextContrast},
		// The sticky topbar is translucent over scrolling content; the
		// worst content under it is text of the opposite brightness.
		{"--text", "bar@text", minTextContrast},
		{"--text-muted", "bar@text", minTextContrast},
		{"--brand", "bar@text", minTextContrast},
		{"--text", "bar@bg", minTextContrast},
		{"--text-muted", "bar@bg", minTextContrast},
		{"--text-faint", "--surface", minTextContrast},
		{"--text-faint", "--surface-2", minTextContrast},
		{"--text-faint", "--surface-3", minTextContrast},
		{"--text-faint", "glass@bg", minTextContrast},
		{"--brand", "--bg", minTextContrast},
		{"--brand", "--surface", minTextContrast},
		{"--brand", "--surface-2", minTextContrast},
		{"--brand", "--brand-soft", minTextContrast},
		{"--brand", "glass@bg", minTextContrast},
		{"--brand-contrast", "--brand", minTextContrast},
		{"--brand-contrast", "--brand-strong", minTextContrast},
		{"--on-solid", "--crit-solid", minTextContrast},
		{"--ok", "--ok-bg", minTextContrast},
		{"--ok", "--surface", minTextContrast},
		{"--warn", "--warn-bg", minTextContrast},
		{"--warn", "--surface", minTextContrast},
		{"--crit", "--crit-bg", minTextContrast},
		{"--crit", "--surface", minTextContrast},
		{"--unknown", "--unknown-bg", minTextContrast},
		{"--unknown", "--surface", minTextContrast},
		{"--pending", "--pending-bg", minTextContrast},
		{"--pending", "--surface", minTextContrast},
		{"--border-strong", "--surface", minUIContrast},
		{"--border-strong", "--bg", minUIContrast},
		{"--brand", "--surface-2", minUIContrast},
	}
	for name, vars := range themes {
		color := func(tok string) rgba {
			t.Helper()
			v, ok := vars[tok]
			if !ok {
				t.Fatalf("%s theme: token %s not defined", name, tok)
			}
			c, err := parseColor(v)
			if err != nil {
				t.Fatalf("%s theme: %s: %v", name, tok, err)
			}
			return c
		}
		bg := color("--bg")
		if bg.a != 1 {
			t.Fatalf("%s theme: --bg must be opaque", name)
		}
		// The brightest spot of the background: both glows at their centre.
		glow := color("--glow-2").over(color("--glow").over(bg))
		resolve := func(tok string) rgba {
			t.Helper()
			switch tok {
			case "bg+glow":
				return glow
			case "glass@bg":
				return color("--surface-glass").over(bg)
			case "glass@bg+glow":
				return color("--surface-glass").over(glow)
			case "bar@text":
				return color("--surface-bar").over(color("--text"))
			case "bar@bg":
				return color("--surface-bar").over(bg)
			}
			c := color(tok)
			if c.a != 1 {
				t.Fatalf("%s theme: %s must be opaque to be checked as a pair", name, tok)
			}
			return c
		}
		for _, p := range pairs {
			fg, back := resolve(p.fg), resolve(p.bg)
			if got := contrast(fg, back); got < p.min {
				t.Errorf("%s theme: %s on %s contrast %.2f:1, want >= %.1f:1", name, p.fg, p.bg, got, p.min)
			}
		}
	}
}

// TestNebulaPaletteTokens pins the NOS tokens to the palette of
// docs/design/nebula-look.md, so the look does not drift silently.
func TestNebulaPaletteTokens(t *testing.T) {
	css := readAppCSS(t)
	want := map[string]map[string]string{
		":root": {
			"--bg": "#f5f7fb", "--surface": "#ffffff", "--surface-2": "#eef1fa", "--border": "#d5dbe7",
			"--text": "#1b2230", "--text-muted": "#4f596c", "--brand": "#2456b8", "--brand-strong": "#1d4a9c",
			"--brand-contrast": "#ffffff", "--ok": "#1d7a43", "--warn": "#8a5a00",
			"--crit": "#b42323", "--crit-solid": "#b42323", "--pending": "#0e5f6e",
			"--glow": "rgba(36, 86, 184, 0.14)", "--glow-2": "rgba(15, 111, 131, 0.1)", "--star": "rgba(27, 34, 48, 0.28)",
		},
		`[data-theme="dark"]`: {
			"--bg": "#070a18", "--surface": "#131836", "--surface-2": "#10153a", "--border": "#262d5c",
			"--text": "#eceefb", "--text-muted": "#a6acd0", "--brand": "#8f7dff", "--brand-strong": "#a597ff",
			"--brand-contrast": "#070a18", "--ok": "#5fd38f", "--ok-border": "#1f7f47",
			"--warn": "#d9822b", "--crit": "#ff8a8a", "--crit-solid": "#b83a3a",
			"--pending": "#63d6e8", "--pending-border": "#127487",
			"--glow": "rgba(143, 125, 255, 0.22)", "--glow-2": "rgba(99, 214, 232, 0.12)", "--star": "rgba(236, 238, 251, 0.7)",
		},
	}
	for sel, tokens := range want {
		vars := cssVars(cssBlock(t, css, "", sel))
		for tok, v := range tokens {
			if vars[tok] != v {
				t.Errorf("%s %s = %q, want %q (docs/design/nebula-look.md)", sel, tok, vars[tok], v)
			}
		}
	}
}

// TestNebulaFontsAreServed fetches every self-hosted font through the full
// security chain: 200, font/woff2, nosniff, the unchanged strict CSP, the
// embedded bytes, and the same caching headers as the stylesheet.
func TestNebulaFontsAreServed(t *testing.T) {
	const origin = "https://nebula.example.org"
	srv, err := middleware.NewServer(middleware.Options{PublicOrigin: origin},
		newTestHandler(t, ui.Options{PublicOrigin: origin}).Handler())
	if err != nil {
		t.Fatalf("middleware.NewServer: %v", err)
	}
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec
	}
	css := get("/static/app.css")
	for _, name := range nebulaFonts {
		rec := get("/static/" + name)
		if rec.Code != http.StatusOK {
			t.Errorf("GET /static/%s: status %d, want 200", name, rec.Code)
			continue
		}
		if ct := rec.Header().Get("Content-Type"); ct != "font/woff2" {
			t.Errorf("GET /static/%s: Content-Type %q, want font/woff2", name, ct)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); csp != strictCSP {
			t.Errorf("GET /static/%s: CSP %q, want %q", name, csp, strictCSP)
		}
		if v := rec.Header().Get("X-Content-Type-Options"); v != "nosniff" {
			t.Errorf("GET /static/%s: X-Content-Type-Options %q, want nosniff", name, v)
		}
		for _, h := range []string{"Cache-Control", "Last-Modified", "ETag", "Expires"} {
			if got, want := rec.Header().Get(h), css.Header().Get(h); got != want {
				t.Errorf("GET /static/%s: %s %q, app.css has %q", name, h, got, want)
			}
		}
		want, err := os.ReadFile(filepath.Join(repoRoot, "web", "static", filepath.FromSlash(name)))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if !bytes.Equal(rec.Body.Bytes(), want) {
			t.Errorf("GET /static/%s: served bytes differ from the file", name)
		}
		if !bytes.HasPrefix(want, []byte("wOF2")) {
			t.Errorf("%s is not a woff2 file", name)
		}
	}
	// HEAD answers the same type, so a preload or cache check sees it too.
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/static/"+nebulaFonts[0], nil))
	if ct := rec.Header().Get("Content-Type"); rec.Code != http.StatusOK || ct != "font/woff2" {
		t.Errorf("HEAD /static/%s: status %d, Content-Type %q, want 200 font/woff2", nebulaFonts[0], rec.Code, ct)
	}
	// Licence texts are documentation in the repository, not served assets.
	if rec := get("/static/fonts/OFL-space-grotesk.txt"); rec.Code != http.StatusNotFound {
		t.Errorf("GET /static/fonts/OFL-space-grotesk.txt: status %d, want 404", rec.Code)
	}
}

// TestNebulaFontsAreRecorded checks every embedded font is pinned in
// web/static/VENDORED.md by its SHA-256 and that its OFL text ships next to
// it and is listed in docs/licenses.md.
func TestNebulaFontsAreRecorded(t *testing.T) {
	vendored, err := os.ReadFile(filepath.Join(repoRoot, "web", "static", "VENDORED.md"))
	if err != nil {
		t.Fatalf("read VENDORED.md: %v", err)
	}
	licenses, err := os.ReadFile(filepath.Join(repoRoot, "docs", "licenses.md"))
	if err != nil {
		t.Fatalf("read docs/licenses.md: %v", err)
	}
	for _, name := range nebulaFonts {
		b, err := static.FS.ReadFile(name)
		if err != nil {
			t.Fatalf("%s not embedded: %v", name, err)
		}
		sum := sha256.Sum256(b)
		if !bytes.Contains(vendored, []byte("`"+name+"`")) || !bytes.Contains(vendored, []byte(hex.EncodeToString(sum[:]))) {
			t.Errorf("VENDORED.md does not pin %s (sha256 %x)", name, sum)
		}
		// The row of the file names its upstream package, version, npm
		// tarball and the entry inside it, next to its own SHA-256.
		pkg := fontPackage(name)
		row := vendoredRow(string(vendored), name)
		base := strings.TrimPrefix(name, "fonts/")
		for _, want := range []string{
			"`@fontsource/" + pkg + "@" + fontsourceVersion + "`",
			"| " + fontsourceVersion + " |",
			"https://registry.npmjs.org/@fontsource/" + pkg + "/-/" + pkg + "-" + fontsourceVersion + ".tgz",
			"`package/files/" + base + "`",
			"`" + hex.EncodeToString(sum[:]) + "`",
		} {
			if !strings.Contains(row, want) {
				t.Errorf("VENDORED.md row of %s lacks %q (row %q)", name, want, row)
			}
		}
	}
	for _, ofl := range []string{"fonts/OFL-space-grotesk.txt", "fonts/OFL-jetbrains-mono.txt"} {
		b, err := os.ReadFile(filepath.Join(repoRoot, "web", "static", filepath.FromSlash(ofl)))
		if err != nil {
			t.Fatalf("licence text: %v", err)
		}
		if !bytes.Contains(b, []byte("SIL Open Font License, Version 1.1")) {
			t.Errorf("%s is not the OFL 1.1 text", ofl)
		}
		if !bytes.Contains(licenses, []byte("web/static/"+ofl)) {
			t.Errorf("docs/licenses.md does not list web/static/%s", ofl)
		}
	}
}

// TestNebulaFontFacesAreSelfHosted checks app.css declares one @font-face per
// shipped font with font-display: swap and a same-origin URL, defines the
// --font-display and --font-numeric stacks, and loads nothing external
// (the CSP would block it anyway; this keeps the stylesheet honest).
func TestNebulaFontFacesAreSelfHosted(t *testing.T) {
	css := readAppCSS(t)
	faces := regexp.MustCompile(`(?s)@font-face\s*\{(.*?)\}`).FindAllStringSubmatch(css, -1)
	if len(faces) != len(nebulaFonts) {
		t.Errorf("app.css has %d @font-face rules, want %d", len(faces), len(nebulaFonts))
	}
	for _, name := range nebulaFonts {
		var face string
		for _, f := range faces {
			if strings.Contains(f[1], `url("/static/`+name+`") format("woff2")`) {
				face = f[1]
			}
		}
		if face == "" {
			t.Errorf("no @font-face with src url(\"/static/%s\") format(\"woff2\")", name)
			continue
		}
		if !strings.Contains(face, "font-display: swap;") {
			t.Errorf("@font-face for %s lacks font-display: swap", name)
		}
	}
	root := cssVars(cssBlock(t, css, "", ":root"))
	if !strings.HasPrefix(root["--font-display"], `"Space Grotesk",`) {
		t.Errorf("--font-display = %q, want Space Grotesk first with fallbacks", root["--font-display"])
	}
	if !strings.HasPrefix(root["--font-numeric"], `"JetBrains Mono",`) {
		t.Errorf("--font-numeric = %q, want JetBrains Mono first with fallbacks", root["--font-numeric"])
	}
	for _, bad := range []string{"@import", "http:", "https:", "url(//", "url(data:", "expression("} {
		if strings.Contains(css, bad) {
			t.Errorf("app.css contains %q; only same-origin assets are allowed", bad)
		}
	}
	for _, m := range regexp.MustCompile(`url\(([^)]*)\)`).FindAllStringSubmatch(css, -1) {
		if !strings.HasPrefix(strings.Trim(m[1], `"'`), "/static/") {
			t.Errorf("app.css url(%s) is not a /static/ asset", m[1])
		}
	}
}

// TestNebulaBackgroundIsCSSOnly checks the star field and glows are CSS
// gradients on body (no image file, no script) and are switched off for
// prefers-contrast: more and prefers-reduced-transparency, together with
// the translucent surfaces.
func TestNebulaBackgroundIsCSSOnly(t *testing.T) {
	css := readAppCSS(t)
	body := cssBlock(t, css, "", "body")
	for _, want := range []string{"radial-gradient(", "var(--star)", "var(--glow)", "var(--glow-2)", "var(--bg)"} {
		if !strings.Contains(body, want) {
			t.Errorf("body rule lacks %q", want)
		}
	}
	for _, q := range []string{"@media (prefers-contrast: more)", "@media (prefers-reduced-transparency: reduce)"} {
		off := cssBlock(t, css, q, "body")
		if !strings.Contains(off, "background: var(--bg);") {
			t.Errorf("%s: body background is not plain var(--bg): %q", q, off)
		}
		v := cssVars(cssBlock(t, css, q, ":root"))
		for _, tok := range []string{"--surface-glass", "--surface-bar"} {
			if v[tok] != "var(--surface)" {
				t.Errorf("%s: %s = %q, want var(--surface)", q, tok, v[tok])
			}
		}
	}
}

// TestDefaultThemeIsDark checks new installs (no stored choice) render the
// dark theme, and every stored choice, including system, is kept.
func TestDefaultThemeIsDark(t *testing.T) {
	h := newTestHandler(t, ui.Options{PublicOrigin: "https://nebula.example.org"})
	for _, tc := range []struct{ cookie, want string }{
		{"", `data-theme="dark"`},
		{"bogus", `data-theme="dark"`},
		{"system", `data-theme="system"`},
		{"light", `data-theme="light"`},
		{"dark", `data-theme="dark"`},
	} {
		req := httptest.NewRequest(http.MethodGet, "/settings", nil)
		if tc.cookie != "" {
			req.AddCookie(&http.Cookie{Name: "nebula_theme", Value: tc.cookie})
		}
		rec := httptest.NewRecorder()
		h.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("cookie %q: status %d", tc.cookie, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, tc.want) {
			t.Errorf("cookie %q: page lacks %s", tc.cookie, tc.want)
		}
		// The settings radio reflects the effective theme.
		val := strings.TrimSuffix(strings.TrimPrefix(tc.want, `data-theme="`), `"`)
		if !strings.Contains(body, `value="`+val+`" checked`) {
			t.Errorf("cookie %q: theme radio %s not checked", tc.cookie, val)
		}
	}
}
