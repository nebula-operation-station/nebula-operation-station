// SPDX-License-Identifier: AGPL-3.0-or-later

// Tests for the grouped sidebar navigation: group order and members,
// the Nebula mark in the brand link, the accent on the active entry and
// the collapsed state that shows icons only, with groups as separators.
package ui_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
)

// navGroup is one expected sidebar group: its id slug, visible title
// and the item hrefs in order.
type navGroup struct {
	id    string
	title string
	hrefs []string
}

// wantNavGroups is the sidebar of a handler without PVE and without the
// notification inbox.
var wantNavGroups = []navGroup{
	{"overview", "Overview", []string{"/dashboard"}},
	{"inventory", "Inventory", []string{"/inventory", "/inventory/chart", "/network", "/traffic"}},
	{"operate", "Operate", []string{"/operations", "/runbooks"}},
	{"security", "Security", []string{"/vulnerabilities", "/history"}},
	{"system", "System", []string{"/settings", "/help"}},
}

var (
	navGroupOpenRE  = regexp.MustCompile(`<div class="sidebar__group" role="group" aria-labelledby="nav-group-([a-z]+)">`)
	navGroupTitleRE = regexp.MustCompile(`<div class="sidebar__group-title" id="nav-group-([a-z]+)">([^<]*)</div>`)
	navItemHrefRE   = regexp.MustCompile(`<a class="sidebar__item[^"]*" href="([^"]+)"`)
)

// sidebarNav returns the markup of the main navigation landmark.
func sidebarNav(t *testing.T, body string) string {
	t.Helper()
	start := strings.Index(body, `<nav class="sidebar__nav"`)
	if start < 0 {
		t.Fatal("sidebar nav not found")
	}
	end := strings.Index(body[start:], "</nav>")
	if end < 0 {
		t.Fatal("sidebar nav not closed")
	}
	return body[start : start+end]
}

// parseNavGroups splits the navigation into its groups, checking that
// every group is labelled by its own title element.
func parseNavGroups(t *testing.T, nav string) []navGroup {
	t.Helper()
	opens := navGroupOpenRE.FindAllStringSubmatchIndex(nav, -1)
	if before := nav[:firstOr(opens, len(nav))]; navItemHrefRE.MatchString(before) {
		t.Errorf("navigation items outside a group: %q", before)
	}
	var groups []navGroup
	for i, o := range opens {
		id := nav[o[2]:o[3]]
		end := len(nav)
		if i+1 < len(opens) {
			end = opens[i+1][0]
		}
		part := nav[o[1]:end]
		g := navGroup{id: id}
		if m := navGroupTitleRE.FindStringSubmatch(part); m == nil {
			t.Errorf("group %s has no title element", id)
		} else {
			if m[1] != id {
				t.Errorf("group %s is labelled by nav-group-%s", id, m[1])
			}
			g.title = m[2]
		}
		for _, m := range navItemHrefRE.FindAllStringSubmatch(part, -1) {
			g.hrefs = append(g.hrefs, m[1])
		}
		groups = append(groups, g)
	}
	return groups
}

func firstOr(locs [][]int, def int) int {
	if len(locs) == 0 {
		return def
	}
	return locs[0][0]
}

func assertNavGroups(t *testing.T, got, want []navGroup) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d groups %+v, want %d %+v", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i].id != want[i].id || got[i].title != want[i].title || !slices.Equal(got[i].hrefs, want[i].hrefs) {
			t.Errorf("group %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// TestSidebarNavigationGroupsInOrder checks the five groups, their
// titles and the order of the entries inside them, on several pages.
func TestSidebarNavigationGroupsInOrder(t *testing.T) {
	h := newTestHandler(t, ui.Options{PublicOrigin: "https://nebula.example.org"})
	for _, path := range []string{"/dashboard", "/inventory", "/settings", "/help"} {
		t.Run(path, func(t *testing.T) {
			assertNavGroups(t, parseNavGroups(t, sidebarNav(t, getBody(t, h.Handler(), path))), wantNavGroups)
		})
	}
}

// TestSidebarNotificationsEntryInOperateGroup checks that the optional
// Notifications entry sits in the Operate group, between Operations and
// Runbooks / Modules, and leaves the other groups unchanged.
func TestSidebarNotificationsEntryInOperateGroup(t *testing.T) {
	e := newNotifEnv(t, nil, nil)
	_, body := e.get(e.cookie, "/dashboard")
	want := slices.Clone(wantNavGroups)
	want[2] = navGroup{"operate", "Operate", []string{"/operations", "/notifications", "/runbooks"}}
	assertNavGroups(t, parseNavGroups(t, sidebarNav(t, body)), want)
}

// TestSidebarActiveEntryCarriesAccent checks that exactly the current
// page's entry is marked active (class and aria-current) and that the
// active icon is drawn in the accent colour.
func TestSidebarActiveEntryCarriesAccent(t *testing.T) {
	h := newTestHandler(t, ui.Options{PublicOrigin: "https://nebula.example.org"})
	activeRE := regexp.MustCompile(`<a class="sidebar__item sidebar__item--active" href="([^"]+)"[^>]*aria-current="page"`)
	for _, path := range []string{"/dashboard", "/inventory", "/network", "/history", "/settings", "/help"} {
		t.Run(path, func(t *testing.T) {
			nav := sidebarNav(t, getBody(t, h.Handler(), path))
			got := activeRE.FindAllStringSubmatch(nav, -1)
			if len(got) != 1 || got[0][1] != path {
				t.Errorf("active entries %v, want exactly %s", got, path)
			}
			if n := strings.Count(nav, `aria-current="page"`); n != 1 {
				t.Errorf("aria-current count %d, want 1", n)
			}
		})
	}
	css := readAppCSS(t)
	if body := cssBlock(t, css, "", ".sidebar__item--active .sidebar__icon"); !strings.Contains(body, "color: var(--brand)") {
		t.Errorf("active icon rule %q does not use the accent colour", body)
	}
}

// TestSidebarBrandShowsNebulaMark checks the logo mark (ring in the
// accent colour, core in cyan) in front of the "Nebula" word.
func TestSidebarBrandShowsNebulaMark(t *testing.T) {
	h := newTestHandler(t, ui.Options{PublicOrigin: "https://nebula.example.org"})
	body := getBody(t, h.Handler(), "/dashboard")
	re := regexp.MustCompile(`(?s)<a class="sidebar__brand" href="/dashboard"[^>]*>\s*<svg class="sidebar__mark"[^>]*aria-hidden="true"[^>]*>\s*<circle class="sidebar__mark-ring"[^>]*/>\s*<circle class="sidebar__mark-core"[^>]*/>\s*</svg>\s*<span class="sidebar__text">Nebula</span>`)
	if !re.MatchString(body) {
		t.Error("brand link does not show the Nebula mark before the name")
	}
	css := readAppCSS(t)
	if b := cssBlock(t, css, "", ".sidebar__mark-ring"); !strings.Contains(b, "stroke: var(--brand)") {
		t.Errorf("mark ring %q is not in the accent colour", b)
	}
	if b := cssBlock(t, css, "", ".sidebar__mark-core"); !strings.Contains(b, "fill: var(--pending)") {
		t.Errorf("mark core %q is not in cyan", b)
	}
}

// TestSidebarCollapsedShowsIconsWithoutGroupTitles checks the collapsed
// sidebar: the groups and their entries stay (each with its tooltip and
// still a keyboard-reachable link), the group titles are hidden by the
// collapsed style and the groups are separated by a thin line instead.
func TestSidebarCollapsedShowsIconsWithoutGroupTitles(t *testing.T) {
	h := newTestHandler(t, ui.Options{PublicOrigin: "https://nebula.example.org"})
	body := getWithCookie(t, h.Handler(), "/dashboard", "nebula_nav=collapsed")
	if !strings.Contains(body, `class="app app--nav-collapsed"`) {
		t.Fatal("collapsed cookie did not collapse the sidebar")
	}
	nav := sidebarNav(t, body)
	assertNavGroups(t, parseNavGroups(t, nav), wantNavGroups)
	for _, g := range wantNavGroups {
		for _, href := range g.hrefs {
			tag := navItemTag(t, nav, href)
			if !strings.Contains(tag, `title="`) {
				t.Errorf("collapsed entry %s has no tooltip", href)
			}
			if strings.Contains(tag, "tabindex") {
				t.Errorf("collapsed entry %s changes the tab order: %q", href, tag)
			}
		}
	}

	css := readAppCSS(t)
	const collapsed = "@media (min-width: 601px)"
	if b := cssBlock(t, css, collapsed, ".app--nav-collapsed .sidebar__group-title"); !strings.Contains(b, "display: none") {
		t.Errorf("collapsed group titles are not hidden: %q", b)
	}
	if b := cssBlock(t, css, collapsed, ".app--nav-collapsed .sidebar__group + .sidebar__group"); !strings.Contains(b, "border-top: 1px solid var(--border)") {
		t.Errorf("collapsed groups are not separated by a line: %q", b)
	}
	// Expanded, the titles are visible: no rule outside the collapsed
	// state hides them.
	if b := cssBlock(t, css, "", ".sidebar__group-title"); strings.Contains(b, "display: none") {
		t.Errorf("group titles hidden in the expanded sidebar: %q", b)
	}
}
