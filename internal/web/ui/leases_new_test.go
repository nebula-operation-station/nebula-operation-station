// SPDX-License-Identifier: AGPL-3.0-or-later

package ui_test

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executions"
	"github.com/nebula-operation-station/nebula-operation-station/internal/serverdb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/auth"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/middleware"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
)

var leaseDigest = strings.Repeat("c0", 32)

// cliCommandWords collects the command words cmd/nebula dispatches on:
// the string constants of its switch cases ("read-grant") and of its
// equality tests (args[0] == "approve"). It reads the CLI's source, so a
// command the web UI tells operators to run must exist there. top holds
// main.go's case constants (the top-level commands), sub all of them.
func cliCommandWords(t *testing.T) (top, sub map[string]bool) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "..", "cmd", "nebula", "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("find cmd/nebula sources: %v (%d files)", err, len(files))
	}
	lit := func(e ast.Expr) (string, bool) {
		b, ok := e.(*ast.BasicLit)
		if !ok || b.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(b.Value)
		return s, err == nil
	}
	fset := token.NewFileSet()
	top, sub = map[string]bool{}, map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		isMain := filepath.Base(name) == "main.go"
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CaseClause:
				for _, e := range x.List {
					if s, ok := lit(e); ok {
						sub[s] = true
						if isMain {
							top[s] = true
						}
					}
				}
			case *ast.BinaryExpr:
				if x.Op == token.EQL {
					if s, ok := lit(x.Y); ok {
						sub[s] = true
					}
				}
			}
			return true
		})
	}
	return top, sub
}

// requireCLICommand fails unless words ("nebula", command, subcommand...)
// name a command cmd/nebula dispatches: the command in main.go's switch,
// every further word among the CLI's dispatch constants.
func requireCLICommand(t *testing.T, words []string) {
	t.Helper()
	if len(words) < 2 || words[0] != "nebula" {
		t.Fatalf("CLI command %q does not start with nebula <command>", words)
	}
	top, sub := cliCommandWords(t)
	if !top[words[1]] {
		t.Errorf("CLI command %q: cmd/nebula has no command %q", words, words[1])
	}
	for _, w := range words[2:] {
		if !sub[w] {
			t.Errorf("CLI command %q: cmd/nebula has no subcommand %q", words, w)
		}
	}
}

func TestCLICommandCheckTellsKnownFromUnknownCommands(t *testing.T) {
	top, sub := cliCommandWords(t)
	if top["lease"] {
		t.Error("cmd/nebula has a lease command: the check cannot tell the old command apart")
	}
	if !top["read-grant"] || !sub["approve"] || !top["artifact"] || !sub["trust-builtins"] {
		t.Error("the check does not find read-grant approve or artifact trust-builtins")
	}
}

// leaseClock is a settable clock for the preview throttle.
type leaseClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *leaseClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *leaseClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// leasePreview is a browser-approved preview of n hosts.
func leasePreview(n int) executions.ReadGrantPreview {
	v := executions.ReadGrantPreview{
		ID: leaseID, Digest: leaseDigest, ScopeKind: "tag", ScopeValue: "tier=front",
		Issuer: "nebula-server", Created: time.Unix(1_800_000_000, 0).UTC(), Expiry: time.Unix(1_800_000_000+7*86400, 0).UTC(),
		Trigger: "both", RateProfile: "ordinary", MinInterval: 15 * time.Minute, RunBudget: 24,
		Actions: []executions.ReadGrantPreviewAction{
			{ActionID: "core.facts", ModuleVersion: "1.0.0", ArtifactSHA256: strings.Repeat("a", 64), ParametersHash: strings.Repeat("b", 64)},
			{ActionID: "package.list_updates", ModuleVersion: "1.0.0", ArtifactSHA256: strings.Repeat("d", 64), ParametersHash: strings.Repeat("b", 64)},
		},
		Options:         []byte(`{"publicKey":{"challenge":"abc"}}`),
		ChallengeExpiry: time.Unix(1_800_000_300, 0).UTC(),
	}
	for i := 0; i < n; i++ {
		v.Targets = append(v.Targets, executions.ReadGrantPreviewTarget{
			HostID: fmt.Sprintf("host-%03d", i), HostKeyFingerprint: fmt.Sprintf("SHA256:hostkey%03d", i),
			CredentialRef: "default", CredentialVersion: "SHA256:credversion",
		})
	}
	return v
}

func leaseNewHandler(t *testing.T, f *fakeLeases, clock *leaseClock) http.Handler {
	t.Helper()
	o := ui.Options{PublicOrigin: leaseOrigin, Leases: f}
	if clock != nil {
		o.Now = clock.Now
	}
	return newTestHandler(t, o).Handler()
}

const leaseForm = "scope=tag&value=tier%3Dfront&action=core.facts&action=package.list_updates&days=7"

// previewThrough posts the form and follows the redirect to the proposal
// page, returning that page.
func previewThrough(t *testing.T, h http.Handler) string {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/leases/preview", strings.NewReader(leaseForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /leases/preview = %d (%s), want 303", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	if loc != "/leases/proposals/"+leaseDigest {
		t.Fatalf("redirect to %q", loc)
	}
	return getBody(t, h, loc)
}

func TestLeaseNewFormOffersReadOnlyActions(t *testing.T) {
	page := getBody(t, leaseNewHandler(t, &fakeLeases{}, nil), "/leases/new")
	for _, want := range []string{
		`action="/leases/preview"`, `data-fetch`,
		`name="scope" value="all" checked`, `name="scope" value="tag"`, `name="scope" value="environment"`,
		`<option value="7" selected>7 days</option>`, `<option value="30">30 days</option>`,
		`value="core.facts"`, `/static/formpost.js`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("form misses %q", want)
		}
	}
	for _, a := range executions.ReadGrantActions() {
		if !strings.Contains(page, `name="action" value="`+a.ID+`"`) {
			t.Errorf("form misses action %s", a.ID)
		}
	}
	for _, never := range []string{`value="package.refresh"`, `value="docker.logs"`, `value="system.reboot"`} {
		if strings.Contains(page, never) {
			t.Errorf("form offers %s", never)
		}
	}
}

// TestLeaseFormOffersFimScanOnlyWithAModeChoice checks that fim.scan is on
// the form together with exactly the two mode radio buttons, none of them
// chosen in advance, not even by a pre-fill.
func TestLeaseFormOffersFimScanOnlyWithAModeChoice(t *testing.T) {
	h := leaseNewHandler(t, &fakeLeases{}, nil)
	for _, path := range []string{"/leases/new", "/leases/new?action=fim.scan&fim_scan_mode=full"} {
		page := getBody(t, h, path)
		if !strings.Contains(page, `name="action" value="fim.scan"`) {
			t.Fatalf("%s: form misses fim.scan", path)
		}
		radios := regexp.MustCompile(`<input type="radio" name="fim_scan_mode" value="([^"]*)"([^>]*)>`).FindAllStringSubmatch(page, -1)
		if len(radios) != 2 || radios[0][1] != "incremental" || radios[1][1] != "full" {
			t.Fatalf("%s: mode choice %v, want incremental and full", path, radios)
		}
		for _, r := range radios {
			if strings.Contains(r[2], "checked") {
				t.Errorf("%s: mode %s is pre-selected", path, r[1])
			}
		}
		if !strings.Contains(page, "Scan mode for fim.scan (required when fim.scan is chosen") {
			t.Errorf("%s: mode choice is not labelled as required", path)
		}
		// The mode choice follows fim.scan; no other action has one.
		if strings.Index(page, `name="fim_scan_mode"`) < strings.Index(page, `name="action" value="fim.scan"`) {
			t.Errorf("%s: mode choice is not next to fim.scan", path)
		}
	}
}

// TestLeasePreviewFimScanNeedsAValidMode posts fim.scan without a mode, with
// an unknown one or with two, and checks that nothing is proposed.
func TestLeasePreviewFimScanNeedsAValidMode(t *testing.T) {
	base := "scope=all&action=core.facts&action=fim.scan&days=7"
	for _, extra := range []string{"", "&fim_scan_mode=", "&fim_scan_mode=weekly", "&fim_scan_mode=Full",
		"&fim_scan_mode=full&fim_scan_mode=incremental", "&fim_scan_mode=full%20"} {
		f := &fakeLeases{preview: leasePreview(1)}
		code, body := postLeaseForm(t, leaseNewHandler(t, f, nil), "/leases/preview", base+extra)
		if code != http.StatusBadRequest || !strings.Contains(body, "fim.scan needs a mode") {
			t.Errorf("%q: %d %q, want 400 naming the mode", extra, code, body)
		}
		if len(f.proposed) != 0 {
			t.Errorf("%q: proposed %+v without a valid mode", extra, f.proposed)
		}
	}
}

// TestLeasePreviewPassesTheFimScanMode checks that the chosen mode reaches
// the proposal, and that a mode without fim.scan is dropped.
func TestLeasePreviewPassesTheFimScanMode(t *testing.T) {
	for _, tc := range []struct{ form, want string }{
		{"scope=all&action=fim.scan&fim_scan_mode=incremental&days=7", "incremental"},
		{"scope=all&action=core.facts&action=fim.scan&fim_scan_mode=full&days=30", "full"},
		{"scope=all&action=core.facts&fim_scan_mode=full&days=7", ""},
		{"scope=all&action=core.facts&days=7", ""},
	} {
		f := &fakeLeases{preview: leasePreview(1)}
		code, body := postLeaseForm(t, leaseNewHandler(t, f, nil), "/leases/preview", tc.form)
		if code != http.StatusSeeOther {
			t.Fatalf("%s: %d %q", tc.form, code, body)
		}
		if len(f.proposed) != 1 || f.proposed[0].FimScanMode != tc.want {
			t.Errorf("%s: proposed %+v, want mode %q", tc.form, f.proposed, tc.want)
		}
	}
}

func TestLeaseRefreshPrefillsForm(t *testing.T) {
	now := time.Now()
	f := &fakeLeases{grants: []executions.ReadGrantView{
		{ID: leaseID, State: "active", ScopeKind: "tag", ScopeValue: "tier=front", Hosts: []string{"web"},
			Actions: []string{"core.facts"}, Created: now.Add(-time.Hour), Expiry: now.Add(30*24*time.Hour - time.Hour)},
		{ID: "11111111-2222-4333-8444-555555555555", State: "expired", ScopeKind: "all", Hosts: []string{"web"},
			Actions: []string{"docker.list"}, Created: now.Add(-8 * 24 * time.Hour), Expiry: now.Add(-24 * time.Hour)},
		{ID: "22222222-2222-4333-8444-555555555555", State: "revoked", ScopeKind: "all", Hosts: []string{"web"}, Actions: []string{"core.facts"}},
		{ID: "33333333-2222-4333-8444-555555555555", State: "legacy", ScopeKind: "all", Hosts: []string{"web"}, Actions: []string{"core.facts"}},
		{ID: "44444444-2222-4333-8444-555555555555", State: "active", ScopeKind: "hosts", Hosts: []string{"web"}, Actions: []string{"core.facts"}},
	}}
	h := leaseNewHandler(t, f, nil)
	list := getBody(t, h, "/leases")
	links := regexp.MustCompile(`href="(/leases/new\?[^"]*)"`).FindAllStringSubmatch(list, -1)
	if len(links) != 2 {
		t.Fatalf("refresh links %v, want one for the active tag lease and one for the expired all lease", links)
	}
	activeLink := strings.ReplaceAll(links[0][1], "&amp;", "&")
	for _, want := range []string{"scope=tag", "value=tier%3Dfront", "action=core.facts", "days=30", "refresh=" + leaseID} {
		if !strings.Contains(activeLink, want) {
			t.Errorf("refresh link %q misses %q", activeLink, want)
		}
	}
	if !strings.Contains(links[1][1], "days=7") || !strings.Contains(links[1][1], "action=docker.list") {
		t.Errorf("expired refresh link %q", links[1][1])
	}
	if !strings.Contains(list, `href="/leases/new"`) {
		t.Error("list misses the New read lease link")
	}

	form := getBody(t, h, activeLink)
	for _, want := range []string{
		`name="scope" value="tag" checked`, `name="value" value="tier=front"`,
		`name="action" value="core.facts" checked`, `<option value="30" selected>30 days</option>`,
		"refresh of 0a1b2c3d", "stays until it expires or is revoked",
	} {
		if !strings.Contains(form, want) {
			t.Errorf("pre-filled form misses %q", want)
		}
	}
	if strings.Contains(form, `value="docker.list" checked`) {
		t.Error("an action outside the refreshed lease is checked")
	}

	// The detail page of the active lease offers Refresh too.
	detail := getBody(t, h, "/leases/"+leaseID)
	if !strings.Contains(detail, ">Refresh</a>") {
		t.Error("detail page misses Refresh")
	}
}

func TestLeaseFormIgnoresUnusablePrefill(t *testing.T) {
	page := getBody(t, leaseNewHandler(t, &fakeLeases{}, nil),
		"/leases/new?scope=hosts&value=x&action=package.refresh&action=system.reboot&days=90&refresh=..%2F..")
	if !strings.Contains(page, `name="scope" value="all" checked`) || !strings.Contains(page, `<option value="7" selected>`) {
		t.Error("unusable pre-fill was not reset to the defaults")
	}
	for _, never := range []string{"package.refresh", "system.reboot", "refresh of"} {
		if strings.Contains(page, never) {
			t.Errorf("form shows %q", never)
		}
	}
}

func TestLeasePreviewListsEveryHostAndDigest(t *testing.T) {
	f := &fakeLeases{preview: leasePreview(250)}
	page := previewThrough(t, leaseNewHandler(t, f, nil))
	if got := strings.Count(page, `<tr class="lease-host">`); got != 250 {
		t.Errorf("preview lists %d hosts, want all 250", got)
	}
	for i := 0; i < 250; i++ {
		if !strings.Contains(page, fmt.Sprintf(`<td class="mono">host-%03d</td><td class="mono">SHA256:hostkey%03d</td>`, i, i)) {
			t.Fatalf("preview misses host-%03d with its host key", i)
		}
	}
	for _, want := range []string{
		`id="lease-digest">` + leaseDigest + `<`,
		"250 hosts", "2 actions", "core.facts", "package.list_updates", strings.Repeat("a", 64),
		"tag: tier=front", "SHA256:credversion", "15 min", "at most 24 runs",
		`class="button schedule-approve" data-id="` + leaseDigest + `"`,
		`data-commit="/leases/commit"`,
		`data-options="{&#34;publicKey&#34;:{&#34;challenge&#34;:&#34;abc&#34;}}"`,
		`/static/webauthn.js`, `/static/schedules.js`, "Approve before",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("preview misses %q", want)
		}
	}
	if strings.Contains(page, `id="lease-cli"`) || strings.Contains(page, "read-grant approve") {
		t.Error("browser preview shows the CLI command")
	}
	// No new script: only scripts that exist already.
	for _, m := range regexp.MustCompile(`src="/static/([^"]+)"`).FindAllStringSubmatch(page, -1) {
		switch m[1] {
		case "htmx.min.js", "nav.js", "time.js", "webauthn.js", "schedules.js":
		default:
			t.Errorf("preview loads unexpected script %s", m[1])
		}
	}
	if len(f.proposed) != 1 {
		t.Fatalf("proposed %d times", len(f.proposed))
	}
	in := f.proposed[0]
	if in.ScopeKind != "tag" || in.ScopeValue != "tier=front" || in.Days != 7 || len(in.Actions) != 2 {
		t.Errorf("request %+v", in)
	}
}

func TestLeasePreviewHardenedShowsCLI(t *testing.T) {
	v := leasePreview(3)
	v.CLI, v.Options = true, nil
	page := previewThrough(t, leaseNewHandler(t, &fakeLeases{preview: v}, nil))
	if !strings.Contains(page, `<pre class="mono" id="lease-cli">nebula read-grant approve `+leaseDigest+`</pre>`) {
		t.Error("hardened preview misses the CLI command with the full digest")
	}
	m := regexp.MustCompile(`<pre class="mono" id="lease-cli">([^<]*)</pre>`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("hardened preview has no CLI command")
	}
	words := strings.Fields(m[1])
	if len(words) != 4 || words[3] != leaseDigest {
		t.Fatalf("CLI command %q, want nebula <command> <subcommand> <digest>", m[1])
	}
	requireCLICommand(t, words[:3])
	for _, never := range []string{"schedule-approve", "Approve with security key", "/static/webauthn.js", "/static/schedules.js"} {
		if strings.Contains(page, never) {
			t.Errorf("hardened preview shows %q", never)
		}
	}
	if got := strings.Count(page, `<tr class="lease-host">`); got != 3 {
		t.Errorf("hardened preview lists %d hosts, want 3", got)
	}
}

func TestLeasePreviewThrottle(t *testing.T) {
	clock := &leaseClock{t: time.Unix(1_800_000_000, 0)}
	f := &fakeLeases{preview: leasePreview(1)}
	h := leaseNewHandler(t, f, clock)
	previewThrough(t, h)

	clock.Add(9 * time.Second)
	code, body := postLeaseForm(t, h, "/leases/preview", leaseForm)
	if code != http.StatusTooManyRequests {
		t.Fatalf("second preview within 10 s = %d, want 429", code)
	}
	if !strings.Contains(body, "10 seconds") {
		t.Errorf("429 body %q", body)
	}
	if len(f.proposed) != 1 {
		t.Fatalf("a throttled preview reached the executor (%d proposals)", len(f.proposed))
	}

	clock.Add(time.Second)
	previewThrough(t, h)
	if len(f.proposed) != 2 {
		t.Fatalf("preview after 10 s not proposed (%d proposals)", len(f.proposed))
	}
}

func TestLeasePreviewThrottleRetryAfter(t *testing.T) {
	clock := &leaseClock{t: time.Unix(1_800_000_000, 0)}
	h := leaseNewHandler(t, &fakeLeases{preview: leasePreview(1)}, clock)
	previewThrough(t, h)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/leases/preview", strings.NewReader(leaseForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "10" {
		t.Fatalf("= %d Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
}

func TestLeasePreviewEscapesUntrustedText(t *testing.T) {
	evil := `<script>alert(1)</script>`
	v := leasePreview(1)
	v.Targets[0].HostID = evil
	v.Targets[0].CredentialRef = `"><img src=x onerror=alert(1)>`
	v.ScopeValue = "tier=" + evil
	v.Actions[0].ModuleVersion = evil
	v.Excluded = []executions.ReadGrantExcluded{{HostID: evil, Reason: "not enrolled"}}
	page := previewThrough(t, leaseNewHandler(t, &fakeLeases{preview: v}, nil))
	if strings.Contains(page, evil) || strings.Contains(page, "<img") {
		t.Fatal("untrusted text rendered as HTML")
	}
	if !strings.Contains(page, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("escaped host id missing")
	}

	// The form escapes pre-filled values and inventory suggestions.
	form := getBody(t, leaseNewHandler(t, &fakeLeases{}, nil), `/leases/new?scope=tag&value=%22%3E%3Cscript%3Ex%3C%2Fscript%3E`)
	if strings.Contains(form, `"><script>x</script>`) {
		t.Fatal("pre-filled value rendered as HTML")
	}
}

func TestLeasePreviewErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code int
		text string
	}{
		{"input", &executions.ReadGrantInputError{Reason: "choose 1 to 32 actions"}, http.StatusBadRequest, "choose 1 to 32 actions"},
		{"executor", executions.ErrReadGrantProposeFailed, http.StatusBadGateway, executions.ErrReadGrantProposeFailed.Error()},
		{"credentials", executions.ErrReadGrantCredentials, http.StatusBadGateway, executions.ErrReadGrantCredentials.Error()},
		{"mismatch", executions.ErrReadGrantProposalMismatch, http.StatusBadGateway, executions.ErrReadGrantProposalMismatch.Error()},
		{"other", errors.New("database secret path"), http.StatusInternalServerError, "internal error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := postLeaseForm(t, leaseNewHandler(t, &fakeLeases{proposeErr: tc.err}, nil), "/leases/preview", leaseForm)
			if code != tc.code || !strings.Contains(body, tc.text) {
				t.Fatalf("= %d %q, want %d %q", code, body, tc.code, tc.text)
			}
			if strings.Contains(body, "secret") {
				t.Error("internal error detail reached the user")
			}
		})
	}
}

func TestLeaseProposalPageNeedsKnownDigest(t *testing.T) {
	h := leaseNewHandler(t, &fakeLeases{}, nil)
	for _, p := range []string{"/leases/proposals/" + leaseDigest, "/leases/proposals/xyz", "/leases/proposals/" + strings.ToUpper(leaseDigest)} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, rec.Code)
		}
	}
}

func postLeaseJSON(t *testing.T, h http.Handler, path, body string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestLeaseCommit(t *testing.T) {
	f := &fakeLeases{preview: leasePreview(2)}
	h := leaseNewHandler(t, f, nil)
	previewThrough(t, h)
	code, body := postLeaseJSON(t, h, "/leases/commit", `{"id":"`+leaseDigest+`","assertion":{"id":"cred"}}`)
	if code != http.StatusOK {
		t.Fatalf("commit = %d %s", code, body)
	}
	if len(f.committed) != 1 || f.committed[0] != leaseDigest+` {"id":"cred"}` {
		t.Fatalf("committed %v", f.committed)
	}
	// The page reload after approval goes back to the list.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/leases/proposals/"+leaseDigest, nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/leases" {
		t.Fatalf("proposal page after approval = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	// A second commit of the same proposal is refused before the executor.
	if code, _ := postLeaseJSON(t, h, "/leases/commit", `{"id":"`+leaseDigest+`","assertion":{}}`); code != http.StatusNotFound {
		t.Errorf("second commit = %d, want 404", code)
	}
	if len(f.committed) != 1 {
		t.Errorf("second commit reached the executor")
	}
}

func TestLeaseCommitRejections(t *testing.T) {
	t.Run("unknown digest", func(t *testing.T) {
		f := &fakeLeases{}
		code, _ := postLeaseJSON(t, leaseNewHandler(t, f, nil), "/leases/commit", `{"id":"`+leaseDigest+`","assertion":{}}`)
		if code != http.StatusNotFound || len(f.committed) != 0 {
			t.Fatalf("= %d committed %v", code, f.committed)
		}
	})
	t.Run("malformed id", func(t *testing.T) {
		f := &fakeLeases{}
		code, _ := postLeaseJSON(t, leaseNewHandler(t, f, nil), "/leases/commit", `{"id":"../x","assertion":{}}`)
		if code != http.StatusNotFound || len(f.committed) != 0 {
			t.Fatalf("= %d", code)
		}
	})
	t.Run("not json", func(t *testing.T) {
		code, _ := postLeaseForm(t, leaseNewHandler(t, &fakeLeases{}, nil), "/leases/commit", "id=x")
		if code != http.StatusUnsupportedMediaType {
			t.Fatalf("= %d, want 415", code)
		}
	})
	t.Run("hardened proposal", func(t *testing.T) {
		v := leasePreview(1)
		v.CLI, v.Options = true, nil
		f := &fakeLeases{preview: v}
		h := leaseNewHandler(t, f, nil)
		previewThrough(t, h)
		code, _ := postLeaseJSON(t, h, "/leases/commit", `{"id":"`+leaseDigest+`","assertion":{}}`)
		if code != http.StatusNotFound || len(f.committed) != 0 {
			t.Fatalf("browser commit of a CLI proposal = %d", code)
		}
	})
	t.Run("refused", func(t *testing.T) {
		f := &fakeLeases{preview: leasePreview(1), commitErr: executions.ErrReadGrantApprovalRefused}
		h := leaseNewHandler(t, f, nil)
		previewThrough(t, h)
		code, body := postLeaseJSON(t, h, "/leases/commit", `{"id":"`+leaseDigest+`","assertion":{}}`)
		if code != http.StatusForbidden || !strings.Contains(body, "not accepted") {
			t.Fatalf("= %d %s", code, body)
		}
		// Still pending: the page keeps the button.
		if page := getBody(t, h, "/leases/proposals/"+leaseDigest); !strings.Contains(page, "schedule-approve") {
			t.Error("refused proposal lost its approval button")
		}
	})
}

// TestLeasePreviewThroughMiddleware posts the preview through the real
// middleware chain: a plain form post (Origin: null) is refused, the fetch
// post from formpost.js passes.
func TestLeasePreviewThroughMiddleware(t *testing.T) {
	for _, tc := range []struct {
		origin string
		want   int
	}{
		{"null", http.StatusForbidden},
		{"https://evil.example.org", http.StatusForbidden},
		{leaseOrigin, http.StatusSeeOther},
	} {
		f := &fakeLeases{preview: leasePreview(1)}
		u := newTestHandler(t, ui.Options{PublicOrigin: leaseOrigin, Leases: f})
		srv, err := u.Server()
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv.Handler)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/leases/preview", strings.NewReader(leaseForm))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", tc.origin)
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		ts.Close()
		if res.StatusCode != tc.want {
			t.Errorf("Origin %q = %d, want %d", tc.origin, res.StatusCode, tc.want)
		}
		if tc.want == http.StatusForbidden && len(f.proposed) != 0 {
			t.Errorf("Origin %q reached the executor", tc.origin)
		}
	}
}

func TestLeaseProposalRoutesNeedLeases(t *testing.T) {
	h := newTestHandler(t, ui.Options{PublicOrigin: leaseOrigin}).Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/leases/new", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET /leases/new without leases = %d", rec.Code)
	}
	if code, _ := postLeaseForm(t, h, "/leases/preview", leaseForm); code != http.StatusNotFound {
		t.Errorf("POST /leases/preview without leases = %d", code)
	}
}

// leaseOwnerEnv serves the lease pages behind the real login middleware
// chain (middleware + auth.Wrap) with one web session per user, so a test
// can act as two different users.
type leaseOwnerEnv struct {
	srv      *httptest.Server
	sessions *auth.Store
}

func newLeaseOwnerEnv(t *testing.T, f *fakeLeases) *leaseOwnerEnv {
	t.Helper()
	db, err := serverdb.Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatalf("open server DB: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	u := newTestHandler(t, ui.Options{PublicOrigin: leaseOrigin, Leases: f})
	sessions := auth.NewStore(db, time.Now)
	a, err := auth.New(auth.Options{
		Executor: pveFakeExec{}, Sessions: sessions,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	ts := httptest.NewServer(middleware.Handler(middleware.Options{PublicOrigin: leaseOrigin}, a.Wrap(u.Handler())))
	t.Cleanup(ts.Close)
	return &leaseOwnerEnv{srv: ts, sessions: sessions}
}

// login opens a web session for user and returns its cookie.
func (e *leaseOwnerEnv) login(t *testing.T, user string) *http.Cookie {
	t.Helper()
	token, _, err := e.sessions.Create(context.Background(), "cred-"+user, user)
	if err != nil {
		t.Fatalf("create session for %s: %v", user, err)
	}
	return &http.Cookie{Name: auth.CookieName, Value: token}
}

// do sends one request with the session cookie and returns the status,
// body and headers without following redirects.
func (e *leaseOwnerEnv) do(t *testing.T, c *http.Cookie, method, path, contentType, body string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, e.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(c)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Origin", leaseOrigin)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(b), res.Header
}

// TestLeaseProposalVisibleOnlyToProposer checks that a previewed proposal
// page is reachable only by the user who proposed it: a second user gets
// 404 for the same digest.
func TestLeaseProposalVisibleOnlyToProposer(t *testing.T) {
	f := &fakeLeases{preview: leasePreview(1)}
	e := newLeaseOwnerEnv(t, f)
	alice := e.login(t, "alice")
	bob := e.login(t, "bob")

	code, _, hdr := e.do(t, alice, http.MethodPost, "/leases/preview", "application/x-www-form-urlencoded", leaseForm)
	if code != http.StatusSeeOther {
		t.Fatalf("alice preview = %d, want 303", code)
	}
	loc := hdr.Get("Location")
	if loc != "/leases/proposals/"+leaseDigest {
		t.Fatalf("redirect to %q", loc)
	}

	code, body, _ := e.do(t, alice, http.MethodGet, loc, "", "")
	if code != http.StatusOK || !strings.Contains(body, leaseDigest) {
		t.Fatalf("proposer page = %d, misses the digest", code)
	}
	if code, _, _ := e.do(t, bob, http.MethodGet, loc, "", ""); code != http.StatusNotFound {
		t.Fatalf("second user sees the proposal page: %d, want 404", code)
	}
}

// TestLeaseCommitOnlyByProposer checks that a second user cannot commit
// another user's proposal (404, the executor never sees it) while the
// proposer can.
func TestLeaseCommitOnlyByProposer(t *testing.T) {
	f := &fakeLeases{preview: leasePreview(1)}
	e := newLeaseOwnerEnv(t, f)
	alice := e.login(t, "alice")
	bob := e.login(t, "bob")

	if code, _, _ := e.do(t, alice, http.MethodPost, "/leases/preview", "application/x-www-form-urlencoded", leaseForm); code != http.StatusSeeOther {
		t.Fatalf("alice preview = %d, want 303", code)
	}

	commit := `{"id":"` + leaseDigest + `","assertion":{"id":"cred"}}`
	if code, body, _ := e.do(t, bob, http.MethodPost, "/leases/commit", "application/json", commit); code != http.StatusNotFound {
		t.Fatalf("second user commits another user's proposal: %d %s, want 404", code, body)
	}
	if len(f.committed) != 0 {
		t.Fatalf("the second user's commit reached the executor: %v", f.committed)
	}
	if code, body, _ := e.do(t, alice, http.MethodPost, "/leases/commit", "application/json", commit); code != http.StatusOK {
		t.Fatalf("proposer commit = %d %s, want 200", code, body)
	}
	if len(f.committed) != 1 {
		t.Fatalf("committed %v", f.committed)
	}
}

// TestLeaseFormScopeValueLimit checks the pre-fill value limit: exactly
// 200 bytes are kept, one more byte drops the whole pre-fill back to the
// defaults.
func TestLeaseFormScopeValueLimit(t *testing.T) {
	h := leaseNewHandler(t, &fakeLeases{}, nil)
	if page := getBody(t, h, "/leases/new?scope=tag&value="+url.QueryEscape(strings.Repeat("a", 200))); !strings.Contains(page, `name="value" value="`+strings.Repeat("a", 200)+`"`) {
		t.Error("a 200-byte scope value was dropped")
	}
	if page := getBody(t, h, "/leases/new?scope=tag&value="+url.QueryEscape(strings.Repeat("a", 201))); !strings.Contains(page, `name="scope" value="all" checked`) {
		t.Error("a 201-byte scope value was not reset to the defaults")
	}
}
