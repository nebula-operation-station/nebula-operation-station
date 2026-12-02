// SPDX-License-Identifier: AGPL-3.0-or-later

package ui_test

import (
	"strings"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executions"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
)

// rejectingLeases is a lease service that also reports refusals of
// scheduled lease runs, like executions.Service.
type rejectingLeases struct {
	*fakeLeases
	rejections []executions.LeaseRejection
}

func (f *rejectingLeases) LeaseRejections() []executions.LeaseRejection { return f.rejections }

const otherLeaseID = "11111111-2222-4333-8444-555555555555"

func rejectingFake(rej ...executions.LeaseRejection) *rejectingLeases {
	now := time.Now()
	return &rejectingLeases{fakeLeases: &fakeLeases{grants: []executions.ReadGrantView{
		{ID: leaseID, State: "active", ScopeKind: "tag", ScopeValue: "tier=front", Hosts: []string{"web", "db"},
			Actions: []string{"core.facts", "docker.list"}, Created: now.Add(-time.Hour), Expiry: now.Add(24 * time.Hour)},
		{ID: otherLeaseID, State: "active", ScopeKind: "all", Hosts: []string{"web"},
			Actions: []string{"core.facts"}, Created: now.Add(-time.Hour), Expiry: now.Add(24 * time.Hour)},
	}}, rejections: rej}
}

func mismatch(grant, action string) executions.LeaseRejection {
	now := time.Now()
	return executions.LeaseRejection{GrantID: grant, ActionID: action, Code: "artifact_mismatch",
		Since: now.Add(-9 * 24 * time.Hour), Last: now, Hosts: 2}
}

func rejectionHandler(t *testing.T, f *rejectingLeases) *ui.Handler {
	t.Helper()
	return newTestHandler(t, ui.Options{PublicOrigin: "https://nebula.example.org", Leases: f})
}

func TestLeaseDetailShowsArtifactMismatchWithRefresh(t *testing.T) {
	f := rejectingFake(mismatch(leaseID, "docker.list"))
	page := getBody(t, rejectionHandler(t, f).Handler(), "/leases/"+leaseID)
	for _, want := range []string{
		`class="status status--error lease-rejection"`,
		"no longer matches the module",
		"docker.list",
		"artifact_mismatch",
		"2 hosts",
		`href="/leases/new?`, // Refresh, pre-filled with this lease's scope
		"refresh=" + leaseID,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("lease detail misses %q", want)
		}
	}
}

func TestLeaseDetailShowsVaultLockedWithUnlock(t *testing.T) {
	r := mismatch(leaseID, "core.facts")
	r.Code, r.Hosts = "vault_locked", 1
	page := getBody(t, rejectionHandler(t, rejectingFake(r)).Handler(), "/leases/"+leaseID)
	for _, want := range []string{"lease-rejection", "Vault locked", "<code>nebula unlock</code>"} {
		if !strings.Contains(page, want) {
			t.Errorf("lease detail misses %q", want)
		}
	}
	if strings.Contains(page, "no longer matches the module") {
		t.Error("a lock is shown as a module mismatch")
	}
}

func TestLeaseWithoutRejectionHasNoNotice(t *testing.T) {
	f := rejectingFake(mismatch(otherLeaseID, "core.facts"))
	page := getBody(t, rejectionHandler(t, f).Handler(), "/leases/"+leaseID)
	if strings.Contains(page, "lease-rejection") {
		t.Error("another lease's refusal is shown on this lease")
	}
	// A service without refusal reporting (older wiring) renders as before.
	page = getBody(t, leaseHandler(t, f.fakeLeases), "/leases/"+leaseID)
	if strings.Contains(page, "lease-rejection") {
		t.Error("notice without a refusal source")
	}
}

func TestOtherRefusalCodesAreNotShownAsNotice(t *testing.T) {
	r := mismatch(leaseID, "docker.list")
	r.Code = "read_grant_does_not_cover"
	page := getBody(t, rejectionHandler(t, rejectingFake(r)).Handler(), "/leases/"+leaseID)
	if strings.Contains(page, "lease-rejection") {
		t.Error("a per-host refusal is shown as a lease notice")
	}
}

func TestLeaseListMarksTheRejectedLease(t *testing.T) {
	f := rejectingFake(mismatch(leaseID, "docker.list"), mismatch(leaseID, "package.list_updates"))
	page := getBody(t, rejectionHandler(t, f).Handler(), "/leases")
	if n := strings.Count(page, `class="badge badge--critical lease-rejection"`); n != 1 {
		t.Fatalf("%d rejection badges, want 1 for the one lease:\n%s", n, page)
	}
	for _, want := range []string{"Renew", "2 actions refused"} {
		if !strings.Contains(page, want) {
			t.Errorf("lease list misses %q", want)
		}
	}
}

func TestDashboardShowsLeaseRejections(t *testing.T) {
	f := rejectingFake(mismatch(leaseID, "docker.list"), mismatch(leaseID, "package.list_updates"))
	page := getBody(t, rejectionHandler(t, f).Handler(), "/dashboard")
	for _, want := range []string{
		`aria-label="Read lease refusals"`,
		"no longer matches the module",
		"docker.list",
		"package.list_updates",
		`href="/leases/` + leaseID + `"`,
		"refresh=" + leaseID,
		">Refresh</a>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("dashboard misses %q", want)
		}
	}
	// No refusals, no panel.
	page = getBody(t, rejectionHandler(t, rejectingFake()).Handler(), "/dashboard")
	if strings.Contains(page, "Read lease refusals") {
		t.Error("refusal panel without refusals")
	}
}

func TestDashboardEscapesRejectionText(t *testing.T) {
	r := mismatch(leaseID, "<script>alert(1)</script>")
	page := getBody(t, rejectionHandler(t, rejectingFake(r)).Handler(), "/dashboard")
	if strings.Contains(page, "<script>alert(1)") {
		t.Fatal("action id rendered as HTML")
	}
}

func TestDashboardRejectionOfUnlistedLeaseHasNoRefresh(t *testing.T) {
	// A refusal of a lease the list no longer has (or a failed list) still
	// shows, linking the lease page, without a Refresh link.
	f := rejectingFake(mismatch("33333333-2222-4333-8444-555555555555", "docker.list"))
	page := getBody(t, rejectionHandler(t, f).Handler(), "/dashboard")
	if !strings.Contains(page, "no longer matches the module") || strings.Contains(page, ">Refresh</a>") {
		t.Fatalf("dashboard:\n%s", page)
	}
}
