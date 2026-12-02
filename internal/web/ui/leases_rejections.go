// SPDX-License-Identifier: AGPL-3.0-or-later

package ui

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executions"
)

// Refusals of scheduled lease runs on the lease pages and the dashboard.
// A lease whose action no longer matches its module (artifact_mismatch,
// e.g. after an update) is refused by the executor on every run; the
// pages say so and offer Refresh, instead of the results silently going
// stale. A locked vault (vault_locked) points to `nebula unlock`. Other
// refusal codes concern single hosts and stay in the log.

// Refusal codes the pages explain (permit.CodeArtifactMismatch and the
// executor's lock refusal).
const (
	rejectionArtifactMismatch = "artifact_mismatch"
	rejectionVaultLocked      = "vault_locked"
)

// leaseRejectionSource reports the refusals of scheduled lease runs.
// executions.Service satisfies it; a Leases without it shows none.
type leaseRejectionSource interface {
	LeaseRejections() []executions.LeaseRejection
}

// leaseNotice is one refused action of a lease, shown on its page.
type leaseNotice struct {
	Action string // action id: text only
	Code   string // "artifact_mismatch" or "vault_locked"
	Locked bool   // the vault is locked, not the lease stale
	Hosts  int
	Since  time.Time
}

// leaseNotices returns the shown refusals per lease id, actions sorted.
func (h *Handler) leaseNotices() map[string][]leaseNotice {
	src, ok := h.leases.(leaseRejectionSource)
	if !ok {
		return nil
	}
	out := map[string][]leaseNotice{}
	for _, r := range src.LeaseRejections() {
		if r.Code != rejectionArtifactMismatch && r.Code != rejectionVaultLocked {
			continue
		}
		out[r.GrantID] = append(out[r.GrantID], leaseNotice{Action: r.ActionID, Code: r.Code,
			Locked: r.Code == rejectionVaultLocked, Hosts: r.Hosts, Since: r.Since.UTC()})
	}
	for id := range out {
		slices.SortFunc(out[id], func(a, b leaseNotice) int { return cmp.Compare(a.Action, b.Action) })
	}
	return out
}

// leaseRowNotice is the short badge of a lease list row with refusals.
func leaseRowNotice(ns []leaseNotice) string {
	if len(ns) == 0 {
		return ""
	}
	for _, n := range ns {
		if !n.Locked {
			if len(ns) == 1 {
				return "Renew: " + n.Action + " refused"
			}
			return "Renew: " + strconv.Itoa(len(ns)) + " actions refused"
		}
	}
	return "Vault locked"
}

// dashboardLeaseNotice is one lease with refused actions on the dashboard.
type dashboardLeaseNotice struct {
	ID, Short  string
	Actions    []string
	Locked     bool   // every refusal is the lock
	RefreshURL string // empty when the lease is not listed or cannot be refreshed
	key        string // full lease id, the sort key
}

// dashboardLeaseNotices lists the leases with refused actions, sorted by
// id. The lease list is read only when there is a refusal, for the
// Refresh links.
func (h *Handler) dashboardLeaseNotices(ctx context.Context) []dashboardLeaseNotice {
	notices := h.leaseNotices()
	if len(notices) == 0 {
		return nil
	}
	refresh := map[string]string{}
	cctx, cancel := context.WithTimeout(ctx, operationsCallTimeout)
	defer cancel()
	if list, err := h.leases.ReadGrants(cctx); err != nil {
		h.log.Error("list read grants", "error", err)
	} else {
		for _, v := range list {
			refresh[v.ID] = leaseRefreshURL(v)
		}
	}
	out := make([]dashboardLeaseNotice, 0, len(notices))
	for id, ns := range notices {
		d := dashboardLeaseNotice{key: id, Short: leaseShort(id), Locked: true, RefreshURL: refresh[id]}
		if leaseIDRe.MatchString(id) {
			d.ID = id // linked only in the executor's id form
		}
		for _, n := range ns {
			d.Actions = append(d.Actions, n.Action)
			d.Locked = d.Locked && n.Locked
		}
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b dashboardLeaseNotice) int { return cmp.Compare(a.key, b.key) })
	return out
}
