// SPDX-License-Identifier: AGPL-3.0-or-later

package executions

import (
	"context"
	"errors"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/canonical"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executions/actions"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
)

// TestFimScanIsLeaseableOnlyAsTheOneDurableException checks that fim.scan is
// the only durable action with parameters a lease can cover. Every other
// durable or parameterised action stays out.
func TestFimScanIsLeaseableOnlyAsTheOneDurableException(t *testing.T) {
	if !leaseableAction(permit.FimScanActionID) {
		t.Fatal("fim.scan is not leaseable")
	}
	checked := 0
	for _, a := range actions.Builtin {
		if a.ID == permit.FimScanActionID || (!a.Durable && len(a.Params) == 0) {
			continue
		}
		checked++
		if leaseableAction(a.ID) {
			t.Errorf("%s is leaseable (durable %v, %d parameters)", a.ID, a.Durable, len(a.Params))
		}
	}
	if checked == 0 {
		t.Fatal("no durable or parameterised action besides fim.scan in the catalog; the check ran on nothing")
	}
	listed := false
	for _, o := range ReadGrantActions() {
		if o.ID == permit.FimScanActionID {
			listed = true
			if !o.NeedsMode {
				t.Fatal("the page lists fim.scan without a mode choice")
			}
		}
	}
	if !listed {
		t.Fatal("the page does not list fim.scan")
	}
}

// TestReadGrantActionsListFimScanOnlyWithAMode checks the page's action list:
// fim.scan is the one action with a mode choice, and every other action is the
// same leaseable, parameter-free read-only action as before.
func TestReadGrantActionsListFimScanOnlyWithAMode(t *testing.T) {
	var want []string
	for _, id := range permit.ReadOnlyAllowlist {
		if id != permit.FimScanActionID && leaseableAction(id) {
			want = append(want, id)
		}
	}
	sort.Strings(want)
	var all, others []string
	for _, o := range ReadGrantActions() {
		all = append(all, o.ID)
		if o.ID == permit.FimScanActionID {
			continue
		}
		if o.NeedsMode {
			t.Errorf("%s asks for a mode", o.ID)
		}
		a, ok := actions.Lookup(o.ID)
		if !ok || !a.ReadOnly || a.Durable || len(a.Params) != 0 {
			t.Errorf("%s is listed but is not a parameter-free read-only action", o.ID)
		}
		others = append(others, o.ID)
	}
	if !slices.Equal(others, want) {
		t.Fatalf("other actions %v, want %v", others, want)
	}
	if !slices.IsSorted(all) {
		t.Fatalf("actions not sorted: %v", all)
	}
}

// TestFimScanModesAreExactlyIncrementalAndFull checks the mode choice the page
// offers and that ValidFimScanMode accepts exactly those modes.
func TestFimScanModesAreExactlyIncrementalAndFull(t *testing.T) {
	want := []string{string(fimscan.ModeIncremental), string(fimscan.ModeFull)}
	if got := FimScanModes(); !slices.Equal(got, want) {
		t.Fatalf("modes %v, want %v", got, want)
	}
	for _, m := range want {
		if !ValidFimScanMode(m) {
			t.Errorf("%q rejected", m)
		}
	}
	for _, m := range []string{"", "Full", "INCREMENTAL", "weekly", "full ", " incremental", "full\x00"} {
		if ValidFimScanMode(m) {
			t.Errorf("%q accepted", m)
		}
	}
}

// TestFimScanProposalWithoutModeNeverReachesTheExecutor checks that a
// proposal with fim.scan and no or an invalid mode fails as an input error
// before the executor is asked for anything.
func TestFimScanProposalWithoutModeNeverReachesTheExecutor(t *testing.T) {
	for _, mode := range []string{"", "weekly", "Full"} {
		f := newProposeFake()
		s, _ := proposeService(t, f, testInventory())
		_, err := s.ProposeReadGrant(context.Background(), "alice", ReadGrantRequest{ScopeKind: ScopeAll,
			Actions: []string{"core.facts", permit.FimScanActionID}, Days: ReadGrantShortDays, FimScanMode: mode})
		var in *ReadGrantInputError
		if !errors.As(err, &in) {
			t.Errorf("mode %q: got %v, want an input error", mode, err)
		}
		if f.sent.ID != "" || len(f.keyCalls) != 0 {
			t.Errorf("mode %q: the executor was asked (sent %+v, key calls %v)", mode, f.sent, f.keyCalls)
		}
	}
}

// TestFimScanModeLeavesOtherActionsUnbound checks that with fim.scan and a
// mode, every other action still binds the hash of "{}".
func TestFimScanModeLeavesOtherActionsUnbound(t *testing.T) {
	empty, err := canonical.HashParameters([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	f := newProposeFake()
	s, _ := proposeService(t, f, testInventory())
	if _, err := s.ProposeReadGrant(context.Background(), "alice", ReadGrantRequest{ScopeKind: ScopeAll,
		Actions: []string{"core.facts", permit.FimScanActionID}, Days: ReadGrantShortDays, FimScanMode: "full"}); err != nil {
		t.Fatal(err)
	}
	if len(f.sent.Actions) != 2 {
		t.Fatalf("sent %+v", f.sent.Actions)
	}
	for _, a := range f.sent.Actions {
		want := empty
		if a.ActionID == permit.FimScanActionID {
			want = permit.FimScanFullParametersHash
		}
		if a.ParametersHash != want {
			t.Errorf("%s bound to %s, want %s", a.ActionID, a.ParametersHash, want)
		}
	}
}

// TestFimScanProposalNeedsAMode rejects a fim.scan proposal without a mode, or
// with another one, before anything is sent to the executor.
func TestFimScanProposalNeedsAMode(t *testing.T) {
	for _, tc := range []struct {
		mode string
		ok   bool
	}{
		{"", false},
		{"weekly", false},
		{"Full", false},
		{"incremental", true},
		{"full", true},
	} {
		err := checkReadGrantRequest(ReadGrantRequest{ScopeKind: ScopeAll, Actions: []string{permit.FimScanActionID},
			Days: ReadGrantShortDays, FimScanMode: tc.mode})
		var in *ReadGrantInputError
		if tc.ok && err != nil {
			t.Errorf("mode %q: %v", tc.mode, err)
		}
		if !tc.ok && (err == nil || !errors.As(err, &in)) {
			t.Errorf("mode %q: got %v, want an input error", tc.mode, err)
		}
	}
}

// TestFimScanProposalBindsTheHashOfItsMode checks that the document sent for
// a fim.scan proposal carries the hash of the chosen mode, and that the
// preview shows it.
func TestFimScanProposalBindsTheHashOfItsMode(t *testing.T) {
	for _, tc := range []struct {
		mode, hash string
	}{
		{"incremental", permit.FimScanIncrementalParametersHash},
		{"full", permit.FimScanFullParametersHash},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f := newProposeFake()
			s, _ := proposeService(t, f, testInventory())
			now := time.Unix(1_800_000_000, 0)
			s.now = func() time.Time { return now }
			v, err := s.ProposeReadGrant(context.Background(), "alice", ReadGrantRequest{ScopeKind: ScopeTag, ScopeValue: "tier=front",
				Actions: []string{permit.FimScanActionID}, Days: ReadGrantShortDays, FimScanMode: tc.mode})
			if err != nil {
				t.Fatal(err)
			}
			if len(f.sent.Actions) != 1 || f.sent.Actions[0].ActionID != permit.FimScanActionID || f.sent.Actions[0].ParametersHash != tc.hash {
				t.Fatalf("sent %+v, want fim.scan bound to %s", f.sent.Actions, tc.hash)
			}
			if len(v.Actions) != 1 || v.Actions[0].ParametersHash != tc.hash {
				t.Fatalf("preview %+v, want fim.scan bound to %s", v.Actions, tc.hash)
			}
		})
	}
}
