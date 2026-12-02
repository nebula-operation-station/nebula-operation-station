// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/pvecontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
)

const (
	imgReadToken   = "nosread@pve!read1=readsecretvalue"
	imgActionToken = "nosact@pve!act1=actionsecretvalue"
)

// imgPermsBaseline is the action baseline; imgPermsExtension adds the
// extension privileges on local-lvm and VMID 9000.
var (
	imgPermsBaseline  = map[string]map[string]int{"/vms/100": {"VM.PowerMgmt": 1}}
	imgPermsExtension = map[string]map[string]int{
		"/vms/100":           {"VM.PowerMgmt": 1},
		"/storage/local-lvm": {"Datastore.AllocateSpace": 1, "Datastore.AllocateTemplate": 1},
		"/vms/9000":          {"VM.Allocate": 1, "VM.Config.Disk": 1},
	}
	imgReadPerms = map[string]map[string]int{"/": {"Sys.Audit": 1}, "/vms": {"VM.Audit": 1}, "/storage": {"Datastore.Audit": 1}, "/pool": {"Pool.Audit": 1}}
	imgScope     = PveImagePrepareScope{Storages: []string{"local-lvm"}, MinVMID: 9000, MaxVMID: 9099}
)

// imgEnv is a pveTestEnv whose token validation applies the real
// permission check to a per-token permission tree.
type imgEnv struct {
	*pveTestEnv
	perms map[string]map[string]map[string]int
}

func newImgEnv(t *testing.T) *imgEnv {
	t.Helper()
	e := &imgEnv{pveTestEnv: newPveTestEnv(t), perms: map[string]map[string]map[string]int{
		imgReadToken:   imgReadPerms,
		imgActionToken: imgPermsExtension,
	}}
	e.admin.TokenPermissions = func(token []byte) (map[string]map[string]int, error) {
		p, ok := e.perms[string(token)]
		if !ok {
			return nil, ErrPveTokenInvalid
		}
		return p, nil
	}
	chain := makeTestChain(t)
	e.probe.result = probeResultFrom(chain, "pve1.example.test")
	return e
}

func (e *imgEnv) addWith(t *testing.T, action string, scope PveImagePrepareScope) (executordb.PveRemote, error) {
	t.Helper()
	return e.admin.AddRemote(context.Background(), PveAddRemote{
		RemoteID: "lab-pve", Kind: pvecontract.KindCluster, Endpoints: pveEndpoints("pve1.example.test"),
		ConfirmedPin: fpHex(e.probe.result.Endpoints[0].CA), ReadToken: []byte(imgReadToken), ActionToken: []byte(action),
		ImagePrepare: scope, By: "admin:uid1000",
	})
}

func (e *imgEnv) set(scope PveImagePrepareScope) (executordb.PveRemote, error) {
	return e.admin.SetImagePrepare(context.Background(), PveSetImagePrepare{RemoteID: "lab-pve", Scope: scope, By: "admin:uid1000"})
}

func (e *imgEnv) assertNoTokenLeak(t *testing.T) {
	t.Helper()
	changes, err := e.db.RemoteChanges("lab-pve")
	if err != nil {
		t.Fatal(err)
	}
	var trail strings.Builder
	for _, c := range changes {
		trail.WriteString(c.Detail + "\n")
	}
	for _, secret := range []string{"readsecretvalue", "actionsecretvalue"} {
		if strings.Contains(e.logBuf.String(), secret) || strings.Contains(trail.String(), secret) {
			t.Fatalf("token value %q in log or trail", secret)
		}
	}
}

// TestPveAddRemoteImagePrepareOffRefusesExtension: without a scope the
// action token's extension privileges are refused (default off).
func TestPveAddRemoteImagePrepareOffRefusesExtension(t *testing.T) {
	e := newImgEnv(t)
	if _, err := e.addWith(t, imgActionToken, PveImagePrepareScope{}); !errors.Is(err, ErrPveTokenRejected) {
		t.Fatalf("err = %v, want ErrPveTokenRejected", err)
	}
	if _, ok, _ := e.db.GetRemote("lab-pve"); ok {
		t.Fatal("remote stored despite refused action token")
	}
}

// TestPveAddRemoteImagePrepareStoresScope: a scope passed on add is used
// for the action token check, stored and audited.
func TestPveAddRemoteImagePrepareStoresScope(t *testing.T) {
	e := newImgEnv(t)
	rm, err := e.addWith(t, imgActionToken, imgScope)
	if err != nil {
		t.Fatal(err)
	}
	if rm.ImagePrepare.String() != "storages=local-lvm vmids=9000-9099" || rm.Credentials.ActionRef == "" {
		t.Fatalf("stored scope %q, creds %+v", rm.ImagePrepare.String(), rm.Credentials)
	}
	log := e.logBuf.String()
	if !strings.Contains(log, "kind=pve_image_prepare_scope") || !strings.Contains(log, "by=admin:uid1000") ||
		!strings.Contains(log, `old=off new="storages=local-lvm vmids=9000-9099"`) || !strings.Contains(log, "action_token=checked") {
		t.Fatalf("audit line missing or incomplete:\n%s", log)
	}
	e.assertNoTokenLeak(t)
}

// TestPveAddRemoteImagePrepareTooNarrowRefuses: a token with privileges
// beyond the given scope is refused.
func TestPveAddRemoteImagePrepareTooNarrowRefuses(t *testing.T) {
	e := newImgEnv(t)
	narrow := PveImagePrepareScope{Storages: []string{"local-lvm"}, MinVMID: 9001, MaxVMID: 9099}
	if _, err := e.addWith(t, imgActionToken, narrow); !errors.Is(err, ErrPveTokenRejected) {
		t.Fatalf("err = %v, want ErrPveTokenRejected", err)
	}
}

// TestPveAddRemoteImagePrepareInvalidScopeRefusedFirst: a misconfigured
// scope is its own error and nothing is probed or stored.
func TestPveAddRemoteImagePrepareInvalidScopeRefusedFirst(t *testing.T) {
	e := newImgEnv(t)
	_, err := e.addWith(t, imgActionToken, PveImagePrepareScope{Storages: []string{"local-lvm"}})
	if !errors.Is(err, ErrPveImageScopeInvalid) || errors.Is(err, ErrPveTokenRejected) {
		t.Fatalf("err = %v, want ErrPveImageScopeInvalid only", err)
	}
	if e.probe.calls != 0 || e.validate.calls != 0 {
		t.Fatalf("probe/validate called %d/%d times for an invalid scope", e.probe.calls, e.validate.calls)
	}
}

// TestPveRotateActionTokenUsesStoredScope: rotation checks a new action
// token against the remote's stored scope.
func TestPveRotateActionTokenUsesStoredScope(t *testing.T) {
	e := newImgEnv(t)
	if _, err := e.addWith(t, "", PveImagePrepareScope{}); err != nil {
		t.Fatal(err)
	}
	rotate := func() error {
		_, err := e.admin.RotateToken(context.Background(), PveRotateToken{RemoteID: "lab-pve", Purpose: PvePurposeAction, Token: []byte(imgActionToken), By: "admin:uid1000"})
		return err
	}
	if err := rotate(); !errors.Is(err, ErrPveTokenRejected) {
		t.Fatalf("rotation with scope off: err = %v, want ErrPveTokenRejected", err)
	}
	if _, err := e.set(imgScope); err != nil {
		t.Fatal(err)
	}
	if err := rotate(); err != nil {
		t.Fatalf("rotation with scope on: %v", err)
	}
	e.assertNoTokenLeak(t)
}

// TestPveImagePrepareWidenNeedsNoCheck: enabling or widening the scope
// does not contact PVE.
func TestPveImagePrepareWidenNeedsNoCheck(t *testing.T) {
	e := newImgEnv(t)
	e.perms[imgActionToken] = imgPermsBaseline
	if _, err := e.addWith(t, imgActionToken, PveImagePrepareScope{}); err != nil {
		t.Fatal(err)
	}
	calls := e.validate.calls
	wide := PveImagePrepareScope{Storages: []string{"import1", "local-lvm"}, Pool: "tpl", MinVMID: 9000, MaxVMID: 9999}
	for _, s := range []PveImagePrepareScope{imgScope, wide} {
		rm, err := e.set(s)
		if err != nil {
			t.Fatal(err)
		}
		if rm.Credentials.ActionRef == "" {
			t.Fatal("action token lost on widening")
		}
	}
	if e.validate.calls != calls {
		t.Fatalf("widening validated the token %d times", e.validate.calls-calls)
	}
	changes, err := e.db.RemoteChanges("lab-pve")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(changes); n < 2 || changes[n-1].ChangeType != executordb.ChangeImagePrepare || changes[n-1].Actor != "admin:uid1000" ||
		changes[n-1].Detail != "image_prepare=storages=import1,local-lvm pool=tpl vmids=9000-9999 (was storages=local-lvm vmids=9000-9099)" {
		t.Fatalf("trail: %+v", changes)
	}
}

// TestPveImagePrepareNarrowKeepsFittingToken: a narrowing re-checks the
// action token; a token that fits the new scope stays.
func TestPveImagePrepareNarrowKeepsFittingToken(t *testing.T) {
	e := newImgEnv(t)
	if _, err := e.addWith(t, imgActionToken, imgScope); err != nil {
		t.Fatal(err)
	}
	calls := e.validate.calls
	rm, err := e.set(PveImagePrepareScope{Storages: []string{"local-lvm"}, MinVMID: 9000, MaxVMID: 9000})
	if err != nil {
		t.Fatal(err)
	}
	if e.validate.calls != calls+1 || string(e.validate.tokens[len(e.validate.tokens)-1]) != imgActionToken {
		t.Fatalf("narrowing did not re-check the stored action token")
	}
	if rm.Credentials.ActionRef == "" || rm.ImagePrepare.String() != "storages=local-lvm vmids=9000-9000" {
		t.Fatalf("after narrowing: %+v %q", rm.Credentials, rm.ImagePrepare.String())
	}
	if !strings.Contains(e.logBuf.String(), "action_token=rechecked") {
		t.Fatalf("audit line without recheck:\n%s", e.logBuf.String())
	}
}

// TestPveImagePrepareNarrowWithdrawsTokenWithTooManyPrivileges: the
// narrowed scope is stored, the token that no longer fits is withdrawn
// (vault, registry, grants) and the admin gets ErrPveActionTokenWithdrawn.
func TestPveImagePrepareNarrowWithdrawsTokenWithTooManyPrivileges(t *testing.T) {
	for _, tc := range []struct {
		name  string
		scope PveImagePrepareScope
	}{
		{"off", PveImagePrepareScope{}},
		{"range excludes 9000", PveImagePrepareScope{Storages: []string{"local-lvm"}, MinVMID: 9001, MaxVMID: 9099}},
		{"storage dropped", PveImagePrepareScope{Storages: []string{"import1"}, MinVMID: 9000, MaxVMID: 9099}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newImgEnv(t)
			added, err := e.addWith(t, imgActionToken, imgScope)
			if err != nil {
				t.Fatal(err)
			}
			_, err = e.set(tc.scope)
			if !errors.Is(err, ErrPveActionTokenWithdrawn) || !errors.Is(err, ErrPveTokenRejected) {
				t.Fatalf("err = %v, want ErrPveActionTokenWithdrawn wrapping ErrPveTokenRejected", err)
			}
			rm, _, err := e.db.GetRemote("lab-pve")
			if err != nil {
				t.Fatal(err)
			}
			if want := tc.scope.registryScope().String(); rm.ImagePrepare.String() != want {
				t.Fatalf("stored scope %q, want %q", rm.ImagePrepare.String(), want)
			}
			if rm.Credentials.ActionRef != "" || rm.Credentials.ActionVersion != 0 || rm.Credentials.ReadRef == "" {
				t.Fatalf("action token not withdrawn: %+v", rm.Credentials)
			}
			if _, err := e.vault.Open(added.Credentials.ActionRef); !errors.Is(err, vault.ErrNotFound) {
				t.Fatalf("action secret still in the vault: %v", err)
			}
			if len(e.revoke.reasons) != 1 || !strings.Contains(e.revoke.reasons[0], "action token withdrawn") {
				t.Fatalf("revoke calls = %v", e.revoke.reasons)
			}
			if !strings.Contains(e.logBuf.String(), "action_token=withdrawn") {
				t.Fatalf("audit line without withdrawal:\n%s", e.logBuf.String())
			}
			e.assertNoTokenLeak(t)
			// A new action token that fits can be rotated in afterwards.
			e.perms["nosact@pve!act2=newactionvalue"] = imgPermsBaseline
			if _, err := e.admin.RotateToken(context.Background(), PveRotateToken{RemoteID: "lab-pve", Purpose: PvePurposeAction, Token: []byte("nosact@pve!act2=newactionvalue"), By: "admin:uid1000"}); err != nil {
				t.Fatalf("rotate after withdrawal: %v", err)
			}
		})
	}
}

// TestPveImagePrepareNarrowWithdrawsWhenCheckFails: a narrowing whose
// re-check cannot be done (PVE unreachable, remote blocked) also
// withdraws the token: it is never kept unchecked.
func TestPveImagePrepareNarrowWithdrawsWhenCheckFails(t *testing.T) {
	t.Run("unreachable", func(t *testing.T) {
		e := newImgEnv(t)
		if _, err := e.addWith(t, imgActionToken, imgScope); err != nil {
			t.Fatal(err)
		}
		e.validate.err = ErrPveResponse
		if _, err := e.set(PveImagePrepareScope{}); !errors.Is(err, ErrPveActionTokenWithdrawn) || !errors.Is(err, ErrPveResponse) {
			t.Fatalf("err = %v", err)
		}
		rm, _, _ := e.db.GetRemote("lab-pve")
		if rm.Credentials.ActionRef != "" || rm.ImagePrepare.Enabled() {
			t.Fatalf("after failed check: %+v %+v", rm.Credentials, rm.ImagePrepare)
		}
	})
	t.Run("blocked", func(t *testing.T) {
		e := newImgEnv(t)
		if _, err := e.addWith(t, imgActionToken, imgScope); err != nil {
			t.Fatal(err)
		}
		if _, err := e.db.BlockRemote("lab-pve", "test", "admin"); err != nil {
			t.Fatal(err)
		}
		calls := e.probe.calls
		if _, err := e.set(PveImagePrepareScope{}); !errors.Is(err, ErrPveActionTokenWithdrawn) || !errors.Is(err, executordb.ErrRemoteState) {
			t.Fatalf("err = %v", err)
		}
		if e.probe.calls != calls {
			t.Fatal("blocked remote was contacted")
		}
		rm, _, _ := e.db.GetRemote("lab-pve")
		if rm.Credentials.ActionRef != "" || rm.ImagePrepare.Enabled() {
			t.Fatalf("after blocked check: %+v %+v", rm.Credentials, rm.ImagePrepare)
		}
	})
}

// TestPveImagePrepareNarrowLockedVaultChangesNothing: with a locked vault
// the token cannot be re-checked, and the narrowing is refused before
// anything changes.
func TestPveImagePrepareNarrowLockedVaultChangesNothing(t *testing.T) {
	e := newImgEnv(t)
	if _, err := e.addWith(t, imgActionToken, imgScope); err != nil {
		t.Fatal(err)
	}
	e.vault.Lock()
	if _, err := e.set(PveImagePrepareScope{}); !errors.Is(err, vault.ErrLocked) || errors.Is(err, ErrPveActionTokenWithdrawn) {
		t.Fatalf("err = %v, want vault.ErrLocked", err)
	}
	rm, _, _ := e.db.GetRemote("lab-pve")
	if rm.Credentials.ActionRef == "" || rm.ImagePrepare.String() != imgScope.registryScope().String() {
		t.Fatalf("locked vault changed the remote: %+v %q", rm.Credentials, rm.ImagePrepare.String())
	}
}

// TestPveImagePrepareSetWithoutActionTokenOrInvalid covers turning the
// extension off without an action token, an invalid scope and a removed
// remote.
func TestPveImagePrepareSetWithoutActionTokenOrInvalid(t *testing.T) {
	e := newImgEnv(t)
	if _, err := e.addWith(t, "", imgScope); err != nil {
		t.Fatal(err)
	}
	calls := e.validate.calls
	rm, err := e.set(PveImagePrepareScope{})
	if err != nil || rm.ImagePrepare.Enabled() {
		t.Fatalf("disable without action token: %+v %v", rm.ImagePrepare, err)
	}
	if e.validate.calls != calls {
		t.Fatal("disable without action token validated a token")
	}
	if !strings.Contains(e.logBuf.String(), "action_token=none") {
		t.Fatalf("audit line:\n%s", e.logBuf.String())
	}
	if _, err := e.set(PveImagePrepareScope{Pool: "p"}); !errors.Is(err, ErrPveImageScopeInvalid) {
		t.Fatalf("invalid scope: err = %v", err)
	}
	if _, err := e.admin.SetImagePrepare(context.Background(), PveSetImagePrepare{RemoteID: "nope", By: "admin"}); !errors.Is(err, executordb.ErrRemoteNotFound) {
		t.Fatalf("missing remote: err = %v", err)
	}
	if _, err := e.admin.RemoveRemote(context.Background(), PveRemove{RemoteID: "lab-pve", By: "admin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.set(imgScope); !errors.Is(err, executordb.ErrRemoteState) {
		t.Fatalf("removed remote: err = %v", err)
	}
}
