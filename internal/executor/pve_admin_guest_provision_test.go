// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
)

// guestScope is an enabled guest provisioning scope.
var guestScope = PveGuestProvisionScope{TemplatePool: "nos-templates", MinVMID: 9100, MaxVMID: 9199,
	Storages: []string{"local-lvm"}, Bridges: []string{"vmbr0", "zone1/vnet1"}}

// guestPermsProfile is an action token with the baseline and every
// privilege of the guest provisioning profile on exactly its targets.
var guestPermsProfile = map[string]map[string]int{
	"/vms/100":                       {"VM.PowerMgmt": 1},
	"/pool/nos-templates":            {"VM.Clone": 1},
	"/vms/9100":                      {"VM.Allocate": 1, "VM.Config.Disk": 1, "VM.Config.CPU": 1, "VM.Config.Memory": 1, "VM.Config.Network": 1, "VM.Config.Cloudinit": 1},
	"/vms/9199":                      {"VM.Allocate": 1, "VM.Config.Network": 1},
	"/storage/local-lvm":             {"Datastore.AllocateSpace": 1},
	"/sdn/zones/localnetwork/vmbr0":  {"SDN.Use": 1},
	"/sdn/zones/zone1/vnet1":         {"SDN.Use": 1},
	"/sdn/zones/localnetwork/vmbr0x": {},
}

// guestPermsWith is the baseline plus one privilege on one path.
func guestPermsWith(path, privilege string) map[string]map[string]int {
	return map[string]map[string]int{"/vms/100": {"VM.PowerMgmt": 1}, path: {privilege: 1}}
}

// TestValidatePvePermissionsGuestProvisionNeedsOptIn: every privilege of
// the profile on its own target passes with the opt-in and refuses the
// token without it (both directions, one table).
func TestValidatePvePermissionsGuestProvisionNeedsOptIn(t *testing.T) {
	for _, tc := range []struct{ path, privilege string }{
		{"/pool/nos-templates", "VM.Clone"},
		{"/vms/9100", "VM.Allocate"},
		{"/vms/9150", "VM.Config.Disk"},
		{"/vms/9150", "VM.Config.CPU"},
		{"/vms/9150", "VM.Config.Memory"},
		{"/vms/9150", "VM.Config.Network"},
		{"/vms/9199", "VM.Config.Cloudinit"},
		{"/storage/local-lvm", "Datastore.AllocateSpace"},
		{"/sdn/zones/localnetwork/vmbr0", "SDN.Use"},
		{"/sdn/zones/zone1/vnet1", "SDN.Use"},
	} {
		t.Run(tc.privilege+" on "+tc.path, func(t *testing.T) {
			perms := guestPermsWith(tc.path, tc.privilege)
			if err := validatePvePermissions(perms, PvePurposeAction, PveImagePrepareScope{}, guestScope, nil); err != nil {
				t.Fatalf("with opt-in: %v", err)
			}
			if err := validatePvePermissions(perms, PvePurposeAction, PveImagePrepareScope{}, PveGuestProvisionScope{}, nil); !errors.Is(err, ErrPveTokenRejected) {
				t.Fatalf("without opt-in (no scope): err = %v, want ErrPveTokenRejected", err)
			}
			if err := validatePvePermissions(perms, PvePurposeAction, PveImagePrepareScope{}, PveGuestProvisionScope{}, nil); !errors.Is(err, ErrPveTokenRejected) {
				t.Fatalf("without opt-in (zero scope): err = %v, want ErrPveTokenRejected", err)
			}
			// The profile never widens a read token.
			if err := validatePvePermissions(perms, PvePurposeRead, PveImagePrepareScope{}, guestScope, nil); !errors.Is(err, ErrPveTokenRejected) {
				t.Fatalf("read token: err = %v, want ErrPveTokenRejected", err)
			}
		})
	}
	if err := validatePvePermissions(guestPermsProfile, PvePurposeAction, PveImagePrepareScope{}, guestScope, nil); err != nil {
		t.Fatalf("whole profile with opt-in: %v", err)
	}
	if err := validatePvePermissions(guestPermsProfile, PvePurposeAction, PveImagePrepareScope{}, PveGuestProvisionScope{}, nil); !errors.Is(err, ErrPveTokenRejected) {
		t.Fatalf("whole profile without opt-in: err = %v", err)
	}
}

// TestValidatePvePermissionsGuestProvisionOnlyOnItsTarget: with the
// opt-in, every privilege outside its own registered target, and every
// privilege that is not part of the profile, refuses the token.
func TestValidatePvePermissionsGuestProvisionOnlyOnItsTarget(t *testing.T) {
	for name, tc := range map[string]struct{ path, privilege string }{
		"clone on other pool":           {"/pool/other", "VM.Clone"},
		"clone on /pool":                {"/pool", "VM.Clone"},
		"clone on a vm":                 {"/vms/9100", "VM.Clone"},
		"clone on /vms":                 {"/vms", "VM.Clone"},
		"clone on /":                    {"/", "VM.Clone"},
		"allocate below range":          {"/vms/9099", "VM.Allocate"},
		"allocate above range":          {"/vms/9200", "VM.Allocate"},
		"allocate on /vms":              {"/vms", "VM.Allocate"},
		"allocate on template pool":     {"/pool/nos-templates", "VM.Allocate"},
		"config on template pool":       {"/pool/nos-templates", "VM.Config.Disk"},
		"config network above range":    {"/vms/9200", "VM.Config.Network"},
		"config cloudinit below range":  {"/vms/100", "VM.Config.Cloudinit"},
		"allocate non-canonical vmid":   {"/vms/09100", "VM.Allocate"},
		"allocate vmid over 32 bit":     {"/vms/4294967296", "VM.Allocate"},
		"config options not in profile": {"/vms/9100", "VM.Config.Options"},
		"config hwtype not in profile":  {"/vms/9100", "VM.Config.HWType"},
		"config cdrom not in profile":   {"/vms/9100", "VM.Config.CDROM"},
		"console":                       {"/vms/9100", "VM.Console"},
		"vm migrate":                    {"/vms/9100", "VM.Migrate"},
		"space on other storage":        {"/storage/other", "Datastore.AllocateSpace"},
		"space on /storage":             {"/storage", "Datastore.AllocateSpace"},
		"space on a vm":                 {"/vms/9100", "Datastore.AllocateSpace"},
		"template on storage":           {"/storage/local-lvm", "Datastore.AllocateTemplate"},
		"datastore allocate":            {"/storage/local-lvm", "Datastore.Allocate"},
		"sdn use on other bridge":       {"/sdn/zones/localnetwork/vmbr1", "SDN.Use"},
		"sdn use on bridge vlan":        {"/sdn/zones/localnetwork/vmbr0/10", "SDN.Use"},
		"sdn use on zone":               {"/sdn/zones/localnetwork", "SDN.Use"},
		"sdn use on /sdn":               {"/sdn", "SDN.Use"},
		"sdn use vnet in other zone":    {"/sdn/zones/zone2/vnet1", "SDN.Use"},
		"sdn use bridge in sdn zone":    {"/sdn/zones/zone1/vmbr0", "SDN.Use"},
		"sdn allocate":                  {"/sdn/zones/localnetwork/vmbr0", "SDN.Allocate"},
		"sdn audit":                     {"/sdn/zones/localnetwork/vmbr0", "SDN.Audit"},
		"permissions modify":            {"/pool/nos-templates", "Permissions.Modify"},
		"sys modify":                    {"/", "Sys.Modify"},
	} {
		t.Run(name, func(t *testing.T) {
			perms := guestPermsWith(tc.path, tc.privilege)
			if err := validatePvePermissions(perms, PvePurposeAction, PveImagePrepareScope{}, guestScope, nil); !errors.Is(err, ErrPveTokenRejected) {
				t.Fatalf("err = %v, want ErrPveTokenRejected", err)
			}
		})
	}
}

// TestValidatePvePermissionsGuestAndImageIndependent: each opt-in admits
// only its own privileges; together they admit their union.
func TestValidatePvePermissionsGuestAndImageIndependent(t *testing.T) {
	image := PveImagePrepareScope{Storages: []string{"import1"}, MinVMID: 9000, MaxVMID: 9099}
	guestOnly := guestPermsWith("/sdn/zones/localnetwork/vmbr0", "SDN.Use")
	imageOnly := guestPermsWith("/storage/import1", "Datastore.AllocateTemplate")
	if err := validatePvePermissions(guestOnly, PvePurposeAction, image, PveGuestProvisionScope{}, nil); !errors.Is(err, ErrPveTokenRejected) {
		t.Fatalf("image opt-in admitted a guest privilege: %v", err)
	}
	if err := validatePvePermissions(imageOnly, PvePurposeAction, PveImagePrepareScope{}, guestScope, nil); !errors.Is(err, ErrPveTokenRejected) {
		t.Fatalf("guest opt-in admitted an image privilege: %v", err)
	}
	both := guestPermsWith("/sdn/zones/localnetwork/vmbr0", "SDN.Use")
	both["/storage/import1"] = map[string]int{"Datastore.AllocateTemplate": 1}
	both["/vms/9000"] = map[string]int{"VM.Config.HWType": 1}
	if err := validatePvePermissions(both, PvePurposeAction, image, guestScope, nil); err != nil {
		t.Fatalf("union: %v", err)
	}
	// The guest range does not admit the image profile's VM privileges.
	if err := validatePvePermissions(guestPermsWith("/vms/9100", "VM.Config.HWType"), PvePurposeAction, image, guestScope, nil); !errors.Is(err, ErrPveTokenRejected) {
		t.Fatalf("image privilege in guest range: err = %v", err)
	}
}

// TestValidatePvePermissionsGuestScopeInvalid: a misconfigured scope is
// its own error, never a token rejection.
func TestValidatePvePermissionsGuestScopeInvalid(t *testing.T) {
	bad := guestScope
	bad.Bridges = nil
	err := validatePvePermissions(guestPermsProfile, PvePurposeAction, PveImagePrepareScope{}, bad, nil)
	if !errors.Is(err, ErrPveGuestScopeInvalid) || errors.Is(err, ErrPveTokenRejected) {
		t.Fatalf("err = %v, want ErrPveGuestScopeInvalid only", err)
	}
	// More than one guest scope can no longer be passed: the parameter is
	// required and single (the compiler enforces it).
}

// TestNewPveGuestProvisionScope covers the admin input check.
func TestNewPveGuestProvisionScope(t *testing.T) {
	s, err := NewPveGuestProvisionScope("nos-templates", 9100, 9199, []string{"tank", "local-lvm"}, []string{"zone1/vnet1", "vmbr0"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(s.Storages, ",") != "local-lvm,tank" || strings.Join(s.Bridges, ",") != "vmbr0,zone1/vnet1" {
		t.Fatalf("not sorted: %+v", s)
	}
	if off, err := NewPveGuestProvisionScope("", 0, 0, nil, nil); err != nil || off.enabled() {
		t.Fatalf("empty input: %+v %v", off, err)
	}
	long := strings.Repeat("b", maxPveGuestScopeIDBytes+1)
	for name, in := range map[string]struct {
		pool              string
		lo, hi            uint64
		storages, bridges []string
	}{
		"vmid over 32 bit":       {"p", 100, 1 << 32, []string{"s"}, []string{"vmbr0"}},
		"no pool":                {"", 100, 200, []string{"s"}, []string{"vmbr0"}},
		"no range":               {"p", 0, 0, []string{"s"}, []string{"vmbr0"}},
		"range below 100":        {"p", 99, 200, []string{"s"}, []string{"vmbr0"}},
		"inverted":               {"p", 300, 200, []string{"s"}, []string{"vmbr0"}},
		"no storage":             {"p", 100, 200, nil, []string{"vmbr0"}},
		"no bridge":              {"p", 100, 200, []string{"s"}, nil},
		"duplicate storage":      {"p", 100, 200, []string{"s", "s"}, []string{"vmbr0"}},
		"same bridge path twice": {"p", 100, 200, []string{"s"}, []string{"vmbr0", "localnetwork/vmbr0"}},
		"bridge two slashes":     {"p", 100, 200, []string{"s"}, []string{"a/b/c"}},
		"bridge empty vnet":      {"p", 100, 200, []string{"s"}, []string{"zone1/"}},
		"bridge dotdot":          {"p", 100, 200, []string{"s"}, []string{".."}},
		"bridge too long":        {"p", 100, 200, []string{"s"}, []string{long}},
		"storage with slash":     {"p", 100, 200, []string{"a/b"}, []string{"vmbr0"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewPveGuestProvisionScope(in.pool, in.lo, in.hi, in.storages, in.bridges); !errors.Is(err, ErrPveGuestScopeInvalid) {
				t.Fatalf("err = %v, want ErrPveGuestScopeInvalid", err)
			}
		})
	}
}

// guestEnv is an imgEnv whose action token carries the guest profile.
func newGuestEnv(t *testing.T) *imgEnv {
	t.Helper()
	e := newImgEnv(t)
	e.perms[imgActionToken] = guestPermsProfile
	return e
}

func setGuest(e *imgEnv, scope PveGuestProvisionScope) (executordb.PveRemote, error) {
	return e.admin.SetGuestProvision(context.Background(), PveSetGuestProvision{RemoteID: "lab-pve", Scope: scope, By: "admin:uid1000"})
}

// TestPveGuestProvisionOffByDefault: a token with the profile's
// privileges is refused on add and on rotation until the local admin
// enables the profile for the remote; then rotation passes.
func TestPveGuestProvisionOffByDefault(t *testing.T) {
	e := newGuestEnv(t)
	if _, err := e.addWith(t, imgActionToken, PveImagePrepareScope{}); !errors.Is(err, ErrPveTokenRejected) {
		t.Fatalf("add without opt-in: err = %v, want ErrPveTokenRejected", err)
	}
	rm, err := e.addWith(t, "", PveImagePrepareScope{})
	if err != nil {
		t.Fatal(err)
	}
	if rm.GuestProvision.Enabled() {
		t.Fatalf("new remote guest provision = %+v, want off", rm.GuestProvision)
	}
	rotate := func() error {
		_, err := e.admin.RotateToken(context.Background(), PveRotateToken{RemoteID: "lab-pve", Purpose: PvePurposeAction, Token: []byte(imgActionToken), By: "admin:uid1000"})
		return err
	}
	if err := rotate(); !errors.Is(err, ErrPveTokenRejected) {
		t.Fatalf("rotation with profile off: err = %v, want ErrPveTokenRejected", err)
	}
	calls := e.validate.calls
	rm, err = setGuest(e, guestScope)
	if err != nil {
		t.Fatal(err)
	}
	if e.validate.calls != calls {
		t.Fatal("enabling the profile contacted PVE")
	}
	if rm.GuestProvision.String() != "pool=nos-templates vmids=9100-9199 storages=local-lvm bridges=vmbr0,zone1/vnet1" {
		t.Fatalf("stored scope %q", rm.GuestProvision.String())
	}
	if err := rotate(); err != nil {
		t.Fatalf("rotation with profile on: %v", err)
	}
	log := e.logBuf.String()
	if !strings.Contains(log, "kind=pve_guest_provision_scope") || !strings.Contains(log, "by=admin:uid1000") ||
		!strings.Contains(log, `old=off new="pool=nos-templates vmids=9100-9199 storages=local-lvm bridges=vmbr0,zone1/vnet1"`) ||
		!strings.Contains(log, "action_token=none") {
		t.Fatalf("audit line missing or incomplete:\n%s", log)
	}
	changes, err := e.db.RemoteChanges("lab-pve")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range changes {
		found = found || (c.ChangeType == executordb.ChangeGuestProvision && c.Actor == "admin:uid1000")
	}
	if !found {
		t.Fatalf("no guest_provision trail entry: %+v", changes)
	}
	e.assertNoTokenLeak(t)
}

// addGuestRemote adds the remote without the action token, enables the
// guest scope and rotates the action token in.
func addGuestRemote(t *testing.T, e *imgEnv) executordb.PveRemote {
	t.Helper()
	if _, err := e.addWith(t, "", PveImagePrepareScope{}); err != nil {
		t.Fatal(err)
	}
	if _, err := setGuest(e, guestScope); err != nil {
		t.Fatal(err)
	}
	rm, err := e.admin.RotateToken(context.Background(), PveRotateToken{RemoteID: "lab-pve", Purpose: PvePurposeAction, Token: []byte(imgActionToken), By: "admin:uid1000"})
	if err != nil {
		t.Fatal(err)
	}
	return rm
}

// TestPveGuestProvisionNarrowKeepsFittingToken: a narrowing re-checks the
// stored action token; a token that fits stays.
func TestPveGuestProvisionNarrowKeepsFittingToken(t *testing.T) {
	e := newGuestEnv(t)
	e.perms[imgActionToken] = guestPermsWith("/sdn/zones/localnetwork/vmbr0", "SDN.Use")
	addGuestRemote(t, e)
	calls := e.validate.calls
	narrow := guestScope
	narrow.Bridges = []string{"vmbr0"}
	rm, err := setGuest(e, narrow)
	if err != nil {
		t.Fatal(err)
	}
	if e.validate.calls != calls+1 || string(e.validate.tokens[len(e.validate.tokens)-1]) != imgActionToken {
		t.Fatal("narrowing did not re-check the stored action token")
	}
	if rm.Credentials.ActionRef == "" || strings.Join(rm.GuestProvision.Bridges, ",") != "vmbr0" {
		t.Fatalf("after narrowing: %+v %+v", rm.Credentials, rm.GuestProvision)
	}
	if !strings.Contains(e.logBuf.String(), "action_token=rechecked") {
		t.Fatalf("audit line without recheck:\n%s", e.logBuf.String())
	}
}

// TestPveGuestProvisionNarrowWithdrawsToken: a narrowed or disabled scope
// that the stored token no longer fits is stored, and the token is
// withdrawn (vault, registry, grants) with ErrPveGuestTokenWithdrawn.
func TestPveGuestProvisionNarrowWithdrawsToken(t *testing.T) {
	mod := func(f func(*PveGuestProvisionScope)) PveGuestProvisionScope {
		s := guestScope
		s.Storages, s.Bridges = append([]string(nil), s.Storages...), append([]string(nil), s.Bridges...)
		f(&s)
		return s
	}
	for name, scope := range map[string]PveGuestProvisionScope{
		"off":            {},
		"other pool":     mod(func(s *PveGuestProvisionScope) { s.TemplatePool = "other" }),
		"range shrunk":   mod(func(s *PveGuestProvisionScope) { s.MaxVMID = 9150 }),
		"storage gone":   mod(func(s *PveGuestProvisionScope) { s.Storages = []string{"tank"} }),
		"vnet dropped":   mod(func(s *PveGuestProvisionScope) { s.Bridges = []string{"vmbr0"} }),
		"bridge dropped": mod(func(s *PveGuestProvisionScope) { s.Bridges = []string{"zone1/vnet1"} }),
	} {
		t.Run(name, func(t *testing.T) {
			e := newGuestEnv(t)
			added := addGuestRemote(t, e)
			revokes := len(e.revoke.reasons)
			_, err := setGuest(e, scope)
			if !errors.Is(err, ErrPveGuestTokenWithdrawn) || !errors.Is(err, ErrPveActionTokenWithdrawn) || !errors.Is(err, ErrPveTokenRejected) {
				t.Fatalf("err = %v, want ErrPveGuestTokenWithdrawn wrapping ErrPveTokenRejected", err)
			}
			rm, _, err := e.db.GetRemote("lab-pve")
			if err != nil {
				t.Fatal(err)
			}
			if want := scope.registryGuest().String(); rm.GuestProvision.String() != want {
				t.Fatalf("stored scope %q, want %q", rm.GuestProvision.String(), want)
			}
			if rm.Credentials.ActionRef != "" || rm.Credentials.ActionVersion != 0 || rm.Credentials.ReadRef == "" {
				t.Fatalf("action token not withdrawn: %+v", rm.Credentials)
			}
			if _, err := e.vault.Open(added.Credentials.ActionRef); !errors.Is(err, vault.ErrNotFound) {
				t.Fatalf("action secret still in the vault: %v", err)
			}
			if len(e.revoke.reasons) != revokes+1 || !strings.Contains(e.revoke.reasons[len(e.revoke.reasons)-1], "guest provision scope narrowed") {
				t.Fatalf("revoke calls = %v", e.revoke.reasons)
			}
			if !strings.Contains(e.logBuf.String(), "action_token=withdrawn") {
				t.Fatalf("audit line without withdrawal:\n%s", e.logBuf.String())
			}
			e.assertNoTokenLeak(t)
		})
	}
}

// TestPveGuestProvisionNarrowLockedVaultChangesNothing: with a locked
// vault the narrowing is refused before anything changes.
func TestPveGuestProvisionNarrowLockedVaultChangesNothing(t *testing.T) {
	e := newGuestEnv(t)
	addGuestRemote(t, e)
	e.vault.Lock()
	if _, err := setGuest(e, PveGuestProvisionScope{}); !errors.Is(err, vault.ErrLocked) || errors.Is(err, ErrPveActionTokenWithdrawn) {
		t.Fatalf("err = %v, want vault.ErrLocked", err)
	}
	rm, _, _ := e.db.GetRemote("lab-pve")
	if rm.Credentials.ActionRef == "" || rm.GuestProvision.String() != guestScope.registryGuest().String() {
		t.Fatalf("locked vault changed the remote: %+v %q", rm.Credentials, rm.GuestProvision.String())
	}
}

// TestPveImagePrepareNarrowKeepsGuestProfile: narrowing the image
// preparation scope re-checks the token with the remote's guest scope, so
// a token that holds only guest privileges is kept.
func TestPveImagePrepareNarrowKeepsGuestProfile(t *testing.T) {
	e := newGuestEnv(t)
	addGuestRemote(t, e)
	if _, err := e.set(imgScope); err != nil {
		t.Fatal(err)
	}
	rm, err := e.set(PveImagePrepareScope{})
	if err != nil {
		t.Fatalf("image narrowing withdrew a token that fits the guest scope: %v", err)
	}
	if rm.Credentials.ActionRef == "" || !rm.GuestProvision.Enabled() {
		t.Fatalf("after image narrowing: %+v %+v", rm.Credentials, rm.GuestProvision)
	}
}

// TestPveGuestProvisionSetInvalidOrMissing covers an invalid scope, a
// missing and a removed remote.
func TestPveGuestProvisionSetInvalidOrMissing(t *testing.T) {
	e := newGuestEnv(t)
	if _, err := e.addWith(t, "", PveImagePrepareScope{}); err != nil {
		t.Fatal(err)
	}
	if _, err := setGuest(e, PveGuestProvisionScope{TemplatePool: "p"}); !errors.Is(err, ErrPveGuestScopeInvalid) {
		t.Fatalf("invalid scope: err = %v", err)
	}
	if rm, _, _ := e.db.GetRemote("lab-pve"); rm.GuestProvision.Enabled() {
		t.Fatalf("invalid scope stored: %+v", rm.GuestProvision)
	}
	if _, err := e.admin.SetGuestProvision(context.Background(), PveSetGuestProvision{RemoteID: "nope", By: "admin"}); !errors.Is(err, executordb.ErrRemoteNotFound) {
		t.Fatalf("missing remote: err = %v", err)
	}
	if _, err := e.admin.RemoveRemote(context.Background(), PveRemove{RemoteID: "lab-pve", By: "admin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := setGuest(e, guestScope); !errors.Is(err, executordb.ErrRemoteState) {
		t.Fatalf("removed remote: err = %v", err)
	}
}

func setGuestRPC(e *imgRPCEnv, scope *pb.PVEGuestProvisionScope) (*pb.SetPVERemoteSiteResponse, error) {
	return e.svc.SetPVERemoteSite(context.Background(), &pb.SetPVERemoteSiteRequest{RemoteId: pveReadRemote, GuestProvision: scope})
}

// TestPveGuestProvisionRPCEnableNarrowAndWithdraw drives the scope through
// the admin RPC against the loopback PVE and the default token check:
// enabling needs no check, a narrowing the token still fits keeps it, and
// turning the profile off withdraws a token that holds its privileges.
func TestPveGuestProvisionRPCEnableNarrowAndWithdraw(t *testing.T) {
	perms := map[string]map[string]int{
		"/vms/100":                      {"VM.PowerMgmt": 1},
		"/pool/nos-templates":           {"VM.Clone": 1},
		"/vms/9100":                     {"VM.Allocate": 1, "VM.Config.Network": 1, "VM.Config.Cloudinit": 1},
		"/storage/local-lvm":            {"Datastore.AllocateSpace": 1},
		"/sdn/zones/localnetwork/vmbr0": {"SDN.Use": 1},
	}
	e := newImgRPCEnv(t, perms)
	before := e.pve.requests.Load()
	res, err := setGuestRPC(e, &pb.PVEGuestProvisionScope{TemplatePool: "nos-templates", MinVmid: 9100, MaxVmid: 9199,
		Storages: []string{"tank", "local-lvm"}, Bridges: []string{"zone1/vnet1", "vmbr0"}})
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	got := res.GetRemote().GetGuestProvision()
	if got.GetTemplatePool() != "nos-templates" || got.GetMinVmid() != 9100 || got.GetMaxVmid() != 9199 ||
		strings.Join(got.GetStorages(), ",") != "local-lvm,tank" || strings.Join(got.GetBridges(), ",") != "vmbr0,zone1/vnet1" {
		t.Fatalf("response scope = %v", got)
	}
	if e.pve.requests.Load() != before {
		t.Fatal("enabling contacted PVE")
	}

	// Narrowed, the token still fits: re-checked and kept.
	res, err = setGuestRPC(e, &pb.PVEGuestProvisionScope{TemplatePool: "nos-templates", MinVmid: 9100, MaxVmid: 9100,
		Storages: []string{"local-lvm"}, Bridges: []string{"vmbr0"}})
	if err != nil {
		t.Fatalf("narrow (fits): %v", err)
	}
	if e.pve.requests.Load() == before {
		t.Fatal("narrowing did not re-check the action token")
	}
	if res.GetRemote().GetActionRef() == "" {
		t.Fatal("fitting action token withdrawn")
	}

	// Off: the token's guest privileges no longer fit.
	_, err = setGuestRPC(e, &pb.PVEGuestProvisionScope{})
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(status.Convert(err).Message(), "guest provisioning scope stored") {
		t.Fatalf("disable: %v, want FailedPrecondition (withdrawn)", err)
	}
	rm := e.remote()
	if rm.GuestProvision.Enabled() || rm.Credentials.ActionRef != "" || rm.Credentials.ReadRef == "" || rm.State != executordb.StateActive {
		t.Fatalf("after disable: scope %+v creds %+v state %s", rm.GuestProvision, rm.Credentials, rm.State)
	}
	if _, err := e.svc.vault.Open(PveVaultID(pveReadRemote, PvePurposeAction)); !errors.Is(err, vault.ErrNotFound) {
		t.Fatalf("action secret still in the vault: %v", err)
	}
	list, err := e.svc.ListPVEAdminRemotes(context.Background(), &pb.ListPVEAdminRemotesRequest{})
	if err != nil || len(list.GetRemotes()) != 1 || list.GetRemotes()[0].GetGuestProvision() != nil {
		t.Fatalf("list after disable: %v %v", list, err)
	}
	e.noSecretInLogs(t)
}

// TestPveGuestProvisionRPCRejectsInvalidScope: malformed scopes and mixed
// requests are InvalidArgument and change nothing.
func TestPveGuestProvisionRPCRejectsInvalidScope(t *testing.T) {
	e := newImgRPCEnv(t, map[string]map[string]int{"/vms/100": {"VM.PowerMgmt": 1}})
	valid := func() *pb.PVEGuestProvisionScope {
		return &pb.PVEGuestProvisionScope{TemplatePool: "p", MinVmid: 9100, MaxVmid: 9199, Storages: []string{"local-lvm"}, Bridges: []string{"vmbr0"}}
	}
	mod := func(f func(*pb.PVEGuestProvisionScope)) *pb.PVEGuestProvisionScope {
		s := valid()
		f(s)
		return s
	}
	for name, scope := range map[string]*pb.PVEGuestProvisionScope{
		"vmid above 32 bit": mod(func(s *pb.PVEGuestProvisionScope) { s.MaxVmid = 1 << 32 }),
		"inverted range":    mod(func(s *pb.PVEGuestProvisionScope) { s.MinVmid = 9300 }),
		"no pool":           mod(func(s *pb.PVEGuestProvisionScope) { s.TemplatePool = "" }),
		"no bridge":         mod(func(s *pb.PVEGuestProvisionScope) { s.Bridges = nil }),
		"no storage":        mod(func(s *pb.PVEGuestProvisionScope) { s.Storages = nil }),
		"too many storages": mod(func(s *pb.PVEGuestProvisionScope) { s.Storages = pveTestStorageIDs(MaxPveGuestScopeStorages + 1) }),
		"too many bridges":  mod(func(s *pb.PVEGuestProvisionScope) { s.Bridges = pveTestStorageIDs(MaxPveGuestScopeBridges + 1) }),
		"bridge traversal":  mod(func(s *pb.PVEGuestProvisionScope) { s.Bridges = []string{"../vmbr0"} }),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := setGuestRPC(e, scope)
			if status.Code(err) != codes.InvalidArgument || !strings.Contains(status.Convert(err).Message(), "invalid guest provisioning scope") {
				t.Fatalf("err = %v, want InvalidArgument (invalid guest provisioning scope)", err)
			}
		})
	}
	for name, req := range map[string]*pb.SetPVERemoteSiteRequest{
		"with site":  {RemoteId: pveReadRemote, Site: "onsite", GuestProvision: valid()},
		"with image": {RemoteId: pveReadRemote, ImagePrepare: &pb.PVEImagePrepareScope{}, GuestProvision: valid()},
	} {
		if _, err := e.svc.SetPVERemoteSite(context.Background(), req); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("%s: %v, want InvalidArgument", name, err)
		}
	}
	if _, err := e.svc.SetPVERemoteSite(context.Background(), &pb.SetPVERemoteSiteRequest{RemoteId: "nope", GuestProvision: &pb.PVEGuestProvisionScope{}}); status.Code(err) != codes.NotFound {
		t.Fatalf("unknown remote: %v", err)
	}
	rm := e.remote()
	if rm.GuestProvision.Enabled() || rm.ImagePrepare.Enabled() || rm.Credentials.ActionRef == "" || rm.Site != executordb.SiteUnset {
		t.Fatalf("refused requests changed the remote: %+v", rm)
	}
}

// guestEffectiveWithMembers is a realistic /access/permissions answer for
// an action token with VM.Clone (propagated) on the template pool
// nos-templates that holds the templates 9000 (qemu) and 9001 (lxc): PVE
// lists the pool path and, propagated, /vms/<vmid> of each member.
func guestEffectiveWithMembers() map[string]map[string]int {
	return map[string]map[string]int{
		"/vms/100":                      {"VM.PowerMgmt": 1},
		"/pool/nos-templates":           {"VM.Clone": 1},
		"/vms/9000":                     {"VM.Clone": 1},
		"/vms/9001":                     {"VM.Clone": 1},
		"/vms/9100":                     {"VM.Allocate": 1, "VM.Config.Disk": 1, "VM.Config.Network": 1, "VM.Config.Cloudinit": 1},
		"/storage/local-lvm":            {"Datastore.AllocateSpace": 1},
		"/sdn/zones/localnetwork/vmbr0": {"SDN.Use": 1},
	}
}

// guestTemplateMembers are the guest VMIDs of nos-templates in
// guestEffectiveWithMembers.
var guestTemplateMembers = map[uint32]bool{9000: true, 9001: true}

// TestValidatePvePermissionsGuestCloneOnTemplateMembers: VM.Clone on
// /vms/<vmid> is admitted only for members of the registered template
// pool; outside the pool, on / or /vms, without the opt-in or with an
// unknown membership it refuses the token.
func TestValidatePvePermissionsGuestCloneOnTemplateMembers(t *testing.T) {
	with := func(path, privilege string) map[string]map[string]int {
		p := guestEffectiveWithMembers()
		p[path] = map[string]int{privilege: 1}
		return p
	}
	for name, tc := range map[string]struct {
		perms   map[string]map[string]int
		guest   PveGuestProvisionScope
		purpose string
		members map[uint32]bool
		accept  bool
	}{
		"pool and propagated members":       {guestEffectiveWithMembers(), guestScope, PvePurposeAction, guestTemplateMembers, true},
		"members also in the guest range":   {with("/vms/9150", "VM.Clone"), guestScope, PvePurposeAction, map[uint32]bool{9000: true, 9001: true, 9150: true}, true},
		"clone on a vm outside the pool":    {with("/vms/9002", "VM.Clone"), guestScope, PvePurposeAction, guestTemplateMembers, false},
		"clone on a guest in the range":     {with("/vms/9100", "VM.Clone"), guestScope, PvePurposeAction, guestTemplateMembers, false},
		"clone on /vms":                     {with("/vms", "VM.Clone"), guestScope, PvePurposeAction, guestTemplateMembers, false},
		"clone on /":                        {with("/", "VM.Clone"), guestScope, PvePurposeAction, guestTemplateMembers, false},
		"clone on /pool":                    {with("/pool", "VM.Clone"), guestScope, PvePurposeAction, guestTemplateMembers, false},
		"clone on non-canonical member":     {with("/vms/09000", "VM.Clone"), guestScope, PvePurposeAction, guestTemplateMembers, false},
		"membership unknown":                {guestEffectiveWithMembers(), guestScope, PvePurposeAction, nil, false},
		"pool has no guests":                {guestEffectiveWithMembers(), guestScope, PvePurposeAction, map[uint32]bool{}, false},
		"membership does not widen config":  {with("/vms/9000", "VM.Config.Disk"), guestScope, PvePurposeAction, guestTemplateMembers, false},
		"membership does not widen alloc":   {with("/vms/9001", "VM.Allocate"), guestScope, PvePurposeAction, guestTemplateMembers, false},
		"membership does not widen console": {with("/vms/9000", "VM.Console"), guestScope, PvePurposeAction, guestTemplateMembers, false},
		"profile off":                       {guestEffectiveWithMembers(), PveGuestProvisionScope{}, PvePurposeAction, guestTemplateMembers, false},
		"read token":                        {guestEffectiveWithMembers(), guestScope, PvePurposeRead, guestTemplateMembers, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := validatePvePermissions(tc.perms, tc.purpose, PveImagePrepareScope{}, tc.guest, tc.members)
			if tc.accept && err != nil {
				t.Fatalf("err = %v, want accepted", err)
			}
			if !tc.accept && !errors.Is(err, ErrPveTokenRejected) {
				t.Fatalf("err = %v, want ErrPveTokenRejected", err)
			}
		})
	}
	// Another pool's members are not admitted: the membership belongs to
	// the registered template pool only.
	other := guestScope
	other.TemplatePool = "other"
	if err := validatePvePermissions(guestEffectiveWithMembers(), PvePurposeAction, PveImagePrepareScope{}, other, guestTemplateMembers); !errors.Is(err, ErrPveTokenRejected) {
		t.Fatalf("pool path of another pool: err = %v", err)
	}
}

// TestPveNeedsTemplateMembers: the member list is read only for an action
// token with a valid enabled guest scope and VM.Clone on a /vms/<vmid>.
func TestPveNeedsTemplateMembers(t *testing.T) {
	bad := guestScope
	bad.Bridges = nil
	for name, tc := range map[string]struct {
		perms   map[string]map[string]int
		purpose string
		guest   PveGuestProvisionScope
		want    bool
	}{
		"members listed":      {guestEffectiveWithMembers(), PvePurposeAction, guestScope, true},
		"only the pool path":  {guestPermsProfile, PvePurposeAction, guestScope, false},
		"clone on /vms only":  {guestPermsWith("/vms", "VM.Clone"), PvePurposeAction, guestScope, false},
		"profile off":         {guestEffectiveWithMembers(), PvePurposeAction, PveGuestProvisionScope{}, false},
		"invalid scope":       {guestEffectiveWithMembers(), PvePurposeAction, bad, false},
		"read token":          {guestEffectiveWithMembers(), PvePurposeRead, guestScope, false},
		"zero clone on a vm":  {map[string]map[string]int{"/vms/9000": {"VM.Clone": 0}}, PvePurposeAction, guestScope, true},
		"no clone on any vm":  {guestPermsWith("/vms/9100", "VM.Allocate"), PvePurposeAction, guestScope, false},
		"clone on a vm range": {guestPermsWith("/vms/9100", "VM.Clone"), PvePurposeAction, guestScope, true},
	} {
		t.Run(name, func(t *testing.T) {
			if got := pveNeedsTemplateMembers(tc.perms, tc.purpose, tc.guest); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// TestPveTemplateMembersOf checks PVE's /pools/<pool> member list
// (untrusted): guests need a valid VMID, storage members are ignored, the
// list is bounded.
func TestPveTemplateMembersOf(t *testing.T) {
	id := func(v uint64) *uint64 { return &v }
	got, err := pveTemplateMembersOf([]pveTemplatePoolMember{{Type: "qemu", VMID: id(9000)}, {Type: "lxc", VMID: id(9001)}, {Type: "storage"}})
	if err != nil || len(got) != 2 || !got[9000] || !got[9001] {
		t.Fatalf("got %v %v", got, err)
	}
	if got, err := pveTemplateMembersOf(nil); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty pool: %v %v", got, err)
	}
	tooMany := make([]pveTemplatePoolMember, maxPveTemplatePoolMembers+1)
	for name, list := range map[string][]pveTemplatePoolMember{
		"guest without vmid": {{Type: "qemu"}},
		"vmid below 100":     {{Type: "qemu", VMID: id(99)}},
		"vmid over 32 bit":   {{Type: "lxc", VMID: id(1 << 32)}},
		"too many members":   tooMany,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := pveTemplateMembersOf(list); !errors.Is(err, ErrPveTemplatePoolUnreadable) {
				t.Fatalf("err = %v, want ErrPveTemplatePoolUnreadable", err)
			}
		})
	}
}

// TestPveGuestCloneMembersFromHook: in the TokenPermissions path the
// membership comes from TemplatePoolMembers; without it, or when it
// fails, a token with VM.Clone on a VM is refused (fail closed), and a
// VM outside the pool stays refused.
func TestPveGuestCloneMembersFromHook(t *testing.T) {
	rotate := func(e *imgEnv) error {
		_, err := e.admin.RotateToken(context.Background(), PveRotateToken{RemoteID: "lab-pve", Purpose: PvePurposeAction, Token: []byte(imgActionToken), By: "admin:uid1000"})
		return err
	}
	for name, tc := range map[string]struct {
		hook func(pool string) ([]uint32, error)
		want error
	}{
		"no hook":         {nil, ErrPveTemplatePoolUnreadable},
		"hook fails":      {func(string) ([]uint32, error) { return nil, ErrPveResponse }, ErrPveTemplatePoolUnreadable},
		"other members":   {func(string) ([]uint32, error) { return []uint32{9001}, nil }, ErrPveTokenRejected},
		"members of pool": {func(string) ([]uint32, error) { return []uint32{9000, 9001}, nil }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			e := newGuestEnv(t)
			if _, err := e.addWith(t, "", PveImagePrepareScope{}); err != nil {
				t.Fatal(err)
			}
			if _, err := setGuest(e, guestScope); err != nil {
				t.Fatal(err)
			}
			perms := guestEffectiveWithMembers()
			delete(perms, "/vms/9001")
			e.perms[imgActionToken] = perms
			var pools []string
			if tc.hook != nil {
				e.admin.TemplatePoolMembers = func(pool string) ([]uint32, error) {
					pools = append(pools, pool)
					return tc.hook(pool)
				}
			}
			err := rotate(e)
			if tc.want == nil && err != nil {
				t.Fatalf("err = %v, want accepted", err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if tc.hook != nil && (len(pools) != 1 || pools[0] != "nos-templates") {
				t.Fatalf("membership asked for %v, want [nos-templates]", pools)
			}
			rm, _, err := e.db.GetRemote("lab-pve")
			if err != nil {
				t.Fatal(err)
			}
			if (rm.Credentials.ActionRef != "") != (tc.want == nil) {
				t.Fatalf("action ref %q after %s", rm.Credentials.ActionRef, name)
			}
		})
	}
}

// TestPveGuestTokenWithdrawnText: the guest withdrawal names the guest
// scope, not the image preparation scope, and still matches
// ErrPveActionTokenWithdrawn.
func TestPveGuestTokenWithdrawnText(t *testing.T) {
	msg := ErrPveGuestTokenWithdrawn.Error()
	if strings.Contains(msg, "image preparation") || !strings.Contains(msg, "guest provisioning scope") {
		t.Fatalf("text %q", msg)
	}
	if !errors.Is(ErrPveGuestTokenWithdrawn, ErrPveActionTokenWithdrawn) || errors.Is(ErrPveActionTokenWithdrawn, ErrPveGuestTokenWithdrawn) {
		t.Fatal("ErrPveGuestTokenWithdrawn must match ErrPveActionTokenWithdrawn, not the reverse")
	}
}

// TestPveTemplatePoolUnreadableRPCError: an unreadable member list is
// FailedPrecondition with its own message, also when it wraps a token
// error of the read token's request.
func TestPveTemplatePoolUnreadableRPCError(t *testing.T) {
	for _, err := range []error{ErrPveTemplatePoolUnreadable, fmt.Errorf("%w: %w", ErrPveTemplatePoolUnreadable, ErrPveTokenInvalid)} {
		got := pveRPCError(err)
		if status.Code(got) != codes.FailedPrecondition || !strings.Contains(status.Convert(got).Message(), "template pool's members could not be read") {
			t.Fatalf("pveRPCError(%v) = %v", err, got)
		}
	}
}

// guestPoolBody is a realistic PVE answer of GET /pools/nos-templates:
// the template 9000 and a storage member.
const guestPoolBody = `{"data":{"comment":"templates","members":[` +
	`{"id":"qemu/9000","node":"pve1","type":"qemu","vmid":9000,"name":"debian-12-tpl","template":1,"status":"stopped"},` +
	`{"id":"storage/pve1/local","node":"pve1","type":"storage","storage":"local"}]}}`

// TestPveGuestCloneMembersFromPVE drives the default token check against
// the loopback PVE: a narrowing re-checks the action token whose VM.Clone
// PVE lists on the template /vms/9000. With the pool's member list
// readable by the read token the token is kept; without it, with a
// malformed list, or when 9000 is not a member, it is withdrawn.
func TestPveGuestCloneMembersFromPVE(t *testing.T) {
	perms := map[string]map[string]int{
		"/vms/100":                      {"VM.PowerMgmt": 1},
		"/pool/nos-templates":           {"VM.Clone": 1},
		"/vms/9000":                     {"VM.Clone": 1},
		"/vms/9100":                     {"VM.Allocate": 1, "VM.Config.Network": 1},
		"/storage/local-lvm":            {"Datastore.AllocateSpace": 1},
		"/sdn/zones/localnetwork/vmbr0": {"SDN.Use": 1},
	}
	for name, tc := range map[string]struct {
		body string // "" serves no member list (404)
		keep bool
	}{
		"member list with the template": {guestPoolBody, true},
		"no member list":                {"", false},
		"template not a member":         {`{"data":{"members":[{"id":"qemu/9001","type":"qemu","vmid":9001}]}}`, false},
		"guest member without vmid":     {`{"data":{"members":[{"id":"qemu/9000","type":"qemu"}]}}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newImgRPCEnv(t, perms)
			if tc.body != "" {
				// Default auth of the fake PVE: the read token only.
				e.pve.set("/api2/json/pools/nos-templates", tc.body)
			}
			if _, err := setGuestRPC(e, &pb.PVEGuestProvisionScope{TemplatePool: "nos-templates", MinVmid: 9100, MaxVmid: 9199,
				Storages: []string{"local-lvm"}, Bridges: []string{"vmbr0", "zone1/vnet1"}}); err != nil {
				t.Fatalf("enable: %v", err)
			}
			res, err := setGuestRPC(e, &pb.PVEGuestProvisionScope{TemplatePool: "nos-templates", MinVmid: 9100, MaxVmid: 9199,
				Storages: []string{"local-lvm"}, Bridges: []string{"vmbr0"}})
			if tc.keep {
				if err != nil || res.GetRemote().GetActionRef() == "" {
					t.Fatalf("narrow: %v %v, want token kept", res, err)
				}
			} else if status.Code(err) != codes.FailedPrecondition || !strings.Contains(status.Convert(err).Message(), "guest provisioning scope stored") {
				t.Fatalf("narrow: %v, want FailedPrecondition (withdrawn)", err)
			}
			rm := e.remote()
			if (rm.Credentials.ActionRef != "") != tc.keep || !rm.GuestProvision.Enabled() {
				t.Fatalf("after narrowing: creds %+v scope %+v", rm.Credentials, rm.GuestProvision)
			}
			e.noSecretInLogs(t)
		})
	}
}
