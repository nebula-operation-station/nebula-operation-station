// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/peercred"
	"github.com/nebula-operation-station/nebula-operation-station/internal/pvecontract"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
)

const rpcImgActionToken = "nosact@pve!act=act10n-secret-value"

// TestPveImagePrepareRPCAdminOnly: the scope is set only through admin
// methods (SetPVERemoteSite with image_prepare, AddPVERemote).
func TestPveImagePrepareRPCAdminOnly(t *testing.T) {
	policy := peercred.NewPolicy(map[uint32][]peercred.Role{
		10001: {peercred.RoleAdmin},
		10002: {peercred.RoleServer},
		10003: {peercred.RolePVECollector},
	}, MethodRoles())
	for _, method := range []string{pb.ExecutorService_SetPVERemoteSite_FullMethodName, pb.ExecutorService_AddPVERemote_FullMethodName} {
		if _, ok := policy.Allowed(10001, method); !ok {
			t.Fatalf("admin denied %s", method)
		}
		for _, uid := range []uint32{10002, 10003, 10004} {
			if _, ok := policy.Allowed(uid, method); ok {
				t.Fatalf("non-admin %d allowed %s", uid, method)
			}
		}
	}
}

// imgRPCEnv is a pveReadEnv whose standalone remote also has an action
// token, and whose fake PVE answers the profile requests of that token.
type imgRPCEnv struct {
	*pveReadEnv
}

func newImgRPCEnv(t *testing.T, actionPerms map[string]map[string]int) *imgRPCEnv {
	t.Helper()
	e := &imgRPCEnv{newPveReadEnv(t, pvecontract.KindStandalone)}
	ref := PveVaultID(pveReadRemote, PvePurposeAction)
	version, err := e.svc.vault.Put(ref, []byte(rpcImgActionToken), "test")
	if err != nil {
		t.Fatal(err)
	}
	rm := e.remote()
	creds := rm.Credentials
	creds.ActionRef, creds.ActionVersion = ref, version
	if _, err := e.db.SetRemoteCredentials(pveReadRemote, creds, "test"); err != nil {
		t.Fatal(err)
	}
	e.setActionPerms(t, actionPerms)
	future := e.clock.Now().Unix() + 365*24*3600
	users, err := json.Marshal(map[string]any{"data": []map[string]any{
		{"userid": "nosread@pve", "enable": 1, "expire": future, "tokens": []map[string]any{{"tokenid": "read", "privsep": 1, "expire": future}}},
		{"userid": "nosact@pve", "enable": 1, "expire": future, "tokens": []map[string]any{{"tokenid": "act", "privsep": 1, "expire": future}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	e.pve.set("/api2/json/version", `{"data":{"version":"8.2.4"}}`)
	e.pve.set("/api2/json/access/users", string(users))
	e.pve.mu.Lock()
	if e.pve.tokens == nil {
		e.pve.tokens = map[string]string{}
	}
	e.pve.tokens["/api2/json/version"] = "PVEAPIToken=" + rpcImgActionToken
	e.pve.tokens["/api2/json/access/permissions"] = "PVEAPIToken=" + rpcImgActionToken
	e.pve.mu.Unlock()
	return e
}

func (e *imgRPCEnv) setActionPerms(t *testing.T, perms map[string]map[string]int) {
	t.Helper()
	b, err := json.Marshal(map[string]any{"data": perms})
	if err != nil {
		t.Fatal(err)
	}
	e.pve.set("/api2/json/access/permissions", string(b))
}

func (e *imgRPCEnv) setScope(scope *pb.PVEImagePrepareScope) (*pb.SetPVERemoteSiteResponse, error) {
	return e.svc.SetPVERemoteSite(context.Background(), &pb.SetPVERemoteSiteRequest{RemoteId: pveReadRemote, ImagePrepare: scope})
}

func (e *imgRPCEnv) noSecretInLogs(t *testing.T) {
	t.Helper()
	changes, err := e.db.RemoteChanges(pveReadRemote)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range changes {
		if strings.Contains(c.Detail, "act10n-secret-value") || strings.Contains(c.Detail, "s3cr3t-token-value") {
			t.Fatalf("token value in the trail: %q", c.Detail)
		}
	}
}

// TestPveImagePrepareRPCEnableNarrowAndWithdraw drives the scope through
// the RPC against the loopback PVE: enabling needs no check, a narrowing
// re-checks the stored action token through the pinned trust and keeps a
// fitting token, and a narrowing the token no longer fits withdraws it.
func TestPveImagePrepareRPCEnableNarrowAndWithdraw(t *testing.T) {
	ext := map[string]map[string]int{
		"/vms/100":           {"VM.PowerMgmt": 1},
		"/storage/local-lvm": {"Datastore.AllocateSpace": 1, "Datastore.AllocateTemplate": 1},
		"/vms/9000":          {"VM.Allocate": 1, "VM.Config.Disk": 1},
	}
	e := newImgRPCEnv(t, ext)
	before := e.pve.requests.Load()

	res, err := e.setScope(&pb.PVEImagePrepareScope{Storages: []string{"local-lvm", "import1"}, MinVmid: 9000, MaxVmid: 9099})
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	got := res.GetRemote().GetImagePrepare()
	if strings.Join(got.GetStorages(), ",") != "import1,local-lvm" || got.GetMinVmid() != 9000 || got.GetMaxVmid() != 9099 {
		t.Fatalf("response scope = %v", got)
	}
	if e.pve.requests.Load() != before {
		t.Fatal("enabling contacted PVE")
	}

	// Narrowed, the token still fits: re-checked and kept.
	res, err = e.setScope(&pb.PVEImagePrepareScope{Storages: []string{"local-lvm"}, MinVmid: 9000, MaxVmid: 9000})
	if err != nil {
		t.Fatalf("narrow (fits): %v", err)
	}
	if e.pve.requests.Load() == before {
		t.Fatal("narrowing did not re-check the action token")
	}
	if res.GetRemote().GetActionRef() == "" {
		t.Fatal("fitting action token withdrawn")
	}

	// Off: the token's extension privileges no longer fit.
	_, err = e.setScope(&pb.PVEImagePrepareScope{})
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(status.Convert(err).Message(), "withdrawn") {
		t.Fatalf("disable: %v, want FailedPrecondition (withdrawn)", err)
	}
	rm := e.remote()
	if rm.ImagePrepare.Enabled() || rm.Credentials.ActionRef != "" || rm.Credentials.ReadRef == "" {
		t.Fatalf("after disable: scope %+v creds %+v", rm.ImagePrepare, rm.Credentials)
	}
	if _, err := e.svc.vault.Open(PveVaultID(pveReadRemote, PvePurposeAction)); !errors.Is(err, vault.ErrNotFound) {
		t.Fatalf("action secret still in the vault: %v", err)
	}
	if rm.State != executordb.StateActive {
		t.Fatalf("remote state %s, want active", rm.State)
	}
	list, err := e.svc.ListPVEAdminRemotes(context.Background(), &pb.ListPVEAdminRemotesRequest{})
	if err != nil || len(list.GetRemotes()) != 1 || list.GetRemotes()[0].GetImagePrepare() != nil {
		t.Fatalf("list after disable: %v %v", list, err)
	}
	e.noSecretInLogs(t)
}

// TestPveImagePrepareRPCRejectsInvalidScope: malformed scopes are
// InvalidArgument with their own message and change nothing; VMIDs above
// the 32-bit range are refused at the RPC.
func TestPveImagePrepareRPCRejectsInvalidScope(t *testing.T) {
	e := newImgRPCEnv(t, map[string]map[string]int{"/vms/100": {"VM.PowerMgmt": 1}})
	many := pveTestStorageIDs(maxPveImageScopeStorages + 1)
	for name, scope := range map[string]*pb.PVEImagePrepareScope{
		"vmid above 32 bit": {Storages: []string{"local-lvm"}, MinVmid: 9000, MaxVmid: 1 << 32},
		"inverted range":    {Storages: []string{"local-lvm"}, MinVmid: 9100, MaxVmid: 9000},
		"no vm scope":       {Storages: []string{"local-lvm"}},
		"empty pool only":   {Pool: "nos-templates"},
		"too many storages": {Storages: many, Pool: "p"},
		"unknown id form":   {Storages: []string{"../etc"}, Pool: "p"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := e.setScope(scope)
			if status.Code(err) != codes.InvalidArgument || !strings.Contains(status.Convert(err).Message(), "invalid image preparation scope") {
				t.Fatalf("err = %v, want InvalidArgument (invalid image preparation scope)", err)
			}
		})
	}
	if _, err := e.svc.SetPVERemoteSite(context.Background(), &pb.SetPVERemoteSiteRequest{RemoteId: pveReadRemote, Site: "onsite",
		ImagePrepare: &pb.PVEImagePrepareScope{Storages: []string{"local-lvm"}, Pool: "p"}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("site and scope together: %v", err)
	}
	if _, err := e.svc.SetPVERemoteSite(context.Background(), &pb.SetPVERemoteSiteRequest{RemoteId: "nope",
		ImagePrepare: &pb.PVEImagePrepareScope{}}); status.Code(err) != codes.NotFound {
		t.Fatalf("unknown remote: %v", err)
	}
	rm := e.remote()
	if rm.ImagePrepare.Enabled() || rm.Credentials.ActionRef == "" || rm.Site != executordb.SiteUnset {
		t.Fatalf("refused requests changed the remote: %+v", rm)
	}
	// The site path still works.
	if _, err := e.svc.SetPVERemoteSite(context.Background(), &pb.SetPVERemoteSiteRequest{RemoteId: pveReadRemote, Site: "onsite"}); err != nil {
		t.Fatalf("site: %v", err)
	}
}

// TestPveImagePrepareRPCAddRefusesInvalidScopeBeforeNetwork: an invalid
// scope on AddPVERemote is refused before the endpoints are probed.
func TestPveImagePrepareRPCAddRefusesInvalidScopeBeforeNetwork(t *testing.T) {
	e := newPveReadEnv(t, pvecontract.KindStandalone)
	conns := e.pve.conns.Load()
	_, err := e.svc.AddPVERemote(context.Background(), &pb.AddPVERemoteRequest{RemoteId: "lab2", Kind: "standalone",
		Endpoints: []*pb.PVEEndpoint{{Host: e.pve.host, Port: uint32(e.pve.port)}}, ConfirmedPin: fpHex(e.chain.leaf),
		ReadToken: []byte(pveReadToken), ActionToken: []byte(rpcImgActionToken),
		ImagePrepare: &pb.PVEImagePrepareScope{Storages: []string{"local-lvm"}, MinVmid: 100, MaxVmid: 1 << 33}})
	if status.Code(err) != codes.InvalidArgument || !strings.Contains(status.Convert(err).Message(), "invalid image preparation scope") {
		t.Fatalf("err = %v", err)
	}
	if e.pve.conns.Load() != conns {
		t.Fatal("endpoint probed for an invalid scope")
	}
	if _, ok, _ := e.db.GetRemote("lab2"); ok {
		t.Fatal("remote stored")
	}
}
