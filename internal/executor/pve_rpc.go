// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/canonical"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/keyring"
	"github.com/nebula-operation-station/nebula-operation-station/internal/peercred"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/pveapi"
	"github.com/nebula-operation-station/nebula-operation-station/internal/pvecontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/release"
	"github.com/nebula-operation-station/nebula-operation-station/internal/riskpolicy"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
)

const pveRepinAction = "nebula.pve.repin"

var pveRepinArtifact = []byte("nebula.pve.repin 1.0.0\nReplace the approved remote trust fingerprint and invalidate dependent authority.\n")

// pveMutations returns the executor's single PVE mutation engine. Every
// mutation run and every PveAdmin must use this instance: its in-flight
// set is what keeps Reconcile and PveAdmin.CloseOpenJobs off the steps of
// a running execution. It is built on first use, from the service state at
// that time. Its Client is the production pveMutationClient over the
// remote's pinned trust (pveReadTrust) and approved endpoints: writes
// carry only the action token, reads only the read token, and a write is
// never failed over or resent once it may have reached an endpoint. The
// client dispatches the guest power, provisioning and image steps
// (DispatchGuestPowerStep, DispatchProvisionStep, DispatchImageStep) and
// names their task types and IDs. A pin or trust failure seen by any of
// its calls blocks the remote persistently (newPveMutationClient), so
// further mutations are refused. When the executor has a state directory
// (SetBackupDirs, called before serving), TaskIDs is the executor's one
// PveProvisioner (pveProvisioner), so provisioning steps are identified
// and reconciled also after a restart; without one, provisioning is
// unavailable and its steps are never identified.
func (s *Service) pveMutations() *PveMutations {
	s.pveMutOnce.Do(func() {
		m := &PveMutations{DB: s.db, Auth: s.auth, Vault: s.vault, Client: s.newPveMutationClient(), Now: s.clock, Log: s.log}
		if p := s.newPveProvisioner(m); p != nil {
			m.TaskIDs = p
		}
		s.pveMut = m
	})
	return s.pveMut
}

var (
	// errPveTrustBlockNotRecorded is wrapped when a trust failure seen on
	// any connection to a remote could not be persisted as a block of the
	// remote. The failed trust stays fenced (pveTrustFence): every further
	// connection to it (pveReadTrust) and every proposal against it
	// (checkPveTrustFence) is refused.
	errPveTrustBlockNotRecorded = errors.New("executor: pve trust failure not recorded; the remote stays refused")
	// errPveTrustAuthorityNotRevoked is wrapped when the remote is blocked
	// in the registry (by this call or before it) but revoking its provider
	// grants failed. The block itself is recorded.
	errPveTrustAuthorityNotRevoked = errors.New("executor: pve remote blocked; revoking its authority failed")
	// errPveTrustFenced is wrapped when a connection to a fenced trust is
	// refused (pveTrustFenceGate), whether or not its block is recorded
	// by now.
	errPveTrustFenced = errors.New("executor: pve remote failed trust verification")
)

// newPveMutationClient returns the production mutation client of the
// executor. A trust failure seen by any of its calls blocks the remote
// persistently and revokes its provider grants and mutation permits
// (pveTrustFailed). A block that cannot be persisted is logged, the
// remote's mutation permits and provider grants are revoked as far as the
// authority allows, and the failed trust (pin and trust generation) is
// fenced (pveTrustFence): while the fence holds, every connection to that
// trust, of this client and of every reader, first retries the block and
// is refused (with errPveTrustBlockNotRecorded while the block still
// fails), and proposals against it are refused (checkPveTrustFence). A
// re-pin (a newer trust generation) is not fenced by the old failure.
func (s *Service) newPveMutationClient() *pveMutationClient {
	c := &pveMutationClient{secrets: s.vault, now: s.clock, trust: s.pveReadTrust}
	c.block = func(rm executordb.PveRemote) { _ = s.pveTrustFailed(rm) }
	return c
}

// pveTrustFailed blocks rm after its trust (pin and trust generation)
// failed verification on any connection to it (blockPveMutation), fences
// that trust when the block cannot be recorded, and logs a failing step.
// It returns the error of blockPveMutation (nil when the block is
// recorded and the authority revoked, or the failure was superseded).
// The block (and the fence entry) is recorded as by the executor
// (pveExecutorActor).
func (s *Service) pveTrustFailed(rm executordb.PveRemote) error {
	return s.pveTrustFailedWith(rm, pveExecutorActor, s.blockPveMutation)
}

// pveTrustFailedLocked is pveTrustFailed for a caller that holds s.pveMu
// (the PVE admin RPCs). by is the admin whose request detected the
// failure; the block is recorded in their name, and so is the fence
// entry, so a later fence retry records it in their name too.
func (s *Service) pveTrustFailedLocked(rm executordb.PveRemote, by string) error {
	return s.pveTrustFailedWith(rm, by, s.blockPveMutationLocked)
}

func (s *Service) pveTrustFailedWith(rm executordb.PveRemote, by string, block func(string, pveTrustKey, string) error) error {
	err := block(rm.RemoteID, pveTrustKeyOf(rm), by)
	if errors.Is(err, errPveTrustBlockNotRecorded) {
		s.pveTrustFence().add(rm, by)
	}
	s.logPveMutationBlock(rm.RemoteID, err)
	return err
}

// pveTrustFenceGate refuses a connection to rm while its trust is fenced
// (pveTrustFence). It first retries the block of the fenced trust, in the
// name of who detected the failure (kept with the fence entry), not of
// the connection that retries it: while that still fails, the error
// wraps errPveTrustBlockNotRecorded; once it is recorded (or superseded
// by a re-pin), the entry is dropped and this call is still refused,
// since rm predates the block or the re-pin. Every refusal wraps
// errPveTrustFenced.
func (s *Service) pveTrustFenceGate(rm executordb.PveRemote) error {
	return s.pveTrustFenceGateWith(rm, s.blockPveMutation)
}

// pveTrustFenceGateLocked is pveTrustFenceGate for a caller that holds
// s.pveMu (the PVE admin RPCs). A block it records retries an earlier
// failure, so, like pveTrustFenceGate, it is recorded in the name of who
// detected that failure, not of the admin whose request retries it.
func (s *Service) pveTrustFenceGateLocked(rm executordb.PveRemote) error {
	return s.pveTrustFenceGateWith(rm, s.blockPveMutationLocked)
}

func (s *Service) pveTrustFenceGateWith(rm executordb.PveRemote, block func(string, pveTrustKey, string) error) error {
	f := s.pveTrustFence()
	k, by, ok := f.lookup(rm)
	if !ok {
		return nil
	}
	err := block(rm.RemoteID, k, by)
	s.logPveMutationBlock(rm.RemoteID, err)
	if errors.Is(err, errPveTrustBlockNotRecorded) {
		return fmt.Errorf("pve remote %s: %w: %w", rm.RemoteID, errPveTrustFenced, errPveTrustBlockNotRecorded)
	}
	f.remove(rm.RemoteID, k)
	return fmt.Errorf("pve remote %s is blocked after a trust failure: %w", rm.RemoteID, errPveTrustFenced)
}

// logPveMutationBlock logs the failing step of a trust block
// (blockPveMutation); a successful block logs nothing here.
func (s *Service) logPveMutationBlock(remoteID string, err error) {
	if err == nil {
		return
	}
	msg := "pve mutation trust block recorded; authority revocation failed"
	if errors.Is(err, errPveTrustBlockNotRecorded) {
		msg = "pve mutation trust block not recorded"
	}
	s.log.Error(msg, "remote", remoteID, "err", err)
}

// pveTrustFence returns the trust fence of the executor: the failed
// trusts whose block could not be recorded.
func (s *Service) pveTrustFence() *pveTrustFence {
	return &s.pveFence
}

// checkPveTrustFence refuses a proposal or commit (op names it) against a
// remote whose current trust failed verification without a recorded
// block, and records the refusal as an audit event. A remote that is not
// fenced, or not found (the proposal reports that itself), passes.
func (s *Service) checkPveTrustFence(op, remoteID string) error {
	f := s.pveTrustFence()
	rm, ok, err := s.db.GetRemote(remoteID)
	if err != nil {
		return status.Error(codes.Internal, op+": registry unavailable")
	}
	if !ok {
		return nil
	}
	if _, fenced := f.covers(rm); !fenced {
		return nil
	}
	s.log.Warn("audit", "kind", "pve_proposal_refused_trust_fenced", "remote", remoteID, "action", op,
		"trust_generation", rm.TrustGeneration)
	return status.Error(codes.FailedPrecondition, op+": the remote failed trust verification and stays refused until its block is recorded or an admin re-pins it")
}

// blockPveMutation blocks a remote whose trust (failed: pin and trust
// generation) failed verification on any connection to it (mutation
// client, ReadPVE, provisioning and guest join reads; see pveTrustFailed),
// and revokes its provider grants and mutation permits. Under the PVE
// admin lock, which re-pins also hold, it first reads the remote: if an
// admin re-pinned it since (a newer trust generation), the failure is
// superseded and nothing is blocked or revoked. A remote that is no longer
// active (blocked by a concurrent trust failure, removed, or no longer in
// the registry) only has its authority revoked again.
//
// The error names the failing step. If the block is not recorded (registry
// read or write failed), the remote's mutation permits and provider grants
// are still revoked as far as the authority allows, and the error wraps
// errPveTrustBlockNotRecorded and the causes. If the block is recorded but
// revoking the authority failed, it wraps errPveTrustAuthorityNotRevoked
// (mutation permits are revoked in memory either way).
//
// by names who detected the failure (an admin, or pveExecutorActor) and
// is recorded as the block's blocked_by.
func (s *Service) blockPveMutation(remoteID string, failed pveTrustKey, by string) error {
	s.pveMu.Lock()
	defer s.pveMu.Unlock()
	return s.blockPveMutationLocked(remoteID, failed, by)
}

// pveExecutorActor is the blocked_by of a trust block that the executor's
// own connections (reads, mutations) detect, also when a fence retry on
// any connection records it later.
const pveExecutorActor = "executor"

// blockPveMutationLocked is blockPveMutation for a caller that holds
// s.pveMu; by names who triggered the block (an admin, or
// pveExecutorActor) and is recorded as its blocked_by.
func (s *Service) blockPveMutationLocked(remoteID string, failed pveTrustKey, by string) error {
	const reason = "pve trust verification failed"
	a := s.pveAdmin()
	notRecorded := func(err error) error {
		if rerr := a.revoke(remoteID, reason); rerr != nil {
			err = errors.Join(err, fmt.Errorf("revoke authority: %w", rerr))
		}
		return fmt.Errorf("block pve remote %s: %w: %w", remoteID, errPveTrustBlockNotRecorded, err)
	}
	cur, ok, err := s.db.GetRemote(remoteID)
	if err != nil {
		return notRecorded(fmt.Errorf("read remote: %w", err))
	}
	if !ok {
		// Removed from the registry: nothing is left to block, and no
		// connection reaches it any more. Its authority is revoked again.
		if rerr := a.revoke(remoteID, reason); rerr != nil {
			return fmt.Errorf("block pve remote %s: %w: %w", remoteID, errPveTrustAuthorityNotRevoked, rerr)
		}
		return nil
	}
	if cur.TrustGeneration > failed.generation {
		s.log.Info("pve trust failure superseded by a re-pin", "remote", remoteID,
			"failed_generation", failed.generation, "trust_generation", cur.TrustGeneration)
		return nil
	}
	_, err = s.db.BlockRemote(remoteID, reason, by)
	if err != nil && !errors.Is(err, executordb.ErrRemoteState) {
		return notRecorded(fmt.Errorf("persist block: %w", err))
	}
	if rerr := a.revoke(remoteID, reason); rerr != nil {
		return fmt.Errorf("block pve remote %s: %w: %w", remoteID, errPveTrustAuthorityNotRevoked, rerr)
	}
	if err == nil {
		s.log.Warn("pve remote blocked", "remote", remoteID, "reason", "trust verification failed")
	}
	return nil
}

// Fixed identity of the provisioning and template actions the executor
// proposes itself.
const (
	pveGuestProvisionVersion = "1.0.0"
	pveImagePrepareVersion   = "1.0.0"
	// pveGuestProvisionLifetime is how long a proposed provisioning permit
	// (and its VMID reservation) can be approved and run.
	pveGuestProvisionLifetime = 30 * time.Minute
	// pveGuestProvisionMaxSteps is the most steps one provisioning runs:
	// clone, config, resize and start.
	pveGuestProvisionMaxSteps = 4
	// pveGuestProvisionReadSlack covers the reads and dispatches around the
	// task waits of one provisioning (template, guest list, storage, the
	// final guest read).
	pveGuestProvisionReadSlack = 10 * time.Minute
	// pveProvisionReplyMargin is how long before the caller's deadline a
	// commit stops waiting for tasks, so the response with the execution
	// and the step states still reaches the caller; an open step is
	// reconciled, never resent.
	pveProvisionReplyMargin = 30 * time.Second
	// State files of provisioning in the executor's data directory.
	pveTemplatesFile    = "pve-templates.json"
	pveVMIDsFile        = "pve-vmids.json"
	pveCatalogStateFile = "pve-catalog.json"
	// pveCatalogLocalFile holds the local image entries (D3 (a)); only
	// AddPVELocalImage and RemovePVELocalImage write it.
	pveCatalogLocalFile = "pve-catalog-local.json"
)

// PveGuestProvisionRunBound bounds one CommitPVEGuestProvision: every step
// may wait up to the task wait bound (pveTaskMaxWait) for its PVE task,
// plus the reads around them. A caller deadline at least this long sees
// the end of the run; a shorter one gets the step states of the run so
// far shortly before it passes (pveProvisionRunContext).
const PveGuestProvisionRunBound = pveGuestProvisionMaxSteps*pveTaskMaxWait + pveGuestProvisionReadSlack

// pveProvisionRunContext derives the context a commit runs under: it ends
// pveProvisionReplyMargin (at most half the remaining time) before ctx's
// deadline, so the run stops waiting and the response with the step
// states is sent while the caller still listens. Without a deadline it
// is ctx.
func pveProvisionRunContext(ctx context.Context, now time.Time) (context.Context, context.CancelFunc) {
	dl, ok := ctx.Deadline()
	if !ok {
		return context.WithCancel(ctx)
	}
	margin := pveProvisionReplyMargin
	if rem := dl.Sub(now); rem < 2*margin {
		margin = rem / 2
	}
	return context.WithDeadline(ctx, dl.Add(-margin))
}

var (
	pveGuestProvisionArtifact = []byte(PveGuestProvisionAction + " " + pveGuestProvisionVersion + "\nProvision one guest from a prepared template.\n")
	pveImagePrepareArtifact   = []byte(PveImagePrepareAction + " " + pveImagePrepareVersion + "\nPrepare a PVE template from a catalog image.\n")
	// pveGuestProvisionStagePlan is the stage plan hash of a provisioning
	// (one node, the fixed step plan in the parameters).
	pveGuestProvisionStagePlan = func() string {
		s, _ := canonical.HashParameters([]byte(`{"plan":"pve-guest-provision-v1"}`))
		return s
	}()
)

// newPveProvisioner builds the executor's one provisioner on m, with its
// state in the data directory: template records, VMID reservations and the
// image catalog rollback state and local entries. The local entries are
// loaded here; if they cannot be read, the failure is logged, no local
// entry is served and the catalog tries again on its next use. The NOS
// automation key is the public key of the keyring credential a request
// names; the reader uses the read token over the remote's pinned transport
// (pveProvisionReaderAPI). It returns nil when the executor has no data
// directory.
func (s *Service) newPveProvisioner(m *PveMutations) *PveProvisioner {
	if s.dataDir == "" {
		return nil
	}
	cat := &PveImageCatalog{State: &FilePveCatalogState{Path: filepath.Join(s.dataDir, pveCatalogStateFile)},
		Local: &FilePveLocalImages{Path: filepath.Join(s.dataDir, pveCatalogLocalFile)}}
	if err := cat.LoadLocal(); err != nil {
		s.log.Error("pve local image entries unavailable; no local entry is served", "err", err)
	}
	imgs := &PveImages{Mutations: m,
		Catalog:   cat,
		Templates: &FilePveTemplateStore{Path: filepath.Join(s.dataDir, pveTemplatesFile)},
		Artifact:  pveImagePrepareArtifact, ModuleVersion: pveImagePrepareVersion}
	return &PveProvisioner{Mutations: m, Images: imgs, Reader: pveProvisionReaderAPI{agent: pveGuestAgentAPI{s: s}},
		VMIDs: &FilePveVMIDStore{Path: filepath.Join(s.dataDir, pveVMIDsFile)}, Passwords: s.vault,
		AutomationKeys: s.automationKey, Artifact: pveGuestProvisionArtifact, ModuleVersion: pveGuestProvisionVersion}
}

// PveAutomationCredentialRef is the keyring credential reference designated
// as the NOS automation key. ADR 0008 section 3 ("Access and password")
// requires one NOS automation public key but does not name it; this
// implementation fixes the ref "nos-automation", so the keyring must hold
// the key as nos-automation.key (docs/operator/proxmox.md tells
// operators). Provisioning installs only this credential's public key; a
// request naming any other keyring credential is refused, so the key of an
// unrelated host credential never reaches a new guest.
const PveAutomationCredentialRef = "nos-automation"

var (
	// ErrPveAutomationCredential is returned for an AutomationCredentialRef
	// that does not name the designated NOS automation credential
	// (PveAutomationCredentialRef). Nothing is read from the keyring.
	ErrPveAutomationCredential = errors.New("executor: credential is not the designated nos automation key")
	// errNoKeyring is returned when the executor has no keyring; it counts
	// as a locked keyring.
	errNoKeyring = fmt.Errorf("executor: no keyring: %w", keyring.ErrLocked)
)

// automationKey returns the authorized_keys form of the public key of the
// keyring credential ref, which must be the designated NOS automation
// credential (ErrPveAutomationCredential). It fails with keyring.ErrLocked
// while the keyring is locked and keyring.ErrUnknownRef when the keyring
// does not hold the credential.
func (s *Service) automationKey(ref string) (string, error) {
	if ref != PveAutomationCredentialRef {
		return "", ErrPveAutomationCredential
	}
	if s.keys == nil {
		return "", errNoKeyring
	}
	signer, err := s.keys.Signer(ref)
	if err != nil {
		return "", fmt.Errorf("automation credential: %w", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
}

// pveProvisioner returns the executor's one provisioner (the TaskIDs of
// its one mutation engine), or nil when provisioning is unavailable.
func (s *Service) pveProvisioner() *PveProvisioner {
	p, _ := s.pveMutations().TaskIDs.(*PveProvisioner)
	return p
}

// pveProvisionReaderAPI is the production PveProvisionReader: typed pveapi
// reads with the read token over the remote's pinned TLS channel (the
// trust and transport of ReadPVE), with the read slots and trust blocking
// of every provider read.
type pveProvisionReaderAPI struct {
	agent pveGuestAgentAPI
}

// conn builds the pinned HTTP client of rm (pveReaderConn) and returns it
// with its trust watch, base URL and the release of the remote's request
// slot.
func (r pveProvisionReaderAPI) conn(ctx context.Context, rm executordb.PveRemote, read pveapi.TokenSupplier) (*http.Client, *pveTrustWatch, string, func(), error) {
	if read == nil {
		return nil, nil, "", nil, errors.New("executor: provisioning read: no read token")
	}
	return r.agent.s.pveReaderConn(ctx, rm)
}

// ClusterInventory implements PveProvisionReader.
func (r pveProvisionReaderAPI) ClusterInventory(ctx context.Context, rm executordb.PveRemote, read pveapi.TokenSupplier) (pveapi.ClusterInventory, error) {
	hc, watch, base, release, err := r.conn(ctx, rm, read)
	if err != nil {
		return pveapi.ClusterInventory{}, err
	}
	defer release()
	c, err := pveapi.New(base, hc, read, pveapi.WithTimeout(pveReadRequestTimeout))
	if err != nil {
		return pveapi.ClusterInventory{}, err
	}
	inv, err := c.EnumerateCluster(ctx)
	if terr := r.agent.checkTrust(rm, watch); terr != nil {
		return pveapi.ClusterInventory{}, terr
	}
	return inv, err
}

// NodeStorage implements PveProvisionReader.
func (r pveProvisionReaderAPI) NodeStorage(ctx context.Context, rm executordb.PveRemote, node, storage string, read pveapi.TokenSupplier) (pveapi.Storage, error) {
	hc, watch, base, release, err := r.conn(ctx, rm, read)
	if err != nil {
		return pveapi.Storage{}, err
	}
	defer release()
	c, err := pveapi.NewClient(hc, base+"/api2/json", read)
	if err != nil {
		return pveapi.Storage{}, err
	}
	c.Timeout = pveReadRequestTimeout
	st, err := c.GetStorage(ctx, node, storage)
	if terr := r.agent.checkTrust(rm, watch); terr != nil {
		return pveapi.Storage{}, terr
	}
	return st, err
}

// ReconcilePVEMutations observes open PVE mutation steps until ctx ends:
// once per interval while the vault is unlocked, also those left open by
// an earlier process. It only reads (task status and task list with the
// read token); nothing is ever dispatched.
func (s *Service) ReconcilePVEMutations(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := s.pveMutations().Reconcile(ctx); err != nil && !errors.Is(err, vault.ErrLocked) && ctx.Err() == nil {
			s.log.Error("audit", "kind", "pve_reconcile_failed")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Service) pveAdmin() *PveAdmin {
	return &PveAdmin{DB: s.db, Vault: s.vault, Now: s.clock, Log: s.log, AuthorizeRepin: s.authorizePVERepin,
		Mutations: s.pveMutations(),
		RevokeGrants: func(remoteID, reason string) error {
			// Trust, credential and state changes also void every mutation
			// permit of the remote, including one whose job is in flight.
			s.auth.RevokeProviderMutations(remoteID, reason)
			_, err := s.auth.RevokeProviderGrants(remoteID, reason)
			return err
		}}
}

func pveAdminProto(r executordb.PveRemote) *pb.PVEAdminRemote {
	out := &pb.PVEAdminRemote{RemoteId: r.RemoteID, Name: r.Name, Kind: string(r.Kind), TrustPin: r.TrustPin, TrustGeneration: r.TrustGeneration, State: string(r.State), ReadRef: r.Credentials.ReadRef, ReadVersion: r.Credentials.ReadVersion, ActionRef: r.Credentials.ActionRef, ActionVersion: r.Credentials.ActionVersion, UpdatedAtUnix: r.UpdatedAt.Unix(), Site: r.Site}
	if s := r.ImagePrepare; s.Enabled() {
		out.ImagePrepare = &pb.PVEImagePrepareScope{Storages: slices.Clone(s.Storages), Pool: s.Pool, MinVmid: uint64(s.MinVMID), MaxVmid: uint64(s.MaxVMID)}
	}
	if s := r.GuestProvision; s.Enabled() {
		out.GuestProvision = &pb.PVEGuestProvisionScope{TemplatePool: s.TemplatePool, MinVmid: uint64(s.MinVMID), MaxVmid: uint64(s.MaxVMID), Storages: slices.Clone(s.Storages), Bridges: slices.Clone(s.Bridges)}
	}
	for _, ep := range r.Endpoints {
		out.Endpoints = append(out.Endpoints, &pb.PVEEndpoint{Host: ep.Host, Port: uint32(ep.Port)})
	}
	return out
}

func pveEndpointsFromProto(in []*pb.PVEEndpoint) ([]pvecontract.Endpoint, error) {
	if len(in) == 0 || len(in) > pvecontract.MaxEndpointsPerRemote {
		return nil, status.Error(codes.InvalidArgument, "invalid pve endpoint count")
	}
	out := make([]pvecontract.Endpoint, 0, len(in))
	for _, ep := range in {
		if ep.GetPort() == 0 || ep.GetPort() > 65535 {
			return nil, status.Error(codes.InvalidArgument, "invalid pve endpoint port")
		}
		out = append(out, pvecontract.Endpoint{Host: ep.GetHost(), Port: uint16(ep.GetPort())})
	}
	return out, nil
}

// pveImageScopeFromProto checks an admin-supplied image preparation scope
// (nil or empty: off). The count is checked before anything is copied;
// NewPveImagePrepareScope refuses VMIDs above the 32-bit range and every
// malformed shape with ErrPveImageScopeInvalid.
func pveImageScopeFromProto(in *pb.PVEImagePrepareScope) (PveImagePrepareScope, error) {
	if in == nil {
		return PveImagePrepareScope{}, nil
	}
	if len(in.GetStorages()) > maxPveImageScopeStorages {
		return PveImagePrepareScope{}, fmt.Errorf("%w: more than %d storage IDs", ErrPveImageScopeInvalid, maxPveImageScopeStorages)
	}
	return NewPveImagePrepareScope(in.GetStorages(), in.GetPool(), in.GetMinVmid(), in.GetMaxVmid())
}

// pveGuestScopeFromProto checks an admin-supplied guest provisioning
// scope (nil or empty: off). The counts are checked before anything is
// copied; NewPveGuestProvisionScope refuses VMIDs above the 32-bit range
// and every malformed shape with ErrPveGuestScopeInvalid.
func pveGuestScopeFromProto(in *pb.PVEGuestProvisionScope) (PveGuestProvisionScope, error) {
	if in == nil {
		return PveGuestProvisionScope{}, nil
	}
	if len(in.GetStorages()) > MaxPveGuestScopeStorages || len(in.GetBridges()) > MaxPveGuestScopeBridges {
		return PveGuestProvisionScope{}, fmt.Errorf("%w: more than %d storage IDs or %d bridges", ErrPveGuestScopeInvalid, MaxPveGuestScopeStorages, MaxPveGuestScopeBridges)
	}
	return NewPveGuestProvisionScope(in.GetTemplatePool(), in.GetMinVmid(), in.GetMaxVmid(), in.GetStorages(), in.GetBridges())
}

func pveRPCError(err error) error {
	switch {
	case errors.Is(err, ErrPveGuestTokenWithdrawn):
		// Before ErrPveActionTokenWithdrawn, which it wraps.
		return status.Error(codes.FailedPrecondition, "guest provisioning scope stored; the existing action token has privileges outside the new scope or could not be checked again, and was withdrawn; rotate in an action token that fits (nebula pve remote rotate-token --purpose action)")
	case errors.Is(err, ErrPveGuestScopeInvalid):
		return status.Error(codes.InvalidArgument, "invalid guest provisioning scope: give a template pool, a VMID range min-max with 100 <= min <= max <= 4294967295, 1 to 16 distinct storage IDs and 1 to 16 distinct bridges (BRIDGE or ZONE/VNET); nothing changed")
	case errors.Is(err, ErrPveActionTokenWithdrawn):
		// Before the token and state cases: the cause it wraps is one of
		// them, but the scope change itself was stored.
		return status.Error(codes.FailedPrecondition, "image preparation scope stored; the existing action token has privileges outside the new scope or could not be checked again, and was withdrawn; rotate in an action token that fits (nebula pve remote rotate-token --purpose action)")
	case errors.Is(err, ErrPveImageScopeInvalid):
		return status.Error(codes.InvalidArgument, "invalid image preparation scope: give 1 to 16 distinct storage IDs and a template pool and/or a VMID range min-max with 100 <= min <= max <= 4294967295; nothing changed")
	case errors.Is(err, ErrPveTemplatePoolUnreadable):
		// Before the token cases: a failed membership read may wrap one.
		return status.Error(codes.FailedPrecondition, "the action token holds VM.Clone on a VM, but the template pool's members could not be read with the remote's read token (needs Pool.Audit on the pool); VM.Clone on a VM is only admitted for members of the template pool")
	case errors.Is(err, errPveTrustFenced):
		return status.Error(codes.FailedPrecondition, "pve remote failed trust verification and stays refused until its block is recorded or an admin re-pins it")
	case errors.Is(err, errPveTrustBlockNotRecorded):
		return status.Error(codes.Internal, "pve trust verification failed; the failure could not be recorded and the remote stays refused")
	case errors.Is(err, errPveTrustAuthorityNotRevoked):
		return status.Error(codes.Internal, "pve trust verification failed; the remote is blocked but revoking its authority failed")
	case errors.Is(err, ErrPveCARestoreRefused):
		return status.Error(codes.FailedPrecondition, "the new fingerprint equals the current pin: that is only accepted with --ca-file to restore a missing or unusable stored cluster CA of an active cluster; otherwise confirm the new trust identity the endpoints present")
	case errors.Is(err, vault.ErrLocked), errors.Is(err, ErrPveApprovalRequired), errors.Is(err, executordb.ErrRemoteState):
		return status.Error(codes.FailedPrecondition, "pve operation requires an unlocked vault and valid remote state or approval")
	case errors.Is(err, executordb.ErrRemoteNotFound):
		return status.Error(codes.NotFound, "pve remote not found")
	case errors.Is(err, executordb.ErrSecretVersion), errors.Is(err, vault.ErrConcurrentChange):
		return status.Error(codes.Aborted, "pve remote changed; retry")
	case errors.Is(err, ErrPveClusterNoCA):
		return status.Error(codes.InvalidArgument, "cluster endpoint presents no CA; pass --ca-file with /etc/pve/pve-root-ca.pem (copied from a node out of band)")
	case errors.Is(err, ErrPveCAFileMismatch):
		return status.Error(codes.InvalidArgument, "a cluster endpoint presents a CA that differs from the --ca-file; nothing stored")
	case errors.Is(err, ErrPveLeafNotChained):
		return status.Error(codes.InvalidArgument, "a cluster endpoint's certificate does not chain to the --ca-file (is it /etc/pve/pve-root-ca.pem of this cluster?); nothing stored")
	case errors.Is(err, ErrPveSuppliedCA):
		return status.Error(codes.InvalidArgument, "--ca-file must be exactly one currently valid, self-signed CA certificate in PEM (at most 64 KiB), and only for a cluster")
	case errors.Is(err, ErrPveTokenFormat), errors.Is(err, ErrPveTokenRejected), errors.Is(err, ErrPveTokenInvalid), errors.Is(err, ErrPvePurpose), errors.Is(err, ErrPvePinMismatch), errors.Is(err, pvecontract.ErrInvalid), errors.Is(err, executordb.ErrInvalid):
		return status.Error(codes.InvalidArgument, "pve token, profile, trust confirmation or remote is invalid")
	default:
		return status.Error(codes.Internal, "pve operation failed")
	}
}

// ProbePVERemote probes validated endpoints inside the unlocked executor.
func (s *Service) ProbePVERemote(ctx context.Context, in *pb.ProbePVERemoteRequest) (*pb.ProbePVERemoteResponse, error) {
	s.pveMu.Lock()
	defer s.pveMu.Unlock()
	a := s.pveAdmin()
	if err := a.checkDeps(); err != nil {
		return nil, pveRPCError(err)
	}
	eps, err := pveEndpointsFromProto(in.GetEndpoints())
	if err != nil {
		return nil, err
	}
	// Apply the same kind, host, duplicate and endpoint limits as AddRemote.
	r, err := pvecontract.ValidateRemote(pvecontract.Remote{RemoteID: "probe", Kind: pvecontract.Kind(in.GetKind()), Endpoints: eps, TrustPin: strings.Repeat("0", 64), TrustGeneration: 1})
	if err != nil {
		return nil, pveRPCError(err)
	}
	ca, err := a.suppliedCA(in.GetCaPem())
	if err != nil {
		return nil, pveRPCError(err)
	}
	res, err := a.probeFn()(ctx, r.Endpoints)
	if err != nil {
		return nil, pveRPCError(err)
	}
	pin, _, err := res.TrustIdentityWithCA(r.Kind, ca, a.now())
	if err != nil {
		return nil, pveRPCError(err)
	}
	out := &pb.ProbePVERemoteResponse{TrustPin: pin}
	for _, ep := range res.Endpoints {
		out.Endpoints = append(out.Endpoints, &pb.PVEProbeEndpoint{Host: ep.Host, Port: uint32(ep.Port), LeafFingerprint: ep.LeafFingerprint, CaFingerprint: ep.CAFingerprint})
	}
	return out, nil
}

// AddPVERemote stores tokens only in the executor and records the peer UID.
func (s *Service) AddPVERemote(ctx context.Context, in *pb.AddPVERemoteRequest) (*pb.AddPVERemoteResponse, error) {
	s.pveMu.Lock()
	defer s.pveMu.Unlock()
	defer clear(in.GetReadToken())
	defer clear(in.GetActionToken())
	eps, err := pveEndpointsFromProto(in.GetEndpoints())
	if err != nil {
		return nil, err
	}
	image, err := pveImageScopeFromProto(in.GetImagePrepare())
	if err != nil {
		return nil, pveRPCError(err)
	}
	a := s.pveAdmin()
	r, err := a.AddRemote(ctx, PveAddRemote{RemoteID: in.GetRemoteId(), Name: in.GetName(), Kind: pvecontract.Kind(in.GetKind()), Endpoints: eps, ConfirmedPin: in.GetConfirmedPin(), ReadToken: in.GetReadToken(), ActionToken: in.GetActionToken(), CAPEM: in.GetCaPem(), ImagePrepare: image, By: callerName(ctx)})
	if err != nil {
		return nil, pveRPCError(err)
	}
	if err := s.seedPveClusterCA(a, r); err != nil {
		return nil, err
	}
	return &pb.AddPVERemoteResponse{Remote: pveAdminProto(r)}, nil
}

// seedPveClusterCA hands the admin-confirmed CA of a cluster added or
// re-pinned with a CA file to the connection trust cache, keyed by pin
// and trust generation, so connections to nodes that present only their
// leaf verify against it. Nothing is seeded for a remote without one.
// The cache is only a shortcut (pvePinnedTrust loads the stored CA on a
// miss), but a CA that cannot be loaded now fails the RPC: a successful
// add or re-pin means its CA is usable.
func (s *Service) seedPveClusterCA(a *PveAdmin, r executordb.PveRemote) error {
	ca, err := a.StoredClusterCA(r)
	if err != nil {
		s.log.Error("pve: stored cluster CA unusable after add or re-pin", "remote", r.RemoteID, "error", err.Error())
		if errors.Is(err, vault.ErrLocked) {
			return status.Error(codes.FailedPrecondition, "pve remote stored, but the vault was locked before its cluster CA could be loaded; unlock and read it")
		}
		return status.Error(codes.Internal, "pve remote stored, but its cluster CA cannot be loaded; "+pveCARestoreHint(r.RemoteID))
	}
	if ca != nil {
		s.pveRead.storeCA(r, ca)
	}
	return nil
}

// RotatePVEToken atomically replaces a purpose's encrypted credential.
func (s *Service) RotatePVEToken(ctx context.Context, in *pb.RotatePVETokenRequest) (*pb.RotatePVETokenResponse, error) {
	s.pveMu.Lock()
	defer s.pveMu.Unlock()
	defer clear(in.GetToken())
	a := s.pveAdmin()
	// The rotation connects to a registered remote with its pinned trust
	// (and sends tokens to it), so it goes through the trust fence like
	// every other connection: a fenced trust is refused before anything
	// is sent, and a trust failure it sees blocks the remote, keyed by pin
	// and trust generation, and fences that trust while the block cannot
	// be recorded. s.pveMu is held, so the locked variants are used.
	a.TrustGate, a.TrustFailed = s.pveTrustFenceGateLocked, s.pveTrustFailedLocked
	r, err := a.RotateToken(ctx, PveRotateToken{RemoteID: in.GetRemoteId(), Purpose: in.GetPurpose(), Token: in.GetToken(), By: callerName(ctx)})
	if errors.Is(err, errPveStoredCA) {
		// Same report as read and mutation: not a trust failure, and the
		// message names the restore.
		s.log.Error("pve rotate token: stored cluster CA unusable", "remote", in.GetRemoteId(), "error", err.Error())
		return nil, status.Error(codes.Internal, "rotate pve token: the stored cluster CA of the remote is missing or unusable; "+pveCARestoreHint(in.GetRemoteId()))
	}
	if err != nil {
		return nil, pveRPCError(err)
	}
	return &pb.RotatePVETokenResponse{Remote: pveAdminProto(r)}, nil
}

// RemovePVERemote disables and tombstones a remote after removing custody.
func (s *Service) RemovePVERemote(ctx context.Context, in *pb.RemovePVERemoteRequest) (*pb.RemovePVERemoteResponse, error) {
	s.pveMu.Lock()
	defer s.pveMu.Unlock()
	r, err := s.pveAdmin().RemoveRemote(ctx, PveRemove{RemoteID: in.GetRemoteId(), By: callerName(ctx)})
	if err != nil {
		return nil, pveRPCError(err)
	}
	return &pb.RemovePVERemoteResponse{Remote: pveAdminProto(r)}, nil
}

// SetPVERemoteSite records the admin-set site marker of a remote, or,
// with image_prepare instead of a site, its image preparation scope
// (both are admin-set remote metadata; role admin only), or, with
// guest_provision, its guest provisioning scope (pi16).
func (s *Service) SetPVERemoteSite(ctx context.Context, in *pb.SetPVERemoteSiteRequest) (*pb.SetPVERemoteSiteResponse, error) {
	s.pveMu.Lock()
	defer s.pveMu.Unlock()
	if in.GuestProvision != nil {
		if in.GetSite() != "" || in.ImagePrepare != nil {
			return nil, status.Error(codes.InvalidArgument, "give exactly one of a site, an image preparation scope and a guest provisioning scope")
		}
		guest, err := pveGuestScopeFromProto(in.GetGuestProvision())
		if err != nil {
			return nil, pveRPCError(err)
		}
		a := s.pveAdmin()
		// As for image preparation: a narrowing re-checks the action token
		// through the trust fence (s.pveMu is held).
		a.TrustGate, a.TrustFailed = s.pveTrustFenceGateLocked, s.pveTrustFailedLocked
		r, err := a.SetGuestProvision(ctx, PveSetGuestProvision{RemoteID: in.GetRemoteId(), Scope: guest, By: callerName(ctx)})
		if err != nil {
			return nil, pveRPCError(err)
		}
		return &pb.SetPVERemoteSiteResponse{Remote: pveAdminProto(r)}, nil
	}
	if in.ImagePrepare != nil {
		if in.GetSite() != "" {
			return nil, status.Error(codes.InvalidArgument, "give either a site or an image preparation scope, not both")
		}
		image, err := pveImageScopeFromProto(in.GetImagePrepare())
		if err != nil {
			return nil, pveRPCError(err)
		}
		a := s.pveAdmin()
		// A narrowing re-checks the action token against the remote with
		// its pinned trust, like a rotation: through the trust fence, and
		// a trust failure blocks the remote (s.pveMu is held).
		a.TrustGate, a.TrustFailed = s.pveTrustFenceGateLocked, s.pveTrustFailedLocked
		r, err := a.SetImagePrepare(ctx, PveSetImagePrepare{RemoteID: in.GetRemoteId(), Scope: image, By: callerName(ctx)})
		if err != nil {
			return nil, pveRPCError(err)
		}
		return &pb.SetPVERemoteSiteResponse{Remote: pveAdminProto(r)}, nil
	}
	r, err := s.pveAdmin().SetSite(ctx, PveSetSite{RemoteID: in.GetRemoteId(), Site: in.GetSite(), By: callerName(ctx)})
	if err != nil {
		return nil, pveRPCError(err)
	}
	return &pb.SetPVERemoteSiteResponse{Remote: pveAdminProto(r)}, nil
}

// ListPVEAdminRemotes lists credential references, never their values.
func (s *Service) ListPVEAdminRemotes(ctx context.Context, _ *pb.ListPVEAdminRemotesRequest) (*pb.ListPVEAdminRemotesResponse, error) {
	s.pveMu.Lock()
	defer s.pveMu.Unlock()
	rows, err := s.pveAdmin().ListRemotes(ctx)
	if err != nil {
		return nil, pveRPCError(err)
	}
	out := &pb.ListPVEAdminRemotesResponse{}
	for _, r := range rows {
		out.Remotes = append(out.Remotes, pveAdminProto(r))
	}
	return out, nil
}

func pveRepinBinding(r executordb.PveRemote, newPin string) ([]byte, canonical.Target, error) {
	params, err := json.Marshal(struct {
		Remote executordb.PveRemote `json:"remote"`
		NewPin string               `json:"new_pin"`
	}{r, newPin})
	// The permit target uses the same 32-byte fingerprint encoding as the
	// existing authority; the parameters retain its PVE identity and kind.
	fp, decodeErr := hex.DecodeString(r.TrustPin)
	if err != nil || decodeErr != nil {
		return nil, canonical.Target{}, ErrPveApprovalRequired
	}
	target := canonical.Target{HostID: PveVaultID(r.RemoteID, "trust"), HostKeyFingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(fp)}
	return params, target, nil
}

// ProposePVERepin creates an exact HIGH approval; probing sends no token.
func (s *Service) ProposePVERepin(ctx context.Context, in *pb.ProposePVERepinRequest) (*pb.ProposePVERepinResponse, error) {
	s.pveMu.Lock()
	defer s.pveMu.Unlock()
	a := s.pveAdmin()
	if err := a.checkDeps(); err != nil {
		return nil, pveRPCError(err)
	}
	r, ok, err := s.db.GetRemote(in.GetRemoteId())
	if err != nil {
		return nil, pveRPCError(err)
	}
	if !ok || r.State == executordb.StateRemoved {
		return nil, pveRPCError(executordb.ErrRemoteNotFound)
	}
	if r.TrustPin != in.GetOldPin() || !pvecontract.ValidTrustPin(in.GetConfirmedNewPin()) {
		return nil, pveRPCError(ErrPvePinMismatch)
	}
	ca, err := a.suppliedCA(in.GetCaPem())
	if err != nil {
		return nil, pveRPCError(err)
	}
	// A re-pin to the unchanged pin only restores a missing or unusable
	// stored cluster CA (PveAdmin.Repin); the probe below still has to
	// yield exactly that pin from the CA file.
	if r.TrustPin == in.GetConfirmedNewPin() {
		if err := a.pveCheckCARestore(r, ca); err != nil {
			return nil, pveRPCError(err)
		}
	}
	probe, err := a.probeFn()(ctx, r.Endpoints)
	if err != nil {
		return nil, pveRPCError(err)
	}
	pin, _, err := probe.TrustIdentityWithCA(r.Kind, ca, a.now())
	if pveCAFileError(err) {
		return nil, pveRPCError(err)
	}
	if err != nil || pin != in.GetConfirmedNewPin() {
		return nil, pveRPCError(ErrPvePinMismatch)
	}
	params, target, err := pveRepinBinding(r, pin)
	if err != nil {
		return nil, pveRPCError(err)
	}
	ph, err := canonical.HashParameters(params)
	if err != nil {
		return nil, pveRPCError(err)
	}
	id, err := newExecutionID()
	if err != nil {
		return nil, pveRPCError(err)
	}
	rq := canonical.Request{ExecutionID: id, ActionID: pveRepinAction, ModuleVersion: repinVersion, ArtifactSHA256: sha256Hex(pveRepinArtifact), ParametersHash: ph, CredentialRefs: []string{r.Credentials.ReadRef}, RiskClass: canonical.RiskHigh, StagePlanHash: stagePlanRepin, ExpiryUnix: s.clock().Add(repinLifetime).Unix(), ResolvedTargets: []canonical.Target{target}}
	res, err := s.auth.ProposeAtLeastMinimum(rq, params)
	if err != nil {
		return nil, toStatus(err)
	}
	out, err := s.permitResponse(res.Permit)
	if err != nil {
		return nil, err
	}
	return &pb.ProposePVERepinResponse{Permit: out}, nil
}

func (s *Service) authorizePVERepin(_ context.Context, r executordb.PveRemote, in PveRepin) error {
	d, err := canonical.ParseDigest(in.ApprovalDigest)
	if err != nil {
		return ErrPveApprovalRequired
	}
	params, target, err := pveRepinBinding(r, in.ConfirmedNewPin)
	if err != nil {
		return err
	}
	_, err = s.auth.AuthorizeGrant(d, permit.Run{HostID: target.HostID, HostKeyFingerprint: target.HostKeyFingerprint, ActionID: pveRepinAction, ModuleVersion: repinVersion, Artifact: pveRepinArtifact, ParametersJSON: params, CredentialRef: r.Credentials.ReadRef})
	if err != nil {
		return ErrPveApprovalRequired
	}
	return nil
}

// CommitPVERepin consumes the approved binding before changing trust.
func (s *Service) CommitPVERepin(ctx context.Context, in *pb.CommitPVERepinRequest) (*pb.CommitPVERepinResponse, error) {
	s.pveMu.Lock()
	defer s.pveMu.Unlock()
	a := s.pveAdmin()
	r, err := a.Repin(ctx, PveRepin{RemoteID: in.GetRemoteId(), OldPin: in.GetOldPin(), ConfirmedNewPin: in.GetConfirmedNewPin(), ApprovalDigest: in.GetExecutionDigest(), CAPEM: in.GetCaPem(), By: callerName(ctx)})
	if err != nil {
		return nil, pveRPCError(err)
	}
	if err := s.seedPveClusterCA(a, r); err != nil {
		return nil, err
	}
	return &pb.CommitPVERepinResponse{Remote: pveAdminProto(r)}, nil
}

// pveGuestPowerLifetime is how long a proposed guest power permit can be
// approved and run.
const pveGuestPowerLifetime = 15 * time.Minute

// pveGuestPower returns the guest power actions on the executor's single
// mutation engine. The proposal evaluates the full executor floor itself
// (NewGuestPowerRiskFloor over the executor's criticality records and
// registry links); the authority re-evaluates it on approval and run
// authorization when its risk policy reads the same bindings
// (SetPveGuestPowerBindings).
func (s *Service) pveGuestPower() (*PveGuestPower, error) {
	m := s.pveMutations()
	next, err := riskpolicy.New(s.db)
	if err != nil {
		return nil, err
	}
	b := s.pveGuestPowerBindings
	if b == nil {
		b = &m.powerBindings
	}
	return &PveGuestPower{Mutations: m, Bindings: b, Floor: NewGuestPowerRiskFloor(next, s.db, b)}, nil
}

func guestPowerRequestFromProto(in *pb.PVEGuestPowerTarget) (PveGuestPowerRequest, error) {
	if in == nil || in.GetTimeoutSec() > pveapi.MaxPowerTimeoutSec {
		return PveGuestPowerRequest{}, ErrPveGuestPowerVerb
	}
	return PveGuestPowerRequest{RemoteID: in.GetRemoteId(), Kind: in.GetKind(), Node: in.GetNode(), VMID: in.GetVmid(),
		Verb: in.GetVerb(), TimeoutSec: int(in.GetTimeoutSec())}, nil
}

// pveGuestPowerRPCError maps guest power errors to fixed status texts; no
// remote text reaches the caller.
func pveGuestPowerRPCError(err error) error {
	switch {
	case errors.Is(err, ErrPveGuestPowerVerb), errors.Is(err, ErrPveMutationRequest):
		return status.Error(codes.InvalidArgument, "pve guest power: unsupported verb, kind, timeout or target")
	case errors.Is(err, ErrPveGuestState):
		return status.Error(codes.FailedPrecondition, "pve guest power: the guest is not running")
	case errors.Is(err, ErrPveRunExpired):
		return status.Error(codes.DeadlineExceeded, "pve guest power: the run ended before the next step was sent")
	case errors.Is(err, ErrPveTargetChanged), errors.Is(err, ErrPveRemoteChanged):
		return status.Error(codes.FailedPrecondition, "pve guest power: the guest or remote changed; propose again")
	case errors.Is(err, ErrPveReadOnly):
		return status.Error(codes.FailedPrecondition, "pve guest power: the remote has no action credential")
	case errors.Is(err, ErrPveGuestPowerRisk):
		return status.Error(codes.Internal, "pve guest power: risk floor unavailable")
	case errors.Is(err, ErrPveTargetBusy), errors.Is(err, ErrPveGuestPowerBusy):
		return status.Error(codes.Unavailable, "pve guest power: another mutation of the guest is in progress")
	case errors.Is(err, ErrPveMutationDenied):
		return status.Error(codes.PermissionDenied, "pve guest power: no approved permit covers this action")
	case errors.Is(err, vault.ErrLocked):
		return status.Error(codes.FailedPrecondition, "pve guest power requires an unlocked vault")
	case errors.Is(err, executordb.ErrRemoteNotFound):
		return status.Error(codes.NotFound, "pve remote not found")
	default:
		return status.Error(codes.Internal, "pve guest power failed")
	}
}

// ProposePVEGuestPower proposes one typed power action on one exact,
// running guest. The risk is the executor's floor; the caller's input
// cannot lower it.
func (s *Service) ProposePVEGuestPower(ctx context.Context, in *pb.ProposePVEGuestPowerRequest) (*pb.ProposePVEGuestPowerResponse, error) {
	req, err := guestPowerRequestFromProto(in.GetTarget())
	if err != nil {
		return nil, pveGuestPowerRPCError(err)
	}
	g, err := s.pveGuestPower()
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "pve guest power: pve mutations are not available")
	}
	if g.Mutations.Client == nil {
		// Defensive: pveMutations always wires the production client.
		return nil, status.Error(codes.FailedPrecondition, "pve guest power: PVE mutation client not configured")
	}
	if err := s.checkPveTrustFence("pve guest power", req.RemoteID); err != nil {
		return nil, err
	}
	id, err := newExecutionID()
	if err != nil {
		return nil, status.Error(codes.Internal, "execution id")
	}
	p, err := g.Propose(ctx, req, id, s.clock().Add(pveGuestPowerLifetime))
	if err != nil {
		if permit.CodeOf(err) != "" {
			return nil, toStatus(err)
		}
		return nil, pveGuestPowerRPCError(err)
	}
	out, err := s.permitResponse(p)
	if err != nil {
		return nil, err
	}
	return &pb.ProposePVEGuestPowerResponse{Permit: out}, nil
}

// pveGuestSnapshot returns the guest snapshot actions on the executor's
// single mutation engine. The proposal evaluates the full executor floor
// itself (GuestSnapshotRiskFloor over the executor's criticality records
// and registry links); the authority re-evaluates it on approval and run
// authorization when its risk policy (NewExecutorRiskPolicy) reads the
// same bindings (SetPveGuestPowerBindings), exactly like guest power.
func (s *Service) pveGuestSnapshot() (*PveGuestSnapshot, error) {
	m := s.pveMutations()
	next, err := riskpolicy.New(s.db)
	if err != nil {
		return nil, err
	}
	b := s.pveGuestPowerBindings
	if b == nil {
		b = &m.powerBindings
	}
	floor := NewGuestSnapshotRiskFloor(next, s.db, b)
	return &PveGuestSnapshot{Mutations: m, Bindings: b, Floor: floor}, nil
}

func guestSnapshotRequestFromProto(in *pb.PVEGuestSnapshotTarget) (PveGuestSnapshotRequest, error) {
	if in == nil {
		return PveGuestSnapshotRequest{}, ErrPveSnapshotRequest
	}
	r := PveGuestSnapshotRequest{RemoteID: in.GetRemoteId(), Kind: in.GetKind(), Node: in.GetNode(), VMID: in.GetVmid(),
		Op: in.GetOp(), Name: in.GetName(), VMState: in.GetVmstate(), Start: in.GetStart()}
	if e := in.GetExpect(); e != nil {
		r.Expect = &PveSnapshotIdentity{Name: e.GetName(), SnapTimeUnix: e.GetSnaptimeUnix(), Parent: e.GetParent(), VMState: e.GetVmstate()}
	}
	return r, nil
}

// pveGuestSnapshotRPCError maps guest snapshot errors to fixed status
// texts; no remote text reaches the caller.
func pveGuestSnapshotRPCError(err error) error {
	switch {
	case errors.Is(err, ErrPveSnapshotRequest), errors.Is(err, ErrPveMutationRequest):
		return status.Error(codes.InvalidArgument, "pve guest snapshot: unsupported op, name, flag, identity or target")
	case errors.Is(err, ErrPveSnapshotStorage):
		return status.Error(codes.FailedPrecondition, "pve guest snapshot: a disk is not on verified snapshot-capable storage")
	case errors.Is(err, ErrPveSnapshotChanged):
		return status.Error(codes.FailedPrecondition, "pve guest snapshot: the snapshot, disk set or guest state changed; propose again")
	case errors.Is(err, ErrPveSnapshotState):
		return status.Error(codes.FailedPrecondition, "pve guest snapshot: the guest is locked, not running for RAM, or its lists are unreadable")
	case errors.Is(err, ErrPveSnapshotUnavailable):
		return status.Error(codes.FailedPrecondition, "pve guest snapshot: not available")
	case errors.Is(err, ErrPveSnapshotRisk):
		return status.Error(codes.Internal, "pve guest snapshot: risk floor unavailable")
	case errors.Is(err, ErrPveRunExpired):
		return status.Error(codes.DeadlineExceeded, "pve guest snapshot: the run ended before the next step was sent")
	case errors.Is(err, ErrPveTargetChanged), errors.Is(err, ErrPveRemoteChanged):
		return status.Error(codes.FailedPrecondition, "pve guest snapshot: the guest or remote changed; propose again")
	case errors.Is(err, ErrPveReadOnly):
		return status.Error(codes.FailedPrecondition, "pve guest snapshot: the remote has no action credential")
	case errors.Is(err, ErrPveTargetBusy), errors.Is(err, ErrPveGuestPowerBusy):
		return status.Error(codes.Unavailable, "pve guest snapshot: another mutation of the guest is in progress")
	case errors.Is(err, ErrPveMutationDenied):
		return status.Error(codes.PermissionDenied, "pve guest snapshot: no approved permit covers this action")
	case errors.Is(err, vault.ErrLocked):
		return status.Error(codes.FailedPrecondition, "pve guest snapshot requires an unlocked vault")
	case errors.Is(err, executordb.ErrRemoteNotFound):
		return status.Error(codes.NotFound, "pve remote not found")
	default:
		return status.Error(codes.Internal, "pve guest snapshot failed")
	}
}

// ProposePVEGuestSnapshot proposes one typed snapshot action on one exact
// guest. The executor binds the disk set (create) or the exact snapshot
// and rollback side effects (delete, rollback) and sets the risk; the
// caller's input cannot lower it.
func (s *Service) ProposePVEGuestSnapshot(ctx context.Context, in *pb.ProposePVEGuestSnapshotRequest) (*pb.ProposePVEGuestSnapshotResponse, error) {
	req, err := guestSnapshotRequestFromProto(in.GetTarget())
	if err != nil {
		return nil, pveGuestSnapshotRPCError(err)
	}
	g, err := s.pveGuestSnapshot()
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "pve guest snapshot: pve mutations are not available")
	}
	if err := s.checkPveTrustFence("pve guest snapshot", req.RemoteID); err != nil {
		return nil, err
	}
	id, err := newExecutionID()
	if err != nil {
		return nil, status.Error(codes.Internal, "execution id")
	}
	p, err := g.Propose(ctx, req, id, s.clock().Add(pveGuestPowerLifetime))
	if err != nil {
		if permit.CodeOf(err) != "" {
			return nil, toStatus(err)
		}
		return nil, pveGuestSnapshotRPCError(err)
	}
	out, err := s.permitResponse(p)
	if err != nil {
		return nil, err
	}
	resp := &pb.ProposePVEGuestSnapshotResponse{Permit: out}
	var doc struct {
		Parameters pveSnapshotParams `json:"parameters"`
	}
	if err := json.Unmarshal(p.Parameters, &doc); err != nil {
		return nil, status.Error(codes.Internal, "pve guest snapshot: bound parameters unreadable")
	}
	if sn := doc.Parameters.Snapshot; sn != nil {
		resp.Snapshot = &pb.PVESnapshotIdentity{Name: sn.Name, SnaptimeUnix: sn.SnapTimeUnix, Parent: sn.Parent, Vmstate: sn.VMState}
	}
	if rb := doc.Parameters.Rollback; rb != nil {
		resp.GuestRunsAfter = rb.GuestRunsAfter
	}
	return resp, nil
}

// CommitPVEGuestSnapshot runs the approved snapshot action. The bound
// snapshot, disk set and guest state are checked again before the step is
// sent. Once a step is recorded the response carries its durable state;
// an uncertain step is reconciled, never resent.
func (s *Service) CommitPVEGuestSnapshot(ctx context.Context, in *pb.CommitPVEGuestSnapshotRequest) (*pb.CommitPVEGuestSnapshotResponse, error) {
	req, err := guestSnapshotRequestFromProto(in.GetTarget())
	if err != nil {
		return nil, pveGuestSnapshotRPCError(err)
	}
	d, err := canonical.ParseDigest(in.GetExecutionDigest())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "pve guest snapshot: malformed execution digest")
	}
	req.Digest = d
	g, err := s.pveGuestSnapshot()
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "pve guest snapshot: pve mutations are not available")
	}
	res, err := g.Run(ctx, req)
	if len(res.Steps) == 0 || errors.Is(err, ErrPveJobStore) {
		if err == nil {
			err = ErrPveJobStore
		}
		return nil, pveGuestSnapshotRPCError(err)
	}
	out := &pb.CommitPVEGuestSnapshotResponse{ExecutionId: res.ExecutionID}
	for _, st := range res.Steps {
		out.Steps = append(out.Steps, &pb.PVEGuestPowerStep{State: st.State, Upid: st.UPID, TaskType: st.TaskType})
	}
	return out, nil
}

// CommitPVEGuestPower runs the approved power action. The guest's identity
// and running state are checked again before the step is sent. Once a step
// is recorded the response carries its durable state (succeeded, failed,
// running or reconciling); an uncertain step is reconciled, never resent.
func (s *Service) CommitPVEGuestPower(ctx context.Context, in *pb.CommitPVEGuestPowerRequest) (*pb.CommitPVEGuestPowerResponse, error) {
	req, err := guestPowerRequestFromProto(in.GetTarget())
	if err != nil {
		return nil, pveGuestPowerRPCError(err)
	}
	d, err := canonical.ParseDigest(in.GetExecutionDigest())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "pve guest power: malformed execution digest")
	}
	req.Digest = d
	g, err := s.pveGuestPower()
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "pve guest power: pve mutations are not available")
	}
	if g.Mutations.Client == nil {
		// Defensive: pveMutations always wires the production client.
		return nil, status.Error(codes.FailedPrecondition, "pve guest power: PVE mutation client not configured")
	}
	res, err := g.Run(ctx, req)
	if len(res.Steps) == 0 || errors.Is(err, ErrPveJobStore) {
		if err == nil {
			err = ErrPveJobStore
		}
		return nil, pveGuestPowerRPCError(err)
	}
	out := &pb.CommitPVEGuestPowerResponse{ExecutionId: res.ExecutionID}
	for _, st := range res.Steps {
		out.Steps = append(out.Steps, &pb.PVEGuestPowerStep{State: st.State, Upid: st.UPID, TaskType: st.TaskType})
	}
	return out, nil
}

// Limits of a provisioning spec from the RPC, checked before parsing; the
// provisioner validates every field again (PveProvisioner.config).
const (
	// maxPveProvisionSSHKeys bounds the further keys (the automation key
	// takes one of pveapi.MaxSSHKeys).
	maxPveProvisionSSHKeys = pveapi.MaxSSHKeys - 1
	// maxPveProvisionAddrBytes bounds one textual address or prefix.
	maxPveProvisionAddrBytes = 64
)

// errPveProvisionSpec is a malformed provisioning spec from the RPC.
var errPveProvisionSpec = fmt.Errorf("%w: malformed spec", ErrPveProvisionInvalid)

func parsePveAddr(s string) (netip.Addr, error) {
	if len(s) > maxPveProvisionAddrBytes {
		return netip.Addr{}, errPveProvisionSpec
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, errPveProvisionSpec
	}
	return a, nil
}

// provisionRequestFromProto converts an untrusted spec. Counts and numeric
// ranges are checked before conversion; everything else is validated by
// the provisioner.
func provisionRequestFromProto(in *pb.PVEGuestProvisionSpec) (PveProvisionRequest, error) {
	if in == nil || in.GetTemplate() == nil || in.GetNic() == nil {
		return PveProvisionRequest{}, errPveProvisionSpec
	}
	if len(in.GetSshKeys()) > maxPveProvisionSSHKeys || len(in.GetNameservers()) > pveapi.MaxNameservers ||
		len(in.GetSearchDomains()) > pveapi.MaxSearchDomains ||
		in.GetCores() > pveapi.MaxCores || in.GetMemoryMib() > pveapi.MaxMemoryMiB || in.GetDiskGib() > pveapi.MaxDiskGiB ||
		in.GetNic().GetVlan() > pveapi.MaxVLANTag {
		return PveProvisionRequest{}, errPveProvisionSpec
	}
	t, nic := in.GetTemplate(), in.GetNic()
	req := PveProvisionRequest{
		RemoteID: in.GetRemoteId(), Node: in.GetNode(), Storage: in.GetStorage(),
		Template: PveTemplateBinding{
			PveTemplateKey: PveTemplateKey{RemoteID: t.GetRemoteId(), Node: t.GetNode(), Storage: t.GetStorage(), ImageID: t.GetImageId()},
			VMID:           t.GetVmid(), Generation: t.GetGeneration(), SourceSHA256: t.GetSourceSha256(),
		},
		VMID: in.GetVmid(), Name: in.GetName(), Cores: int(in.GetCores()), MemoryMiB: int(in.GetMemoryMib()),
		Disk: in.GetDisk(), DiskGiB: int64(in.GetDiskGib()),
		NIC:    PveProvisionNIC{Model: nic.GetModel(), Bridge: nic.GetBridge(), VLAN: int(nic.GetVlan()), MAC: nic.GetMac()},
		CIUser: in.GetCiUser(), SSHKeys: append([]string(nil), in.GetSshKeys()...),
		SearchDomains: append([]string(nil), in.GetSearchDomains()...),
		PasswordID:    in.GetPasswordId(), Start: in.GetStart(), AutomationCredentialRef: in.GetAutomationCredentialRef(),
	}
	for _, s := range in.GetNameservers() {
		a, err := parsePveAddr(s)
		if err != nil {
			return PveProvisionRequest{}, err
		}
		req.Nameservers = append(req.Nameservers, a)
	}
	if b := in.GetIpam(); b != nil {
		if b.GetVlan() > pveapi.MaxVLANTag || len(b.GetPrefix()) > maxPveProvisionAddrBytes {
			return PveProvisionRequest{}, errPveProvisionSpec
		}
		prefix, err := netip.ParsePrefix(b.GetPrefix())
		if err != nil {
			return PveProvisionRequest{}, errPveProvisionSpec
		}
		addr, err := parsePveAddr(b.GetAddress())
		if err != nil {
			return PveProvisionRequest{}, err
		}
		var gw netip.Addr
		if b.GetGateway() != "" {
			if gw, err = parsePveAddr(b.GetGateway()); err != nil {
				return PveProvisionRequest{}, err
			}
		}
		req.IPAM = &PveIPAMBinding{NetworkID: b.GetNetworkId(), Pool: b.GetPool(), Prefix: prefix, Gateway: gw,
			VLAN: int(b.GetVlan()), Address: addr, ReservedBy: b.GetReservedBy(), ReservedAtUnix: b.GetReservedAtUnix()}
	}
	return req, nil
}

// pveGuestProvisionRPCError maps provisioning errors to fixed status
// texts; no remote text reaches the caller.
func pveGuestProvisionRPCError(err error) error {
	switch {
	case permit.CodeOf(err) != "":
		return toStatus(err)
	// The automation credential refusals come before the generic spec
	// error they are wrapped in, so the caller can tell them apart.
	case errors.Is(err, ErrPveAutomationCredential):
		return status.Error(codes.PermissionDenied, "pve guest provision: the automation credential ref does not name the designated NOS automation key")
	case errors.Is(err, keyring.ErrLocked):
		return status.Error(codes.FailedPrecondition, "pve guest provision: keyring locked; unlock the executor")
	case errors.Is(err, keyring.ErrUnknownRef):
		return status.Error(codes.NotFound, "pve guest provision: the NOS automation credential is not in the keyring")
	case errors.Is(err, ErrPveProvisionInvalid), errors.Is(err, ErrPveProvisionUnsupported), errors.Is(err, ErrPveMutationRequest):
		return status.Error(codes.InvalidArgument, "pve guest provision: invalid or unsupported spec, template, network, key or password id")
	case errors.Is(err, ErrPveTemplateNotPrepared), errors.Is(err, ErrPveTemplateChanged):
		return status.Error(codes.FailedPrecondition, "pve guest provision: the template is not prepared or changed; prepare it again")
	case errors.Is(err, ErrPveVMIDTaken):
		return status.Error(codes.FailedPrecondition, "pve guest provision: the vmid is in use or not reserved for this execution")
	case errors.Is(err, ErrPveInventoryIncomplete):
		return status.Error(codes.FailedPrecondition, "pve guest provision: the cluster guest list is incomplete; a free vmid cannot be proven")
	case errors.Is(err, ErrPveGuestPassword):
		return status.Error(codes.FailedPrecondition, "pve guest provision: the guest password is missing or changed")
	case errors.Is(err, ErrPveRunExpired):
		return status.Error(codes.DeadlineExceeded, "pve guest provision: the run ended before the next step was sent")
	case errors.Is(err, ErrPveTargetChanged), errors.Is(err, ErrPveRemoteChanged):
		return status.Error(codes.FailedPrecondition, "pve guest provision: the node, storage or remote changed; propose again")
	case errors.Is(err, ErrPveReadOnly):
		return status.Error(codes.FailedPrecondition, "pve guest provision: the remote has no action credential")
	case errors.Is(err, ErrPveTargetBusy):
		return status.Error(codes.Unavailable, "pve guest provision: another mutation of the node is in progress")
	case errors.Is(err, ErrPveMutationDenied), errors.Is(err, ErrPvePermitFinal), errors.Is(err, ErrPveMutationAlreadyRun):
		return status.Error(codes.PermissionDenied, "pve guest provision: no approved permit covers this provisioning")
	case errors.Is(err, vault.ErrLocked):
		return status.Error(codes.FailedPrecondition, "pve guest provision requires an unlocked vault")
	case errors.Is(err, executordb.ErrRemoteNotFound):
		return status.Error(codes.NotFound, "pve remote not found")
	default:
		return status.Error(codes.Internal, "pve guest provision failed")
	}
}

// pveProvisionRunOutcome reports whether err is the outcome of steps this
// run dispatched (reported with their durable states), not a refusal. A
// run whose context ended between steps or before the final guest read
// (ErrPveRunExpired) reports its recorded steps like one that ended
// during a task wait: guest_kept and no configuration digest.
func pveProvisionRunOutcome(err error) bool {
	if errors.Is(err, ErrPveMutationDenied) || errors.Is(err, ErrPveJobStore) || permit.CodeOf(err) != "" {
		return false
	}
	return errors.Is(err, ErrPveStepFailed) || errors.Is(err, ErrPveStepRunning) || errors.Is(err, ErrPveDispatchUncertain) ||
		errors.Is(err, ErrPveRunExpired)
}

// errPveProvisionUnavailable is returned when the executor has no
// provisioner (no data directory).
var errPveProvisionUnavailable = status.Error(codes.FailedPrecondition, "pve guest provision: provisioning is not available on this executor")

// ProposePVEGuestProvision proposes one pve.guest.provision (ADR 0008
// section 3; roles server and admin). The executor binds the template
// record, reserves the VMID against the live guest list and registers the
// permit at its own floor (base MEDIUM; the authority's risk policy raises
// it for criticality). The caller's input cannot lower it.
func (s *Service) ProposePVEGuestProvision(ctx context.Context, in *pb.ProposePVEGuestProvisionRequest) (*pb.ProposePVEGuestProvisionResponse, error) {
	return s.proposePVEGuestProvision(ctx, in, s.permitResponse)
}

// proposePVEGuestProvision is ProposePVEGuestProvision with the step that
// turns the registered permit into the response (permitResponse) passed in.
func (s *Service) proposePVEGuestProvision(ctx context.Context, in *pb.ProposePVEGuestProvisionRequest, respond func(permit.Permit) (*pb.ProposeExecutionResponse, error)) (*pb.ProposePVEGuestProvisionResponse, error) {
	req, err := provisionRequestFromProto(in.GetSpec())
	if err != nil {
		return nil, pveGuestProvisionRPCError(err)
	}
	p := s.pveProvisioner()
	if p == nil {
		return nil, errPveProvisionUnavailable
	}
	if err := s.checkPveTrustFence("pve guest provision", req.RemoteID); err != nil {
		return nil, err
	}
	id, err := newExecutionID()
	if err != nil {
		return nil, status.Error(codes.Internal, "execution id")
	}
	pp, err := p.ProposalRequest(ctx, req, id, canonical.RiskMedium, pveGuestProvisionStagePlan, s.clock().Add(pveGuestProvisionLifetime))
	if err != nil {
		return nil, pveGuestProvisionRPCError(err)
	}
	res, err := s.auth.ProposeAtLeastMinimum(pp.Request, pp.Parameters)
	if err != nil {
		// No permit: the reservation would only block the VMID.
		_ = p.VMIDs.ReleaseVMID(req.RemoteID, pp.VMID, id)
		return nil, pveGuestProvisionRPCError(err)
	}
	out, err := respond(res.Permit)
	if err != nil {
		// The caller never learns the execution or digest, so the pending
		// permit cannot be approved through it; release the VMID as when
		// the authority refused. The permit expires unused, and even if
		// approved it cannot run: Provision requires the VMID reserved for
		// this execution.
		_ = p.VMIDs.ReleaseVMID(req.RemoteID, pp.VMID, id)
		s.log.Warn("audit", "kind", "pve_guest_provision_proposal_dropped", "remote", req.RemoteID, "vmid", pp.VMID, "execution", id)
		return nil, err
	}
	return &pb.ProposePVEGuestProvisionResponse{Permit: out, ExecutionId: id, Vmid: pp.VMID, CapacityWarnings: pp.Capacity.Warnings()}, nil
}

// CommitPVEGuestProvision runs an approved pve.guest.provision (roles
// server and admin). It runs only with the permit approved for exactly
// this spec, execution and VMID under the normal approval semantics; the
// provisioner rebuilds the parameters from fresh reads, so anything that
// changed refuses the permit. Once a step is recorded the response carries
// the durable step states; an uncertain step is reconciled, never resent.
// The run stops waiting for tasks shortly before the caller's deadline
// (pveProvisionRunContext), so the states still reach the caller.
// A failed run leaves the guest for inspection (guest_kept).
func (s *Service) CommitPVEGuestProvision(ctx context.Context, in *pb.CommitPVEGuestProvisionRequest) (*pb.CommitPVEGuestProvisionResponse, error) {
	req, err := provisionRequestFromProto(in.GetSpec())
	if err != nil {
		return nil, pveGuestProvisionRPCError(err)
	}
	d, err := canonical.ParseDigest(in.GetExecutionDigest())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "pve guest provision: malformed execution digest")
	}
	req.Digest, req.ExecutionID = d, in.GetExecutionId()
	p := s.pveProvisioner()
	if p == nil {
		return nil, errPveProvisionUnavailable
	}
	runCtx, cancel := pveProvisionRunContext(ctx, s.clock())
	defer cancel()
	res, err := p.Provision(runCtx, req)
	// Only this run's outcome is reported as step states: success, or a
	// step that failed, is still running or is uncertain. Any other error
	// (no approved permit, the permit already used, a changed spec) is
	// refused as such, even when the execution has steps from an earlier
	// run, so a replay never reads like a run.
	if len(res.Steps) == 0 || (err != nil && !pveProvisionRunOutcome(err)) {
		if err == nil {
			err = ErrPveJobStore
		}
		return nil, pveGuestProvisionRPCError(err)
	}
	out := &pb.CommitPVEGuestProvisionResponse{ExecutionId: res.ExecutionID, Vmid: res.VMID,
		GuestConfigDigest: res.GuestConfigDigest, GuestKept: res.GuestKept}
	for _, st := range res.Steps {
		out.Steps = append(out.Steps, &pb.PVEGuestPowerStep{State: string(st.State), Upid: st.UPID, TaskType: st.TaskType})
	}
	return out, nil
}

// Image preparation RPC bounds (pve.image.prepare, ADR 0008 PV-03, D1 (a)).
const (
	// pveImagePrepareLifetime is how long a proposed image preparation
	// permit can be approved and run.
	pveImagePrepareLifetime = 30 * time.Minute
	// maxPveImageSpecField bounds every text field of a PVEImagePrepareSpec
	// before anything is looked up.
	maxPveImageSpecField = 255
)

// pveImagePrepareStagePlan is the stage plan hash of an image preparation
// (one node, the fixed step plan in the parameters).
var pveImagePrepareStagePlan = func() string {
	s, _ := canonical.HashParameters([]byte(`{"plan":"pve-image-prepare-v1"}`))
	return s
}()

// errPveImageSpec is returned for a missing or malformed
// PVEImagePrepareSpec; nothing is looked up or proposed.
var errPveImageSpec = errors.New("executor: malformed image preparation spec")

// imagePrepareRequestFromProto converts and bounds a PVEImagePrepareSpec.
// The catalog lookup, the VMID range and the remote and node checks are
// those of PveImages and PveMutations.
func imagePrepareRequestFromProto(in *pb.PVEImagePrepareSpec) (PveImagePrepareRequest, error) {
	if in == nil {
		return PveImagePrepareRequest{}, errPveImageSpec
	}
	for _, f := range []string{in.GetRemoteId(), in.GetNode(), in.GetStorage(), in.GetImageId(), in.GetImportStorage()} {
		if f == "" || len(f) > maxPveImageSpecField || !utf8.ValidString(f) {
			return PveImagePrepareRequest{}, errPveImageSpec
		}
	}
	if !pvecontract.ValidNodeName(in.GetNode()) {
		return PveImagePrepareRequest{}, errPveImageSpec
	}
	return PveImagePrepareRequest{
		PveTemplateKey: PveTemplateKey{RemoteID: in.GetRemoteId(), Node: in.GetNode(), Storage: in.GetStorage(), ImageID: in.GetImageId()},
		ImportStorage:  in.GetImportStorage(), VMID: in.GetVmid(),
	}, nil
}

// pveImagePrepareRPCError maps image preparation errors to fixed status
// texts; no remote text reaches the caller.
func pveImagePrepareRPCError(err error) error {
	switch {
	case permit.CodeOf(err) != "":
		return toStatus(err)
	case errors.Is(err, errPveImageSpec), errors.Is(err, ErrPveMutationPlan), errors.Is(err, ErrPveMutationRequest):
		return status.Error(codes.InvalidArgument, "pve image prepare: invalid spec, storage or vmid")
	case errors.Is(err, ErrPveImageUnknown):
		return status.Error(codes.NotFound, "pve image prepare: the image is not in the catalog")
	case errors.Is(err, ErrPveImagePrepared):
		return status.Error(codes.AlreadyExists, "pve image prepare: the image is already prepared on this storage")
	case errors.Is(err, ErrPveTemplateUnreadable):
		return status.Error(codes.Unavailable, "pve image prepare: the prepared template could not be read; nothing was proposed or recorded")
	case errors.Is(err, ErrPveTemplateNotPrepared), errors.Is(err, ErrPveTemplateChanged):
		return status.Error(codes.FailedPrecondition, "pve image prepare: the template is gone or changed")
	case errors.Is(err, ErrPveTemplateStore), errors.Is(err, ErrPveJobStore):
		return status.Error(codes.Unavailable, "pve image prepare: the template or job records are unavailable")
	case errors.Is(err, ErrPveRunExpired):
		return status.Error(codes.DeadlineExceeded, "pve image prepare: the run ended before the next step was sent")
	case errors.Is(err, ErrPveStepFailed), errors.Is(err, ErrPveStepRunning), errors.Is(err, ErrPveDispatchUncertain):
		return status.Error(codes.Aborted, "pve image prepare: a step failed or did not finish; no template was recorded")
	case errors.Is(err, ErrPveTargetChanged), errors.Is(err, ErrPveRemoteChanged):
		return status.Error(codes.FailedPrecondition, "pve image prepare: the node, storage or remote changed; propose again")
	case errors.Is(err, ErrPveReadOnly):
		return status.Error(codes.FailedPrecondition, "pve image prepare: the remote has no action credential")
	case errors.Is(err, ErrPveImageOutOfScope):
		return status.Error(codes.FailedPrecondition, "pve image prepare: the storage, import storage or VMID is outside the remote's enabled image preparation scope (nebula pve remote image-prepare); nothing was sent")
	case errors.Is(err, ErrPveTargetBusy):
		return status.Error(codes.Unavailable, "pve image prepare: another mutation of the node is in progress")
	case errors.Is(err, ErrPveMutationDenied), errors.Is(err, ErrPvePermitFinal), errors.Is(err, ErrPveMutationAlreadyRun):
		return status.Error(codes.PermissionDenied, "pve image prepare: no approved permit covers this preparation")
	case errors.Is(err, vault.ErrLocked):
		return status.Error(codes.FailedPrecondition, "pve image prepare requires an unlocked vault")
	case errors.Is(err, executordb.ErrRemoteNotFound):
		return status.Error(codes.NotFound, "pve remote not found")
	default:
		return status.Error(codes.Internal, "pve image prepare failed")
	}
}

// pveImageToProto converts a resolved catalog entry.
func pveImageToProto(img PveImage) *pb.PVEImage {
	return &pb.PVEImage{
		Image: &pb.PVECatalogImage{Id: img.ID, Os: img.OS, Release: img.Release, Arch: img.Arch, Url: img.URL, Sha256: img.SHA256, DiskFormat: img.DiskFormat},
		Trust: string(img.Trust), CatalogSequence: img.CatalogSequence, CatalogDigest: img.CatalogDigest,
	}
}

// ProposePVEImagePrepare proposes one pve.image.prepare (ADR 0008 PV-03,
// D1 (a); roles server and admin, checked by the role table and again
// here). The executor resolves the image in its catalog, refuses an image
// whose template is still valid (D5) and registers the permit at least
// HIGH (ImagePrepareRisk); the caller's input cannot lower it. The server
// can propose but never approve: approval needs the user's assertion or
// the CLI.
func (s *Service) ProposePVEImagePrepare(ctx context.Context, in *pb.ProposePVEImagePrepareRequest) (*pb.ProposePVEImagePrepareResponse, error) {
	if !pveCallerHasRole(ctx, peercred.RoleServer, peercred.RoleAdmin) {
		return nil, status.Error(codes.PermissionDenied, "pve image prepare: server or admin role required")
	}
	req, err := imagePrepareRequestFromProto(in.GetSpec())
	if err != nil {
		return nil, pveImagePrepareRPCError(err)
	}
	_, imgs, err := s.pveImageCatalog()
	if err != nil {
		return nil, err
	}
	if err := s.checkPveTrustFence("pve image prepare", req.RemoteID); err != nil {
		return nil, err
	}
	id, err := newExecutionID()
	if err != nil {
		return nil, status.Error(codes.Internal, "execution id")
	}
	rq, params, err := imgs.ProposalRequest(ctx, req, id, pveImagePrepareRisk, pveImagePrepareStagePlan, s.clock().Add(pveImagePrepareLifetime))
	if err != nil {
		return nil, pveImagePrepareRPCError(err)
	}
	// The entry the parameters carry, for the response; Prepare resolves
	// it again, so a catalog change since the proposal no longer matches
	// the permit.
	img, ok := imgs.Catalog.Lookup(req.ImageID)
	if !ok {
		return nil, pveImagePrepareRPCError(ErrPveImageUnknown)
	}
	res, err := s.auth.ProposeAtLeastMinimum(rq, params)
	if err != nil {
		return nil, pveImagePrepareRPCError(err)
	}
	out, err := s.permitResponse(res.Permit)
	if err != nil {
		return nil, err
	}
	s.log.Info("audit", "kind", "pve_image_prepare_proposed", "remote", req.RemoteID, "node", req.Node, "storage", req.Storage,
		"image", req.ImageID, "trust", string(img.Trust), "vmid", req.VMID, "execution", id,
		"risk", string(res.Permit.Request.RiskClass), "by", callerName(ctx))
	return &pb.ProposePVEImagePrepareResponse{Permit: out, Image: pveImageToProto(img)}, nil
}

// CommitPVEImagePrepare runs an approved pve.image.prepare (roles server
// and admin) and returns the template record it wrote. It runs only with
// the permit approved for exactly this spec under the normal approval
// semantics; Prepare rebuilds the parameters from the current catalog, so
// a changed spec or catalog entry is refused by the permit.
func (s *Service) CommitPVEImagePrepare(ctx context.Context, in *pb.CommitPVEImagePrepareRequest) (*pb.CommitPVEImagePrepareResponse, error) {
	if !pveCallerHasRole(ctx, peercred.RoleServer, peercred.RoleAdmin) {
		return nil, status.Error(codes.PermissionDenied, "pve image prepare: server or admin role required")
	}
	req, err := imagePrepareRequestFromProto(in.GetSpec())
	if err != nil {
		return nil, pveImagePrepareRPCError(err)
	}
	d, err := canonical.ParseDigest(in.GetExecutionDigest())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "pve image prepare: malformed execution digest")
	}
	req.Digest = d
	_, imgs, err := s.pveImageCatalog()
	if err != nil {
		return nil, err
	}
	rec, err := imgs.Prepare(ctx, req)
	if err != nil {
		return nil, pveImagePrepareRPCError(err)
	}
	return &pb.CommitPVEImagePrepareResponse{ExecutionId: rec.ExecutionID, Template: &pb.PVETemplateRecord{
		RemoteId: rec.RemoteID, Node: rec.Node, Storage: rec.Storage, ImageId: rec.ImageID, Trust: string(rec.Trust),
		Vmid: rec.VMID, Generation: rec.Generation, SourceSha256: rec.SourceSHA256, ConfigDigest: rec.ConfigDigest,
		TrustGeneration: rec.TrustGeneration, ExecutionId: rec.ExecutionID, PreparedAtUnix: rec.PreparedAt.Unix(),
	}}, nil
}

// LoadPVEImageCatalog reads the signed image catalog and its detached
// signature (ADR 0008 D2 (a); the executor start calls it with the files
// of the release bundle and the active release roots of its durable root
// state) and loads it with PveImageCatalog.LoadSigned. Each input is read
// up to its limit (release.MaxCatalog, release.MaxSignature). An oversize
// or malformed input wraps release.ErrFormat, a signature that does not
// verify release.ErrSignature or release.ErrUntrusted, an older or
// conflicting catalog ErrPveCatalogRollback and an unusable state (or no
// state directory) ErrPveCatalogState. On every failure nothing is
// persisted, the catalog loaded before (if any) stays and an audit line is
// written; with no signed catalog loaded every signed image is
// ErrPveImageUnknown, while the local entries stay served.
func (s *Service) LoadPVEImageCatalog(roots []release.Root, catalog, sig io.Reader) error {
	cat, _, err := s.pveImageCatalog()
	if err != nil {
		err = fmt.Errorf("load image catalog: no state directory: %w", ErrPveCatalogState)
	} else {
		err = loadPveCatalogFrom(cat, roots, catalog, sig)
	}
	if err != nil {
		s.log.Warn("audit", "kind", "pve_image_catalog_refused", "reason", pveCatalogRefusal(err))
		return err
	}
	l, err := cat.CatalogListing()
	if err == nil {
		s.log.Info("audit", "kind", "pve_image_catalog_loaded", "sequence", l.Sequence, "digest", l.Digest)
	}
	return nil
}
