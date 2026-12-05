// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executorclient"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

// reconnectInterval is how often the server retries the executor
// connection while it has none.
const reconnectInterval = 5 * time.Second

// errNotConnected is returned while the server has no executor connection.
var errNotConnected = status.Error(codes.Unavailable, "executor not connected")

// lazyExecutor holds the executor client once it could be created. The
// server starts without one when the executor is not up yet (start order,
// executor restart) and connects in the background, so it never needs a
// restart of its own. It implements the parts of the client the UI and the
// login use.
type lazyExecutor struct {
	c atomic.Pointer[executorclient.Client]
}

// connect tries to create the client until it succeeds or ctx ends.
func (l *lazyExecutor) connect(ctx context.Context, o executorclient.Options, log *slog.Logger) {
	warned := false
	for {
		c, err := executorclient.New(ctx, o)
		if err == nil {
			l.c.Store(c)
			if warned {
				log.Info("executor connected")
			}
			return
		}
		if !warned {
			log.Warn("executor unreachable; retrying in the background", "error", err)
			warned = true
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(reconnectInterval):
		}
	}
}

func (l *lazyExecutor) close() {
	if c := l.c.Load(); c != nil {
		c.Close()
	}
}

func (l *lazyExecutor) GetStatus(ctx context.Context, in *pb.GetStatusRequest, opts ...grpc.CallOption) (*pb.GetStatusResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.GetStatus(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// GetBuiltinTrustStatus implements ui.BuiltinTrustProvider for the
// built-in trust banner (ADR 0007 E17).
func (l *lazyExecutor) GetBuiltinTrustStatus(ctx context.Context, in *pb.GetBuiltinTrustStatusRequest, opts ...grpc.CallOption) (*pb.GetBuiltinTrustStatusResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.GetBuiltinTrustStatus(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) BeginLogin(ctx context.Context, in *pb.BeginLoginRequest, opts ...grpc.CallOption) (*pb.BeginLoginResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.BeginLogin(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) FinishLogin(ctx context.Context, in *pb.FinishLoginRequest, opts ...grpc.CallOption) (*pb.FinishLoginResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.FinishLogin(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) BeginRegistration(ctx context.Context, in *pb.BeginRegistrationRequest, opts ...grpc.CallOption) (*pb.BeginRegistrationResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.BeginRegistration(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) FinishRegistration(ctx context.Context, in *pb.FinishRegistrationRequest, opts ...grpc.CallOption) (*pb.FinishRegistrationResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.FinishRegistration(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) BeginPrivilegedSession(ctx context.Context, in *pb.BeginPrivilegedSessionRequest, opts ...grpc.CallOption) (*pb.BeginPrivilegedSessionResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.BeginPrivilegedSession(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) CompletePrivilegedSession(ctx context.Context, in *pb.CompletePrivilegedSessionRequest, opts ...grpc.CallOption) (*pb.CompletePrivilegedSessionResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.CompletePrivilegedSession(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) ProposeRepin(ctx context.Context, in *pb.ProposeRepinRequest, opts ...grpc.CallOption) (*pb.ProposeRepinResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ProposeRepin(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) CommitRepin(ctx context.Context, in *pb.CommitRepinRequest, opts ...grpc.CallOption) (*pb.CommitRepinResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.CommitRepin(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) ProposeEnroll(ctx context.Context, in *pb.ProposeEnrollRequest, opts ...grpc.CallOption) (*pb.ProposeEnrollResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ProposeEnroll(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) ProposeGuestJoin(ctx context.Context, in *pb.ProposeGuestJoinRequest, opts ...grpc.CallOption) (*pb.ProposeGuestJoinResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ProposeGuestJoin(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) CommitGuestJoin(ctx context.Context, in *pb.CommitGuestJoinRequest, opts ...grpc.CallOption) (*pb.CommitGuestJoinResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.CommitGuestJoin(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// ProposePVEGuestProvision passes a guest provisioning proposal through
// (ADR 0008 section 3; the PV-08 deploy wizard is its caller).
func (l *lazyExecutor) ProposePVEGuestProvision(ctx context.Context, in *pb.ProposePVEGuestProvisionRequest, opts ...grpc.CallOption) (*pb.ProposePVEGuestProvisionResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ProposePVEGuestProvision(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// CommitPVEGuestProvision passes the run of an approved guest provisioning
// through; the executor checks the approved permit.
func (l *lazyExecutor) CommitPVEGuestProvision(ctx context.Context, in *pb.CommitPVEGuestProvisionRequest, opts ...grpc.CallOption) (*pb.CommitPVEGuestProvisionResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.CommitPVEGuestProvision(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// ProposePVEImagePrepare passes an image preparation proposal through (ADR
// 0008 amendment 2, PV-03g). The executor resolves the catalog image and sets
// the risk; the approval stays with the user.
func (l *lazyExecutor) ProposePVEImagePrepare(ctx context.Context, in *pb.ProposePVEImagePrepareRequest, opts ...grpc.CallOption) (*pb.ProposePVEImagePrepareResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ProposePVEImagePrepare(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// CommitPVEImagePrepare passes the run of an approved image preparation
// through. The server checks only that the spec and the execution digest are
// present (checkImageCommitInput) before it sends anything; the executor's
// permit check decides whether the digest approves this exact run. The server
// never approves.
func (l *lazyExecutor) CommitPVEImagePrepare(ctx context.Context, in *pb.CommitPVEImagePrepareRequest, opts ...grpc.CallOption) (*pb.CommitPVEImagePrepareResponse, error) {
	if err := checkImageCommitInput(in); err != nil {
		return nil, err
	}
	if c := l.c.Load(); c != nil {
		return c.CommitPVEImagePrepare(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// ListPVEImages passes the image catalog and template read through
// (read-only).
func (l *lazyExecutor) ListPVEImages(ctx context.Context, in *pb.ListPVEImagesRequest, opts ...grpc.CallOption) (*pb.ListPVEImagesResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ListPVEImages(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// ProposePVEGuestPower passes a typed guest power proposal through (ADR
// 0006 P2-01; the chart's Power section is its caller). The executor binds
// the guest and sets the risk.
func (l *lazyExecutor) ProposePVEGuestPower(ctx context.Context, in *pb.ProposePVEGuestPowerRequest, opts ...grpc.CallOption) (*pb.ProposePVEGuestPowerResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ProposePVEGuestPower(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// CommitPVEGuestPower passes the run of an approved guest power action
// through (decision WA-05 variant (a)); the executor checks the approved
// permit.
func (l *lazyExecutor) CommitPVEGuestPower(ctx context.Context, in *pb.CommitPVEGuestPowerRequest, opts ...grpc.CallOption) (*pb.CommitPVEGuestPowerResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.CommitPVEGuestPower(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// ProposePVEGuestSnapshot passes a typed guest snapshot proposal through
// (ADR 0006 P2-01; the snapshot page is its caller). The executor binds
// the disk set or the exact snapshot and sets the risk.
func (l *lazyExecutor) ProposePVEGuestSnapshot(ctx context.Context, in *pb.ProposePVEGuestSnapshotRequest, opts ...grpc.CallOption) (*pb.ProposePVEGuestSnapshotResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ProposePVEGuestSnapshot(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// CommitPVEGuestSnapshot passes the run of an approved guest snapshot
// action through (decision WA-05 variant (a)); the executor checks the
// approved permit.
func (l *lazyExecutor) CommitPVEGuestSnapshot(ctx context.Context, in *pb.CommitPVEGuestSnapshotRequest, opts ...grpc.CallOption) (*pb.CommitPVEGuestSnapshotResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.CommitPVEGuestSnapshot(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) CommitEnroll(ctx context.Context, in *pb.CommitEnrollRequest, opts ...grpc.CallOption) (*pb.CommitEnrollResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.CommitEnroll(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) ListHostKeys(ctx context.Context, in *pb.ListHostKeysRequest, opts ...grpc.CallOption) (*pb.ListHostKeysResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ListHostKeys(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) ListWebAuthnCredentials(ctx context.Context, in *pb.ListWebAuthnCredentialsRequest, opts ...grpc.CallOption) (*pb.ListWebAuthnCredentialsResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ListWebAuthnCredentials(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) GetTOTPStatus(ctx context.Context, in *pb.GetTOTPStatusRequest, opts ...grpc.CallOption) (*pb.GetTOTPStatusResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.GetTOTPStatus(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) Lock(ctx context.Context, in *pb.LockRequest, opts ...grpc.CallOption) (*pb.LockResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.Lock(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) CheckCredential(ctx context.Context, in *pb.CheckCredentialRequest, opts ...grpc.CallOption) (*pb.CheckCredentialResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.CheckCredential(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) RecoveryLogin(ctx context.Context, in *pb.RecoveryLoginRequest, opts ...grpc.CallOption) (*pb.RecoveryLoginResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.RecoveryLogin(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) ProposeExecution(ctx context.Context, in *pb.ProposeExecutionRequest, opts ...grpc.CallOption) (*pb.ProposeExecutionResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ProposeExecution(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) SubmitAssertion(ctx context.Context, in *pb.SubmitAssertionRequest, opts ...grpc.CallOption) (*pb.SubmitAssertionResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.SubmitAssertion(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) GetPermitState(ctx context.Context, in *pb.GetPermitStateRequest, opts ...grpc.CallOption) (*pb.GetPermitStateResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.GetPermitState(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// RejectPending makes lazyExecutor an executions.Rejecter, so the operations
// overview can reject a pending proposal (spec 07 v29-07-01). The executor
// refuses it for the server role unless a privileged session is open.
func (l *lazyExecutor) RejectPending(ctx context.Context, in *pb.RejectPendingRequest, opts ...grpc.CallOption) (*pb.RejectPendingResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.RejectPending(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) RunAttached(ctx context.Context, in *pb.RunAttachedRequest, opts ...grpc.CallOption) (*pb.RunAttachedResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.RunAttached(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) StartDurable(ctx context.Context, in *pb.StartDurableRequest, opts ...grpc.CallOption) (*pb.StartDurableResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.StartDurable(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) GetRun(ctx context.Context, in *pb.GetRunRequest, opts ...grpc.CallOption) (*pb.GetRunResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.GetRun(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) BeginGate(ctx context.Context, in *pb.BeginGateRequest, opts ...grpc.CallOption) (*pb.BeginGateResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.BeginGate(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) CommitGate(ctx context.Context, in *pb.CommitGateRequest, opts ...grpc.CallOption) (*pb.CommitGateResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.CommitGate(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) AbortRollout(ctx context.Context, in *pb.AbortRolloutRequest, opts ...grpc.CallOption) (*pb.AbortRolloutResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.AbortRollout(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) GetRollout(ctx context.Context, in *pb.GetRolloutRequest, opts ...grpc.CallOption) (*pb.GetRolloutResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.GetRollout(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) ProposeScheduleGrant(ctx context.Context, in *pb.ProposeScheduleGrantRequest, opts ...grpc.CallOption) (*pb.ProposeScheduleGrantResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ProposeScheduleGrant(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) CommitScheduleGrant(ctx context.Context, in *pb.CommitScheduleGrantRequest, opts ...grpc.CallOption) (*pb.CommitScheduleGrantResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.CommitScheduleGrant(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) RevokeScheduleGrant(ctx context.Context, in *pb.RevokeScheduleGrantRequest, opts ...grpc.CallOption) (*pb.RevokeScheduleGrantResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.RevokeScheduleGrant(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) RunScheduled(ctx context.Context, in *pb.RunScheduledRequest, opts ...grpc.CallOption) (*pb.RunScheduledResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.RunScheduled(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) ListScheduleGrants(ctx context.Context, in *pb.ListScheduleGrantsRequest, opts ...grpc.CallOption) (*pb.ListScheduleGrantsResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ListScheduleGrants(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) BeginTrustArtifact(ctx context.Context, in *pb.BeginTrustArtifactRequest, opts ...grpc.CallOption) (*pb.BeginTrustArtifactResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.BeginTrustArtifact(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) CommitTrustArtifact(ctx context.Context, in *pb.CommitTrustArtifactRequest, opts ...grpc.CallOption) (*pb.CommitTrustArtifactResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.CommitTrustArtifact(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) GetArtifactTrust(ctx context.Context, in *pb.GetArtifactTrustRequest, opts ...grpc.CallOption) (*pb.GetArtifactTrustResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.GetArtifactTrust(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) RegisterModule(ctx context.Context, in *pb.RegisterModuleRequest, opts ...grpc.CallOption) (*pb.RegisterModuleResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.RegisterModule(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) ListEvents(ctx context.Context, in *pb.ListEventsRequest, opts ...grpc.CallOption) (*pb.ListEventsResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ListEvents(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) ProbePVERemote(ctx context.Context, in *pb.ProbePVERemoteRequest, opts ...grpc.CallOption) (*pb.ProbePVERemoteResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ProbePVERemote(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) AddPVERemote(ctx context.Context, in *pb.AddPVERemoteRequest, opts ...grpc.CallOption) (*pb.AddPVERemoteResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.AddPVERemote(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) RotatePVEToken(ctx context.Context, in *pb.RotatePVETokenRequest, opts ...grpc.CallOption) (*pb.RotatePVETokenResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.RotatePVEToken(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) RemovePVERemote(ctx context.Context, in *pb.RemovePVERemoteRequest, opts ...grpc.CallOption) (*pb.RemovePVERemoteResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.RemovePVERemote(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) ListPVERemotes(ctx context.Context, in *pb.ListPVERemotesRequest, opts ...grpc.CallOption) (*pb.ListPVERemotesResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ListPVERemotes(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) ProposePVERepin(ctx context.Context, in *pb.ProposePVERepinRequest, opts ...grpc.CallOption) (*pb.ProposePVERepinResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ProposePVERepin(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) CommitPVERepin(ctx context.Context, in *pb.CommitPVERepinRequest, opts ...grpc.CallOption) (*pb.CommitPVERepinResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.CommitPVERepin(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// ListReadGrants and RevokeReadGrant back the lease pages (ADR 0007 E06).
// executions.Service reaches them through a type assertion, so a missing
// method here would silently disable the pages in the real binary.
func (l *lazyExecutor) ListReadGrants(ctx context.Context, in *pb.ListReadGrantsRequest, opts ...grpc.CallOption) (*pb.ListReadGrantsResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ListReadGrants(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) RevokeReadGrant(ctx context.Context, in *pb.RevokeReadGrantRequest, opts ...grpc.CallOption) (*pb.RevokeReadGrantResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.RevokeReadGrant(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// ListPrivateRegistries and ReadPrivateRegistry back the private registry
// reads (ADR 0006, cu06 part 1, G13; registry_reads.go): metadata without
// credentials and typed reads the executor authorizes against a registry
// read lease. Both are server-role methods.
func (l *lazyExecutor) ListPrivateRegistries(ctx context.Context, in *pb.ListPrivateRegistriesRequest, opts ...grpc.CallOption) (*pb.ListPrivateRegistriesResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ListPrivateRegistries(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) ReadPrivateRegistry(ctx context.Context, in *pb.ReadPrivateRegistryRequest, opts ...grpc.CallOption) (*pb.ReadPrivateRegistryResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ReadPrivateRegistry(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// ProposeReadGrant and CommitReadGrant back the lease forms (ADR 0007 E06).
// executions.Service reaches them through a type assertion, like the two
// methods above.
func (l *lazyExecutor) ProposeReadGrant(ctx context.Context, in *pb.ProposeReadGrantRequest, opts ...grpc.CallOption) (*pb.ProposeReadGrantResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ProposeReadGrant(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) CommitReadGrant(ctx context.Context, in *pb.CommitReadGrantRequest, opts ...grpc.CallOption) (*pb.CommitReadGrantResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.CommitReadGrant(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// RunReadGrant backs the live chart's SSH telemetry reads (ADR 0006
// P1-26/P1-37); the executor re-authorizes every run against its grant.
func (l *lazyExecutor) RunReadGrant(ctx context.Context, in *pb.RunReadGrantRequest, opts ...grpc.CallOption) (*pb.RunReadGrantResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.RunReadGrant(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// ListContainerRecreations and ResolveContainerRecreation back the
// container rollback and resolve controls (ADR 0006 P2-04/P2-05, cu03,
// cu04). The executor answers the list with sanitized rows and refuses a
// resolve without its privileged session. The recovery plan RPCs are
// admin only in the executor's role table, so the server has no
// pass-through for them.
func (l *lazyExecutor) ListContainerRecreations(ctx context.Context, in *pb.ListContainerRecreationsRequest, opts ...grpc.CallOption) (*pb.ListContainerRecreationsResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ListContainerRecreations(ctx, in, opts...)
	}
	return nil, errNotConnected
}

func (l *lazyExecutor) ResolveContainerRecreation(ctx context.Context, in *pb.ResolveContainerRecreationRequest, opts ...grpc.CallOption) (*pb.ResolveContainerRecreationResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ResolveContainerRecreation(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// GetSSHPublicKey backs the credential binding of host read lease
// proposals (ADR 0007 E06): executions.Service reads the executor's SSH
// key fingerprint by type assertion, so a missing method here would make
// every proposal for an SSH host fail before any RPC.
func (l *lazyExecutor) GetSSHPublicKey(ctx context.Context, in *pb.GetSSHPublicKeyRequest, opts ...grpc.CallOption) (*pb.GetSSHPublicKeyResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.GetSSHPublicKey(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// SendBaselineList streams a host's approved I2 baseline list to the
// executor for its digest comparison (integrity_baseline.go). Without a
// connection it fails with errNotConnected, which the caller treats as
// "not available", never as a mismatch.
func (l *lazyExecutor) SendBaselineList(ctx context.Context, h *pb.CompareBaselineListHeader, mounts []*pb.BaselineListMount, entries executorclient.BaselineListEntries) (pb.BaselineDigestComparison, error) {
	if c := l.c.Load(); c != nil {
		return c.SendBaselineList(ctx, h, mounts, entries)
	}
	return pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_UNSPECIFIED, errNotConnected
}
