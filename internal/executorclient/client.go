// SPDX-License-Identifier: AGPL-3.0-or-later

// Package executorclient is the typed gRPC client nebula-server uses to
// talk to nebula-executor over the SO_PEERCRED Unix socket.
//
// The client dials only through peercred.DialVerified, so a socket planted
// by another user is never talked to. Every call has a per-call timeout,
// and every failure is returned as a typed *Error that callers branch on
// with errors.Is.
package executorclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executor"
	"github.com/nebula-operation-station/nebula-operation-station/internal/peercred"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

// Per-call timeouts.
const (
	// DefaultCallTimeout bounds every call except AuthorizeRun.
	DefaultCallTimeout = 10 * time.Second
	// AuthorizeRunCallTimeout bounds AuthorizeRun, which hashes artifacts of
	// up to permit.MaxArtifactSize.
	AuthorizeRunCallTimeout = 60 * time.Second
)

// Options configure a Client.
type Options struct {
	// SocketPath is the executor's Unix domain socket (absolute path).
	SocketPath string
	// ExecutorUser is the OS user the executor runs as. The socket must be
	// served by this user's UID; any other UID is refused.
	ExecutorUser string
	// DefaultTimeout bounds every call except AuthorizeRun. Zero means
	// DefaultCallTimeout.
	DefaultTimeout time.Duration
	// AuthorizeRunTimeout bounds AuthorizeRun. Zero means
	// AuthorizeRunCallTimeout.
	AuthorizeRunTimeout time.Duration
}

// Client is a typed executor client. It implements pb.ExecutorServiceClient
// and is safe for concurrent use.
type Client struct {
	cc  *grpc.ClientConn
	rpc pb.ExecutorServiceClient

	defaultTimeout   time.Duration
	authorizeTimeout time.Duration
}

// New creates a Client and verifies the connection: the socket must exist,
// be served by the configured executor user, and answer GetStatus.
func New(ctx context.Context, o Options) (*Client, error) {
	return newClient(ctx, o, probeGetStatus)
}

// NewPVECollector creates a Client for a collector-only UID. It verifies the
// executor's peer UID and probes ListPVERemotes instead of GetStatus. An
// Unimplemented response is accepted while the PVE handlers await wiring.
func NewPVECollector(ctx context.Context, o Options) (*Client, error) {
	return newClient(ctx, o, probePVERemotes)
}

// NewNetDevCollector creates a Client for the netdev-collector UID. It
// verifies the executor's peer UID and probes ListNetDevices instead of
// GetStatus, which that role may not call. Unimplemented is refused: the
// executor wires ListNetDevices, so that answer means a wrong peer.
func NewNetDevCollector(ctx context.Context, o Options) (*Client, error) {
	return newClient(ctx, o, probeNetDevices)
}

// probe is the call that verifies a new connection.
type probe int

const (
	// probeGetStatus is the probe of New: only the server and admin roles
	// may call GetStatus.
	probeGetStatus probe = iota
	// probePVERemotes is the probe of NewPVECollector.
	probePVERemotes
	// probeNetDevices is the probe of NewNetDevCollector.
	probeNetDevices
)

func newClient(ctx context.Context, o Options, pr probe) (*Client, error) {
	if o.SocketPath == "" {
		return nil, errors.New("executorclient: SocketPath is required")
	}
	if !filepath.IsAbs(o.SocketPath) {
		return nil, fmt.Errorf("executorclient: SocketPath %q must be an absolute path", o.SocketPath)
	}
	if o.ExecutorUser == "" {
		return nil, errors.New("executorclient: ExecutorUser is required")
	}
	wantUID, err := peercred.LookupUID(o.ExecutorUser)
	if err != nil {
		return nil, fmt.Errorf("executorclient: resolve executor user %q: %w", o.ExecutorUser, err)
	}
	if o.DefaultTimeout <= 0 {
		o.DefaultTimeout = DefaultCallTimeout
	}
	if o.AuthorizeRunTimeout <= 0 {
		o.AuthorizeRunTimeout = AuthorizeRunCallTimeout
	}

	// The dialer is the only place that touches the socket: it dials the
	// configured path and refuses a socket served by another UID. The
	// address argument is the resolver endpoint, not the socket path, so it
	// is ignored here (same pattern as cmd/nebula-server).
	conn, err := grpc.NewClient("passthrough:///executor",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return peercred.DialVerified(ctx, o.SocketPath, wantUID)
		}),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallSendMsgSize(executor.MaxMessageSize),
			grpc.MaxCallRecvMsgSize(executor.MaxResponseSize)))
	if err != nil {
		return nil, fmt.Errorf("executorclient: %w", err)
	}
	c := &Client{
		cc:               conn,
		rpc:              pb.NewExecutorServiceClient(conn),
		defaultTimeout:   o.DefaultTimeout,
		authorizeTimeout: o.AuthorizeRunTimeout,
	}
	switch pr {
	case probePVERemotes:
		_, err = c.ListPVERemotes(ctx, &pb.ListPVERemotesRequest{})
	case probeNetDevices:
		_, err = c.ListNetDevices(ctx, &pb.ListNetDevicesRequest{})
	default:
		_, err = c.GetStatus(ctx, &pb.GetStatusRequest{})
	}
	// Only the PVE probe tolerates Unimplemented: its handlers are not wired
	// yet. The netdev probe is wired, so Unimplemented there means a wrong
	// or outdated peer and must be refused.
	if pr == probePVERemotes && status.Code(err) == codes.Unimplemented {
		err = nil
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("executorclient: verify executor at %s: %w", o.SocketPath, err)
	}
	return c, nil
}

// Close closes the connection to the executor.
func (c *Client) Close() error { return c.cc.Close() }

// The methods below implement pb.ExecutorServiceClient. Each call gets a
// per-call timeout (DefaultTimeout, or AuthorizeRunTimeout for AuthorizeRun)
// and its failure is converted to a typed *Error.

// GetStatus returns the executor's state.
func (c *Client) GetStatus(ctx context.Context, in *pb.GetStatusRequest, opts ...grpc.CallOption) (*pb.GetStatusResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.GetStatus(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// Unlock decrypts the vault with the given passphrase.
func (c *Client) Unlock(ctx context.Context, in *pb.UnlockRequest, opts ...grpc.CallOption) (*pb.UnlockResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.Unlock(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// BeginPrivilegedSession starts a privileged session and returns the
// WebAuthn challenge.
func (c *Client) BeginPrivilegedSession(ctx context.Context, in *pb.BeginPrivilegedSessionRequest, opts ...grpc.CallOption) (*pb.BeginPrivilegedSessionResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.BeginPrivilegedSession(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// CompletePrivilegedSession verifies the WebAuthn assertion and opens the
// session.
func (c *Client) CompletePrivilegedSession(ctx context.Context, in *pb.CompletePrivilegedSessionRequest, opts ...grpc.CallOption) (*pb.CompletePrivilegedSessionResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.CompletePrivilegedSession(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ProposeExecution stores an execution request and returns the permit
// digest and, for medium and high risk, the approval challenge.
func (c *Client) ProposeExecution(ctx context.Context, in *pb.ProposeExecutionRequest, opts ...grpc.CallOption) (*pb.ProposeExecutionResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ProposeExecution(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// SubmitAssertion approves a proposed execution with a WebAuthn assertion.
func (c *Client) SubmitAssertion(ctx context.Context, in *pb.SubmitAssertionRequest, opts ...grpc.CallOption) (*pb.SubmitAssertionResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.SubmitAssertion(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// AuthorizeRun verifies a single run against its permit. It uses the
// AuthorizeRun timeout because it hashes the full artifact.
func (c *Client) AuthorizeRun(ctx context.Context, in *pb.AuthorizeRunRequest, opts ...grpc.CallOption) (*pb.AuthorizeRunResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.authorizeTimeout)
	defer cancel()
	resp, err := c.rpc.AuthorizeRun(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// Lock re-encrypts and drops the vault keys.
func (c *Client) Lock(ctx context.Context, in *pb.LockRequest, opts ...grpc.CallOption) (*pb.LockResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.Lock(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ListPending lists executions that still need an approval.
func (c *Client) ListPending(ctx context.Context, in *pb.ListPendingRequest, opts ...grpc.CallOption) (*pb.ListPendingResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ListPending(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ApproveCLI approves a pending execution from the CLI (hardened mode).
func (c *Client) ApproveCLI(ctx context.Context, in *pb.ApproveCLIRequest, opts ...grpc.CallOption) (*pb.ApproveCLIResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ApproveCLI(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// GetPermitState returns the state of the live permit for the execution
// digest (read-only; UNSPECIFIED when there is no live permit).
func (c *Client) GetPermitState(ctx context.Context, in *pb.GetPermitStateRequest, opts ...grpc.CallOption) (*pb.GetPermitStateResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.GetPermitState(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// RejectPending rejects a pending execution permit or batch plan (ADR 0007
// amendment R1-R7). Role: server (with relayed_user), admin.
func (c *Client) RejectPending(ctx context.Context, in *pb.RejectPendingRequest, opts ...grpc.CallOption) (*pb.RejectPendingResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.RejectPending(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ListPVERemotes lists the registered PVE remotes with their nonsecret
// metadata (ADR 0006). Role: server, admin, pve-collector.
func (c *Client) ListPVERemotes(ctx context.Context, in *pb.ListPVERemotesRequest, opts ...grpc.CallOption) (*pb.ListPVERemotesResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ListPVERemotes(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ReadPVE performs one typed PVE read against one remote and returns a
// pvecontract-shaped observation page (ADR 0006). Role: admin,
// pve-collector. The server never calls this: the server writes poll
// requests to the spool and the pve-collector schedules the reads.
func (c *Client) ReadPVE(ctx context.Context, in *pb.ReadPVERequest, opts ...grpc.CallOption) (*pb.ReadPVEResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ReadPVE(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ProbePVERemote probes PVE endpoints without credentials (admin role).
func (c *Client) ProbePVERemote(ctx context.Context, in *pb.ProbePVERemoteRequest, opts ...grpc.CallOption) (*pb.ProbePVERemoteResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ProbePVERemote(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// AddPVERemote registers a PVE remote (admin role).
func (c *Client) AddPVERemote(ctx context.Context, in *pb.AddPVERemoteRequest, opts ...grpc.CallOption) (*pb.AddPVERemoteResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.AddPVERemote(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// RotatePVEToken replaces a PVE remote token (admin role).
func (c *Client) RotatePVEToken(ctx context.Context, in *pb.RotatePVETokenRequest, opts ...grpc.CallOption) (*pb.RotatePVETokenResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.RotatePVEToken(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// RemovePVERemote removes a PVE remote (admin role).
func (c *Client) RemovePVERemote(ctx context.Context, in *pb.RemovePVERemoteRequest, opts ...grpc.CallOption) (*pb.RemovePVERemoteResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.RemovePVERemote(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ListPVEAdminRemotes lists PVE remote administration metadata (admin role).
func (c *Client) ListPVEAdminRemotes(ctx context.Context, in *pb.ListPVEAdminRemotesRequest, opts ...grpc.CallOption) (*pb.ListPVEAdminRemotesResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ListPVEAdminRemotes(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// SetPVERemoteSite records where a PVE remote is (admin role).
func (c *Client) SetPVERemoteSite(ctx context.Context, in *pb.SetPVERemoteSiteRequest, opts ...grpc.CallOption) (*pb.SetPVERemoteSiteResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.SetPVERemoteSite(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ProposePVERepin proposes a PVE remote trust change (admin role).
func (c *Client) ProposePVERepin(ctx context.Context, in *pb.ProposePVERepinRequest, opts ...grpc.CallOption) (*pb.ProposePVERepinResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ProposePVERepin(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// CommitPVERepin commits an approved PVE remote trust change (admin role).
func (c *Client) CommitPVERepin(ctx context.Context, in *pb.CommitPVERepinRequest, opts ...grpc.CallOption) (*pb.CommitPVERepinResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.CommitPVERepin(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// The risk-data methods below are admin-only on the executor (H01); the
// server's UID is denied. They exist so that Client implements the full
// generated interface.

// TrustArtifact trusts an artifact at a declared risk (admin role only).
func (c *Client) TrustArtifact(ctx context.Context, in *pb.TrustArtifactRequest, opts ...grpc.CallOption) (*pb.TrustArtifactResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.authorizeTimeout)
	defer cancel()
	resp, err := c.rpc.TrustArtifact(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// UntrustArtifact withdraws trust (admin role only).
func (c *Client) UntrustArtifact(ctx context.Context, in *pb.UntrustArtifactRequest, opts ...grpc.CallOption) (*pb.UntrustArtifactResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.UntrustArtifact(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ListTrustedArtifacts lists trusted artifacts (admin role only).
func (c *Client) ListTrustedArtifacts(ctx context.Context, in *pb.ListTrustedArtifactsRequest, opts ...grpc.CallOption) (*pb.ListTrustedArtifactsResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ListTrustedArtifacts(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// SetHostCriticality sets or clears a host's criticality (admin role only).
func (c *Client) SetHostCriticality(ctx context.Context, in *pb.SetHostCriticalityRequest, opts ...grpc.CallOption) (*pb.SetHostCriticalityResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.SetHostCriticality(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ListHostCriticality lists host criticality records (admin role only).
func (c *Client) ListHostCriticality(ctx context.Context, in *pb.ListHostCriticalityRequest, opts ...grpc.CallOption) (*pb.ListHostCriticalityResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ListHostCriticality(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// CreateRegistrationCode: Creates a one-time registration code (admin role only).
func (c *Client) CreateRegistrationCode(ctx context.Context, in *pb.CreateRegistrationCodeRequest, opts ...grpc.CallOption) (*pb.CreateRegistrationCodeResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.CreateRegistrationCode(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// BeginRegistration: Starts a WebAuthn registration.
func (c *Client) BeginRegistration(ctx context.Context, in *pb.BeginRegistrationRequest, opts ...grpc.CallOption) (*pb.BeginRegistrationResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.BeginRegistration(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// FinishRegistration: Completes a WebAuthn registration.
func (c *Client) FinishRegistration(ctx context.Context, in *pb.FinishRegistrationRequest, opts ...grpc.CallOption) (*pb.FinishRegistrationResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.FinishRegistration(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ListWebAuthnCredentials: Lists registered credentials (admin role only).
func (c *Client) ListWebAuthnCredentials(ctx context.Context, in *pb.ListWebAuthnCredentialsRequest, opts ...grpc.CallOption) (*pb.ListWebAuthnCredentialsResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ListWebAuthnCredentials(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// RemoveWebAuthnCredential: Removes a credential and locks the executor (admin role only).
func (c *Client) RemoveWebAuthnCredential(ctx context.Context, in *pb.RemoveWebAuthnCredentialRequest, opts ...grpc.CallOption) (*pb.RemoveWebAuthnCredentialResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.RemoveWebAuthnCredential(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ProbeHostKey: Reads a host key for enrollment (admin role only).
func (c *Client) ProbeHostKey(ctx context.Context, in *pb.ProbeHostKeyRequest, opts ...grpc.CallOption) (*pb.ProbeHostKeyResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ProbeHostKey(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// PinHostKey: Pins a host key (admin role only).
func (c *Client) PinHostKey(ctx context.Context, in *pb.PinHostKeyRequest, opts ...grpc.CallOption) (*pb.PinHostKeyResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.PinHostKey(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// UnpinHostKey: Removes a host key pin (admin role only).
func (c *Client) UnpinHostKey(ctx context.Context, in *pb.UnpinHostKeyRequest, opts ...grpc.CallOption) (*pb.UnpinHostKeyResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.UnpinHostKey(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ListHostKeys: Lists the pinned host keys.
func (c *Client) ListHostKeys(ctx context.Context, in *pb.ListHostKeysRequest, opts ...grpc.CallOption) (*pb.ListHostKeysResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ListHostKeys(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ProposeRepin: Proposes re-pinning a blocked host (server role only).
func (c *Client) ProposeRepin(ctx context.Context, in *pb.ProposeRepinRequest, opts ...grpc.CallOption) (*pb.ProposeRepinResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ProposeRepin(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// CommitRepin: Carries out an approved re-pin (server role only). It
// probes the host, so it gets a longer timeout.
func (c *Client) CommitRepin(ctx context.Context, in *pb.CommitRepinRequest, opts ...grpc.CallOption) (*pb.CommitRepinResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout+30*time.Second)
	defer cancel()
	resp, err := c.rpc.CommitRepin(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ProposeEnroll: Reads host keys and proposes a bulk enrollment (server
// role only). It probes up to 50 hosts, so it gets a longer timeout.
func (c *Client) ProposeEnroll(ctx context.Context, in *pb.ProposeEnrollRequest, opts ...grpc.CallOption) (*pb.ProposeEnrollResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout+2*time.Minute)
	defer cancel()
	resp, err := c.rpc.ProposeEnroll(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// CommitEnroll: Pins the hosts of an approved enrollment (server role only).
func (c *Client) CommitEnroll(ctx context.Context, in *pb.CommitEnrollRequest, opts ...grpc.CallOption) (*pb.CommitEnrollResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout+5*time.Minute)
	defer cancel()
	resp, err := c.rpc.CommitEnroll(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ProposeGuestJoin: Proposes the enrollment of a provisioned PVE guest
// (server role only). It probes one endpoint and may read the guest agent,
// so it gets the enrollment timeout.
func (c *Client) ProposeGuestJoin(ctx context.Context, in *pb.ProposeGuestJoinRequest, opts ...grpc.CallOption) (*pb.ProposeGuestJoinResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout+2*time.Minute)
	defer cancel()
	resp, err := c.rpc.ProposeGuestJoin(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// CommitGuestJoin: Pins the host key of an approved guest join (server
// role only).
func (c *Client) CommitGuestJoin(ctx context.Context, in *pb.CommitGuestJoinRequest, opts ...grpc.CallOption) (*pb.CommitGuestJoinResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout+2*time.Minute)
	defer cancel()
	resp, err := c.rpc.CommitGuestJoin(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// TestConnection: Tests the SSH connection to a pinned host (admin role only).
func (c *Client) TestConnection(ctx context.Context, in *pb.TestConnectionRequest, opts ...grpc.CallOption) (*pb.TestConnectionResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.TestConnection(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// BeginLogin: Starts a web login (server role).
func (c *Client) BeginLogin(ctx context.Context, in *pb.BeginLoginRequest, opts ...grpc.CallOption) (*pb.BeginLoginResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.BeginLogin(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// FinishLogin: Completes a web login (server role).
func (c *Client) FinishLogin(ctx context.Context, in *pb.FinishLoginRequest, opts ...grpc.CallOption) (*pb.FinishLoginResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.FinishLogin(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// CheckCredential: Reports whether a credential is still registered (server role).
func (c *Client) CheckCredential(ctx context.Context, in *pb.CheckCredentialRequest, opts ...grpc.CallOption) (*pb.CheckCredentialResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.CheckCredential(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// BeginTOTPSetup: Creates a new TOTP recovery secret (admin role only).
func (c *Client) BeginTOTPSetup(ctx context.Context, in *pb.BeginTOTPSetupRequest, opts ...grpc.CallOption) (*pb.BeginTOTPSetupResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.BeginTOTPSetup(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ConfirmTOTPSetup: Activates the TOTP secret (admin role only).
func (c *Client) ConfirmTOTPSetup(ctx context.Context, in *pb.ConfirmTOTPSetupRequest, opts ...grpc.CallOption) (*pb.ConfirmTOTPSetupResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ConfirmTOTPSetup(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// RemoveTOTP: Removes the TOTP secret (admin role only).
func (c *Client) RemoveTOTP(ctx context.Context, in *pb.RemoveTOTPRequest, opts ...grpc.CallOption) (*pb.RemoveTOTPResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.RemoveTOTP(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// GetTOTPStatus: Reports the TOTP and recovery state (admin role only).
func (c *Client) GetTOTPStatus(ctx context.Context, in *pb.GetTOTPStatusRequest, opts ...grpc.CallOption) (*pb.GetTOTPStatusResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.GetTOTPStatus(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// RecoveryLogin: Verifies a TOTP recovery code (server role).
func (c *Client) RecoveryLogin(ctx context.Context, in *pb.RecoveryLoginRequest, opts ...grpc.CallOption) (*pb.RecoveryLoginResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.RecoveryLogin(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// FinishRecovery: Ends a pending recovery (admin role only).
func (c *Client) FinishRecovery(ctx context.Context, in *pb.FinishRecoveryRequest, opts ...grpc.CallOption) (*pb.FinishRecoveryResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.FinishRecovery(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// GetSSHPublicKey: Returns a loaded SSH public key (admin role only).
func (c *Client) GetSSHPublicKey(ctx context.Context, in *pb.GetSSHPublicKeyRequest, opts ...grpc.CallOption) (*pb.GetSSHPublicKeyResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.GetSSHPublicKey(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// InitVault: Creates the vault (admin role only).
func (c *Client) InitVault(ctx context.Context, in *pb.InitVaultRequest, opts ...grpc.CallOption) (*pb.InitVaultResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.InitVault(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// SetSecret: Stores a vault secret (admin role only).
func (c *Client) SetSecret(ctx context.Context, in *pb.SetSecretRequest, opts ...grpc.CallOption) (*pb.SetSecretResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.SetSecret(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ListSecrets: Lists vault secret IDs (admin role only).
func (c *Client) ListSecrets(ctx context.Context, in *pb.ListSecretsRequest, opts ...grpc.CallOption) (*pb.ListSecretsResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ListSecrets(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// DeleteSecret: Deletes a vault secret (admin role only).
func (c *Client) DeleteSecret(ctx context.Context, in *pb.DeleteSecretRequest, opts ...grpc.CallOption) (*pb.DeleteSecretResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.DeleteSecret(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// RunAttached: Runs one authorized host run attached (server role). The
// call may take the run's timeout plus connection time.
func (c *Client) RunAttached(ctx context.Context, in *pb.RunAttachedRequest, opts ...grpc.CallOption) (*pb.RunAttachedResponse, error) {
	t := time.Duration(in.GetTimeoutSeconds()) * time.Second
	if t <= 0 || t > 10*time.Minute {
		t = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, t+time.Minute)
	defer cancel()
	resp, err := c.rpc.RunAttached(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// StartDurable: Starts one authorized host run as a durable job (server role).
func (c *Client) StartDurable(ctx context.Context, in *pb.StartDurableRequest, opts ...grpc.CallOption) (*pb.StartDurableResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	resp, err := c.rpc.StartDurable(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// GetRun: The state of a durable run (server role).
func (c *Client) GetRun(ctx context.Context, in *pb.GetRunRequest, opts ...grpc.CallOption) (*pb.GetRunResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.GetRun(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// BeginGate: Checks a gate and returns what it needs (server role).
func (c *Client) BeginGate(ctx context.Context, in *pb.BeginGateRequest, opts ...grpc.CallOption) (*pb.BeginGateResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.BeginGate(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// CommitGate: Applies a gate (server role).
func (c *Client) CommitGate(ctx context.Context, in *pb.CommitGateRequest, opts ...grpc.CallOption) (*pb.CommitGateResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.CommitGate(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// AbortRollout: Stops a rollout (server role).
func (c *Client) AbortRollout(ctx context.Context, in *pb.AbortRolloutRequest, opts ...grpc.CallOption) (*pb.AbortRolloutResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.AbortRollout(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// GetRollout: The executor's view of a rollout (server and admin roles).
func (c *Client) GetRollout(ctx context.Context, in *pb.GetRolloutRequest, opts ...grpc.CallOption) (*pb.GetRolloutResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.GetRollout(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ApproveGateCLI: Hardened gate path (admin role).
func (c *Client) ApproveGateCLI(ctx context.Context, in *pb.ApproveGateCLIRequest, opts ...grpc.CallOption) (*pb.ApproveGateCLIResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ApproveGateCLI(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ProposeScheduleGrant: Checks a schedule grant document (server role).
func (c *Client) ProposeScheduleGrant(ctx context.Context, in *pb.ProposeScheduleGrantRequest, opts ...grpc.CallOption) (*pb.ProposeScheduleGrantResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ProposeScheduleGrant(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// CommitScheduleGrant: Approves a schedule grant (server role).
func (c *Client) CommitScheduleGrant(ctx context.Context, in *pb.CommitScheduleGrantRequest, opts ...grpc.CallOption) (*pb.CommitScheduleGrantResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.CommitScheduleGrant(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ListPendingScheduleGrants: Proposed schedule grants (admin role).
func (c *Client) ListPendingScheduleGrants(ctx context.Context, in *pb.ListPendingScheduleGrantsRequest, opts ...grpc.CallOption) (*pb.ListPendingScheduleGrantsResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ListPendingScheduleGrants(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ApproveScheduleGrantCLI: Hardened grant approval (admin role).
func (c *Client) ApproveScheduleGrantCLI(ctx context.Context, in *pb.ApproveScheduleGrantCLIRequest, opts ...grpc.CallOption) (*pb.ApproveScheduleGrantCLIResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ApproveScheduleGrantCLI(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ListScheduleGrants: Stored schedule grants (server and admin roles).
func (c *Client) ListScheduleGrants(ctx context.Context, in *pb.ListScheduleGrantsRequest, opts ...grpc.CallOption) (*pb.ListScheduleGrantsResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ListScheduleGrants(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// RevokeScheduleGrant: Revokes a schedule grant (server and admin roles).
func (c *Client) RevokeScheduleGrant(ctx context.Context, in *pb.RevokeScheduleGrantRequest, opts ...grpc.CallOption) (*pb.RevokeScheduleGrantResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.RevokeScheduleGrant(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// RunScheduled: Runs one host run under a schedule grant (server role).
// It runs on the host, so it gets the run timeout like RunAttached.
func (c *Client) RunScheduled(ctx context.Context, in *pb.RunScheduledRequest, opts ...grpc.CallOption) (*pb.RunScheduledResponse, error) {
	t := time.Duration(in.GetTimeoutSeconds()) * time.Second
	if t <= 0 || t > 10*time.Minute {
		t = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout+t)
	defer cancel()
	resp, err := c.rpc.RunScheduled(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// BeginTrustArtifact: Starts trusting an artifact from the browser (server role).
func (c *Client) BeginTrustArtifact(ctx context.Context, in *pb.BeginTrustArtifactRequest, opts ...grpc.CallOption) (*pb.BeginTrustArtifactResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.BeginTrustArtifact(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// CommitTrustArtifact: Trusts the artifact with the security key's assertion (server role).
func (c *Client) CommitTrustArtifact(ctx context.Context, in *pb.CommitTrustArtifactRequest, opts ...grpc.CallOption) (*pb.CommitTrustArtifactResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.CommitTrustArtifact(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// GetArtifactTrust: Whether the executor trusts an artifact (server and admin roles).
func (c *Client) GetArtifactTrust(ctx context.Context, in *pb.GetArtifactTrustRequest, opts ...grpc.CallOption) (*pb.GetArtifactTrustResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.GetArtifactTrust(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// RegisterModule: Verifies and registers a signed module (server role).
func (c *Client) RegisterModule(ctx context.Context, in *pb.RegisterModuleRequest, opts ...grpc.CallOption) (*pb.RegisterModuleResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.RegisterModule(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// AddSigner: Trusts a module signer (admin role).
func (c *Client) AddSigner(ctx context.Context, in *pb.AddSignerRequest, opts ...grpc.CallOption) (*pb.AddSignerResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.AddSigner(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// RemoveSigner: Removes a module signer (admin role).
func (c *Client) RemoveSigner(ctx context.Context, in *pb.RemoveSignerRequest, opts ...grpc.CallOption) (*pb.RemoveSignerResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.RemoveSigner(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ConfirmModuleSigner: Accepts a module's new signer (admin role).
func (c *Client) ConfirmModuleSigner(ctx context.Context, in *pb.ConfirmModuleSignerRequest, opts ...grpc.CallOption) (*pb.ConfirmModuleSignerResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ConfirmModuleSigner(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ListSigners: Lists module signers (server and admin roles).
func (c *Client) ListSigners(ctx context.Context, in *pb.ListSignersRequest, opts ...grpc.CallOption) (*pb.ListSignersResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ListSigners(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ListEvents reads the executor's signed event chain (M10-1).
func (c *Client) ListEvents(ctx context.Context, in *pb.ListEventsRequest, opts ...grpc.CallOption) (*pb.ListEventsResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ListEvents(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// BackupExecutor is admin-only on the executor; the server's calls are
// refused there.
func (c *Client) BackupExecutor(ctx context.Context, in *pb.BackupExecutorRequest, opts ...grpc.CallOption) (*pb.BackupExecutorResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.BackupExecutor(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// BackupExecutorStream is admin-only like BackupExecutor. The stream lives
// as long as ctx: a large backup may take longer than the default timeout.
func (c *Client) BackupExecutorStream(ctx context.Context, in *pb.BackupExecutorStreamRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[pb.BackupExecutorStreamResponse], error) {
	stream, err := c.rpc.BackupExecutorStream(ctx, in, opts...)
	return stream, mapCallError(ctx, err)
}

// CreateEnrollOffer creates a one-step enrollment offer (ADR 0013 D1).
func (c *Client) CreateEnrollOffer(ctx context.Context, in *pb.CreateEnrollOfferRequest, opts ...grpc.CallOption) (*pb.CreateEnrollOfferResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.CreateEnrollOffer(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// FetchEnrollScript releases an offer's script once (download route).
func (c *Client) FetchEnrollScript(ctx context.Context, in *pb.FetchEnrollScriptRequest, opts ...grpc.CallOption) (*pb.FetchEnrollScriptResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.FetchEnrollScript(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ShowEnrollScript renders an offer's placeholder script without consuming
// it.
func (c *Client) ShowEnrollScript(ctx context.Context, in *pb.ShowEnrollScriptRequest, opts ...grpc.CallOption) (*pb.ShowEnrollScriptResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ShowEnrollScript(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// DownloadEnrollScript releases an offer's script once (browser download).
func (c *Client) DownloadEnrollScript(ctx context.Context, in *pb.DownloadEnrollScriptRequest, opts ...grpc.CallOption) (*pb.DownloadEnrollScriptResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.DownloadEnrollScript(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// RevokeEnrollOffer revokes a non-final offer.
func (c *Client) RevokeEnrollOffer(ctx context.Context, in *pb.RevokeEnrollOfferRequest, opts ...grpc.CallOption) (*pb.RevokeEnrollOfferResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.RevokeEnrollOffer(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ListEnrollOffers is admin-only on the executor; the server's calls are
// refused there.
func (c *Client) ListEnrollOffers(ctx context.Context, in *pb.ListEnrollOffersRequest, opts ...grpc.CallOption) (*pb.ListEnrollOffersResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ListEnrollOffers(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// SubmitPairingCode submits an offer's pairing code and endpoint; the
// executor probes the endpoint once.
func (c *Client) SubmitPairingCode(ctx context.Context, in *pb.SubmitPairingCodeRequest, opts ...grpc.CallOption) (*pb.SubmitPairingCodeResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout+time.Minute)
	defer cancel()
	resp, err := c.rpc.SubmitPairingCode(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// CommitPairedEnroll commits an approved paired enrollment (re-probe, pin,
// login test).
func (c *Client) CommitPairedEnroll(ctx context.Context, in *pb.CommitPairedEnrollRequest, opts ...grpc.CallOption) (*pb.CommitPairedEnrollResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout+time.Minute)
	defer cancel()
	resp, err := c.rpc.CommitPairedEnroll(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// GetIntegrityStatus returns the executor's I1 status (read-only).
func (c *Client) GetIntegrityStatus(ctx context.Context, in *pb.GetIntegrityStatusRequest, opts ...grpc.CallOption) (*pb.GetIntegrityStatusResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.GetIntegrityStatus(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// AckIntegrityFinding is admin-only on the executor; the server role is
// always refused. It exists so the client implements the interface.
func (c *Client) AckIntegrityFinding(ctx context.Context, in *pb.AckIntegrityFindingRequest, opts ...grpc.CallOption) (*pb.AckIntegrityFindingResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.AckIntegrityFinding(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// CompareBaselineList opens the stream that sends the server's I2 baseline
// list for one host to the executor, which recomputes its digest and
// compares it with the executor-held approved digest (a mismatch is an
// executor-held `integrity.baseline_tamper` finding). The stream lives as
// long as ctx; the caller bounds it, since a list may be large. The
// executor also ends a stream that is not complete within its own
// deadline (DeadlineExceeded), so a stalled caller cannot hold the
// comparison.
func (c *Client) CompareBaselineList(ctx context.Context, opts ...grpc.CallOption) (grpc.ClientStreamingClient[pb.CompareBaselineListRequest, pb.CompareBaselineListResponse], error) {
	st, err := c.rpc.CompareBaselineList(ctx, opts...)
	return st, mapCallError(ctx, err)
}

// Limits of SendBaselineList.
const (
	// BaselineListCallTimeout bounds one whole SendBaselineList call from
	// the client side. The executor ends a comparison it has not finished
	// after two minutes itself; this bound is a little above that, so the
	// executor's DeadlineExceeded is the one the caller normally sees.
	BaselineListCallTimeout = 150 * time.Second
	// baselineChunkEntries and baselineChunkBytes bound one message of the
	// stream: it is sent when either is reached, so a message stays well
	// below the gRPC message limit (a path and a link are at most 4 KiB
	// each).
	baselineChunkEntries = 256
	baselineChunkBytes   = 1 << 20
)

// errBaselineStreamEnded tells a BaselineListEntries source that the
// executor has stopped reading (it answered early, for example because it
// holds no approved digest). The source returns it, or an error wrapping
// it, and SendBaselineList reads the answer.
var errBaselineStreamEnded = errors.New("executorclient: baseline list stream ended by the executor")

// BaselineListEntries produces the entries of one baseline list in raw
// path byte order. It calls send once per entry and returns the first
// error send returns, unchanged or wrapped. Any other error aborts the
// call: the stream is cancelled, so the executor never compares a list the
// source could not produce completely.
type BaselineListEntries func(send func(*pb.BaselineListEntry) error) error

// SendBaselineList streams one host's I2 baseline list to the executor
// (CompareBaselineList: the header, then the entries, then the mounts)
// and returns the executor's comparison result. It sends the list, never
// a digest: the executor recomputes the digest and compares it with the
// digest it holds. MISMATCH is an executor-held `integrity.baseline_tamper`
// finding; NONE means the executor holds no approved digest for the host.
// The header's counts must be those of what entries and mounts produce;
// the executor refuses any other list as malformed (ErrInvalidRequest).
// The whole call is bounded by BaselineListCallTimeout.
func (c *Client) SendBaselineList(ctx context.Context, h *pb.CompareBaselineListHeader, mounts []*pb.BaselineListMount, entries BaselineListEntries) (pb.BaselineDigestComparison, error) {
	if h == nil || entries == nil {
		return pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_UNSPECIFIED,
			fmt.Errorf("send baseline list: %w", &Error{Code: string(permit.CodeInvalidRequest), Detail: "header and entries are required"})
	}
	ctx, cancel := context.WithTimeout(ctx, BaselineListCallTimeout)
	defer cancel()
	st, err := c.rpc.CompareBaselineList(ctx)
	if err != nil {
		return pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_UNSPECIFIED, mapCallError(ctx, err)
	}
	b := &baselineSender{st: st}
	err = b.send(&pb.CompareBaselineListRequest{Header: h})
	if err == nil {
		err = entries(b.entry)
	}
	if err == nil {
		err = b.flush()
	}
	for i := 0; err == nil && i < len(mounts); i += baselineChunkEntries {
		err = b.send(&pb.CompareBaselineListRequest{Mounts: mounts[i:min(i+baselineChunkEntries, len(mounts))]})
	}
	if err != nil && !errors.Is(err, errBaselineStreamEnded) {
		// Abort without CloseSend: the executor sees a cancelled stream,
		// not a short list.
		cancel()
		if b.sendErr != nil {
			return pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_UNSPECIFIED, mapCallError(ctx, b.sendErr)
		}
		return pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_UNSPECIFIED, fmt.Errorf("send baseline list for %s: %w", h.GetHostId(), err)
	}
	resp, err := st.CloseAndRecv()
	if err != nil {
		return pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_UNSPECIFIED, mapCallError(ctx, err)
	}
	return resp.GetResult(), nil
}

// baselineSender batches entries into stream messages.
type baselineSender struct {
	st      grpc.ClientStreamingClient[pb.CompareBaselineListRequest, pb.CompareBaselineListResponse]
	buf     []*pb.BaselineListEntry
	bytes   int
	sendErr error
}

// send writes one message. io.EOF from Send means the executor has ended
// the stream; the answer (or its error) comes from CloseAndRecv.
func (b *baselineSender) send(m *pb.CompareBaselineListRequest) error {
	err := b.st.Send(m)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, io.EOF):
		return errBaselineStreamEnded
	default:
		b.sendErr = err
		return fmt.Errorf("send: %w", err)
	}
}

func (b *baselineSender) entry(e *pb.BaselineListEntry) error {
	if e == nil {
		return errors.New("nil baseline list entry")
	}
	b.buf = append(b.buf, e)
	b.bytes += len(e.GetPath()) + len(e.GetLink()) + len(e.GetHashSum())
	if len(b.buf) >= baselineChunkEntries || b.bytes >= baselineChunkBytes {
		return b.flush()
	}
	return nil
}

func (b *baselineSender) flush() error {
	if len(b.buf) == 0 {
		return nil
	}
	err := b.send(&pb.CompareBaselineListRequest{Entries: b.buf})
	b.buf, b.bytes = nil, 0
	return err
}

// ProposeBaseline asks the executor to build an I2 baseline proposal for
// a host from its own retained run; the server names only paths.
func (c *Client) ProposeBaseline(ctx context.Context, in *pb.ProposeBaselineRequest, opts ...grpc.CallOption) (*pb.ProposeBaselineResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ProposeBaseline(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ListPendingBaselines reads the executor's stored baseline proposals of a
// host; it approves nothing.
func (c *Client) ListPendingBaselines(ctx context.Context, in *pb.ListPendingBaselinesRequest, opts ...grpc.CallOption) (*pb.ListPendingBaselinesResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ListPendingBaselines(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// CommitBaselineProposal relays a browser assertion over the challenge the
// executor issued for a host's stored proposal; it carries no digest.
func (c *Client) CommitBaselineProposal(ctx context.Context, in *pb.CommitBaselineProposalRequest, opts ...grpc.CallOption) (*pb.CommitBaselineProposalResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.CommitBaselineProposal(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// ApproveBaselineCLI is admin-only on the executor; the server role is
// always refused. It exists so the client implements the interface.
func (c *Client) ApproveBaselineCLI(ctx context.Context, in *pb.ApproveBaselineCLIRequest, opts ...grpc.CallOption) (*pb.ApproveBaselineCLIResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	resp, err := c.rpc.ApproveBaselineCLI(ctx, in, opts...)
	return resp, mapCallError(ctx, err)
}

// errApprovedDigestAdminOnly is returned by GetApprovedBaselineDigest.
var errApprovedDigestAdminOnly = status.Error(codes.PermissionDenied,
	"executorclient: GetApprovedBaselineDigest is admin-only; the server never reads the approved baseline digest")

// GetApprovedBaselineDigest is admin-only on the executor (ADR 0015 D7,
// Entscheidung 04.12.2026 #11) and only `nebula integrity approve` calls
// it. This client is the server's: it refuses locally and sends nothing,
// so the approved digest never reaches the server even if the executor's
// role table were wrong. It exists so the client implements the
// interface.
func (c *Client) GetApprovedBaselineDigest(context.Context, *pb.GetApprovedBaselineDigestRequest, ...grpc.CallOption) (*pb.GetApprovedBaselineDigestResponse, error) {
	return nil, errApprovedDigestAdminOnly
}

// Compile-time check: the client must implement the generated interface so
// that a generated-code change breaks the build here.
var _ pb.ExecutorServiceClient = (*Client)(nil)
