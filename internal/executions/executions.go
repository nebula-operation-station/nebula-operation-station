// SPDX-License-Identifier: AGPL-3.0-or-later

// Package executions plans and follows executions from the server side
// (spec 07): it builds the canonical request from the inventory and the
// executor's pins, proposes it, relays the browser approval, starts the
// host runs once the executor has approved, and keeps the outcomes for the
// UI. The server can only ask; the executor decides, holds the permit and
// talks SSH.
package executions

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/canonical"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executions/actions"
	"github.com/nebula-operation-station/nebula-operation-station/internal/inventory"
	"github.com/nebula-operation-station/nebula-operation-station/internal/notify"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/stageplan"
)

// Executor is the part of the executor client the service uses (server
// role).
type Executor interface {
	ListHostKeys(ctx context.Context, in *pb.ListHostKeysRequest, opts ...grpc.CallOption) (*pb.ListHostKeysResponse, error)
	ProposeExecution(ctx context.Context, in *pb.ProposeExecutionRequest, opts ...grpc.CallOption) (*pb.ProposeExecutionResponse, error)
	SubmitAssertion(ctx context.Context, in *pb.SubmitAssertionRequest, opts ...grpc.CallOption) (*pb.SubmitAssertionResponse, error)
	RunAttached(ctx context.Context, in *pb.RunAttachedRequest, opts ...grpc.CallOption) (*pb.RunAttachedResponse, error)
	StartDurable(ctx context.Context, in *pb.StartDurableRequest, opts ...grpc.CallOption) (*pb.StartDurableResponse, error)
	GetRun(ctx context.Context, in *pb.GetRunRequest, opts ...grpc.CallOption) (*pb.GetRunResponse, error)
	BeginGate(ctx context.Context, in *pb.BeginGateRequest, opts ...grpc.CallOption) (*pb.BeginGateResponse, error)
	CommitGate(ctx context.Context, in *pb.CommitGateRequest, opts ...grpc.CallOption) (*pb.CommitGateResponse, error)
	AbortRollout(ctx context.Context, in *pb.AbortRolloutRequest, opts ...grpc.CallOption) (*pb.AbortRolloutResponse, error)
	GetRollout(ctx context.Context, in *pb.GetRolloutRequest, opts ...grpc.CallOption) (*pb.GetRolloutResponse, error)
	ProposeScheduleGrant(ctx context.Context, in *pb.ProposeScheduleGrantRequest, opts ...grpc.CallOption) (*pb.ProposeScheduleGrantResponse, error)
	CommitScheduleGrant(ctx context.Context, in *pb.CommitScheduleGrantRequest, opts ...grpc.CallOption) (*pb.CommitScheduleGrantResponse, error)
	RevokeScheduleGrant(ctx context.Context, in *pb.RevokeScheduleGrantRequest, opts ...grpc.CallOption) (*pb.RevokeScheduleGrantResponse, error)
	RunScheduled(ctx context.Context, in *pb.RunScheduledRequest, opts ...grpc.CallOption) (*pb.RunScheduledResponse, error)
	ListScheduleGrants(ctx context.Context, in *pb.ListScheduleGrantsRequest, opts ...grpc.CallOption) (*pb.ListScheduleGrantsResponse, error)
	GetPermitState(ctx context.Context, in *pb.GetPermitStateRequest, opts ...grpc.CallOption) (*pb.GetPermitStateResponse, error)
}

// Hosts gives the inventory hosts (inventory.Store).
type Hosts interface {
	Get(ctx context.Context, id string) (inventory.Host, error)
}

// Errors shown to the user (they describe the request).
var (
	ErrUnknownAction = errors.New("unknown action")
	ErrNoHosts       = errors.New("select at least one host")
	ErrTooManyHosts  = fmt.Errorf("at most %d hosts per execution", MaxHosts)
	ErrNotFound      = errors.New("execution not found")
	ErrNotPending    = errors.New("the execution is not waiting for approval")
)

// HostError explains why a host cannot be part of an execution.
type HostError struct {
	Host   string
	Reason string
}

func (e *HostError) Error() string { return "host " + e.Host + ": " + e.Reason }

// Limits.
const (
	MaxHosts       = 100
	permitLifetime = time.Hour
	callTimeout    = 30 * time.Second
	// expireGrace is how long after its approval window a pending execution
	// is kept before ExpirePending marks it expired; longer than any
	// in-flight Approve (callTimeout) so the two never race (issue #71).
	expireGrace = 2 * time.Minute
	// parallelHosts bounds concurrent host runs of one execution.
	parallelHosts = 4
)

// pollInterval is how often the server asks the executor about a durable
// run or a waiting rollout; tests shorten it.
var pollInterval = 5 * time.Second

// retryDelays are the waits before retrying a safe action whose run never
// reached the host (spec 07 retry class safe); tests shorten them.
var retryDelays = []time.Duration{20 * time.Second, time.Minute}

// stagePlanHash is the plan hash of a single-stage execution.
var stagePlanHash = stageplan.SingleStageHash

// ParamError is an invalid action parameter (it describes the input).
type ParamError struct{ Reason string }

func (e *ParamError) Error() string { return e.Reason }

// Service is safe for concurrent use.
type Service struct {
	exec  Executor
	db    *sql.DB
	hosts Hosts
	log   *slog.Logger
	now   func() time.Time

	notifier *notify.Notifier
	runbooks Runbooks
	modules  Modules
	// suggest resolves agent suggestions (ADR 0016 D9); nil means none.
	suggest SuggestionIndex
	// installed receives the successful package.list_installed results
	// (ADR 0011 D3); nil means none.
	installed InstalledObserver
	// image receives the successful image.packages results (ADR 0011 D3);
	// nil means none.
	image ImageObserver
	// opsMu serializes Ops State evaluations, so two runs finishing at
	// once on one host cannot both see the old state and notify twice.
	opsMu sync.Mutex
	// rejectMu serializes web rejections (Reject), so the rejection intent
	// of one call is not overwritten or cleared by another while the
	// executor answers (spec 07 v29-07-01).
	rejectMu sync.Mutex
	// rejections are the executor's refusals of scheduled lease runs
	// (backoff, log throttle and the LeaseRejections view).
	rejections leaseRejections

	mu      sync.Mutex
	running map[string]bool // executions with a dispatcher in this process
	again   map[string]bool // started again while their dispatcher ran
	wg      sync.WaitGroup
	ctx     context.Context
}

// New returns a service. ctx bounds the background dispatchers.
func New(ctx context.Context, exec Executor, db *sql.DB, hosts Hosts, log *slog.Logger) *Service {
	return &Service{exec: exec, db: db, hosts: hosts, log: log, now: time.Now, running: map[string]bool{}, again: map[string]bool{}, ctx: ctx}
}

// SetSuggestionIndex installs the suggestion index that marks agent-suggested
// executions. Call it before the service takes requests; nil (the default)
// plans every execution as before.
func (s *Service) SetSuggestionIndex(idx SuggestionIndex) { s.suggest = idx }

// Wait blocks until the background dispatchers have stopped (tests).
func (s *Service) Wait() { s.wg.Wait() }

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := fmt.Sprintf("%x", b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], nil
}

// Created is the result of Create.
type Created struct {
	ID          string
	State       string
	Risk        string
	Requirement string
	// Options is the WebAuthn request options JSON when the browser must
	// approve.
	Options []byte
	// Origin is the execution origin (spec 07 v28-07-01), empty when the
	// execution is not attributed to an agent suggestion.
	Origin string
}

type target struct {
	host      string
	fp        string
	cred      string
	endpoints []string
}

// Create plans a single-stage execution of an action (built-in or
// runbook) on hosts and proposes it.
func (s *Service) Create(ctx context.Context, user, actionID string, hostIDs []string, params map[string]string) (Created, error) {
	return s.CreateStaged(ctx, user, actionID, hostIDs, params, Plan{})
}

// CreateStaged plans an execution with the stages of plan and proposes it;
// the executor hashes the plan into the approval and enforces it.
func (s *Service) CreateStaged(ctx context.Context, user, actionID string, hostIDs []string, params map[string]string, plan Plan) (Created, error) {
	a, ok, err := s.Action(ctx, actionID, "")
	if err != nil {
		return Created{}, err
	}
	if !ok {
		return Created{}, ErrUnknownAction
	}
	if params == nil {
		params = map[string]string{}
	}
	if err := a.ValidParams(params); err != nil {
		return Created{}, &ParamError{Reason: err.Error()}
	}
	if err := a.ValidSecrets(plan.Secrets); err != nil {
		return Created{}, &ParamError{Reason: err.Error()}
	}
	paramsJSON, err := a.ParametersJSON(params, plan.Secrets)
	if err != nil {
		return Created{}, err
	}
	if len(hostIDs) == 0 {
		return Created{}, ErrNoHosts
	}
	if len(hostIDs) > MaxHosts {
		return Created{}, ErrTooManyHosts
	}
	// A reference is checked before any executor call: an unknown one is
	// refused, never planned without its mark.
	origin := ""
	if plan.SuggestionRef != "" {
		if origin, err = referenceOrigin(s.suggest, plan.SuggestionRef); err != nil {
			return Created{}, err
		}
	}
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	pins, err := s.exec.ListHostKeys(cctx, &pb.ListHostKeysRequest{})
	if err != nil {
		return Created{}, err
	}
	pinOf := map[string]*pb.HostKeyPin{}
	for _, p := range pins.GetHosts() {
		pinOf[p.GetHostId()] = p
	}
	seen := map[string]bool{}
	var targets []target
	creds := map[string]bool{}
	envOf := map[string]inventory.Environment{}
	for _, id := range hostIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		h, err := s.hosts.Get(cctx, id)
		if errors.Is(err, inventory.ErrHostNotFound) {
			return Created{}, &HostError{Host: id, Reason: "not in the inventory"}
		}
		if err != nil {
			return Created{}, err
		}
		p, ok := pinOf[id]
		if !ok {
			return Created{}, &HostError{Host: id, Reason: "not enrolled (no pinned host key)"}
		}
		if p.GetBlocked() {
			return Created{}, &HostError{Host: id, Reason: "blocked after a host key mismatch"}
		}
		if len(h.Endpoints) == 0 {
			return Created{}, &HostError{Host: id, Reason: "has no endpoints"}
		}
		envOf[id] = h.Environment
		t := target{host: id, fp: p.GetFingerprint(), cred: p.GetCredentialRef()}
		for _, e := range h.Endpoints {
			port := e.Port
			if port == 0 {
				port = 22
			}
			t.endpoints = append(t.endpoints, net.JoinHostPort(e.Address, strconv.Itoa(port)))
		}
		targets = append(targets, t)
		creds[t.cred] = true
	}
	if origin == "" && plan.SuggestionRef == "" {
		hostIDs := make([]string, 0, len(targets))
		for _, t := range targets {
			hostIDs = append(hostIDs, t.host)
		}
		origin = matchOrigin(s.suggest, a.ID, hostIDs)
	}
	id, err := newUUID()
	if err != nil {
		return Created{}, err
	}
	ph, err := canonical.HashParameters(paramsJSON)
	if err != nil {
		return Created{}, err
	}
	req := &pb.ExecutionRequest{
		ExecutionId: id, ActionId: a.ID, ModuleVersion: a.Version, ArtifactSha256: a.SHA256(), ParametersHash: ph,
		RiskClass: a.Risk, StagePlanHash: stagePlanHash, ExpiryUnix: s.now().Add(permitLifetime).Unix(),
	}
	if origin != "" {
		// Attributed to a suggestion: at least MEDIUM, so the approval needs
		// a presence assertion even for a LOW action (D9).
		req.RiskClass = suggestedRisk(a.Risk)
	}
	var planDoc []byte
	stageOf := map[string]int{}
	if plan.Staged() {
		stages, err := buildStages(plan, a, targets, envOf)
		if err != nil {
			return Created{}, err
		}
		if planDoc, err = stageplan.Encode(stages); err != nil {
			return Created{}, err
		}
		if req.StagePlanHash, err = canonical.HashParameters(planDoc); err != nil {
			return Created{}, err
		}
		req.ExpiryUnix = planExpiry(s.now(), stages).Unix()
		for i, st := range stages {
			for _, h := range st.Hosts {
				stageOf[h] = i + 1
			}
		}
	}
	for c := range creds {
		req.CredentialRefs = append(req.CredentialRefs, c)
	}
	sort.Strings(req.CredentialRefs)
	for _, t := range targets {
		req.ResolvedTargets = append(req.ResolvedTargets, &pb.Target{HostId: t.host, HostKeyFingerprint: t.fp})
	}
	p, err := s.exec.ProposeExecution(cctx, &pb.ProposeExecutionRequest{Request: req, ParametersJson: paramsJSON, RaiseToMinimum: true,
		StagePlanJson: planDoc, Artifact: a.Script})
	if err != nil {
		return Created{}, err
	}
	state := "pending"
	if p.GetState() == pb.PermitState_PERMIT_STATE_APPROVED {
		state = "approved"
	}
	c := Created{ID: id, State: state, Risk: riskName(p.GetRiskClass()), Requirement: requirementName(p.GetApprovalRequirement()), Options: p.GetRequestOptionsJson(), Origin: origin}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Created{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `INSERT INTO executions (id, digest, action_id, module_version, artifact_sha256, risk, requirement, state,
			durable, timeout_s, options, approval_expiry, created_by, created_at, params, stage_plan, origin) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, p.GetExecutionDigest(), a.ID, a.Version, a.SHA256(), c.Risk, c.Requirement, state, boolInt(a.Durable),
		int64(a.Timeout/time.Second), p.GetRequestOptionsJson(), p.GetChallengeExpiryUnix(), user, s.now().Unix(), string(paramsJSON), string(planDoc), origin); err != nil {
		return Created{}, fmt.Errorf("store execution: %w", err)
	}
	for _, t := range targets {
		eps, _ := json.Marshal(t.endpoints)
		stage := max(stageOf[t.host], 1)
		if _, err := tx.ExecContext(ctx, `INSERT INTO execution_hosts (execution_id, host_id, fingerprint, credential_ref, endpoints, state, stage)
			VALUES (?, ?, ?, ?, ?, 'waiting', ?)`, id, t.host, t.fp, t.cred, string(eps), stage); err != nil {
			return Created{}, fmt.Errorf("store execution host: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return Created{}, err
	}
	s.log.Info("audit", "kind", "execution_proposed", "execution", id, "digest", p.GetExecutionDigest(), "action", a.ID,
		"risk", c.Risk, "declared_risk", riskName(a.Risk), "origin", origin, "hosts", len(targets), "user", user)
	if state == "approved" {
		s.start(id)
	}
	return c, nil
}

// Approve relays the browser's assertion to the executor and starts the
// runs once the permit is approved.
func (s *Service) Approve(ctx context.Context, user, id string, assertion []byte, typedTargets uint32) error {
	e, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if e.State != "pending" {
		return ErrNotPending
	}
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	r, err := s.exec.SubmitAssertion(cctx, &pb.SubmitAssertionRequest{ExecutionDigest: e.Digest, AssertionJson: assertion, TypedTargetCount: typedTargets})
	if err != nil {
		return err
	}
	if r.GetState() != pb.PermitState_PERMIT_STATE_APPROVED {
		return status.Error(codes.FailedPrecondition, "not approved yet")
	}
	res, err := s.db.ExecContext(ctx, `UPDATE executions SET state = 'approved', options = NULL WHERE id = ? AND state = 'pending'`, id)
	if err != nil {
		return err
	}
	// Start only an execution this call moved to approved: if it stopped
	// being pending meanwhile (expired by the sweep, or approved by another
	// request), nothing is dispatched; an unused permit expires on the
	// executor (issue #71).
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		s.log.Warn("audit", "kind", "execution_approval_not_recorded", "execution", id, "user", user)
		return ErrNotPending
	}
	s.log.Info("audit", "kind", "execution_approved_in_browser", "execution", id, "user", user)
	s.start(id)
	return nil
}

// checkCLIApproval asks the executor for the permit state of one execution
// and, when the executor reports it approved (approved on the executor host
// with `nebula approve`, the hardened path), records it approved with the
// same guarded update as Approve and starts it. It reports whether it
// recorded the approval. An execution the executor does not report approved
// is left alone; an executor error is returned and the execution stays
// pending for the next check.
func (s *Service) checkCLIApproval(ctx context.Context, id, digest string) (bool, error) {
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	r, err := s.exec.GetPermitState(cctx, &pb.GetPermitStateRequest{ExecutionDigest: digest})
	if err != nil {
		return false, err
	}
	if r.GetState() == pb.PermitState_PERMIT_STATE_REJECTED {
		// Rejected on the executor: record it so the sweep does not show it
		// as expired. Not an approval, so it reports false.
		return false, s.recordCLIRejection(ctx, id, digest, r.GetRejectedBy())
	}
	if r.GetState() != pb.PermitState_PERMIT_STATE_APPROVED {
		return false, nil
	}
	res, err := s.db.ExecContext(ctx, `UPDATE executions SET state = 'approved', options = NULL WHERE id = ? AND state = 'pending'`, id)
	if err != nil {
		return false, err
	}
	// Start only an execution this call moved to approved: if it stopped
	// being pending meanwhile (expired by the sweep, or approved by the
	// browser path or a concurrent check), nothing is dispatched.
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n != 1 {
		s.log.Warn("audit", "kind", "execution_approval_not_recorded", "execution", id)
		return false, nil
	}
	s.log.Info("audit", "kind", "execution_approved_on_cli", "execution", id)
	s.start(id)
	return true, nil
}

// CheckCLIApprovals asks the executor for the permit state of every pending
// execution and records the ones it reports approved (issue #78): an
// operation approved on the executor host with `nebula approve` (hardened
// path) is seen by the server only this way. Each such execution is moved to
// 'approved' with the same guarded update as Approve and started only by the
// call that moved it, so an approval is dispatched exactly once.
//
// Every pending execution is checked, not only the ones whose approval
// window is still open: an approved permit stays executable on the executor
// until the request expires, so an approval made just after the window
// closed must still be caught before the sweep expires the execution. It
// does not contact the executor when no execution is pending. An executor
// error leaves the executions pending and is returned. It returns the number
// of executions recorded approved.
func (s *Service) CheckCLIApprovals(ctx context.Context, now time.Time) (int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, digest FROM executions WHERE state = 'pending'`)
	if err != nil {
		return 0, fmt.Errorf("list pending executions: %w", err)
	}
	type pending struct{ id, digest string }
	var list []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.digest); err != nil {
			rows.Close()
			return 0, err
		}
		list = append(list, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	var firstErr error
	for _, p := range list {
		if p.digest == "" {
			continue // corrupted row: there is no digest to ask the executor
		}
		ok, err := s.checkCLIApproval(ctx, p.id, p.digest)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if ok {
			n++
		}
	}
	return n, firstErr
}

// CheckCLIApproval is the on-demand version of CheckCLIApprovals for the
// operation page's "Check approval" button: it asks the executor for the
// permit state of one execution and records it when the executor reports it
// approved. It returns the execution's state after the check.
func (s *Service) CheckCLIApproval(ctx context.Context, id string) (string, error) {
	e, err := s.Get(ctx, id)
	if err != nil {
		return "", err
	}
	if e.State != "pending" {
		return e.State, nil
	}
	if _, err := s.checkCLIApproval(ctx, id, e.Digest); err != nil {
		return "", err
	}
	e, err = s.Get(ctx, id)
	if err != nil {
		return "", err
	}
	return e.State, nil
}

// ExpirePending marks every pending execution whose approval window has ended
// as expired (spec 07). The executor drops the permit when the window closes
// but the server only learns it here: the execution stays 'pending' (with a
// long-past approval_expiry) and its host rows stay 'waiting'. In one
// transaction each such execution becomes 'expired' with a finished_at, and
// its host rows in state 'waiting' become 'finished' with class
// 'not_executed'. Only 'pending' executions are touched — approved, running,
// staged-waiting, finished and failed executions never change. It returns the
// number of executions expired. An expiry is not a failure, so no
// notification is sent; one audit record of kind operations_expired is logged
// when at least one execution expired.
//
// An execution expires only expireGrace after its window ended: the executor
// refuses approvals after the window, and a browser approval it granted just
// before has been recorded by then, so the sweep never races Approve.
//
// Before expiring, the sweep asks the executor for the permit state of each
// overdue execution (issue #78): one whose permit the executor reports
// approved (approved on the executor host) is recorded approved and
// dispatched, not expired. An execution whose check fails (executor
// unreachable, or the executor refuses the digest) is not expired in this
// sweep, because an approved permit may still be live; the other overdue
// executions are expired and the first check error is returned. Executions
// without a digest cannot have been approved on the CLI and are expired
// without a check.
func (s *Service) ExpirePending(ctx context.Context, now time.Time) (int, error) {
	const detail = "approval window ended; nothing was run"
	rows, err := s.db.QueryContext(ctx, `SELECT id, digest FROM executions
		WHERE state = 'pending' AND approval_expiry > 0 AND approval_expiry < ?`, now.Add(-expireGrace).Unix())
	if err != nil {
		return 0, fmt.Errorf("list overdue executions: %w", err)
	}
	type overdue struct{ id, digest string }
	var list []overdue
	for rows.Next() {
		var o overdue
		if err := rows.Scan(&o.id, &o.digest); err != nil {
			rows.Close()
			return 0, err
		}
		list = append(list, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	var expire []string
	var checkErr error
	for _, o := range list {
		if o.digest != "" {
			approved, err := s.checkCLIApproval(ctx, o.id, o.digest)
			if err != nil {
				if checkErr == nil {
					checkErr = fmt.Errorf("check CLI approvals: %w", err)
				}
				continue // not verified: stays pending for the next sweep
			}
			if approved {
				continue
			}
		}
		expire = append(expire, o.id)
	}
	if len(expire) == 0 {
		return 0, checkErr
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	var n int64
	for _, id := range expire {
		// Guarded like Approve: an execution that stopped being pending
		// since the list (approved meanwhile) is left alone.
		res, err := tx.ExecContext(ctx, `UPDATE executions SET state = 'expired', detail = ?, finished_at = ?
			WHERE id = ? AND state = 'pending'`, detail, now.Unix(), id)
		if err != nil {
			return 0, fmt.Errorf("expire executions: %w", err)
		}
		m, err := res.RowsAffected()
		if err != nil {
			return 0, fmt.Errorf("expire executions: %w", err)
		}
		if m != 1 {
			continue
		}
		n++
		if _, err := tx.ExecContext(ctx, `UPDATE execution_hosts SET state = 'finished', class = 'not_executed',
			detail = ?, finished_at = ? WHERE execution_id = ? AND state = 'waiting'`, detail, now.Unix(), id); err != nil {
			return 0, fmt.Errorf("expire execution hosts: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if n > 0 {
		s.log.Info("audit", "kind", "operations_expired", "count", n)
	}
	return int(n), checkErr
}

// Resume restarts the dispatchers of executions that were approved or
// running when the server stopped. Attached runs that were in flight have
// an unknown outcome on the server side; the executor never re-runs them.
// Durable lease jobs are not restarted: collectLeaseJobs reads their outcome.
func (s *Service) Resume(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE execution_hosts SET state = 'finished', class = 'unknown',
			detail = 'the server restarted during an attached run; see the executor log', finished_at = ?
		WHERE state = 'running' AND execution_id IN (SELECT id FROM executions WHERE durable = 0)`, s.now().Unix()); err != nil {
		return err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM executions WHERE state IN ('approved', 'running') AND NOT (`+leaseJobRule+`)`, leaseRunRequirement)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		s.start(id)
	}
	return rows.Err()
}

// start dispatches an execution unless this process already does. A start
// while the dispatcher runs (a retried host) is remembered: the dispatcher
// may already have decided to return on what it read before, so it runs
// once more and picks the host up.
func (s *Service) start(id string) {
	s.mu.Lock()
	if s.running[id] {
		s.again[id] = true
		s.mu.Unlock()
		return
	}
	s.running[id] = true
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			s.dispatch(id)
			s.mu.Lock()
			again := s.again[id] && s.ctx.Err() == nil
			delete(s.again, id)
			if !again {
				delete(s.running, id)
			}
			s.mu.Unlock()
			if !again {
				return
			}
		}
	}()
}

func (s *Service) dispatch(id string) {
	ctx := s.ctx
	e, err := s.Get(ctx, id)
	if err != nil {
		s.log.Error("execution dispatch", "execution", id, "error", err.Error())
		return
	}
	a, ok, err := s.Action(ctx, e.ActionID, e.ModuleVersion)
	if err != nil {
		// The store may come back (Resume retries on the next start).
		s.log.Error("execution dispatch", "execution", id, "error", err.Error())
		return
	}
	if !ok || a.Version != e.ModuleVersion || a.SHA256() != e.ArtifactSHA256 {
		s.fail(id, "the action changed since the proposal; create a new execution")
		return
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE executions SET state = 'running' WHERE id = ? AND state = 'approved'`, id); err != nil {
		s.log.Error("execution dispatch", "execution", id, "error", err.Error())
		return
	}
	if e.StagePlan != "" {
		s.dispatchStaged(ctx, id, a)
		s.finishExecution(ctx, id)
		return
	}
	sem := make(chan struct{}, parallelHosts)
	var wg sync.WaitGroup
	for _, h := range e.Hosts {
		if h.State == "finished" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(h Host) {
			defer wg.Done()
			defer func() { <-sem }()
			s.runHost(ctx, e, a, h)
		}(h)
	}
	wg.Wait()
	s.finishExecution(ctx, id)
}

// finishExecution marks an execution finished once every host is, and
// notifies its outcome once.
func (s *Service) finishExecution(ctx context.Context, id string) {
	if ctx.Err() != nil {
		return
	}
	res, err := s.db.ExecContext(ctx, `UPDATE executions SET state = 'finished', finished_at = ? WHERE id = ? AND state != 'finished'
		AND NOT EXISTS (SELECT 1 FROM execution_hosts WHERE execution_id = ? AND state != 'finished')`, s.now().Unix(), id, id)
	if err != nil {
		s.log.Error("execution finish", "execution", id, "error", err.Error())
		return
	}
	s.log.Info("audit", "kind", "execution_finished", "execution", id)
	if n, _ := res.RowsAffected(); n == 1 {
		s.notifyFinished(ctx, id)
	}
}

func (s *Service) fail(id, detail string) {
	res, err := s.db.ExecContext(s.ctx, `UPDATE executions SET state = 'failed', detail = ?, finished_at = ? WHERE id = ? AND state != 'failed'`,
		detail, s.now().Unix(), id)
	if err != nil {
		return
	}
	if n, _ := res.RowsAffected(); n == 1 && s.notifier != nil {
		action := ""
		_ = s.db.QueryRowContext(s.ctx, `SELECT action_id FROM executions WHERE id = ?`, id).Scan(&action)
		s.notifier.Notify(s.ctx, notify.Event{Kind: notify.KindExecution, State: "FAILED", ExecutionID: id,
			Reason: action + ": " + detail, Time: s.now()})
	}
}

// maxNotifiedHosts bounds the host list in an execution notification.
const maxNotifiedHosts = 5

// notifyFinished sends one notification for an execution that finished
// with failed hosts (spec 13): FAILED if no host succeeded, WARNING if
// some did. Successful executions are not notified. The message carries
// hosts and result classes only, never host output.
func (s *Service) notifyFinished(ctx context.Context, id string) {
	if s.notifier == nil {
		return
	}
	e, err := s.Get(ctx, id)
	if err != nil {
		return
	}
	var failed []string
	for _, h := range e.Hosts {
		if h.Class != "success" && h.Class != classSkipped {
			failed = append(failed, h.HostID+" ("+h.Class+")")
		}
	}
	if len(failed) == 0 {
		return
	}
	state := "WARNING"
	if len(failed) == len(e.Hosts) {
		state = "FAILED"
	}
	list := failed
	if len(list) > maxNotifiedHosts {
		list = append(list[:maxNotifiedHosts:maxNotifiedHosts], fmt.Sprintf("and %d more", len(failed)-maxNotifiedHosts))
	}
	host := ""
	if len(e.Hosts) == 1 {
		host = e.Hosts[0].HostID
	}
	s.notifier.Notify(ctx, notify.Event{Kind: notify.KindExecution, Host: host, State: state, ExecutionID: id, Time: s.now(),
		Reason: fmt.Sprintf("%s: %d of %d hosts failed: %s", e.ActionID, len(failed), len(e.Hosts), strings.Join(list, ", "))})
}

func (s *Service) runHost(ctx context.Context, e Execution, a actions.Action, h Host) {
	run := &pb.AuthorizeRunRequest{ExecutionDigest: e.Digest, HostId: h.HostID, HostKeyFingerprint: h.Fingerprint,
		ActionId: a.ID, ModuleVersion: a.Version, Artifact: a.Script, ParametersJson: []byte(e.Params), CredentialRef: h.CredentialRef}
	if h.State == "waiting" {
		if _, err := s.db.ExecContext(ctx, `UPDATE execution_hosts SET state = 'running', started_at = ? WHERE execution_id = ? AND host_id = ?`,
			s.now().Unix(), e.ID, h.HostID); err != nil {
			return
		}
		if !a.Durable {
			s.runAttached(ctx, e, a, h, run)
			return
		}
		cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		r, err := s.exec.StartDurable(cctx, &pb.StartDurableRequest{Run: run, Endpoints: h.Endpoints, TimeoutSeconds: uint32(a.Timeout / time.Second)})
		cancel()
		if err != nil {
			s.finishHost(e.ID, a.ID, h.HostID, "not_executed", refusal(err), -1, nil, nil, false)
			return
		}
		if st := r.GetRun(); st.GetState() == "finished" {
			s.finishHost(e.ID, a.ID, h.HostID, st.GetClass(), st.GetDetail(), int(st.GetExitCode()), st.GetResult(), st.GetLog(), st.GetLogTruncated())
			return
		}
	}
	// A durable run: follow it until the executor reports it finished. The
	// result is fetched without releasing it, stored, and only then released
	// in a second call, so a lost response never loses the result.
	t := time.NewTicker(pollInterval)
	defer t.Stop()
	for {
		cctx, cancel := context.WithTimeout(ctx, callTimeout)
		r, err := s.exec.GetRun(cctx, &pb.GetRunRequest{ExecutionId: e.ID, HostId: h.HostID})
		cancel()
		if err == nil && r.GetRun().GetState() == "finished" {
			st := r.GetRun()
			s.finishHost(e.ID, a.ID, h.HostID, st.GetClass(), st.GetDetail(), int(st.GetExitCode()), st.GetResult(), st.GetLog(), st.GetLogTruncated())
			cctx, cancel := context.WithTimeout(ctx, callTimeout)
			if _, err := s.exec.GetRun(cctx, &pb.GetRunRequest{ExecutionId: e.ID, HostId: h.HostID, Release: true}); err != nil {
				s.log.Warn("release run", "execution", e.ID, "host", h.HostID, "error", err.Error())
			}
			cancel()
			return
		}
		if status.Code(err) == codes.NotFound {
			s.finishHost(e.ID, a.ID, h.HostID, "unknown", "the executor has no record of this run", -1, nil, nil, false)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// refusal turns an executor refusal into text for the user. The executor
// answers in fixed codes with descriptive messages; gRPC details are
// dropped.
func refusal(err error) string {
	st, ok := status.FromError(err)
	if !ok {
		return "executor unavailable"
	}
	msg := st.Message()
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return "refused by the executor: " + msg
}

func (s *Service) finishHost(id, actionID, host, class, detail string, exit int, result, log []byte, truncated bool) {
	// fin is the one clock read of the finish: the finish row, the observer and
	// the ops state all use it.
	fin := s.now()
	if err := writeHostFinish(s.ctx, s.db, fin, id, host, class, detail, exit, result, log, truncated); err != nil {
		s.log.Error("execution host finish", "execution", id, "host", host, "error", err.Error())
		return
	}
	s.hostFinished(id, actionID, host, class, exit, result, fin)
}

// execer is the statement runner of *sql.DB and *sql.Tx.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// writeHostFinish stores the outcome of one host of an execution at fin.
func writeHostFinish(ctx context.Context, db execer, fin time.Time, id, host, class, detail string, exit int, result, log []byte, truncated bool) error {
	if len(detail) > 1000 {
		detail = detail[:1000]
	}
	if _, err := db.ExecContext(ctx, `UPDATE execution_hosts SET state = 'finished', class = ?, detail = ?, exit_code = ?, result = ?, log = ?,
			log_truncated = ?, finished_at = ? WHERE execution_id = ? AND host_id = ?`,
		class, detail, exit, result, log, boolInt(truncated), fin.Unix(), id, host); err != nil {
		return fmt.Errorf("finish host %s of execution %s: %w", host, id, err)
	}
	return nil
}

// hostFinished runs what follows a stored host outcome: the audit line, the
// observers and the ops state. It runs only after the outcome is committed.
func (s *Service) hostFinished(id, actionID, host, class string, exit int, result []byte, fin time.Time) {
	s.log.Info("audit", "kind", "execution_host_finished", "execution", id, "host", host, "class", class, "exit", exit)
	if class == classSkipped || class == classNotRun {
		return // nothing ran on the host: its state did not change
	}
	// The start is read only for the one observer that uses it.
	var started time.Time
	if actionID == "package.list_installed" && class == "success" && s.installed != nil {
		started = s.hostStarted(id, host)
	}
	s.observe(id, actionID, host, class, started, fin, result)
	s.refreshOpsState(s.ctx, host, lastRun{action: actionID, class: class, at: fin, ok: true})
}

// hostStarted returns when the run of execution id began on host (its
// started_at). It returns the zero time when the row has none or cannot be
// read; the observer treats the zero time as an unknown start and does not
// trust the facts for it.
func (s *Service) hostStarted(id, host string) time.Time {
	var started sql.NullInt64
	if err := s.db.QueryRowContext(s.ctx, `SELECT started_at FROM execution_hosts WHERE execution_id = ? AND host_id = ?`, id, host).Scan(&started); err != nil {
		s.log.Error("execution host start", "execution", id, "host", host, "error", err.Error())
		return time.Time{}
	}
	if !started.Valid {
		return time.Time{}
	}
	return time.Unix(started.Int64, 0)
}

// runAttached runs an attached action on one host. A safe action whose run
// never reached the host (the executor reports it retryable and has left
// the permit's host unused) is retried after retryDelays.
func (s *Service) runAttached(ctx context.Context, e Execution, a actions.Action, h Host, run *pb.AuthorizeRunRequest) {
	var last *pb.RunAttachedResponse
	for attempt := 0; ; attempt++ {
		cctx, cancel := context.WithTimeout(ctx, a.Timeout+2*time.Minute)
		r, err := s.exec.RunAttached(cctx, &pb.RunAttachedRequest{Run: run, Endpoints: h.Endpoints, TimeoutSeconds: uint32(a.Timeout / time.Second)})
		cancel()
		switch {
		case err != nil && last != nil:
			// The retry was refused (permit expired, executor locked):
			// report what the host did, which is nothing.
			s.finishHost(e.ID, a.ID, h.HostID, last.GetClass(), last.GetDetail()+"; retry refused: "+refusal(err), -1, nil, nil, false)
			return
		case err != nil:
			s.finishHost(e.ID, a.ID, h.HostID, "not_executed", refusal(err), -1, nil, nil, false)
			return
		}
		if !r.GetRetryable() || a.Retry != actions.RetrySafe || attempt >= len(retryDelays) {
			s.finishHost(e.ID, a.ID, h.HostID, r.GetClass(), r.GetDetail(), int(r.GetExitCode()), r.GetResult(), r.GetLog(), r.GetLogTruncated())
			return
		}
		last = r
		wait := retryDelays[attempt]
		note := fmt.Sprintf("%s; retry %d of %d in %s", r.GetClass(), attempt+1, len(retryDelays), wait)
		_, _ = s.db.ExecContext(ctx, `UPDATE execution_hosts SET detail = ? WHERE execution_id = ? AND host_id = ?`, note, e.ID, h.HostID)
		s.log.Info("audit", "kind", "execution_host_retry", "execution", e.ID, "host", h.HostID, "attempt", attempt+1)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func riskName(r pb.RiskClass) string {
	return strings.TrimPrefix(r.String(), "RISK_CLASS_")
}

func requirementName(r pb.ApprovalRequirement) string {
	return strings.ToLower(strings.TrimPrefix(r.String(), "APPROVAL_REQUIREMENT_"))
}

// LastResult returns the result of the latest successful run of action
// actionID (any version) on host, for module cards (M7-6). The result is
// untrusted host output, bounded like every result.
func (s *Service) LastResult(ctx context.Context, actionID, host string) ([]byte, time.Time, bool, error) {
	res, _, finished, ok, err := s.LastResultRun(ctx, actionID, host)
	return res, finished, ok, err
}

// LastResultRun is LastResult with the time the run started on the host (the
// zero time when the row has none), so that a reader can compare the start of
// the run with the upgrades that ran.
func (s *Service) LastResultRun(ctx context.Context, actionID, host string) (result []byte, started, finished time.Time, ok bool, err error) {
	var st, at sql.NullInt64
	err = s.db.QueryRowContext(ctx, `SELECT h.result, h.started_at, h.finished_at FROM execution_hosts h JOIN executions e ON e.id = h.execution_id
		WHERE e.action_id = ? AND h.host_id = ? AND h.state = 'finished' AND h.class = 'success'
		ORDER BY h.finished_at DESC LIMIT 1`, actionID, host).Scan(&result, &st, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, time.Time{}, time.Time{}, false, nil
	}
	if err != nil {
		return nil, time.Time{}, time.Time{}, false, err
	}
	if st.Valid {
		started = time.Unix(st.Int64, 0)
	}
	return result, started, time.Unix(at.Int64, 0), true, nil
}
