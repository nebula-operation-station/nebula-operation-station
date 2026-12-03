// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	"github.com/nebula-operation-station/nebula-operation-station/internal/hostrun"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/sshtransport"
)

// Durable runs (spec 07). Outcome classes besides hostrun's.
const (
	classNotExecuted = "not_executed"
	// stuckDispatched is how long a job may stay "dispatched" (stored,
	// wrapper not started) before it counts as never started.
	stuckDispatched = 5 * time.Minute
	defaultDurable  = time.Hour
)

// StartDurable authorizes one host run and starts it as a durable job.
func (s *Service) StartDurable(ctx context.Context, req *pb.StartDurableRequest) (*pb.StartDurableResponse, error) {
	r := req.GetRun()
	timeout := time.Duration(req.GetTimeoutSeconds()) * time.Second
	if timeout == 0 {
		timeout = defaultDurable
	}
	// The preview runs only with its pinned artifact and fixed timeout,
	// and its row records the action ID (update_preview.go).
	runActionID := ""
	if isUpdatePreview(r.GetActionId()) {
		if err := checkPreviewArtifact(r.GetModuleVersion(), r.GetArtifact()); err != nil {
			return nil, previewStatus(err)
		}
		timeout, runActionID = updatePreviewTimeout, updatePreviewAction
	}
	// So does prepare (update_prepare.go).
	if isUpdatePrepare(r.GetActionId()) {
		if err := checkPrepareArtifact(r.GetModuleVersion(), r.GetArtifact()); err != nil {
			return nil, prepareStatus(err)
		}
		timeout, runActionID = updatePrepareTimeout, updatePrepareAction
	}
	if timeout > hostrun.MaxDurableTimeout {
		return nil, status.Errorf(codes.InvalidArgument, "timeout above %s", hostrun.MaxDurableTimeout)
	}
	d, eps, err := s.prepareRun(r, req.GetEndpoints())
	if err != nil {
		return nil, err
	}
	secrets, err := s.runSecrets(r.GetParametersJson())
	if err != nil {
		return nil, err
	}
	refs, _ := permit.SecretRefs(r.GetParametersJson()) // checked by runSecrets
	grant, err := s.auth.AuthorizeGrant(d, authorizeRequest(r))
	if err != nil {
		return nil, toStatus(err)
	}
	// Recorded before anything goes to the host: a crash from here on is
	// reconciled, never dispatched again.
	if err := s.db.CreateRun(executordb.Run{ExecutionID: grant.ExecutionID, HostID: r.GetHostId(), Digest: d.String(),
		Endpoints: req.GetEndpoints(), Fingerprint: r.GetHostKeyFingerprint(), Timeout: timeout, SecretRefs: refs,
		ActionID: runActionID}); err != nil {
		s.log.Error("audit", "kind", "store_error", "op", "create_run", "digest", d.String(), "host", r.GetHostId(), "detail", err.Error())
		return nil, status.Error(codes.Unavailable, "storage_error: the run was authorized but could not be recorded; it was not started")
	}
	s.log.Info("audit", "kind", "run_dispatching", "digest", d.String(), "host", r.GetHostId(), "execution", grant.ExecutionID)
	key := grant.ExecutionID + "/" + r.GetHostId()
	s.setDispatching(key, true)
	defer s.setDispatching(key, false)

	c, err := s.Connect(ctx, r.GetHostId(), r.GetHostKeyFingerprint(), eps)
	if err != nil {
		class, detail := connectClass(err)
		s.finishRun(executordb.Run{ExecutionID: grant.ExecutionID, HostID: r.GetHostId(), Class: class, Detail: "not dispatched: " + detail, ExitCode: -1})
		return s.runResponse(grant.ExecutionID, r.GetHostId(), false)
	}
	defer c.Close()
	if fin := s.dispatchDurableJob(ctx, c, grant.ExecutionID, r.GetHostId(), d.String(), grant.Parameters, r.GetArtifact(), timeout, secrets...); fin != nil {
		s.finishRun(*fin)
	}
	return s.runResponse(grant.ExecutionID, r.GetHostId(), false)
}

// dispatchDurableJob stores and starts the job of a recorded run over c
// and records how far it got. A connection that breaks during the dispatch
// leaves the run open for the reconciler. It does not call the authority:
// a run that ends here is returned for the caller to finish (finishRun),
// so a caller that holds the read guard can finish it after the guard.
// digest names the run in the audit (a permit digest or a read grant).
func (s *Service) dispatchDurableJob(ctx context.Context, c *sshtransport.Client, executionID, hostID, digest string, params, artifact []byte,
	timeout time.Duration, secrets ...hostrun.Secret) *executordb.Run {
	endpoint := c.Endpoint.String()
	// The endpoint is recorded before anything is sent (ep02): a dispatch
	// that breaks mid-way still names where it was attempted. Without the
	// record nothing is dispatched.
	if err := s.db.SetRunDispatchEndpoint(executionID, hostID, endpoint); err != nil {
		s.log.Error("audit", "kind", "store_error", "op", "set_run_dispatch_endpoint", "execution", executionID, "detail", err.Error())
		return &executordb.Run{ExecutionID: executionID, HostID: hostID, Class: classNotExecuted,
			Detail: "not dispatched: the dispatch endpoint could not be recorded", ExitCode: -1}
	}
	outcome, detail, err := hostrun.Dispatch(ctx, c.Client, s.jobs, executionID, params, artifact, timeout, secrets...)
	switch {
	case err != nil:
		// The connection broke during dispatch: the reconciler finds out
		// whether the job is on the host.
		s.log.Warn("audit", "kind", "run_dispatch_uncertain", "execution", executionID, "host", hostID,
			"endpoint", endpoint, "detail", err.Error())
	case outcome == hostrun.NotStarted:
		return &executordb.Run{ExecutionID: executionID, HostID: hostID, Class: hostrun.ClassPrecheckFailed,
			Detail: detail, ExitCode: -1, Endpoint: endpoint}
	default:
		if err := s.db.MarkRunRunning(executionID, hostID, endpoint); err != nil {
			s.log.Error("audit", "kind", "store_error", "op", "mark_run_running", "execution", executionID, "detail", err.Error())
		}
		s.log.Info("audit", "kind", "run_dispatched", "digest", digest, "host", hostID, "execution", executionID,
			"endpoint", endpoint)
	}
	return nil
}

func (s *Service) runResponse(executionID, hostID string, release bool) (*pb.StartDurableResponse, error) {
	st, err := s.runStatus(executionID, hostID, release)
	if err != nil {
		return nil, err
	}
	return &pb.StartDurableResponse{Run: st}, nil
}

func (s *Service) runStatus(executionID, hostID string, release bool) (*pb.RunStatus, error) {
	run, err := s.db.GetRun(executionID, hostID)
	if errors.Is(err, executordb.ErrNoRun) {
		return nil, status.Error(codes.NotFound, "no such run")
	}
	if err != nil {
		return nil, s.adminStoreError("get_run", err)
	}
	st := &pb.RunStatus{ExecutionId: run.ExecutionID, HostId: run.HostID, State: run.State, Class: run.Class, Detail: run.Detail,
		ExitCode: int32(run.ExitCode), Result: run.Result, Log: run.Log, LogTruncated: run.LogTruncated, Endpoint: run.Endpoint,
		Released: run.Released}
	if !run.DispatchedAt.IsZero() {
		st.DispatchedAtUnix = run.DispatchedAt.Unix()
	}
	if !run.FinishedAt.IsZero() {
		st.FinishedAtUnix = run.FinishedAt.Unix()
	}
	if release && run.State == executordb.RunFinished && !run.Released && !s.retainPreviewResult(run) {
		if err := s.db.ReleaseRun(executionID, hostID); err != nil {
			return nil, s.adminStoreError("release_run", err)
		}
	}
	return st, nil
}

// GetRun reports a durable run.
func (s *Service) GetRun(_ context.Context, req *pb.GetRunRequest) (*pb.GetRunResponse, error) {
	st, err := s.runStatus(req.GetExecutionId(), req.GetHostId(), req.GetRelease())
	if err != nil {
		return nil, err
	}
	return &pb.GetRunResponse{Run: st}, nil
}

func (s *Service) finishRun(r executordb.Run) {
	s.finishRunChecked(r, "")
}

// finishRunChecked stores a run's outcome and audits it. The audit names
// the endpoint the run record keeps (FinishRun keeps a stored dispatch
// endpoint when r has none), so every close path — also one without a
// connection — names where the job was dispatched. checkEndpoint, if not
// empty, is the endpoint a reconcile check used; it is audited separately
// and never replaces the dispatch endpoint (ep02).
func (s *Service) finishRunChecked(r executordb.Run, checkEndpoint string) {
	if err := s.db.FinishRun(r); err != nil {
		s.log.Error("audit", "kind", "store_error", "op", "finish_run", "execution", r.ExecutionID, "host", r.HostID, "detail", err.Error())
		return
	}
	s.clearFailoverAudited(r.ExecutionID + "/" + r.HostID)
	endpoint := r.Endpoint
	if stored, err := s.db.GetRun(r.ExecutionID, r.HostID); err != nil {
		s.log.Error("audit", "kind", "store_error", "op", "get_run", "execution", r.ExecutionID, "host", r.HostID, "detail", err.Error())
	} else {
		endpoint = stored.Endpoint
	}
	s.log.Info("audit", "kind", "run_finished", "execution", r.ExecutionID, "host", r.HostID, "class", r.Class, "exit", r.ExitCode,
		"endpoint", endpoint, "check_endpoint", checkEndpoint,
		"result_bytes", len(r.Result), "log_bytes", len(r.Log), "log_truncated", r.LogTruncated)
	// The stage engine decides on the executor's own record of the run.
	s.auth.RecordOutcome(r.ExecutionID, r.HostID, permit.OutcomeOfClass(r.Class))
	// So does the batch rollout, for a durable batch member's run.
	s.memberRunFinished(r.ExecutionID, r.HostID, r.Class)
}

// Reconcile runs reconciliation passes until ctx ends (spec 07). A pass
// needs the unlocked keyring; while locked, open runs wait.
func (s *Service) Reconcile(ctx context.Context, interval time.Duration) {
	s.setReconcileInterval(interval)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		s.ReconcileOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// setReconcileInterval stores the reconcile interval so ReconcileOnce can
// compute the backoff between failed attempts (issue #70).
func (s *Service) setReconcileInterval(d time.Duration) {
	s.reconcileBackoffMu.Lock()
	s.reconcileInterval = d
	s.reconcileBackoffMu.Unlock()
}

// ReconcileOnce checks every open run once.
func (s *Service) ReconcileOnce(ctx context.Context) {
	if !s.keys.Unlocked() {
		return
	}
	s.reconcileMu.Lock()
	defer s.reconcileMu.Unlock()
	runs, err := s.db.OpenRuns()
	if err != nil {
		s.log.Error("audit", "kind", "store_error", "op", "open_runs", "detail", err.Error())
		return
	}
	for _, run := range runs {
		if ctx.Err() != nil {
			return
		}
		// A Lock during the pass stops it before the next host connection
		// (ADR 0007, decision note 2026-11-26): open runs wait for unlock.
		if !s.keys.Unlocked() {
			return
		}
		key := run.ExecutionID + "/" + run.HostID
		if s.isDispatching(key) || s.isCollecting(key) {
			continue
		}
		s.reconcile(ctx, run)
	}
	// A container run finished before its recreation row was completed
	// (a crash in between) is judged now, from its stored result.
	s.judgeFinishedIntents()
}

// reconcileConns holds the host connections the reconciler and the
// fim.scan collect keep open. A connection is admitted only while the
// keyring is unlocked, and Lock closes every admitted one after locking the
// keyring (closeReconcileConns), both under mu. So once Lock has returned no
// reconciler connection is open and none is admitted: no new host command
// (a check, a collect session, a remove) can start, even one whose lock
// check passed just before Lock. A command already started stops with its
// connection; the job on the host is not touched (ADR 0007, decision note
// 2026-11-26).
type reconcileConns struct {
	mu    sync.Mutex
	conns map[*sshtransport.Client]struct{}
	// beforeHostOp, if set (tests only, before any pass), runs after the
	// lock check of each host operation of the reconciler and before the
	// operation, with its name and execution ID.
	beforeHostOp func(op, executionID string)
}

// admitReconcileConn records c as a reconciler connection and reports
// whether it may be used: false while the keyring is locked.
func (s *Service) admitReconcileConn(c *sshtransport.Client) bool {
	rc := &s.reconcileConns
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if !s.keys.Unlocked() {
		return false
	}
	if rc.conns == nil {
		rc.conns = map[*sshtransport.Client]struct{}{}
	}
	rc.conns[c] = struct{}{}
	return true
}

// dropReconcileConn forgets c; its owner closes it.
func (s *Service) dropReconcileConn(c *sshtransport.Client) {
	rc := &s.reconcileConns
	rc.mu.Lock()
	defer rc.mu.Unlock()
	delete(rc.conns, c)
}

// closeReconcileConns closes every admitted reconciler connection. Lock
// calls it after locking the keyring. It closes the SSH connection only
// (safe to repeat); the owner still calls the transport's Close, which is
// not safe to call concurrently. It never waits for a host.
func (s *Service) closeReconcileConns() {
	rc := &s.reconcileConns
	rc.mu.Lock()
	defer rc.mu.Unlock()
	for c := range rc.conns {
		_ = c.Client.Close()
		delete(rc.conns, c)
	}
}

// hostOpAllowed reports whether the reconciler may start the host operation
// op for the execution: only while the keyring is unlocked. It narrows the
// window; the guarantee is the connection closed by Lock.
func (s *Service) hostOpAllowed(op, executionID string) bool {
	ok := s.keys.Unlocked()
	// Tests let Lock land here, between the check and the operation.
	if h := s.reconcileConns.beforeHostOp; h != nil {
		h(op, executionID)
	}
	return ok
}

// pausedByLock reports whether the executor is locked; a host operation that
// failed then failed because Lock closed its connection. The run stays open
// for a pass after unlock and the failure is not counted.
func (s *Service) pausedByLock(run executordb.Run, op string) bool {
	if s.keys.Unlocked() {
		return false
	}
	s.log.Info("audit", "kind", "reconcile_paused", "execution", run.ExecutionID, "host", run.HostID, "op", op, "detail", "executor locked")
	return true
}

func (s *Service) setDispatching(key string, on bool) {
	s.dispatchMu.Lock()
	defer s.dispatchMu.Unlock()
	if s.dispatching == nil {
		s.dispatching = map[string]bool{}
	}
	if on {
		s.dispatching[key] = true
	} else {
		delete(s.dispatching, key)
	}
}

func (s *Service) isDispatching(key string) bool {
	s.dispatchMu.Lock()
	defer s.dispatchMu.Unlock()
	return s.dispatching[key]
}

func (s *Service) reconcile(ctx context.Context, run executordb.Run) {
	now := s.clock()
	key := run.ExecutionID + "/" + run.HostID
	eps, err := parseEndpoints(run.Endpoints)
	if err != nil {
		s.finishRun(executordb.Run{ExecutionID: run.ExecutionID, HostID: run.HostID, Class: classUnknown, Detail: "stored endpoints unusable", ExitCode: -1})
		return
	}
	reboot, waiting, err := s.db.GetRunReboot(run.ExecutionID, run.HostID)
	if err != nil {
		s.log.Error("audit", "kind", "store_error", "op", "get_run_reboot", "detail", err.Error())
		return
	}
	// A run waiting for a reboot is governed by its reboot deadline, not
	// by the reconcile deadline or the backoff below (issue #70).
	if !waiting && !s.reconcileDue(key, now) {
		return
	}
	c, err := s.connect(ctx, run.HostID, run.Fingerprint, eps)
	if err != nil && s.pausedByLock(run, "connect") {
		// A Lock during the handshake: not a failure of the host.
		return
	}
	if err != nil {
		// Retried on every due pass: a failed failover is audited once per
		// run until a host endpoint answers again (ep02).
		if _, ok := failedFailover(eps, err); ok && s.markFailoverAudited(key) {
			s.auditFailedFailover(run.HostID, eps, err, "execution", run.ExecutionID)
		}
		cls, detail := connectClass(err)
		if waiting {
			if now.After(reboot.Deadline) {
				s.finishReboot(run, reboot, classHostNotReturned, "the host did not come back from the reboot in time: "+detail, "")
				return
			}
			// Retried on the next pass; a blocked host waits for a re-pin.
			s.log.Warn("audit", "kind", "reconcile_unreachable", "execution", run.ExecutionID, "host", run.HostID, "detail", detail)
			return
		}
		attempt, nextIn, firstFail := s.noteReconcileFailure(key, now)
		if now.After(reconcileDeadline(run, firstFail)) {
			s.closeUncheckable(run, key, cls+": "+detail)
			return
		}
		s.log.Warn("audit", "kind", "reconcile_unreachable", "execution", run.ExecutionID, "host", run.HostID, "detail", detail,
			"attempt", attempt, "next_try_in", int(nextIn.Round(time.Second).Seconds()))
		return
	}
	// Lock closes the connection from here on (reconcileConns); a Lock
	// before this point refuses it.
	if !s.admitReconcileConn(c) {
		_ = c.Close()
		s.pausedByLock(run, "connect")
		return
	}
	// A fim.scan collect takes the connection over (startFimCollect).
	handedOff := false
	defer func() {
		if !handedOff {
			s.dropReconcileConn(c)
			_ = c.Close()
		}
	}()
	s.clearFailoverAudited(key)
	if waiting {
		if !s.hostOpAllowed("boot_id", run.ExecutionID) {
			s.pausedByLock(run, "boot_id")
			return
		}
		id, err := hostrun.BootID(ctx, c.Client, s.jobs)
		if err != nil && s.pausedByLock(run, "boot_id") {
			return
		}
		switch {
		case err == nil && id != reboot.OldBootID:
			s.finishReboot(run, reboot, hostrun.ClassSuccess, "rebooted and back", c.Endpoint.String())
		case now.After(reboot.Deadline):
			s.finishReboot(run, reboot, classHostNotReturned, "the host did not reboot in time", c.Endpoint.String())
		}
		return
	}
	if !s.hostOpAllowed("check", run.ExecutionID) {
		s.pausedByLock(run, "check")
		return
	}
	st, err := hostrun.Check(ctx, c.Client, s.jobs, run.ExecutionID)
	if err != nil {
		if s.pausedByLock(run, "check") {
			return
		}
		attempt, nextIn, firstFail := s.noteReconcileFailure(key, now)
		if now.After(reconcileDeadline(run, firstFail)) {
			s.closeUncheckable(run, key, "check failed: "+err.Error())
			return
		}
		s.log.Warn("audit", "kind", "reconcile_check_failed", "execution", run.ExecutionID, "host", run.HostID, "detail", err.Error(),
			"attempt", attempt, "next_try_in", int(nextIn.Round(time.Second).Seconds()))
		return
	}
	// The host is checkable again: the failure streak ends (failed collect
	// attempts are counted on).
	s.clearCheckBackoff(key)
	since := run.DispatchedAt
	if since.IsZero() {
		since = run.CreatedAt
	}
	// The run keeps the endpoint its dispatch was attempted on (stored
	// before the dispatch, also for a run still dispatching); the check
	// endpoint (an alternate after failover) is audited beside it and
	// never recorded as the dispatch endpoint (ep02).
	check := c.Endpoint.String()
	fin := executordb.Run{ExecutionID: run.ExecutionID, HostID: run.HostID, ExitCode: -1, Endpoint: run.Endpoint}
	switch st.Phase {
	case "missing":
		if run.State == executordb.RunDispatching {
			fin.Class, fin.Detail = classNotExecuted, "the job never reached the host"
		} else {
			fin.Class, fin.Detail = classUnknown, "the job directory is gone; the outcome cannot be known (not re-run)"
		}
		s.finishRunChecked(fin, check)
		// The run directory (with any secrets) may outlive the job
		// directory; remove both.
		s.removeJob(ctx, c, run, false)
	case "incomplete":
		// The dispatch was cut off before the job was stored. Give a
		// dispatch in progress its time, then end the run and remove
		// what the cut-off dispatch left behind.
		if now.Sub(since) > stuckDispatched {
			fin.Class, fin.Detail = classNotExecuted, "the dispatch was cut off before the job was stored"
			s.finishRunChecked(fin, check)
			s.removeJob(ctx, c, run, false)
		}
	case "dispatched":
		if now.Sub(since) > stuckDispatched {
			fin.Class, fin.Detail = classNotExecuted, "the job was stored but never started"
			s.finishRunChecked(fin, check)
			s.removeJob(ctx, c, run, false)
		} else if run.State == executordb.RunDispatching {
			_ = s.db.MarkRunRunning(run.ExecutionID, run.HostID, run.Endpoint)
		}
	case "running":
		if run.State == executordb.RunDispatching {
			_ = s.db.MarkRunRunning(run.ExecutionID, run.HostID, run.Endpoint)
		}
	case "dead":
		fin.Class, fin.Detail = hostrun.ClassScriptInterrupted, "the job ended without a result (host reboot or kill)"
		if now.Sub(since) >= run.Timeout {
			fin.Class, fin.Detail = hostrun.ClassExecutionTimeout, "the job did not finish within its timeout"
		}
		s.finishRunChecked(fin, check)
		// A killed job never ran its own cleanup: remove the job and run
		// directories (and any secrets) now.
		s.removeJob(ctx, c, run, true)
	case "finished":
		if run.ActionID == permit.FimScanActionID {
			handedOff = s.startFimCollect(ctx, c, run, fin, st.ExitCode, check)
			return
		}
		if !s.hostOpAllowed("collect", run.ExecutionID) {
			s.pausedByLock(run, "collect")
			return
		}
		res, err := hostrun.Collect(ctx, c.Client, s.jobs, run.ExecutionID, st.ExitCode)
		if err != nil {
			if s.pausedByLock(run, "collect") {
				return
			}
			s.log.Warn("audit", "kind", "reconcile_collect_failed", "execution", run.ExecutionID, "host", run.HostID, "detail", err.Error())
			return
		}
		// Secret values never leave the executor in a result or log.
		if err := s.redactDurable(run, &res); err != nil {
			s.log.Warn("audit", "kind", "reconcile_waits_for_vault", "execution", run.ExecutionID, "host", run.HostID)
			return
		}
		fin.Class, fin.Detail, fin.ExitCode = res.Class, res.Detail, res.ExitCode
		fin.Result, fin.Log, fin.LogTruncated = res.Result, res.Log, res.LogTruncated
		if old, ok := hostrun.AwaitReboot(res.Result); ok && res.Class == hostrun.ClassSuccess {
			// The job scheduled a reboot: the run ends when the host is
			// back with a new boot ID, or as host_not_returned.
			// The action's timeout covers the job and the reboot.
			deadline := since.Add(run.Timeout)
			if err := s.db.AddRunReboot(executordb.RunReboot{ExecutionID: run.ExecutionID, HostID: run.HostID, OldBootID: old,
				Deadline: deadline, ExitCode: res.ExitCode, Result: res.Result, Log: res.Log, LogTruncated: res.LogTruncated}); err != nil {
				s.log.Error("audit", "kind", "store_error", "op", "add_run_reboot", "detail", err.Error())
				return
			}
			s.log.Info("audit", "kind", "run_awaits_reboot", "execution", run.ExecutionID, "host", run.HostID, "deadline", deadline.UTC())
		} else {
			s.finishRunChecked(fin, check)
		}
		// Stored: the job directory can go (the tmpfiles rule is the
		// fallback, spec 07).
		s.removeJob(ctx, c, run, true)
	}
}

// Collecting a fim.scan result (ADR 0007, decision note 2026-11-26). A job
// dispatched before a Lock or a revocation runs to its end; its result is
// collected and used like any other run's. While the executor is locked no
// collect touches the host: a collect in progress is aborted at Lock and
// the run stays open until a pass after unlock.
const (
	// fimCollectTimeout bounds one collect of a fim.scan result (document
	// and log), measured on the service clock and in real time. The
	// stream itself may take up to about 19 minutes for a 128 MiB document
	// at hostrun's minimum rate.
	fimCollectTimeout = 20 * time.Minute
	// maxFimCollectAttempts is how many collects of one run may fail
	// (error or time limit; a Lock abort does not count) before the run is
	// closed as classCollectFailed.
	maxFimCollectAttempts = 3
	// maxConcurrentCollects bounds the fim.scan collects in flight; a run
	// beyond it waits for a later pass.
	maxConcurrentCollects = 2
	// collectWatchInterval is how often a running collect checks the
	// keyring lock and its time limit.
	collectWatchInterval = 50 * time.Millisecond
	// classCollectFailed closes a fim.scan run whose result could not be
	// collected within maxFimCollectAttempts.
	classCollectFailed = "collect_failed"
	// collectMarkPrefix marks an in-flight collect in the dispatching set.
	collectMarkPrefix = "collect/"
)

var (
	// errCollectLocked aborts a collect because the executor was locked.
	errCollectLocked = errors.New("executor locked during collect")
	// errCollectTimeout aborts a collect that passed fimCollectTimeout.
	errCollectTimeout = errors.New("collect time limit passed")
)

// markCollecting records an in-flight collect of the run key and reports
// whether it may start: not already collecting and below
// maxConcurrentCollects.
func (s *Service) markCollecting(key string) bool {
	s.dispatchMu.Lock()
	defer s.dispatchMu.Unlock()
	if s.dispatching == nil {
		s.dispatching = map[string]bool{}
	}
	if s.dispatching[collectMarkPrefix+key] {
		return false
	}
	n := 0
	for k := range s.dispatching {
		if strings.HasPrefix(k, collectMarkPrefix) {
			n++
		}
	}
	if n >= maxConcurrentCollects {
		return false
	}
	s.dispatching[collectMarkPrefix+key] = true
	return true
}

func (s *Service) unmarkCollecting(key string) {
	s.setDispatching(collectMarkPrefix+key, false)
}

// isCollecting reports whether a collect of the run key is in flight.
func (s *Service) isCollecting(key string) bool {
	return s.isDispatching(collectMarkPrefix + key)
}

// startFimCollect starts collecting a finished fim.scan run over c in its
// own goroutine, so a slow host never holds reconcileMu or the pass over
// other runs. It reports whether it took c over (and closes it); false
// leaves the run for a later pass.
func (s *Service) startFimCollect(ctx context.Context, c *sshtransport.Client, run, fin executordb.Run, exitCode int, check string) bool {
	key := run.ExecutionID + "/" + run.HostID
	if !s.markCollecting(key) {
		return false
	}
	go func() {
		defer s.unmarkCollecting(key)
		// Runs before the deferred Close in collectFimScan has returned to
		// here; Lock may still close the SSH connection until then.
		defer s.dropReconcileConn(c)
		s.collectFimScan(ctx, c, run, fin, exitCode, check)
	}()
	return true
}

// lockCheckWriter passes the checked result bytes to next (the fim.scan
// parser) and aborts the stream at the first chunk that arrives while the
// executor is locked.
type lockCheckWriter struct {
	s    *Service
	next io.Writer
}

func (w lockCheckWriter) Write(p []byte) (int, error) {
	if !w.s.keys.Unlocked() {
		return 0, errCollectLocked
	}
	return w.next.Write(p)
}

// collectFimScan closes a finished fim.scan run (a durable read, see
// dispatchDurableRead) and closes c. Its result is read with the fim.scan
// document limit (hostrun.MaxDurableResultLimit, 128 MiB), streamed and
// checked as it passes, never buffered: the run keeps class, exit status
// and the bounded log, never the document (MaxResponseSize is 64 MiB, the
// document up to 128 MiB). The streamed bytes go to the fim.scan parser
// (startFimScanStream) under the run's frozen mode and profile and k_host;
// a complete run becomes the host's retained set, an incomplete one
// replaces nothing (intakeFimScan, integrity_scan.go). The detail says
// which, without host bytes. Previously the checked bytes were discarded.
//
// The collect is bounded by fimCollectTimeout and aborted at Lock: Lock
// closes its connection (reconcileConns), so no session of it starts after
// Lock returned; the lock is also checked before it starts, every
// collectWatchInterval and before each streamed chunk. An aborted collect
// leaves the run open. A failed collect is
// retried on later passes up to maxFimCollectAttempts, then the run is
// closed as classCollectFailed.
func (s *Service) collectFimScan(ctx context.Context, c *sshtransport.Client, run, fin executordb.Run, exitCode int, check string) {
	key := run.ExecutionID + "/" + run.HostID
	base, abort := context.WithCancelCause(ctx)
	defer abort(nil)
	collectCtx, stop := context.WithTimeoutCause(base, fimCollectTimeout, errCollectTimeout)
	defer stop()
	// The connection is closed when the collect ends or is aborted: a
	// stalled session cannot outlive the abort.
	defer closeReadConnectionOnCancel(collectCtx, c)()
	if !s.hostOpAllowed("collect", run.ExecutionID) {
		s.log.Info("audit", "kind", "reconcile_collect_paused", "execution", run.ExecutionID, "host", run.HostID, "detail", "executor locked")
		return
	}
	// The parse options (frozen mode and profile, k_host) are settled
	// before the host is touched. A locked or uninitialised vault is no
	// failure: the run waits, like a redaction that needs the vault. A run
	// that can never be parsed is still collected, so its job is closed,
	// and reported as incomplete.
	var noParse fimIntakeReason
	opts, err := s.fimScanOptions(collectCtx, run)
	switch {
	case err == nil:
		defer clear(opts.HostKey)
	case errors.Is(err, errFimNoOptions):
		noParse = fimReasonNoOptions
	case errors.Is(err, ErrFIMKeyInvalid) || errors.Is(err, ErrFIMHostID):
		noParse = fimReasonKeyInvalid
	case errors.Is(err, ErrFIMKeyUnavailable):
		s.log.Warn("audit", "kind", "reconcile_waits_for_vault", "execution", run.ExecutionID, "host", run.HostID, "detail", "fim host key unavailable")
		return
	default:
		// The collect context ended.
		return
	}
	start := s.clock()
	s.log.Info("audit", "kind", "reconcile_collect_started", "execution", run.ExecutionID, "host", run.HostID)
	go func() {
		t := time.NewTicker(collectWatchInterval)
		defer t.Stop()
		for {
			select {
			case <-collectCtx.Done():
				return
			case <-t.C:
			}
			if !s.keys.Unlocked() {
				abort(errCollectLocked)
				return
			}
			if s.clock().Sub(start) > fimCollectTimeout {
				abort(errCollectTimeout)
				return
			}
		}
	}()
	var parseOpts *fimscan.Options
	if noParse == "" {
		parseOpts = &opts
	}
	stream := startFimScanStream(collectCtx, parseOpts)
	res, err := hostrun.CollectStream(collectCtx, c.Client, s.jobs, run.ExecutionID, exitCode, hostrun.MaxDurableResultLimit, lockCheckWriter{s, stream})
	parsed, parseErr := stream.finish(err)
	if err != nil {
		cause := context.Cause(collectCtx)
		switch {
		case errors.Is(err, errCollectLocked) || errors.Is(cause, errCollectLocked) || !s.keys.Unlocked():
			// Not a failure: resumed by a pass after unlock.
			s.log.Info("audit", "kind", "reconcile_collect_paused", "execution", run.ExecutionID, "host", run.HostID, "detail", "executor locked")
			return
		case ctx.Err() != nil:
			// The reconciler is shutting down; the run stays open.
			return
		}
		reason := err.Error()
		if errors.Is(cause, errCollectTimeout) {
			reason = fmt.Sprintf("the collect did not finish within %s", fimCollectTimeout)
		}
		attempt := s.noteCollectFailure(key)
		if attempt < maxFimCollectAttempts {
			s.log.Warn("audit", "kind", "reconcile_collect_failed", "execution", run.ExecutionID, "host", run.HostID,
				"detail", boundReason(reason), "attempt", attempt, "max_attempts", maxFimCollectAttempts)
			return
		}
		s.clearReconcileBackoff(key)
		fin.Class = classCollectFailed
		fin.Detail = fmt.Sprintf("the fim-scan result could not be collected in %d attempts (last: %s); the job ran, its result is not used",
			attempt, boundReason(reason))
		s.log.Warn("audit", "kind", "reconcile_collect_gave_up", "execution", run.ExecutionID, "host", run.HostID,
			"detail", fin.Detail, "attempts", attempt)
		s.finishRunChecked(fin, check)
		s.removeJob(collectCtx, c, run, true)
		return
	}
	s.clearReconcileBackoff(key)
	fin.Class, fin.Detail, fin.ExitCode = res.Class, res.Detail, res.ExitCode
	fin.Log, fin.LogTruncated = res.Log, res.LogTruncated
	// The intake runs before the run is closed: a crash in between
	// collects the run again, and retaining the same run twice gives the
	// same set.
	outcome := s.intakeFimScan(fimIntakeInput{run: run, res: parsed, parseErr: parseErr, noParse: noParse,
		class: res.Class, exitCode: res.ExitCode, truncated: res.Truncated})
	s.auditFimIntake(run, outcome)
	intake := outcome.detail(res.Bytes)
	if res.Class == hostrun.ClassSuccess || fin.Detail == "" {
		fin.Detail = intake
	} else {
		fin.Detail = boundReason(fin.Detail) + "; " + intake
	}
	s.finishRunChecked(fin, check)
	s.removeJob(collectCtx, c, run, true)
}

// removeJob removes the job and run directories of a closed run (the
// tmpfiles rule is the fallback, spec 07). It does not touch the host once
// the executor is locked; a Remove that Lock cut off is not a failure.
// auditFailure audits any other failed removal.
func (s *Service) removeJob(ctx context.Context, c *sshtransport.Client, run executordb.Run, auditFailure bool) {
	if !s.hostOpAllowed("remove", run.ExecutionID) {
		s.log.Info("audit", "kind", "job_cleanup_skipped", "execution", run.ExecutionID, "host", run.HostID, "detail", "executor locked")
		return
	}
	err := hostrun.Remove(ctx, c.Client, s.jobs, run.ExecutionID)
	if err == nil || !auditFailure {
		return
	}
	if !s.keys.Unlocked() {
		s.log.Info("audit", "kind", "job_cleanup_skipped", "execution", run.ExecutionID, "host", run.HostID, "detail", "executor locked")
		return
	}
	s.log.Warn("audit", "kind", "job_cleanup_failed", "execution", run.ExecutionID, "host", run.HostID, "detail", err.Error())
}

// classHostNotReturned: a rebooted host did not come back (spec 07/11).
const classHostNotReturned = "host_not_returned"

// finishReboot ends a run that waited for a reboot. checkEndpoint is the
// endpoint the boot ID was read over ("" without a connection); the run
// keeps its dispatch endpoint.
func (s *Service) finishReboot(run executordb.Run, r executordb.RunReboot, class, detail, checkEndpoint string) {
	s.finishRunChecked(executordb.Run{ExecutionID: run.ExecutionID, HostID: run.HostID, Class: class, Detail: detail, ExitCode: r.ExitCode,
		Result: r.Result, Log: r.Log, LogTruncated: r.LogTruncated, Endpoint: run.Endpoint}, checkEndpoint)
	if err := s.db.DeleteRunReboot(run.ExecutionID, run.HostID); err != nil {
		s.log.Error("audit", "kind", "store_error", "op", "delete_run_reboot", "detail", err.Error())
	}
}

// Reconcile deadline and backoff (issue #70).
const (
	// reconcileGrace is added to a run's timeout before the reconciler
	// gives up on a host it cannot check: the job may have run, and the
	// run is closed as unknown — never re-run (spec 07).
	reconcileGrace = 24 * time.Hour
	// maxReconcileBackoff caps the delay between failed reconcile
	// attempts of one run.
	maxReconcileBackoff = 30 * time.Minute
	// maxReconcileReason bounds a failure reason embedded in a stored
	// detail or audit record; the reason is untrusted host output.
	maxReconcileReason = 200
)

// reconcileBackoffState is the per-run failure state between reconcile
// attempts (issue #70).
type reconcileBackoffState struct {
	attempts  int
	firstFail time.Time
	lastTry   time.Time
	// collectFails counts failed fim.scan collects of the run; it survives
	// a successful check (clearCheckBackoff).
	collectFails int
}

// reconcileDeadline is when a run that is not waiting for a reboot stops
// being checkable: dispatch time plus the action's timeout plus
// reconcileGrace (issue #70). A stored run always has a creation time; if
// both timestamps are missing (a damaged row), the first failed attempt
// seen by this process is the start, so the run still gets a full grace
// period instead of being closed at once (review rv70).
func reconcileDeadline(run executordb.Run, firstFail time.Time) time.Time {
	since := run.DispatchedAt
	if since.IsZero() {
		since = run.CreatedAt
	}
	if since.IsZero() {
		since = firstFail
	}
	return since.Add(run.Timeout + reconcileGrace)
}

// reconcileBackoffDelay is how long to wait after attempts consecutive
// failed reconcile attempts: interval * 2^(attempts-1), capped at
// maxReconcileBackoff. A zero interval means no backoff (ReconcileOnce
// called directly without Reconcile).
func reconcileBackoffDelay(interval time.Duration, attempts int) time.Duration {
	if interval <= 0 || attempts <= 0 {
		return 0
	}
	d := interval
	for i := 1; i < attempts; i++ {
		d *= 2
		if d > maxReconcileBackoff {
			return maxReconcileBackoff
		}
	}
	if d > maxReconcileBackoff {
		return maxReconcileBackoff
	}
	return d
}

// reconcileDue reports whether a run with failed attempts may be tried
// again at now (issue #70). A run without recorded failures is always due.
func (s *Service) reconcileDue(key string, now time.Time) bool {
	s.reconcileBackoffMu.Lock()
	defer s.reconcileBackoffMu.Unlock()
	st, ok := s.reconcileBackoff[key]
	if !ok {
		return true
	}
	return !now.Before(st.lastTry.Add(reconcileBackoffDelay(s.reconcileInterval, st.attempts)))
}

// noteReconcileFailure records one failed reconcile attempt and returns
// the attempt count, the delay until the next try and the time of the
// first failure in this streak (issue #70).
func (s *Service) noteReconcileFailure(key string, now time.Time) (int, time.Duration, time.Time) {
	s.reconcileBackoffMu.Lock()
	defer s.reconcileBackoffMu.Unlock()
	if s.reconcileBackoff == nil {
		s.reconcileBackoff = map[string]*reconcileBackoffState{}
	}
	st, ok := s.reconcileBackoff[key]
	if !ok {
		st = &reconcileBackoffState{}
		s.reconcileBackoff[key] = st
	}
	if st.firstFail.IsZero() {
		st.firstFail = now
	}
	st.attempts++
	st.lastTry = now
	return st.attempts, reconcileBackoffDelay(s.reconcileInterval, st.attempts), st.firstFail
}

// clearReconcileBackoff drops the failure state of a run that was checked
// successfully or finished (issue #70).
func (s *Service) clearReconcileBackoff(key string) {
	s.reconcileBackoffMu.Lock()
	defer s.reconcileBackoffMu.Unlock()
	delete(s.reconcileBackoff, key)
	delete(s.failoverAudited, key)
}

// clearCheckBackoff ends the check failure streak of a run that was checked
// successfully, keeping its count of failed collects.
func (s *Service) clearCheckBackoff(key string) {
	s.reconcileBackoffMu.Lock()
	defer s.reconcileBackoffMu.Unlock()
	delete(s.failoverAudited, key)
	st, ok := s.reconcileBackoff[key]
	if !ok {
		return
	}
	if st.collectFails == 0 {
		delete(s.reconcileBackoff, key)
		return
	}
	st.attempts, st.firstFail, st.lastTry = 0, time.Time{}, time.Time{}
}

// noteCollectFailure records one failed collect of a run and returns the
// number of failed collects so far.
func (s *Service) noteCollectFailure(key string) int {
	s.reconcileBackoffMu.Lock()
	defer s.reconcileBackoffMu.Unlock()
	if s.reconcileBackoff == nil {
		s.reconcileBackoff = map[string]*reconcileBackoffState{}
	}
	st, ok := s.reconcileBackoff[key]
	if !ok {
		st = &reconcileBackoffState{}
		s.reconcileBackoff[key] = st
	}
	st.collectFails++
	return st.collectFails
}

// markFailoverAudited records that the failed failover of the run key is
// audited and reports whether it was not yet (ep02).
func (s *Service) markFailoverAudited(key string) bool {
	s.reconcileBackoffMu.Lock()
	defer s.reconcileBackoffMu.Unlock()
	if s.failoverAudited[key] {
		return false
	}
	if s.failoverAudited == nil {
		s.failoverAudited = map[string]bool{}
	}
	s.failoverAudited[key] = true
	return true
}

// clearFailoverAudited forgets the mark once a host endpoint answered, so
// a later failed failover of the run is audited again.
func (s *Service) clearFailoverAudited(key string) {
	s.reconcileBackoffMu.Lock()
	defer s.reconcileBackoffMu.Unlock()
	delete(s.failoverAudited, key)
}

// closeUncheckable ends a run whose host could not be checked before the
// reconcile deadline (issue #70). The job may have run: reconcile-first
// runs are never re-run (spec 07). The remote job directory is not removed
// — there is no connection; the host's tmpfiles rule is the fallback
// (spec 07).
func (s *Service) closeUncheckable(run executordb.Run, key, reason string) {
	s.clearReconcileBackoff(key)
	detail := "the host could not be checked before the reconcile deadline (" + boundReason(reason) + "); the job may have run and is not re-run"
	s.log.Warn("audit", "kind", "reconcile_deadline_passed", "execution", run.ExecutionID, "host", run.HostID, "detail", detail)
	s.finishRun(executordb.Run{ExecutionID: run.ExecutionID, HostID: run.HostID, Class: classUnknown, Detail: detail, ExitCode: -1})
}

// boundReason makes a failure reason safe to embed in a stored detail and
// an audit record (issue #70): control characters become spaces (the
// reason may contain host output; review rv70) and the result is limited
// to maxReconcileReason runes.
func boundReason(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, s)
	r := []rune(s)
	if len(r) <= maxReconcileReason {
		return s
	}
	return string(r[:maxReconcileReason]) + "…"
}
