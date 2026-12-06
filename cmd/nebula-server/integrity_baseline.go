// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/canonical"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executorclient"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimbaseline"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimstore"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
)

// I2 baseline list on the server (ADR 0015 D7 "Server compromise";
// decision (c) option 1, step 1, in
// docs/implementation/integrity-wiring-decisions.md).
//
// The server keeps each host's approved list in fimstore, in the server
// database, exactly as the executor rendered the approved proposal
// (recordApprovedProposal, called by the browser approval page of fi13;
// see there). It
// sends that list to the executor's CompareBaselineList once at start and
// after every completed fim.scan run of the host. It sends the list, never
// a digest: the executor recomputes the digest and compares it with the
// one it holds. The answer is a result only:
//
//   - match: the list is the approved one;
//   - none: the executor holds no approved digest for the host;
//   - mismatch: the executor opens or updates an `integrity.baseline_tamper`
//     finding, which /integrity/status shows from the executor's status. The
//     server logs it and changes nothing: a mismatch is the executor's
//     finding about the server's list, never a reason to replace that list;
//   - unavailable: the executor could not be asked (not connected, busy, its
//     deadline). This is not a mismatch; the host is asked again on the next
//     tick;
//   - list changed: an approval landed while the list was read; the stream
//     is aborted before the executor judges it and the host is asked again
//     on the next tick.
//
// The server computes no baseline digest (step 2 of option 1; previously
// fimstore's Propose/Approve computed one and recordApprovedProposal
// compared it with the executor's). fimstore stores the list with the
// digest the executor named; whether the list hashes to it is decided by
// the executor at every comparison.

const (
	// baselineWatchInterval is how often the server looks for completed
	// fim.scan runs and retries hosts whose comparison was unavailable.
	baselineWatchInterval = time.Minute
	// baselineWatchMaxHosts bounds the comparisons of one tick; the rest
	// wait for the next one.
	baselineWatchMaxHosts = 64
	// baselineScanOverlap is how far, in seconds, the scan watch looks back
	// behind the latest finish time it has seen. A run committed after a
	// tick with a finish time at or below that one (the same second, or a
	// concurrent execution that committed later) is still found; runs
	// already seen in the window are not compared again. The window also
	// bounds what one tick reads: the fim.scan runs of these minutes. (A
	// row limit is deliberately not used: with more seen runs than the
	// limit in the window, newer runs would never be read.)
	baselineScanOverlap = 15 * 60
)

// Log messages; fixed text, so no host data reaches the message itself.
const (
	baselineMatchMsg       = "integrity baseline: the executor confirmed the server's list"
	baselineNoneMsg        = "integrity baseline: the executor holds no approved baseline for the host"
	baselineMismatchMsg    = "integrity baseline: the executor reports a mismatch of the server's list (integrity.baseline_tamper); the stored list is kept"
	baselineNoListMsg      = "integrity baseline: the server holds no approved list for the host; nothing sent"
	baselineUnavailableMsg = "integrity baseline: executor not available; comparison retried later"
	baselineChangedMsg     = "integrity baseline: the approved list changed while it was sent; stream aborted, comparison retried later"
	baselineErrorMsg       = "integrity baseline: comparison failed"

	baselineReportStoredMsg      = "integrity baseline: the executor confirmed the reported CLI approval; list stored"
	baselineReportMismatchMsg    = "integrity baseline: the executor reports a mismatch of the reported CLI approval (integrity.baseline_tamper); nothing stored"
	baselineReportNoneMsg        = "integrity baseline: the executor holds no approved baseline for the reported CLI approval; nothing stored"
	baselineReportUnavailableMsg = "integrity baseline: executor not available to confirm the reported CLI approval; nothing stored"
)

// baselineOutcome is the result of one comparison as the server sees it.
type baselineOutcome string

// Comparison outcomes.
const (
	baselineMatch       baselineOutcome = "match"
	baselineMismatch    baselineOutcome = "mismatch"
	baselineNone        baselineOutcome = "executor_none"
	baselineNoList      baselineOutcome = "no_server_list"
	baselineUnavailable baselineOutcome = "unavailable"
	// baselineChanged: an approval landed while the list was read; the
	// stream was aborted before the executor judged it.
	baselineChanged baselineOutcome = "list_changed"
)

// Errors callers branch on.
var (
	// errBaselineUnknownHost: the canonical host ID has no host row.
	errBaselineUnknownHost = errors.New("integrity baseline: unknown host")
	// errBaselineNotAsApproved: the list rebuilt from an approved proposal
	// is not the list the executor rendered (another host, a malformed
	// entry or digest, another entry count, or a difference that does not
	// apply to the stored list); nothing is stored.
	errBaselineNotAsApproved = errors.New("integrity baseline: rebuilt list differs from the approved proposal")
	// errBaselineUnexpectedResult: the executor answered with no known
	// result.
	errBaselineUnexpectedResult = errors.New("integrity baseline: unexpected comparison result")
	// errBaselineListChanged: the stored list changed between building the
	// header and streaming the entries; the stream is aborted.
	errBaselineListChanged = errors.New("integrity baseline: approved list changed during the comparison")
	// errBaselineReportNotConfirmed: the executor did not confirm a
	// reported CLI approval's list (mismatch or none); nothing is stored.
	errBaselineReportNotConfirmed = errors.New("integrity baseline: the executor did not confirm the reported list")
	// errBaselineReportUnavailable: the executor could not be asked to
	// confirm a reported CLI approval's list; nothing is stored.
	errBaselineReportUnavailable = errors.New("integrity baseline: the executor could not confirm the reported list")
)

func init() {
	registerServerFeature(serverFeature{name: "integrity-baseline", pages: wireIntegrityBaseline})
}

// baselineSender is the executor call the comparison needs; lazyExecutor
// and *executorclient.Client implement it.
type baselineSender interface {
	SendBaselineList(ctx context.Context, h *pb.CompareBaselineListHeader, mounts []*pb.BaselineListMount, entries executorclient.BaselineListEntries) (pb.BaselineDigestComparison, error)
}

// baselineSync keeps the approved lists and compares them at the executor.
type baselineSync struct {
	db    *sql.DB
	store *fimstore.Store
	exec  baselineSender
	log   *slog.Logger
	now   func() time.Time

	// answers holds the executor's latest comparison answer per host
	// (match, mismatch, none); the approval page shows it.
	mu      sync.Mutex
	answers map[string]baselineAnswer
}

// baselineAnswer is one comparison answer of the executor.
type baselineAnswer struct {
	outcome baselineOutcome
	at      time.Time
}

func newBaselineSync(db *sql.DB, exec baselineSender, log *slog.Logger, now func() time.Time) (*baselineSync, error) {
	if exec == nil || log == nil {
		return nil, errors.New("integrity baseline: executor and logger are required")
	}
	if now == nil {
		now = time.Now
	}
	st, err := fimstore.New(db, now)
	if err != nil {
		return nil, fmt.Errorf("integrity baseline: %w", err)
	}
	return &baselineSync{db: db, store: st, exec: exec, log: log, now: now, answers: map[string]baselineAnswer{}}, nil
}

// wireIntegrityBaseline starts the comparison loop and mounts the
// approval page (ui.IntegrityBaseline, admin only). Without an executor
// there is nothing to compare with or approve.
func wireIntegrityBaseline(d serverDeps, mux *http.ServeMux) error {
	if d.exec == nil || d.db == nil {
		return nil
	}
	b, err := newBaselineSync(d.db, d.exec, d.log, time.Now)
	if err != nil {
		return err
	}
	if mux != nil && d.isAdmin != nil {
		if err := mountBaselinePage(mux, b, d.exec, d.isAdmin, d.log); err != nil {
			return err
		}
	}
	if err := d.run(b.run); err != nil {
		return fmt.Errorf("start integrity baseline comparison: %w", err)
	}
	return nil
}

// mountBaselinePage adds the baseline approval page (ADR 0015 D7, IG-06)
// to mux, the session-checked page mux. isAdmin is the admin rule; the
// page refuses (403) every other request. A browser approval the
// executor accepted stores the list of the proposal the executor rendered
// (recordApprovedProposal), which the comparison loop then sends.
func mountBaselinePage(mux *http.ServeMux, b *baselineSync, exec ui.IntegrityBaselineExecutor, isAdmin func(context.Context) bool, log *slog.Logger) error {
	page, err := ui.NewIntegrityBaseline(ui.IntegrityBaselineOptions{
		Executor:   exec,
		Hosts:      b.pageHosts,
		ServerList: b.hasServerList,
		Approved:   b.approvedThroughPage,
		ConfirmCLI: b.confirmedThroughPage,
		Authorize:  func(r *http.Request) bool { return isAdmin(r.Context()) },
		Now:        b.now,
		Log:        log,
	})
	if err != nil {
		return fmt.Errorf("integrity baseline page: %w", err)
	}
	page.Register(mux)
	return nil
}

// baselinePageHosts bounds the hosts the page reads; the page shows fewer.
const baselinePageHosts = 1000

// pageHosts lists the managed hosts with the executor's latest comparison
// answer about the server's list.
func (b *baselineSync) pageHosts(ctx context.Context) ([]ui.IntegrityBaselineHost, error) {
	rows, err := b.db.QueryContext(ctx, `SELECT name FROM hosts ORDER BY name LIMIT ?`, baselinePageHosts)
	if err != nil {
		return nil, fmt.Errorf("list hosts for the baseline page: %w", err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, fmt.Errorf("list hosts for the baseline page: %w", err)
		}
		names = append(names, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list hosts for the baseline page: %w", err)
	}
	rows.Close()
	stored, err := b.storedHosts(ctx)
	if err != nil {
		return nil, fmt.Errorf("list hosts for the baseline page: %w", err)
	}
	var out []ui.IntegrityBaselineHost
	for _, h := range names {
		if !canonical.ValidHostID(h) {
			continue
		}
		x := ui.IntegrityBaselineHost{ID: h, NoServerList: !stored[h]}
		if a, ok := b.answer(h); ok {
			x.ComparedAt = a.at
			switch a.outcome {
			case baselineMatch:
				x.Comparison = ui.IntegrityComparisonMatch
			case baselineMismatch:
				x.Comparison = ui.IntegrityComparisonMismatch
			case baselineNone:
				x.Comparison = ui.IntegrityComparisonNone
			}
		}
		out = append(out, x)
	}
	return out, nil
}

// hasServerList reports whether the server holds an approved list for
// host, the list a browser approval is recorded on.
func (b *baselineSync) hasServerList(ctx context.Context, host string) (bool, error) {
	id, err := b.hostRow(ctx, host)
	if err != nil {
		return false, err
	}
	_, err = b.store.GetApproved(ctx, id)
	switch {
	case errors.Is(err, fimstore.ErrNoBaseline):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("read approved list of %s: %w", host, err)
	}
	return true, nil
}

func (b *baselineSync) answer(host string) (baselineAnswer, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	a, ok := b.answers[host]
	return a, ok
}

// baselineRecordTimeout bounds recording a browser approval and the
// comparison after it, on a context detached from the browser request.
const baselineRecordTimeout = 30 * time.Second

// approvedThroughPage stores the list of a proposal the executor approved
// through the page and compares it at once. The executor has already
// committed: the work runs on a context of its own, detached from the
// browser request's cancellation and bounded by baselineRecordTimeout,
// so an aborted request does not leave the server's list behind. An error
// is returned to the page, which logs it and notes it in the approval's
// audit event.
func (b *baselineSync) approvedThroughPage(ctx context.Context, host string, p *pb.BaselineProposal) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), baselineRecordTimeout)
	defer cancel()
	if _, err := b.recordApprovedProposal(ctx, host, p); err != nil {
		return err
	}
	_, _ = b.compareHost(ctx, host)
	return nil
}

// confirmedThroughPage takes over the list of a CLI approval the admin
// confirmed on the page (decided: confirmation by button on the baseline
// page, designfragen #12 B, #15 C): recordReportedApproval with the
// proposal the executor rendered for the page, stored only on the
// executor's match. Like approvedThroughPage it runs on a context of its
// own, so an aborted browser request does not leave a confirmed list
// unstored. The errors wrap the ui.ErrIntegrityCLI* sentinels the page
// branches on.
func (b *baselineSync) confirmedThroughPage(ctx context.Context, host string, p *pb.BaselineProposal) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), baselineRecordTimeout)
	defer cancel()
	_, err := b.recordReportedApproval(ctx, host, p)
	return err
}

// ProposeBaseline implements ui.IntegrityBaselineExecutor.
func (l *lazyExecutor) ProposeBaseline(ctx context.Context, in *pb.ProposeBaselineRequest, opts ...grpc.CallOption) (*pb.ProposeBaselineResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ProposeBaseline(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// ListPendingBaselines implements ui.IntegrityBaselineExecutor.
func (l *lazyExecutor) ListPendingBaselines(ctx context.Context, in *pb.ListPendingBaselinesRequest, opts ...grpc.CallOption) (*pb.ListPendingBaselinesResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.ListPendingBaselines(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// CommitBaselineProposal implements ui.IntegrityBaselineExecutor.
func (l *lazyExecutor) CommitBaselineProposal(ctx context.Context, in *pb.CommitBaselineProposalRequest, opts ...grpc.CallOption) (*pb.CommitBaselineProposalResponse, error) {
	if c := l.c.Load(); c != nil {
		return c.CommitBaselineProposal(ctx, in, opts...)
	}
	return nil, errNotConnected
}

// run compares every stored list once, then, every baselineWatchInterval,
// the lists of hosts with a newly completed fim.scan run. A host whose
// comparison was unavailable stays due until the executor answers.
func (b *baselineSync) run(ctx context.Context) {
	w := newScanWatch(b.now().Unix())
	due, err := b.storedHosts(ctx)
	if err != nil {
		b.log.Error(baselineErrorMsg, "error", err.Error())
	}
	ticker := time.NewTicker(baselineWatchInterval)
	defer ticker.Stop()
	for {
		b.tick(ctx, due, w)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// scanRun identifies one finished host run of a fim.scan execution. The
// finish time is part of it: a retried stage finishes the same row again.
type scanRun struct {
	execution  string
	host       string
	finishedAt int64
}

// scanWatch remembers which finished fim.scan runs have been seen. since is
// the latest finish time seen; runs that finished up to baselineScanOverlap
// seconds before it are still looked at, and seen holds the runs of that
// window so they trigger a comparison only once.
type scanWatch struct {
	since int64
	seen  map[scanRun]struct{}
}

func newScanWatch(since int64) *scanWatch {
	return &scanWatch{since: since, seen: map[scanRun]struct{}{}}
}

// tick adds the hosts with a newly seen successful fim.scan run to due and
// compares up to baselineWatchMaxHosts of them. A host stays in due only
// when its comparison was unavailable, the list changed while it was sent,
// or the tick limit left it out.
func (b *baselineSync) tick(ctx context.Context, due map[string]bool, w *scanWatch) {
	scans, err := b.finishedScans(ctx, w)
	if err != nil {
		b.log.Error(baselineErrorMsg, "error", err.Error())
	}
	for _, h := range scans {
		due[h] = true
	}
	hosts := make([]string, 0, len(due))
	for h := range due {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	for i, h := range hosts {
		if i >= baselineWatchMaxHosts || ctx.Err() != nil {
			break
		}
		if out, _ := b.compareHost(ctx, h); out != baselineUnavailable && out != baselineChanged {
			delete(due, h)
		}
	}
}

// storedHosts returns the canonical IDs of the hosts with an approved list.
func (b *baselineSync) storedHosts(ctx context.Context) (map[string]bool, error) {
	rows, err := b.db.QueryContext(ctx, `SELECT h.name FROM fim_baselines f JOIN hosts h ON h.id = f.host_id ORDER BY h.name`)
	if err != nil {
		return map[string]bool{}, fmt.Errorf("list hosts with a baseline: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return out, fmt.Errorf("list hosts with a baseline: %w", err)
		}
		out[h] = true
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("list hosts with a baseline: %w", err)
	}
	return out, nil
}

// finishedScans returns the hosts with a successful fim.scan run that w has
// not seen yet, among the runs finished no earlier than baselineScanOverlap
// seconds before w.since, and records those runs in w. On an error w is
// unchanged, so the runs are found again on the next tick.
func (b *baselineSync) finishedScans(ctx context.Context, w *scanWatch) ([]string, error) {
	from := w.since - baselineScanOverlap
	rows, err := b.db.QueryContext(ctx, `SELECT h.execution_id, h.host_id, h.finished_at FROM execution_hosts h
		JOIN executions e ON e.id = h.execution_id
		WHERE e.action_id = ? AND h.state = 'finished' AND h.class = 'success' AND h.finished_at >= ?
		ORDER BY h.finished_at, h.execution_id, h.host_id`, permit.FimScanActionID, from)
	if err != nil {
		return nil, fmt.Errorf("list finished fim.scan runs: %w", err)
	}
	defer rows.Close()
	var runs []scanRun
	for rows.Next() {
		var r scanRun
		if err := rows.Scan(&r.execution, &r.host, &r.finishedAt); err != nil {
			return nil, fmt.Errorf("list finished fim.scan runs: %w", err)
		}
		runs = append(runs, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list finished fim.scan runs: %w", err)
	}
	var hosts []string
	for _, r := range runs {
		if _, ok := w.seen[r]; ok {
			continue
		}
		w.seen[r] = struct{}{}
		w.since = max(w.since, r.finishedAt)
		if !slices.Contains(hosts, r.host) {
			hosts = append(hosts, r.host)
		}
	}
	for r := range w.seen {
		if r.finishedAt < w.since-baselineScanOverlap {
			delete(w.seen, r)
		}
	}
	return hosts, nil
}

// hostRow returns the server database ID of the canonical host ID.
func (b *baselineSync) hostRow(ctx context.Context, host string) (fimstore.HostID, error) {
	if !canonical.ValidHostID(host) {
		return 0, fmt.Errorf("%w: malformed host ID", errBaselineUnknownHost)
	}
	var id int64
	err := b.db.QueryRowContext(ctx, `SELECT id FROM hosts WHERE name = ?`, host).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("%w: %s", errBaselineUnknownHost, host)
	}
	if err != nil {
		return 0, fmt.Errorf("read host %s: %w", host, err)
	}
	return fimstore.HostID(id), nil
}

// compareHost sends the host's stored list to the executor and logs the
// outcome. It never writes the stored list. The error is set for a
// failure that is neither a result nor an unavailable executor (an unknown
// host, a database error, a list the executor refused as malformed).
func (b *baselineSync) compareHost(ctx context.Context, host string) (baselineOutcome, error) {
	out, err := b.compare(ctx, host)
	if err == nil && (out == baselineMatch || out == baselineMismatch || out == baselineNone) {
		b.mu.Lock()
		b.answers[host] = baselineAnswer{outcome: out, at: b.now()}
		b.mu.Unlock()
	}
	switch {
	case err != nil:
		b.log.Error(baselineErrorMsg, "host", host, "error", err.Error())
	case out == baselineMatch:
		b.log.Info(baselineMatchMsg, "host", host)
	case out == baselineNone:
		b.log.Info(baselineNoneMsg, "host", host)
	case out == baselineNoList:
		b.log.Info(baselineNoListMsg, "host", host)
	case out == baselineMismatch:
		b.log.Warn(baselineMismatchMsg, "host", host)
	case out == baselineUnavailable:
		b.log.Warn(baselineUnavailableMsg, "host", host)
	case out == baselineChanged:
		b.log.Info(baselineChangedMsg, "host", host)
	}
	return out, err
}

func (b *baselineSync) compare(ctx context.Context, host string) (baselineOutcome, error) {
	id, err := b.hostRow(ctx, host)
	if err != nil {
		return "", fmt.Errorf("compare baseline of %s: %w", host, err)
	}
	approved, err := b.store.GetApproved(ctx, id)
	if errors.Is(err, fimstore.ErrNoBaseline) {
		return baselineNoList, nil
	}
	if err != nil {
		return "", fmt.Errorf("compare baseline of %s: %w", host, err)
	}
	ms, err := b.store.ApprovedMounts(ctx, id)
	if err != nil {
		return "", fmt.Errorf("compare baseline of %s: %w", host, err)
	}
	// The header declares the rows the server actually holds, not the
	// stored count: the executor judges the list that is sent.
	n := 0
	if err := b.store.ForEachApproved(ctx, id, func(fimscan.Record) error { n++; return nil }); err != nil {
		return "", fmt.Errorf("compare baseline of %s: %w", host, err)
	}
	hdr := &pb.CompareBaselineListHeader{HostId: host, ProfileId: approved.ProfileID, EntryCount: uint32(n), MountCount: uint32(len(ms))}
	mounts := make([]*pb.BaselineListMount, 0, len(ms))
	for _, m := range ms {
		mounts = append(mounts, &pb.BaselineListMount{Path: m.Path, FsType: m.FSType})
	}
	// The count, the mounts and the streamed entries are read in separate
	// read transactions. An approval in between must not reach the
	// executor as a list that disagrees with its header (refused as
	// malformed) or as a mix of two lists (a false mismatch): the source
	// stops before an entry past the header's count, and after the last
	// entry it checks the count and that the approved list is still the one
	// the header was built from. Either failure aborts the stream before
	// CloseSend, so the executor judges nothing, and the host is asked
	// again on the next tick.
	res, err := b.exec.SendBaselineList(ctx, hdr, mounts, func(send func(*pb.BaselineListEntry) error) error {
		sent := 0
		if err := b.store.ForEachApproved(ctx, id, func(r fimscan.Record) error {
			if sent == n {
				return errBaselineListChanged
			}
			sent++
			return send(baselineEntryOf(r))
		}); err != nil {
			return err
		}
		if sent != n {
			return errBaselineListChanged
		}
		now, err := b.store.GetApproved(ctx, id)
		if err != nil {
			return err
		}
		if now.Digest != approved.Digest || now.ProfileID != approved.ProfileID {
			return errBaselineListChanged
		}
		return nil
	})
	if errors.Is(err, errBaselineListChanged) {
		return baselineChanged, nil
	}
	if baselineExecutorUnavailable(err) {
		return baselineUnavailable, nil
	}
	if err != nil {
		return "", fmt.Errorf("compare baseline of %s: %w", host, err)
	}
	switch res {
	case pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH:
		return baselineMatch, nil
	case pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MISMATCH:
		return baselineMismatch, nil
	case pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_NONE:
		return baselineNone, nil
	}
	return "", fmt.Errorf("compare baseline of %s: %w: %v", host, errBaselineUnexpectedResult, res)
}

// baselineExecutorUnavailable reports whether err means the executor could
// not be asked: not connected, unreachable, busy with another comparison,
// or past a deadline. None of these is a mismatch.
func baselineExecutorUnavailable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, executorclient.ErrUnavailable) || errors.Is(err, executorclient.ErrDeadlineExceeded) {
		return true
	}
	switch status.Code(err) {
	case codes.Unavailable, codes.DeadlineExceeded:
		return true
	}
	return false
}

// recordApprovedProposal stores the list of an approved proposal as the
// host's approved list, exactly as the executor rendered it (p from
// ListPendingBaselines with the proposal digest, read before the
// approval): an initial proposal is the whole list, any other one is the
// difference to the stored list. The rebuilt list is stored with the
// digest and entry count the executor rendered; the server does not hash
// it (the executor compares it with its digest whenever the list is sent).
// A malformed rendering or another entry count stores nothing
// (errBaselineNotAsApproved). The digest is never sent anywhere.
//
// Called by the approval page (approvedThroughPage) after the executor
// accepted a browser approval, with the proposal the executor rendered
// for that page (previously: no production caller). A CLI approval
// (ApproveBaselineCLI goes from the CLI straight to the executor) is
// stored only through recordReportedApproval, which first has the executor
// confirm the list (decided: confirmation by button on the baseline page,
// designfragen #12 B, #15 C; confirmedThroughPage).
func (b *baselineSync) recordApprovedProposal(ctx context.Context, host string, p *pb.BaselineProposal) (fimstore.Approved, error) {
	c, err := b.candidateOf(ctx, host, p)
	if err != nil {
		return fimstore.Approved{}, err
	}
	return b.storeCandidate(ctx, host, c)
}

// baselineCandidate is the list rebuilt from an approved proposal, not yet
// stored: the host row, the stored digest it applies to (nil: none), the
// list and the digest and entry count the executor rendered.
type baselineCandidate struct {
	id      fimstore.HostID
	prev    *fimbaseline.Digest
	list    *fimscan.Result
	digest  fimbaseline.Digest
	entries int
}

// candidateOf rebuilds the list of the approved proposal p of host (see
// recordApprovedProposal) without storing it.
func (b *baselineSync) candidateOf(ctx context.Context, host string, p *pb.BaselineProposal) (baselineCandidate, error) {
	if p == nil || p.GetHostId() != host {
		return baselineCandidate{}, fmt.Errorf("record baseline of %s: %w: proposal of another host", host, errBaselineNotAsApproved)
	}
	id, err := b.hostRow(ctx, host)
	if err != nil {
		return baselineCandidate{}, fmt.Errorf("record baseline of %s: %w", host, err)
	}
	cur, err := b.store.GetApproved(ctx, id)
	var prev *fimbaseline.Digest
	switch {
	case errors.Is(err, fimstore.ErrNoBaseline):
	case err != nil:
		return baselineCandidate{}, fmt.Errorf("record baseline of %s: %w", host, err)
	default:
		d := cur.Digest
		prev = &d
	}
	var res *fimscan.Result
	if p.GetInitial() {
		res, err = initialListOf(p, prev)
	} else {
		res, err = b.appliedListOf(ctx, id, cur, prev, p)
	}
	if err != nil {
		return baselineCandidate{}, fmt.Errorf("record baseline of %s: %w", host, err)
	}
	if len(res.Records) != int(p.GetEntryCount()) {
		return baselineCandidate{}, fmt.Errorf("record baseline of %s: %w: %d entries rebuilt, %d rendered", host, errBaselineNotAsApproved, len(res.Records), p.GetEntryCount())
	}
	digest, err := executorDigestOf(p.GetProposalDigest())
	if err != nil {
		return baselineCandidate{}, fmt.Errorf("record baseline of %s: %w", host, err)
	}
	return baselineCandidate{id: id, prev: prev, list: res, digest: digest, entries: int(p.GetEntryCount())}, nil
}

// storeCandidate stores c as the approved list of host if the stored
// digest is still c.prev (fimstore compare-and-swap).
func (b *baselineSync) storeCandidate(ctx context.Context, host string, c baselineCandidate) (fimstore.Approved, error) {
	a, err := b.store.RecordApproved(ctx, c.id, fimstore.ExecutorApproval{
		Previous: c.prev, Digest: c.digest, Entries: c.entries, List: c.list,
	})
	switch {
	case errors.Is(err, fimstore.ErrInvalidInput), errors.Is(err, fimbaseline.ErrLimit),
		errors.Is(err, fimbaseline.ErrPartialScan), errors.Is(err, fimbaseline.ErrUnhashedFile):
		return fimstore.Approved{}, fmt.Errorf("record baseline of %s: %w: %w", host, errBaselineNotAsApproved, err)
	case err != nil:
		return fimstore.Approved{}, fmt.Errorf("record baseline of %s: %w", host, err)
	}
	return a, nil
}

// recordReportedApproval stores the list of a CLI approval the admin
// confirmed on the baseline page (decided: confirmation by button on that
// page, designfragen #12 B, #15 C; previously "the CLI reports it", which
// was dropped because the CLI has no channel to the server), but only
// after the executor confirmed exactly that list: p is the executor's own
// rendering the page held while the proposal was pending; the list rebuilt
// from it is sent to CompareBaselineList and stored only on a match,
// with the same compare-and-swap on the stored digest as
// recordApprovedProposal. Anything else stores nothing:
//
//   - a report that does not rebuild into a well-formed list
//     (errBaselineNotAsApproved) is refused before anything is sent;
//   - mismatch or none (errBaselineReportNotConfirmed, with
//     ui.ErrIntegrityCLIMismatch or ui.ErrIntegrityCLINone): the list is
//     not the one the executor approved. On a mismatch the executor opens
//     its tamper finding, which is correct here: the confirmed list is not
//     the approved one;
//   - unavailable (errBaselineReportUnavailable, with
//     ui.ErrIntegrityCLIUnavailable): the executor could not be asked; the
//     confirmation can be repeated.
//
// The server's own digest is never trusted for the decision; the executor
// judges the list.
func (b *baselineSync) recordReportedApproval(ctx context.Context, host string, p *pb.BaselineProposal) (fimstore.Approved, error) {
	c, err := b.candidateOf(ctx, host, p)
	if err != nil {
		return fimstore.Approved{}, err
	}
	hdr := &pb.CompareBaselineListHeader{
		HostId: host, ProfileId: c.list.ProfileID,
		EntryCount: uint32(len(c.list.Records)), MountCount: uint32(len(c.list.Mounts)),
	}
	mounts := make([]*pb.BaselineListMount, 0, len(c.list.Mounts))
	for _, m := range c.list.Mounts {
		mounts = append(mounts, &pb.BaselineListMount{Path: m.Path, FsType: m.FSType})
	}
	res, err := b.exec.SendBaselineList(ctx, hdr, mounts, func(send func(*pb.BaselineListEntry) error) error {
		for _, r := range c.list.Records {
			if err := send(baselineEntryOf(r)); err != nil {
				return err
			}
		}
		return nil
	})
	if baselineExecutorUnavailable(err) {
		b.log.Warn(baselineReportUnavailableMsg, "host", host)
		return fimstore.Approved{}, fmt.Errorf("record reported baseline of %s: %w: %w", host, errBaselineReportUnavailable, ui.ErrIntegrityCLIUnavailable)
	}
	if err != nil {
		b.log.Error(baselineErrorMsg, "host", host, "error", err.Error())
		return fimstore.Approved{}, fmt.Errorf("record reported baseline of %s: %w", host, err)
	}
	switch res {
	case pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH:
	case pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MISMATCH:
		b.log.Warn(baselineReportMismatchMsg, "host", host)
		return fimstore.Approved{}, fmt.Errorf("record reported baseline of %s: %w: %w", host, errBaselineReportNotConfirmed, ui.ErrIntegrityCLIMismatch)
	case pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_NONE:
		b.log.Warn(baselineReportNoneMsg, "host", host)
		return fimstore.Approved{}, fmt.Errorf("record reported baseline of %s: %w: %w", host, errBaselineReportNotConfirmed, ui.ErrIntegrityCLINone)
	default:
		return fimstore.Approved{}, fmt.Errorf("record reported baseline of %s: %w: %v", host, errBaselineUnexpectedResult, res)
	}
	a, err := b.storeCandidate(ctx, host, c)
	if err != nil {
		return fimstore.Approved{}, err
	}
	b.mu.Lock()
	b.answers[host] = baselineAnswer{outcome: baselineMatch, at: b.now()}
	b.mu.Unlock()
	b.log.Info(baselineReportStoredMsg, "host", host)
	return a, nil
}

// executorDigestOf parses the proposal digest the executor rendered: 64
// lower-case hex characters (fimbaseline.Digest.String). It is stored as it
// is; the server does not recompute it.
func executorDigestOf(s string) (fimbaseline.Digest, error) {
	var d fimbaseline.Digest
	if len(s) != hex.EncodedLen(len(d)) {
		return d, fmt.Errorf("%w: malformed proposal digest", errBaselineNotAsApproved)
	}
	if _, err := hex.Decode(d[:], []byte(s)); err != nil || d.String() != s {
		return fimbaseline.Digest{}, fmt.Errorf("%w: malformed proposal digest", errBaselineNotAsApproved)
	}
	return d, nil
}

// initialListOf is the list of an initial proposal: every entry, added.
// The executor builds it from a run of the default profile, without mounts.
func initialListOf(p *pb.BaselineProposal, prev *fimbaseline.Digest) (*fimscan.Result, error) {
	if prev != nil {
		return nil, fmt.Errorf("%w: initial proposal for a host with a stored list", errBaselineNotAsApproved)
	}
	if len(p.GetEntries()) != int(p.GetEntryCount()) {
		return nil, fmt.Errorf("%w: the initial proposal does not render every entry", errBaselineNotAsApproved)
	}
	res := &fimscan.Result{ProfileID: fimscan.DefaultProfileID, Mode: fimscan.ModeFull, Records: make([]fimscan.Record, 0, len(p.GetEntries()))}
	for _, e := range p.GetEntries() {
		if e.GetChange() != pb.BaselineChange_BASELINE_CHANGE_ADDED || e.GetOldRecord() != nil {
			return nil, fmt.Errorf("%w: initial entry is not an addition", errBaselineNotAsApproved)
		}
		r, err := baselineRecordOf(e.GetNewRecord(), e.GetPath())
		if err != nil {
			return nil, err
		}
		res.Records = append(res.Records, r)
	}
	return res, nil
}

// appliedListOf applies the difference entries of p to the stored list.
// Each old record must equal the stored one: the executor built p on the
// list it verified, which is the stored list.
func (b *baselineSync) appliedListOf(ctx context.Context, id fimstore.HostID, cur fimstore.Approved, prev *fimbaseline.Digest, p *pb.BaselineProposal) (*fimscan.Result, error) {
	if prev == nil {
		return nil, fmt.Errorf("%w: %w", errBaselineNotAsApproved, ui.ErrIntegrityNoServerList)
	}
	ms, err := b.store.ApprovedMounts(ctx, id)
	if err != nil {
		return nil, err
	}
	stored := map[string]fimscan.Record{}
	if err := b.store.ForEachApproved(ctx, id, func(r fimscan.Record) error {
		stored[string(r.Path)] = r
		return nil
	}); err != nil {
		return nil, err
	}
	for _, e := range p.GetEntries() {
		path := string(e.GetPath())
		old, inList := stored[path]
		if e.GetChange() != pb.BaselineChange_BASELINE_CHANGE_ADDED {
			want, err := baselineRecordOf(e.GetOldRecord(), e.GetPath())
			if err != nil {
				return nil, err
			}
			if !inList || !sameBaselineRecord(old, want) {
				return nil, fmt.Errorf("%w: an entry's old record is not the stored one", errBaselineNotAsApproved)
			}
		}
		switch e.GetChange() {
		case pb.BaselineChange_BASELINE_CHANGE_ADDED, pb.BaselineChange_BASELINE_CHANGE_CHANGED:
			if e.GetChange() == pb.BaselineChange_BASELINE_CHANGE_ADDED && (inList || e.GetOldRecord() != nil) {
				return nil, fmt.Errorf("%w: an added entry is already stored", errBaselineNotAsApproved)
			}
			r, err := baselineRecordOf(e.GetNewRecord(), e.GetPath())
			if err != nil {
				return nil, err
			}
			stored[path] = r
		case pb.BaselineChange_BASELINE_CHANGE_REMOVED:
			if e.GetNewRecord() != nil {
				return nil, fmt.Errorf("%w: a removed entry carries a new record", errBaselineNotAsApproved)
			}
			delete(stored, path)
		default:
			return nil, fmt.Errorf("%w: unknown change", errBaselineNotAsApproved)
		}
	}
	res := &fimscan.Result{ProfileID: cur.ProfileID, Mode: fimscan.ModeFull, Mounts: ms, Records: make([]fimscan.Record, 0, len(stored))}
	for _, r := range stored {
		res.Records = append(res.Records, r)
	}
	slices.SortFunc(res.Records, func(a, b fimscan.Record) int { return bytes.Compare(a.Path, b.Path) })
	return res, nil
}

func sameBaselineRecord(a, b fimscan.Record) bool {
	return bytes.Equal(a.Path, b.Path) && a.Type == b.Type && a.Size == b.Size && a.Mode == b.Mode &&
		a.UID == b.UID && a.GID == b.GID && a.Inode == b.Inode && a.Mtime == b.Mtime && a.Ctime == b.Ctime &&
		a.Hash == b.Hash && bytes.Equal(a.Link, b.Link)
}

// baselineRecordOf converts a rendered record; path is the entry's path,
// which the record must carry. fimbaseline checks the rest when the list
// is stored.
func baselineRecordOf(e *pb.BaselineListEntry, path []byte) (fimscan.Record, error) {
	if e == nil || !bytes.Equal(e.GetPath(), path) {
		return fimscan.Record{}, fmt.Errorf("%w: entry record missing or of another path", errBaselineNotAsApproved)
	}
	r := fimscan.Record{
		Path: bytes.Clone(e.GetPath()), Size: e.GetSize(), Mode: e.GetMode(), UID: e.GetUid(), GID: e.GetGid(),
		Inode: e.GetInode(), Mtime: e.GetMtime(), Ctime: e.GetCtime(),
	}
	switch e.GetType() {
	case pb.BaselineEntryType_BASELINE_ENTRY_TYPE_FILE:
		r.Type = fimscan.TypeFile
	case pb.BaselineEntryType_BASELINE_ENTRY_TYPE_DIR:
		r.Type = fimscan.TypeDir
	case pb.BaselineEntryType_BASELINE_ENTRY_TYPE_SYMLINK:
		r.Type = fimscan.TypeSymlink
	case pb.BaselineEntryType_BASELINE_ENTRY_TYPE_OTHER:
		r.Type = fimscan.TypeOther
	default:
		return fimscan.Record{}, fmt.Errorf("%w: unknown entry type", errBaselineNotAsApproved)
	}
	switch e.GetHashKind() {
	case pb.BaselineHashKind_BASELINE_HASH_KIND_NONE:
		r.Hash.Kind = fimscan.HashNone
	case pb.BaselineHashKind_BASELINE_HASH_KIND_PLAIN:
		r.Hash.Kind = fimscan.HashPlain
	case pb.BaselineHashKind_BASELINE_HASH_KIND_KEYED:
		r.Hash.Kind = fimscan.HashKeyed
	default:
		return fimscan.Record{}, fmt.Errorf("%w: unknown hash kind", errBaselineNotAsApproved)
	}
	if r.Hash.Kind == fimscan.HashNone {
		if len(e.GetHashSum()) != 0 || e.GetSecretBearingPath() {
			return fimscan.Record{}, fmt.Errorf("%w: hash value on an entry without hash", errBaselineNotAsApproved)
		}
	} else if len(e.GetHashSum()) != len(r.Hash.Sum) {
		return fimscan.Record{}, fmt.Errorf("%w: hash sum of the wrong size", errBaselineNotAsApproved)
	}
	r.Hash.Secret = e.GetSecretBearingPath()
	copy(r.Hash.Sum[:], e.GetHashSum())
	if len(e.GetLink()) > 0 {
		r.Link = bytes.Clone(e.GetLink())
	}
	return r, nil
}

// baselineEntryOf is the stream form of a stored record.
func baselineEntryOf(r fimscan.Record) *pb.BaselineListEntry {
	e := &pb.BaselineListEntry{
		Path: r.Path, Size: r.Size, Mode: r.Mode, Uid: r.UID, Gid: r.GID,
		Inode: r.Inode, Mtime: r.Mtime, Ctime: r.Ctime, SecretBearingPath: r.Hash.Secret,
	}
	switch r.Type {
	case fimscan.TypeFile:
		e.Type = pb.BaselineEntryType_BASELINE_ENTRY_TYPE_FILE
	case fimscan.TypeDir:
		e.Type = pb.BaselineEntryType_BASELINE_ENTRY_TYPE_DIR
	case fimscan.TypeSymlink:
		e.Type = pb.BaselineEntryType_BASELINE_ENTRY_TYPE_SYMLINK
	case fimscan.TypeOther:
		e.Type = pb.BaselineEntryType_BASELINE_ENTRY_TYPE_OTHER
	}
	switch r.Hash.Kind {
	case fimscan.HashNone:
		e.HashKind = pb.BaselineHashKind_BASELINE_HASH_KIND_NONE
	case fimscan.HashPlain:
		e.HashKind = pb.BaselineHashKind_BASELINE_HASH_KIND_PLAIN
		e.HashSum = r.Hash.Sum[:]
	case fimscan.HashKeyed:
		e.HashKind = pb.BaselineHashKind_BASELINE_HASH_KIND_KEYED
		e.HashSum = r.Hash.Sum[:]
	}
	if len(r.Link) > 0 {
		e.Link = r.Link
	}
	return e
}
