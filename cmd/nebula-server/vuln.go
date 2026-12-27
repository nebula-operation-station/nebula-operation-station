// SPDX-License-Identifier: AGPL-3.0-or-later

// Vulnerability management wiring (ADR 0011; ticket vu14w): the findings
// store on server.db, the vulnerability agent API behind the vuln token
// (scopes and source-address allowlist from serverconfig), the store's
// sweeps, the D9 notifications through internal/notify, the findings pages
// and the admin-only, audited export.

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executions/osdebian"
	"github.com/nebula-operation-station/nebula-operation-station/internal/notify"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/serverconfig"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vulnfinding"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vulninventory"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vulnnotify"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vulnstore"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/api"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/auth"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
)

// Timing and limits of the vulnerability wiring.
const (
	// vulnSweepInterval is how often vulnstore.Prune runs (it finishes
	// runs left completing, aborts runs past vulnstore.MaxRunDuration and
	// applies the retention). vulnstore asks for an hour or less.
	vulnSweepInterval = 15 * time.Minute
	// vulnSweepTimeout bounds one sweep, and the startup
	// ResumeCompleting; a sweep that runs out of time leaves the run
	// completing for the next one.
	vulnSweepTimeout = 10 * time.Minute
	// vulnNotifyInterval is how often feed and Hermes staleness are
	// checked and vulnnotify.Flush sends the digest and retries.
	vulnNotifyInterval = 5 * time.Minute
	// vulnNotifyTimeout bounds one notification tick or event.
	vulnNotifyTimeout = 2 * time.Minute
	// vulnShutdownFlushTimeout bounds the last Flush on shutdown.
	vulnShutdownFlushTimeout = 10 * time.Second
	// vulnEventQueue bounds the run events waiting for the notifier; a
	// full queue drops the event (logged), the next batch or complete of
	// the run raises its findings again.
	vulnEventQueue = 64
	// maxVulnAlertScan bounds the findings one run event hands to the
	// notifier (the notifier itself sends at most vulnnotify.MaxPerHour).
	maxVulnAlertScan = 10_000
	// vulnInventoryBucket is the lifetime of one inventory snapshot ID.
	vulnInventoryBucket = time.Hour
	// vulnExportTimeout bounds reading the findings for one export.
	vulnExportTimeout = 30 * time.Second
	// vulnStatusTimeout bounds the executor status read of the admin check.
	vulnStatusTimeout = 5 * time.Second
	// vulnNotifyStateFile (in the data directory) keeps the delivered
	// staleness alerts across restarts, so a restart does not repeat them.
	vulnNotifyStateFile = "vuln-notify-state.json"
	// maxVulnNotifyState bounds reading that file.
	maxVulnNotifyState = 64 << 10
	// vulnAuditExportRefused is the audit kind of a refused export.
	vulnAuditExportRefused = "vuln.export_refused"
)

// vulnSources is NOS's fixed feed source list (ADR 0011 D4, D5): it ships
// with NOS and never comes from the API or Hermes. Daily feeds may be 72 h
// old, vendor CSAF 30 days (Q5).
var vulnSources = []vulnstore.Source{
	{ID: "debian-tracker", MaxAge: 72 * time.Hour},
	{ID: "dsa", MaxAge: 72 * time.Hour},
	{ID: "dla", MaxAge: 72 * time.Hour},
	{ID: "osv", MaxAge: 72 * time.Hour},
	{ID: "nvd", MaxAge: 72 * time.Hour},
	{ID: "kev", MaxAge: 72 * time.Hour},
	{ID: "epss", MaxAge: 72 * time.Hour},
	{ID: "cisco-csaf", MaxAge: 30 * 24 * time.Hour},
	{ID: "paloalto-csaf", MaxAge: 30 * 24 * time.Hour},
}

func vulnSourceIDs() []string {
	ids := make([]string, len(vulnSources))
	for i, s := range vulnSources {
		ids[i] = s.ID
	}
	return ids
}

// vulnTier is the D7 tier without host criticality: the unset criticality
// (ADR 0011 D7 default, 0.85) and exposure unknown. The server's store and
// pages use the vulnTierer of the service (vuln_tier.go), which reads the
// criticality from the inventory; this stays for the tests that open a store
// without an inventory.
func vulnTier(_ vulnstore.Subject, r vulnfinding.Record) vulnstore.Tier {
	return vulnTierWith(r, "")
}

// vulnService holds the findings store and the notifier and runs the
// background work: run events, sweeps and notification ticks.
type vulnService struct {
	store *vulnstore.Store
	// tier computes the D7 tier of the findings with the host criticality
	// (vuln_tier.go); the store and the pages both use it.
	tier *vulnTierer
	// classifier judges run closures against the stored inventory (D5).
	classifier vulnClassifier
	// inventory holds the snapshots the export serves; its snapshots are
	// pruned by the sweep (sweepSnapshots).
	inventory *vulninventory.Store
	notifier  *vulnnotify.Notifier
	log       *slog.Logger
	events    chan func(context.Context)
	// statePath is the file keeping the delivered staleness alerts
	// (vulnNotifyStateFile); empty keeps them in memory only.
	statePath string
	// savedState is the last state written to statePath (runNotify only).
	savedState []byte
	// alertMu guards alertQueued: the runs with a run-alert read queued,
	// so a run's batches queue one read, not one per batch.
	alertMu     sync.Mutex
	alertQueued map[string]bool
	// swept, when set (tests only), is called after every sweep.
	swept func(vulnstore.PruneResult, error)
	// ticked, when set (tests only), is called after every notification
	// tick.
	ticked func()
}

// newVulnService opens the findings store on db (server.db) and the
// notifier on sink (the internal/notify providers), without an inventory:
// every subject has the unset criticality. The server uses
// newVulnServiceWithTier with the inventory.
func newVulnService(db *sql.DB, sink vulnnotify.Sink, log *slog.Logger, now func() time.Time) (*vulnService, error) {
	return newVulnServiceWithTier(db, sink, log, now, newVulnTierer(nil, now, log))
}

// newVulnServiceWithTier is newVulnService with the tierer that computes the
// D7 tiers of the store and the pages (see newVulnTierer).
func newVulnServiceWithTier(db *sql.DB, sink vulnnotify.Sink, log *slog.Logger, now func() time.Time, tier *vulnTierer) (*vulnService, error) {
	if now == nil {
		now = time.Now
	}
	// The snapshot store shares the injected clock: TakenAt and the prune
	// cutoff of sweepSnapshots are judged with the same now as the rest.
	inv, err := vulninventory.NewWithNow(db, now)
	if err != nil {
		return nil, fmt.Errorf("vulnerability inventory: %w", err)
	}
	cl := vulnClassifier{inv: inv}
	st, err := vulnstore.New(db, vulnstore.Config{Sources: vulnSources, Tier: tier.Tier, Classifier: cl, Now: now})
	if err != nil {
		return nil, fmt.Errorf("vulnerability store: %w", err)
	}
	n, err := vulnnotify.New(vulnnotify.Config{Sink: sink, Sources: vulnSourceIDs(), Now: now})
	if err != nil {
		return nil, fmt.Errorf("vulnerability notifications: %w", err)
	}
	return &vulnService{store: st, tier: tier, classifier: cl, inventory: inv, notifier: n, log: log, events: make(chan func(context.Context), vulnEventQueue),
		alertQueued: map[string]bool{}}, nil
}

// enqueue hands a notification event to runEvents without blocking the
// API request that produced it.
func (v *vulnService) enqueue(kind string, f func(context.Context)) {
	v.enqueueOr(kind, f, nil)
}

// enqueueOr is enqueue that calls dropped (when set) if the queue is full.
func (v *vulnService) enqueueOr(kind string, f func(context.Context), dropped func()) {
	select {
	case v.events <- f:
	default:
		v.log.Warn("vulnerability notification queue full, event dropped", "event", kind)
		if dropped != nil {
			dropped()
		}
	}
}

// runEvents delivers queued events, one at a time, each bounded by
// vulnNotifyTimeout, until ctx is done.
func (v *vulnService) runEvents(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case f := <-v.events:
			ectx, cancel := context.WithTimeout(ctx, vulnNotifyTimeout)
			f(ectx)
			cancel()
		}
	}
}

// runAlerts raises vuln.kev_new and vuln.critical_new for the open KEV or
// critical findings the run wrote, read maxVulnAlertScan at a time in key
// order so none past the first page is missed (a run holds at most
// vulnstore.MaxListFindings findings; the notifier de-duplicates and
// rate-limits).
func (v *vulnService) runAlerts(ctx context.Context, runID string) {
	v.pageRun(ctx, runID, v.store.RunAlertFindingsAfter, func(fs []vulnstore.Finding) {
		v.notifier.Findings(ctx, fs)
	})
	// The ops agent trigger (ADR 0016 D3) reads the high findings in its own
	// pass; it sends no vuln.* message.
	v.pageRun(ctx, runID, v.store.RunHighFindingsAfter, func(fs []vulnstore.Finding) {
		v.notifier.TriggerFindings(fs)
	})
}

// runRead is one paged read of a run's findings (vulnstore's RunAlertFindingsAfter
// or RunHighFindingsAfter).
type runRead func(ctx context.Context, runID string, after *vulnfinding.Key, limit int) ([]vulnstore.Finding, error)

// pageRun reads every page of read for runID in key order and passes each page
// to deliver. A read error is logged and ends the pass.
func (v *vulnService) pageRun(ctx context.Context, runID string, read runRead, deliver func([]vulnstore.Finding)) {
	var after *vulnfinding.Key
	for n := 0; n < vulnstore.MaxListFindings; {
		fs, err := read(ctx, runID, after, maxVulnAlertScan)
		if err != nil {
			v.log.Error("vulnerability alerts: read run findings", "error", err)
			return
		}
		deliver(fs)
		if len(fs) < maxVulnAlertScan {
			return
		}
		n += len(fs)
		k := fs[len(fs)-1].Key
		after = &k
	}
}

// queueRunAlerts queues one runAlerts read for the run unless one is
// already queued: the queued read runs after the batch that asked for it
// committed, so it sees that batch's findings too.
func (v *vulnService) queueRunAlerts(runID string) {
	v.alertMu.Lock()
	if v.alertQueued[runID] {
		v.alertMu.Unlock()
		return
	}
	v.alertQueued[runID] = true
	v.alertMu.Unlock()
	v.enqueueOr("batch", func(ctx context.Context) {
		v.alertMu.Lock()
		delete(v.alertQueued, runID)
		v.alertMu.Unlock()
		v.runAlerts(ctx, runID)
	}, func() {
		v.alertMu.Lock()
		delete(v.alertQueued, runID)
		v.alertMu.Unlock()
	})
}

// checkHermes raises vuln.hermes_stale when no run completed within the
// D6 threshold (and ends the episode after a complete).
func (v *vulnService) checkHermes(ctx context.Context) {
	last, err := v.store.LastComplete(ctx)
	if err != nil {
		v.log.Error("vulnerability notifications: last complete", "error", err)
		return
	}
	v.notifier.Hermes(ctx, last)
}

// feedStatuses is the notifier's view of the listed sources. A source no
// run ever named has never reported: it is "not yet seen" (the pages say
// so), not a feed that stopped, so it raises no vuln.feed_stale. An
// install that never uses vulnerability management therefore gets none.
func (v *vulnService) feedStatuses(ctx context.Context) ([]vulnnotify.FeedStatus, error) {
	st, err := v.store.FeedStatuses(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]vulnnotify.FeedStatus, len(st))
	for i, s := range st {
		out[i] = vulnnotify.FeedStatus{SourceID: s.SourceID, Stale: s.Stale && s.Seen, Since: s.StaleSince}
	}
	return out, nil
}

// checkFeeds raises vuln.feed_stale for seen sources past their maximum
// age (and ends the episode of sources fresh again).
func (v *vulnService) checkFeeds(ctx context.Context) {
	in, err := v.feedStatuses(ctx)
	if err != nil {
		v.log.Error("vulnerability notifications: feed status", "error", err)
		return
	}
	v.notifier.Feeds(ctx, in)
}

// notifyTick is one bounded notification round: feed and Hermes
// staleness, then Flush (digest and retries, at most MaxPerHour messages),
// then the delivered staleness state is saved.
func (v *vulnService) notifyTick(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, vulnNotifyTimeout)
	defer cancel()
	v.checkFeeds(ctx)
	v.checkHermes(ctx)
	v.notifier.Flush(ctx)
	v.saveNotifyState()
}

// vulnNotifyState is the on-disk form of vulnnotify.Delivered.
type vulnNotifyState struct {
	FeedStale  map[string]time.Time `json:"feed_stale"`
	HermesMark time.Time            `json:"hermes_mark"`
}

// loadNotifyState hands the delivered staleness state of the previous
// process to the notifier. A missing file is a first start; a file that is
// too large or malformed is ignored (logged): at worst an alert repeats.
func (v *vulnService) loadNotifyState(ctx context.Context) {
	if v.statePath == "" {
		return
	}
	f, err := os.Open(v.statePath)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		v.log.Error("vulnerability notifications: read state", "error", err)
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, maxVulnNotifyState+1))
	f.Close()
	if err != nil || len(data) > maxVulnNotifyState {
		v.log.Error("vulnerability notifications: state unreadable or too large, ignored", "error", err, "bytes", len(data))
		return
	}
	var st vulnNotifyState
	if err := json.Unmarshal(data, &st); err != nil {
		v.log.Error("vulnerability notifications: state malformed, ignored", "error", err)
		return
	}
	cur, err := v.feedStatuses(ctx)
	if err != nil {
		v.log.Error("vulnerability notifications: feed status", "error", err)
		return
	}
	v.notifier.Restore(vulnnotify.Delivered{FeedStale: st.FeedStale, HermesMark: st.HermesMark}, cur)
	v.savedState = data
}

// saveNotifyState writes the delivered staleness state when it changed,
// through a temporary file and a rename (0600, the data directory is the
// server's own).
func (v *vulnService) saveNotifyState() {
	if v.statePath == "" {
		return
	}
	d := v.notifier.Delivered()
	data, err := json.Marshal(vulnNotifyState{FeedStale: d.FeedStale, HermesMark: d.HermesMark})
	if err != nil {
		v.log.Error("vulnerability notifications: encode state", "error", err)
		return
	}
	if bytes.Equal(data, v.savedState) {
		return
	}
	if err := writeFileAtomic(v.statePath, data); err != nil {
		v.log.Error("vulnerability notifications: save state", "error", err)
		return
	}
	v.savedState = data
}

// writeFileAtomic replaces path with data (mode 0600) through a temporary
// file in the same directory.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name) // after a successful rename it no longer exists
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync %s: %w", name, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", name, err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("rename to %s: %w", path, err)
	}
	return nil
}

// runNotify restores the delivered staleness state, runs notifyTick every
// interval and a last Flush on shutdown, with its own short deadline, so
// the digest and queued retries are tried once more.
func (v *vulnService) runNotify(ctx context.Context, interval time.Duration) {
	lctx, cancel := context.WithTimeout(ctx, vulnNotifyTimeout)
	v.loadNotifyState(lctx)
	cancel()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), vulnShutdownFlushTimeout)
			v.notifier.Flush(fctx)
			cancel()
			v.saveNotifyState()
			return
		case <-t.C:
			v.notifyTick(ctx)
			if v.ticked != nil {
				v.ticked()
			}
		}
	}
}

// runSweeps calls vulnstore.ResumeCompleting once at startup and then
// sweepOnce every interval, each bounded by vulnSweepTimeout. Errors are
// logged and retried at the next interval.
func (v *vulnService) runSweeps(ctx context.Context, interval time.Duration) {
	sctx, cancel := context.WithTimeout(ctx, vulnSweepTimeout)
	n, err := v.store.ResumeCompleting(sctx)
	cancel()
	if err != nil {
		v.log.Error("vulnerability store: resume completing runs", "error", err, "resumed", n)
	} else if n > 0 {
		v.log.Info("vulnerability store: resumed completing runs", "resumed", n)
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		res, err := v.sweepOnce(ctx)
		if v.swept != nil {
			v.swept(res, err)
		}
	}
}

// sweepOnce is one sweep, bounded by vulnSweepTimeout: vulnstore.Prune
// (which resumes and aborts runs before the retention), the snapshot prune,
// and the re-check of the human states (ADR 0011 D6) against NOS's own
// version basis (humanBasis). The re-opened states are logged. It returns
// the prune result and the first error.
func (v *vulnService) sweepOnce(ctx context.Context) (vulnstore.PruneResult, error) {
	sctx, cancel := context.WithTimeout(ctx, vulnSweepTimeout)
	res, err := v.store.Prune(sctx)
	// Snapshots are pruned after the findings. This sweep deletes no
	// inventory read, so no snapshot is left pointing at a deleted read.
	if serr := v.sweepSnapshots(sctx); serr != nil {
		v.log.Error("vulnerability inventory: prune snapshots", "error", serr)
	}
	// basisErrs counts the findings whose basis could not be judged because
	// the classifier failed. Such a finding keeps its human state in this
	// sweep (D6); the log says so, which tells a failed read apart from a
	// component NOS really does not know (basis_unknown).
	basisErrs := 0
	basis := func(ctx context.Context, f vulnstore.Finding) (string, bool, error) {
		ver, known, berr := v.humanBasis(ctx, f)
		if berr != nil {
			basisErrs++
		}
		return ver, known, berr
	}
	reopened, rerr := v.store.ReviewHumanStates(sctx, basis)
	cancel()
	for _, r := range reopened {
		v.log.Info("vulnerability human state re-opened", "finding_key", r.Key.String(), "reason", string(r.Reason))
	}
	if rerr != nil {
		v.log.Error("vulnerability store: review human states", "error", rerr, "reopened", len(reopened),
			"basis_error", basisErrs)
	}
	attrs := []any{"resumed", res.ResumedRuns, "aborted", res.AbortedRuns, "deleted_findings", res.DeletedFindings,
		"cleared_assessment", res.ClearedAssessment, "deleted_runs", res.DeletedRuns, "deleted_history", res.DeletedHistory,
		"deleted_reported", res.DeletedReported}
	if err != nil {
		v.log.Error("vulnerability store: sweep", append(attrs, "error", err)...)
	} else if res != (vulnstore.PruneResult{}) {
		v.log.Info("vulnerability store: sweep", attrs...)
	}
	return res, err
}

// humanBasis is the vulnstore.BasisFunc of the human-state review: NOS's
// current version basis of the finding's component, from the same
// classification the decisions use.
//
// known is false, and the human state re-opens as basis_unknown (ADR 0011 D4,
// D6), unless the classifier error is transient (isTransientBasisErr). Every
// other error fails closed: the four sentinels (errVulnNoInventory,
// errVulnNoKernel, errVulnEcosystem, errVulnNoEcosystem) mean NOS cannot judge
// the component, and any permanent error (a malformed or non-canonical stored
// read, a store error that is not busy or locked, a malformed episode fixed
// version, an unknown ecosystem scheme, a version that does not compare) cannot
// be judged either. Keeping the state for those would suppress the
// finding for good (fail open), because the next sweep would fail the same way.
//
// A transient error is returned as err. The human state stays for this sweep,
// the log counts it as basis_error, and the next sweep judges the finding again.
func (v *vulnService) humanBasis(ctx context.Context, f vulnstore.Finding) (string, bool, error) {
	a, err := v.classifier.assess(ctx, f)
	switch {
	case err == nil:
		return a.nosVersion, a.nosVersion != "", nil
	case isTransientBasisErr(err):
		return "", false, fmt.Errorf("judge basis of %s: %w", f.Subject.String(), err)
	default:
		return "", false, nil
	}
}

// vulnAPIStore is the store behind the agent API: it passes every call to
// vulnstore and queues the D9 events of the calls that succeeded.
type vulnAPIStore struct{ v *vulnService }

func (s vulnAPIStore) StartRun(ctx context.Context, req vulnstore.StartRequest) (vulnstore.Run, error) {
	r, err := s.v.store.StartRun(ctx, req)
	if err == nil {
		s.v.enqueue("run", func(ctx context.Context) { s.v.notifier.Run(ctx, r) })
	}
	return r, err
}

func (s vulnAPIStore) SubmitBatch(ctx context.Context, runID string, b vulnstore.Batch) (vulnstore.BatchResult, error) {
	res, err := s.v.store.SubmitBatch(ctx, runID, b)
	if err == nil && !res.Duplicate {
		s.v.queueRunAlerts(runID)
	}
	return res, err
}

func (s vulnAPIStore) RejectBatch(ctx context.Context, runID string, seq int64, sum [32]byte) error {
	return s.v.store.RejectBatch(ctx, runID, seq, sum)
}

func (s vulnAPIStore) completed(runID string) {
	s.v.enqueue("complete", func(ctx context.Context) {
		s.v.runAlerts(ctx, runID)
		s.v.checkHermes(ctx)
	})
}

func (s vulnAPIStore) Complete(ctx context.Context, runID string) (vulnstore.Completion, error) {
	c, err := s.v.store.Complete(ctx, runID)
	if err == nil {
		s.completed(runID)
	}
	return c, err
}

func (s vulnAPIStore) CompletionOf(ctx context.Context, runID, tokenID string) (vulnstore.Completion, error) {
	return s.v.store.CompletionOf(ctx, runID, tokenID)
}

func (s vulnAPIStore) ResumeComplete(ctx context.Context, runID, tokenID string) (vulnstore.Completion, error) {
	c, err := s.v.store.ResumeComplete(ctx, runID, tokenID)
	if err == nil {
		s.completed(runID)
	}
	return c, err
}

// newVulnAPI returns the agent API handler when the configuration has a
// vuln token, nil otherwise. api.NewVuln takes the token, its scopes and
// its source-address allowlist from the configuration. agentCfg serves
// the agent's LLM settings at api.AgentConfigPath (ADR 0011 A1.8).
func newVulnAPI(cfg serverconfig.APIConfig, v *vulnService, inv api.VulnInventory, agentCfg api.AgentConfigSource, log *slog.Logger) (http.Handler, error) {
	if _, ok := cfg.VulnToken(); !ok {
		return nil, nil
	}
	h, err := api.NewVuln(api.VulnOptions{Tokens: cfg.Tokens, Inventory: inv,
		Store: vulnAPIStore{v: v}, Sources: vulnSources, Log: log})
	if err != nil {
		return nil, err
	}
	return h.WithAgentConfig(api.AgentConfigOptions{Source: agentCfg, CorePrompt: vulnAgentCorePrompt})
}

// vulnAdmin reports whether the request's session holds the executor's
// privileged session, the admin rule used for every admin-only page. Any
// error counts as no.
func vulnAdmin(status ui.StatusProvider) func(ctx context.Context) bool {
	return func(ctx context.Context) bool {
		if status == nil {
			return false
		}
		sctx, cancel := context.WithTimeout(ctx, vulnStatusTimeout)
		defer cancel()
		st, err := status.GetStatus(sctx, &pb.GetStatusRequest{})
		if err != nil {
			return false
		}
		return st.GetPrivilegedSessionActive() && auth.HoldsPrivilegedSession(ctx, st.GetPrivilegedSessionExpiryUnix())
	}
}

// errVulnDecisionsUnavailable: no decision backend is wired (fail closed);
// the server's wiring always sets one (vuln_decide.go).
var errVulnDecisionsUnavailable = errors.New("vulnerability decisions are not wired on this server")

// vulnPages is the backend of the findings pages over the real store, and
// of the maintainer decisions (dec, vuln_decide.go).
type vulnPages struct {
	v     *vulnService
	admin func(ctx context.Context) bool
	dec   *vulnDecider
}

func (p vulnPages) feeds(ctx context.Context) ([]ui.VulnFeedStatus, error) {
	st, err := p.v.store.FeedStatuses(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ui.VulnFeedStatus, len(st))
	for i, s := range st {
		out[i] = uiFeedStatus(s)
	}
	return out, nil
}

// optionalVulnSources are the listed sources the vulnerability agent loads
// only when an operator configures them (the CSAF providers, see
// cmd/nebula-vuln-agent/config.go). Only these can be left out on purpose.
var optionalVulnSources = map[string]bool{
	"cisco-csaf":    true,
	"paloalto-csaf": true,
}

// uiFeedStatus is the page view of one listed source. An optional source no
// run has named (not seen) is Unseen: the operator has not configured it, so
// the pages show a neutral note and its stale flag is dropped. Any other
// source keeps its stale flag: a required feed that has not synced is a
// real gap, not a choice.
func uiFeedStatus(s vulnstore.FeedState) ui.VulnFeedStatus {
	unseen := !s.Seen && optionalVulnSources[s.SourceID]
	return ui.VulnFeedStatus{SourceID: s.SourceID, Listed: true, Unseen: unseen, Stale: s.Stale && !unseen,
		SnapshotDate: s.ContentDate, LastVerdict: s.LastVerdict, Probation: s.Probation,
		PreResetDate: s.PreResetDate, PreResetSeq: s.PreResetSeq}
}

func (p vulnPages) subject(ctx context.Context, s vulnstore.Subject) (ui.VulnSubjectStatus, error) {
	st, err := p.v.store.SubjectStatus(ctx, s)
	if err != nil {
		return ui.VulnSubjectStatus{}, err
	}
	inv := p.hostInventories(ctx, []vulnstore.Subject{s})
	return ui.VulnSubjectStatus{Subject: s, LastComplete: st.LastComplete, Inventory: hostInventory(s, inv)}, nil
}

// hostInventory returns the package inventory status of subject s from the
// map of hostInventories; only host subjects have one.
func hostInventory(s vulnstore.Subject, inv map[string]*ui.VulnInventoryStatus) *ui.VulnInventoryStatus {
	if s.Kind != vulnfinding.SubjectHost {
		return nil
	}
	return inv[s.ID]
}

// hostInventories returns the package inventory status of the host subjects
// in subjects, keyed by host ID. Every host subject has an entry: nil when no
// read is stored, Unavailable when the read could not be loaded (never read
// as "no read stored").
//
// A single host is read with Latest, which loads its components, so the
// subject page gets its source and binary counts in one query. Several hosts
// (the list page) take one LatestAll query, which does not load components:
// those statuses have zero counts and the list does not show them.
func (p vulnPages) hostInventories(ctx context.Context, subjects []vulnstore.Subject) map[string]*ui.VulnInventoryStatus {
	out := map[string]*ui.VulnInventoryStatus{}
	var hosts []string
	for _, s := range subjects {
		if s.Kind == vulnfinding.SubjectHost {
			hosts = append(hosts, s.ID)
		}
	}
	unavailable := &ui.VulnInventoryStatus{Unavailable: true}
	switch len(hosts) {
	case 0:
		return out
	case 1:
		r, err := p.v.inventory.Latest(ctx, hosts[0])
		switch {
		case errors.Is(err, vulninventory.ErrNoRead):
			out[hosts[0]] = nil
		case err != nil:
			p.v.log.Error("vulnerabilities: inventory", "error", err)
			out[hosts[0]] = unavailable
		default:
			out[hosts[0]] = inventoryStatus(r)
		}
		return out
	}
	reads, truncated, err := p.v.inventory.LatestAll(ctx)
	if err != nil {
		p.v.log.Error("vulnerabilities: inventory", "error", err)
		for _, id := range hosts {
			out[id] = unavailable
		}
		return out
	}
	return mergeInventories(hosts, reads, truncated)
}

// mergeInventories keys the LatestAll result reads by host for every host in
// hosts: the host's status when it has a read, Unavailable when it has none
// but the result was truncated (it may be past the cut: unknown, not "no
// read"), and nil otherwise.
func mergeInventories(hosts []string, reads []vulninventory.Read, truncated bool) map[string]*ui.VulnInventoryStatus {
	out := make(map[string]*ui.VulnInventoryStatus, len(hosts))
	byHost := make(map[string]vulninventory.Read, len(reads))
	for _, r := range reads {
		byHost[r.HostID] = r
	}
	for _, id := range hosts {
		r, ok := byHost[id]
		switch {
		case ok:
			out[id] = inventoryStatus(r)
		case truncated:
			// The host may be past the cut: unknown, not "no read".
			out[id] = &ui.VulnInventoryStatus{Unavailable: true}
		default:
			out[id] = nil
		}
	}
	return out
}

// inventoryStatus is the UI view of a stored read: its time, completeness,
// fixed reason, the source and binary counts and the running kernel.
func inventoryStatus(r vulninventory.Read) *ui.VulnInventoryStatus {
	st := &ui.VulnInventoryStatus{
		ReadAt:        r.ReadAt,
		Complete:      r.Complete,
		Reason:        r.Reason,
		Sources:       len(r.Components),
		KernelRelease: r.Kernel.Release,
		KernelMapped:  r.Kernel.State == string(osdebian.KernelMapped),
	}
	for _, c := range r.Components {
		st.Binaries += len(c.Binaries)
	}
	return st
}

// VulnFindings reads the findings in scope with their current tier, the
// status of their subjects and the feeds.
func (p vulnPages) VulnFindings(ctx context.Context, q ui.VulnQuery) (ui.VulnPage, error) {
	limit := q.Limit
	if limit <= 0 || limit > ui.MaxVulnRows {
		limit = ui.MaxVulnRows
	}
	fs, trunc, err := p.v.store.List(ctx, vulnstore.ListQuery{VulnID: q.VulnID, Subject: q.Subject, Limit: limit})
	if err != nil {
		return ui.VulnPage{}, err
	}
	page := ui.VulnPage{Truncated: trunc, Rows: make([]ui.VulnRow, len(fs))}
	seen := map[vulnstore.Subject]bool{}
	if q.Subject != nil {
		seen[*q.Subject] = false
	}
	for i, f := range fs {
		page.Rows[i] = ui.VulnRow{Finding: f, Tier: p.v.tier.Tier(f.Subject, f.Record)}
		if _, ok := seen[f.Subject]; !ok {
			seen[f.Subject] = false
		}
	}
	subjects := make([]vulnstore.Subject, 0, len(seen))
	for s := range seen {
		subjects = append(subjects, s)
	}
	sort.Slice(subjects, func(i, j int) bool { return subjects[i].String() < subjects[j].String() })
	// One batched read (rows are bounded by ui.MaxVulnRows, below
	// vulnstore.MaxSubjectStatuses, plus the queried subject).
	sts, err := p.v.store.SubjectStatuses(ctx, subjects)
	if err != nil {
		return ui.VulnPage{}, err
	}
	inv := p.hostInventories(ctx, subjects)
	for _, s := range subjects {
		page.Subjects = append(page.Subjects, ui.VulnSubjectStatus{Subject: s, LastComplete: sts[s].LastComplete, Inventory: hostInventory(s, inv)})
	}
	if page.Feeds, err = p.feeds(ctx); err != nil {
		return ui.VulnPage{}, err
	}
	if page.LastComplete, err = p.v.store.LastComplete(ctx); err != nil {
		return ui.VulnPage{}, err
	}
	return page, nil
}

// VulnFinding reads one finding with its holds, subject and feeds.
func (p vulnPages) VulnFinding(ctx context.Context, key vulnfinding.Key) (ui.VulnFindingDetail, error) {
	f, err := p.v.store.Get(ctx, key)
	if err != nil {
		return ui.VulnFindingDetail{}, err
	}
	d := ui.VulnFindingDetail{Row: ui.VulnRow{Finding: f, Tier: p.v.tier.Tier(f.Subject, f.Record)}}
	holds, err := p.v.store.Holds(ctx, key)
	if err != nil {
		return ui.VulnFindingDetail{}, err
	}
	if len(holds) > 0 {
		// The NOS view is the same judgement the closure used (D5); an
		// error leaves it empty, shown as unknown.
		nos := p.v.assessFinding(ctx, f)
		for _, h := range holds {
			d.Holds = append(d.Holds, ui.VulnHold{Hold: h, NOSVersion: nos.nosVersion,
				Contradicted: nos.class == vulnstore.ClassContradicted})
		}
	}
	if d.Subject, err = p.subject(ctx, f.Subject); err != nil {
		return ui.VulnFindingDetail{}, err
	}
	if d.Feeds, err = p.feeds(ctx); err != nil {
		return ui.VulnFindingDetail{}, err
	}
	if d.LastComplete, err = p.v.store.LastComplete(ctx); err != nil {
		return ui.VulnFindingDetail{}, err
	}
	return d, nil
}

// VulnMarkResetCandidate returns the mark reset view of a listed source.
func (p vulnPages) VulnMarkResetCandidate(ctx context.Context, sourceID string) (vulnstore.MarkResetView, error) {
	return p.v.store.MarkResetCandidate(ctx, sourceID)
}

// VulnMaintainer reports whether the request holds the privileged session.
func (p vulnPages) VulnMaintainer(ctx context.Context, _ string) (bool, error) {
	return p.admin(ctx), nil
}

// BeginVulnDecision starts the security key challenge of a decision (Q4,
// variant A; vuln_decide.go).
func (p vulnPages) BeginVulnDecision(ctx context.Context, user string, d ui.VulnDecision) (ui.VulnChallenge, error) {
	if p.dec == nil {
		return ui.VulnChallenge{}, errVulnDecisionsUnavailable
	}
	return p.dec.BeginVulnDecision(ctx, user, d)
}

// CommitVulnDecision verifies the assertion and applies the decision
// (vuln_decide.go).
func (p vulnPages) CommitVulnDecision(ctx context.Context, user, challengeID string, d ui.VulnDecision, assertion []byte) error {
	if p.dec == nil {
		return errVulnDecisionsUnavailable
	}
	return p.dec.CommitVulnDecision(ctx, user, challengeID, d, assertion)
}

// vulnExportPath serves the admin export (ADR 0011 D9).
const vulnExportPath = "/vulnerabilities/export"

// vulnExport serves GET /vulnerabilities/export?format=csv|json: admin
// only, audited (vulnnotify.Export writes the audit entry before the
// first byte; a refused export is audited as vulnAuditExportRefused), CSV
// cells formula-prefixed and no assessment text. The findings are read
// into memory first, at most vulnnotify.MaxExportFindings (the audit entry
// names their count), and then written out row by row; a larger store is
// refused rather than exported in part.
type vulnExport struct {
	v     *vulnService
	admin func(ctx context.Context) bool
	audit vulnnotify.Auditor
	log   *slog.Logger
}

// lazyHeaders sets the download headers on the first write, so a refused
// export (audit failure) still answers with an error status.
type lazyHeaders struct {
	w       http.ResponseWriter
	ctype   string
	name    string
	started bool
}

func (l *lazyHeaders) Write(b []byte) (int, error) {
	if !l.started {
		l.started = true
		h := l.w.Header()
		h.Set("Content-Type", l.ctype)
		h.Set("Content-Disposition", `attachment; filename="`+l.name+`"`)
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		l.w.WriteHeader(http.StatusOK)
	}
	return l.w.Write(b)
}

func (e vulnExport) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	user := webUserName(r)
	format := r.URL.Query().Get("format")
	if format == "" {
		format = vulnnotify.FormatCSV
	}
	if format != vulnnotify.FormatCSV && format != vulnnotify.FormatJSON {
		http.Error(w, "format must be csv or json", http.StatusBadRequest)
		return
	}
	if !e.admin(r.Context()) {
		e.refused(r.Context(), user, format, "not_admin")
		http.Error(w, "only an admin with an open privileged session can export findings", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), vulnExportTimeout)
	fs, trunc, err := e.v.store.List(ctx, vulnstore.ListQuery{Limit: vulnnotify.MaxExportFindings})
	cancel()
	if err != nil {
		e.log.Error("vulnerability export: read findings", "error", err)
		http.Error(w, "findings unavailable", http.StatusServiceUnavailable)
		return
	}
	if trunc {
		e.refused(r.Context(), user, format, "too_many_findings")
		http.Error(w, "more findings than one export may hold", http.StatusRequestEntityTooLarge)
		return
	}
	lw := &lazyHeaders{w: w, ctype: "text/csv; charset=utf-8", name: "nos-vuln-findings.csv"}
	if format == vulnnotify.FormatJSON {
		lw.ctype, lw.name = "application/json", "nos-vuln-findings.json"
	}
	err = vulnnotify.Export(r.Context(), e.audit, lw, vulnnotify.ExportRequest{Format: format, Actor: user, Findings: fs})
	if err != nil {
		e.log.Error("vulnerability export", "error", err)
		if !lw.started {
			http.Error(w, "export failed", http.StatusInternalServerError)
		}
	}
}

// refused writes a refused export to the audit log (and the log, also
// when the audit write fails). user comes from the session, format is one
// of the two known formats, reason is fixed text.
func (e vulnExport) refused(ctx context.Context, user, format, reason string) {
	e.log.Warn("vulnerability export refused", "user", user, "format", format, "reason", reason)
	if err := e.audit.Append(ctx, vulnAuditExportRefused, map[string]string{"user": user, "format": format, "reason": reason}); err != nil {
		e.log.Error("vulnerability export refused: audit", "error", err)
	}
}

// webUserName is the session's user name; "unknown" outside the login
// chain.
func webUserName(r *http.Request) string {
	if s, ok := auth.SessionFrom(r.Context()); ok {
		return s.UserName
	}
	return "unknown"
}

// notifySink adapts *notify.Notifier to vulnnotify.Sink (it already is
// one; the assertion keeps it so).
var _ vulnnotify.Sink = (*notify.Notifier)(nil)
