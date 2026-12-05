// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/auditlog"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fwlogstore"
	"github.com/nebula-operation-station/nebula-operation-station/internal/ipam"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcollect"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevinventory"
	"github.com/nebula-operation-station/nebula-operation-station/internal/notify"
)

// Firewall log wiring (ADR 0012 D5, NS-13). The netdev collector spools
// hourly firewall log aggregates (only with -fwlog); this feature imports
// them into the firewall log store, runs its hourly retention job, sends
// netsec.threat_critical through the netsec rate limit and serves one
// admin-only status line. The decisions are in internal/fwlogstore,
// internal/netdevcollect (FWLogImporter) and internal/notify (NetsecGate).
//
// Rules of this file:
//   - The store is <data_dir>/fwlog/fwlog.db in a private directory of its
//     own, never server.db: `nebula backup` copies a snapshot of server.db
//     and nothing else of the data directory, so the log aggregates are in
//     no backup (Q2). (Spec 03 names /var/lib/nebula/server/fwlog.db; the
//     store refuses a non-0700 directory and the data directory is not
//     ours to re-mode, as for the ops notes.)
//   - Admin-only: the status line answers admins only (404 otherwise), it
//     carries counts and hours, never an address, and there is no export.
//   - A store that cannot be opened is not fatal: the server runs without
//     firewall logs and says so in its log.
const (
	// fwlogDir and fwlogFile locate the store under the data directory.
	fwlogDir  = "fwlog"
	fwlogFile = "fwlog.db"
	// fwlogPruneInterval is the retention job's period (spec 03: hourly).
	fwlogPruneInterval = time.Hour
	// fwlogStatusPath serves the admin status line. It is outside /netdev/
	// so it can never shadow a device ID.
	fwlogStatusPath = "/firewall-logs/status"
	// auditFWLogOverdue is the audit kind of a "retention overdue" episode.
	auditFWLogOverdue = "fwlog.retention_overdue"
)

// openFWLogStore opens the store in its own private directory under dataDir.
func openFWLogStore(dataDir string, ipamStore *ipam.Store, now func() time.Time) (*fwlogstore.Store, error) {
	dir := filepath.Join(dataDir, fwlogDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("firewall logs: %w", err)
	}
	abs, err := filepath.Abs(filepath.Join(dir, fwlogFile))
	if err != nil {
		return nil, fmt.Errorf("firewall logs: %w", err)
	}
	st, err := fwlogstore.Open(abs, fwlogOptions(ipamStore, now))
	if err != nil {
		return nil, fmt.Errorf("firewall logs: %w", err)
	}
	return st, nil
}

// fwlogOptions are the store options: the injected clock and the IPAM
// networks as internal ranges.
func fwlogOptions(ipamStore *ipam.Store, now func() time.Time) fwlogstore.Options {
	o := fwlogstore.Options{Now: now}
	if ipamStore != nil {
		o.Internal = func(ctx context.Context) ([]netip.Prefix, error) {
			nets, err := ipamStore.Networks(ctx)
			if err != nil {
				return nil, err
			}
			out := make([]netip.Prefix, 0, len(nets))
			for _, n := range nets {
				if n.Prefix.IsValid() {
					out = append(out, n.Prefix)
				}
			}
			return out, nil
		}
	}
	return o
}

// preRestoreInfix is what `nebula restore` appends (with a time stamp) to
// the data directory it moves aside (internal/backup).
const preRestoreInfix = ".pre-restore-"

// fwlogRestoreCopies returns the fwlog.db files inside the pre-restore
// copies of dataDir (<dataDir>.pre-restore-<time>/fwlog/fwlog.db). Only real
// directories and regular files count: symbolic links are skipped, and a
// copy without a store yields nothing, so no store is ever created there.
func fwlogRestoreCopies(dataDir string) ([]string, error) {
	clean, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}
	parent, prefix := filepath.Dir(clean), filepath.Base(clean)+preRestoreInfix
	entries, err := os.ReadDir(parent)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), prefix) || len(e.Name()) == len(prefix) {
			continue
		}
		dir := filepath.Join(parent, e.Name(), fwlogDir)
		if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
			continue
		}
		db := filepath.Join(dir, fwlogFile)
		if fi, err := os.Lstat(db); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		out = append(out, db)
	}
	return out, nil
}

// fwlogSink stores spooled hours and reports the threat episodes that
// opened. It is the FWLogSink of the importer.
type fwlogSink struct {
	store *fwlogstore.Store
	gate  *notify.NetsecGate
	log   *slog.Logger
}

// IngestFWLogHour stores one hour and maps the store's refusals to the
// importer's record faults. Alerts are sent after the commit; a failed
// send never undoes the stored hour.
func (s *fwlogSink) IngestFWLogHour(ctx context.Context, h netdevcontract.FWLogHour, observedAt time.Time) error {
	res, err := s.store.Ingest(ctx, h, observedAt)
	switch {
	case errors.Is(err, fwlogstore.ErrInvalidHour):
		return fmt.Errorf("%w: %w", netdevcollect.ErrFWLogInvalid, err)
	case errors.Is(err, fwlogstore.ErrHourTooOld):
		return fmt.Errorf("%w: %w", netdevcollect.ErrFWLogTooOld, err)
	case errors.Is(err, fwlogstore.ErrHourInFuture):
		return fmt.Errorf("%w: %w", netdevcollect.ErrFWLogNotEnded, err)
	case err != nil:
		return err
	}
	if s.gate != nil {
		for _, a := range res.Alerts {
			// The internal endpoint is named by its zone; NS-16 adds the
			// managed-host and IPAM labels. The external address is not in
			// the alert at all.
			s.gate.ThreatCritical(ctx, notify.ThreatCritical{DeviceID: a.DeviceID, Hour: a.Hour, ThreatID: a.ThreatID,
				ThreatName: a.ThreatName, Severity: a.Severity, Action: a.Action, Direction: a.Direction, Zone: a.InternalZone})
		}
		s.gate.CountCapped(ctx, res.EpisodesCapped)
	}
	if s.log != nil && res.Outcome != fwlogstore.OutcomeDuplicate {
		s.log.Info("firewall log hour", "device", h.DeviceID, "type", string(h.Type), "hour", h.Hour.Format(time.RFC3339),
			"outcome", string(res.Outcome), "rows", res.Rows, "reduced_at_ingest", res.ReducedAtIngest)
	}
	return nil
}

// fwlogDevices looks devices up in the netdev inventory.
type fwlogDevices struct {
	store *netdevinventory.Store
}

// FWLogDevice returns the stored family and trust generation of a device.
func (d fwlogDevices) FWLogDevice(ctx context.Context, id string) (netdevcollect.FWLogDevice, bool, error) {
	dev, err := d.store.GetDevice(ctx, id)
	switch {
	case errors.Is(err, netdevinventory.ErrDeviceNotFound):
		return netdevcollect.FWLogDevice{}, false, nil
	case err != nil:
		return netdevcollect.FWLogDevice{}, false, err
	}
	return netdevcollect.FWLogDevice{Family: dev.Family, TrustGeneration: dev.TrustGeneration}, true, nil
}

// fwlogRun imports the log hours of the spool and runs the retention job.
type fwlogRun struct {
	store    *fwlogstore.Store
	imp      *netdevcollect.FWLogImporter
	gate     *notify.NetsecGate
	audit    *auditlog.Store
	log      *slog.Logger
	interval time.Duration
	now      func() time.Time
	// dataDir and ipamStore locate the pre-restore copies the retention job also
	// covers; empty dataDir skips them.
	dataDir   string
	ipamStore *ipam.Store
	// unavailable is true while the spool is failing (logged once).
	unavailable bool
	lastPrune   time.Time
}

// run imports every interval and prunes every fwlogPruneInterval until ctx
// ends, then closes the store.
func (f *fwlogRun) run(ctx context.Context) {
	defer func() {
		if err := f.store.Close(); err != nil {
			f.log.Error("firewall logs: close", "error", err)
		}
	}()
	t := time.NewTicker(f.interval)
	defer t.Stop()
	for {
		f.pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// pass runs one import pass and, when due, the retention job and the digest.
func (f *fwlogRun) pass(ctx context.Context) {
	_, err := f.imp.Run(ctx)
	switch {
	case err == nil:
		f.unavailable = false
	case ctx.Err() == nil:
		if !f.unavailable {
			f.log.Warn("firewall log spool unavailable, retrying", "error", err)
		}
		f.unavailable = true
	}
	if now := f.now(); f.lastPrune.IsZero() || now.Sub(f.lastPrune) >= fwlogPruneInterval {
		f.lastPrune = now
		f.prune(ctx)
	}
	if f.gate != nil {
		f.gate.Flush(ctx)
	}
}

// prune runs the retention job once: one summary log line (counts only)
// and one audit entry when a "retention overdue" episode starts.
func (f *fwlogRun) prune(ctx context.Context) {
	rep, err := f.store.Prune(ctx)
	if err != nil {
		if ctx.Err() == nil {
			f.log.Error("firewall log retention failed", "error", err)
		}
		return
	}
	f.log.Info("firewall log retention", "rows_deleted", rep.RowsDeleted, "hours_deleted", rep.HoursDeleted,
		"evidence_deleted", rep.EvidenceDeleted, "hours_reduced", rep.HoursReduced, "rows_merged", rep.RowsMerged,
		"episodes_reduced", rep.EpisodesReduced, "episodes_deleted", rep.EpisodesDeleted,
		"budget_exhausted", rep.BudgetExhausted, "overdue", rep.Overdue, "oldest_overdue", rep.OldestOverdue.String())
	if rep.OverdueStarted && f.audit != nil {
		if err := f.audit.Append(ctx, auditFWLogOverdue, map[string]string{
			"overdue":        strconv.Itoa(rep.Overdue),
			"oldest_overdue": rep.OldestOverdue.Round(time.Minute).String(),
		}); err != nil {
			f.log.Error("firewall logs: audit overdue", "error", err)
		}
	}
	f.pruneRestoreCopies(ctx)
}

// pruneRestoreCopies runs the same retention job on the fwlog.db of every
// pre-restore copy of the data directory, so a copy kept for a rollback
// holds no full external address past 7 days and nothing past 30 days.
// Failures are logged and retried on the next hourly run.
func (f *fwlogRun) pruneRestoreCopies(ctx context.Context) {
	if f.dataDir == "" || ctx.Err() != nil {
		return
	}
	copies, err := fwlogRestoreCopies(f.dataDir)
	if err != nil {
		f.log.Error("firewall log retention: list pre-restore copies", "error", err)
		return
	}
	now := f.now
	if now == nil {
		now = time.Now
	}
	for _, db := range copies {
		if ctx.Err() != nil {
			return
		}
		st, err := fwlogstore.Open(db, fwlogOptions(f.ipamStore, now))
		if err != nil {
			f.log.Error("firewall log retention: open pre-restore copy", "path", db, "error", err)
			continue
		}
		rep, err := st.Prune(ctx)
		if cerr := st.Close(); cerr != nil && err == nil {
			err = cerr
		}
		if err != nil {
			f.log.Error("firewall log retention: pre-restore copy", "path", db, "error", err)
			continue
		}
		f.log.Info("firewall log retention: pre-restore copy", "path", db, "rows_deleted", rep.RowsDeleted,
			"hours_deleted", rep.HoursDeleted, "hours_reduced", rep.HoursReduced, "episodes_reduced", rep.EpisodesReduced,
			"episodes_deleted", rep.EpisodesDeleted, "budget_exhausted", rep.BudgetExhausted, "overdue", rep.Overdue)
	}
}

// fwlogStatusLine renders the admin status line: the newest stored hour,
// the incomplete and missing hours of the retention window, any overdue
// retention, then one line per device and log type. Counts, hours and
// device IDs only.
func fwlogStatusLine(st fwlogstore.Status) string {
	var b strings.Builder
	if st.LastHour.IsZero() {
		b.WriteString("Firewall logs: no hour stored")
	} else {
		fmt.Fprintf(&b, "Firewall logs: last hour %s, %d incomplete, %d missing (last %d days)",
			st.LastHour.UTC().Format("2006-01-02 15:00 UTC"), st.Incomplete, st.Missing, int(fwlogstore.Retention.Hours()/24))
	}
	if !st.OverdueSince.IsZero() {
		fmt.Fprintf(&b, ", retention overdue since %s", st.OverdueSince.UTC().Format(time.RFC3339))
	}
	b.WriteString("\n")
	for _, s := range st.Sources {
		last := "none"
		if !s.LastComplete.IsZero() {
			last = s.LastComplete.UTC().Format("2006-01-02 15:00 UTC")
		}
		fmt.Fprintf(&b, "%s %s: last hour %s, last complete %s, %d stored, %d incomplete, %d missing\n",
			s.DeviceID, s.Type, s.LastHour.UTC().Format("2006-01-02 15:00 UTC"), last, s.Stored, s.Incomplete, s.Missing)
	}
	return b.String()
}

// fwlogStatusHandler serves the status line to admins; everyone else gets
// 404, as for a page that is not mounted.
func fwlogStatusHandler(store *fwlogstore.Store, isAdmin func(ctx context.Context) bool, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if isAdmin == nil || !isAdmin(r.Context()) {
			http.NotFound(w, r)
			return
		}
		st, err := store.Status(r.Context())
		if err != nil {
			log.Error("firewall log status", "error", err)
			http.Error(w, "firewall log status unavailable", http.StatusInternalServerError)
			return
		}
		h := w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte(fwlogStatusLine(st)))
	})
}

// startFWLog opens the store, mounts the status line and starts the import
// and retention loop. It does nothing without a database, a data directory
// or a run function (feature tests).
func startFWLog(d serverDeps, mux *http.ServeMux) error {
	if d.db == nil || d.run == nil || d.cfg.DataDir == "" {
		return nil
	}
	store, err := openFWLogStore(d.cfg.DataDir, d.ipamStore, time.Now)
	if err != nil {
		d.log.Error("firewall logs disabled: store unavailable", "error", err)
		return nil
	}
	var gate *notify.NetsecGate
	if d.notifier != nil {
		gate = &notify.NetsecGate{Notifier: d.notifier, Now: time.Now}
	}
	f := &fwlogRun{
		store: store,
		imp: &netdevcollect.FWLogImporter{
			// The same spool directory as the dataset importer; each
			// importer takes only its own read names.
			Spool:   &netdevcollect.Spool{Dir: netdevSpoolRoot, Now: time.Now},
			Sink:    &fwlogSink{store: store, gate: gate, log: d.log},
			Devices: fwlogDevices{store: netdevinventory.NewWithNow(d.db, time.Now)},
			Log:     d.log,
		},
		gate:      gate,
		audit:     d.audit,
		log:       d.log,
		interval:  netdevImportInterval,
		now:       time.Now,
		dataDir:   d.cfg.DataDir,
		ipamStore: d.ipamStore,
	}
	if d.isAdmin != nil {
		mux.Handle(fwlogStatusPath, fwlogStatusHandler(store, d.isAdmin, d.log))
	}
	if err := d.run(func(ctx context.Context) { f.run(ctx) }); err != nil {
		_ = store.Close()
		return fmt.Errorf("firewall logs: %w", err)
	}
	return nil
}

// The firewall log feature is on the registry (features.go).
func init() {
	registerServerFeature(serverFeature{
		name:  "fwlog",
		pages: startFWLog,
	})
}
