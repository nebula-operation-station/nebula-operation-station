// SPDX-License-Identifier: AGPL-3.0-or-later

package fwlogstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
)

// overdueStateKey names the fwlog_job_state row that holds the start (Unix
// seconds) of the current "retention overdue" episode.
const overdueStateKey = "overdue_since"

// PruneReport summarises one Prune run: counts and ages only, never an
// address, so it may be logged and audited as it is.
type PruneReport struct {
	// RowsDeleted counts aggregate rows deleted after Retention.
	RowsDeleted int
	// HoursDeleted counts fwlog_hours rows deleted after Retention.
	HoursDeleted int
	// EvidenceDeleted counts evidence rows deleted with their row.
	EvidenceDeleted int
	// HoursReduced counts device hours whose external addresses were
	// reduced; RowsMerged the rows that merged into another by it.
	HoursReduced, RowsMerged int
	// EpisodesReduced and EpisodesDeleted count threat episode rows.
	EpisodesReduced, EpisodesDeleted int
	// BudgetExhausted is set when MaxPruneDuration ended the run after the
	// transaction in progress committed.
	BudgetExhausted bool
	// Overdue counts device hours and episodes still past a deadline after
	// the run ("retention overdue"); OldestOverdue is the age of the oldest
	// missed deadline.
	Overdue       int
	OldestOverdue time.Duration
	// OverdueStarted is set on the first run of an overdue episode, so the
	// caller audits it once.
	OverdueStarted bool
}

// Prune runs the hourly retention job (spec 03 v31-03-03, v31-03-05):
// deletes aggregates, hour records, their evidence and threat episodes
// after Retention in transactions of at most PruneBatchRows rows, and
// reduces the external addresses of every device hour (one transaction
// each, so rows whose keys become equal always merge together) and of every
// ended episode after FullAddressAge. It stops after the transaction in
// progress once MaxPruneDuration has passed by the injected clock and
// continues where it stopped on the next run, oldest hour first.
func (s *Store) Prune(ctx context.Context) (PruneReport, error) {
	start := s.now()
	var rep PruneReport
	over := func() bool {
		if s.now().Sub(start) >= MaxPruneDuration {
			rep.BudgetExhausted = true
			return true
		}
		return false
	}
	ipam, err := s.internalPrefixes(ctx)
	if err != nil {
		return rep, err
	}
	c := classifier{ipam: ipam}

	done, err := s.pruneExpired(ctx, start, &rep, over)
	if err != nil {
		return rep, err
	}
	if !done {
		return s.finishPrune(ctx, start, rep)
	}
	done, err = s.reduceHours(ctx, c, start, &rep, over)
	if err != nil {
		return rep, err
	}
	if done {
		if _, err = s.reduceEpisodes(ctx, c, start, &rep, over); err != nil {
			return rep, err
		}
	}
	return s.finishPrune(ctx, start, rep)
}

// pruneExpired deletes everything past Retention at now, in batches. It
// returns false when the budget ended it.
func (s *Store) pruneExpired(ctx context.Context, now time.Time, rep *PruneReport, over func() bool) (bool, error) {
	cutoff := now.Add(-Retention).Unix()
	for _, t := range []netdevcontract.FWLogType{netdevcontract.FWLogTraffic, netdevcontract.FWLogThreat} {
		table := tableFor(t)
		for {
			var rows, ev int
			err := s.inTx(ctx, func(tx *sql.Tx) error {
				pick := `SELECT id FROM ` + table + ` WHERE hour <= ? ORDER BY hour, id LIMIT ?`
				r, err := tx.ExecContext(ctx, `DELETE FROM fwlog_evidence WHERE log_type = ? AND row_id IN (`+pick+`)`,
					string(t), cutoff, PruneBatchRows)
				if err != nil {
					return fmt.Errorf("fwlogstore: prune evidence: %w", err)
				}
				ev = affected(r)
				r, err = tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE id IN (`+pick+`)`, cutoff, PruneBatchRows)
				if err != nil {
					return fmt.Errorf("fwlogstore: prune rows: %w", err)
				}
				rows = affected(r)
				return nil
			})
			if err != nil {
				return false, err
			}
			rep.RowsDeleted += rows
			rep.EvidenceDeleted += ev
			if over() {
				return false, nil
			}
			if rows < PruneBatchRows {
				break
			}
		}
	}
	for _, q := range []struct {
		stmt string
		n    *int
	}{
		{`DELETE FROM fwlog_hours WHERE (device_id, log_type, hour) IN
			(SELECT device_id, log_type, hour FROM fwlog_hours WHERE hour <= ? ORDER BY hour LIMIT ?)`, &rep.HoursDeleted},
		{`DELETE FROM fwlog_threat_episodes WHERE (threat_id, internal_addr, external_addr, reduced) IN
			(SELECT threat_id, internal_addr, external_addr, reduced FROM fwlog_threat_episodes
			 WHERE last_hour <= ? ORDER BY last_hour LIMIT ?)`, &rep.EpisodesDeleted},
	} {
		for {
			var n int
			err := s.inTx(ctx, func(tx *sql.Tx) error {
				r, err := tx.ExecContext(ctx, q.stmt, cutoff, PruneBatchRows)
				if err != nil {
					return fmt.Errorf("fwlogstore: prune: %w", err)
				}
				n = affected(r)
				return nil
			})
			if err != nil {
				return false, err
			}
			*q.n += n
			if over() {
				return false, nil
			}
			if n < PruneBatchRows {
				break
			}
		}
	}
	return true, nil
}

// reduceHours reduces the external addresses of every unreduced device hour
// due at now, oldest first, one transaction per device hour. It returns
// false when the budget ended it.
func (s *Store) reduceHours(ctx context.Context, c classifier, now time.Time, rep *PruneReport, over func() bool) (bool, error) {
	cutoff := now.Add(-FullAddressAge).Unix()
	for {
		var device, logType string
		var hour int64
		err := s.db.QueryRowContext(ctx, `SELECT device_id, log_type, hour FROM fwlog_hours
			WHERE reduced = 0 AND hour <= ? ORDER BY hour, device_id, log_type LIMIT 1`, cutoff).Scan(&device, &logType, &hour)
		if errors.Is(err, sql.ErrNoRows) {
			return true, nil
		}
		if err != nil {
			return false, fmt.Errorf("fwlogstore: next hour to reduce: %w", err)
		}
		var merged int
		err = s.inTx(ctx, func(tx *sql.Tx) error {
			var n int
			var err error
			merged, n, err = reduceHour(ctx, tx, c, netdevcontract.FWLogType(logType), device, hour)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE fwlog_hours SET reduced = 1, row_count = ?
				WHERE device_id = ? AND log_type = ? AND hour = ?`, n, device, logType, hour); err != nil {
				return fmt.Errorf("fwlogstore: mark hour reduced: %w", err)
			}
			return nil
		})
		if err != nil {
			return false, err
		}
		rep.HoursReduced++
		rep.RowsMerged += merged
		if over() {
			return false, nil
		}
	}
}

// reduceHour rewrites one device hour with its external addresses reduced
// and equal keys merged, re-pointing evidence to the merged rows. It returns
// the number of rows merged away and the rows left.
func reduceHour(ctx context.Context, tx *sql.Tx, c classifier, t netdevcontract.FWLogType, device string, hour int64) (int, int, error) {
	switch t {
	case netdevcontract.FWLogTraffic:
		old, err := loadTraffic(ctx, tx, device, hour)
		if err != nil {
			return 0, 0, err
		}
		var fresh []*trafficRow
		byKey := map[string]*trafficRow{}
		for _, r := range old {
			r.src, r.dst = c.reduceStored(r.src), c.reduceStored(r.dst)
			if prev, ok := byKey[r.key()]; ok {
				prev.merge(r)
				continue
			}
			cp := *r
			byKey[r.key()] = &cp
			fresh = append(fresh, &cp)
		}
		if _, _, err := rewriteTraffic(ctx, tx, device, hour, old, fresh); err != nil {
			return 0, 0, err
		}
		return len(old) - len(fresh), len(fresh), nil
	case netdevcontract.FWLogThreat:
		old, err := loadThreats(ctx, tx, device, hour)
		if err != nil {
			return 0, 0, err
		}
		var fresh []*threatRow
		byKey := map[string]*threatRow{}
		for _, r := range old {
			r.src, r.dst = c.reduceStored(r.src), c.reduceStored(r.dst)
			if prev, ok := byKey[r.key()]; ok {
				prev.merge(r)
				continue
			}
			cp := *r
			byKey[r.key()] = &cp
			fresh = append(fresh, &cp)
		}
		if _, _, err := rewriteThreats(ctx, tx, device, hour, old, fresh); err != nil {
			return 0, 0, err
		}
		return len(old) - len(fresh), len(fresh), nil
	}
	return 0, 0, fmt.Errorf("fwlogstore: unknown log type")
}

// reduceEpisodes reduces the external addresses of every unreduced episode
// whose last hour is FullAddressAge old (an ended episode, since EpisodeGap
// is shorter) and merges it into a reduced row of the same key: earliest
// first hour, latest last hour and latest notification time. At most
// PruneBatchRows episodes per transaction.
func (s *Store) reduceEpisodes(ctx context.Context, c classifier, now time.Time, rep *PruneReport, over func() bool) (bool, error) {
	cutoff := now.Add(-FullAddressAge).Unix()
	for {
		var n int
		err := s.inTx(ctx, func(tx *sql.Tx) error {
			rows, err := tx.QueryContext(ctx, `SELECT threat_id, internal_addr, external_addr, first_hour, last_hour, last_notified
				FROM fwlog_threat_episodes WHERE reduced = 0 AND last_hour <= ? ORDER BY last_hour LIMIT ?`, cutoff, PruneBatchRows)
			if err != nil {
				return fmt.Errorf("fwlogstore: load episodes: %w", err)
			}
			type ep struct {
				threat                int64
				internal, external    string
				first, last, notified int64
			}
			var eps []ep
			for rows.Next() {
				var e ep
				if err := rows.Scan(&e.threat, &e.internal, &e.external, &e.first, &e.last, &e.notified); err != nil {
					rows.Close()
					return fmt.Errorf("fwlogstore: scan episode: %w", err)
				}
				eps = append(eps, e)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return fmt.Errorf("fwlogstore: load episodes: %w", err)
			}
			for _, e := range eps {
				// Both columns are classified by the same rule as every
				// other address: an external address is reduced whichever
				// column it is in (both ends of a match can be external),
				// an internal one stays full.
				redInt := c.reduceStored(storedAddr{text: e.internal})
				red := c.reduceStored(storedAddr{text: e.external})
				if _, err := tx.ExecContext(ctx, `DELETE FROM fwlog_threat_episodes
					WHERE threat_id = ? AND internal_addr = ? AND external_addr = ? AND reduced = 0`,
					e.threat, e.internal, e.external); err != nil {
					return fmt.Errorf("fwlogstore: reduce episode: %w", err)
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO fwlog_threat_episodes (threat_id, internal_addr, external_addr,
					reduced, first_hour, last_hour, last_notified) VALUES (?, ?, ?, 1, ?, ?, ?)
					ON CONFLICT (threat_id, internal_addr, external_addr, reduced) DO UPDATE SET
					first_hour = MIN(first_hour, excluded.first_hour), last_hour = MAX(last_hour, excluded.last_hour),
					last_notified = MAX(last_notified, excluded.last_notified)`,
					e.threat, redInt.text, red.text, e.first, e.last, e.notified); err != nil {
					return fmt.Errorf("fwlogstore: merge episode: %w", err)
				}
			}
			n = len(eps)
			return nil
		})
		if err != nil {
			return false, err
		}
		rep.EpisodesReduced += n
		if over() {
			return false, nil
		}
		if n < PruneBatchRows {
			return true, nil
		}
	}
}

// finishPrune counts what is still past a deadline at now, the start time
// the run's deletion and reduction used, and keeps the overdue episode
// state, so the caller audits an overdue episode once. A deadline that
// passes while the run is in progress is the next run's work, not overdue.
func (s *Store) finishPrune(ctx context.Context, now time.Time, rep PruneReport) (PruneReport, error) {
	expiredCut := now.Add(-Retention).Unix()
	reduceCut := now.Add(-FullAddressAge).Unix()
	var n1, n2, n3 int
	var oldestExpired, oldestReduce sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), MIN(hour) FROM fwlog_hours WHERE hour <= ?`, expiredCut).
		Scan(&n1, &oldestExpired); err != nil {
		return rep, fmt.Errorf("fwlogstore: count overdue: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), MIN(hour) FROM fwlog_hours WHERE reduced = 0 AND hour <= ? AND hour > ?`,
		reduceCut, expiredCut).Scan(&n2, &oldestReduce); err != nil {
		return rep, fmt.Errorf("fwlogstore: count overdue: %w", err)
	}
	// Episodes are overdue for deletion after Retention and, unreduced, for
	// reduction after FullAddressAge; both count towards OldestOverdue.
	var epExpired, epReduce sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*),
		MIN(CASE WHEN last_hour <= ? THEN last_hour END),
		MIN(CASE WHEN reduced = 0 AND last_hour <= ? AND last_hour > ? THEN last_hour END)
		FROM fwlog_threat_episodes WHERE last_hour <= ? OR (reduced = 0 AND last_hour <= ?)`,
		expiredCut, reduceCut, expiredCut, expiredCut, reduceCut).Scan(&n3, &epExpired, &epReduce); err != nil {
		return rep, fmt.Errorf("fwlogstore: count overdue: %w", err)
	}
	rep.Overdue = n1 + n2 + n3
	for _, o := range []struct {
		hour sql.NullInt64
		age  time.Duration
	}{{oldestExpired, Retention}, {oldestReduce, FullAddressAge}, {epExpired, Retention}, {epReduce, FullAddressAge}} {
		if o.hour.Valid {
			rep.OldestOverdue = max(rep.OldestOverdue, now.Sub(time.Unix(o.hour.Int64, 0).Add(o.age)))
		}
	}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if rep.Overdue == 0 {
			_, err := tx.ExecContext(ctx, `DELETE FROM fwlog_job_state WHERE name = ?`, overdueStateKey)
			return err
		}
		r, err := tx.ExecContext(ctx, `INSERT INTO fwlog_job_state (name, value) VALUES (?, ?) ON CONFLICT (name) DO NOTHING`,
			overdueStateKey, now.Unix())
		if err != nil {
			return err
		}
		rep.OverdueStarted = affected(r) == 1
		return nil
	})
	if err != nil {
		return rep, fmt.Errorf("fwlogstore: overdue state: %w", err)
	}
	return rep, nil
}

// inTx runs f in one transaction and commits it.
func (s *Store) inTx(ctx context.Context, f func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("fwlogstore: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := f(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("fwlogstore: commit: %w", err)
	}
	return nil
}

// affected returns the rows a statement changed; drivers that cannot tell
// count as zero.
func affected(r sql.Result) int {
	n, err := r.RowsAffected()
	if err != nil {
		return 0
	}
	return int(n)
}
