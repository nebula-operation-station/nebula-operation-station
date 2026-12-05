// SPDX-License-Identifier: AGPL-3.0-or-later

package fwlogstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
)

// SourceStatus is the collection state of one device and log type over the
// retention window, by the injected clock. Counts and hours only.
type SourceStatus struct {
	DeviceID string
	Type     netdevcontract.FWLogType
	// LastHour is the newest hour the source ever delivered (complete or
	// not), also when it is past Retention and pruned.
	LastHour time.Time
	// LastComplete is the newest complete hour inside the window; zero if
	// none.
	LastComplete time.Time
	// Stored counts the stored hours inside the retention window.
	Stored int
	// Incomplete counts the stored incomplete hours inside the window.
	Incomplete int
	// Missing counts the hours of the retention window, from the first
	// hour the source ever delivered (or the window start, if later) up to
	// the last completed UTC hour, that have no record: gaps between stored
	// hours, the gap before the oldest stored hour inside the window and
	// hours after LastHour (collector stopped, behind, skipped by its
	// catch-up limit, log key gone) are visible, never silent. A source
	// whose hours are all past Retention stays listed with every window hour
	// missing. Only an hour that ended less than PendingGrace ago is pending
	// rather than missing.
	Missing int
}

// Status is the admin status of the store.
type Status struct {
	Sources []SourceStatus
	// LastHour is the newest stored hour of any source; zero if none.
	LastHour time.Time
	// Incomplete and Missing are the sums over the sources.
	Incomplete, Missing int
	// OverdueSince is the start of the current "retention overdue"
	// episode; zero if none.
	OverdueSince time.Time
}

// PendingGrace is how long after its end an hour still counts as pending
// rather than missing: the collector reads an hour 10 to 20 minutes after
// it ends (netdevcollect FWLogReadDelay plus FWLogReadJitter), and the
// server imports the spool every 30 seconds.
const PendingGrace = time.Hour

// Status returns the collection state per device and log type that ever
// delivered an hour (fwlog_sources). Hours past Retention are not counted,
// also when the pruning has not removed them.
func (s *Store) Status(ctx context.Context) (Status, error) {
	now := s.now()
	cut := now.Add(-Retention).Unix()
	// windowStart is the first hour start inside the window (hour > cut).
	windowStart := (cut/3600 + 1) * 3600
	if cut < 0 {
		windowStart = 0
	}
	// lastDue is the start of the newest hour that ended at least
	// PendingGrace ago: every hour up to it must have a record by now.
	lastDue := now.Add(-PendingGrace).UTC().Truncate(time.Hour).Add(-time.Hour).Unix()
	rows, err := s.db.QueryContext(ctx, `SELECT s.device_id, s.log_type, s.first_hour, s.last_hour, COUNT(h.hour),
		COALESCE(SUM(h.state = 'incomplete'), 0), MAX(CASE WHEN h.state = 'complete' THEN h.hour END)
		FROM fwlog_sources s LEFT JOIN fwlog_hours h ON h.device_id = s.device_id AND h.log_type = s.log_type AND h.hour > ?
		GROUP BY s.device_id, s.log_type ORDER BY s.device_id, s.log_type`, cut)
	if err != nil {
		return Status{}, fmt.Errorf("fwlogstore: status: %w", err)
	}
	defer rows.Close()
	var st Status
	for rows.Next() {
		var src SourceStatus
		var typ string
		var firstHour, lastHour int64
		var lastComplete sql.NullInt64
		if err := rows.Scan(&src.DeviceID, &typ, &firstHour, &lastHour, &src.Stored, &src.Incomplete, &lastComplete); err != nil {
			return Status{}, fmt.Errorf("fwlogstore: status: %w", err)
		}
		src.Type = netdevcontract.FWLogType(typ)
		src.LastHour = time.Unix(lastHour, 0).UTC()
		if lastComplete.Valid {
			src.LastComplete = time.Unix(lastComplete.Int64, 0).UTC()
		}
		start, end := max(firstHour, windowStart), max(lastHour, lastDue)
		if end >= start {
			src.Missing = max(int((end-start)/3600)+1-src.Stored, 0)
		}
		st.Sources = append(st.Sources, src)
		if src.LastHour.After(st.LastHour) {
			st.LastHour = src.LastHour
		}
		st.Incomplete += src.Incomplete
		st.Missing += src.Missing
	}
	if err := rows.Err(); err != nil {
		return Status{}, fmt.Errorf("fwlogstore: status: %w", err)
	}
	var since int64
	err = s.db.QueryRowContext(ctx, `SELECT value FROM fwlog_job_state WHERE name = ?`, overdueStateKey).Scan(&since)
	switch {
	case err == nil:
		st.OverdueSince = time.Unix(since, 0).UTC()
	case !errors.Is(err, sql.ErrNoRows):
		return Status{}, fmt.Errorf("fwlogstore: status: %w", err)
	}
	return st, nil
}

// HourInfo is the stored record of one device hour.
type HourInfo struct {
	State           string
	Reasons         []string
	DroppedKeys     int64
	InvalidRecords  int64
	PagesRead       int
	RecordsRead     int64
	Rows            int
	CollectedAt     time.Time
	ReducedAtIngest bool
}

// Aggregate is one aggregate row as an admin reader sees it. Src and Dst
// are canonical address text, or a /24 or /48 prefix when SrcReduced or
// DstReduced is set.
type Aggregate struct {
	ID                     int64
	Src, Dst               string
	SrcReduced, DstReduced bool
	Protocol               string
	DstPort                uint16
	ThreatID               int64
	Action                 string
	Sessions, Bytes        int64
}

// HourRows returns the record and rows of one device hour with the
// fail-safe reading of spec 03 v31-03-05: nothing past Retention (ok false),
// and full external addresses of an hour past FullAddressAge shown reduced
// even if the pruning has not reduced them yet. Admin-only data; there is
// no export path.
func (s *Store) HourRows(ctx context.Context, deviceID string, t netdevcontract.FWLogType, hour time.Time) (HourInfo, []Aggregate, bool, error) {
	now := s.now()
	if !netdevcontract.ValidFWLogHourStart(hour) || expired(hour, now) {
		return HourInfo{}, nil, false, nil
	}
	if t != netdevcontract.FWLogTraffic && t != netdevcontract.FWLogThreat {
		return HourInfo{}, nil, false, fmt.Errorf("fwlogstore: unknown log type")
	}
	ipam, err := s.internalPrefixes(ctx)
	if err != nil {
		return HourInfo{}, nil, false, err
	}
	c := classifier{ipam: ipam}
	due := reduceDue(hour, now)
	// The hour record and its rows are read in one transaction, so a
	// concurrent re-read of the hour never mixes its record with the rows
	// of another read.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return HourInfo{}, nil, false, fmt.Errorf("fwlogstore: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var info HourInfo
	var reasons string
	var collected int64
	var reduced int
	err = tx.QueryRowContext(ctx, `SELECT state, reasons, dropped_keys, invalid_records, pages_read, records_read,
		row_count, observed_at, reduced FROM fwlog_hours WHERE device_id = ? AND log_type = ? AND hour = ?`,
		deviceID, string(t), hour.Unix()).Scan(&info.State, &reasons, &info.DroppedKeys, &info.InvalidRecords,
		&info.PagesRead, &info.RecordsRead, &info.Rows, &collected, &reduced)
	if errors.Is(err, sql.ErrNoRows) {
		return HourInfo{}, nil, false, nil
	}
	if err != nil {
		return HourInfo{}, nil, false, fmt.Errorf("fwlogstore: read hour: %w", err)
	}
	info.Reasons = splitSet(reasons)
	info.CollectedAt = time.Unix(0, collected).UTC()
	info.ReducedAtIngest = reduced == 1
	var out []Aggregate
	if t == netdevcontract.FWLogTraffic {
		rows, err := loadTraffic(ctx, tx, deviceID, hour.Unix())
		if err != nil {
			return HourInfo{}, nil, false, err
		}
		for _, r := range rows {
			src, dst := c.displayAddr(r.src, due), c.displayAddr(r.dst, due)
			out = append(out, Aggregate{ID: r.id, Src: src.text, Dst: dst.text, SrcReduced: src.reduced, DstReduced: dst.reduced,
				Protocol: r.proto, DstPort: r.port, Action: r.action, Sessions: r.sessions, Bytes: r.bytes})
		}
	} else {
		rows, err := loadThreats(ctx, tx, deviceID, hour.Unix())
		if err != nil {
			return HourInfo{}, nil, false, err
		}
		for _, r := range rows {
			src, dst := c.displayAddr(r.src, due), c.displayAddr(r.dst, due)
			out = append(out, Aggregate{ID: r.id, Src: src.text, Dst: dst.text, SrcReduced: src.reduced, DstReduced: dst.reduced,
				ThreatID: r.threatID, Action: r.action, Sessions: r.sessions, Bytes: r.bytes})
		}
	}
	return info, out, true, nil
}

// evidenceIDBytes is the size of an evidence ID: 128 random bits.
const evidenceIDBytes = 16

// NewEvidence returns a new opaque evidence ID for one aggregate row (spec
// 03 v31-03-02): 128 bits from crypto/rand, nothing derived from the row.
// It fails if the row does not exist.
func (s *Store) NewEvidence(ctx context.Context, t netdevcontract.FWLogType, rowID int64) (string, error) {
	if t != netdevcontract.FWLogTraffic && t != netdevcontract.FWLogThreat {
		return "", fmt.Errorf("fwlogstore: unknown log type")
	}
	var b [evidenceIDBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("fwlogstore: evidence id: %w", err)
	}
	id := hex.EncodeToString(b[:])
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var one int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM `+tableFor(t)+` WHERE id = ?`, rowID).Scan(&one); err != nil {
			return fmt.Errorf("fwlogstore: evidence row: %w", err)
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO fwlog_evidence (evidence_id, log_type, row_id) VALUES (?, ?, ?)`, id, string(t), rowID)
		return err
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// ResolveEvidence returns the log type and row id an evidence ID points to;
// ok is false for an unknown (pruned) ID.
func (s *Store) ResolveEvidence(ctx context.Context, id string) (netdevcontract.FWLogType, int64, bool, error) {
	var t string
	var row int64
	err := s.db.QueryRowContext(ctx, `SELECT log_type, row_id FROM fwlog_evidence WHERE evidence_id = ?`, id).Scan(&t, &row)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, false, nil
	}
	if err != nil {
		return "", 0, false, fmt.Errorf("fwlogstore: resolve evidence: %w", err)
	}
	return netdevcontract.FWLogType(t), row, true, nil
}
