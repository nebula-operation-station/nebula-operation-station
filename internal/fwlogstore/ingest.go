// SPDX-License-Identifier: AGPL-3.0-or-later

package fwlogstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
)

// Outcome is what Ingest did with an hour.
type Outcome string

// Ingest outcomes.
const (
	// OutcomeStored: the hour was new and is stored.
	OutcomeStored Outcome = "stored"
	// OutcomeReplaced: a newer read of a stored hour replaced it.
	OutcomeReplaced Outcome = "replaced"
	// OutcomeDuplicate: the same read (same collection time) was stored
	// before; nothing changed. A spool record redelivered after a crash
	// between commit and confirm ends here.
	OutcomeDuplicate Outcome = "duplicate"
	// OutcomeSuperseded: a newer read of the hour is already stored; the
	// older one is dropped.
	OutcomeSuperseded Outcome = "superseded"
	// OutcomeKeptComplete: the stored hour is complete and the new read is
	// incomplete; the complete hour is kept.
	OutcomeKeptComplete Outcome = "kept_complete"
)

// ThreatAlert is one netsec.threat_critical episode that opened in an
// ingest. It carries the internal address only so the caller can look up a
// managed-host or IPAM label; the external address is never part of it.
// Internal is the zero Addr when both ends of the match are external.
type ThreatAlert struct {
	DeviceID     string
	Hour         time.Time
	ThreatID     uint64
	ThreatName   string
	Severity     string
	Action       string
	Direction    string
	Internal     netip.Addr
	InternalZone string
}

// IngestResult reports one Ingest.
type IngestResult struct {
	Outcome Outcome
	// Rows is the number of aggregate rows written.
	Rows int
	// ReducedAtIngest is set when the hour was older than FullAddressAge and
	// its external addresses were reduced before they were written.
	ReducedAtIngest bool
	// EvidenceRepointed and EvidenceDeleted count the evidence rows of a
	// replaced hour.
	EvidenceRepointed, EvidenceDeleted int
	// Alerts are the threat episodes that opened; the caller notifies them
	// after the commit.
	Alerts []ThreatAlert
	// EpisodesCapped counts critical threat matches that got no episode row
	// because MaxThreatEpisodes was reached: no per-episode message, counted
	// in the digest as "not deduplicated, cap reached".
	EpisodesCapped int
}

// Ingest stores one validated hour atomically: the aggregate rows and the
// fwlog_hours row are written in one transaction, and a re-read of a stored
// hour replaces it in that transaction, so an hour is never stored twice.
// observedAt is the collection time of the read (its version).
//
// An hour older than FullAddressAge at the start of the ingest is stored with
// its external addresses already reduced and opens no threat episode.
func (s *Store) Ingest(ctx context.Context, h netdevcontract.FWLogHour, observedAt time.Time) (IngestResult, error) {
	if err := netdevcontract.ValidateFWLogHour(h); err != nil {
		return IngestResult{}, fmt.Errorf("%w: %w", ErrInvalidHour, err)
	}
	for _, a := range h.Threats {
		if a.ThreatID > math.MaxInt64 {
			return IngestResult{}, fmt.Errorf("%w: threat id out of range", ErrInvalidHour)
		}
	}
	if observedAt.IsZero() || observedAt.UnixNano() <= 0 {
		return IngestResult{}, fmt.Errorf("%w: collection time missing", ErrInvalidHour)
	}
	now := s.now()
	switch {
	case h.Hour.Add(time.Hour).After(now):
		return IngestResult{}, ErrHourInFuture
	case expired(h.Hour, now):
		return IngestResult{}, ErrHourTooOld
	}
	ipam, err := s.internalPrefixes(ctx)
	if err != nil {
		return IngestResult{}, err
	}
	c := classifier{ipam: ipam}
	reduce := reduceDue(h.Hour, now)
	hour := h.Hour.Unix()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return IngestResult{}, fmt.Errorf("fwlogstore: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res := IngestResult{ReducedAtIngest: reduce}
	var storedAt int64
	var storedState string
	err = tx.QueryRowContext(ctx, `SELECT observed_at, state FROM fwlog_hours WHERE device_id = ? AND log_type = ? AND hour = ?`,
		h.DeviceID, string(h.Type), hour).Scan(&storedAt, &storedState)
	exists := err == nil
	switch {
	case errors.Is(err, sql.ErrNoRows):
		res.Outcome = OutcomeStored
	case err != nil:
		return IngestResult{}, fmt.Errorf("fwlogstore: read hour: %w", err)
	case storedAt == observedAt.UnixNano():
		return IngestResult{Outcome: OutcomeDuplicate}, nil
	case storedAt > observedAt.UnixNano():
		return IngestResult{Outcome: OutcomeSuperseded}, nil
	case storedState == "complete" && h.Incomplete():
		return IngestResult{Outcome: OutcomeKeptComplete}, nil
	default:
		res.Outcome = OutcomeReplaced
	}

	switch h.Type {
	case netdevcontract.FWLogTraffic:
		fresh := trafficRows(c, reduce, h.Traffic)
		old, err := loadTraffic(ctx, tx, h.DeviceID, hour)
		if err != nil {
			return IngestResult{}, err
		}
		for _, r := range old {
			if reduce {
				r.src, r.dst = c.reduceStored(r.src), c.reduceStored(r.dst)
			}
		}
		if res.EvidenceRepointed, res.EvidenceDeleted, err = rewriteTraffic(ctx, tx, h.DeviceID, hour, old, fresh); err != nil {
			return IngestResult{}, err
		}
		res.Rows = len(fresh)
	case netdevcontract.FWLogThreat:
		fresh, err := threatRows(c, reduce, h.Threats)
		if err != nil {
			return IngestResult{}, err
		}
		old, err := loadThreats(ctx, tx, h.DeviceID, hour)
		if err != nil {
			return IngestResult{}, err
		}
		for _, r := range old {
			if reduce {
				r.src, r.dst = c.reduceStored(r.src), c.reduceStored(r.dst)
			}
		}
		if res.EvidenceRepointed, res.EvidenceDeleted, err = rewriteThreats(ctx, tx, h.DeviceID, hour, old, fresh); err != nil {
			return IngestResult{}, err
		}
		res.Rows = len(fresh)
		if !reduce {
			if err := s.threatEpisodes(ctx, tx, c, h, now, &res); err != nil {
				return IngestResult{}, err
			}
		}
	}

	state := "complete"
	if h.Incomplete() {
		state = "incomplete"
	}
	reasons := make([]string, len(h.Reasons))
	for i, r := range h.Reasons {
		reasons[i] = string(r)
	}
	args := []any{state, strings.Join(reasons, ","), satInt(h.DroppedKeys), satInt(h.InvalidRecords), h.PagesRead,
		satInt(h.RecordsRead), res.Rows, observedAt.UnixNano(), now.UnixNano(), boolInt(reduce)}
	if exists {
		_, err = tx.ExecContext(ctx, `UPDATE fwlog_hours SET state = ?, reasons = ?, dropped_keys = ?, invalid_records = ?,
			pages_read = ?, records_read = ?, row_count = ?, observed_at = ?, ingested_at = ?, reduced = ?
			WHERE device_id = ? AND log_type = ? AND hour = ?`, append(args, h.DeviceID, string(h.Type), hour)...)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO fwlog_hours (state, reasons, dropped_keys, invalid_records, pages_read,
			records_read, row_count, observed_at, ingested_at, reduced, device_id, log_type, hour)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, append(args, h.DeviceID, string(h.Type), hour)...)
	}
	if err != nil {
		return IngestResult{}, fmt.Errorf("fwlogstore: write hour: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO fwlog_sources (device_id, log_type, first_hour, last_hour) VALUES (?, ?, ?, ?)
		ON CONFLICT (device_id, log_type) DO UPDATE SET first_hour = MIN(first_hour, excluded.first_hour),
		last_hour = MAX(last_hour, excluded.last_hour)`, h.DeviceID, string(h.Type), hour, hour); err != nil {
		return IngestResult{}, fmt.Errorf("fwlogstore: write source: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return IngestResult{}, fmt.Errorf("fwlogstore: commit hour: %w", err)
	}
	return res, nil
}

// trafficRows converts the aggregates of one hour to rows as they are
// stored: external addresses reduced if reduce is set, and rows whose keys
// became equal merged, in first-seen order.
func trafficRows(c classifier, reduce bool, aggs []netdevcontract.FWTrafficAggregate) []*trafficRow {
	out := make([]*trafficRow, 0, len(aggs))
	byKey := make(map[string]*trafficRow, len(aggs))
	for _, a := range aggs {
		r := &trafficRow{
			src: c.storeAddr(a.Src, reduce), dst: c.storeAddr(a.Dst, reduce),
			proto: a.Protocol, port: a.DstPort, action: a.Action, ruleUUID: a.RuleUUID,
			sessions: satInt(a.Sessions), bytes: satInt(a.Bytes), first: a.FirstSeen.Unix(), last: a.LastSeen.Unix(),
			ruleNames: mergeAttr(netdevcontract.FWLogAttrSet{}, a.RuleNames), apps: mergeAttr(netdevcontract.FWLogAttrSet{}, a.Applications),
			srcZones: mergeAttr(netdevcontract.FWLogAttrSet{}, a.SrcZones), dstZones: mergeAttr(netdevcontract.FWLogAttrSet{}, a.DstZones),
		}
		if prev, ok := byKey[r.key()]; ok {
			prev.merge(r)
			continue
		}
		byKey[r.key()] = r
		out = append(out, r)
	}
	return out
}

// threatRows is trafficRows for threat aggregates.
func threatRows(c classifier, reduce bool, aggs []netdevcontract.FWThreatAggregate) ([]*threatRow, error) {
	out := make([]*threatRow, 0, len(aggs))
	byKey := make(map[string]*threatRow, len(aggs))
	for _, a := range aggs {
		if a.ThreatID > math.MaxInt64 {
			return nil, fmt.Errorf("%w: threat id out of range", ErrInvalidHour)
		}
		r := &threatRow{
			src: c.storeAddr(a.Src, reduce), dst: c.storeAddr(a.Dst, reduce),
			threatID: int64(a.ThreatID), action: a.Action,
			sessions: satInt(a.Sessions), bytes: satInt(a.Bytes), first: a.FirstSeen.Unix(), last: a.LastSeen.Unix(),
			ruleNames: mergeAttr(netdevcontract.FWLogAttrSet{}, a.RuleNames), apps: mergeAttr(netdevcontract.FWLogAttrSet{}, a.Applications),
			srcZones: mergeAttr(netdevcontract.FWLogAttrSet{}, a.SrcZones), dstZones: mergeAttr(netdevcontract.FWLogAttrSet{}, a.DstZones),
			threatNames: mergeAttr(netdevcontract.FWLogAttrSet{}, a.ThreatNames),
			severities:  unionSorted(a.Severities, nil, netdevcontract.FWLogSeverities()),
			directions:  unionSorted(a.Directions, nil, netdevcontract.FWLogDirections()),
		}
		if prev, ok := byKey[r.key()]; ok {
			prev.merge(r)
			continue
		}
		byKey[r.key()] = r
		out = append(out, r)
	}
	return out, nil
}

// rewriteTraffic replaces the stored traffic rows of one device hour (old,
// with their keys as stored now) by fresh and re-points their evidence.
func rewriteTraffic(ctx context.Context, tx *sql.Tx, device string, hour int64, old, fresh []*trafficRow) (int, int, error) {
	ev, err := hourEvidence(ctx, tx, netdevcontract.FWLogTraffic, device, hour)
	if err != nil {
		return 0, 0, err
	}
	oldKeys := make(map[int64]string, len(old))
	for _, r := range old {
		oldKeys[r.id] = r.key()
	}
	if err := deleteHourRows(ctx, tx, netdevcontract.FWLogTraffic, device, hour); err != nil {
		return 0, 0, err
	}
	if err := insertTraffic(ctx, tx, device, hour, fresh); err != nil {
		return 0, 0, err
	}
	newIDs := make(map[string]int64, len(fresh))
	for _, r := range fresh {
		newIDs[r.key()] = r.id
	}
	return repointEvidence(ctx, tx, ev, oldKeys, newIDs)
}

// rewriteThreats is rewriteTraffic for threat rows.
func rewriteThreats(ctx context.Context, tx *sql.Tx, device string, hour int64, old, fresh []*threatRow) (int, int, error) {
	ev, err := hourEvidence(ctx, tx, netdevcontract.FWLogThreat, device, hour)
	if err != nil {
		return 0, 0, err
	}
	oldKeys := make(map[int64]string, len(old))
	for _, r := range old {
		oldKeys[r.id] = r.key()
	}
	if err := deleteHourRows(ctx, tx, netdevcontract.FWLogThreat, device, hour); err != nil {
		return 0, 0, err
	}
	if err := insertThreats(ctx, tx, device, hour, fresh); err != nil {
		return 0, 0, err
	}
	newIDs := make(map[string]int64, len(fresh))
	for _, r := range fresh {
		newIDs[r.key()] = r.id
	}
	return repointEvidence(ctx, tx, ev, oldKeys, newIDs)
}

// notifiesCritical reports whether a threat aggregate is a
// netsec.threat_critical match (spec 13 v31-13-02): action allow or alert
// and severity critical. Lower severity or a blocking action never notifies.
func notifiesCritical(a netdevcontract.FWThreatAggregate) bool {
	return (a.Action == "allow" || a.Action == "alert") && slices.Contains(a.Severities, "critical")
}

// threatEpisodes opens or extends the dedupe episodes of the critical
// matches of an unreduced threat hour, inside the ingest transaction. An
// episode is keyed (threat ID, internal address, external address); when
// both ends are external (or both internal) the source is in the
// internal_addr column, and reduceEpisodes classifies both columns. It is
// extended by a match within EpisodeGap of its range and a match after it
// ended opens a new episode, which notifies. At MaxThreatEpisodes no row is
// created and the match is counted in res.EpisodesCapped.
func (s *Store) threatEpisodes(ctx context.Context, tx *sql.Tx, c classifier, h netdevcontract.FWLogHour, now time.Time,
	res *IngestResult) error {
	hour := h.Hour.Unix()
	gap := int64(EpisodeGap / time.Second)
	for _, a := range h.Threats {
		if !notifiesCritical(a) {
			continue
		}
		internal, external, zone := a.Src, a.Dst, a.SrcZones
		if c.external(a.Src) && !c.external(a.Dst) {
			internal, external, zone = a.Dst, a.Src, a.DstZones
		}
		var first, last int64
		err := tx.QueryRowContext(ctx, `SELECT first_hour, last_hour FROM fwlog_threat_episodes
			WHERE threat_id = ? AND internal_addr = ? AND external_addr = ? AND reduced = 0`,
			int64(a.ThreatID), internal.String(), external.String()).Scan(&first, &last)
		open := false
		switch {
		case errors.Is(err, sql.ErrNoRows):
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM fwlog_threat_episodes`).Scan(&n); err != nil {
				return fmt.Errorf("fwlogstore: count episodes: %w", err)
			}
			if n >= MaxThreatEpisodes {
				res.EpisodesCapped++
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO fwlog_threat_episodes (threat_id, internal_addr, external_addr,
				reduced, first_hour, last_hour, last_notified) VALUES (?, ?, ?, 0, ?, ?, ?)`,
				int64(a.ThreatID), internal.String(), external.String(), hour, hour, now.Unix()); err != nil {
				return fmt.Errorf("fwlogstore: open episode: %w", err)
			}
			open = true
		case err != nil:
			return fmt.Errorf("fwlogstore: read episode: %w", err)
		case hour > last+gap:
			// The episode ended 24 h after its last hour: this match opens a
			// new episode in the same row.
			if _, err := tx.ExecContext(ctx, `UPDATE fwlog_threat_episodes SET first_hour = ?, last_hour = ?, last_notified = ?
				WHERE threat_id = ? AND internal_addr = ? AND external_addr = ? AND reduced = 0`,
				hour, hour, now.Unix(), int64(a.ThreatID), internal.String(), external.String()); err != nil {
				return fmt.Errorf("fwlogstore: reopen episode: %w", err)
			}
			open = true
		case hour >= first-gap:
			// Within the episode or 24 h before it (a catch-up hour): extend.
			if _, err := tx.ExecContext(ctx, `UPDATE fwlog_threat_episodes SET first_hour = MIN(first_hour, ?), last_hour = MAX(last_hour, ?)
				WHERE threat_id = ? AND internal_addr = ? AND external_addr = ? AND reduced = 0`,
				hour, hour, int64(a.ThreatID), internal.String(), external.String()); err != nil {
				return fmt.Errorf("fwlogstore: extend episode: %w", err)
			}
		default:
			// A catch-up hour more than 24 h before an episode of the same
			// key that was already notified: no new message, no change.
		}
		if open {
			// Both ends external: the internal_addr column holds an external
			// address (reduced by the job like any other), and the alert
			// gets no internal address at all.
			alertAddr := internal
			if c.external(internal) {
				alertAddr = netip.Addr{}
			}
			res.Alerts = append(res.Alerts, ThreatAlert{
				DeviceID: h.DeviceID, Hour: h.Hour, ThreatID: a.ThreatID, ThreatName: firstValue(a.ThreatNames),
				Severity: "critical", Action: a.Action, Direction: firstOf(a.Directions),
				Internal: alertAddr, InternalZone: firstValue(zone),
			})
		}
	}
	return nil
}

func firstValue(s netdevcontract.FWLogAttrSet) string { return firstOf(s.Values) }

func firstOf(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}
