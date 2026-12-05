// SPDX-License-Identifier: AGPL-3.0-or-later

package fwlogstore

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
)

// Row storage of one device hour, shared by Ingest (replace) and Prune
// (reduction). Every function runs inside the caller's transaction.

// loadTraffic reads the traffic rows of one device hour.
func loadTraffic(ctx context.Context, tx *sql.Tx, device string, hour int64) ([]*trafficRow, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, src, dst, proto, dst_port, action, rule_uuid, src_reduced, dst_reduced,
		sessions, bytes, first_seen, last_seen, rule_names, applications, src_zones, dst_zones
		FROM fwlog_traffic_hourly WHERE device_id = ? AND hour = ? ORDER BY id`, device, hour)
	if err != nil {
		return nil, fmt.Errorf("fwlogstore: load traffic rows: %w", err)
	}
	defer rows.Close()
	var out []*trafficRow
	for rows.Next() {
		r := &trafficRow{}
		var port int
		var sr, dr int
		var rn, ap, sz, dz string
		if err := rows.Scan(&r.id, &r.src.text, &r.dst.text, &r.proto, &port, &r.action, &r.ruleUUID, &sr, &dr,
			&r.sessions, &r.bytes, &r.first, &r.last, &rn, &ap, &sz, &dz); err != nil {
			return nil, fmt.Errorf("fwlogstore: scan traffic row: %w", err)
		}
		r.port = uint16(port)
		r.src.reduced, r.dst.reduced = sr == 1, dr == 1
		for _, p := range []struct {
			dst *netdevcontract.FWLogAttrSet
			s   string
		}{{&r.ruleNames, rn}, {&r.apps, ap}, {&r.srcZones, sz}, {&r.dstZones, dz}} {
			if *p.dst, err = decodeAttr(p.s); err != nil {
				return nil, err
			}
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("fwlogstore: load traffic rows: %w", err)
	}
	return out, nil
}

// loadThreats reads the threat rows of one device hour.
func loadThreats(ctx context.Context, tx *sql.Tx, device string, hour int64) ([]*threatRow, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, src, dst, threat_id, action, src_reduced, dst_reduced,
		sessions, bytes, first_seen, last_seen, rule_names, applications, src_zones, dst_zones, threat_names,
		severities, directions
		FROM fwlog_threat_hourly WHERE device_id = ? AND hour = ? ORDER BY id`, device, hour)
	if err != nil {
		return nil, fmt.Errorf("fwlogstore: load threat rows: %w", err)
	}
	defer rows.Close()
	var out []*threatRow
	for rows.Next() {
		r := &threatRow{}
		var sr, dr int
		var rn, ap, sz, dz, tn, sev, dir string
		if err := rows.Scan(&r.id, &r.src.text, &r.dst.text, &r.threatID, &r.action, &sr, &dr,
			&r.sessions, &r.bytes, &r.first, &r.last, &rn, &ap, &sz, &dz, &tn, &sev, &dir); err != nil {
			return nil, fmt.Errorf("fwlogstore: scan threat row: %w", err)
		}
		r.src.reduced, r.dst.reduced = sr == 1, dr == 1
		for _, p := range []struct {
			dst *netdevcontract.FWLogAttrSet
			s   string
		}{{&r.ruleNames, rn}, {&r.apps, ap}, {&r.srcZones, sz}, {&r.dstZones, dz}, {&r.threatNames, tn}} {
			if *p.dst, err = decodeAttr(p.s); err != nil {
				return nil, err
			}
		}
		r.severities, r.directions = splitSet(sev), splitSet(dir)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("fwlogstore: load threat rows: %w", err)
	}
	return out, nil
}

// insertTraffic writes rows of one device hour and sets their ids.
func insertTraffic(ctx context.Context, tx *sql.Tx, device string, hour int64, rows []*trafficRow) error {
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO fwlog_traffic_hourly (device_id, hour, src, dst, proto, dst_port,
		action, rule_uuid, src_reduced, dst_reduced, sessions, bytes, first_seen, last_seen, rule_names, applications,
		src_zones, dst_zones) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("fwlogstore: prepare traffic insert: %w", err)
	}
	defer stmt.Close()
	for _, r := range rows {
		sets := make([]any, 0, 4)
		for _, s := range []netdevcontract.FWLogAttrSet{r.ruleNames, r.apps, r.srcZones, r.dstZones} {
			enc, err := encodeAttr(s)
			if err != nil {
				return err
			}
			sets = append(sets, enc)
		}
		res, err := stmt.ExecContext(ctx, append([]any{device, hour, r.src.text, r.dst.text, r.proto, int(r.port),
			r.action, r.ruleUUID, boolInt(r.src.reduced), boolInt(r.dst.reduced), r.sessions, r.bytes, r.first, r.last},
			sets...)...)
		if err != nil {
			return fmt.Errorf("fwlogstore: insert traffic row: %w", err)
		}
		if r.id, err = res.LastInsertId(); err != nil {
			return fmt.Errorf("fwlogstore: traffic row id: %w", err)
		}
	}
	return nil
}

// insertThreats writes rows of one device hour and sets their ids.
func insertThreats(ctx context.Context, tx *sql.Tx, device string, hour int64, rows []*threatRow) error {
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO fwlog_threat_hourly (device_id, hour, src, dst, threat_id, action,
		src_reduced, dst_reduced, sessions, bytes, first_seen, last_seen, rule_names, applications, src_zones, dst_zones,
		threat_names, severities, directions) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("fwlogstore: prepare threat insert: %w", err)
	}
	defer stmt.Close()
	for _, r := range rows {
		sets := make([]any, 0, 5)
		for _, s := range []netdevcontract.FWLogAttrSet{r.ruleNames, r.apps, r.srcZones, r.dstZones, r.threatNames} {
			enc, err := encodeAttr(s)
			if err != nil {
				return err
			}
			sets = append(sets, enc)
		}
		args := append([]any{device, hour, r.src.text, r.dst.text, r.threatID, r.action, boolInt(r.src.reduced),
			boolInt(r.dst.reduced), r.sessions, r.bytes, r.first, r.last}, sets...)
		args = append(args, joinSet(r.severities), joinSet(r.directions))
		res, err := stmt.ExecContext(ctx, args...)
		if err != nil {
			return fmt.Errorf("fwlogstore: insert threat row: %w", err)
		}
		if r.id, err = res.LastInsertId(); err != nil {
			return fmt.Errorf("fwlogstore: threat row id: %w", err)
		}
	}
	return nil
}

// tableFor returns the aggregate table of a log type.
func tableFor(t netdevcontract.FWLogType) string {
	if t == netdevcontract.FWLogThreat {
		return "fwlog_threat_hourly"
	}
	return "fwlog_traffic_hourly"
}

// hourEvidence returns the evidence rows pointing at the stored rows of one
// device hour: evidence ID to row id. Call it before the rows are deleted.
func hourEvidence(ctx context.Context, tx *sql.Tx, t netdevcontract.FWLogType, device string, hour int64) (map[string]int64, error) {
	rows, err := tx.QueryContext(ctx, `SELECT e.evidence_id, e.row_id FROM fwlog_evidence e
		JOIN `+tableFor(t)+` r ON r.id = e.row_id
		WHERE e.log_type = ? AND r.device_id = ? AND r.hour = ?`, string(t), device, hour)
	if err != nil {
		return nil, fmt.Errorf("fwlogstore: load evidence: %w", err)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var id string
		var row int64
		if err := rows.Scan(&id, &row); err != nil {
			return nil, fmt.Errorf("fwlogstore: scan evidence: %w", err)
		}
		out[id] = row
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("fwlogstore: load evidence: %w", err)
	}
	return out, nil
}

// repointEvidence moves every evidence row of a replaced row to the new row
// with the same key, or deletes it if that key is gone (spec 03 v31-03-02).
// evidence maps evidence ID to old row id, oldKeys old row id to the key the
// old row has as stored now (after any reduction), newIDs key to new row id.
func repointEvidence(ctx context.Context, tx *sql.Tx, evidence map[string]int64, oldKeys map[int64]string,
	newIDs map[string]int64) (repointed, deleted int, err error) {
	for id, old := range evidence {
		key, known := oldKeys[old]
		if nid, ok := newIDs[key]; known && ok {
			if _, err := tx.ExecContext(ctx, `UPDATE fwlog_evidence SET row_id = ? WHERE evidence_id = ?`, nid, id); err != nil {
				return 0, 0, fmt.Errorf("fwlogstore: re-point evidence: %w", err)
			}
			repointed++
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM fwlog_evidence WHERE evidence_id = ?`, id); err != nil {
			return 0, 0, fmt.Errorf("fwlogstore: delete evidence: %w", err)
		}
		deleted++
	}
	return repointed, deleted, nil
}

// deleteHourRows removes the aggregate rows of one device hour of a type.
func deleteHourRows(ctx context.Context, tx *sql.Tx, t netdevcontract.FWLogType, device string, hour int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM `+tableFor(t)+` WHERE device_id = ? AND hour = ?`, device, hour); err != nil {
		return fmt.Errorf("fwlogstore: delete hour rows: %w", err)
	}
	return nil
}
