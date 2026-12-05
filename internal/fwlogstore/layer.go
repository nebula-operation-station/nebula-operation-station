// SPDX-License-Identifier: AGPL-3.0-or-later

package fwlogstore

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
)

// Limits of the traffic map layer read (ADR 0009 D1 "Firewall layer", ADR
// 0012 D5 "Amendment 2026-12-01", bounded like the map, ADR 0009 D7).
const (
	// MaxLayerEdges bounds the edges one TrafficLayer call returns; a
	// query may lower it, never raise it.
	MaxLayerEdges = 4000
	// MaxLayerKeys bounds the folded keys held while reading; keys beyond
	// it are counted in OmittedEdges.
	MaxLayerKeys = 50000
	// MaxLayerGroups bounds the grouped rows one call reads from the
	// database; at the cap the read stops and the layer is ScanCut.
	MaxLayerGroups = 500000
	// MaxLayerDevices bounds the device IDs listed per edge.
	MaxLayerDevices = 8
	// MaxLayerDuration is the wall-clock budget of one read. The grouping
	// runs inside SQLite before the first row arrives, so the budget is a
	// context deadline: when it passes, the read stops and the layer is
	// ScanCut with what was read so far (possibly nothing), never an
	// error and never a silent partial result.
	MaxLayerDuration = 5 * time.Second
)

// TrafficLayerQuery selects the traffic aggregates of a window.
type TrafficLayerQuery struct {
	// From and To bound the window; an hour counts when it overlaps
	// [From, To). To must be after From.
	From, To time.Time
	// MaxEdges lowers MaxLayerEdges; 0 means MaxLayerEdges.
	MaxEdges int
}

// LayerEdge is one folded traffic key of the layer: all aggregates of the
// window with the same internal ends, action and rule. An external end is
// the zero netip.Addr: external addresses never leave the store through
// this read, so they cannot become map nodes or be copied out.
type LayerEdge struct {
	// Src and Dst are internal addresses, or the zero Addr for "external".
	Src, Dst netip.Addr
	// Action is the PAN-OS action of the aggregate key (allow, deny, drop,
	// reset-…); denied and allowed keys are never merged.
	Action string
	// RuleUUID is the rule of the aggregate key; RuleNames are its logged
	// names (device text, validated at ingest) and RuleNamesOther counts
	// names that did not fit the bounded set.
	RuleUUID       string
	RuleNames      []string
	RuleNamesOther uint64
	// Devices are the firewalls that logged the key; MoreDevices is set
	// when more than MaxLayerDevices did.
	Devices     []string
	MoreDevices bool
	// Sessions and Bytes are summed over the window, saturating.
	Sessions, Bytes int64
	// Incomplete is set when any hour of the key is incomplete.
	Incomplete bool
}

// SrcExternal reports whether the source end is external.
func (e LayerEdge) SrcExternal() bool { return !e.Src.IsValid() }

// DstExternal reports whether the destination end is external.
func (e LayerEdge) DstExternal() bool { return !e.Dst.IsValid() }

// TrafficLayer is the result of one layer read.
type TrafficLayer struct {
	// Edges are ordered by sessions, then bytes, largest first.
	Edges []LayerEdge
	// OmittedEdges counts keys left out by MaxLayerKeys or the edge cap.
	OmittedEdges int
	// ScanCut is set when MaxLayerGroups or MaxLayerDuration stopped the
	// read.
	ScanCut bool
	// Hours counts the stored traffic hours (per device) of the window;
	// IncompleteHours those of them that are incomplete.
	Hours, IncompleteHours int
}

// Truncated reports whether a cap left anything out.
func (l TrafficLayer) Truncated() bool { return l.OmittedEdges > 0 || l.ScanCut }

// trafficLayerSQL groups the traffic rows of a window over all hours, so a
// key that repeats every hour is one row; it reads through the hour index
// and joins the hour record by its primary key.
const trafficLayerSQL = `SELECT t.device_id, t.src, t.src_reduced, t.dst, t.dst_reduced, t.action, t.rule_uuid, t.rule_names,
	TOTAL(t.sessions), TOTAL(t.bytes), MAX(h.state = 'incomplete')
	FROM fwlog_traffic_hourly t INDEXED BY fwlog_traffic_hour
	LEFT JOIN fwlog_hours h ON h.device_id = t.device_id AND h.log_type = 'traffic' AND h.hour = t.hour
	WHERE t.hour >= ? AND t.hour < ?
	GROUP BY t.device_id, t.src, t.src_reduced, t.dst, t.dst_reduced, t.action, t.rule_uuid, t.rule_names`

// layerKey identifies a folded edge.
type layerKey struct {
	src, dst         netip.Addr
	action, ruleUUID string
}

// TrafficLayer returns the traffic aggregates of a window folded for the
// traffic map's Firewall layer: internal ends as addresses, every external
// address (outside the IPAM networks and the special ranges, or stored
// reduced) as the one external end. Hours past Retention are never read,
// also before the pruning removed them. Admin-only data; there is no
// export path.
func (s *Store) TrafficLayer(ctx context.Context, q TrafficLayerQuery) (TrafficLayer, error) {
	if q.From.IsZero() || !q.To.After(q.From) {
		return TrafficLayer{}, errors.New("fwlogstore: layer window must end after it starts")
	}
	maxEdges := q.MaxEdges
	switch {
	case maxEdges < 0:
		return TrafficLayer{}, errors.New("fwlogstore: layer edge cap must not be negative")
	case maxEdges == 0 || maxEdges > MaxLayerEdges:
		maxEdges = MaxLayerEdges
	}
	now := s.now()
	lo := q.From.UTC().Truncate(time.Hour).Unix()
	// expired(hour, now) is now >= hour+Retention: keep hour > now-Retention.
	lo = max(lo, now.Add(-Retention).Unix()+1)
	hi := q.To.Unix()
	var out TrafficLayer
	if lo >= hi {
		return out, nil
	}
	ipam, err := s.internalPrefixes(ctx)
	if err != nil {
		return TrafficLayer{}, err
	}
	c := classifier{ipam: ipam}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return TrafficLayer{}, fmt.Errorf("fwlogstore: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var incomplete float64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), TOTAL(state = 'incomplete') FROM fwlog_hours
		WHERE log_type = 'traffic' AND hour >= ? AND hour < ?`, lo, hi).Scan(&out.Hours, &incomplete); err != nil {
		return TrafficLayer{}, fmt.Errorf("fwlogstore: count layer hours: %w", err)
	}
	out.IncompleteHours = int(incomplete)

	readCtx, cancel := context.WithTimeout(ctx, s.layerBudget)
	defer cancel()
	// budgetCut reports whether the read budget passed (and the caller
	// did not give up).
	budgetCut := func() bool {
		return ctx.Err() == nil && errors.Is(readCtx.Err(), context.DeadlineExceeded)
	}
	rows, err := tx.QueryContext(readCtx, trafficLayerSQL, lo, hi)
	if err != nil {
		if budgetCut() {
			out.ScanCut = true
			out.Edges = []LayerEdge{}
			return out, nil
		}
		return TrafficLayer{}, fmt.Errorf("fwlogstore: read layer: %w", err)
	}
	defer rows.Close()
	edges := make(map[layerKey]*LayerEdge)
	// Rule name sets repeat across keys; each stored text is decoded once.
	names := make(map[string]netdevcontract.FWLogAttrSet)
	groups := 0
	for rows.Next() {
		if groups >= MaxLayerGroups {
			out.ScanCut = true
			break
		}
		groups++
		var dev, src, dst, action, rule, ruleNames string
		var srcRed, dstRed int
		var sessions, bytes float64
		var inc sql.NullInt64
		if err := rows.Scan(&dev, &src, &srcRed, &dst, &dstRed, &action, &rule, &ruleNames, &sessions, &bytes, &inc); err != nil {
			return TrafficLayer{}, fmt.Errorf("fwlogstore: scan layer row: %w", err)
		}
		k := layerKey{src: c.layerEnd(src, srcRed == 1), dst: c.layerEnd(dst, dstRed == 1), action: action, ruleUUID: rule}
		e, ok := edges[k]
		if !ok {
			if len(edges) >= MaxLayerKeys {
				out.OmittedEdges++
				continue
			}
			e = &LayerEdge{Src: k.src, Dst: k.dst, Action: action, RuleUUID: rule, RuleNames: []string{}, Devices: []string{}}
			edges[k] = e
		}
		e.Sessions = satAdd(e.Sessions, floatCount(sessions))
		e.Bytes = satAdd(e.Bytes, floatCount(bytes))
		e.Incomplete = e.Incomplete || (inc.Valid && inc.Int64 == 1)
		switch {
		case slices.Contains(e.Devices, dev):
		case len(e.Devices) < MaxLayerDevices:
			e.Devices = append(e.Devices, dev)
		default:
			e.MoreDevices = true
		}
		set, ok := names[ruleNames]
		if !ok {
			if set, err = decodeAttr(ruleNames); err != nil {
				return TrafficLayer{}, err
			}
			names[ruleNames] = set
		}
		merged := mergeAttr(netdevcontract.FWLogAttrSet{Values: e.RuleNames, Other: e.RuleNamesOther}, set)
		e.RuleNames, e.RuleNamesOther = merged.Values, merged.Other
	}
	if err := rows.Err(); err != nil {
		if !budgetCut() {
			return TrafficLayer{}, fmt.Errorf("fwlogstore: read layer: %w", err)
		}
		out.ScanCut = true
	}

	out.Edges = make([]LayerEdge, 0, min(len(edges), maxEdges))
	all := make([]*LayerEdge, 0, len(edges))
	for _, e := range edges {
		all = append(all, e)
	}
	slices.SortFunc(all, compareLayerEdges)
	for i, e := range all {
		if i >= maxEdges {
			out.OmittedEdges += len(all) - maxEdges
			break
		}
		slices.Sort(e.Devices)
		out.Edges = append(out.Edges, *e)
	}
	return out, nil
}

// layerEnd returns the internal address of a stored column, or the zero
// Addr when it is external. A reduced column holds a prefix and is always
// external; a value that does not parse is never an internal end.
func (c classifier) layerEnd(text string, reduced bool) netip.Addr {
	if reduced {
		return netip.Addr{}
	}
	a, err := netip.ParseAddr(text)
	if err != nil || c.external(a) {
		return netip.Addr{}
	}
	return a.Unmap()
}

// floatCount converts a TOTAL() of non-negative counters, saturating.
func floatCount(f float64) int64 {
	switch {
	case f <= 0 || math.IsNaN(f):
		return 0
	case f >= math.MaxInt64:
		return math.MaxInt64
	}
	return int64(f)
}

// compareLayerEdges orders by sessions, then bytes (largest first), then
// by the key, so the order is total and the cap deterministic.
func compareLayerEdges(a, b *LayerEdge) int {
	return cmp.Or(
		cmp.Compare(b.Sessions, a.Sessions),
		cmp.Compare(b.Bytes, a.Bytes),
		a.Src.Compare(b.Src),
		a.Dst.Compare(b.Dst),
		cmp.Compare(a.Action, b.Action),
		cmp.Compare(a.RuleUUID, b.RuleUUID),
	)
}
