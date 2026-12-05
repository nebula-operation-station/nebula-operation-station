// SPDX-License-Identifier: AGPL-3.0-or-later

package fwlogstore

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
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
	// MaxLayerKeys bounds the folded keys held while reading. When a new
	// key would pass it, the held keys are compacted: the largest half by
	// sessions and bytes so far stays, the rest is left out and counted
	// once in OmittedEdges, and later rows of a left-out key are skipped.
	MaxLayerKeys = 50000
	// layerOmittedFactor bounds the left-out keys remembered so that each
	// is counted once, as a multiple of MaxLayerKeys (200,000); when the
	// bound is reached the read stops and the layer is ScanCut.
	layerOmittedFactor = 4
	// MaxLayerRows bounds the stored rows one call reads, newest hour
	// first; at the cap the read stops and the layer is ScanCut. It is
	// the stored volume of 21 days at the per-hour key cap of one device
	// (21 × 24 × MaxFWLogKeysPerHour = 10,080,000), so in practice
	// MaxLayerDuration stops a read first.
	MaxLayerRows = 21 * 24 * netdevcontract.MaxFWLogKeysPerHour
	// MaxLayerDevices bounds the device IDs listed per edge.
	MaxLayerDevices = 8
	// MaxLayerDuration is the wall-clock budget of one read, a context
	// deadline. Rows stream from the covering index fwlog_traffic_layer
	// newest hour first, so when it passes, the read stops and the layer
	// is ScanCut with the newest hours read so far, never an error and
	// never a silent partial result.
	MaxLayerDuration = 5 * time.Second
	// maxLayerCache bounds each lookup cache of one read (address
	// classification, rule name sets, interned texts); past it a value is
	// computed again for every row instead of being remembered.
	maxLayerCache = 1 << 16
	// maxLayerSeenNameSets bounds the rule name sets an edge remembers as
	// merged; past it a set seen again is merged again (its names are
	// already in, only RuleNamesOther may grow).
	maxLayerSeenNameSets = 8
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
	// OmittedEdges counts the folded keys left out by MaxLayerKeys or the
	// edge cap, each once.
	OmittedEdges int
	// ScanCut is set when MaxLayerRows, the bound on left-out keys or
	// MaxLayerDuration stopped the read; the edges then cover the newest
	// hours read.
	ScanCut bool
	// Hours counts the stored traffic hours (per device) of the window;
	// IncompleteHours those of them that are incomplete.
	Hours, IncompleteHours int
}

// Truncated reports whether a cap left anything out.
func (l TrafficLayer) Truncated() bool { return l.OmittedEdges > 0 || l.ScanCut }

// trafficLayerSQL reads the traffic rows of a window, newest hour first.
// Every column it names is in the index fwlog_traffic_layer (migration
// 0003), which starts with hour: SQLite answers it with a range scan of
// that index alone, with no row lookup and no sort, and the rows stream
// from the first one. Grouping in SQL would group raw external addresses
// (nearly one group per row) in a temporary B-tree that is built before
// the first row arrives; the fold to the one external end happens in Go
// while the rows stream instead (TestTrafficLayerReadsTwentyOneDays).
const trafficLayerSQL = `SELECT device_id, hour, src_reduced, src, dst_reduced, dst, action, rule_uuid, rule_names, sessions, bytes
	FROM fwlog_traffic_hourly
	WHERE hour >= ? AND hour < ?
	ORDER BY hour DESC`

// layerKey identifies a folded edge.
type layerKey struct {
	src, dst         netip.Addr
	action, ruleUUID string
}

// deviceHour identifies a stored hour of one device.
type deviceHour struct {
	device string
	hour   int64
}

// layerEdgeState is a held edge with the rule name sets merged into it.
type layerEdgeState struct {
	LayerEdge
	seenNames []int
}

// layerRead is the state of one TrafficLayer read. Its caches are bounded
// by maxLayerCache; the held keys by maxKeys and the left-out keys by
// layerOmittedFactor × maxKeys.
type layerRead struct {
	c          classifier
	maxKeys    int
	incomplete map[deviceHour]bool
	ends       map[string]netip.Addr
	texts      map[string]string
	nameIDs    map[string]int
	nameSets   []netdevcontract.FWLogAttrSet
	edges      map[layerKey]*layerEdgeState
	omitted    map[layerKey]struct{}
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
	out := TrafficLayer{Edges: []LayerEdge{}}
	if lo >= hi {
		return out, nil
	}
	ipam, err := s.internalPrefixes(ctx)
	if err != nil {
		return TrafficLayer{}, err
	}
	r := &layerRead{
		c: classifier{ipam: ipam}, maxKeys: s.layerKeys,
		incomplete: make(map[deviceHour]bool), ends: make(map[string]netip.Addr), texts: make(map[string]string),
		nameIDs: make(map[string]int), edges: make(map[layerKey]*layerEdgeState), omitted: make(map[layerKey]struct{}),
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return TrafficLayer{}, fmt.Errorf("fwlogstore: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := r.readHours(ctx, tx, lo, hi, &out); err != nil {
		return TrafficLayer{}, err
	}

	readCtx, cancel := context.WithTimeout(ctx, s.layerBudget)
	defer cancel()
	// budgetCut reports whether the read budget passed (and the caller
	// did not give up).
	budgetCut := func() bool {
		return ctx.Err() == nil && errors.Is(readCtx.Err(), context.DeadlineExceeded)
	}
	cut, err := r.readRows(readCtx, tx, lo, hi)
	switch {
	case err != nil && budgetCut():
		out.ScanCut = true
	case err != nil:
		return TrafficLayer{}, err
	case cut:
		out.ScanCut = true
	}

	all := make([]*layerEdgeState, 0, len(r.edges))
	for _, e := range r.edges {
		all = append(all, e)
	}
	slices.SortFunc(all, compareLayerStates)
	out.OmittedEdges = len(r.omitted)
	if len(all) > maxEdges {
		out.OmittedEdges += len(all) - maxEdges
		all = all[:maxEdges]
	}
	out.Edges = make([]LayerEdge, 0, len(all))
	for _, e := range all {
		slices.Sort(e.Devices)
		out.Edges = append(out.Edges, e.LayerEdge)
	}
	return out, nil
}

// readHours counts the stored traffic hours of the window and remembers
// the incomplete ones.
func (r *layerRead) readHours(ctx context.Context, tx *sql.Tx, lo, hi int64, out *TrafficLayer) error {
	rows, err := tx.QueryContext(ctx, `SELECT device_id, hour, state = 'incomplete' FROM fwlog_hours
		WHERE log_type = 'traffic' AND hour >= ? AND hour < ?`, lo, hi)
	if err != nil {
		return fmt.Errorf("fwlogstore: read layer hours: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var dh deviceHour
		var inc bool
		if err := rows.Scan(&dh.device, &dh.hour, &inc); err != nil {
			return fmt.Errorf("fwlogstore: scan layer hour: %w", err)
		}
		out.Hours++
		if inc {
			out.IncompleteHours++
			r.incomplete[dh] = true
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("fwlogstore: read layer hours: %w", err)
	}
	return nil
}

// readRows streams the rows of the window into the held edges. It reports
// cut when a cap stopped it; an error is returned wrapped, also when the
// context ended it.
func (r *layerRead) readRows(ctx context.Context, tx *sql.Tx, lo, hi int64) (cut bool, err error) {
	rows, err := tx.QueryContext(ctx, trafficLayerSQL, lo, hi)
	if err != nil {
		return false, fmt.Errorf("fwlogstore: read layer: %w", err)
	}
	defer rows.Close()
	var dev, src, dst, action, rule, ruleNames sql.RawBytes
	var hour, srcRed, dstRed, sessions, bytes int64
	n := 0
	for rows.Next() {
		if n >= MaxLayerRows {
			return true, nil
		}
		n++
		if err := rows.Scan(&dev, &hour, &srcRed, &src, &dstRed, &dst, &action, &rule, &ruleNames, &sessions, &bytes); err != nil {
			return false, fmt.Errorf("fwlogstore: scan layer row: %w", err)
		}
		k := layerKey{src: r.end(src, srcRed == 1), dst: r.end(dst, dstRed == 1), action: r.text(action), ruleUUID: r.text(rule)}
		if _, gone := r.omitted[k]; gone {
			continue
		}
		e, ok := r.edges[k]
		if !ok {
			if len(r.edges) >= r.maxKeys {
				r.compact()
				if len(r.omitted) >= layerOmittedFactor*r.maxKeys {
					return true, nil
				}
			}
			e = &layerEdgeState{LayerEdge: LayerEdge{Src: k.src, Dst: k.dst, Action: k.action, RuleUUID: k.ruleUUID,
				RuleNames: []string{}, Devices: []string{}}}
			r.edges[k] = e
		}
		device := r.text(dev)
		e.Sessions = satAdd(e.Sessions, max(sessions, 0))
		e.Bytes = satAdd(e.Bytes, max(bytes, 0))
		e.Incomplete = e.Incomplete || r.incomplete[deviceHour{device: device, hour: hour}]
		switch {
		case slices.Contains(e.Devices, device):
		case len(e.Devices) < MaxLayerDevices:
			e.Devices = append(e.Devices, device)
		default:
			e.MoreDevices = true
		}
		if err := r.mergeNames(e, ruleNames); err != nil {
			return false, err
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("fwlogstore: read layer: %w", err)
	}
	return false, nil
}

// compact keeps the largest half of the held edges (by sessions and bytes
// so far) and moves the others to the left-out keys.
func (r *layerRead) compact() {
	all := make([]*layerEdgeState, 0, len(r.edges))
	for _, e := range r.edges {
		all = append(all, e)
	}
	slices.SortFunc(all, compareLayerStates)
	for _, e := range all[max(r.maxKeys/2, 1):] {
		k := layerKey{src: e.Src, dst: e.Dst, action: e.Action, ruleUUID: e.RuleUUID}
		delete(r.edges, k)
		r.omitted[k] = struct{}{}
	}
}

// end returns the layer end of a stored address column, cached by text.
func (r *layerRead) end(text sql.RawBytes, reduced bool) netip.Addr {
	if reduced {
		return netip.Addr{}
	}
	if a, ok := r.ends[string(text)]; ok {
		return a
	}
	a := r.c.layerEnd(string(text), false)
	if len(r.ends) < maxLayerCache {
		r.ends[string(text)] = a
	}
	return a
}

// text returns the stored text as a string, interned while the cache has
// room.
func (r *layerRead) text(b sql.RawBytes) string {
	if s, ok := r.texts[string(b)]; ok {
		return s
	}
	s := string(b)
	if len(r.texts) < maxLayerCache {
		r.texts[s] = s
	}
	return s
}

// mergeNames merges a stored rule name set into an edge once; each stored
// text is decoded once while the cache has room.
func (r *layerRead) mergeNames(e *layerEdgeState, raw sql.RawBytes) error {
	id, ok := r.nameIDs[string(raw)]
	var set netdevcontract.FWLogAttrSet
	switch {
	case ok:
		if slices.Contains(e.seenNames, id) {
			return nil
		}
		set = r.nameSets[id]
	default:
		var err error
		if set, err = decodeAttr(string(raw)); err != nil {
			return err
		}
		id = -1
		if len(r.nameSets) < maxLayerCache {
			id = len(r.nameSets)
			r.nameSets = append(r.nameSets, set)
			r.nameIDs[string(raw)] = id
		}
	}
	if id >= 0 && len(e.seenNames) < maxLayerSeenNameSets {
		e.seenNames = append(e.seenNames, id)
	}
	merged := mergeAttr(netdevcontract.FWLogAttrSet{Values: e.RuleNames, Other: e.RuleNamesOther}, set)
	e.RuleNames, e.RuleNamesOther = merged.Values, merged.Other
	return nil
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

// compareLayerStates orders held edges like compareLayerEdges.
func compareLayerStates(a, b *layerEdgeState) int {
	return compareLayerEdges(&a.LayerEdge, &b.LayerEdge)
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
