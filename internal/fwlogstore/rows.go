// SPDX-License-Identifier: AGPL-3.0-or-later

package fwlogstore

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
)

// trafficRow is one fwlog_traffic_hourly row in memory.
type trafficRow struct {
	id                 int64
	src, dst           storedAddr
	proto              string
	port               uint16
	action, ruleUUID   string
	sessions, bytes    int64
	first, last        int64
	ruleNames, apps    netdevcontract.FWLogAttrSet
	srcZones, dstZones netdevcontract.FWLogAttrSet
}

func (r *trafficRow) key() string {
	return strings.Join([]string{r.src.text, r.dst.text, r.proto, strconv.Itoa(int(r.port)), r.action, r.ruleUUID}, "\x00")
}

// merge adds o into r: sums, earliest first seen, latest last seen, united
// bounded sets.
func (r *trafficRow) merge(o *trafficRow) {
	r.sessions = satAdd(r.sessions, o.sessions)
	r.bytes = satAdd(r.bytes, o.bytes)
	r.first = min(r.first, o.first)
	r.last = max(r.last, o.last)
	r.ruleNames = mergeAttr(r.ruleNames, o.ruleNames)
	r.apps = mergeAttr(r.apps, o.apps)
	r.srcZones = mergeAttr(r.srcZones, o.srcZones)
	r.dstZones = mergeAttr(r.dstZones, o.dstZones)
}

// threatRow is one fwlog_threat_hourly row in memory.
type threatRow struct {
	id                     int64
	src, dst               storedAddr
	threatID               int64
	action                 string
	sessions, bytes        int64
	first, last            int64
	ruleNames, apps        netdevcontract.FWLogAttrSet
	srcZones, dstZones     netdevcontract.FWLogAttrSet
	threatNames            netdevcontract.FWLogAttrSet
	severities, directions []string
}

func (r *threatRow) key() string {
	return strings.Join([]string{r.src.text, r.dst.text, strconv.FormatInt(r.threatID, 10), r.action}, "\x00")
}

func (r *threatRow) merge(o *threatRow) {
	r.sessions = satAdd(r.sessions, o.sessions)
	r.bytes = satAdd(r.bytes, o.bytes)
	r.first = min(r.first, o.first)
	r.last = max(r.last, o.last)
	r.ruleNames = mergeAttr(r.ruleNames, o.ruleNames)
	r.apps = mergeAttr(r.apps, o.apps)
	r.srcZones = mergeAttr(r.srcZones, o.srcZones)
	r.dstZones = mergeAttr(r.dstZones, o.dstZones)
	r.threatNames = mergeAttr(r.threatNames, o.threatNames)
	r.severities = unionSorted(r.severities, o.severities, netdevcontract.FWLogSeverities())
	r.directions = unionSorted(r.directions, o.directions, netdevcontract.FWLogDirections())
}

// satAdd adds two non-negative counters, saturating at math.MaxInt64.
func satAdd(a, b int64) int64 {
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// satInt converts a contract counter, saturating at math.MaxInt64.
func satInt(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// mergeAttr unites two bounded sets under MaxFWLogAttrValues: values of b
// not in a are appended in order while there is room, the rest are counted
// as other (spec 03 v31-03-03: "bounded sets united under the same cap").
func mergeAttr(a, b netdevcontract.FWLogAttrSet) netdevcontract.FWLogAttrSet {
	out := netdevcontract.FWLogAttrSet{Values: slices.Clone(a.Values), Other: a.Other}
	if out.Values == nil {
		out.Values = []string{}
	}
	out.Other = satU(out.Other, b.Other)
	for _, v := range b.Values {
		switch {
		case slices.Contains(out.Values, v):
		case len(out.Values) < netdevcontract.MaxFWLogAttrValues:
			out.Values = append(out.Values, v)
		default:
			out.Other = satU(out.Other, 1)
		}
	}
	return out
}

func satU(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

// unionSorted unites two subsets of the closed set order and returns them
// in its order.
func unionSorted(a, b, order []string) []string {
	out := []string{}
	for _, v := range order {
		if slices.Contains(a, v) || slices.Contains(b, v) {
			out = append(out, v)
		}
	}
	return out
}

// encodeAttr stores a bounded set as JSON. The set holds only validated
// names, so encoding cannot fail; an error is still returned, not ignored.
func encodeAttr(s netdevcontract.FWLogAttrSet) (string, error) {
	if s.Values == nil {
		s.Values = []string{}
	}
	b, err := json.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("fwlogstore: encode set: %w", err)
	}
	return string(b), nil
}

// decodeAttr reads a stored bounded set.
func decodeAttr(s string) (netdevcontract.FWLogAttrSet, error) {
	var out netdevcontract.FWLogAttrSet
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return out, fmt.Errorf("fwlogstore: decode set: %w", err)
	}
	if out.Values == nil {
		out.Values = []string{}
	}
	return out, nil
}

// joinSet stores a closed-set list as comma-separated text.
func joinSet(v []string) string { return strings.Join(v, ",") }

// splitSet reads a closed-set list.
func splitSet(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
