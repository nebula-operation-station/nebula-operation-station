// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !race

package fwlogstore

// Without the race detector TestTrafficLayerReadsTwentyOneDays runs the
// full volume (504,000 rows, see layerTestRows) and must also fit the
// production budget: a read past MaxLayerDuration would be ScanCut in the
// server. Measured on the development host (2026-12-05): 1.25 s, the plain
// read 0.9 s; the previous read 2.8 s for its SQL alone.
const (
	layerTestKeysPerHour   = 1000
	layerTestAbsoluteBound = MaxLayerDuration
)
