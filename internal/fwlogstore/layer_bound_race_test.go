// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build race

package fwlogstore

import "time"

// The race detector slows the transpiled SQLite about thirtyfold (measured
// on the development host, 2026-12-05, 504,000 rows: filling 2 min 13 s,
// the plain read 27 s, the layer read 33 s, the previous read's SQL alone
// 1 min 56 s). TestTrafficLayerReadsTwentyOneDays therefore runs a tenth of
// the volume (50,400 rows: plain read 2.7 s, layer read 3.3 s, previous
// read's SQL 10.3 s) and checks only the relative bound, which the race
// detector slows on both sides alike; the production budget is checked by
// the build without it.
const (
	layerTestKeysPerHour   = 100
	layerTestAbsoluteBound = time.Duration(0)
)
