// SPDX-License-Identifier: AGPL-3.0-or-later

package fwlogstore

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/backup"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
)

// Public test addresses outside every special range (so they are external).
const (
	extA   = "8.8.8.1"
	extB   = "8.8.8.2"
	ext6   = "2a00:1450:4001:81c::200e"
	intA   = "192.168.1.10"
	device = "fw-1"
	uuid   = "0b6b2f4e-1111-4222-8333-944445555666"
)

type clock struct {
	mu   sync.Mutex
	t    time.Time
	step time.Duration
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.t
	c.t = c.t.Add(c.step)
	return t
}

func (c *clock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

var base = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

func openTest(t *testing.T, c *clock) *Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "fwlog")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "fwlog.db"), Options{Now: c.now})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func attr(v ...string) netdevcontract.FWLogAttrSet { return netdevcontract.FWLogAttrSet{Values: v} }

func traffic(src, dst string, sessions uint64, hour time.Time) netdevcontract.FWTrafficAggregate {
	return netdevcontract.FWTrafficAggregate{Src: addr(src), Dst: addr(dst), Protocol: "tcp", DstPort: 443, Action: "allow",
		RuleUUID: uuid, Sessions: sessions, Bytes: sessions * 100, FirstSeen: hour.Add(time.Minute), LastSeen: hour.Add(50 * time.Minute),
		RuleNames: attr("allow-web"), Applications: attr("ssl"), SrcZones: attr("trust"), DstZones: attr("untrust")}
}

func threat(src, dst string, id uint64, action, severity string, hour time.Time) netdevcontract.FWThreatAggregate {
	return netdevcontract.FWThreatAggregate{Src: addr(src), Dst: addr(dst), ThreatID: id, Action: action, Sessions: 1, Bytes: 10,
		FirstSeen: hour.Add(time.Minute), LastSeen: hour.Add(2 * time.Minute), RuleNames: attr("r"), Applications: attr("web"),
		SrcZones: attr("untrust"), DstZones: attr("trust"), ThreatNames: attr("Bad Thing"), Severities: []string{severity},
		Directions: []string{"server-to-client"}}
}

func trafficHour(hour time.Time, aggs ...netdevcontract.FWTrafficAggregate) netdevcontract.FWLogHour {
	if aggs == nil {
		aggs = []netdevcontract.FWTrafficAggregate{}
	}
	return netdevcontract.FWLogHour{DeviceID: device, Type: netdevcontract.FWLogTraffic, Hour: hour, Reasons: []netdevcontract.FWLogReason{},
		PagesRead: 1, RecordsRead: uint64(len(aggs)), Traffic: aggs}
}

func threatHour(hour time.Time, aggs ...netdevcontract.FWThreatAggregate) netdevcontract.FWLogHour {
	if aggs == nil {
		aggs = []netdevcontract.FWThreatAggregate{}
	}
	return netdevcontract.FWLogHour{DeviceID: device, Type: netdevcontract.FWLogThreat, Hour: hour, Reasons: []netdevcontract.FWLogReason{},
		PagesRead: 1, RecordsRead: uint64(len(aggs)), Threats: aggs}
}

func mustIngest(t *testing.T, s *Store, h netdevcontract.FWLogHour, observed time.Time) IngestResult {
	t.Helper()
	res, err := s.Ingest(context.Background(), h, observed)
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	return res
}

func sumSessions(t *testing.T, s *Store, table string) int64 {
	t.Helper()
	var n sql.NullInt64
	if err := s.db.QueryRow(`SELECT SUM(sessions) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n.Int64
}

func count(t *testing.T, s *Store, q string, args ...any) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// dbText returns every text value stored in fwlog.db, for address scans.
func dbText(t *testing.T, s *Store) string {
	t.Helper()
	var b strings.Builder
	for _, q := range []string{
		`SELECT src || ' ' || dst FROM fwlog_traffic_hourly`,
		`SELECT src || ' ' || dst FROM fwlog_threat_hourly`,
		`SELECT internal_addr || ' ' || external_addr FROM fwlog_threat_episodes`,
	} {
		rows, err := s.db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				t.Fatal(err)
			}
			b.WriteString(v + "\n")
		}
		rows.Close()
	}
	return b.String()
}

func TestIngestWritesHourAndRowsTogether(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	h := base
	res := mustIngest(t, s, trafficHour(h, traffic(intA, extA, 3, h), traffic(intA, extB, 4, h)), base.Add(70*time.Minute))
	if res.Outcome != OutcomeStored || res.Rows != 2 {
		t.Fatalf("result %+v", res)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM fwlog_hours WHERE state = 'complete' AND row_count = 2`); n != 1 {
		t.Fatalf("hour rows %d", n)
	}
	if got := sumSessions(t, s, "fwlog_traffic_hourly"); got != 7 {
		t.Fatalf("sessions %d", got)
	}
}

// TestIngestFailurePartwayLeavesNothing: when a write inside Ingest fails
// (an aggregate row or the hour record), neither rows nor the hour record
// are stored, also for a re-read that would replace a stored hour.
func TestIngestFailurePartwayLeavesNothing(t *testing.T) {
	for _, tc := range []struct {
		name, trigger string
	}{
		{"second row insert", `CREATE TRIGGER fail_row BEFORE INSERT ON fwlog_traffic_hourly
			WHEN NEW.dst = '` + extB + `' BEGIN SELECT RAISE(ABORT, 'injected'); END`},
		{"hour record insert", `CREATE TRIGGER fail_hour BEFORE INSERT ON fwlog_hours
			BEGIN SELECT RAISE(ABORT, 'injected'); END`},
		{"hour record update", `CREATE TRIGGER fail_hour BEFORE UPDATE ON fwlog_hours
			BEGIN SELECT RAISE(ABORT, 'injected'); END`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &clock{t: base.Add(3 * time.Hour)}
			s := openTest(t, c)
			ctx := context.Background()
			// A stored earlier hour and, for the update case, a stored
			// version of the same hour that the re-read would replace.
			prev := base.Add(-time.Hour)
			mustIngest(t, s, trafficHour(prev, traffic(intA, extA, 1, prev)), base)
			replace := strings.Contains(tc.name, "update")
			if replace {
				mustIngest(t, s, trafficHour(base, traffic(intA, extA, 5, base)), base.Add(time.Hour))
			}
			beforeRows := count(t, s, `SELECT COUNT(*) FROM fwlog_traffic_hourly`)
			beforeHours := count(t, s, `SELECT COUNT(*) FROM fwlog_hours`)
			beforeSessions := sumSessions(t, s, "fwlog_traffic_hourly")
			if _, err := s.db.Exec(tc.trigger); err != nil {
				t.Fatal(err)
			}
			_, err := s.Ingest(ctx, trafficHour(base, traffic(intA, extA, 3, base), traffic(intA, extB, 4, base)), base.Add(2*time.Hour))
			if err == nil {
				t.Fatal("injected failure not reported")
			}
			if n := count(t, s, `SELECT COUNT(*) FROM fwlog_traffic_hourly`); n != beforeRows {
				t.Fatalf("rows %d, want %d", n, beforeRows)
			}
			if n := count(t, s, `SELECT COUNT(*) FROM fwlog_hours`); n != beforeHours {
				t.Fatalf("hour records %d, want %d", n, beforeHours)
			}
			if got := sumSessions(t, s, "fwlog_traffic_hourly"); got != beforeSessions {
				t.Fatalf("sessions %d, want %d", got, beforeSessions)
			}
			want := 0
			if replace {
				want = 1
			}
			if n := count(t, s, `SELECT COUNT(*) FROM fwlog_hours WHERE hour = ? AND observed_at = ?`, base.Unix(),
				base.Add(time.Hour).UnixNano()); n != want {
				t.Fatalf("hour record of the failed ingest changed: %d", n)
			}
		})
	}
}

func TestReReadOfHourNeverCountsTwice(t *testing.T) {
	c := &clock{t: base.Add(3 * time.Hour)}
	s := openTest(t, c)
	h := base
	first := base.Add(70 * time.Minute)
	mustIngest(t, s, trafficHour(h, traffic(intA, extA, 3, h)), first)

	// The same record redelivered (crash between commit and confirm).
	if res := mustIngest(t, s, trafficHour(h, traffic(intA, extA, 3, h)), first); res.Outcome != OutcomeDuplicate {
		t.Fatalf("redelivery: %s", res.Outcome)
	}
	// A newer re-read replaces the hour.
	if res := mustIngest(t, s, trafficHour(h, traffic(intA, extA, 5, h)), first.Add(time.Hour)); res.Outcome != OutcomeReplaced {
		t.Fatalf("re-read: %s", res.Outcome)
	}
	// An older read arriving late is dropped.
	if res := mustIngest(t, s, trafficHour(h, traffic(intA, extA, 9, h)), first.Add(time.Minute)); res.Outcome != OutcomeSuperseded {
		t.Fatalf("late read: %s", res.Outcome)
	}
	if got := sumSessions(t, s, "fwlog_traffic_hourly"); got != 5 {
		t.Fatalf("sessions %d, want 5 (hour replaced, never added)", got)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM fwlog_hours`); n != 1 {
		t.Fatalf("hours %d", n)
	}
}

func TestIncompleteReReadKeepsCompleteHour(t *testing.T) {
	c := &clock{t: base.Add(3 * time.Hour)}
	s := openTest(t, c)
	h := base
	mustIngest(t, s, trafficHour(h, traffic(intA, extA, 3, h)), base.Add(70*time.Minute))
	bad := trafficHour(h)
	bad.Reasons = []netdevcontract.FWLogReason{netdevcontract.FWLogReasonJobFailed}
	if res := mustIngest(t, s, bad, base.Add(2*time.Hour)); res.Outcome != OutcomeKeptComplete {
		t.Fatalf("outcome %s", res.Outcome)
	}
	if got := sumSessions(t, s, "fwlog_traffic_hourly"); got != 3 {
		t.Fatalf("sessions %d", got)
	}
}

func TestIngestRejections(t *testing.T) {
	c := &clock{t: base.Add(40 * 24 * time.Hour)}
	s := openTest(t, c)
	ctx := context.Background()
	now := base.Add(40 * 24 * time.Hour)
	cases := []struct {
		name string
		h    netdevcontract.FWLogHour
		obs  time.Time
		want error
	}{
		{"older than retention", trafficHour(now.Add(-31 * 24 * time.Hour)), now, ErrHourTooOld},
		{"hour not ended", trafficHour(now.Truncate(time.Hour)), now, ErrHourInFuture},
		{"not an hour start", trafficHour(now.Add(-90 * time.Minute)), now, ErrInvalidHour},
		{"bad device", func() netdevcontract.FWLogHour {
			h := trafficHour(now.Add(-2 * time.Hour))
			h.DeviceID = "FW 1"
			return h
		}(), now, ErrInvalidHour},
		{"no collection time", trafficHour(now.Add(-2 * time.Hour)), time.Time{}, ErrInvalidHour},
		{"threat in traffic hour", func() netdevcontract.FWLogHour {
			h := trafficHour(now.Add(-2 * time.Hour))
			h.Threats = []netdevcontract.FWThreatAggregate{}
			return h
		}(), now, ErrInvalidHour},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c.set(now)
			if _, err := s.Ingest(ctx, tc.h, tc.obs); !errors.Is(err, tc.want) {
				t.Fatalf("err %v, want %v", err, tc.want)
			}
		})
	}
	if n := count(t, s, `SELECT COUNT(*) FROM fwlog_hours`); n != 0 {
		t.Fatalf("rejected hours stored: %d", n)
	}
}

func TestCatchUpHourOlderThanSevenDaysIsReducedAtIngest(t *testing.T) {
	h := base
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	// First read while fresh: full addresses, and a critical threat opens
	// an episode.
	mustIngest(t, s, threatHour(h, threat(extA, intA, 41, "alert", "critical", h)), base.Add(time.Hour+time.Minute))
	// Seven days and more later the hour is reduced by the job ...
	c.set(base.Add(8 * 24 * time.Hour))
	if _, err := s.Prune(context.Background()); err != nil {
		t.Fatal(err)
	}
	// ... and a catch-up re-read of that already reduced hour replaces it.
	c.set(base.Add(8*24*time.Hour + time.Minute))
	res := mustIngest(t, s, threatHour(h,
		threat(extA, intA, 41, "alert", "critical", h),
		threat(extB, intA, 41, "alert", "critical", h),
		threat(ext6, intA, 42, "allow", "critical", h)), base.Add(8*24*time.Hour))
	if res.Outcome != OutcomeReplaced || !res.ReducedAtIngest {
		t.Fatalf("result %+v", res)
	}
	if len(res.Alerts) != 0 || res.EpisodesCapped != 0 {
		t.Fatalf("reduced hour notified: %+v", res)
	}
	// extA and extB fall into one /24 and merge.
	if res.Rows != 2 {
		t.Fatalf("rows %d, want 2 after the merge", res.Rows)
	}
	text := dbText(t, s)
	for _, full := range []string{extA, extB, ext6} {
		if strings.Contains(text, full+" ") || strings.Contains(text, full+"\n") {
			t.Fatalf("full external address %s in fwlog.db:\n%s", full, text)
		}
	}
	if !strings.Contains(text, "8.8.8.0/24") || !strings.Contains(text, "2a00:1450:4001::/48") {
		t.Fatalf("reduced prefixes missing:\n%s", text)
	}
	if !strings.Contains(text, intA) {
		t.Fatalf("internal address must stay full for 30 days:\n%s", text)
	}
	// A fresh catch-up of another hour older than 7 days: same rule.
	old := base.Add(24 * time.Hour)
	c.set(old.Add(7*24*time.Hour + 30*time.Minute))
	res = mustIngest(t, s, threatHour(old, threat(extA, intA, 41, "alert", "critical", old)), old.Add(7*24*time.Hour))
	if !res.ReducedAtIngest || len(res.Alerts) != 0 {
		t.Fatalf("catch-up: %+v", res)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM fwlog_threat_hourly WHERE src = ?`, extA); n != 0 {
		t.Fatalf("catch-up stored a full external address")
	}
}

func TestPruneReducesExternalAddressesAfterSevenDays(t *testing.T) {
	h := base
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	ctx := context.Background()
	mustIngest(t, s, trafficHour(h, traffic(intA, extA, 3, h), traffic(intA, extB, 4, h), traffic(intA, "10.0.0.5", 1, h)),
		base.Add(time.Hour))
	// Evidence on the extB row must follow the merge.
	var rowB int64
	if err := s.db.QueryRow(`SELECT id FROM fwlog_traffic_hourly WHERE dst = ?`, extB).Scan(&rowB); err != nil {
		t.Fatal(err)
	}
	ev, err := s.NewEvidence(ctx, netdevcontract.FWLogTraffic, rowB)
	if err != nil || len(ev) != 32 {
		t.Fatalf("evidence %q %v", ev, err)
	}

	// Just before 7 days: nothing changes.
	c.set(h.Add(FullAddressAge - time.Second))
	if rep, err := s.Prune(ctx); err != nil || rep.HoursReduced != 0 {
		t.Fatalf("early prune %+v %v", rep, err)
	}
	c.set(h.Add(FullAddressAge))
	rep, err := s.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.HoursReduced != 1 || rep.RowsMerged != 1 || rep.Overdue != 0 {
		t.Fatalf("report %+v", rep)
	}
	text := dbText(t, s)
	if strings.Contains(text, extA) || strings.Contains(text, extB) {
		t.Fatalf("full external address left:\n%s", text)
	}
	if !strings.Contains(text, "10.0.0.5") {
		t.Fatalf("internal destination was reduced:\n%s", text)
	}
	var sessions int64
	var dstReduced int
	var merged int64
	if err := s.db.QueryRow(`SELECT id, sessions, dst_reduced FROM fwlog_traffic_hourly WHERE dst = '8.8.8.0/24'`).
		Scan(&merged, &sessions, &dstReduced); err != nil {
		t.Fatal(err)
	}
	if sessions != 7 || dstReduced != 1 {
		t.Fatalf("merged row sessions %d reduced %d", sessions, dstReduced)
	}
	typ, row, ok, err := s.ResolveEvidence(ctx, ev)
	if err != nil || !ok || typ != netdevcontract.FWLogTraffic || row != merged {
		t.Fatalf("evidence not re-pointed: %v %d %v %v (merged %d)", typ, row, ok, err, merged)
	}
	// A second run finds nothing to do.
	if rep, err := s.Prune(ctx); err != nil || rep.HoursReduced != 0 {
		t.Fatalf("second prune %+v %v", rep, err)
	}
}

func TestPruneDeletesAfterThirtyDaysWithEvidence(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	ctx := context.Background()
	mustIngest(t, s, trafficHour(base, traffic(intA, extA, 3, base)), base.Add(time.Hour))
	mustIngest(t, s, threatHour(base, threat(extA, intA, 7, "alert", "critical", base)), base.Add(time.Hour))
	later := base.Add(time.Hour)
	c.set(later.Add(time.Hour))
	mustIngest(t, s, trafficHour(later, traffic(intA, extA, 3, later)), later.Add(time.Hour))
	var row int64
	if err := s.db.QueryRow(`SELECT id FROM fwlog_traffic_hourly WHERE hour = ?`, base.Unix()).Scan(&row); err != nil {
		t.Fatal(err)
	}
	ev, err := s.NewEvidence(ctx, netdevcontract.FWLogTraffic, row)
	if err != nil {
		t.Fatal(err)
	}
	c.set(base.Add(Retention))
	rep, err := s.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.RowsDeleted != 2 || rep.HoursDeleted != 2 || rep.EvidenceDeleted != 1 || rep.EpisodesDeleted != 1 {
		t.Fatalf("report %+v", rep)
	}
	if _, _, ok, _ := s.ResolveEvidence(ctx, ev); ok {
		t.Fatal("evidence outlived its row")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM fwlog_hours WHERE hour = ?`, later.Unix()); n != 1 {
		t.Fatal("hour inside the retention was deleted")
	}
}

func TestPruneBudgetCommitsAndContinuesNextRun(t *testing.T) {
	c := &clock{t: base.Add(3 * 24 * time.Hour)}
	s := openTest(t, c)
	ctx := context.Background()
	for i := range 3 {
		h := base.Add(time.Duration(i) * time.Hour)
		mustIngest(t, s, trafficHour(h, traffic(intA, extA, 1, h), traffic(intA, extB, 1, h)), h.Add(time.Hour))
	}
	// Every clock read advances 2 minutes: the 10-minute budget ends after
	// the four deletion steps and the first reduced hour.
	c.set(base.Add(10 * 24 * time.Hour))
	c.mu.Lock()
	c.step = 2 * time.Minute
	c.mu.Unlock()
	rep, err := s.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.BudgetExhausted || rep.HoursReduced == 0 || rep.HoursReduced == 3 {
		t.Fatalf("first run %+v", rep)
	}
	if rep.Overdue != 3-rep.HoursReduced || rep.OldestOverdue <= 0 || !rep.OverdueStarted {
		t.Fatalf("overdue not reported: %+v", rep)
	}
	// No half-reduced hour: every hour is either fully reduced or untouched.
	rows, err := s.db.Query(`SELECT h.reduced, SUM(t.dst_reduced), COUNT(*) FROM fwlog_hours h
		JOIN fwlog_traffic_hourly t ON t.device_id = h.device_id AND t.hour = h.hour GROUP BY h.hour`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var reduced, sumReduced, n int
		if err := rows.Scan(&reduced, &sumReduced, &n); err != nil {
			t.Fatal(err)
		}
		if (reduced == 1 && (sumReduced != n || n != 1)) || (reduced == 0 && (sumReduced != 0 || n != 2)) {
			t.Fatalf("half-reduced hour: reduced %d, %d of %d rows", reduced, sumReduced, n)
		}
	}
	rows.Close()
	// The status shows the overdue episode.
	st, err := s.Status(ctx)
	if err != nil || st.OverdueSince.IsZero() {
		t.Fatalf("status %+v %v", st, err)
	}
	// The next runs continue and audit the episode only once.
	var reports []PruneReport
	for range 3 {
		r, err := s.Prune(ctx)
		if err != nil {
			t.Fatal(err)
		}
		reports = append(reports, r)
		if r.Overdue == 0 {
			break
		}
	}
	last := reports[len(reports)-1]
	if last.Overdue != 0 {
		t.Fatalf("not finished: %+v", reports)
	}
	for _, r := range reports {
		if r.OverdueStarted {
			t.Fatalf("overdue episode reported twice: %+v", reports)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM fwlog_hours WHERE reduced = 0`); n != 0 {
		t.Fatalf("%d hours left unreduced", n)
	}
	st, _ = s.Status(ctx)
	if !st.OverdueSince.IsZero() {
		t.Fatal("overdue state not cleared")
	}
}

func TestPruneDeletesInBatches(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	ctx := context.Background()
	// PruneBatchRows + 1 rows in one hour.
	aggs := make([]netdevcontract.FWTrafficAggregate, 0, PruneBatchRows+1)
	for i := range PruneBatchRows + 1 {
		a := traffic(intA, extA, 1, base)
		a.DstPort = uint16(i + 1)
		aggs = append(aggs, a)
	}
	mustIngest(t, s, trafficHour(base, aggs...), base.Add(time.Hour))
	c.set(base.Add(Retention + time.Hour))
	rep, err := s.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.RowsDeleted != PruneBatchRows+1 || rep.Overdue != 0 {
		t.Fatalf("report %+v", rep)
	}
}

func TestThreatCriticalNotifiesOncePerEpisode(t *testing.T) {
	h := base
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	res := mustIngest(t, s, threatHour(h,
		threat(extA, intA, 100, "alert", "critical", h),
		threat(extA, intA, 100, "allow", "critical", h), // same episode key
		threat(extA, intA, 101, "alert", "high", h),     // lower severity
		threat(extA, intA, 102, "drop", "critical", h),  // blocked
		threat(extA, intA, 103, "reset-both", "critical", h),
		threat(extA, intA, 104, "deny", "critical", h),
	), h.Add(time.Hour))
	if len(res.Alerts) != 1 {
		t.Fatalf("alerts %+v", res.Alerts)
	}
	a := res.Alerts[0]
	if a.ThreatID != 100 || a.Internal != addr(intA) || a.InternalZone != "trust" || a.ThreatName != "Bad Thing" ||
		a.Direction != "server-to-client" || a.Severity != "critical" {
		t.Fatalf("alert %+v", a)
	}
	// A re-read of the same hour and the next hour extend the episode.
	c.set(h.Add(3 * time.Hour))
	if res := mustIngest(t, s, threatHour(h, threat(extA, intA, 100, "alert", "critical", h)), h.Add(2*time.Hour)); len(res.Alerts) != 0 {
		t.Fatal("re-read notified again")
	}
	h2 := h.Add(24 * time.Hour)
	c.set(h2.Add(time.Hour))
	if res := mustIngest(t, s, threatHour(h2, threat(extA, intA, 100, "alert", "critical", h2)), h2.Add(time.Hour)); len(res.Alerts) != 0 {
		t.Fatal("match within 24 h notified again")
	}
	// More than 24 h after the last matching hour the episode has ended.
	h3 := h2.Add(25 * time.Hour)
	c.set(h3.Add(time.Hour))
	if res := mustIngest(t, s, threatHour(h3, threat(extA, intA, 100, "alert", "critical", h3)), h3.Add(time.Hour)); len(res.Alerts) != 1 {
		t.Fatal("new episode after the gap did not notify")
	}
	// Another external address is another episode.
	if res := mustIngest(t, s, threatHour(h3.Add(-time.Hour), threat(extB, intA, 100, "alert", "critical", h3.Add(-time.Hour))),
		h3); len(res.Alerts) != 1 {
		t.Fatal("other external address did not notify")
	}
}

func TestThreatEpisodeCapCountsInsteadOfNotifying(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := range MaxThreatEpisodes {
		if _, err := tx.Exec(`INSERT INTO fwlog_threat_episodes VALUES (?, '10.0.0.1', '1.1.1.1', 0, ?, ?, 0)`, i+1000, base.Unix(), base.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	res := mustIngest(t, s, threatHour(base, threat(extA, intA, 5, "alert", "critical", base)), base.Add(time.Hour))
	if len(res.Alerts) != 0 || res.EpisodesCapped != 1 {
		t.Fatalf("result %+v", res)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM fwlog_threat_episodes`); n != MaxThreatEpisodes {
		t.Fatalf("episodes %d: a row was evicted or added", n)
	}
}

func TestEpisodeReductionMergesEndedEpisodes(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	ctx := context.Background()
	mustIngest(t, s, threatHour(base, threat(extA, intA, 9, "alert", "critical", base)), base.Add(time.Hour))
	h2 := base.Add(2 * time.Hour)
	c.set(h2.Add(time.Hour))
	mustIngest(t, s, threatHour(h2, threat(extB, intA, 9, "alert", "critical", h2)), h2.Add(time.Hour))
	c.set(h2.Add(FullAddressAge))
	rep, err := s.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.EpisodesReduced != 2 {
		t.Fatalf("report %+v", rep)
	}
	var first, last int64
	if err := s.db.QueryRow(`SELECT first_hour, last_hour FROM fwlog_threat_episodes WHERE reduced = 1 AND external_addr = '8.8.8.0/24'`).
		Scan(&first, &last); err != nil {
		t.Fatal(err)
	}
	if first != base.Unix() || last != h2.Unix() || count(t, s, `SELECT COUNT(*) FROM fwlog_threat_episodes`) != 1 {
		t.Fatalf("merge: first %d last %d", first, last)
	}
	// A new match with the full address opens a new unreduced episode.
	h3 := h2.Add(FullAddressAge)
	c.set(h3.Add(time.Hour))
	if res := mustIngest(t, s, threatHour(h3, threat(extA, intA, 9, "alert", "critical", h3)), h3.Add(time.Hour)); len(res.Alerts) != 1 {
		t.Fatal("match after the reduction did not open a new episode")
	}
	// The reduced row is deleted 30 days after its last hour.
	c.set(h2.Add(Retention))
	rep, err = s.Prune(ctx)
	if err != nil || rep.EpisodesDeleted != 1 {
		t.Fatalf("report %+v %v", rep, err)
	}
}

func TestStatusShowsGapsAndIncompleteHours(t *testing.T) {
	// At 05:00 no hour after the newest stored one (04:00) is due yet, so
	// only the gaps between stored hours count; trailing gaps are in
	// TestStatusCountsTrailingGapAsMissing.
	c := &clock{t: base.Add(5 * time.Hour)}
	s := openTest(t, c)
	ctx := context.Background()
	mustIngest(t, s, trafficHour(base), base.Add(time.Hour))
	inc := trafficHour(base.Add(3 * time.Hour))
	inc.Reasons = []netdevcontract.FWLogReason{netdevcontract.FWLogReasonJobFailed}
	mustIngest(t, s, inc, base.Add(4*time.Hour))
	mustIngest(t, s, trafficHour(base.Add(4*time.Hour)), base.Add(5*time.Hour))
	st, err := s.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Sources) != 1 {
		t.Fatalf("sources %+v", st.Sources)
	}
	src := st.Sources[0]
	if src.Stored != 3 || src.Incomplete != 1 || src.Missing != 2 || !src.LastHour.Equal(base.Add(4*time.Hour)) ||
		!src.LastComplete.Equal(base.Add(4*time.Hour)) {
		t.Fatalf("status %+v", src)
	}
	if st.Missing != 2 || st.Incomplete != 1 {
		t.Fatalf("totals %+v", st)
	}
}

// TestStatusCountsBudgetExhaustedHourAsIncomplete: the store accepts the
// budget_exhausted reason and counts the hour incomplete like any other.
func TestStatusCountsBudgetExhaustedHourAsIncomplete(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	inc := trafficHour(base)
	inc.Reasons = []netdevcontract.FWLogReason{netdevcontract.FWLogReasonBudgetExhausted}
	mustIngest(t, s, inc, base.Add(time.Hour))
	st, err := s.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Sources) != 1 || st.Sources[0].Stored != 1 || st.Sources[0].Incomplete != 1 || st.Incomplete != 1 {
		t.Fatalf("status %+v", st)
	}
}

func TestReaderAppliesAgeBoundariesWithoutPruning(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	ctx := context.Background()
	mustIngest(t, s, trafficHour(base, traffic(intA, extA, 3, base)), base.Add(time.Hour))
	_, rows, ok, err := s.HourRows(ctx, device, netdevcontract.FWLogTraffic, base)
	if err != nil || !ok || len(rows) != 1 || rows[0].Dst != extA || rows[0].DstReduced {
		t.Fatalf("fresh: %+v %v %v", rows, ok, err)
	}
	// Day 8, pruning not run: shown reduced, stored value unchanged.
	c.set(base.Add(8 * 24 * time.Hour))
	_, rows, ok, err = s.HourRows(ctx, device, netdevcontract.FWLogTraffic, base)
	if err != nil || !ok || rows[0].Dst != "8.8.8.0/24" || !rows[0].DstReduced || rows[0].Src != intA {
		t.Fatalf("day 8: %+v %v %v", rows, ok, err)
	}
	// Day 31, pruning not run: not shown at all.
	c.set(base.Add(31 * 24 * time.Hour))
	if _, rows, ok, err = s.HourRows(ctx, device, netdevcontract.FWLogTraffic, base); err != nil || ok || rows != nil {
		t.Fatalf("day 31: %+v %v %v", rows, ok, err)
	}
	// The expired hour is not counted as stored; the source stays listed with
	// every window hour missing (window start base+1d+1h, last due hour
	// base+31d-2h: 718 hours).
	st, err := s.Status(ctx)
	if err != nil || len(st.Sources) != 1 || st.Sources[0].Stored != 0 || st.Sources[0].Missing != 718 ||
		!st.Sources[0].LastComplete.IsZero() {
		t.Fatalf("status counts an expired hour: %+v %v", st, err)
	}
}

// TestSourcesMigrationBackfillsStoredHours: a store created before
// fwlog_sources gets its sources from the stored hours.
func TestSourcesMigrationBackfillsStoredHours(t *testing.T) {
	c := &clock{t: base.Add(3 * time.Hour)}
	dir := filepath.Join(t.TempDir(), "fwlog")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "fwlog.db")
	s, err := Open(path, Options{Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	mustIngest(t, s, trafficHour(base), base.Add(time.Hour))
	mustIngest(t, s, trafficHour(base.Add(time.Hour)), base.Add(2*time.Hour))
	// Back to schema version 1 (without the objects of 0002 and 0003).
	if _, err := s.db.Exec(`DROP TABLE fwlog_sources; DROP INDEX fwlog_traffic_layer; PRAGMA user_version = 1`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path, Options{Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var first, last int64
	if err := s.db.QueryRow(`SELECT first_hour, last_hour FROM fwlog_sources WHERE device_id = ? AND log_type = 'traffic'`,
		device).Scan(&first, &last); err != nil {
		t.Fatal(err)
	}
	if first != base.Unix() || last != base.Add(time.Hour).Unix() {
		t.Fatalf("backfill %d..%d", first, last)
	}
}

// TestStatusKeepsSilentSourceAfterPruning: a source whose hours are all
// past Retention and pruned stays in the status with every window hour
// missing, and the gap before the oldest hour inside the window counts.
func TestStatusKeepsSilentSourceAfterPruning(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	ctx := context.Background()
	mustIngest(t, s, trafficHour(base), base.Add(time.Hour))
	mustIngest(t, s, threatHour(base), base.Add(time.Hour))
	// The threat source delivers again much later; the traffic source never
	// does.
	late := base.Add(Retention + 10*time.Hour)
	c.set(late.Add(time.Hour))
	mustIngest(t, s, threatHour(late), late.Add(time.Hour))
	now := late.Add(2 * time.Hour)
	c.set(now)
	if _, err := s.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM fwlog_hours WHERE hour = ?`, base.Unix()); n != 0 {
		t.Fatalf("expired hours not pruned: %d", n)
	}
	st, err := s.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Sources) != 2 {
		t.Fatalf("sources %+v", st.Sources)
	}
	// Window: first hour after now-Retention up to the last due hour.
	windowStart := now.Add(-Retention).Truncate(time.Hour).Add(time.Hour)
	lastDue := now.Add(-PendingGrace).Truncate(time.Hour).Add(-time.Hour)
	window := int(lastDue.Sub(windowStart)/time.Hour) + 1
	for _, src := range st.Sources {
		switch src.Type {
		case netdevcontract.FWLogThreat:
			// One stored hour; the hours before it inside the window count.
			if src.Stored != 1 || src.Missing != window-1 || !src.LastHour.Equal(late) {
				t.Fatalf("threat source %+v, window %d", src, window)
			}
		case netdevcontract.FWLogTraffic:
			if src.Stored != 0 || src.Missing != window || !src.LastHour.Equal(base) || !src.LastComplete.IsZero() {
				t.Fatalf("traffic source %+v, window %d", src, window)
			}
		}
	}
	if st.Missing != 2*window-1 || !st.LastHour.Equal(late) {
		t.Fatalf("totals %+v", st)
	}
}

func TestIPAMNetworksAreInternal(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	dir := filepath.Join(t.TempDir(), "fwlog")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A public range that is an IPAM network counts as internal.
	s, err := Open(filepath.Join(dir, "fwlog.db"), Options{Now: c.now, Internal: func(context.Context) ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("8.8.8.0/29")}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c.set(base.Add(8 * 24 * time.Hour))
	mustIngest(t, s, trafficHour(base, traffic(intA, extA, 1, base), traffic(intA, "8.8.8.9", 1, base)), base.Add(8*24*time.Hour))
	text := dbText(t, s)
	if !strings.Contains(text, extA) || strings.Contains(text, "8.8.8.9") {
		t.Fatalf("classification:\n%s", text)
	}
}

func TestOpenRequiresPrivateDirectoryAndCreatesPrivateFile(t *testing.T) {
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(open, "fwlog.db"), Options{}); err == nil {
		t.Fatal("non-private directory accepted")
	}
	if _, err := Open("relative/fwlog.db", Options{}); err == nil {
		t.Fatal("relative path accepted")
	}
	c := &clock{t: base}
	s := openTest(t, c)
	_ = s
	priv := filepath.Join(t.TempDir(), "p")
	if err := os.Mkdir(priv, 0o700); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(filepath.Join(priv, "fwlog.db"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	fi, err := os.Stat(filepath.Join(priv, "fwlog.db"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
}

// TestFWLogDBIsNotInAnyBackup: the instance backup holds only the paths
// backup.ValidPath accepts (server.db snapshot, config, executor files); no
// path the firewall log store could be at is one of them (spec 15
// v31-15-01, Q2).
func TestFWLogDBIsNotInAnyBackup(t *testing.T) {
	for _, p := range []string{"server/fwlog.db", "server/fwlog/fwlog.db", "server/config/fwlog.db", "fwlog/fwlog.db",
		"server/fwlog.db-wal", "server/server.db/fwlog.db"} {
		if backup.ValidPath(p) {
			t.Fatalf("backup accepts %s", p)
		}
	}
}

// TestExternalToExternalEpisodeIsReducedAfterSevenDays: when both ends of a
// critical match are external, the address in the internal_addr column is
// external too. It is classified by the same rule as every other address
// and reduced after FullAddressAge; before that both stay full. The alert
// carries no internal address.
func TestExternalToExternalEpisodeIsReducedAfterSevenDays(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	ctx := context.Background()
	res := mustIngest(t, s, threatHour(base, threat(extA, ext6, 7, "alert", "critical", base)), base.Add(time.Hour))
	if len(res.Alerts) != 1 {
		t.Fatalf("alerts %+v", res.Alerts)
	}
	if a := res.Alerts[0]; a.Internal.IsValid() {
		t.Fatalf("alert carries an external address as internal: %+v", a)
	}
	// Before 7 days: both full.
	c.set(base.Add(FullAddressAge - time.Second))
	if rep, err := s.Prune(ctx); err != nil || rep.EpisodesReduced != 0 {
		t.Fatalf("early prune %+v %v", rep, err)
	}
	var in, ex string
	if err := s.db.QueryRow(`SELECT internal_addr, external_addr FROM fwlog_threat_episodes`).Scan(&in, &ex); err != nil {
		t.Fatal(err)
	}
	if in != extA || ex != ext6 {
		t.Fatalf("before 7 days: %q %q", in, ex)
	}
	// After 7 days: both reduced, in whichever column they are.
	c.set(base.Add(FullAddressAge))
	rep, err := s.Prune(ctx)
	if err != nil || rep.EpisodesReduced != 1 || rep.Overdue != 0 {
		t.Fatalf("prune %+v %v", rep, err)
	}
	if err := s.db.QueryRow(`SELECT internal_addr, external_addr FROM fwlog_threat_episodes WHERE reduced = 1`).Scan(&in, &ex); err != nil {
		t.Fatal(err)
	}
	if in != "8.8.8.0/24" || ex != "2a00:1450:4001::/48" {
		t.Fatalf("after 7 days: %q %q", in, ex)
	}
	text := dbText(t, s)
	for _, full := range []string{extA, ext6} {
		if strings.Contains(text, full) {
			t.Fatalf("full external address %s left:\n%s", full, text)
		}
	}
}

// TestEpisodeReductionKeepsInternalAddressFull: an internal address in
// either column stays full after FullAddressAge.
func TestEpisodeReductionKeepsInternalAddressFull(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	mustIngest(t, s, threatHour(base, threat(intA, "10.0.0.5", 8, "alert", "critical", base)), base.Add(time.Hour))
	c.set(base.Add(FullAddressAge))
	if _, err := s.Prune(context.Background()); err != nil {
		t.Fatal(err)
	}
	var in, ex string
	if err := s.db.QueryRow(`SELECT internal_addr, external_addr FROM fwlog_threat_episodes WHERE reduced = 1`).Scan(&in, &ex); err != nil {
		t.Fatal(err)
	}
	if in != intA || ex != "10.0.0.5" {
		t.Fatalf("internal addresses changed: %q %q", in, ex)
	}
}

// TestStatusCountsTrailingGapAsMissing: hours after the newest stored hour
// up to the last completed UTC hour are missing (collector stopped, behind
// or without its log key); only an hour that ended less than PendingGrace
// ago is still pending.
func TestStatusCountsTrailingGapAsMissing(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	ctx := context.Background()
	mustIngest(t, s, trafficHour(base), base.Add(time.Hour))
	mustIngest(t, s, trafficHour(base.Add(time.Hour)), base.Add(2*time.Hour))
	for _, tc := range []struct {
		now     time.Time
		missing int
	}{
		// Hour 1 just ended: nothing missing.
		{base.Add(2 * time.Hour), 0},
		// Hour 2 ended less than PendingGrace ago: pending, not missing.
		{base.Add(3*time.Hour + PendingGrace - time.Second), 0},
		{base.Add(3*time.Hour + PendingGrace), 1},
		// Collector stopped: hours 2..8 missing at 10:00 (9 is pending).
		{base.Add(10 * time.Hour), 7},
	} {
		c.set(tc.now)
		st, err := s.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(st.Sources) != 1 || st.Sources[0].Missing != tc.missing || st.Missing != tc.missing || st.Sources[0].Stored != 2 {
			t.Fatalf("at %s: %+v", tc.now, st)
		}
	}
}

// TestStatusCountsCatchUpSkipAsMissing: hours the collector skipped
// (FWLogMaxCatchUp, a restart) are missing whether they lie between stored
// hours or after the last one; the count is bounded by Retention.
func TestStatusCountsCatchUpSkipAsMissing(t *testing.T) {
	c := &clock{t: base.Add(3 * time.Hour)}
	s := openTest(t, c)
	ctx := context.Background()
	for i := range 3 {
		h := base.Add(time.Duration(i) * time.Hour)
		mustIngest(t, s, trafficHour(h), h.Add(time.Hour))
	}
	// The collector fell behind and jumped to hour 60.
	h60 := base.Add(60 * time.Hour)
	c.set(h60.Add(time.Hour))
	mustIngest(t, s, trafficHour(h60), h60.Add(time.Hour))
	// At 63:00 hours 3..59 and 61 are missing; 62 is pending.
	c.set(base.Add(63 * time.Hour))
	st, err := s.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Missing != 57+1 || st.Sources[0].Stored != 4 {
		t.Fatalf("status %+v", st)
	}
	// Long after: the window starts at the first hour inside Retention, so
	// hours past Retention never count, and the gap before the oldest
	// stored hour inside the window (h60) does.
	now := base.Add(Retention + 2*time.Hour)
	c.set(now)
	st, err = s.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	windowStart := now.Add(-Retention).Truncate(time.Hour).Add(time.Hour)
	lastDue := now.Add(-PendingGrace).Truncate(time.Hour).Add(-time.Hour)
	// Every window hour except the stored h60.
	want := int(lastDue.Sub(windowStart) / time.Hour)
	if len(st.Sources) != 1 || st.Sources[0].Stored != 1 || st.Missing != want {
		t.Fatalf("status %+v, want %d missing", st, want)
	}
}

// TestHourRowsRecordMatchesRows: the hour record and its rows come from
// one read transaction, so the row count matches the rows returned.
func TestHourRowsRecordMatchesRows(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	ctx := context.Background()
	mustIngest(t, s, trafficHour(base, traffic(intA, extA, 1, base), traffic(intA, extB, 1, base)), base.Add(time.Hour))
	mustIngest(t, s, trafficHour(base, traffic(intA, extA, 1, base)), base.Add(time.Hour+time.Minute))
	info, rows, ok, err := s.HourRows(ctx, device, netdevcontract.FWLogTraffic, base)
	if err != nil || !ok || info.Rows != len(rows) || len(rows) != 1 {
		t.Fatalf("info %+v rows %+v ok %v err %v", info, rows, ok, err)
	}
}

// TestPruneCountsOverdueAtRunStart: an hour that crosses the 7-day boundary
// while the job runs is not overdue; the count uses the same time as the
// reduction, so no spurious "retention overdue" episode starts.
func TestPruneCountsOverdueAtRunStart(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	mustIngest(t, s, trafficHour(base, traffic(intA, extA, 1, base)), base.Add(time.Hour))
	mustIngest(t, s, threatHour(base, threat(extA, intA, 9, "alert", "critical", base)), base.Add(time.Hour))
	// The run starts one second before the hour is due for reduction and
	// every clock read advances one second.
	c.set(base.Add(FullAddressAge - time.Second))
	c.mu.Lock()
	c.step = time.Second
	c.mu.Unlock()
	rep, err := s.Prune(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.HoursReduced != 0 || rep.EpisodesReduced != 0 || rep.Overdue != 0 || rep.OverdueStarted || rep.OldestOverdue != 0 {
		t.Fatalf("report %+v", rep)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM fwlog_job_state`); n != 0 {
		t.Fatalf("overdue state written: %d", n)
	}
}

// TestOldestOverdueCountsEpisodes: an overdue threat episode alone sets
// OldestOverdue.
func TestOldestOverdueCountsEpisodes(t *testing.T) {
	c := &clock{t: base.Add(2 * time.Hour)}
	s := openTest(t, c)
	ctx := context.Background()
	now := base.Add(20 * 24 * time.Hour)
	// An unreduced episode 3 days past FullAddressAge and no hour record.
	last := now.Add(-FullAddressAge - 3*24*time.Hour)
	if _, err := s.db.Exec(`INSERT INTO fwlog_threat_episodes VALUES (1, ?, ?, 0, ?, ?, 0)`, intA, extA, last.Unix(), last.Unix()); err != nil {
		t.Fatal(err)
	}
	c.set(now)
	rep, err := s.finishPrune(ctx, now, PruneReport{})
	if err != nil || rep.Overdue != 1 || rep.OldestOverdue != 3*24*time.Hour {
		t.Fatalf("report %+v %v", rep, err)
	}
	// An expired episode: overdue since its last hour plus Retention.
	exp := now.Add(-Retention - 5*24*time.Hour)
	if _, err := s.db.Exec(`INSERT INTO fwlog_threat_episodes VALUES (2, ?, ?, 1, ?, ?, 0)`, intA, "8.8.8.0/24", exp.Unix(), exp.Unix()); err != nil {
		t.Fatal(err)
	}
	rep, err = s.finishPrune(ctx, now, PruneReport{})
	if err != nil || rep.Overdue != 2 || rep.OldestOverdue != 5*24*time.Hour {
		t.Fatalf("report %+v %v", rep, err)
	}
}
