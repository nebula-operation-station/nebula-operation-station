// SPDX-License-Identifier: AGPL-3.0-or-later

package notify

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

type netsecClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *netsecClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *netsecClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

var netsecHour = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func criticalThreat() ThreatCritical {
	return ThreatCritical{DeviceID: "fw-1", Hour: netsecHour, ThreatID: 40001, ThreatName: "Evil\nBackdoor\x1b[2J",
		Severity: "critical", Action: "alert", Direction: "server-to-client", Zone: "trust"}
}

// sendable is a gate whose events count as loggable, as they will once the
// notification log has the netsec.threat_critical code.
func sendable(rec *recorder, c *netsecClock) *NetsecGate {
	return &NetsecGate{Notifier: NewWithSenders(quiet(), nil, rec), Now: c.now, logged: func(Event) bool { return true }}
}

func TestThreatCriticalCarriesStructuredFieldsOnly(t *testing.T) {
	e := threatEvent(criticalThreat()).cleaned()
	text := e.Title() + "\n" + e.Text()
	for _, want := range []string{"40001", "critical", "alert", "server-to-client", "internal endpoint in zone trust", "fw-1",
		"2026-12-01 09:00 UTC", "report only", "Evil Backdoor"} {
		if !strings.Contains(text, want) {
			t.Errorf("message lacks %q:\n%s", want, text)
		}
	}
	if strings.ContainsAny(e.Reason, "\n\x1b") {
		t.Fatalf("vendor text not escaped: %q", e.Reason)
	}
	if e.Kind != netsecThreatCriticalKind {
		t.Fatalf("kind %q", e.Kind)
	}
	// A maximal vendor name and labels never push the fields out.
	long := criticalThreat()
	long.ThreatName = strings.Repeat("N", 255)
	long.Zone = strings.Repeat("z", 255)
	long.DeviceID = strings.Repeat("d", 63)
	if r := threatEvent(long).cleaned().Reason; !strings.Contains(r, "log hour 2026-12-01 09:00 UTC") {
		t.Fatalf("fields cut: %q", r)
	}
	// A managed-host or IPAM label replaces the zone text.
	th := criticalThreat()
	th.EndpointLabel = "nas"
	if got := endpointText(th); got != "nas" {
		t.Fatalf("label %q", got)
	}
}

func TestThreatCriticalIsNotSentWithoutALogCode(t *testing.T) {
	rec := &recorder{}
	c := &netsecClock{t: netsecHour.Add(2 * time.Hour)}
	g := &NetsecGate{Notifier: NewWithSenders(quiet(), nil, rec), Now: c.now}
	if loggable(threatEvent(criticalThreat())) {
		t.Fatal("the notification log has the code now: rename netsecThreatCriticalKind to KindNetsecThreatCritical " +
			"and replace this test with one that the event is sent and logged")
	}
	if g.ThreatCritical(context.Background(), criticalThreat()) || len(rec.events) != 0 {
		t.Fatal("sent an event the notification log cannot record")
	}
	c.add(time.Hour)
	g.Flush(context.Background())
	if len(rec.events) != 1 || !strings.Contains(rec.events[0].Text(), "1 not sent (no notification log code") {
		t.Fatalf("not counted in the digest: %+v", rec.events)
	}
	if !loggable(rec.events[0]) {
		t.Fatal("the digest itself must be loggable")
	}
}

func TestThreatCriticalRuleRefusesLowerSeverityAndBlockedActions(t *testing.T) {
	rec := &recorder{}
	g := sendable(rec, &netsecClock{t: netsecHour})
	for _, mod := range []func(*ThreatCritical){
		func(t *ThreatCritical) { t.Severity = "high" },
		func(t *ThreatCritical) { t.Action = "drop" },
		func(t *ThreatCritical) { t.Action = "deny" },
		func(t *ThreatCritical) { t.Action = "reset-both" },
	} {
		th := criticalThreat()
		mod(&th)
		if g.ThreatCritical(context.Background(), th) {
			t.Fatalf("sent %+v", th)
		}
	}
	th := criticalThreat()
	th.Action = "allow"
	if !g.ThreatCritical(context.Background(), th) {
		t.Fatal("allow not sent")
	}
	if len(rec.events) != 1 {
		t.Fatalf("events %d", len(rec.events))
	}
}

func TestNetsecRateLimitCountsIntoHourlyDigest(t *testing.T) {
	rec := &recorder{}
	c := &netsecClock{t: netsecHour.Add(10 * time.Minute)}
	g := sendable(rec, c)
	ctx := context.Background()
	sent := 0
	for range NetsecMaxPerHour + 3 {
		if g.ThreatCritical(ctx, criticalThreat()) {
			sent++
		}
	}
	g.CountCapped(ctx, 2)
	if sent != NetsecMaxPerHour || len(rec.events) != NetsecMaxPerHour {
		t.Fatalf("sent %d, events %d", sent, len(rec.events))
	}
	// Within the hour nothing more goes out.
	g.Flush(ctx)
	if len(rec.events) != NetsecMaxPerHour {
		t.Fatal("digest before the hour ended")
	}
	c.add(time.Hour)
	g.Flush(ctx)
	if len(rec.events) != NetsecMaxPerHour+1 {
		t.Fatalf("events %d, want the digest", len(rec.events))
	}
	d := rec.events[len(rec.events)-1]
	if d.Kind != KindNetsecDigest {
		t.Fatalf("kind %q", d.Kind)
	}
	text := d.Text()
	if !strings.Contains(text, "3 not sent (rate limit of 10 per hour)") || !strings.Contains(text, "2 not deduplicated, cap reached") {
		t.Fatalf("digest:\n%s", text)
	}
	// The digest is sent once; the new hour starts with a fresh limit.
	g.Flush(ctx)
	if len(rec.events) != NetsecMaxPerHour+1 {
		t.Fatal("digest sent twice")
	}
	if !g.ThreatCritical(ctx, criticalThreat()) {
		t.Fatal("new hour still limited")
	}
}

func TestNetsecGateWithoutProvidersSendsNothing(t *testing.T) {
	g := &NetsecGate{Notifier: NewWithSenders(quiet(), nil)}
	if g.ThreatCritical(context.Background(), criticalThreat()) {
		t.Fatal("sent without a provider")
	}
	g.CountCapped(context.Background(), 1)
	g.Flush(context.Background())
}
