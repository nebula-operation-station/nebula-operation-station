// SPDX-License-Identifier: AGPL-3.0-or-later

package notify

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Network security events (spec 13 v31-13-02, ADR 0012 D6 and Q8; NS-13).
// A message only informs: nothing here changes a device, an EDL or any
// other state, and nothing can trigger an execution.

// netsecThreatCriticalKind is the event kind of a threat log aggregate with
// action allow or alert and severity critical whose dedupe episode just
// opened.
//
// It is deliberately not a Kind constant yet: spec 13 requires the
// notification log to store every netsec event, and the log has no code for
// this kind (internal/notifylog and its server.db CHECK constraint, outside
// NS-13's paths). Until a follow-up adds the code and maps it in logEntry,
// NetsecGate refuses to send an event the log cannot record and counts it in
// the digest instead, so nothing is sent unlogged and nothing is silent. The
// follow-up then renames this to KindNetsecThreatCritical, which
// TestEveryNotifyKindHasLogCode will check.
const netsecThreatCriticalKind = "netsec.threat_critical"

// KindNetsecDigest is the hourly digest of netsec events over the rate
// limit, without a dedupe row or not yet loggable. Counts only; the log
// stores it with the shared digest code.
const KindNetsecDigest = "netsec.digest"

// Rate limit of the netsec events (ADR 0011 D9, spec 03 v31-03-05).
const (
	// NetsecMaxPerHour is the number of netsec messages sent per hour;
	// the rest are counted for the digest, never queued.
	NetsecMaxPerHour = 10
	// NetsecRateWindow is the window NetsecMaxPerHour applies to and the
	// digest period. Windows are aligned to the UTC hour.
	NetsecRateWindow = time.Hour
	// maxNetsecLabel bounds the endpoint label and zone text.
	maxNetsecLabel = 64
	// maxNetsecThreatName bounds the vendor threat name in a message.
	maxNetsecThreatName = 100
)

// ThreatCritical is one netsec.threat_critical message. It has structured
// fields only and no field for an address: the external address is shown
// only inside NOS, and the internal endpoint is named by EndpointLabel.
type ThreatCritical struct {
	// DeviceID is the firewall the log came from.
	DeviceID string
	// Hour is the UTC log hour.
	Hour     time.Time
	ThreatID uint64
	// ThreatName is vendor text; it is escaped like all untrusted text.
	ThreatName string
	Severity   string
	Action     string
	Direction  string
	// EndpointLabel is the label of a managed host or IPAM asset. Leave it
	// empty for any other endpoint; Zone then names it.
	EndpointLabel string
	// Zone is the firewall zone of the internal endpoint.
	Zone string
}

// notifiesThreat is the spec 13 rule: action allow or alert, severity
// critical. Anything else never sends a message.
func notifiesThreat(t ThreatCritical) bool {
	return t.Severity == "critical" && (t.Action == "allow" || t.Action == "alert")
}

// endpointText names the internal endpoint: the managed-host or IPAM label,
// otherwise "internal endpoint in zone X". Observed device names are never
// used (they can name a person).
func endpointText(t ThreatCritical) string {
	if l := strings.TrimSpace(t.EndpointLabel); l != "" {
		return clean(l, maxNetsecLabel)
	}
	if z := strings.TrimSpace(t.Zone); z != "" {
		return "internal endpoint in zone " + clean(z, maxNetsecLabel)
	}
	return "internal endpoint"
}

// threatEvent builds the message of t.
func threatEvent(t ThreatCritical) Event {
	name := clean(t.ThreatName, maxNetsecThreatName)
	if name == "" {
		name = "(no name)"
	}
	dir := t.Direction
	if dir == "" {
		dir = "unknown"
	}
	// The structured fields come first and the vendor name last, so the
	// Reason limit (maxField) can only shorten the name.
	reason := fmt.Sprintf("Threat %s, severity %s, action %s, direction %s, at %s, firewall %s, log hour %s. Name: %s",
		strconv.FormatUint(t.ThreatID, 10), t.Severity, t.Action, dir, endpointText(t), clean(t.DeviceID, 64),
		t.Hour.UTC().Format("2006-01-02 15:00 UTC"), name)
	// The title says it is a report only: nothing was changed or blocked.
	title := "Nebula: critical threat allowed by the firewall (report only)"
	if t.Action == "alert" {
		title = "Nebula: critical threat alerted, not blocked (report only)"
	}
	return Event{Kind: netsecThreatCriticalKind, Host: t.DeviceID, State: "CRITICAL", Reason: reason, title: title, Time: t.Hour}
}

// loggable reports whether the notification log has a code for e.
func loggable(e Event) bool {
	_, _, ok := logEntry(e)
	return ok
}

// NetsecGate sends netsec events under the ADR 0011 D9 rate limit: at most
// NetsecMaxPerHour messages per UTC hour; the rest, matches that got no
// dedupe row because a cap was reached, and events the notification log has
// no code for are counted and sent as one digest with counts only when the
// hour has passed. Nothing is queued. Counts live in memory: a restart
// loses at most one hour of digest counts.
type NetsecGate struct {
	Notifier *Notifier
	// Now is the injected clock; nil means time.Now.
	Now func() time.Time
	// logged decides whether an event may be sent; nil means it has a
	// notification log code. Tests replace it.
	logged func(Event) bool

	mu        sync.Mutex
	window    time.Time
	sent      int
	overLimit int
	capped    int
	unlogged  int
}

func (g *NetsecGate) now() time.Time {
	if g.Now == nil {
		return time.Now()
	}
	return g.Now()
}

func (g *NetsecGate) canLog(e Event) bool {
	if g.logged != nil {
		return g.logged(e)
	}
	return loggable(e)
}

// roll starts a new window when the hour changed and returns the digest of
// the window that ended, if it has counts. Callers hold g.mu.
func (g *NetsecGate) roll(now time.Time) (Event, bool) {
	w := now.UTC().Truncate(NetsecRateWindow)
	if w.Equal(g.window) {
		return Event{}, false
	}
	ev, ok := g.digestLocked()
	g.window, g.sent, g.overLimit, g.capped, g.unlogged = w, 0, 0, 0, 0
	return ev, ok
}

// digestLocked builds the digest of the current counts.
func (g *NetsecGate) digestLocked() (Event, bool) {
	if g.overLimit == 0 && g.capped == 0 && g.unlogged == 0 {
		return Event{}, false
	}
	var b strings.Builder
	b.WriteString("Nebula: network security digest\n")
	b.WriteString("Hour: " + g.window.Format("2006-01-02 15:00 UTC") + "\n")
	if g.overLimit > 0 {
		fmt.Fprintf(&b, "%s: %d not sent (rate limit of %d per hour)\n", netsecThreatCriticalKind, g.overLimit, NetsecMaxPerHour)
	}
	if g.capped > 0 {
		fmt.Fprintf(&b, "%s: %d not deduplicated, cap reached\n", netsecThreatCriticalKind, g.capped)
	}
	if g.unlogged > 0 {
		fmt.Fprintf(&b, "%s: %d not sent (no notification log code in this version)\n", netsecThreatCriticalKind, g.unlogged)
	}
	b.WriteString("Details are in Nebula (network devices, admin only).")
	return Event{Kind: KindNetsecDigest, body: b.String(), title: "Nebula: network security digest", Time: g.window}, true
}

// ThreatCritical sends one netsec.threat_critical message, or counts it for
// the digest when the hour's limit is reached or the notification log
// cannot record it. It reports whether a message was sent. A threat outside
// the spec 13 rule is never sent and never counted.
func (g *NetsecGate) ThreatCritical(ctx context.Context, t ThreatCritical) bool {
	if !notifiesThreat(t) || g.Notifier == nil || !g.Notifier.Enabled() {
		return false
	}
	ev := threatEvent(t)
	g.mu.Lock()
	digest, hasDigest := g.roll(g.now())
	allowed := false
	switch {
	case !g.canLog(ev):
		g.unlogged++
	case g.sent >= NetsecMaxPerHour:
		g.overLimit++
	default:
		g.sent++
		allowed = true
	}
	g.mu.Unlock()
	if hasDigest {
		g.Notifier.Notify(ctx, digest)
	}
	if !allowed {
		return false
	}
	return g.Notifier.Notify(ctx, ev) > 0
}

// CountCapped counts n critical threats that got no dedupe episode row
// because the episode cap was reached: no per-episode message, a digest
// line "not deduplicated, cap reached".
func (g *NetsecGate) CountCapped(ctx context.Context, n int) {
	if n <= 0 || g.Notifier == nil || !g.Notifier.Enabled() {
		return
	}
	g.mu.Lock()
	digest, hasDigest := g.roll(g.now())
	g.capped += n
	g.mu.Unlock()
	if hasDigest {
		g.Notifier.Notify(ctx, digest)
	}
}

// Flush sends the digest of a window that has ended. Call it hourly.
func (g *NetsecGate) Flush(ctx context.Context) {
	if g.Notifier == nil || !g.Notifier.Enabled() {
		return
	}
	g.mu.Lock()
	digest, hasDigest := g.roll(g.now())
	g.mu.Unlock()
	if hasDigest {
		g.Notifier.Notify(ctx, digest)
	}
}
