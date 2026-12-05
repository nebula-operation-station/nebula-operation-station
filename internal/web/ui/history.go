// SPDX-License-Identifier: AGPL-3.0-or-later

package ui

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"

	"github.com/nebula-operation-station/nebula-operation-station/internal/auditlog"
	"github.com/nebula-operation-station/nebula-operation-station/internal/events"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

// History (M10-1): the executor's signed events, verified here with the
// key the executor reports, and the server's own audit lines.

// EventSource reads the executor's event chain.
type EventSource interface {
	ListEvents(ctx context.Context, in *pb.ListEventsRequest, opts ...grpc.CallOption) (*pb.ListEventsResponse, error)
}

// AuditStore lists the server's audit lines (internal/auditlog.Store).
type AuditStore interface {
	List(ctx context.Context, before int64, limit int, kind string) ([]auditlog.Entry, error)
	VerifyHead(ctx context.Context) (int, []byte, error)
}

const historyPage = 100

var kindRe = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// maxHistoryKinds bounds the event kinds offered as filter chips; a kind
// beyond it stays reachable through the free-text field.
const maxHistoryKinds = 40

// kindSet collects the event kinds seen on the page for the filter chips.
// Only kinds that pass kindRe are kept (event and audit text is untrusted
// here), at most maxHistoryKinds of them.
type kindSet map[string]bool

func (s kindSet) add(k string) {
	if len(s) < maxHistoryKinds && kindRe.MatchString(k) {
		s[k] = true
	}
}

func (s kindSet) sorted() []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type historyRow struct {
	Seq int64
	// At is the time of the line; RawTime is the event's time text when it
	// does not parse as RFC 3339 (shown as it is, never as a machine time
	// in the short form).
	At                        time.Time
	RawTime, Kind, User, Text string
}

// maxEventTimeText bounds the time text of an executor event shown when it
// does not parse.
const maxEventTimeText = 64

// eventTime parses an executor event time (RFC 3339 with nanoseconds). A
// value that does not parse is returned as text, capped and valid UTF-8.
func eventTime(s string) (time.Time, string) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, ""
	}
	s = strings.ToValidUTF8(s, "�")
	if len(s) > maxEventTimeText {
		s = strings.ToValidUTF8(s[:maxEventTimeText], "") + "…"
	}
	return time.Time{}, s
}

type historyData struct {
	EventsUnavailable bool
	EventsVerified    bool
	EventsError       string
	Fingerprint       string
	EventsHead        int64
	// KeyChanges counts how often the event key changed (restores onto a
	// new machine).
	KeyChanges       int
	Events           []historyRow
	Audit            []historyRow
	AuditUnavailable bool
	Chain            string
	Kind             string
	// Kinds are the event kinds on this page (and the selected one),
	// offered as filter chips; each chip links to ?kind=<kind>.
	Kinds []string
	Older int64
}

func attrsText(m map[string]string, skip ...string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		skipped := false
		for _, s := range skip {
			skipped = skipped || k == s
		}
		if !skipped {
			parts = append(parts, k+"="+m[k])
		}
	}
	return strings.Join(parts, " ")
}

func (h *Handler) handleHistory(w http.ResponseWriter, r *http.Request) {
	if h.events == nil && h.auditLog == nil {
		h.render(w, r, pageData{Title: "History", Active: "history", Content: "empty"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), operationsCallTimeout)
	defer cancel()
	d := &historyData{}
	kinds := kindSet{}
	if k := r.URL.Query().Get("kind"); kindRe.MatchString(k) {
		d.Kind = k
		kinds.add(k)
	}
	var before int64
	if b, err := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64); err == nil && b > 0 {
		before = b
	}
	if h.events != nil && before == 0 {
		resp, err := h.events.ListEvents(ctx, &pb.ListEventsRequest{Newest: true, Limit: historyPage})
		if err != nil {
			// This includes the executor refusing a chain with an unknown
			// signature algorithm (DataLoss, spec 03 v32-03-01): the page
			// never shows such a chain as verified.
			h.log.Error("list executor events", "error", err)
			d.EventsUnavailable = true
		} else {
			pub := ed25519.PublicKey(resp.GetPublicKey())
			d.Fingerprint, d.EventsHead = events.Fingerprint(pub), resp.GetHeadSeq()
			// The ListEvents messages carry no signature algorithm, so Alg
			// stays empty (ed25519); the executor refuses a chain with any
			// other identifier (DataLoss above) instead of sending it.
			var recs []events.Record
			for _, e := range resp.GetEvents() {
				recs = append(recs, events.Record{Seq: e.GetSeq(), Body: e.GetBody(), PrevHash: e.GetPrevHash(), Hash: e.GetHash(), Sig: e.GetSignature()})
			}
			var keys []events.Key
			for _, k := range resp.GetKeys() {
				keys = append(keys, events.Key{FirstSeq: k.GetFirstSeq(), PublicKey: k.GetPublicKey()})
			}
			if len(keys) > 1 {
				d.KeyChanges = len(keys) - 1
			}
			if err := events.VerifyKeys(events.KeysOr(keys, pub), recs, nil); err != nil {
				d.EventsError = err.Error()
			} else {
				d.EventsVerified = true
			}
			for i := len(recs) - 1; i >= 0; i-- {
				var b events.Body
				if err := json.Unmarshal(recs[i].Body, &b); err != nil {
					continue
				}
				kinds.add(b.Kind)
				if d.Kind != "" && b.Kind != d.Kind {
					continue
				}
				at, raw := eventTime(b.Time)
				d.Events = append(d.Events, historyRow{Seq: recs[i].Seq, At: at, RawTime: raw, Kind: b.Kind, Text: attrsText(b.Attrs, "level")})
			}
		}
	}
	if h.auditLog != nil {
		list, err := h.auditLog.List(ctx, before, historyPage, d.Kind)
		if err != nil {
			h.log.Error("list audit log", "error", err)
			d.AuditUnavailable = true
		}
		chained := false
		for _, e := range list {
			chained = chained || e.Chained
			kinds.add(e.Kind)
			d.Audit = append(d.Audit, historyRow{Seq: e.Seq, At: e.At, Kind: e.Kind, User: e.User,
				Text: attrsText(e.Attrs, "user")})
		}
		if d.Kind != "" {
			// The other kinds stay offered as chips while one is
			// selected: read the newest unfiltered page for their names.
			// Display only; an error just leaves fewer chips.
			if all, err := h.auditLog.List(ctx, 0, historyPage, ""); err == nil {
				for _, e := range all {
					kinds.add(e.Kind)
				}
			}
		}
		if len(list) == historyPage {
			d.Older = list[len(list)-1].Seq
		}
		if chained {
			if n, head, err := h.auditLog.VerifyHead(ctx); err != nil {
				d.Chain = "hash chain broken: " + err.Error()
			} else {
				// The head hash lets an operator notice a chain rewritten
				// from the start: note it down elsewhere and compare.
				d.Chain = "hash chain intact (" + strconv.Itoa(n) + " chained lines, head " + hex.EncodeToString(head) + ")"
			}
		}
	}
	d.Kinds = kinds.sorted()
	h.render(w, r, pageData{Title: "History", Active: "history", Content: "history", History: d})
}
