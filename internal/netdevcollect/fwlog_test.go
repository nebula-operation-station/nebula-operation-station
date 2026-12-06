// SPDX-License-Identifier: AGPL-3.0-or-later

package netdevcollect

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

const (
	logTraffic = pb.NetDeviceRead_NET_DEVICE_READ_PANOS_LOG_TRAFFIC_HOURLY
	logThreat  = pb.NetDeviceRead_NET_DEVICE_READ_PANOS_LOG_THREAT_HOURLY
)

// logCall is one log read the fake executor saw.
type logCall struct {
	device string
	read   pb.NetDeviceRead
	hour   time.Time
	at     time.Time
}

// fakeLogs answers log reads with a valid hour, or fails while failUntil is
// in the future. It shares the in-flight counters of the fake client, so a
// device's config and log reads count together.
type fakeLogs struct {
	c *fakeClient

	mu        sync.Mutex
	calls     []logCall
	failUntil time.Time
	respond   func(in *pb.ReadNetDeviceRequest) *pb.ReadNetDeviceResponse
}

func (f *fakeLogs) ReadNetDevice(ctx context.Context, in *pb.ReadNetDeviceRequest, _ ...grpc.CallOption) (*pb.ReadNetDeviceResponse, error) {
	now := f.c.clock.Now()
	f.c.mu.Lock()
	f.c.inflight[in.GetDeviceId()]++
	f.c.maxInflight[in.GetDeviceId()] = max(f.c.maxInflight[in.GetDeviceId()], f.c.inflight[in.GetDeviceId()])
	f.c.mu.Unlock()
	defer func() {
		f.c.mu.Lock()
		f.c.inflight[in.GetDeviceId()]--
		f.c.mu.Unlock()
	}()
	f.mu.Lock()
	f.calls = append(f.calls, logCall{device: in.GetDeviceId(), read: in.GetRead(), hour: time.Unix(in.GetHourUnix(), 0).UTC(), at: now})
	fail, respond := now.Before(f.failUntil), f.respond
	f.mu.Unlock()
	if fail {
		return nil, errors.New("executor unavailable " + payloadMarker)
	}
	if respond != nil {
		return respond(in), nil
	}
	return logResponse(in, 5), nil
}

func (f *fakeLogs) callsOf(read pb.NetDeviceRead) []logCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []logCall
	for _, c := range f.calls {
		if c.read == read {
			out = append(out, c)
		}
	}
	return out
}

func pbLogHour(hourUnix int64, read pb.NetDeviceRead) *pb.NetDevFWLogHour {
	h := &pb.NetDevFWLogHour{HourUnix: hourUnix, PagesRead: 1, RecordsRead: 1}
	set := func(v string) *pb.NetDevFWLogAttrSet { return &pb.NetDevFWLogAttrSet{Values: []string{v}} }
	if read == logTraffic {
		h.Traffic = []*pb.NetDevFWTrafficAggregate{{Src: "192.168.1.10", Dst: "8.8.8.8", Protocol: "tcp", DstPort: 443,
			Action: "allow", RuleUuid: "0b6b2f4e-1111-4222-8333-944445555666", Sessions: 2, Bytes: 300,
			FirstSeenUnix: hourUnix + 60, LastSeenUnix: hourUnix + 120, RuleNames: set("web"), Applications: set("ssl"),
			SrcZones: set("trust"), DstZones: set("untrust")}}
	} else {
		h.Threats = []*pb.NetDevFWThreatAggregate{{Src: "8.8.8.8", Dst: "192.168.1.10", ThreatId: 40001, Action: "alert",
			Sessions: 1, Bytes: 10, FirstSeenUnix: hourUnix + 60, LastSeenUnix: hourUnix + 60, RuleNames: set("web"),
			Applications: set("ssl"), SrcZones: set("untrust"), DstZones: set("trust"), ThreatNames: set("Bad"),
			Severities: []string{"critical"}, Directions: []string{"server-to-client"}}}
	}
	return h
}

func logResponse(in *pb.ReadNetDeviceRequest, gen uint64) *pb.ReadNetDeviceResponse {
	resp := &pb.ReadNetDeviceResponse{DeviceId: in.GetDeviceId(), TrustGeneration: gen}
	h := pbLogHour(in.GetHourUnix(), in.GetRead())
	if in.GetRead() == logTraffic {
		resp.Payload = &pb.ReadNetDeviceResponse_PanosLogTrafficHourly{PanosLogTrafficHourly: h}
	} else {
		resp.Payload = &pb.ReadNetDeviceResponse_PanosLogThreatHourly{PanosLogThreatHourly: h}
	}
	return resp
}

func logDevice(id string) *pb.NetDeviceInfo {
	d := panosDevice(id)
	d.LogCredentialVersion = 1
	return d
}

func newLogPoller(devices ...*pb.NetDeviceInfo) (*Poller, *fakeLogs, *fakeSpool, *fakeClock) {
	clock := newClock()
	c := newFakeClient(clock, devices...)
	logs := &fakeLogs{c: c}
	s := &fakeSpool{}
	p := newTestPoller(c, s, clock, constRand(0.5))
	p.Logs = logs
	return p, logs, s, clock
}

func logWrites(s *fakeSpool, read string) []netdevcontract.FWLogHour {
	var out []netdevcontract.FWLogHour
	for _, w := range s.all() {
		if w.read != read {
			continue
		}
		h, err := DecodeFWLogHour(w.payload)
		if err != nil {
			panic(err)
		}
		out = append(out, h)
	}
	return out
}

func TestLogReadsRunOncePerCompletedHourWithDelay(t *testing.T) {
	p, logs, s, clock := newLogPoller(logDevice("fw-1"))
	// 08:00: the last ended hour is 07:00, read at 07:00 + 1 h + 10 min +
	// 5 min jitter (rand 0.5) = 08:15.
	cycle(t, p)
	if n := len(logs.callsOf(logTraffic)); n != 0 {
		t.Fatalf("read before the delay: %d", n)
	}
	for range 24 * 60 {
		clock.Advance(time.Minute)
		cycle(t, p)
	}
	for _, read := range []pb.NetDeviceRead{logTraffic, logThreat} {
		calls := logs.callsOf(read)
		if len(calls) != 24 {
			t.Fatalf("%v: %d reads in 24 h, want 24", read, len(calls))
		}
		for i, c := range calls {
			want := pollStart.Add(time.Duration(i-1) * time.Hour)
			if !c.hour.Equal(want) {
				t.Fatalf("%v read %d: hour %v, want %v", read, i, c.hour, want)
			}
			if earliest := c.hour.Add(time.Hour + FWLogReadDelay); c.at.Before(earliest) {
				t.Fatalf("hour %v read at %v, before %v", c.hour, c.at, earliest)
			}
			if i > 0 && c.at.Sub(calls[i-1].at) < MinReadInterval {
				t.Fatalf("reads %v apart, under the floor", c.at.Sub(calls[i-1].at))
			}
		}
	}
	tr := logWrites(s, ReadPANOSLogTraffic)
	th := logWrites(s, ReadPANOSLogThreat)
	if len(tr) != 24 || len(th) != 24 || tr[0].DeviceID != "fw-1" || tr[0].Type != netdevcontract.FWLogTraffic ||
		len(th[0].Threats) != 1 {
		t.Fatalf("spooled %d/%d", len(tr), len(th))
	}
	logs.c.mu.Lock()
	inflight := logs.c.maxInflight["fw-1"]
	logs.c.mu.Unlock()
	if inflight > 1 {
		t.Fatal("more than one request in flight for the device")
	}
}

func TestLogReadsOnlyForPANOSWithLogKeyAndWhenEnabled(t *testing.T) {
	noKey := panosDevice("fw-2")
	p, logs, _, clock := newLogPoller(cbsDevice("sw-1"), noKey)
	clock.Advance(30 * time.Minute)
	cycle(t, p)
	if len(logs.calls) != 0 {
		t.Fatalf("log reads for devices without a log key: %+v", logs.calls)
	}
	// Disabled: no FWLogClient, no log reads.
	p2, logs2, _, clock2 := newLogPoller(logDevice("fw-3"))
	p2.Logs = nil
	clock2.Advance(30 * time.Minute)
	cycle(t, p2)
	if len(logs2.calls) != 0 {
		t.Fatal("log reads without a log client")
	}
}

func TestLogReadFailureRetriesSameHourThenCatchesUp(t *testing.T) {
	p, logs, s, clock := newLogPoller(logDevice("fw-1"))
	logs.failUntil = pollStart.Add(3 * time.Hour)
	for range 8 * 60 {
		clock.Advance(time.Minute)
		cycle(t, p)
	}
	calls := logs.callsOf(logTraffic)
	var okHours []time.Time
	for _, c := range calls {
		if !c.at.Before(logs.failUntil) {
			okHours = append(okHours, c.hour)
		}
	}
	// Every failed attempt asked for 07:00 again; then 07:00..14:00 follow
	// in order without a gap.
	for _, c := range calls {
		if c.at.Before(logs.failUntil) && !c.hour.Equal(pollStart.Add(-time.Hour)) {
			t.Fatalf("failed attempts moved on to %v", c.hour)
		}
	}
	for i, h := range okHours {
		if want := pollStart.Add(time.Duration(i-1) * time.Hour); !h.Equal(want) {
			t.Fatalf("catch-up hour %d is %v, want %v (%v)", i, h, want, okHours)
		}
	}
	if len(okHours) < 7 {
		t.Fatalf("caught up only %d hours: %v", len(okHours), okHours)
	}
	for i := 1; i < len(calls); i++ {
		if calls[i].at.Sub(calls[i-1].at) < MinReadInterval {
			t.Fatalf("reads %v apart", calls[i].at.Sub(calls[i-1].at))
		}
	}
	if n := len(logWrites(s, ReadPANOSLogTraffic)); n != len(okHours) {
		t.Fatalf("spooled %d, read %d", n, len(okHours))
	}
}

// TestBudgetExhaustedHourIsNeverReReadAutomatically: an hour the executor
// returns incomplete with budget_exhausted is spooled as is and asked for
// exactly once; neither the hourly schedule, the catch-up nor the retry logic
// reads it again (spec 07 v34-07-01).
func TestBudgetExhaustedHourIsNeverReReadAutomatically(t *testing.T) {
	p, logs, s, clock := newLogPoller(logDevice("fw-1"))
	logs.respond = func(in *pb.ReadNetDeviceRequest) *pb.ReadNetDeviceResponse {
		resp := logResponse(in, 5)
		resp.Incomplete = true
		if h := resp.GetPanosLogTrafficHourly(); h != nil {
			h.Reasons = []pb.NetDevFWLogReason{pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_BUDGET_EXHAUSTED}
		} else {
			resp.GetPanosLogThreatHourly().Reasons = []pb.NetDevFWLogReason{pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_BUDGET_EXHAUSTED}
		}
		return resp
	}
	for range 6 * 60 {
		clock.Advance(time.Minute)
		cycle(t, p)
	}
	seen := map[time.Time]int{}
	for _, c := range logs.callsOf(logTraffic) {
		seen[c.hour]++
	}
	for h, n := range seen {
		if n != 1 {
			t.Fatalf("hour %v read %d times", h, n)
		}
	}
	tr := logWrites(s, ReadPANOSLogTraffic)
	if len(tr) == 0 || len(tr) != len(seen) {
		t.Fatalf("spooled %d hours, read %d", len(tr), len(seen))
	}
	for _, h := range tr {
		if !h.Incomplete() || !slices.Equal(h.Reasons, []netdevcontract.FWLogReason{netdevcontract.FWLogReasonBudgetExhausted}) {
			t.Fatalf("spooled hour %v reasons %v", h.Hour, h.Reasons)
		}
	}
}

func TestLogReadsBehindTheCatchUpWindowAreSkipped(t *testing.T) {
	p, logs, _, clock := newLogPoller(logDevice("fw-1"))
	logs.failUntil = pollStart.Add(FWLogMaxCatchUp + 5*time.Hour)
	for range int((FWLogMaxCatchUp + 6*time.Hour) / (5 * time.Minute)) {
		clock.Advance(5 * time.Minute)
		cycle(t, p)
	}
	calls := logs.callsOf(logTraffic)
	var first *logCall
	for i := range calls {
		if !calls[i].at.Before(logs.failUntil) {
			first = &calls[i]
			break
		}
	}
	if first == nil {
		t.Fatal("no read after the outage")
	}
	lastEnded := first.at.Truncate(time.Hour).Add(-time.Hour)
	if first.hour.Before(lastEnded.Add(-FWLogMaxCatchUp)) {
		t.Fatalf("read hour %v, older than the catch-up window", first.hour)
	}
	if first.hour.Equal(pollStart.Add(-time.Hour)) {
		t.Fatal("never skipped the hours behind the window")
	}
}

func TestBadLogResponsesAreNotSpooled(t *testing.T) {
	cases := map[string]func(in *pb.ReadNetDeviceRequest) *pb.ReadNetDeviceResponse{
		"wrong hour": func(in *pb.ReadNetDeviceRequest) *pb.ReadNetDeviceResponse {
			r := logResponse(in, 5)
			if h := r.GetPanosLogTrafficHourly(); h != nil {
				h.HourUnix -= 3600
			} else {
				r.GetPanosLogThreatHourly().HourUnix -= 3600
			}
			return r
		},
		"wrong payload": func(in *pb.ReadNetDeviceRequest) *pb.ReadNetDeviceResponse {
			other := &pb.ReadNetDeviceRequest{DeviceId: in.GetDeviceId(), Read: logTraffic, HourUnix: in.GetHourUnix()}
			if in.GetRead() == logTraffic {
				other.Read = logThreat
			}
			return logResponse(other, 5)
		},
		"wrong generation": func(in *pb.ReadNetDeviceRequest) *pb.ReadNetDeviceResponse { return logResponse(in, 4) },
		"bad address": func(in *pb.ReadNetDeviceRequest) *pb.ReadNetDeviceResponse {
			r := logResponse(in, 5)
			if h := r.GetPanosLogTrafficHourly(); h != nil {
				h.Traffic[0].Src = "fe80::1%eth0"
			} else {
				r.GetPanosLogThreatHourly().Threats[0].Src = "not-an-ip"
			}
			return r
		},
		"time outside hour": func(in *pb.ReadNetDeviceRequest) *pb.ReadNetDeviceResponse {
			r := logResponse(in, 5)
			if h := r.GetPanosLogTrafficHourly(); h != nil {
				h.Traffic[0].LastSeenUnix += 7200
			} else {
				r.GetPanosLogThreatHourly().Threats[0].LastSeenUnix += 7200
			}
			return r
		},
	}
	for name, respond := range cases {
		t.Run(name, func(t *testing.T) {
			p, logs, s, clock := newLogPoller(logDevice("fw-1"))
			logs.respond = respond
			clock.Advance(30 * time.Minute)
			cycle(t, p)
			if len(logs.calls) != 2 {
				t.Fatalf("calls %d", len(logs.calls))
			}
			if n := len(logWrites(s, ReadPANOSLogTraffic)) + len(logWrites(s, ReadPANOSLogThreat)); n != 0 {
				t.Fatalf("spooled %d bad hours", n)
			}
		})
	}
}

func TestDecodeFWLogHourIsStrict(t *testing.T) {
	good, err := fwlogHourFromPB("fw-1", netdevcontract.FWLogTraffic, pbLogHour(pollStart.Unix(), logTraffic))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeFWLogHour(raw); err != nil {
		t.Fatalf("good payload: %v", err)
	}
	for name, payload := range map[string]string{
		"unknown field":  strings.Replace(string(raw), `"device_id"`, `"source_user":"alice","device_id"`, 1),
		"trailing data":  string(raw) + `{}`,
		"not an object":  `[]`,
		"bad hour":       strings.Replace(string(raw), `"hour":"2026-11-10T08:00:00Z"`, `"hour":"2026-11-10T08:30:00Z"`, 1),
		"unknown action": strings.Replace(string(raw), `"action":"allow"`, `"action":"permit"`, 1),
	} {
		if _, err := DecodeFWLogHour([]byte(payload)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// fakeSink is an in-memory FWLogSink.
type fakeSink struct {
	mu    sync.Mutex
	hours []netdevcontract.FWLogHour
	err   error
}

func (f *fakeSink) IngestFWLogHour(_ context.Context, h netdevcontract.FWLogHour, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.hours = append(f.hours, h)
	return nil
}

type fakeDevices map[string]FWLogDevice

func (f fakeDevices) FWLogDevice(_ context.Context, id string) (FWLogDevice, bool, error) {
	d, ok := f[id]
	return d, ok, nil
}

func spoolLogHour(t *testing.T, sp *Spool, device string, gen uint64, read pb.NetDeviceRead, hour time.Time) string {
	t.Helper()
	typ := netdevcontract.FWLogTraffic
	if read == logThreat {
		typ = netdevcontract.FWLogThreat
	}
	h, err := fwlogHourFromPB(device, typ, pbLogHour(hour.Unix(), read))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	name, err := sp.Write(context.Background(), device, fwlogReads[read], gen, false, raw)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func TestFWLogImporterStoresThenConfirms(t *testing.T) {
	sp := newSpool(t)
	sink := &fakeSink{}
	im := &FWLogImporter{Spool: sp, Sink: sink, Devices: fakeDevices{"fw-1": {Family: netdevcontract.FamilyPANOS, TrustGeneration: 5}}}
	spoolLogHour(t, sp, "fw-1", 5, logTraffic, pollStart)
	spoolLogHour(t, sp, "fw-1", 5, logThreat, pollStart)
	// A dataset record in the same spool is not the log importer's.
	other, err := sp.Write(context.Background(), "fw-1", ReadPANOSZones, 5, false, []byte(`{"zones":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := im.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Files != 2 || rep.Imported != 2 || len(sink.hours) != 2 {
		t.Fatalf("report %+v, stored %d", rep, len(sink.hours))
	}
	if files := spoolFiles(t, sp); !slices.Equal(files, []string{other}) {
		t.Fatalf("spool left %v", files)
	}
}

func TestFWLogImporterLeavesFileOnStoreFailure(t *testing.T) {
	sp := newSpool(t)
	sink := &fakeSink{err: errors.New("database is locked")}
	im := &FWLogImporter{Spool: sp, Sink: sink}
	name := spoolLogHour(t, sp, "fw-1", 5, logTraffic, pollStart)
	spoolLogHour(t, sp, "fw-1", 5, logTraffic, pollStart.Add(time.Hour))
	rep, err := im.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Retry != 1 || rep.Imported != 0 || len(spoolFiles(t, sp)) != 2 {
		t.Fatalf("report %+v", rep)
	}
	for _, e := range rep.Errors {
		if strings.Contains(e, "locked") {
			t.Fatalf("store error text in report: %q", e)
		}
	}
	sink.err = nil
	rep, err = im.Run(context.Background())
	if err != nil || rep.Imported != 2 || len(spoolFiles(t, sp)) != 0 {
		t.Fatalf("retry %+v %v", rep, err)
	}
	if !sink.hours[0].Hour.Equal(pollStart) {
		t.Fatalf("order: %v first (%s)", sink.hours[0].Hour, name)
	}
}

// A log hour whose Take fails once must not be lost when a newer hour of the
// same device and read is confirmed in the same pass: the next pass stores
// it instead of discarding it as a replay.
func TestFWLogImporterStoresHourAfterTransientTakeFailure(t *testing.T) {
	sp := newSpool(t)
	sink := &fakeSink{}
	im := &FWLogImporter{Spool: sp, Sink: sink}
	h := spoolLogHour(t, sp, "fw-1", 5, logTraffic, pollStart)
	spoolLogHour(t, sp, "fw-1", 5, logTraffic, pollStart.Add(time.Hour))
	failed := false
	sp.takeHook = func(name string) error {
		if name == h && !failed {
			failed = true
			return errors.New("transient read error")
		}
		return nil
	}
	rep, err := im.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Failed != 1 || rep.Imported != 1 || len(sink.hours) != 1 || !sink.hours[0].Hour.Equal(pollStart.Add(time.Hour)) {
		t.Fatalf("first pass %+v, stored %d", rep, len(sink.hours))
	}
	if files := spoolFiles(t, sp); !slices.Equal(files, []string{h}) {
		t.Fatalf("spool after first pass %v", files)
	}
	rep, err = im.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Imported != 1 || rep.Replayed != 0 || len(sink.hours) != 2 || !sink.hours[1].Hour.Equal(pollStart) {
		t.Fatalf("second pass %+v, stored %d", rep, len(sink.hours))
	}
	if left := spoolFiles(t, sp); len(left) != 0 {
		t.Fatalf("spool after second pass %v", left)
	}
}

// Only the exact name of a confirmed log hour is a replay; it is removed
// with a log line naming the file and the reason.
func TestFWLogImporterLogsDroppedReplay(t *testing.T) {
	sp := newSpool(t)
	var buf strings.Builder
	var mu sync.Mutex
	im := &FWLogImporter{Spool: sp, Sink: &fakeSink{}, Log: slog.New(slog.NewTextHandler(&lockedWriter{mu: &mu, w: &buf}, nil))}
	name := spoolLogHour(t, sp, "fw-1", 5, logTraffic, pollStart)
	tk, err := sp.Take(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(sp.Dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := tk.Confirm(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The same file appears again (a replay of the confirmed record).
	if err := os.WriteFile(filepath.Join(sp.Dir, name), raw, spoolFileMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(sp.Dir, name), spoolFileMode); err != nil {
		t.Fatal(err)
	}
	rep, err := im.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Replayed != 1 || len(spoolFiles(t, sp)) != 0 {
		t.Fatalf("report %+v", rep)
	}
	mu.Lock()
	out := buf.String()
	mu.Unlock()
	if !strings.Contains(out, name) || !strings.Contains(out, "reason=replayed") {
		t.Fatalf("drop not logged with reason: %q", out)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *strings.Builder
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func TestFWLogImporterKeepsFaultyRecords(t *testing.T) {
	devices := fakeDevices{"fw-1": {Family: netdevcontract.FamilyPANOS, TrustGeneration: 5},
		"sw-1": {Family: netdevcontract.FamilyCBS, TrustGeneration: 5}}
	cases := []struct {
		name   string
		write  func(t *testing.T, sp *Spool)
		sink   error
		kept   int
		defer_ int
	}{
		{"invalid payload", func(t *testing.T, sp *Spool) {
			if _, err := sp.Write(context.Background(), "fw-1", ReadPANOSLogTraffic, 5, false, []byte(`{"device_id":"fw-1"}`)); err != nil {
				t.Fatal(err)
			}
		}, nil, 1, 0},
		{"device in payload differs", func(t *testing.T, sp *Spool) {
			h, _ := fwlogHourFromPB("fw-9", netdevcontract.FWLogTraffic, pbLogHour(pollStart.Unix(), logTraffic))
			raw, _ := json.Marshal(h)
			if _, err := sp.Write(context.Background(), "fw-1", ReadPANOSLogTraffic, 5, false, raw); err != nil {
				t.Fatal(err)
			}
		}, nil, 1, 0},
		{"type differs from read", func(t *testing.T, sp *Spool) {
			h, _ := fwlogHourFromPB("fw-1", netdevcontract.FWLogTraffic, pbLogHour(pollStart.Unix(), logTraffic))
			raw, _ := json.Marshal(h)
			if _, err := sp.Write(context.Background(), "fw-1", ReadPANOSLogThreat, 5, false, raw); err != nil {
				t.Fatal(err)
			}
		}, nil, 1, 0},
		{"unknown device", func(t *testing.T, sp *Spool) { spoolLogHour(t, sp, "fw-7", 5, logTraffic, pollStart) }, nil, 1, 0},
		{"switch", func(t *testing.T, sp *Spool) { spoolLogHour(t, sp, "sw-1", 5, logTraffic, pollStart) }, nil, 1, 0},
		{"generation regressed", func(t *testing.T, sp *Spool) { spoolLogHour(t, sp, "fw-1", 4, logTraffic, pollStart) }, nil, 1, 0},
		{"generation ahead waits", func(t *testing.T, sp *Spool) { spoolLogHour(t, sp, "fw-1", 6, logTraffic, pollStart) }, nil, 0, 1},
		{"too old", func(t *testing.T, sp *Spool) { spoolLogHour(t, sp, "fw-1", 5, logTraffic, pollStart) }, ErrFWLogTooOld, 1, 0},
		{"invalid rows", func(t *testing.T, sp *Spool) { spoolLogHour(t, sp, "fw-1", 5, logTraffic, pollStart) }, ErrFWLogInvalid, 1, 0},
		{"hour not ended waits", func(t *testing.T, sp *Spool) { spoolLogHour(t, sp, "fw-1", 5, logTraffic, pollStart) }, ErrFWLogNotEnded, 0, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sp := newSpool(t)
			sink := &fakeSink{err: tc.sink}
			im := &FWLogImporter{Spool: sp, Sink: sink, Devices: devices}
			tc.write(t, sp)
			rep, err := im.Run(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if rep.Kept != tc.kept || rep.Deferred != tc.defer_ || rep.Imported != 0 {
				t.Fatalf("report %+v", rep)
			}
			if left := len(spoolFiles(t, sp)); left != tc.defer_ {
				t.Fatalf("%d files left", left)
			}
		})
	}
}

func TestDatasetImporterLeavesLogHoursAlone(t *testing.T) {
	env := newImportEnv(t)
	a := spoolLogHour(t, env.spool, importPANOS, importGen, logTraffic, pollStart)
	b := spoolLogHour(t, env.spool, importPANOS, importGen, logTraffic, pollStart.Add(time.Hour))
	rep := env.run(t)
	if rep.Files != 0 || rep.Kept != 0 || rep.Pruned != 0 {
		t.Fatalf("dataset importer touched log hours: %+v", rep)
	}
	if files := spoolFiles(t, env.spool); !slices.Equal(files, []string{a, b}) {
		t.Fatalf("spool %v", files)
	}
}
