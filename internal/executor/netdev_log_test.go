// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/prototext"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/panapi"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/schedgrant"
)

// panosTestLogKey is the synthetic log key. It differs from panosTestKey,
// the configuration read key; no test output may contain either.
const panosTestLogKey = "LUFRPT1-synthetic-LOG-only-key-9876543210zyxwvuZYXWVU="

var (
	fwlogTrafficRead = pb.NetDeviceRead_NET_DEVICE_READ_PANOS_LOG_TRAFFIC_HOURLY
	fwlogThreatRead  = pb.NetDeviceRead_NET_DEVICE_READ_PANOS_LOG_THREAT_HOURLY
)

// noFWLogWait makes job polling instant for the test.
func noFWLogWait(t *testing.T) {
	old := fwlogWait
	fwlogWait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	t.Cleanup(func() { fwlogWait = old })
}

// putLogKey stores a log credential envelope of the given purpose at the
// device's log vault entry.
func putLogKey(t *testing.T, ge *netDevGrantEnv, purpose byte, key string) {
	t.Helper()
	dev := ge.device(panosTestDevice)
	value := encodeNetDevCredential(purpose, "nos-log", []byte(key))
	if _, err := ge.svc.vault.PutWithCommit(netDevLogCredRef(dev), value, "admin", func(s executordb.VaultSecret) error {
		return ge.db.PutSecret(s)
	}); err != nil {
		t.Fatal(err)
	}
}

// fwlogFirewall answers log queries from pages: page i of the hour is
// pages[i]; a page past the end is empty. Jobs are numbered page+1.
type fwlogFirewall struct {
	mu sync.Mutex
	// pages holds the entries of each page.
	pages [][]string
	// status overrides the job status per job ID (default FIN).
	status map[uint64]string
	// enqueued records the skip of every query.
	enqueued []string
}

func (f *fwlogFirewall) reply(w http.ResponseWriter, r panosRequest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.form.Get("type") != "log" {
		http.Error(w, "unexpected", http.StatusBadRequest)
		return
	}
	if r.form.Get("action") == "" {
		skip, _ := strconv.Atoi(r.form.Get("skip"))
		f.enqueued = append(f.enqueued, r.form.Get("skip"))
		id := skip/netdevcontract.FWLogPageRecords + 1
		fmt.Fprintf(w, `<response status="success"><result><msg><line>query job enqueued with jobid %d</line></msg><job>%d</job></result></response>`, id, id)
		return
	}
	id, _ := strconv.ParseUint(r.form.Get("job-id"), 10, 64)
	st := "FIN"
	if s, ok := f.status[id]; ok {
		st = s
	}
	var entries []string
	if int(id-1) < len(f.pages) {
		entries = f.pages[id-1]
	}
	_, _ = w.Write(fwlogPage(id, st, entries))
}

func fwlogPage(id uint64, st string, entries []string) []byte {
	return []byte(fmt.Sprintf(`<response status="success"><result><job><id>%d</id><status>%s</status></job>`+
		`<log><logs count="%d" progress="100">%s</logs></log></result></response>`, id, st, len(entries), strings.Join(entries, "")))
}

// fwlogEntry is a traffic entry at minute m of hour with source index i,
// plus the extra fields.
func fwlogEntry(hour time.Time, m, i int, extra ...string) string {
	return fmt.Sprintf(`<entry><time_generated>%s</time_generated><src>%s</src><dst>192.0.2.9</dst><dport>443</dport>`+
		`<proto>tcp</proto><app>ssl</app><action>allow</action><rule>allow-web</rule><rule_uuid>%s</rule_uuid>`+
		`<from>lan</from><to>wan</to><bytes>100</bytes>%s</entry>`,
		hour.Add(time.Duration(m)*time.Minute).Format("2006/01/02 15:04:05"), fwlogAddr(i), fwlogTestUUID, strings.Join(extra, ""))
}

func fwlogThreatEntry(hour time.Time, extra ...string) string {
	return fmt.Sprintf(`<entry><time_generated>%s</time_generated><src>10.0.0.5</src><dst>192.0.2.9</dst>`+
		`<app>web-browsing</app><action>reset-both</action><rule>allow-web</rule><from>lan</from><to>wan</to>`+
		`<tid>39040</tid><threatid>Eicar Test File(39040)</threatid><severity>critical</severity>`+
		`<direction>server-to-client</direction>%s</entry>`, hour.Add(5*time.Minute).Format("2006/01/02 15:04:05"), strings.Join(extra, ""))
}

// fwlogEnv is a PAN-OS env with a log key and a lease for both log reads.
type fwlogEnv struct {
	*panosEnv
	fw *fwlogFirewall
	// lease is the id of the log read lease.
	lease string
	hour  time.Time
}

func newFWLogEnv(t *testing.T) *fwlogEnv {
	t.Helper()
	return newFWLogEnvBudget(t, schedgrant.NetDeviceMaxRunBudget)
}

// newFWLogEnvBudget is newFWLogEnv with a log lease of the given request
// budget.
func newFWLogEnvBudget(t *testing.T, budget int64) *fwlogEnv {
	t.Helper()
	noFWLogWait(t)
	pe := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
	putLogKey(t, pe.netDevGrantEnv, netDevPurposeLog, panosTestLogKey)
	lease := pe.grant(budget, 900, permit.DefaultReadGrantLifetime,
		pe.target(panosTestDevice, schedgrant.NetDeviceReadPANOSLogTrafficHourly, schedgrant.NetDeviceReadPANOSLogThreatHourly))
	fw := &fwlogFirewall{status: map[uint64]string{}}
	pe.srv.setReply(fw.reply)
	return &fwlogEnv{panosEnv: pe, fw: fw, lease: lease, hour: pe.clock.Now().UTC().Truncate(time.Hour).Add(-time.Hour)}
}

func (e *fwlogEnv) readLog(r pb.NetDeviceRead) (*pb.ReadNetDeviceResponse, error) {
	return e.svc.ReadNetDevice(context.Background(), &pb.ReadNetDeviceRequest{DeviceId: panosTestDevice, Read: r,
		HourUnix: e.hour.Unix()})
}

// assertNoLogSecret checks that neither key appears in outputs or logs.
func (e *fwlogEnv) assertNoLogSecret(what string, outputs ...string) {
	e.t.Helper()
	e.assertNoSecret(what, outputs...)
	e.logs.mu.Lock()
	for _, r := range e.logs.records {
		outputs = append(outputs, fmt.Sprintf("%s %v", r.msg, r.attrs))
	}
	e.logs.mu.Unlock()
	for _, s := range outputs {
		for _, leak := range []string{panosTestLogKey, panosTestLogKey[:20], "-lc", "LEAKMARK"} {
			if strings.Contains(s, leak) {
				e.t.Fatalf("%s: output contains %q", what, leak)
			}
		}
	}
}

func reasonsOf(h *pb.NetDevFWLogHour) []pb.NetDevFWLogReason { return h.GetReasons() }

// TestReadNetDevicePANOSLogTrafficReturnsMinimisedAggregates: the log read
// sends only the fixed query and polls with the log key, never the
// configuration key, and returns aggregates without any dropped field.
func TestReadNetDevicePANOSLogTrafficReturnsMinimisedAggregates(t *testing.T) {
	e := newFWLogEnv(t)
	leak := []string{"<srcuser>LEAKMARK-user</srcuser>", "<misc>LEAKMARK-url</misc>", "<sessionid>991</sessionid>",
		"<natsport>LEAKMARK-port</natsport>", "<xff>LEAKMARK-xff</xff>", "<src_host>LEAKMARK-host</src_host>"}
	e.fw.pages = [][]string{{fwlogEntry(e.hour, 1, 1, leak...), fwlogEntry(e.hour, 30, 1), fwlogEntry(e.hour, 59, 2)}}
	got, err := e.readLog(fwlogTrafficRead)
	if err != nil {
		t.Fatal(err)
	}
	h := got.GetPanosLogTrafficHourly()
	if got.Incomplete || h == nil || len(h.Reasons) != 0 || h.PagesRead != 1 || h.RecordsRead != 3 || len(h.Traffic) != 2 ||
		h.HourUnix != e.hour.Unix() {
		t.Fatalf("reply %v", prototext.Format(got))
	}
	a := h.Traffic[0]
	if a.Src != "10.0.0.1" || a.Sessions != 2 || a.Bytes != 200 || a.Protocol != "tcp" || a.DstPort != 443 ||
		a.RuleUuid != fwlogTestUUID || a.FirstSeenUnix != e.hour.Add(time.Minute).Unix() ||
		a.LastSeenUnix != e.hour.Add(30*time.Minute).Unix() || a.RuleNames.Values[0] != "allow-web" {
		t.Fatalf("aggregate %v", a)
	}
	text := prototext.Format(got)
	for _, dropped := range []string{"LEAKMARK", "991"} {
		if strings.Contains(text, dropped) {
			t.Fatalf("reply carries dropped field %q", dropped)
		}
	}
	e.assertNoLogSecret("traffic", text)
	reqs := e.srv.requests()
	if len(reqs) != 2 {
		t.Fatalf("%d requests", len(reqs))
	}
	for i, q := range reqs {
		if q.panKey != panosTestLogKey || q.auth != "" || q.rawQuery != "" {
			t.Fatalf("request %d not sent with the log key only", i)
		}
		for k := range q.form {
			if !slices.Contains([]string{"type", "log-type", "query", "nlogs", "skip", "dir", "action", "job-id"}, k) {
				t.Fatalf("request %d: unexpected form field %s", i, k)
			}
		}
	}
	if reqs[0].form.Get("log-type") != "traffic" || reqs[0].form.Get("skip") != "0" || reqs[0].form.Get("nlogs") != strconv.Itoa(netdevcontract.FWLogPageRecords) ||
		!strings.Contains(reqs[0].form.Get("query"), e.hour.Format("2006/01/02 15:04:05")) {
		t.Fatalf("query %v", reqs[0].form)
	}
}

func TestReadNetDevicePANOSLogThreatReturnsAggregates(t *testing.T) {
	e := newFWLogEnv(t)
	e.fw.pages = [][]string{{fwlogThreatEntry(e.hour, "<filedigest>LEAKMARK-hash</filedigest>", "<pcap_id>LEAKMARK</pcap_id>"),
		fwlogThreatEntry(e.hour)}}
	got, err := e.readLog(fwlogThreatRead)
	if err != nil {
		t.Fatal(err)
	}
	h := got.GetPanosLogThreatHourly()
	if h == nil || len(h.Threats) != 1 || got.GetPanosLogTrafficHourly() != nil {
		t.Fatalf("reply %v", prototext.Format(got))
	}
	a := h.Threats[0]
	if a.ThreatId != 39040 || a.Sessions != 2 || a.Action != "reset-both" || a.ThreatNames.Values[0] != "Eicar Test File" ||
		strings.Join(a.Severities, ",") != "critical" || strings.Join(a.Directions, ",") != "server-to-client" {
		t.Fatalf("aggregate %v", a)
	}
	e.assertNoLogSecret("threat", prototext.Format(got))
	if e.srv.requests()[0].form.Get("log-type") != "threat" {
		t.Fatal("threat read queried another log type")
	}
}

// TestPANOSLogKeyIsSeparate: the log reads use only the log key and the
// configuration reads never use it (Q1).
func TestPANOSLogKeyIsSeparate(t *testing.T) {
	dev := executordb.NetDevice{ID: panosTestDevice}
	logRef := netDevLogCredRef(dev)
	dk, fk := netDevKeyRefs(dev.ID)
	if logRef == netDevReadCredRef(dev) || logRef == dk || logRef == fk {
		t.Fatal("log key shares a vault entry")
	}
	if netDevLogCredRef(executordb.NetDevice{ID: panosTestDevice, CredentialRef: "custom"}) != logRef {
		t.Fatal("log key follows the row's credential reference")
	}

	t.Run("config read never sends the log key", func(t *testing.T) {
		e := newFWLogEnv(t)
		e.srv.setReply(nil)
		if _, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES); err != nil {
			t.Fatal(err)
		}
		for _, q := range e.srv.requests() {
			if q.panKey != panosTestKey {
				t.Fatal("configuration read sent another key")
			}
		}
	})
	t.Run("no log key refuses without a request", func(t *testing.T) {
		// A lease naming a log read cannot be built while no log key is
		// stored: there is no version to bind.
		noFWLogWait(t)
		pe := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
		if _, err := pe.svc.netDevAdmin().LeaseDocument(context.Background(), NetDevLeaseRequest{DeviceID: panosTestDevice,
			Reads: []string{schedgrant.NetDeviceReadPANOSLogTrafficHourly}}); !errors.Is(err, ErrNetDevReadNoLogCredential) {
			t.Fatalf("lease without log key: %v", err)
		}
		// A log key removed after approval leaves the lease without effect.
		putLogKey(t, pe.netDevGrantEnv, netDevPurposeLog, panosTestLogKey)
		pe.grant(schedgrant.NetDeviceMaxRunBudget, 900, permit.DefaultReadGrantLifetime,
			pe.target(panosTestDevice, schedgrant.NetDeviceReadPANOSLogTrafficHourly))
		if err := pe.svc.vault.Delete(netDevLogCredRef(pe.device(panosTestDevice))); err != nil {
			t.Fatal(err)
		}
		e := &fwlogEnv{panosEnv: pe, hour: pe.clock.Now().UTC().Truncate(time.Hour).Add(-time.Hour)}
		_, err := e.readLog(fwlogTrafficRead)
		if status.Code(err) != codes.PermissionDenied || e.srv.hits.Load() != 0 {
			t.Fatalf("%v, %d requests", err, e.srv.hits.Load())
		}
		e.assertNoLogSecret("no key", err.Error())
	})
	t.Run("read-key envelope at the log entry is refused", func(t *testing.T) {
		noFWLogWait(t)
		pe := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
		putLogKey(t, pe.netDevGrantEnv, netDevPurposeRead, panosTestLogKey)
		pe.grant(schedgrant.NetDeviceMaxRunBudget, 900, permit.DefaultReadGrantLifetime,
			pe.target(panosTestDevice, schedgrant.NetDeviceReadPANOSLogTrafficHourly))
		e := &fwlogEnv{panosEnv: pe, hour: pe.clock.Now().UTC().Truncate(time.Hour).Add(-time.Hour)}
		if _, err := e.readLog(fwlogTrafficRead); status.Code(err) != codes.FailedPrecondition || e.srv.hits.Load() != 0 {
			t.Fatalf("%v", err)
		}
	})
	t.Run("log envelope is not a read key", func(t *testing.T) {
		if _, _, err := decodeNetDevCredential(netDevPurposeRead, encodeNetDevCredential(netDevPurposeLog, "u", []byte("k"))); err == nil {
			t.Fatal("log envelope opened as read credential")
		}
	})
}

// TestReadNetDevicePANOSLogRefusesBadHourBeforeSpend: the hour must be a
// completed UTC hour of the last 30 days, and no other read takes an hour.
func TestReadNetDevicePANOSLogRefusesBadHourBeforeSpend(t *testing.T) {
	e := newFWLogEnv(t)
	now := e.clock.Now().UTC()
	for name, tc := range map[string]struct {
		read pb.NetDeviceRead
		hour int64
	}{
		"zero":           {fwlogTrafficRead, 0},
		"negative":       {fwlogTrafficRead, -3600},
		"not aligned":    {fwlogTrafficRead, e.hour.Unix() + 60},
		"current hour":   {fwlogTrafficRead, now.Truncate(time.Hour).Unix()},
		"future":         {fwlogThreatRead, now.Truncate(time.Hour).Add(2 * time.Hour).Unix()},
		"too old":        {fwlogTrafficRead, now.Truncate(time.Hour).Add(-netdevcontract.MaxFWLogHourAge).Unix()},
		"hour on config": {pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES, e.hour.Unix()},
	} {
		_, err := e.svc.ReadNetDevice(context.Background(), &pb.ReadNetDeviceRequest{DeviceId: panosTestDevice, Read: tc.read, HourUnix: tc.hour})
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
	if e.srv.hits.Load() != 0 {
		t.Fatal("refused request reached the device")
	}
	// Nothing was spent: a valid read still runs.
	if _, err := e.readLog(fwlogTrafficRead); err != nil {
		t.Fatal(err)
	}
}

func TestReadNetDevicePANOSLogNeedsLeaseNamingIt(t *testing.T) {
	noFWLogWait(t)
	pe := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf) // config reads only
	putLogKey(t, pe.netDevGrantEnv, netDevPurposeLog, panosTestLogKey)
	e := &fwlogEnv{panosEnv: pe, hour: pe.clock.Now().UTC().Truncate(time.Hour).Add(-time.Hour)}
	if _, err := e.readLog(fwlogTrafficRead); status.Code(err) != codes.PermissionDenied || e.srv.hits.Load() != 0 {
		t.Fatalf("%v", err)
	}
}

// TestReadNetDevicePANOSLogPagesAndKeyCap: an hour of more than one page
// of records is read in executor-built pages and reaches the key cap; the
// hour is incomplete with key_cap and the dropped count.
func TestReadNetDevicePANOSLogPagesAndKeyCap(t *testing.T) {
	e := newFWLogEnv(t)
	n := netdevcontract.MaxFWLogKeysPerHour + 1500
	pages := (n + netdevcontract.FWLogPageRecords - 1) / netdevcontract.FWLogPageRecords
	for p := 0; p*netdevcontract.FWLogPageRecords < n; p++ {
		var page []string
		for i := p * netdevcontract.FWLogPageRecords; i < min(n, (p+1)*netdevcontract.FWLogPageRecords); i++ {
			page = append(page, fwlogEntry(e.hour, i%60, i))
		}
		e.fw.pages = append(e.fw.pages, page)
	}
	got, err := e.readLog(fwlogTrafficRead)
	if err != nil {
		t.Fatal(err)
	}
	h := got.GetPanosLogTrafficHourly()
	if !got.Incomplete || !slices.Equal(reasonsOf(h), []pb.NetDevFWLogReason{pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_KEY_CAP}) ||
		h.DroppedKeys != 1500 || len(h.Traffic) != netdevcontract.MaxFWLogKeysPerHour || h.PagesRead != uint32(pages) || h.RecordsRead != uint64(n) {
		t.Fatalf("reasons %v dropped %d kept %d pages %d records %d", h.Reasons, h.DroppedKeys, len(h.Traffic), h.PagesRead, h.RecordsRead)
	}
	var want []string
	for p := range pages {
		want = append(want, strconv.Itoa(p*netdevcontract.FWLogPageRecords))
	}
	if !slices.Equal(e.fw.enqueued, want) {
		t.Fatalf("skips %v", e.fw.enqueued)
	}
}

// fwlogFullPages returns n full traffic pages of the hour.
func fwlogFullPages(hour time.Time, n int) [][]string {
	out := make([][]string, n)
	for p := range out {
		out[p] = make([]string, netdevcontract.FWLogPageRecords)
		for i := range out[p] {
			out[p][i] = fwlogEntry(hour, i%60, p*netdevcontract.FWLogPageRecords+i)
		}
	}
	return out
}

// TestReadNetDevicePANOSLogBooksEveryJobAgainstLease: a call of several
// pages books exactly one unit of the lease's request budget per log job
// (spec 07 v31-07-01, spec 09 v31-09-03); polls are not booked.
func TestReadNetDevicePANOSLogBooksEveryJobAgainstLease(t *testing.T) {
	e := newFWLogEnv(t)
	e.fw.pages = append(fwlogFullPages(e.hour, 2), []string{fwlogEntry(e.hour, 1, 1)})
	e.fw.status[2] = "ACT" // job 2 needs more than one poll
	polls := 0
	e.srv.setReply(func(w http.ResponseWriter, r panosRequest) {
		if r.form.Get("action") == "get" && r.form.Get("job-id") == "2" {
			if polls++; polls == 3 {
				e.fw.mu.Lock()
				delete(e.fw.status, 2)
				e.fw.mu.Unlock()
			}
		}
		e.fw.reply(w, r)
	})
	got, err := e.readLog(fwlogTrafficRead)
	if err != nil {
		t.Fatal(err)
	}
	if h := got.GetPanosLogTrafficHourly(); got.Incomplete || h.PagesRead != 3 || len(e.fw.enqueued) != 3 {
		t.Fatalf("incomplete %v pages %d jobs %d", got.Incomplete, h.GetPagesRead(), len(e.fw.enqueued))
	}
	if n := e.spent(panosTestDevice); n != 3 {
		t.Fatalf("lease charged %d units for 3 jobs", n)
	}
}

// TestReadNetDevicePANOSLogSinglePageBooksOneUnit: a call of one job books
// only the call's own spend.
func TestReadNetDevicePANOSLogSinglePageBooksOneUnit(t *testing.T) {
	e := newFWLogEnv(t)
	e.fw.pages = [][]string{{fwlogEntry(e.hour, 1, 1)}}
	if _, err := e.readLog(fwlogTrafficRead); err != nil {
		t.Fatal(err)
	}
	if n := e.spent(panosTestDevice); n != 1 || len(e.fw.enqueued) != 1 {
		t.Fatalf("lease charged %d units for %d jobs", n, len(e.fw.enqueued))
	}
}

// TestReadNetDevicePANOSLogBudgetStopsJobs: with a lease budget of N and an
// hour of more than N pages, exactly N jobs start and the call returns the
// hour incomplete with job_failed, carrying the N pages read, and no error
// (spec 07 v31-07-01: "a budget that ends before the last page, marks the
// hour incomplete with reason job_failed").
func TestReadNetDevicePANOSLogBudgetStopsJobs(t *testing.T) {
	const budget = 3
	e := newFWLogEnvBudget(t, budget)
	e.fw.pages = fwlogFullPages(e.hour, budget+2)
	got, err := e.readLog(fwlogTrafficRead)
	if err != nil {
		t.Fatalf("budget end is an error: %v", err)
	}
	h := got.GetPanosLogTrafficHourly()
	if h == nil || !got.Incomplete || !slices.Equal(reasonsOf(h), []pb.NetDevFWLogReason{pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_JOB_FAILED}) {
		t.Fatalf("hour %v incomplete %v", h, got.GetIncomplete())
	}
	if len(e.fw.enqueued) != budget || h.PagesRead != budget || h.RecordsRead != budget*netdevcontract.FWLogPageRecords ||
		len(h.Traffic) == 0 {
		t.Fatalf("%d jobs, %d pages, %d records, %d keys under a budget of %d", len(e.fw.enqueued), h.PagesRead,
			h.RecordsRead, len(h.Traffic), budget)
	}
	if n := e.spent(panosTestDevice); n != budget {
		t.Fatalf("lease charged %d units for %d jobs", n, budget)
	}
	a := e.logs.find("netdev_log_read", "")
	if len(a) != 1 || fmt.Sprint(a[0].attrs["fail_class"]) != fwlogBudgetClass ||
		fmt.Sprint(a[0].attrs["incomplete_reasons"]) != string(netdevcontract.FWLogReasonJobFailed) {
		t.Fatalf("audit %v", a)
	}
	// The budget is used up: the next call is refused before any request.
	hits := e.srv.hits.Load()
	e.clock.Add(time.Hour - time.Minute)
	e.hour = e.hour.Add(-time.Hour)
	_, err = e.readLog(fwlogTrafficRead)
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("second call: %v", err)
	}
	if e.srv.hits.Load() != hits {
		t.Fatal("a device request was made with the budget used up")
	}
	e.assertNoLogSecret("budget", err.Error())
}

// TestCollectFWLogHourChargesBeforeEveryLaterJob: the call's own spend pays
// the first job; every later job is charged before it is enqueued. A charge
// refused by a used-up budget starts no further job and ends the hour with
// job_failed, keeping the pages read; any other charge error ends the call
// with that error.
func TestCollectFWLogHourChargesBeforeEveryLaterJob(t *testing.T) {
	noFWLogWait(t)
	full := fwlogFullPages(fwlogTestHour, 1)[0]
	errBudget := fmt.Errorf("%w: %w", errFWLogCharge, ErrBudget)
	errInactive := fmt.Errorf("%w: %w", errFWLogCharge, ErrGrantExpired)
	jobFailed := []netdevcontract.FWLogReason{netdevcontract.FWLogReasonJobFailed}
	for _, tc := range []struct {
		name        string
		allow       int   // charges granted before refusing
		refuse      error // error of a refused charge
		wantJobs    int
		wantCharges int
		wantErr     error
		wantReasons []netdevcontract.FWLogReason
	}{
		{"enough", netdevcontract.MaxFWLogPagesPerHour, errBudget, netdevcontract.MaxFWLogPagesPerHour,
			netdevcontract.MaxFWLogPagesPerHour - 1, nil, []netdevcontract.FWLogReason{netdevcontract.FWLogReasonNlogsCap}},
		{"budget after two", 2, errBudget, 3, 3, nil, jobFailed},
		{"budget at once", 0, errBudget, 1, 1, nil, jobFailed},
		{"lease inactive after two", 2, errInactive, 3, 3, ErrGrantExpired, nil},
		{"lease inactive at once", 0, errInactive, 1, 1, ErrGrantExpired, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, charges := 0, 0
			do := fakeFWLogDo(t, func(int) []string { return full }, &calls)
			charge := func() error {
				charges++
				if calls%2 != 0 {
					t.Fatal("charged while a job is open")
				}
				if charges > tc.allow {
					return tc.refuse
				}
				return nil
			}
			agg := newFWLogAggregator(netdevcontract.FWLogTraffic)
			o, err := collectFWLogHour(context.Background(), context.Background(), do, charge,
				netdevcontract.FWLogTraffic, fwlogTestHour, agg)
			if (tc.wantErr == nil) != (err == nil) || !errors.Is(err, tc.wantErr) || calls/2 != tc.wantJobs ||
				charges != tc.wantCharges {
				t.Fatalf("err %v jobs %d charges %d (%+v)", err, calls/2, charges, o)
			}
			if err != nil {
				return
			}
			if !slices.Equal(o.reasons, tc.wantReasons) || o.pages != tc.wantJobs {
				t.Fatalf("reasons %v pages %d, want %v %d", o.reasons, o.pages, tc.wantReasons, tc.wantJobs)
			}
			if wantClass := slices.Equal(tc.wantReasons, jobFailed); wantClass != (o.failClass == fwlogBudgetClass) {
				t.Fatalf("fail class %q", o.failClass)
			}
		})
	}
	// A budget refusal after the caller cancelled is the cancellation, not
	// a job_failed hour.
	parent, cancel := context.WithCancel(context.Background())
	calls := 0
	do := fakeFWLogDo(t, func(int) []string { return full }, &calls)
	_, err := collectFWLogHour(parent, context.Background(), do, func() error { cancel(); return errBudget },
		netdevcontract.FWLogTraffic, fwlogTestHour, newFWLogAggregator(netdevcontract.FWLogTraffic))
	if !errors.Is(err, ErrBudget) {
		t.Fatalf("cancelled call: %v", err)
	}
}

// TestReadNetDevicePANOSLogLeaseEndsDuringCall: a lease revoked or expired
// between two jobs refuses the next job's booking: no further job starts
// and the call ends with PermissionDenied and no hour.
func TestReadNetDevicePANOSLogLeaseEndsDuringCall(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(e *fwlogEnv, id string)
	}{
		{"revoked", func(e *fwlogEnv, id string) {
			if err := e.svc.auth.RevokeReadGrant(id, "test"); err != nil {
				t.Fatal(err)
			}
		}},
		{"expired", func(e *fwlogEnv, _ string) { e.clock.Add(permit.DefaultReadGrantLifetime + time.Minute) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newFWLogEnv(t)
			id := e.lease
			e.fw.pages = fwlogFullPages(e.hour, 3)
			ended := false
			e.srv.setReply(func(w http.ResponseWriter, r panosRequest) {
				if r.form.Get("action") == "get" && !ended {
					ended = true
					tc.end(e, id)
				}
				e.fw.reply(w, r)
			})
			got, err := e.readLog(fwlogTrafficRead)
			if got != nil || status.Code(err) != codes.PermissionDenied {
				t.Fatalf("reply %v, err %v", got, err)
			}
			if len(e.fw.enqueued) != 1 {
				t.Fatalf("%d jobs started after the lease ended", len(e.fw.enqueued))
			}
			if a := e.logs.find("netdev_log_read", ""); len(a) != 0 {
				t.Fatalf("stopped call audited as served: %v", a)
			}
			e.assertNoLogSecret(tc.name, err.Error())
		})
	}
}

// TestChargeFWLogJobLeaseErrors: a booking for a lease that is no longer
// stored is ErrGrantExpired; a store error is neither a budget nor a lease
// error and maps to Internal.
func TestChargeFWLogJobLeaseErrors(t *testing.T) {
	e := newFWLogEnv(t)
	dev := e.device(panosTestDevice)
	g := netDeviceGrant{GrantID: "00000000-0000-4000-8000-00000000dead", Read: schedgrant.NetDeviceReadPANOSLogTrafficHourly}
	err := e.svc.chargeFWLogJob(dev, g)()
	if !errors.Is(err, errFWLogCharge) || !errors.Is(err, ErrGrantExpired) || status.Code(netDeviceGrantStatus(err)) != codes.PermissionDenied {
		t.Fatalf("missing lease: %v", err)
	}
	g.GrantID = e.lease
	if err := e.db.Close(); err != nil {
		t.Fatal(err)
	}
	err = e.svc.chargeFWLogJob(dev, g)()
	if !errors.Is(err, errFWLogCharge) || errors.Is(err, ErrBudget) || errors.Is(err, ErrGrantExpired) ||
		status.Code(netDeviceGrantStatus(err)) != codes.Internal {
		t.Fatalf("store error: %v", err)
	}
}

// TestReadNetDevicePANOSLogJobBookingsKeepReadInterval: the later jobs of a
// call are booked under fwlogJobActionKey, never under the read's own
// interval key, so the read's minimum interval runs from the call's spend.
func TestReadNetDevicePANOSLogJobBookingsKeepReadInterval(t *testing.T) {
	e := newFWLogEnv(t)
	e.fw.pages = append(fwlogFullPages(e.hour, 2), []string{fwlogEntry(e.hour, 1, 1)})
	start := e.clock.Now()
	advanced := false
	e.srv.setReply(func(w http.ResponseWriter, r panosRequest) {
		if r.form.Get("action") == "" && !advanced {
			advanced = true
			e.clock.Add(10 * time.Minute) // the later jobs are booked 10 minutes after the spend
		}
		e.fw.reply(w, r)
	})
	if _, err := e.readLog(fwlogTrafficRead); err != nil {
		t.Fatal(err)
	}
	read, budgetKey := schedgrant.NetDeviceReadPANOSLogTrafficHourly, netDevBudgetKey(panosTestDevice)
	last, ok, err := e.db.ReadActionLastRun(netDevActionKey(read), budgetKey)
	if err != nil || !ok || last.Unix() != start.Unix() {
		t.Fatalf("read interval key last run %v %v %v, want the spend at %v", last, ok, err, start)
	}
	last, ok, err = e.db.ReadActionLastRun(fwlogJobActionKey(read), budgetKey)
	if err != nil || !ok || last.Unix() != start.Add(10*time.Minute).Unix() {
		t.Fatalf("job key last run %v %v %v", last, ok, err)
	}
	// The lease's 15-minute interval counts from the spend, not the jobs.
	e.clock.Set(start.Add(15*time.Minute + time.Second))
	if _, err := e.readLog(fwlogTrafficRead); err != nil {
		t.Fatalf("read after its interval: %v", err)
	}
}

func TestReadNetDevicePANOSLogMarksInvalidRecordsAndSeveralReasons(t *testing.T) {
	e := newFWLogEnv(t)
	bad := strings.Replace(fwlogEntry(e.hour, 3, 3), "<proto>tcp</proto>", "<proto>sctp</proto>", 1)
	outside := strings.Replace(fwlogEntry(e.hour, 3, 4), e.hour.Add(3*time.Minute).Format("2006/01/02 15:04:05"),
		e.hour.Add(-time.Minute).Format("2006/01/02 15:04:05"), 1)
	full := make([]string, netdevcontract.FWLogPageRecords)
	for i := range full {
		full[i] = fwlogEntry(e.hour, 1, 1)
	}
	full[0], full[1] = bad, outside
	e.fw.pages = [][]string{full, {fwlogEntry(e.hour, 2, 2)}}
	e.fw.status[2] = "FAIL" // second job fails
	got, err := e.readLog(fwlogTrafficRead)
	if err != nil {
		t.Fatal(err)
	}
	h := got.GetPanosLogTrafficHourly()
	want := []pb.NetDevFWLogReason{pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_INVALID_RECORDS,
		pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_JOB_FAILED}
	if !got.Incomplete || !slices.Equal(reasonsOf(h), want) || h.InvalidRecords != 2 || h.PagesRead != 1 ||
		len(h.Traffic) != 1 || h.Traffic[0].Sessions != netdevcontract.FWLogPageRecords-2 {
		t.Fatalf("reasons %v invalid %d pages %d", h.Reasons, h.InvalidRecords, h.PagesRead)
	}
}

func TestReadNetDevicePANOSLogPollBudgetIsJobFailed(t *testing.T) {
	e := newFWLogEnv(t)
	e.fw.pages = [][]string{{fwlogEntry(e.hour, 1, 1)}}
	e.fw.status[1] = "ACT" // never finishes
	got, err := e.readLog(fwlogTrafficRead)
	if err != nil {
		t.Fatal(err)
	}
	h := got.GetPanosLogTrafficHourly()
	if !slices.Equal(reasonsOf(h), []pb.NetDevFWLogReason{pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_JOB_FAILED}) ||
		h.PagesRead != 0 || len(h.Traffic) != 0 {
		t.Fatalf("%v", prototext.Format(got))
	}
	if n := len(e.srv.requests()); n != 1+MaxFWLogPollsPerCall {
		t.Fatalf("%d requests, want %d", n, 1+MaxFWLogPollsPerCall)
	}
}

func TestReadNetDevicePANOSLogHostilePageIsJobFailedNotLeaked(t *testing.T) {
	e := newFWLogEnv(t)
	e.srv.setReply(func(w http.ResponseWriter, r panosRequest) {
		if r.form.Get("action") == "" {
			_, _ = w.Write([]byte(`<response status="success"><result><job>1</job></result></response>`))
			return
		}
		_, _ = w.Write([]byte(`<!DOCTYPE x [<!ENTITY e "LEAKMARK">]><response status="success"><result>&e;</result></response>`))
	})
	got, err := e.readLog(fwlogTrafficRead)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(reasonsOf(got.GetPanosLogTrafficHourly()), []pb.NetDevFWLogReason{pb.NetDevFWLogReason_NET_DEV_FW_LOG_REASON_JOB_FAILED}) {
		t.Fatalf("%v", prototext.Format(got))
	}
	e.assertNoLogSecret("hostile", prototext.Format(got))
}

func TestReadNetDevicePANOSLogUnreachableIsError(t *testing.T) {
	e := newFWLogEnv(t)
	e.svc.transport.DialContext = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") }
	if _, err := e.readLog(fwlogTrafficRead); status.Code(err) != codes.Unavailable {
		t.Fatalf("%v", err)
	}
}

func TestReadNetDevicePANOSLogDiscardsAcrossLogKeyChange(t *testing.T) {
	e := newFWLogEnv(t)
	e.srv.setReply(func(w http.ResponseWriter, r panosRequest) {
		e.fw.reply(w, r)
		if r.form.Get("action") == "get" {
			// rotate the log key while the call runs
			e.srv.setReply(e.fw.reply)
			putLogKey(t, e.netDevGrantEnv, netDevPurposeLog, panosTestLogKey+"2")
		}
	})
	e.fw.pages = [][]string{{fwlogEntry(e.hour, 1, 1)}}
	if _, err := e.readLog(fwlogTrafficRead); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("%v", err)
	}
}

// TestPANOSLogLeaseBindsLogKeyVersion: the lease binds the log key version
// (spec 07 v31-07-01). A log key rotated between two calls makes the
// lease stale: the second call is refused before any device request, and
// a lease approved after the rotation works again.
func TestPANOSLogLeaseBindsLogKeyVersion(t *testing.T) {
	e := newFWLogEnv(t)
	e.fw.pages = [][]string{{fwlogEntry(e.hour, 1, 1)}}
	first, err := e.readLog(fwlogTrafficRead)
	if err != nil || first.GetPanosLogTrafficHourly() == nil {
		t.Fatalf("first call: %v", err)
	}
	hits := e.srv.hits.Load()

	putLogKey(t, e.netDevGrantEnv, netDevPurposeLog, panosTestLogKey) // rotation: same value, new version
	e.clock.Add(time.Hour)
	_, err = e.readLog(fwlogThreatRead)
	if status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "needs replacement") {
		t.Fatalf("call after rotation: %v", err)
	}
	if e.srv.hits.Load() != hits {
		t.Fatal("a device request was made under the stale lease")
	}
	e.assertNoLogSecret("rotation", err.Error())

	e.grant(schedgrant.NetDeviceMaxRunBudget, 900, permit.DefaultReadGrantLifetime,
		e.target(panosTestDevice, schedgrant.NetDeviceReadPANOSLogTrafficHourly, schedgrant.NetDeviceReadPANOSLogThreatHourly))
	if _, err := e.readLog(fwlogThreatRead); err != nil {
		t.Fatalf("call under the new lease: %v", err)
	}
}

// TestPANOSLogLeaseFromInfoBindsLogKeyVersion: the lease builder takes the
// log key version from the registry row for a log read only, and refuses a
// log read while no log key is stored.
func TestPANOSLogLeaseFromInfoBindsLogKeyVersion(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	info := &pb.NetDeviceInfo{DeviceId: "fw-1", Family: "panos", TrustPin: strings.Repeat("ab", 32), TrustGeneration: 2,
		CredentialVersion: 3, LogCredentialVersion: 7}
	lease, err := NetDevLeaseFromInfo(info, NetDevLeaseRequest{DeviceID: "fw-1",
		Reads: []string{schedgrant.NetDeviceReadPANOSLogTrafficHourly}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if tg := lease.Doc.NetDeviceTargets[0]; tg.LogCredentialVersion != 7 || tg.CredentialVersion != 3 ||
		!strings.Contains(string(lease.JSON), `"log_credential_version":7`) {
		t.Fatalf("target %+v", tg)
	}
	lease, err = NetDevLeaseFromInfo(info, NetDevLeaseRequest{DeviceID: "fw-1", Reads: []string{schedgrant.NetDeviceReadPANOSZones}}, now)
	if err != nil || lease.Doc.NetDeviceTargets[0].LogCredentialVersion != 0 || strings.Contains(string(lease.JSON), "log_credential") {
		t.Fatalf("config lease binds a log version: %v %s", err, lease.JSON)
	}
	info.LogCredentialVersion = 0
	if _, err := NetDevLeaseFromInfo(info, NetDevLeaseRequest{DeviceID: "fw-1",
		Reads: []string{schedgrant.NetDeviceReadPANOSLogThreatHourly}}, now); !errors.Is(err, ErrNetDevReadNoLogCredential) {
		t.Fatalf("log lease without log key: %v", err)
	}
}

// fakeFWLogDo serves collectFWLogHour without a device: every page has
// the given body bytes, every job finishes at once.
func fakeFWLogDo(t *testing.T, page func(n int) []string, started *int) fwlogDo {
	return func(ctx context.Context, req panapi.Request) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		*started++
		// Odd calls enqueue, even calls poll; the job ID is the page.
		if *started%2 == 1 {
			id := (*started + 1) / 2
			return []byte(fmt.Sprintf(`<response status="success"><result><job>%d</job></result></response>`, id)), nil
		}
		id := *started / 2
		return fwlogPage(uint64(id), "FIN", page(id-1)), nil
	}
}

// freeFWLogCharge grants every job charge; the tests using it check paging,
// not the lease budget.
func freeFWLogCharge() error { return nil }

// TestCollectFWLogHourFullLastPageIsNlogsCap: 20 full pages are read and
// the hour is incomplete with nlogs_cap; no 21st job is started.
func TestCollectFWLogHourFullLastPageIsNlogsCap(t *testing.T) {
	noFWLogWait(t)
	full := make([]string, netdevcontract.FWLogPageRecords)
	for i := range full {
		full[i] = fwlogEntry(fwlogTestHour, 1, i%10)
	}
	calls := 0
	agg := newFWLogAggregator(netdevcontract.FWLogTraffic)
	o, err := collectFWLogHour(context.Background(), context.Background(),
		fakeFWLogDo(t, func(int) []string { return full }, &calls), freeFWLogCharge, netdevcontract.FWLogTraffic, fwlogTestHour, agg)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(o.reasons, []netdevcontract.FWLogReason{netdevcontract.FWLogReasonNlogsCap}) ||
		o.pages != netdevcontract.MaxFWLogPagesPerHour || calls != 2*netdevcontract.MaxFWLogPagesPerHour ||
		o.records != uint64(netdevcontract.MaxFWLogWorkingKeys) {
		t.Fatalf("%+v, %d calls", o, calls)
	}
}

// TestCollectFWLogHourMemoryCapStopsReading: when the working set would
// pass its budget the call stops in that page, starts no further job and
// keeps a deterministic partial result.
func TestCollectFWLogHourMemoryCapStopsReading(t *testing.T) {
	noFWLogWait(t)
	full := make([]string, netdevcontract.FWLogPageRecords)
	for i := range full {
		full[i] = fwlogEntry(fwlogTestHour, 1, i)
	}
	run := func() (fwlogOutcome, netdevcontract.FWLogHour, int) {
		calls := 0
		agg := newFWLogAggregator(netdevcontract.FWLogTraffic)
		// Room for 1.2 pages of keys of 4 short values: the cap hits on page 2.
		agg.budget = netdevcontract.FWLogPageRecords * 6 / 5 * (netdevcontract.FWLogKeyChargeBytes + 4*(netdevcontract.FWLogValueChargeBytes+10))
		o, err := collectFWLogHour(context.Background(), context.Background(), fakeFWLogDo(t, func(p int) []string {
			out := make([]string, len(full))
			for i := range full {
				out[i] = fwlogEntry(fwlogTestHour, 1, p*len(full)+i)
			}
			return out
		}, &calls), freeFWLogCharge, netdevcontract.FWLogTraffic, fwlogTestHour, agg)
		if err != nil {
			t.Fatal(err)
		}
		h := netdevcontract.FWLogHour{DeviceID: "pa-1", Type: netdevcontract.FWLogTraffic, Hour: fwlogTestHour, PagesRead: o.pages,
			RecordsRead: o.records, StopPageRecords: o.stopPageRecords, Reasons: o.reasons}
		agg.finish(&h)
		return o, h, calls
	}
	o, h, calls := run()
	if !slices.Equal(o.reasons, []netdevcontract.FWLogReason{netdevcontract.FWLogReasonMemoryCap}) || o.pages != 2 ||
		o.stopPageRecords != netdevcontract.FWLogPageRecords || calls != 4 || len(h.Traffic) == 0 || len(h.Traffic) >= 2*netdevcontract.FWLogPageRecords {
		t.Fatalf("%+v calls %d kept %d", o, calls, len(h.Traffic))
	}
	if err := netdevcontract.ValidateFWLogHour(h); err != nil {
		t.Fatal(err)
	}
	if _, h2, _ := run(); fmt.Sprint(h2) != fmt.Sprint(h) {
		t.Fatal("partial result not deterministic")
	}
}

func TestCollectFWLogHourWallClockBudgetIsJobFailed(t *testing.T) {
	noFWLogWait(t)
	calls := 0
	ctx, cancel := context.WithCancel(context.Background())
	do := fakeFWLogDo(t, func(int) []string { return nil }, &calls)
	agg := newFWLogAggregator(netdevcontract.FWLogTraffic)
	o, err := collectFWLogHour(context.Background(), ctx, func(c context.Context, r panapi.Request) ([]byte, error) {
		b, err := do(c, r)
		cancel() // the call's budget ends after the enqueue
		return b, err
	}, freeFWLogCharge, netdevcontract.FWLogTraffic, fwlogTestHour, agg)
	if err != nil || !slices.Equal(o.reasons, []netdevcontract.FWLogReason{netdevcontract.FWLogReasonJobFailed}) || o.pages != 0 {
		t.Fatalf("%+v %v", o, err)
	}
	// A cancellation by the caller is an error, not a stored hour.
	parent, pcancel := context.WithCancel(context.Background())
	pcancel()
	calls = 0
	if _, err := collectFWLogHour(parent, parent, do, freeFWLogCharge, netdevcontract.FWLogTraffic, fwlogTestHour, agg); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}
