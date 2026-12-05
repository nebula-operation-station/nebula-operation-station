// SPDX-License-Identifier: AGPL-3.0-or-later

package netdevcollect

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"google.golang.org/grpc"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

// Firewall log schedule (ADR 0012 D5, NS-13). Each PAN-OS device with a log
// key gets both log reads once per completed UTC hour, in the device's own
// worker, so it never has more than one request in flight (ADR 0010 D4).
//
//   - An hour is first read FWLogReadDelay plus a random part of
//     FWLogReadJitter after it ends, so the firewall has written its logs and
//     the devices are not all read at the same minute.
//   - After a successful read the next hour follows; if it has already ended
//     (catch-up) it is read no sooner than MinReadInterval (with jitter)
//     after the last start, the ADR 0010 floor.
//   - A failed read retries the same hour with the poller's backoff.
//   - The collector keeps no state across restarts: after a start it reads
//     from the last completed hour on. Hours it never read, and hours that
//     fall behind FWLogMaxCatchUp, are not read; the server shows them as
//     missing hours (fwlogstore.Status), never silently.
const (
	// FWLogReadDelay is the wait after the end of an hour before it is read.
	FWLogReadDelay = 10 * time.Minute
	// FWLogReadJitter is the upper bound of the random part added to
	// FWLogReadDelay.
	FWLogReadJitter = 10 * time.Minute
	// FWLogMaxCatchUp is how far behind the newest completed hour the
	// collector still reads; older pending hours are skipped and counted.
	FWLogMaxCatchUp = 48 * time.Hour
	// FWLogReadTimeout bounds one log read including its spool write: the
	// executor's per-call budget (FWLogCallBudget, 12 min) plus a margin.
	FWLogReadTimeout = 13 * time.Minute
)

// FWLogClient is the executor surface of the log reads: the
// ReadNetDevice pass-through of internal/executorclient, which carries the
// hour (the typed ReadNetDeviceByID wrapper cannot).
type FWLogClient interface {
	ReadNetDevice(ctx context.Context, in *pb.ReadNetDeviceRequest, opts ...grpc.CallOption) (*pb.ReadNetDeviceResponse, error)
}

// readJob is one read a device worker runs: a configuration read (hour
// zero) or a log read of one hour.
type readJob struct {
	read pb.NetDeviceRead
	hour time.Time
}

// logState is the schedule of one log read of one device: the next hour to
// read, when, the failures in a row on it and the hours skipped so far.
type logState struct {
	hour     time.Time
	at       time.Time
	failures int
	skipped  int
}

// logReadsEnabled reports whether a listed, usable device gets log reads.
func (p *Poller) logReadsEnabled(info *pb.NetDeviceInfo, dev device) bool {
	return p.Logs != nil && dev.family == string(netdevcontract.FamilyPANOS) && info.GetLogCredentialVersion() > 0
}

// hourReadyAt is the earliest time an hour is read: its end plus
// FWLogReadDelay and a random part of FWLogReadJitter. Callers hold p.mu.
func (p *Poller) hourReadyAt(hour time.Time) time.Time {
	r := p.Rand()
	if !(r >= 0 && r < 1) {
		r = 0.5
	}
	return hour.Add(time.Hour + FWLogReadDelay + time.Duration(float64(FWLogReadJitter)*r))
}

// dueLogReads returns the log reads of dev due at now and creates the
// schedule of a device seen for the first time. Callers hold p.mu.
func (p *Poller) dueLogReads(info *pb.NetDeviceInfo, dev device, now time.Time) []readJob {
	if !p.logReadsEnabled(info, dev) {
		return nil
	}
	if p.logSched == nil {
		p.logSched = map[schedKey]*logState{}
	}
	lastEnded := now.UTC().Truncate(time.Hour).Add(-time.Hour)
	oldest := lastEnded.Add(-FWLogMaxCatchUp)
	var due []readJob
	for _, r := range fwlogReadOrder {
		k := schedKey{device: dev.id, read: r}
		st := p.logSched[k]
		if st == nil {
			st = &logState{hour: lastEnded}
			st.at = p.hourReadyAt(st.hour)
			p.logSched[k] = st
		}
		if st.hour.Before(oldest) {
			n := int(oldest.Sub(st.hour) / time.Hour)
			st.skipped += n
			p.log().Warn("netdev log hours skipped, collector behind", "device", dev.id, "read", fwlogReads[r],
				"hours", n, "skipped_total", st.skipped)
			st.hour, st.failures = oldest, 0
			st.at = now
		}
		if st.hour.After(lastEnded) || now.Before(st.at) {
			continue
		}
		due = append(due, readJob{read: r, hour: st.hour})
	}
	return due
}

// readLog runs and spools one log read and reschedules its log type. A read
// that has started is finished even during shutdown, bounded by
// LogReadTimeout.
func (p *Poller) readLog(ctx context.Context, dev device, j readJob) {
	timeout := p.LogReadTimeout
	if timeout <= 0 {
		timeout = FWLogReadTimeout
	}
	start := p.Now()
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	err := p.fetchLog(rctx, dev, j)

	p.mu.Lock()
	k := schedKey{device: dev.id, read: j.read}
	st := p.logSched[k]
	if st == nil || !st.hour.Equal(j.hour) {
		// The schedule moved on meanwhile (skipped hours); keep it.
		p.mu.Unlock()
		return
	}
	var retry time.Duration
	if err == nil {
		st.failures = 0
		st.hour = st.hour.Add(time.Hour)
		st.at = p.hourReadyAt(st.hour)
		if floor := start.Add(p.nextDelay(MinReadInterval, 0)); st.at.Before(floor) {
			st.at = floor
		}
	} else {
		if st.failures < maxTrackedFailures {
			st.failures++
		}
		retry = p.nextDelay(MinReadInterval, st.failures)
		st.at = start.Add(retry)
	}
	failures := st.failures
	p.mu.Unlock()

	if err != nil {
		p.log().Warn("netdev log read failed", "device", dev.id, "read", fwlogReads[j.read], "hour", j.hour.Format(time.RFC3339),
			"code", errClass(err), "failures", failures, "retry_in", retry.String())
		return
	}
	p.log().Debug("netdev log hour spooled", "device", dev.id, "read", fwlogReads[j.read], "hour", j.hour.Format(time.RFC3339))
}

// fetchLog runs one log read of one hour, checks the response against the
// request, converts and validates the aggregates and spools them.
func (p *Poller) fetchLog(ctx context.Context, dev device, j readJob) error {
	name := fwlogReads[j.read]
	t := fwlogSpoolType[name]
	resp, err := p.Logs.ReadNetDevice(ctx, &pb.ReadNetDeviceRequest{DeviceId: dev.id, Read: j.read, HourUnix: j.hour.Unix()})
	if err != nil {
		return err
	}
	if resp == nil || resp.GetDeviceId() != dev.id || resp.GetTrustGeneration() != dev.gen {
		return ErrBadResponse
	}
	var m *pb.NetDevFWLogHour
	if t == netdevcontract.FWLogTraffic {
		m = resp.GetPanosLogTrafficHourly()
	} else {
		m = resp.GetPanosLogThreatHourly()
	}
	if m == nil || m.GetHourUnix() != j.hour.Unix() {
		return ErrBadResponse
	}
	h, err := fwlogHourFromPB(dev.id, t, m)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBadResponse, err)
	}
	payload, err := json.Marshal(h)
	if err != nil {
		return fmt.Errorf("%w: encode payload", ErrBadResponse)
	}
	if _, err := p.Spool.Write(ctx, dev.id, name, dev.gen, h.Incomplete(), payload); err != nil {
		return fmt.Errorf("%w: %w", errSpoolWrite, err)
	}
	return nil
}
