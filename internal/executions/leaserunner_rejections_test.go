// SPDX-License-Identifier: AGPL-3.0-or-later

package executions

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

// The executor's real refusal of a scheduled run whose lease names an
// artifact the module no longer has (permit.CodeArtifactMismatch through
// grpcStatus in internal/executor).
var errArtifactMismatch = status.Error(codes.PermissionDenied, "artifact_mismatch: artifact bytes do not hash to the granted value")

// The executor's real lock refusal (prepareRun in internal/executor).
var errVaultLocked = status.Error(codes.FailedPrecondition, "vault_locked: run `nebula unlock` on the executor host")

// actionRefusalFake refuses every scheduled run of the actions in refuse
// and accepts the others.
type actionRefusalFake struct {
	*leaseRunFake
	refuse map[string]error
}

func (f *actionRefusalFake) RunReadGrant(ctx context.Context, in *pb.RunReadGrantRequest, opts ...grpc.CallOption) (*pb.RunReadGrantResponse, error) {
	if err := f.refuse[in.GetRun().GetActionId()]; err != nil {
		f.runs = append(f.runs, in)
		return nil, err
	}
	return f.leaseRunFake.RunReadGrant(ctx, in, opts...)
}

// syncBuffer is a log sink safe for the race detector.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

// count returns the number of log lines containing every part.
func (b *syncBuffer) count(parts ...string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, line := range strings.Split(b.b.String(), "\n") {
		ok := line != ""
		for _, p := range parts {
			ok = ok && strings.Contains(line, p)
		}
		if ok {
			n++
		}
	}
	return n
}

// setupRefusals is a lease on web and db with core.facts and docker.list
// whose docker.list runs the executor refuses with refusal; logs go to the
// returned buffer.
func setupRefusals(t *testing.T, now *time.Time, refusal error) (*Service, *actionRefusalFake, *syncBuffer) {
	t.Helper()
	s, base := setupLeases(t, now, func(n time.Time) *pb.ReadGrant {
		return leaseEntry(t, leaseDoc(t, n, []string{"web", "db"}, "core.facts", "docker.list"), n)
	})
	f := &actionRefusalFake{leaseRunFake: base, refuse: map[string]error{"docker.list": refusal}}
	s.exec = f
	logs := &syncBuffer{}
	s.log = slog.New(slog.NewTextHandler(logs, nil))
	return s, f, logs
}

// runsOf counts the runs of one action on one host.
func runsOf(f *actionRefusalFake, action, host string) int {
	n := 0
	for _, r := range f.runs {
		if r.GetRun().GetActionId() == action && r.GetRun().GetHostId() == host {
			n++
		}
	}
	return n
}

func TestArtifactMismatchIsRecordedPerLeaseAction(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	s, f, _ := setupRefusals(t, &now, errArtifactMismatch)
	s.RunDueReadGrants(context.Background())

	if runsOf(f, "core.facts", "web") != 1 || runsOf(f, "core.facts", "db") != 1 {
		t.Fatalf("the refused action stopped the lease's other actions: %d runs", len(f.runs))
	}
	got := s.LeaseRejections()
	if len(got) != 1 {
		t.Fatalf("%d rejections, want 1: %+v", len(got), got)
	}
	r := got[0]
	if r.GrantID != testGrantID || r.ActionID != "docker.list" || r.Code != "artifact_mismatch" ||
		r.Hosts != 2 || !r.Since.Equal(now) || !r.Last.Equal(now) {
		t.Fatalf("%+v", r)
	}
}

func TestRepeatedRejectionIsRetriedWithBackoff(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	s, f, _ := setupRefusals(t, &now, errArtifactMismatch)
	ctx := context.Background()
	start := now
	var tries []time.Duration // when web's docker.list was asked
	for i := 0; i <= 4*60+3; i++ {
		before := runsOf(f, "docker.list", "web")
		s.RunDueReadGrants(ctx)
		if runsOf(f, "docker.list", "web") > before {
			tries = append(tries, now.Sub(start))
		}
		now = now.Add(time.Minute)
	}
	// Exponential from one minute, capped at one hour: 0, 1, 3, 7, 15, 31,
	// 63, 123, 183 and 243 minutes instead of 244 tries.
	want := []time.Duration{0, 1, 3, 7, 15, 31, 63, 123, 183, 243}
	if len(tries) != len(want) {
		t.Fatalf("tries at %v, want %v", tries, want)
	}
	for i := range want {
		if tries[i] != want[i]*time.Minute {
			t.Fatalf("tries at %v, want minutes %v", tries, want)
		}
	}
	if runsOf(f, "docker.list", "db") != len(want) {
		t.Fatalf("db asked %d times, want %d", runsOf(f, "docker.list", "db"), len(want))
	}
	// The lease's accepted action keeps its own interval (15 minutes).
	if n := runsOf(f, "core.facts", "web"); n < 15 {
		t.Fatalf("core.facts ran %d times in four hours", n)
	}
	if got := s.LeaseRejections(); len(got) != 1 || !got[0].Since.Equal(start) || !got[0].Last.Equal(start.Add(243*time.Minute)) {
		t.Fatalf("%+v", got)
	}
}

func TestRepeatedRejectionIsLoggedOncePerHour(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	s, _, logs := setupRefusals(t, &now, errArtifactMismatch)
	ctx := context.Background()
	for i := 0; i < 3*60; i++ { // three hours of one-minute ticks
		s.RunDueReadGrants(ctx)
		now = now.Add(time.Minute)
	}
	// One line per lease and action per hour, not one per host and minute:
	// at 0, 63 and 123 minutes.
	if n := logs.count("read lease run refused", "action=docker.list"); n != 3 {
		t.Fatalf("%d refusal lines in three hours, want 3:\n%s", n, logs.b.String())
	}
	// The 63 minute line counts the refusals it stands for: db at 0 and
	// web and db at 1, 3, 7, 15 and 31 minutes.
	if n := logs.count("read lease run refused", "artifact_mismatch", "suppressed=11"); n != 1 {
		t.Fatalf("no line with the suppressed count:\n%s", logs.b.String())
	}
}

func TestRefusalLogCountsSuppressedRepeats(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	r := &leaseRejections{}
	for i := 0; i < 10; i++ {
		ok, n := r.shouldLog(testGrantID, "docker.list", "artifact_mismatch", now)
		if ok != (i == 0) || n != 0 && i == 0 {
			t.Fatalf("tick %d: log %v suppressed %d", i, ok, n)
		}
		now = now.Add(5 * time.Minute)
	}
	// 50 minutes later: still inside the hour.
	if ok, _ := r.shouldLog(testGrantID, "docker.list", "artifact_mismatch", now); ok {
		t.Fatal("logged twice within the hour")
	}
	now = now.Add(10 * time.Minute)
	ok, n := r.shouldLog(testGrantID, "docker.list", "artifact_mismatch", now)
	if !ok || n != 10 {
		t.Fatalf("after the hour: log %v suppressed %d, want true and 10", ok, n)
	}
	// A different code for the same lease action is news and logged at once.
	if ok, _ := r.shouldLog(testGrantID, "docker.list", "read_grant_does_not_cover", now.Add(time.Minute)); !ok {
		t.Fatal("a new refusal code was suppressed")
	}
	// Another action of the same lease has its own hour.
	if ok, _ := r.shouldLog(testGrantID, "package.list_updates", "artifact_mismatch", now.Add(time.Minute)); !ok {
		t.Fatal("another action's refusal was suppressed")
	}
}

func TestAcceptedRunClearsTheRejection(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	s, f, logs := setupRefusals(t, &now, errArtifactMismatch)
	ctx := context.Background()
	s.RunDueReadGrants(ctx)
	if len(s.LeaseRejections()) != 1 {
		t.Fatal("no rejection recorded")
	}
	f.refuse = nil // the executor accepts again (e.g. module rolled back)
	now = now.Add(time.Minute)
	s.RunDueReadGrants(ctx)
	if got := s.LeaseRejections(); len(got) != 0 {
		t.Fatalf("rejection kept after accepted runs: %+v", got)
	}
	if logs.count("read lease run accepted again", "action=docker.list") != 1 {
		t.Fatalf("recovery not logged once:\n%s", logs.b.String())
	}
	// A later refusal is news again: logged and retried from one minute.
	f.refuse = map[string]error{"docker.list": errArtifactMismatch}
	now = now.Add(15 * time.Minute)
	before := logs.count("read lease run refused")
	s.RunDueReadGrants(ctx)
	if logs.count("read lease run refused") != before+1 {
		t.Fatal("a new refusal after recovery was not logged")
	}
	n := runsOf(f, "docker.list", "web")
	now = now.Add(time.Minute)
	s.RunDueReadGrants(ctx)
	if runsOf(f, "docker.list", "web") != n+1 {
		t.Fatal("the backoff was not reset by the accepted run")
	}
}

func TestVaultLockedIsRecordedLoggedHourlyAndRetriedEachTick(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	s, f, logs := setupRefusals(t, &now, nil)
	f.leaseRunFake.runErr = errVaultLocked
	f.refuse = nil
	ctx := context.Background()
	for i := 0; i < 2*60; i++ { // two hours of one-minute ticks
		s.RunDueReadGrants(ctx)
		now = now.Add(time.Minute)
	}
	// The lock stops the tick at its first run; the runner keeps asking once
	// per tick, so runs resume right after `nebula unlock`.
	if len(f.runs) != 2*60 {
		t.Fatalf("%d runs in 120 ticks, want 120", len(f.runs))
	}
	if n := logs.count("read lease runs paused", "vault_locked"); n != 2 {
		t.Fatalf("%d lock lines in two hours, want 2:\n%s", n, logs.b.String())
	}
	got := s.LeaseRejections()
	if len(got) != 1 || got[0].Code != "vault_locked" || got[0].ActionID != "core.facts" {
		t.Fatalf("%+v", got)
	}
	// After unlock the next accepted run clears every lock record.
	f.leaseRunFake.runErr = nil
	s.RunDueReadGrants(ctx)
	if got := s.LeaseRejections(); len(got) != 0 {
		t.Fatalf("lock record kept after unlock: %+v", got)
	}
}

func TestRejectionsOfGoneLeasesAreDropped(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	s, f, _ := setupRefusals(t, &now, errArtifactMismatch)
	ctx := context.Background()
	s.RunDueReadGrants(ctx)
	if len(s.LeaseRejections()) != 1 {
		t.Fatal("no rejection recorded")
	}
	f.grants = nil // revoked and gone from the executor's list
	now = now.Add(time.Minute)
	s.RunDueReadGrants(ctx)
	if got := s.LeaseRejections(); len(got) != 0 {
		t.Fatalf("rejection of a gone lease kept: %+v", got)
	}
}

func TestRejectionCodeIsBoundedAndPlain(t *testing.T) {
	for msg, want := range map[string]string{
		"artifact_mismatch: artifact bytes do not hash to the granted value": "artifact_mismatch",
		"read_grant_does_not_cover":            "read_grant_does_not_cover",
		"Artifact Mismatch: shouting":          "refused",
		"<script>: x":                          "refused",
		strings.Repeat("a", 65) + ": too long": "refused",
		"artifact_mismatch\xff: bad utf-8":     "refused",
		"":                                     "refused",
	} {
		if got := rejectionCode(status.Error(codes.PermissionDenied, msg)); got != want {
			t.Errorf("%q: code %q, want %q", msg, got, want)
		}
	}
	if got := rejectionCode(context.DeadlineExceeded); got != "refused" {
		t.Errorf("non-status error: %q", got)
	}
}

func TestRejectionTrackingIsBounded(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	r := &leaseRejections{}
	for i := 0; i < maxLeaseRejections+50; i++ {
		r.refused(testGrantID, "docker.list", fmt.Sprintf("host%d", i), "artifact_mismatch", now, true)
	}
	r.mu.Lock()
	n := len(r.targets)
	r.mu.Unlock()
	if n > maxLeaseRejections {
		t.Fatalf("%d tracked targets, limit %d", n, maxLeaseRejections)
	}
}
