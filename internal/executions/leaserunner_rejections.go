// SPDX-License-Identifier: AGPL-3.0-or-later

package executions

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc/status"
)

// Refusals of scheduled lease runs. A lease whose action no longer matches
// the module (artifact_mismatch after an update) is refused by the executor
// on every run; before, the runner asked again every minute on every host
// and logged each refusal, so the journal filled and nobody saw the cause.
// The runner now remembers the newest refusal per lease, action and host,
// asks again with exponential backoff up to once per hour, logs the same
// refusal of a lease action at most once per hour, and shows it on the
// lease pages and the dashboard (LeaseRejections). The executor stays the
// only authority: nothing here grants or widens a run, it only asks less.

const (
	// leaseRetryBase is the wait after the first refusal of a lease action
	// on a host; it doubles with every further refusal of the same code.
	leaseRetryBase = time.Minute
	// leaseRetryMax caps the wait: a refused lease action is still asked
	// once per hour, so it runs again soon after the cause is fixed.
	leaseRetryMax = time.Hour
	// leaseRejectLogEvery is how often the same refusal (lease, action,
	// code) is logged; the line counts the refusals suppressed since.
	leaseRejectLogEvery = time.Hour
	// maxLeaseRejections bounds the tracked lease, action and host entries
	// (and the log entries); past it new refusals are logged and retried
	// as before but not tracked.
	maxLeaseRejections = 4096
	// maxRejectionCodeLen bounds the code taken from an executor refusal.
	maxRejectionCodeLen = 64
	// rejectionCodeUnknown stands for a refusal without a plain code.
	rejectionCodeUnknown = "refused"
)

// rejectionCodeRe is the form of an executor refusal code
// (permit.Code, "vault_locked").
var rejectionCodeRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// rejectionCode returns the code that prefixes an executor refusal
// ("artifact_mismatch: ..."), or "refused" when the message has none in
// the plain bounded form. The message is the executor's, so it is checked
// before it reaches a page or a log key.
func rejectionCode(err error) string {
	st, ok := status.FromError(err)
	if !ok {
		return rejectionCodeUnknown
	}
	msg := st.Message()
	code, _, _ := strings.Cut(msg, ":")
	if code == "" || len(code) > maxRejectionCodeLen || !utf8.ValidString(code) || !rejectionCodeRe.MatchString(code) {
		return rejectionCodeUnknown
	}
	return code
}

// LeaseRejection is the newest executor refusal of one action of one read
// lease, as the scheduled runner saw it.
type LeaseRejection struct {
	GrantID  string
	ActionID string
	// Code is the executor's refusal code, e.g. "artifact_mismatch" or
	// "vault_locked"; "refused" when the refusal had no plain code.
	Code string
	// Since is the first refusal with this code, Last the newest.
	Since, Last time.Time
	// Hosts is the number of the lease's hosts whose last run of this
	// action was refused with Code.
	Hosts int
}

type leaseTargetKey struct{ grant, action, host string }

// leaseRetry is the refusal state of one lease action on one host.
type leaseRetry struct {
	code        string
	first, last time.Time
	next        time.Time // not asked again before
	fails       int       // consecutive refusals with code
}

type leaseLogKey struct{ grant, action, code string }

// leaseLogState is when a refusal was last logged and how many of the same
// refusals were not logged since.
type leaseLogState struct {
	at         time.Time
	suppressed int
}

// leaseRejections tracks the refusals of scheduled lease runs in memory.
// The zero value is ready. After a restart the first refusal is logged and
// shown again, which is the behaviour wanted.
type leaseRejections struct {
	mu      sync.Mutex
	targets map[leaseTargetKey]*leaseRetry
	logs    map[leaseLogKey]*leaseLogState
}

// wait reports whether the lease action on host was refused and its retry
// time has not come.
func (r *leaseRejections) wait(grant, action, host string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.targets[leaseTargetKey{grant, action, host}]
	return ok && now.Before(e.next)
}

// refused records a refusal with code. backoff false records it without a
// wait (the lock: runs resume on the tick after `nebula unlock`).
func (r *leaseRejections) refused(grant, action, host, code string, now time.Time, backoff bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := leaseTargetKey{grant, action, host}
	e, ok := r.targets[k]
	if !ok {
		if len(r.targets) >= maxLeaseRejections {
			return
		}
		if r.targets == nil {
			r.targets = map[leaseTargetKey]*leaseRetry{}
		}
		e = &leaseRetry{}
		r.targets[k] = e
	}
	if e.code != code {
		e.code, e.first, e.fails = code, now, 0
	}
	e.fails++
	e.last, e.next = now, now
	if backoff {
		e.next = now.Add(leaseRetryWait(e.fails))
	}
}

// leaseRetryWait is the wait after the n-th consecutive refusal: one
// minute, doubled per refusal, at most one hour.
func leaseRetryWait(n int) time.Duration {
	d := leaseRetryBase
	for i := 1; i < n && d < leaseRetryMax; i++ {
		d *= 2
	}
	return min(d, leaseRetryMax)
}

// shouldLog reports whether this refusal of a lease action is logged, and
// how many of the same refusals were not logged since the last line. The
// first refusal and a new code are logged at once, a repeat once per hour.
func (r *leaseRejections) shouldLog(grant, action, code string, now time.Time) (bool, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := leaseLogKey{grant, action, code}
	e, ok := r.logs[k]
	if !ok {
		if len(r.logs) >= maxLeaseRejections {
			return true, 0 // untracked: log as before rather than hide it
		}
		if r.logs == nil {
			r.logs = map[leaseLogKey]*leaseLogState{}
		}
		r.logs[k] = &leaseLogState{at: now}
		return true, 0
	}
	if now.Sub(e.at) < leaseRejectLogEvery {
		e.suppressed++
		return false, 0
	}
	n := e.suppressed
	e.at, e.suppressed = now, 0
	return true, n
}

// accepted forgets the refusal of a lease action on host after the
// executor accepted its run. Any accepted run means the executor is
// unlocked, so every lock record goes too. It reports whether the lease
// action had a refusal and now has none on any host.
func (r *leaseRejections) accepted(grant, action, host string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.targets) == 0 {
		return false
	}
	k := leaseTargetKey{grant, action, host}
	_, had := r.targets[k]
	delete(r.targets, k)
	for tk, e := range r.targets {
		if e.code == executorLockedCode {
			delete(r.targets, tk)
		}
	}
	for tk := range r.targets {
		if tk.grant == grant && tk.action == action {
			return false
		}
	}
	for lk := range r.logs {
		if lk.grant == grant && lk.action == action || lk.code == executorLockedCode {
			delete(r.logs, lk)
		}
	}
	return had
}

// prune drops the entries of leases the runner no longer runs (revoked,
// expired or gone from the executor).
func (r *leaseRejections) prune(active map[string]bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.targets {
		if !active[k.grant] {
			delete(r.targets, k)
		}
	}
	for k := range r.logs {
		if !active[k.grant] {
			delete(r.logs, k)
		}
	}
}

// list returns one LeaseRejection per lease action: the newest code over
// its hosts, with the hosts refused with that code.
func (r *leaseRejections) list() []LeaseRejection {
	r.mu.Lock()
	defer r.mu.Unlock()
	type ga struct{ grant, action string }
	// The code of the newest refusal per lease action (ties: the smaller
	// code, so the result does not depend on map order).
	newest := map[ga]*leaseRetry{}
	for k, e := range r.targets {
		g := ga{k.grant, k.action}
		if n, ok := newest[g]; !ok || e.last.After(n.last) || e.last.Equal(n.last) && e.code < n.code {
			newest[g] = e
		}
	}
	by := map[ga]*LeaseRejection{}
	for k, e := range r.targets {
		g := ga{k.grant, k.action}
		if e.code != newest[g].code {
			continue
		}
		cur, ok := by[g]
		if !ok {
			by[g] = &LeaseRejection{GrantID: k.grant, ActionID: k.action, Code: e.code, Since: e.first, Last: e.last, Hosts: 1}
			continue
		}
		cur.Hosts++
		if e.first.Before(cur.Since) {
			cur.Since = e.first
		}
		if e.last.After(cur.Last) {
			cur.Last = e.last
		}
	}
	out := make([]LeaseRejection, 0, len(by))
	for _, v := range by {
		out = append(out, *v)
	}
	slices.SortFunc(out, func(a, b LeaseRejection) int {
		return cmp.Or(cmp.Compare(a.GrantID, b.GrantID), cmp.Compare(a.ActionID, b.ActionID))
	})
	return out
}

// LeaseRejections returns the current refusals of scheduled lease runs,
// one per lease action, sorted by lease and action. A lease action whose
// runs the executor accepts again is not in the list.
func (s *Service) LeaseRejections() []LeaseRejection {
	return s.rejections.list()
}
