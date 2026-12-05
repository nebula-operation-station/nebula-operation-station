// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/nebula-operation-station/nebula-operation-station/internal/canonical"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimbaseline"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

// I2 baseline proposal and approval (ADR 0015 D7 "The executor alone
// decides what goes into a baseline", "Critical-class entries are approved
// only in the executor-local CLI"; IG-06; decision (c) option 1 of
// docs/implementation/integrity-wiring-decisions.md).
//
// The executor builds every proposal itself and computes its digest with
// fimbaseline.NewBaseline:
//
//   - non-initial: the server's approved list, held only after
//     CompareBaselineList recomputed its digest and found it equal to the
//     executor-held approved digest (a mismatch is
//     `integrity.baseline_tamper` and drops the held list and the pending
//     proposal), plus, for every path the server names, the record values
//     of the executor's retained run (fi06) or the removal of the entry
//     where that run shows the path absent;
//   - initial: the whole retained run, for a host without approved digest.
//
// The server only names paths. An approval stores exactly the digest of
// the executor's stored proposal; the digest a request carries only
// selects that proposal. StoreApprovedBaselineDigest checks the previous
// digest in its transaction (compare-and-swap), so a proposal built on a
// baseline that changed meanwhile is refused.
//
// Critical class: the derivation of the critical-class set from the SSH
// configuration does not exist yet. Until it does, the executor has no
// usable derived set for any host, and the ADR rule for that case applies
// (ADR 0015 D7 "Unclassifiable means critical"): every entry a proposal
// adds, changes or removes is critical-class. So every proposal is CLI-only
// (ApproveBaselineCLI, admin role), changes exactly one entry (the initial
// proposal excepted), and carries no browser challenge;
// CommitBaselineProposal refuses all of them.
//
// Proposals and verified lists are held in executor memory, at most one
// proposal per host; an executor restart drops them and the admin requests
// a new proposal.

// Limits of the proposal store (ADR 0015 D7 "The proposal store is
// bounded"). The store keeps at most one proposal per host.
const (
	// baselineProposalTTL: a stored proposal expires seven days after the
	// executor built it (executor clock).
	baselineProposalTTL = 7 * 24 * time.Hour
	// maxProposalsPerHostHour: proposal builds per host in a sliding hour;
	// further requests are refused without evicting anything.
	maxProposalsPerHostHour = 30
	// maxProposalPaths bounds the paths one request may name.
	maxProposalPaths = 256
	// maxProposalBytes bounds the stored difference of one non-initial
	// proposal.
	maxProposalBytes = 16 << 20
	// maxInitialProposalBytes bounds an initial proposal: the D6 per-run
	// document limit.
	maxInitialProposalBytes = fimscan.MaxDocumentBytes
	// maxProposalStoreBytes bounds all stored proposals of all hosts.
	maxProposalStoreBytes = 2 << 30
	// maxHeldBaselineLists bounds the verified approved lists held for
	// proposals; the least recently verified one is dropped first.
	maxHeldBaselineLists = 4
	// maxBaselineAssertionBytes bounds a relayed browser assertion.
	maxBaselineAssertionBytes = 16 << 10
	// proposalRecordOverhead is the counted size of one stored record
	// besides its path and link bytes.
	proposalRecordOverhead = 128
)

// heldBaselineList is a server list whose digest the executor recomputed
// and found equal to its approved digest.
type heldBaselineList struct {
	digest string
	list   *fimbaseline.Baseline
	at     time.Time
}

// proposalEntry is one difference entry of a stored proposal, with the
// values the executor stored when it built the proposal.
type proposalEntry struct {
	path     []byte
	change   pb.BaselineChange
	old, new *fimscan.Record
	critical bool
}

// baselineProposal is a stored proposal.
type baselineProposal struct {
	host, digest, previous string
	initial                bool
	runID                  string
	created, expiry        time.Time
	cliOnly                bool
	entryCount, critical   int
	entries                []proposalEntry
	bytes                  int64
}

// baselineApprovalState is the executor's I2 proposal state of one Service.
type baselineApprovalState struct {
	mu      sync.Mutex
	held    map[string]heldBaselineList
	pending map[string]*baselineProposal
	built   map[string][]time.Time
}

// baselineApprovals maps a Service to its proposal state. It lives here
// and not in Service so the proposal code stays in this file; production
// has one Service.
var baselineApprovals struct {
	mu sync.Mutex
	m  map[*Service]*baselineApprovalState
}

func (s *Service) baselineApprovalState() *baselineApprovalState {
	baselineApprovals.mu.Lock()
	defer baselineApprovals.mu.Unlock()
	if baselineApprovals.m == nil {
		baselineApprovals.m = make(map[*Service]*baselineApprovalState)
	}
	st := baselineApprovals.m[s]
	if st == nil {
		st = &baselineApprovalState{
			held:    make(map[string]heldBaselineList),
			pending: make(map[string]*baselineProposal),
			built:   make(map[string][]time.Time),
		}
		baselineApprovals.m[s] = st
	}
	return st
}

// holdVerifiedBaselineList keeps a list whose digest matched the approved
// digest as the base of the host's next proposal.
func (s *Service) holdVerifiedBaselineList(host, digest string, list *fimbaseline.Baseline) {
	st := s.baselineApprovalState()
	st.mu.Lock()
	defer st.mu.Unlock()
	if _, ok := st.held[host]; !ok && len(st.held) >= maxHeldBaselineLists {
		oldest := ""
		for h, l := range st.held {
			if oldest == "" || l.at.Before(st.held[oldest].at) {
				oldest = h
			}
		}
		delete(st.held, oldest)
	}
	st.held[host] = heldBaselineList{digest: digest, list: list, at: s.clock()}
}

// dropBaselineState forgets the host's held list and, on a tamper, its
// pending proposal: nothing built on a list the server rewrote is approved.
func (s *Service) dropBaselineState(host string, pending bool) {
	st := s.baselineApprovalState()
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.held, host)
	if pending {
		delete(st.pending, host)
	}
}

// criticalClass reports whether a difference entry is critical-class. No
// usable derived set exists for any host until the SSH configuration
// derivation is wired, so every entry is (ADR 0015 D7 "Unclassifiable
// means critical").
func criticalClass(proposalEntry) bool { return true }

// validProposalPath applies the D6 path rules fimbaseline enforces.
func validProposalPath(p []byte) bool {
	if len(p) < 2 || len(p) > fimbaseline.MaxPathBytes || p[0] != '/' || p[len(p)-1] == '/' || bytes.IndexByte(p, 0) >= 0 {
		return false
	}
	comps := strings.Split(string(p[1:]), "/")
	if len(comps) > fimbaseline.MaxPathDepth {
		return false
	}
	for _, c := range comps {
		if c == "" || c == "." || c == ".." {
			return false
		}
	}
	return true
}

func checkProposeRequest(req *pb.ProposeBaselineRequest) error {
	if !canonical.ValidHostID(req.GetHostId()) {
		return status.Error(codes.InvalidArgument, "propose baseline: host_id is malformed")
	}
	paths := req.GetPaths()
	if req.GetInitial() {
		if len(paths) != 0 {
			return status.Error(codes.InvalidArgument, "propose baseline: an initial proposal names no paths")
		}
		return nil
	}
	if len(paths) == 0 || len(paths) > maxProposalPaths {
		return status.Errorf(codes.InvalidArgument, "propose baseline: name 1 to %d paths", maxProposalPaths)
	}
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		if !validProposalPath(p) {
			return status.Error(codes.InvalidArgument, "propose baseline: a path is malformed")
		}
		if seen[string(p)] {
			return status.Error(codes.InvalidArgument, "propose baseline: a path is named twice")
		}
		seen[string(p)] = true
	}
	return nil
}

func recordFromStore(r *executordb.FIMRecord) fimscan.Record {
	rec := fimRecordFromStore(r)
	rec.Path = bytes.Clone(rec.Path)
	if len(rec.Link) == 0 {
		rec.Link = nil
	} else {
		rec.Link = bytes.Clone(rec.Link)
	}
	return rec
}

func sameRecord(a, b *fimscan.Record) bool {
	return bytes.Equal(a.Path, b.Path) && a.Type == b.Type && a.Size == b.Size && a.Mode == b.Mode &&
		a.UID == b.UID && a.GID == b.GID && a.Inode == b.Inode && a.Mtime == b.Mtime && a.Ctime == b.Ctime &&
		a.Hash == b.Hash && bytes.Equal(a.Link, b.Link)
}

func unhashedFile(r *fimscan.Record) bool {
	return r.Type == fimscan.TypeFile && r.Hash.Kind == fimscan.HashNone
}

func recordBytes(r *fimscan.Record) int64 {
	if r == nil {
		return 0
	}
	return int64(len(r.Path) + len(r.Link) + proposalRecordOverhead)
}

// buildInitialProposal builds the first baseline of a host from its whole
// retained run.
func buildInitialProposal(set executordb.FIMRetainedSet, recs []executordb.FIMRecord) (*baselineProposal, error) {
	res := &fimscan.Result{ProfileID: set.ProfileID, Mode: fimscan.ModeFull, Records: make([]fimscan.Record, len(recs))}
	p := &baselineProposal{host: set.HostID, initial: true, runID: set.ExecutionID, entries: make([]proposalEntry, 0, len(recs))}
	for i := range recs {
		res.Records[i] = recordFromStore(&recs[i])
		if unhashedFile(&res.Records[i]) {
			return nil, status.Error(codes.FailedPrecondition,
				"propose baseline: the retained run has files without a current content hash; a full run must hash them first")
		}
		e := proposalEntry{path: res.Records[i].Path, change: pb.BaselineChange_BASELINE_CHANGE_ADDED, new: &res.Records[i]}
		e.critical = criticalClass(e)
		p.bytes += recordBytes(e.new)
		p.entries = append(p.entries, e)
	}
	if p.bytes > maxInitialProposalBytes {
		return nil, status.Error(codes.ResourceExhausted, "propose baseline: the initial run is above the proposal limit")
	}
	b, err := fimbaseline.NewBaseline(res)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "propose baseline: the retained run does not form a baseline")
	}
	p.digest, p.entryCount = b.Digest().String(), b.Len()
	return p, nil
}

// buildProposal applies the named paths to the verified approved list with
// the values of the retained run.
func buildProposal(held heldBaselineList, set executordb.FIMRetainedSet, recs []executordb.FIMRecord, paths [][]byte) (*baselineProposal, error) {
	if held.list.ProfileID() != set.ProfileID {
		return nil, status.Error(codes.FailedPrecondition, "propose baseline: the retained run has another profile than the approved list")
	}
	run := make(map[string]*executordb.FIMRecord, len(recs))
	for i := range recs {
		run[string(recs[i].Path)] = &recs[i]
	}
	listed := held.list.Entries()
	idx := make(map[string]int, len(listed))
	for i := range listed {
		idx[string(listed[i].Path)] = i
	}
	p := &baselineProposal{host: set.HostID, previous: held.digest, runID: set.ExecutionID}
	drop := make(map[string]bool)
	var added []fimscan.Record
	for _, path := range paths {
		r, inRun := run[string(path)]
		i, inList := idx[string(path)]
		e := proposalEntry{path: bytes.Clone(path)}
		switch {
		case inRun:
			rec := recordFromStore(r)
			if unhashedFile(&rec) {
				return nil, status.Error(codes.FailedPrecondition,
					"propose baseline: a named path has no current content hash; a full run must hash it first")
			}
			if inList && sameRecord(&listed[i], &rec) {
				continue
			}
			e.change, e.new = pb.BaselineChange_BASELINE_CHANGE_ADDED, &rec
			if inList {
				old := listed[i]
				e.change, e.old = pb.BaselineChange_BASELINE_CHANGE_CHANGED, &old
				drop[string(path)] = true
			}
			added = append(added, rec)
		case inList:
			old := listed[i]
			e.change, e.old = pb.BaselineChange_BASELINE_CHANGE_REMOVED, &old
			drop[string(path)] = true
		default:
			return nil, status.Error(codes.FailedPrecondition,
				"propose baseline: a named path is neither in the retained run nor in the approved list")
		}
		e.critical = criticalClass(e)
		p.bytes += recordBytes(e.old) + recordBytes(e.new)
		p.entries = append(p.entries, e)
	}
	switch {
	case len(p.entries) == 0:
		return nil, status.Error(codes.FailedPrecondition, "propose baseline: the named paths change nothing")
	case len(p.entries) > 1 && p.hasCritical():
		return nil, status.Error(codes.FailedPrecondition,
			"propose baseline: a critical-class change is proposed one entry at a time")
	case p.bytes > maxProposalBytes:
		return nil, status.Error(codes.ResourceExhausted, "propose baseline: the difference is above the proposal limit")
	}
	res := &fimscan.Result{ProfileID: set.ProfileID, Mode: fimscan.ModeFull, Mounts: held.list.Mounts()}
	for i := range listed {
		if !drop[string(listed[i].Path)] {
			res.Records = append(res.Records, listed[i])
		}
	}
	res.Records = append(res.Records, added...)
	b, err := fimbaseline.NewBaseline(res)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "propose baseline: the proposed list does not form a baseline")
	}
	p.digest, p.entryCount = b.Digest().String(), b.Len()
	return p, nil
}

func (p *baselineProposal) hasCritical() bool {
	for _, e := range p.entries {
		if e.critical {
			return true
		}
	}
	return false
}

func recordToProto(r *fimscan.Record) *pb.BaselineListEntry {
	if r == nil {
		return nil
	}
	e := &pb.BaselineListEntry{
		Path: bytes.Clone(r.Path), Type: pb.BaselineEntryType(r.Type), Size: r.Size, Mode: r.Mode,
		Uid: r.UID, Gid: r.GID, Inode: r.Inode, Mtime: r.Mtime, Ctime: r.Ctime,
		HashKind: pb.BaselineHashKind(r.Hash.Kind + 1), SecretBearingPath: r.Hash.Secret,
	}
	if r.Hash.Kind != fimscan.HashNone {
		e.HashSum = bytes.Clone(r.Hash.Sum[:])
	}
	if len(r.Link) > 0 {
		e.Link = bytes.Clone(r.Link)
	}
	return e
}

// render returns the proposal from the executor's store; full adds every
// difference entry (for an initial proposal every critical-class entry).
func (p *baselineProposal) render(full bool) *pb.BaselineProposal {
	out := &pb.BaselineProposal{
		HostId: p.host, ProposalDigest: p.digest, Initial: p.initial, RunId: p.runID,
		CreatedUnix: p.created.Unix(), ExpiryUnix: p.expiry.Unix(), CliOnly: p.cliOnly,
		EntryCount: uint32(p.entryCount), CriticalClassEntryCount: uint32(p.critical),
	}
	if !full {
		return out
	}
	for _, e := range p.entries {
		if p.initial && !e.critical {
			continue
		}
		out.Entries = append(out.Entries, &pb.BaselineProposalEntry{
			Path: bytes.Clone(e.path), Change: e.change, OldRecord: recordToProto(e.old),
			NewRecord: recordToProto(e.new), CriticalClass: e.critical,
		})
	}
	return out
}

// pendingProposal returns the host's unexpired proposal; st.mu is held.
func (st *baselineApprovalState) pendingProposal(host string, now time.Time) *baselineProposal {
	p := st.pending[host]
	if p != nil && now.After(p.expiry) {
		delete(st.pending, host)
		return nil
	}
	return p
}

// admitBuild applies the hourly build limit; st.mu is held. It first
// removes every build outside the hour of every host and every host left
// without builds, so the map holds only hosts that passed the proposal
// pre-checks (a retained run, a matching digest state) within the last
// hour.
func (st *baselineApprovalState) admitBuild(host string, now time.Time) bool {
	for h, ts := range st.built {
		kept := ts[:0]
		for _, t := range ts {
			if now.Sub(t) < time.Hour {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(st.built, h)
		} else {
			st.built[h] = kept
		}
	}
	if len(st.built[host]) >= maxProposalsPerHostHour {
		return false
	}
	st.built[host] = append(st.built[host], now)
	return true
}

// store keeps p as the host's only proposal within the executor-wide byte
// cap, evicting the oldest non-initial proposals of other hosts; st.mu is
// held.
func (st *baselineApprovalState) store(p *baselineProposal) error {
	total := p.bytes
	for h, q := range st.pending {
		if h != p.host {
			total += q.bytes
		}
	}
	for total > maxProposalStoreBytes {
		var oldest *baselineProposal
		for h, q := range st.pending {
			if h != p.host && !q.initial && (oldest == nil || q.created.Before(oldest.created)) {
				oldest = q
			}
		}
		if oldest == nil {
			return status.Error(codes.ResourceExhausted, "propose baseline: the executor proposal store is full")
		}
		delete(st.pending, oldest.host)
		total -= oldest.bytes
	}
	st.pending[p.host] = p
	return nil
}

func (s *Service) proposeBaseline(req *pb.ProposeBaselineRequest, by string) (*pb.ProposeBaselineResponse, error) {
	if err := checkProposeRequest(req); err != nil {
		return nil, err
	}
	host := req.GetHostId()
	if s.db == nil {
		return nil, status.Error(codes.Internal, "propose baseline: executor database not configured")
	}
	// Pre-checks that read no run: a request that fails them uses no build
	// slot and adds no limiter entry, so unknown hosts cannot grow executor
	// memory or use up the slots of a real host.
	approved, haveDigest, err := s.approvedBaselineDigest(host, by)
	if err != nil {
		return nil, status.Error(codes.Internal, "propose baseline: the approved digest could not be read")
	}
	if _, err := s.db.FIMRetainedSetOf(host); err != nil {
		return nil, s.retainedRunError(host, by, err)
	}
	initial := req.GetInitial()
	switch {
	case initial && haveDigest:
		return nil, status.Error(codes.FailedPrecondition, "propose baseline: the host already has an approved baseline")
	case !initial && !haveDigest:
		return nil, status.Error(codes.FailedPrecondition, "propose baseline: the host has no approved baseline; propose the initial one")
	}
	st := s.baselineApprovalState()
	st.mu.Lock()
	held, ok := st.held[host]
	if !initial && (!ok || held.digest != approved.Digest) {
		st.mu.Unlock()
		return nil, status.Error(codes.FailedPrecondition,
			"propose baseline: no approved list verified against the executor digest; compare the approved list first")
	}
	now := s.clock()
	admitted := st.admitBuild(host, now)
	st.mu.Unlock()
	if !admitted {
		return nil, status.Error(codes.ResourceExhausted, "propose baseline: too many proposals for the host in the last hour")
	}

	// Reading the run and building the proposal happen without st.mu, so
	// one build does not block compares, listings and approvals.
	set, recs, err := s.db.FIMRetainedRecords(host)
	if err != nil {
		return nil, s.retainedRunError(host, by, err)
	}
	var p *baselineProposal
	if initial {
		p, err = buildInitialProposal(set, recs)
	} else {
		p, err = buildProposal(held, set, recs, req.GetPaths())
	}
	if err != nil {
		return nil, err
	}
	p.created, p.expiry = now, now.Add(baselineProposalTTL)
	for _, e := range p.entries {
		if e.critical {
			p.critical++
		}
	}
	// Without a derived set every proposal is CLI-only, so no browser
	// challenge is issued.
	p.cliOnly = p.initial || p.critical > 0
	if !p.cliOnly {
		return nil, status.Error(codes.Internal, "propose baseline: browser approval is not available")
	}
	resp := &pb.ProposeBaselineResponse{Proposal: p.render(true)}
	if proto.Size(resp) > MaxResponseSize {
		return nil, status.Error(codes.ResourceExhausted, "propose baseline: the proposal is above the response limit")
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	// The list the proposal was built on must still be the held one: a
	// tamper or an approval during the build dropped or replaced it.
	if cur, ok := st.held[host]; !initial && (!ok || cur.digest != held.digest || cur.list != held.list) {
		return nil, status.Error(codes.FailedPrecondition,
			"propose baseline: the approved list changed while the proposal was built; compare the approved list again")
	}
	if err := st.store(p); err != nil {
		return nil, err
	}
	s.auditLog(slog.LevelInfo, "integrity_baseline_proposed", slog.String("by", by), slog.String("host", host),
		slog.String("proposal_digest", p.digest), slog.String("previous_digest", p.previous),
		slog.Bool("initial", p.initial), slog.String("run", p.runID),
		slog.Int("difference_entries", len(p.entries)), slog.Int("critical_class_entries", p.critical))
	return resp, nil
}

// retainedRunError maps an error reading the host's retained run.
func (s *Service) retainedRunError(host, by string, err error) error {
	if errors.Is(err, executordb.ErrNoFIMRetainedSet) {
		return status.Error(codes.FailedPrecondition, "propose baseline: the executor holds no complete run for the host")
	}
	s.auditLog(slog.LevelError, "integrity_baseline_retained_unreadable", slog.String("by", by),
		slog.String("host", host), slog.String("detail", err.Error()))
	return status.Error(codes.Internal, "propose baseline: the retained run could not be read")
}

// ProposeBaseline builds and stores the host's proposal from the
// executor's own data; the method table allows server and admin.
func (s *Service) ProposeBaseline(ctx context.Context, req *pb.ProposeBaselineRequest) (*pb.ProposeBaselineResponse, error) {
	return s.proposeBaseline(req, callerName(ctx))
}

// ListPendingBaselines lists or renders the host's stored proposal; it
// approves nothing. The method table allows server and admin.
func (s *Service) ListPendingBaselines(_ context.Context, req *pb.ListPendingBaselinesRequest) (*pb.ListPendingBaselinesResponse, error) {
	host, digest := req.GetHostId(), req.GetProposalDigest()
	if !canonical.ValidHostID(host) {
		return nil, status.Error(codes.InvalidArgument, "pending baselines: host_id is malformed")
	}
	if digest != "" && !executordb.ValidBaselineDigest(digest) {
		return nil, status.Error(codes.InvalidArgument, "pending baselines: proposal_digest must be lowercase hex SHA-256")
	}
	st := s.baselineApprovalState()
	st.mu.Lock()
	defer st.mu.Unlock()
	p := st.pendingProposal(host, s.clock())
	out := &pb.ListPendingBaselinesResponse{}
	switch {
	case digest == "":
		if p != nil {
			out.Proposals = append(out.Proposals, p.render(false))
		}
	case p == nil || p.digest != digest:
		return nil, status.Error(codes.NotFound, "pending baselines: no stored proposal with this digest")
	default:
		out.Proposals = append(out.Proposals, p.render(true))
	}
	if proto.Size(out) > MaxResponseSize {
		return nil, status.Error(codes.ResourceExhausted, "pending baselines: the proposal is above the response limit")
	}
	return out, nil
}

// CommitBaselineProposal is the browser approval. Without a usable derived
// set every proposal is critical-class, and an initial proposal is never
// approved by a browser, so it refuses every stored proposal and points
// to the CLI; no browser challenge was issued. The method table allows
// server and admin.
func (s *Service) CommitBaselineProposal(ctx context.Context, req *pb.CommitBaselineProposalRequest) (*pb.CommitBaselineProposalResponse, error) {
	host, a := req.GetHostId(), req.GetAssertionJson()
	switch {
	case !canonical.ValidHostID(host):
		return nil, status.Error(codes.InvalidArgument, "commit baseline proposal: host_id is malformed")
	case len(a) == 0 || len(a) > maxBaselineAssertionBytes || !utf8.Valid(a):
		return nil, status.Errorf(codes.InvalidArgument, "commit baseline proposal: assertion must be 1 to %d bytes of UTF-8", maxBaselineAssertionBytes)
	}
	st := s.baselineApprovalState()
	st.mu.Lock()
	p := st.pendingProposal(host, s.clock())
	st.mu.Unlock()
	if p == nil {
		return nil, status.Error(codes.NotFound, "commit baseline proposal: no stored proposal for the host")
	}
	s.auditLog(slog.LevelWarn, "integrity_baseline_browser_refused", slog.String("by", callerName(ctx)),
		slog.String("host", host), slog.String("proposal_digest", p.digest), slog.Bool("initial", p.initial),
		slog.Int("critical_class_entries", p.critical))
	return nil, status.Error(codes.FailedPrecondition,
		"commit baseline proposal: the proposal is initial or changes a critical-class entry; approve it with `nebula integrity approve`")
}

func (s *Service) approveBaselineCLI(req *pb.ApproveBaselineCLIRequest, by string) (*pb.ApproveBaselineCLIResponse, error) {
	host, digest := req.GetHostId(), req.GetProposalDigest()
	if !canonical.ValidHostID(host) {
		return nil, status.Error(codes.InvalidArgument, "approve baseline: host_id is malformed")
	}
	if !executordb.ValidBaselineDigest(digest) {
		return nil, status.Error(codes.InvalidArgument, "approve baseline: proposal_digest must be lowercase hex SHA-256")
	}
	if s.db == nil {
		return nil, status.Error(codes.Internal, "approve baseline: executor database not configured")
	}
	st := s.baselineApprovalState()
	st.mu.Lock()
	defer st.mu.Unlock()
	p := st.pendingProposal(host, s.clock())
	if p == nil || p.digest != digest {
		return nil, status.Error(codes.NotFound, "approve baseline: no stored proposal with this digest")
	}
	if p.initial != req.GetInitial() {
		return nil, status.Error(codes.FailedPrecondition, "approve baseline: --initial must be given exactly for the initial proposal")
	}
	if !p.initial && len(p.entries) != 1 && p.hasCritical() {
		return nil, status.Error(codes.FailedPrecondition, "approve baseline: a critical-class proposal must change exactly one entry")
	}
	d := executordb.BaselineDigest{HostID: host, Digest: p.digest, PreviousDigest: p.previous, Kind: executordb.BaselineApprovalCLI}
	if p.initial {
		d.Kind = executordb.BaselineApprovalInitial
	}
	stored, err := s.db.StoreApprovedBaselineDigest(d)
	if errors.Is(err, executordb.ErrBaselineDigestStale) {
		delete(st.pending, host)
		s.auditLog(slog.LevelWarn, "integrity_baseline_approval_stale", slog.String("by", by), slog.String("host", host),
			slog.String("proposal_digest", p.digest), slog.String("previous_digest", p.previous))
		return nil, status.Error(codes.FailedPrecondition,
			"approve baseline: the approved baseline changed since the proposal was built; request a new proposal")
	}
	if err != nil {
		s.auditLog(slog.LevelError, "integrity_baseline_approval_failed", slog.String("by", by), slog.String("host", host),
			slog.String("proposal_digest", p.digest), slog.String("detail", err.Error()))
		return nil, status.Error(codes.Internal, "approve baseline: the approved digest could not be stored")
	}
	delete(st.pending, host)
	delete(st.held, host)
	s.auditLog(slog.LevelWarn, "integrity_baseline_approved", slog.String("by", by), slog.String("host", host),
		slog.String("digest", stored.Digest), slog.String("previous_digest", stored.PreviousDigest),
		slog.String("approval_kind", string(stored.Kind)), slog.String("run", p.runID),
		slog.Int("difference_entries", len(p.entries)), slog.Int("critical_class_entries", p.critical))
	return &pb.ApproveBaselineCLIResponse{HostId: host, Digest: stored.Digest}, nil
}

// ApproveBaselineCLI approves the stored proposal the digest selects
// (`nebula integrity approve [--initial]`); the method table allows the
// admin role only. The executor stores its own digest of that proposal,
// checking the previous digest in the same transaction.
func (s *Service) ApproveBaselineCLI(ctx context.Context, req *pb.ApproveBaselineCLIRequest) (*pb.ApproveBaselineCLIResponse, error) {
	return s.approveBaselineCLI(req, callerName(ctx))
}

// GetApprovedBaselineDigest returns the approved baseline digest the
// executor holds for a host, empty when it holds none, so `nebula integrity
// approve` shows the previous digest next to the new one (ADR 0015 D7,
// Entscheidung 04.12.2026 #11). It reads only that stored digest. The
// method table allows exactly the admin role: after PR #579 no answer the
// server role can reach carries the approved digest. An unreadable digest
// is an error, never an empty answer.
func (s *Service) GetApprovedBaselineDigest(ctx context.Context, req *pb.GetApprovedBaselineDigestRequest) (*pb.GetApprovedBaselineDigestResponse, error) {
	host := req.GetHostId()
	if !canonical.ValidHostID(host) {
		return nil, status.Error(codes.InvalidArgument, "approved baseline digest: host_id is malformed")
	}
	approved, ok, err := s.approvedBaselineDigest(host, callerName(ctx))
	if err != nil {
		return nil, status.Error(codes.Internal, "approved baseline digest: the approved digest could not be read")
	}
	out := &pb.GetApprovedBaselineDigestResponse{HostId: host}
	if ok {
		out.ApprovedDigest = approved.Digest
	}
	return out, nil
}
