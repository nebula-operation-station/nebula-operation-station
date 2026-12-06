// SPDX-License-Identifier: AGPL-3.0-or-later

package ui

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/canonical"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/web/templates"
)

// I2 baseline approval page (ADR 0015 D7 "The approval screen is rendered
// from the executor's data, and the assertion binds the executor-computed
// digest"; IG-06; docs/implementation/integrity-wiring-decisions.md
// section 1 "Approval" and "UI").
//
// Everything the page shows about a proposal comes from the executor's
// answer: the entries, the record values, the critical-class marks and the
// new digest. The server only names paths (ProposeBaseline) and relays the
// browser's assertion over the executor's challenge
// (CommitBaselineProposal). No request of this page carries a record value,
// a list or a digest; the executor builds the proposal, computes its digest
// and binds the challenge to it.
//
// A proposal the executor marks CLI-only (initial, or touching a
// critical-class entry) gets no approve button, only the pointer to
// `nebula integrity approve` on the executor host. The executor refuses a
// browser approval of such a proposal anyway.
//
// CLI approvals reach the server through this page (decided: confirmation
// by button on this page, designfragen #12 B, #15 C; there is no
// CLI-to-server channel and no other way in). The executor drops a
// proposal when the CLI approves it, and its approved state is not
// readable by the server role, so the page keeps the executor's full
// rendering of a CLI-only proposal while it is pending: the one requested
// here (ProposeBaseline), or, when the host page shows a pending CLI-only
// proposal it does not hold, the one ListPendingBaselines renders for its
// digest. Once that proposal is no longer pending, the host page offers to
// take over the server list; the POST (admin only, like every request of
// the page) hands the held rendering to ConfirmCLI, which stores the list
// only when the executor's CompareBaselineList answers match.
//
// Previous digest: BaselineProposal does not carry it (open maintainer
// question, as in `nebula integrity pending`); the page says so and does
// not show a server-side substitute. The executor binds the previous digest
// into its challenge and refuses an approval when its approved baseline
// changed meanwhile; the page shows that refusal and changes nothing.

// Paths and limits of the page.
const (
	// IntegrityBaselinePath is the overview page.
	IntegrityBaselinePath = "/integrity"
	// integrityHostPath is the per-host page; the host ID follows.
	integrityHostPath = "/integrity/host/"
	// integrityApproveScriptPath serves the page's approval script.
	integrityApproveScriptPath = "/integrity/approve.js"
	// integrityCallTimeout bounds one executor call of the page.
	integrityCallTimeout = 10 * time.Second
	// integrityOverviewBudget bounds all executor calls of one overview.
	integrityOverviewBudget = 8 * time.Second
	// maxIntegrityHosts bounds the hosts the overview shows.
	maxIntegrityHosts = 200
	// maxIntegrityPaths bounds the paths of one proposal request (the
	// executor's own limit, maxProposalPaths, is the same).
	maxIntegrityPaths = 256
	// maxIntegrityPathBytes bounds one named path (fimbaseline.MaxPathBytes
	// order of magnitude); the executor validates again.
	maxIntegrityPathBytes = 4096
	// maxIntegrityFormBytes bounds the propose form body.
	maxIntegrityFormBytes = 1 << 20
	// maxIntegrityEntries bounds the entries one page renders. A proposal
	// with more entries gets no approve button: the admin must see every
	// entry before approving.
	maxIntegrityEntries = 2000
	// maxIntegrityDisplayBytes bounds the escaped display form of one path
	// or link target.
	maxIntegrityDisplayBytes = 512
	// maxIntegrityText bounds other executor text, in bytes.
	maxIntegrityText = 300
	// maxIntegrityOptionsBytes bounds the executor's request options JSON.
	maxIntegrityOptionsBytes = 16 << 10
	// maxIntegrityAssertionBytes bounds the relayed assertion (the
	// executor's limit is the same).
	maxIntegrityAssertionBytes = 16 << 10
	// maxIntegrityHeld bounds the proposals the page holds for approval.
	maxIntegrityHeld = 64
	// integrityConfirmCLISuffix follows the per-host path: the POST that
	// confirms a CLI approval.
	integrityConfirmCLISuffix = "/confirm-cli"
	// maxIntegrityConfirmFormBytes bounds the confirmation form body (one
	// digest).
	maxIntegrityConfirmFormBytes = 4 << 10
	// integrityCLIConfirmWindow is how long after the proposal's expiry a
	// held CLI-only proposal may still be confirmed: the CLI approves it
	// up to its expiry.
	integrityCLIConfirmWindow = 24 * time.Hour
)

// integrityCSP is the page policy, the same as every other page
// (middleware.valueCSP): no inline script or style.
const integrityCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

// integrityUnavailableText is shown when the executor could not be asked.
const integrityUnavailableText = "not available: the executor could not be reached"

// integrityProposeUnavailableText answers a proposal request the executor
// could not be asked for.
const integrityProposeUnavailableText = "Executor not available: the proposal could not be requested."

// integrityNoServerListText is shown when the server holds no approved
// list for the host. A browser approval is recorded by applying the
// executor's difference entries to that list; without it the server could
// not follow the executor, so the page offers no browser approval (no
// approval past the server's list). A CLI approval is taken over only by
// the confirmation on this page (designfragen #12 B, #15 C; previously an
// open maintainer question).
const integrityNoServerListText = "The server holds no approved list for this host: it compares nothing for this host and this page offers no browser approval. Decided (designfragen #12 B, #15 C): approve the initial baseline on the executor host with the CLI, then confirm that approval once with the button on this page; the server takes the list over only when the executor confirms it."

// Texts of the CLI confirmation; every refusal says that nothing was
// taken over.
const (
	integrityConfirmStillPendingText = "This proposal is still pending at the executor: approve it with the CLI first. Nothing was taken over."
	integrityConfirmNotHeldText      = "This page holds no CLI-approved proposal with this digest for the host; open the host page again. Nothing was taken over."
	integrityConfirmUnavailableText  = "Executor not available: the list could not be confirmed. Nothing was taken over; try again."
	integrityConfirmNoneText         = "The executor holds no approved baseline for this host: approve the proposal with the CLI first. Nothing was taken over."
	integrityConfirmMismatchText     = "The executor did not confirm this list: it is not the baseline the executor approved (the executor reports integrity.baseline_tamper). Nothing was taken over."
	integrityConfirmFailedText       = "The server could not take over the list (see the server log). Nothing was taken over."
)

// ErrIntegrityNoServerList is returned (wrapped) by the Approved callback
// when the server holds no approved list for the host to record the
// approval on.
var ErrIntegrityNoServerList = errors.New("ui: integrity baseline: the server holds no approved list for the host")

// Errors the ConfirmCLI callback returns (wrapped); nothing is stored in
// any of these cases.
var (
	// ErrIntegrityCLIMismatch: the executor answered mismatch for the list.
	ErrIntegrityCLIMismatch = errors.New("ui: integrity baseline: the executor reports a mismatch of the confirmed list")
	// ErrIntegrityCLINone: the executor holds no approved baseline.
	ErrIntegrityCLINone = errors.New("ui: integrity baseline: the executor holds no approved baseline")
	// ErrIntegrityCLIUnavailable: the executor could not be asked.
	ErrIntegrityCLIUnavailable = errors.New("ui: integrity baseline: the executor could not confirm the list")
)

// IntegrityBaselineExecutor is the executor surface of the page.
type IntegrityBaselineExecutor interface {
	ProposeBaseline(ctx context.Context, in *pb.ProposeBaselineRequest, opts ...grpc.CallOption) (*pb.ProposeBaselineResponse, error)
	ListPendingBaselines(ctx context.Context, in *pb.ListPendingBaselinesRequest, opts ...grpc.CallOption) (*pb.ListPendingBaselinesResponse, error)
	CommitBaselineProposal(ctx context.Context, in *pb.CommitBaselineProposalRequest, opts ...grpc.CallOption) (*pb.CommitBaselineProposalResponse, error)
}

// Comparison answers of the executor about the server's approved list, as
// the server learned them from CompareBaselineList.
const (
	IntegrityComparisonMatch    = "match"
	IntegrityComparisonMismatch = "mismatch"
	IntegrityComparisonNone     = "none"
)

// IntegrityBaselineHost is one host of the overview.
type IntegrityBaselineHost struct {
	// ID is the canonical host ID.
	ID string
	// Comparison is the executor's latest answer to the server's list
	// (IntegrityComparison*), empty when it has not answered yet.
	Comparison string
	// ComparedAt is when it answered.
	ComparedAt time.Time
	// NoServerList is set when the server holds no approved list for the
	// host, so there is nothing to compare.
	NoServerList bool
}

// IntegrityBaselineOptions configure the page.
type IntegrityBaselineOptions struct {
	// Executor is asked for every proposal; required.
	Executor IntegrityBaselineExecutor
	// Hosts lists the hosts of the overview; required.
	Hosts func(ctx context.Context) ([]IntegrityBaselineHost, error)
	// ServerList reports whether the server holds an approved list for the
	// host that a browser approval can be recorded on. When it reports
	// false, the page says so and offers no browser approval; an approval
	// request is refused before it reaches the executor. Optional: without
	// it every host is taken to have a list.
	ServerList func(ctx context.Context, host string) (bool, error)
	// Approved is called after the executor accepted a browser approval,
	// with the proposal exactly as the executor rendered it. It returns an
	// error wrapping ErrIntegrityNoServerList when the server holds no
	// list to record it on. Optional.
	Approved func(ctx context.Context, host string, p *pb.BaselineProposal) error
	// ConfirmCLI is called when the admin confirms on the page that a held
	// CLI-only proposal was approved with the CLI, with that proposal
	// exactly as the executor rendered it. It stores the proposal's list
	// only when the executor confirms it (match) and otherwise returns an
	// error wrapping ErrIntegrityCLIMismatch, ErrIntegrityCLINone or
	// ErrIntegrityCLIUnavailable, or another error; nothing is stored then.
	// Optional: without it the page offers no confirmation and does not
	// read pending proposals by digest.
	ConfirmCLI func(ctx context.Context, host string, p *pb.BaselineProposal) error
	// Authorize reports whether the request may use the page (admin);
	// required.
	Authorize func(r *http.Request) bool
	// Now is the clock; time.Now when nil.
	Now func() time.Time
	// Log receives errors; required.
	Log *slog.Logger
}

// IntegrityBaseline serves the baseline approval page.
type IntegrityBaseline struct {
	o    IntegrityBaselineOptions
	page *template.Template

	mu sync.Mutex
	// held are the proposals requested through this page, by host, as the
	// executor rendered them (with entries); opts is set only for those a
	// browser may approve.
	held map[string]heldBaseline
	// approved are the digests of proposals the executor accepted through
	// this page, by host (executor data: its rendered proposal digest).
	approved map[string]string
	// confirmed are the digests of CLI approvals the executor confirmed
	// through this page's confirmation, by host.
	confirmed map[string]string
}

// heldBaseline is one proposal requested through this page.
type heldBaseline struct {
	p *pb.BaselineProposal
	// opts are the executor's request options over its challenge, valid
	// until until.
	opts  string
	until time.Time
	at    time.Time
}

// ErrIntegrityBaselineOptions is returned for incomplete options.
var ErrIntegrityBaselineOptions = errors.New("ui: integrity baseline page: executor, hosts, authorize and log are required")

// NewIntegrityBaseline builds the page.
func NewIntegrityBaseline(o IntegrityBaselineOptions) (*IntegrityBaseline, error) {
	if o.Executor == nil || o.Hosts == nil || o.Authorize == nil || o.Log == nil {
		return nil, ErrIntegrityBaselineOptions
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	page, err := template.New("").Funcs(pageFuncs(o.Now)).ParseFS(templates.FS, "layout.html", "integrity_baseline.html")
	if err != nil {
		return nil, fmt.Errorf("ui: parse template integrity_baseline: %w", err)
	}
	return &IntegrityBaseline{o: o, page: page, held: map[string]heldBaseline{}, approved: map[string]string{}, confirmed: map[string]string{}}, nil
}

// Register adds the page's routes to mux.
func (ib *IntegrityBaseline) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET "+IntegrityBaselinePath, ib.handleOverview)
	mux.HandleFunc("GET "+integrityHostPath+"{host}", ib.handleHost)
	mux.HandleFunc("POST "+integrityHostPath+"{host}/propose", ib.handlePropose)
	mux.HandleFunc("POST "+integrityHostPath+"{host}/approve", ib.handleApprove)
	if ib.o.ConfirmCLI != nil {
		mux.HandleFunc("POST "+integrityHostPath+"{host}"+integrityConfirmCLISuffix, ib.handleConfirmCLI)
	}
	mux.HandleFunc("GET "+integrityApproveScriptPath, ib.handleScript)
}

// integrityHostRow is one row of the overview.
type integrityHostRow struct {
	ID, Comparison, ApprovedDigest, Pending string
	ComparedAt                              time.Time
	Unavailable                             bool
}

// integrityProposalView is a proposal as the page renders it; every field
// comes from the executor's answer.
type integrityProposalView struct {
	Digest, RunID    string
	Initial, CLIOnly bool
	// CriticalMarked is set when the executor marks an entry (or a count
	// of entries) critical-class; the CLI-only notice names that reason
	// only then.
	CriticalMarked       bool
	Created, Expiry      time.Time
	EntryCount, Critical uint32
	Entries              []integrityEntryView
	Omitted              int
	// Full is true when the answer carried the entries (ProposeBaseline);
	// a listing carries none.
	Full bool
	// OptionsJSON is the executor's request options; empty when the
	// proposal gets no approve button.
	OptionsJSON string
	// CLICommand is the approval command for a CLI-only proposal.
	CLICommand string
}

// integrityEntryView is one difference entry.
type integrityEntryView struct {
	Path, Change, Old, New string
	Critical               bool
}

// integrityView is the data of integrity_baseline.html.
type integrityView struct {
	// Step is "overview" or "host".
	Step  string
	Error string
	// Overview.
	Hosts          []integrityHostRow
	HostsOmitted   int
	HostsListError bool
	// Host.
	HostID         string
	ApprovePath    string
	ProposePath    string
	Comparison     string
	ApprovedDigest string
	Unavailable    bool
	// NoServerList is set when the server holds no approved list for the
	// host (integrityNoServerListText); no browser approval is offered.
	NoServerList     bool
	NoServerListText string
	Proposal         *integrityProposalView
	// CLIConfirm is the held CLI-only proposal that is no longer pending
	// at the executor; the page offers to take over its list.
	CLIConfirm  *integrityProposalView
	ConfirmPath string
	// CLIConfirmed is the digest of the last CLI approval the executor
	// confirmed through the page's confirmation.
	CLIConfirmed string
}

type integrityPageData struct {
	pageData
	Integrity *integrityView
}

func (ib *IntegrityBaseline) render(w http.ResponseWriter, r *http.Request, code int, v *integrityView) {
	data := integrityPageData{pageData: pageData{Title: "Integrity baselines", Active: "integrity", Content: "integrity_baseline",
		Scripts: []string{"webauthn.js", "formpost.js"}}, Integrity: v}
	data.Theme = themeFromRequest(r)
	data.NavCollapsed = navStateFromRequest(r) == navCollapsed
	data.NotificationsNav = NotificationsNavVisible(r)
	var buf strings.Builder
	if err := ib.page.ExecuteTemplate(&buf, "layout", data); err != nil {
		ib.o.Log.Error("render page", "page", "integrity_baseline", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Content-Security-Policy", integrityCSP)
	w.WriteHeader(code)
	if _, err := w.Write([]byte(buf.String())); err != nil {
		ib.o.Log.Debug("write page", "page", "integrity_baseline", "error", err)
	}
}

// allowed refuses (403) a request Authorize does not approve.
func (ib *IntegrityBaseline) allowed(w http.ResponseWriter, r *http.Request, asJSON bool) bool {
	if ib.o.Authorize(r) {
		return true
	}
	if asJSON {
		writeJSONError(w, http.StatusForbidden, "integrity baselines are admin only")
	} else {
		http.Error(w, "integrity baselines are admin only", http.StatusForbidden)
	}
	return false
}

// hostOf returns the request's canonical host ID or answers 404.
func hostOf(w http.ResponseWriter, r *http.Request) (string, bool) {
	h := r.PathValue("host")
	if !canonical.ValidHostID(h) {
		http.NotFound(w, r)
		return "", false
	}
	return h, true
}

func (ib *IntegrityBaseline) handleOverview(w http.ResponseWriter, r *http.Request) {
	if !ib.allowed(w, r, false) {
		return
	}
	v := &integrityView{Step: "overview"}
	hosts, err := ib.o.Hosts(r.Context())
	if err != nil {
		ib.o.Log.Error("integrity baselines: list hosts", "error", err)
		v.HostsListError = true
		ib.render(w, r, http.StatusOK, v)
		return
	}
	if len(hosts) > maxIntegrityHosts {
		v.HostsOmitted = len(hosts) - maxIntegrityHosts
		hosts = hosts[:maxIntegrityHosts]
	}
	ctx, cancel := context.WithTimeout(r.Context(), integrityOverviewBudget)
	defer cancel()
	down := false
	for _, h := range hosts {
		row := integrityHostRow{ID: h.ID, Comparison: hostComparisonText(h), ComparedAt: h.ComparedAt, ApprovedDigest: ib.approvedDigest(h.ID)}
		if down || ctx.Err() != nil {
			row.Unavailable = true
		} else if p, err := ib.pending(ctx, h.ID); err != nil {
			row.Unavailable = true
			down = integrityUnavailable(err)
			if !down {
				ib.o.Log.Warn("integrity baselines: list pending", "host", h.ID, "error", err)
			}
		} else if p != nil {
			row.Pending = validDigest(p.GetProposalDigest())
		}
		v.Hosts = append(v.Hosts, row)
	}
	ib.render(w, r, http.StatusOK, v)
}

// pending returns the executor's pending proposal of host (a listing,
// without entries), or nil.
func (ib *IntegrityBaseline) pending(ctx context.Context, host string) (*pb.BaselineProposal, error) {
	cctx, cancel := context.WithTimeout(ctx, integrityCallTimeout)
	defer cancel()
	resp, err := ib.o.Executor.ListPendingBaselines(cctx, &pb.ListPendingBaselinesRequest{HostId: host})
	if err != nil {
		return nil, fmt.Errorf("list pending baselines of %s: %w", host, err)
	}
	for _, p := range resp.GetProposals() {
		if p.GetHostId() == host {
			return p, nil
		}
	}
	return nil, nil
}

func (ib *IntegrityBaseline) hostView(host string) *integrityView {
	ib.mu.Lock()
	confirmed := ib.confirmed[host]
	ib.mu.Unlock()
	return &integrityView{Step: "host", HostID: host, ApprovePath: integrityHostPath + host + "/approve",
		ProposePath: integrityHostPath + host + "/propose", ApprovedDigest: ib.approvedDigest(host),
		ConfirmPath: integrityHostPath + host + integrityConfirmCLISuffix, CLIConfirmed: confirmed}
}

func (ib *IntegrityBaseline) handleHost(w http.ResponseWriter, r *http.Request) {
	if !ib.allowed(w, r, false) {
		return
	}
	host, ok := hostOf(w, r)
	if !ok {
		return
	}
	v := ib.hostView(host)
	ib.fillComparison(r.Context(), v)
	hasList, listErr := ib.serverList(r.Context(), host)
	if listErr != nil {
		v.Error = "The server's approved list could not be read; no browser approval is offered."
	} else if !hasList {
		v.NoServerList = true
		v.NoServerListText = integrityNoServerListText
	}
	p, err := ib.pending(r.Context(), host)
	switch {
	case err != nil:
		v.Unavailable = true
		if !integrityUnavailable(err) {
			ib.o.Log.Error("integrity baselines: list pending", "host", host, "error", err)
			v.Unavailable = false
			v.Error = refusalText(err)
		}
	case p != nil:
		v.Proposal = ib.proposalView(host, p)
		// A proposal this page holds with a challenge is shown in full,
		// as the executor rendered it, with its approve button while the
		// challenge is valid and the server holds a list to record the
		// approval on.
		hp, opts, ok := ib.heldFor(host, p.GetProposalDigest())
		if !ok && v.Proposal.CLIOnly && ib.o.ConfirmCLI != nil {
			// A CLI-only proposal requested elsewhere: the page keeps the
			// executor's full rendering while it is pending, so a CLI
			// approval of it can be confirmed here afterwards.
			hp, ok = ib.readFull(r.Context(), host, p.GetProposalDigest())
		}
		if ok {
			v.Proposal = ib.proposalView(host, hp)
			if hasList && listErr == nil {
				v.Proposal.OptionsJSON = opts
			}
		}
	}
	if ib.o.ConfirmCLI != nil && err == nil && listErr == nil {
		if x := ib.confirmable(host, p.GetProposalDigest(), hasList); x != nil {
			v.CLIConfirm = ib.proposalView(host, x)
		}
	}
	ib.render(w, r, http.StatusOK, v)
}

// readFull reads the executor's full rendering of host's pending proposal
// with digest (ListPendingBaselines selected by digest; it approves
// nothing) and holds it without request options. A failure is logged and
// leaves the page as it was.
func (ib *IntegrityBaseline) readFull(ctx context.Context, host, digest string) (*pb.BaselineProposal, bool) {
	if validDigest(digest) == "" {
		return nil, false
	}
	cctx, cancel := context.WithTimeout(ctx, integrityCallTimeout)
	defer cancel()
	resp, err := ib.o.Executor.ListPendingBaselines(cctx, &pb.ListPendingBaselinesRequest{HostId: host, ProposalDigest: digest})
	if err != nil {
		if !integrityUnavailable(err) {
			ib.o.Log.Warn("integrity baselines: read the pending proposal", "host", host, "error", err)
		}
		return nil, false
	}
	for _, q := range resp.GetProposals() {
		if q.GetHostId() == host && q.GetProposalDigest() == digest && len(q.GetEntries()) > 0 {
			ib.hold(host, q, "", time.Time{})
			return q, true
		}
	}
	return nil, false
}

// confirmable returns the held CLI-only proposal of host whose CLI
// approval the page may confirm, or nil: it is no longer the executor's
// pending proposal (pending is that digest, "" for none), it is at most
// integrityCLIConfirmWindow past its expiry, and it fits the server's
// list (an initial proposal only without a list, a change only with one).
// Whether the CLI approved it is decided by the executor's comparison.
func (ib *IntegrityBaseline) confirmable(host, pending string, hasList bool) *pb.BaselineProposal {
	ib.mu.Lock()
	defer ib.mu.Unlock()
	x, ok := ib.held[host]
	switch {
	case !ok, !integrityCLIOnly(x.p), validDigest(x.p.GetProposalDigest()) == "",
		x.p.GetProposalDigest() == pending, x.p.GetInitial() == hasList,
		!ib.o.Now().Before(time.Unix(x.p.GetExpiryUnix(), 0).Add(integrityCLIConfirmWindow)):
		return nil
	}
	return x.p
}

// integrityCLIOnly reports whether the executor's rendering p can only be
// approved with the CLI (as proposalView shows it).
func integrityCLIOnly(p *pb.BaselineProposal) bool {
	if p.GetCliOnly() || p.GetInitial() || p.GetCriticalClassEntryCount() > 0 {
		return true
	}
	for _, e := range p.GetEntries() {
		if e.GetCriticalClass() {
			return true
		}
	}
	return false
}

// handleConfirmCLI takes over the list of a held CLI-only proposal after
// the admin approved it with the CLI (designfragen #12 B, #15 C). It is
// posted by formpost.js (data-fetch) like the propose form and answers
// with Post/Redirect/Get: 303 to the host page when the executor confirmed
// the list and the server stored it, plain text otherwise, which
// formpost.js shows as text. The form names only the digest the admin saw;
// the list sent to the executor is the executor's own held rendering.
func (ib *IntegrityBaseline) handleConfirmCLI(w http.ResponseWriter, r *http.Request) {
	if !ib.allowed(w, r, false) {
		return
	}
	host, ok := hostOf(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxIntegrityConfirmFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "The form could not be read.", http.StatusBadRequest)
		return
	}
	digest := validDigest(r.PostForm.Get("digest"))
	if digest == "" {
		http.Error(w, "The form names no valid proposal digest. Nothing was taken over.", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*integrityCallTimeout)
	defer cancel()
	hasList, err := ib.serverList(ctx, host)
	if err != nil {
		http.Error(w, "The server's approved list could not be read. Nothing was taken over.", http.StatusBadGateway)
		return
	}
	cur, err := ib.pending(ctx, host)
	if err != nil {
		if integrityUnavailable(err) {
			http.Error(w, integrityConfirmUnavailableText, http.StatusServiceUnavailable)
			return
		}
		ib.o.Log.Error("integrity baselines: list pending", "host", host, "error", err)
		http.Error(w, "The executor's pending proposal could not be read. Nothing was taken over.", http.StatusBadGateway)
		return
	}
	if cur.GetProposalDigest() == digest {
		http.Error(w, integrityConfirmStillPendingText, http.StatusConflict)
		return
	}
	x := ib.confirmable(host, cur.GetProposalDigest(), hasList)
	if x == nil || x.GetProposalDigest() != digest {
		http.Error(w, integrityConfirmNotHeldText, http.StatusConflict)
		return
	}
	err = ib.o.ConfirmCLI(ctx, host, x)
	result := "stored"
	switch {
	case err == nil:
	case errors.Is(err, ErrIntegrityCLIUnavailable):
		result = "unavailable"
	case errors.Is(err, ErrIntegrityCLINone):
		result = "none"
	case errors.Is(err, ErrIntegrityCLIMismatch):
		result = "mismatch"
	default:
		result = "not_stored"
		ib.o.Log.Error("integrity baselines: take over a CLI approval", "host", host, "error", err)
	}
	ib.mu.Lock()
	// A stored, a refused (none) or a tampered (mismatch) proposal is not
	// offered again; an unavailable executor may be asked again.
	if y, ok := ib.held[host]; ok && y.p == x && result != "unavailable" {
		delete(ib.held, host)
	}
	if result == "stored" {
		ib.confirmed[host] = digest
	}
	ib.mu.Unlock()
	ib.o.Log.Info("audit", "kind", "integrity_baseline_cli_confirmed", "host", host, "user", webUser(r),
		"proposal_digest", digest, "server_list", result)
	switch result {
	case "stored":
		http.Redirect(w, r, integrityHostPath+host, http.StatusSeeOther)
	case "unavailable":
		http.Error(w, integrityConfirmUnavailableText, http.StatusServiceUnavailable)
	case "none":
		http.Error(w, integrityConfirmNoneText, http.StatusConflict)
	case "mismatch":
		http.Error(w, integrityConfirmMismatchText, http.StatusConflict)
	default:
		http.Error(w, integrityConfirmFailedText, http.StatusBadGateway)
	}
}

// serverList reports whether the server holds an approved list for host
// (true without a ServerList option). An error is logged.
func (ib *IntegrityBaseline) serverList(ctx context.Context, host string) (bool, error) {
	if ib.o.ServerList == nil {
		return true, nil
	}
	ok, err := ib.o.ServerList(ctx, host)
	if err != nil {
		ib.o.Log.Error("integrity baselines: read the server's approved list", "host", host, "error", err)
		return false, err
	}
	return ok, nil
}

// fillComparison sets the executor's latest comparison answer for v.
func (ib *IntegrityBaseline) fillComparison(ctx context.Context, v *integrityView) {
	hosts, err := ib.o.Hosts(ctx)
	if err != nil {
		return
	}
	for _, h := range hosts {
		if h.ID == v.HostID {
			v.Comparison = hostComparisonText(h)
			return
		}
	}
}

// handlePropose asks the executor for a proposal over the named paths
// (Post/Redirect/Get). The form is posted by formpost.js (data-fetch): a
// plain form navigation sends "Origin: null" under Referrer-Policy:
// no-referrer, which the security middleware refuses. On success the page
// holds the executor's rendering and redirects (303) to the host page,
// which shows it; a refusal is answered as plain text, which formpost.js
// shows as text.
func (ib *IntegrityBaseline) handlePropose(w http.ResponseWriter, r *http.Request) {
	if !ib.allowed(w, r, false) {
		return
	}
	host, ok := hostOf(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxIntegrityFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "The form could not be read.", http.StatusBadRequest)
		return
	}
	req := &pb.ProposeBaselineRequest{HostId: host, Initial: r.PostForm.Get("initial") != ""}
	paths, msg := proposePaths(r.PostForm.Get("paths"))
	switch {
	case msg != "":
	case req.Initial && len(paths) > 0:
		msg = "An initial baseline names no paths: it is the executor's whole retained run."
	case !req.Initial && len(paths) == 0:
		msg = "Name at least one path, or request the initial baseline."
	}
	if msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	// Only path names go to the executor; it decides from its own
	// retained run whether each is added, changed or removed, and with
	// which values.
	req.Paths = paths
	ctx, cancel := context.WithTimeout(r.Context(), integrityCallTimeout)
	defer cancel()
	resp, err := ib.o.Executor.ProposeBaseline(ctx, req)
	if err != nil {
		switch {
		case integrityUnavailable(err):
			http.Error(w, integrityProposeUnavailableText, http.StatusServiceUnavailable)
		case integrityRefusal(err):
			http.Error(w, refusalText(err), http.StatusConflict)
		default:
			ib.o.Log.Error("integrity baselines: propose", "host", host, "error", err)
			http.Error(w, refusalText(err), http.StatusBadGateway)
		}
		return
	}
	p := resp.GetProposal()
	if p == nil || p.GetHostId() != host || validDigest(p.GetProposalDigest()) == "" {
		http.Error(w, "The executor answered with no valid proposal for this host.", http.StatusBadGateway)
		return
	}
	// The page holds the executor's full rendering (with its entries), so
	// the host page shows it after the redirect; the request options only
	// when a browser may approve it.
	opts := approvalOptions(p, resp)
	ib.hold(host, p, opts, time.Unix(resp.GetChallengeExpiryUnix(), 0))
	ib.o.Log.Info("audit", "kind", "integrity_baseline_proposed", "host", host, "user", webUser(r),
		"paths", len(paths), "initial", req.Initial, "proposal_digest", p.GetProposalDigest(), "cli_only", p.GetCliOnly())
	http.Redirect(w, r, integrityHostPath+host, http.StatusSeeOther)
}

// proposePaths splits the form's path list, one path per line.
func proposePaths(s string) ([][]byte, string) {
	var out [][]byte
	seen := map[string]bool{}
	for line := range strings.SplitSeq(s, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		switch {
		case len(line) > maxIntegrityPathBytes || !strings.HasPrefix(line, "/") || strings.IndexByte(line, 0) >= 0 || !utf8.ValidString(line):
			return nil, "Every path must be absolute, valid text and at most 4096 bytes long."
		case seen[line]:
			continue
		}
		if len(out) == maxIntegrityPaths {
			return nil, fmt.Sprintf("At most %d paths per proposal.", maxIntegrityPaths)
		}
		seen[line] = true
		out = append(out, []byte(line))
	}
	return out, ""
}

// approvalOptions returns the executor's request options when the browser
// may approve p, or "". A CLI-only proposal, an initial one, one with a
// critical-class entry, one without the executor's challenge and one with
// more entries than the page renders get no approve button.
func approvalOptions(p *pb.BaselineProposal, resp *pb.ProposeBaselineResponse) string {
	if p.GetCliOnly() || p.GetInitial() || p.GetCriticalClassEntryCount() > 0 || len(p.GetEntries()) == 0 || len(p.GetEntries()) > maxIntegrityEntries {
		return ""
	}
	for _, e := range p.GetEntries() {
		if e.GetCriticalClass() {
			return ""
		}
	}
	o := resp.GetRequestOptionsJson()
	if len(resp.GetChallenge()) == 0 || len(o) == 0 || len(o) > maxIntegrityOptionsBytes || !utf8.Valid(o) || !json.Valid(o) {
		return ""
	}
	return string(o)
}

func (ib *IntegrityBaseline) hold(host string, p *pb.BaselineProposal, opts string, until time.Time) {
	ib.mu.Lock()
	defer ib.mu.Unlock()
	if _, ok := ib.held[host]; !ok && len(ib.held) >= maxIntegrityHeld {
		oldest := ""
		for h, x := range ib.held {
			if oldest == "" || x.at.Before(ib.held[oldest].at) {
				oldest = h
			}
		}
		delete(ib.held, oldest)
	}
	ib.held[host] = heldBaseline{p: p, opts: opts, until: until, at: ib.o.Now()}
}

// heldFor returns the held proposal of host with digest, if it has not
// expired, and the executor's request options while its challenge is
// valid.
func (ib *IntegrityBaseline) heldFor(host, digest string) (*pb.BaselineProposal, string, bool) {
	ib.mu.Lock()
	defer ib.mu.Unlock()
	x, ok := ib.held[host]
	now := ib.o.Now()
	if !ok || x.p.GetProposalDigest() != digest || now.Unix() >= x.p.GetExpiryUnix() {
		return nil, "", false
	}
	if !now.Before(x.until) {
		return x.p, "", true
	}
	return x.p, x.opts, true
}

func (ib *IntegrityBaseline) approvedDigest(host string) string {
	ib.mu.Lock()
	defer ib.mu.Unlock()
	return ib.approved[host]
}

// handleApprove relays the browser's assertion over the executor's
// challenge. The request names the host only; the executor approves the
// stored proposal its challenge is bound to, or refuses.
func (ib *IntegrityBaseline) handleApprove(w http.ResponseWriter, r *http.Request) {
	if !ib.allowed(w, r, true) {
		return
	}
	host := r.PathValue("host")
	if !canonical.ValidHostID(host) {
		writeJSONError(w, http.StatusNotFound, "no such host")
		return
	}
	var in struct {
		Assertion json.RawMessage `json:"assertion"`
	}
	if !readOpsJSON(w, r, &in) {
		return
	}
	if len(in.Assertion) == 0 || string(in.Assertion) == "null" || len(in.Assertion) > maxIntegrityAssertionBytes {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("the assertion must be 1 to %d bytes", maxIntegrityAssertionBytes))
		return
	}
	ib.mu.Lock()
	x, ok := ib.held[host]
	ib.mu.Unlock()
	// Only a proposal shown with the executor's request options (not
	// CLI-only, challenge still valid) may be approved here.
	if now := ib.o.Now(); !ok || x.opts == "" || !now.Before(x.until) || now.Unix() >= x.p.GetExpiryUnix() {
		writeJSONError(w, http.StatusConflict, "this page holds no proposal for the host that a browser may approve; request a new proposal")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*integrityCallTimeout)
	defer cancel()
	// No approval past the server's list: without a list to record it on,
	// the executor would hold an approval the server cannot follow.
	if hasList, err := ib.serverList(ctx, host); err != nil {
		writeJSONError(w, http.StatusBadGateway, "the server's approved list could not be read; nothing was approved")
		return
	} else if !hasList {
		ib.o.Log.Warn("audit", "kind", "integrity_baseline_browser_refused", "host", host, "user", webUser(r),
			"proposal_digest", x.p.GetProposalDigest(), "reason", "no_server_list")
		writeJSONError(w, http.StatusConflict, integrityNoServerListText+" Nothing was approved.")
		return
	}
	// The executor's pending proposal must still be the one the admin saw.
	cur, err := ib.pending(ctx, host)
	if err != nil {
		ib.approveError(w, host, err)
		return
	}
	if cur == nil || cur.GetProposalDigest() != x.p.GetProposalDigest() {
		writeJSONError(w, http.StatusConflict, "the executor's pending proposal is not the one shown; nothing was approved, request a new proposal")
		return
	}
	if _, err := ib.o.Executor.CommitBaselineProposal(ctx, &pb.CommitBaselineProposalRequest{HostId: host, AssertionJson: in.Assertion}); err != nil {
		ib.o.Log.Warn("audit", "kind", "integrity_baseline_browser_refused", "host", host, "user", webUser(r),
			"proposal_digest", x.p.GetProposalDigest(), "code", status.Code(err).String())
		ib.approveError(w, host, err)
		return
	}
	digest := x.p.GetProposalDigest()
	ib.mu.Lock()
	if y, ok := ib.held[host]; ok && y.p == x.p {
		delete(ib.held, host)
	}
	ib.approved[host] = digest
	ib.mu.Unlock()
	out := map[string]any{"approved": true, "digest": digest}
	// serverList is the state of the server's list after the approval; it
	// goes into the approval's audit event (no separate event kind).
	serverList := "stored"
	if ib.o.Approved != nil {
		// The callback records the list on a context of its own (the
		// executor has committed; an aborted browser request must not
		// leave the server's list behind).
		//
		// Decided (designfragen #12 B, #15 C; previously an open
		// question): a later CLI approval reaches the server only through
		// the confirmation by button on this page (handleConfirmCLI). Until
		// the admin confirms it, or if a record failed after the executor
		// committed, the next comparison answers mismatch and the page
		// shows it as tamper (integrity.baseline_tamper); the tamper
		// classification is unchanged.
		if err := ib.o.Approved(ctx, host, x.p); errors.Is(err, ErrIntegrityNoServerList) {
			ib.o.Log.Warn("integrity baselines: record approved list", "host", host, "error", err)
			serverList = "none"
			out["server_list"] = "The executor approved the proposal. " + integrityNoServerListText
		} else if err != nil {
			ib.o.Log.Error("integrity baselines: record approved list", "host", host, "error", err)
			serverList = "not_stored"
			out["record_error"] = "The executor approved the proposal, but the server could not store the approved list; the next comparison reports it."
		}
	}
	ib.o.Log.Info("audit", "kind", "integrity_baseline_approved", "host", host, "user", webUser(r), "proposal_digest", digest,
		"server_list", serverList)
	writeJSON(w, http.StatusOK, out)
}

func (ib *IntegrityBaseline) approveError(w http.ResponseWriter, host string, err error) {
	switch {
	case integrityUnavailable(err):
		writeJSONError(w, http.StatusServiceUnavailable, integrityUnavailableText)
	case status.Code(err) == codes.PermissionDenied || status.Code(err) == codes.Unauthenticated:
		writeJSONError(w, http.StatusForbidden, "the executor did not accept the security key; nothing was approved")
	case integrityRefusal(err):
		writeJSONError(w, http.StatusConflict, refusalText(err)+" Nothing was approved.")
	default:
		ib.o.Log.Error("integrity baselines: approve", "host", host, "error", err)
		writeJSONError(w, http.StatusBadGateway, "the executor failed; nothing was approved")
	}
}

// integrityApproveScript reads the executor's request options from the
// page, asks the security key and posts the assertion. It never builds a
// challenge or a digest itself.
const integrityApproveScript = `// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';
document.addEventListener('DOMContentLoaded', () => {
  const box = document.getElementById('baseline-approval');
  if (!box || typeof nebulaWebAuthn === 'undefined') return;
  const w = nebulaWebAuthn;
  const button = document.getElementById('baseline-approve');
  const result = document.getElementById('baseline-result');
  button.addEventListener('click', async () => {
    button.disabled = true;
    try {
      const options = JSON.parse(box.dataset.options || 'null');
      if (!options) throw new Error('No approval challenge; request a new proposal.');
      result.textContent = 'Touch your security key…';
      const cred = await navigator.credentials.get(w.requestOptions(options));
      const r = await w.post(box.dataset.approve, { assertion: w.assertionJSON(cred) });
      result.textContent = 'Approved: the executor now holds digest ' + r.digest + '.' + (r.record_error ? ' ' + r.record_error : '') + (r.server_list ? ' ' + r.server_list : '');
    } catch (err) {
      result.textContent = err.name === 'NotAllowedError' ? 'Cancelled or timed out.' : (err.message || 'Approval failed.');
      button.disabled = false;
    }
  });
});
`

func (ib *IntegrityBaseline) handleScript(w http.ResponseWriter, _ *http.Request) {
	hd := w.Header()
	hd.Set("Content-Type", "text/javascript; charset=utf-8")
	hd.Set("Cache-Control", "no-cache")
	hd.Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(integrityApproveScript))
}

// proposalView renders p as the executor rendered it.
func (ib *IntegrityBaseline) proposalView(host string, p *pb.BaselineProposal) *integrityProposalView {
	v := &integrityProposalView{
		Digest: validDigest(p.GetProposalDigest()), RunID: integrityText(p.GetRunId()), Initial: p.GetInitial(),
		CLIOnly: p.GetCliOnly() || p.GetInitial() || p.GetCriticalClassEntryCount() > 0,
		Created: time.Unix(p.GetCreatedUnix(), 0), Expiry: time.Unix(p.GetExpiryUnix(), 0),
		EntryCount: p.GetEntryCount(), Critical: p.GetCriticalClassEntryCount(), Full: len(p.GetEntries()) > 0,
		CriticalMarked: p.GetCriticalClassEntryCount() > 0,
	}
	if v.Digest == "" {
		v.Digest = "(malformed digest from the executor)"
	}
	for i, e := range p.GetEntries() {
		if e.GetCriticalClass() {
			v.CLIOnly = true
			v.CriticalMarked = true
		}
		if i >= maxIntegrityEntries {
			v.Omitted = len(p.GetEntries()) - maxIntegrityEntries
			continue
		}
		ev := integrityEntryView{Path: displayHostPath(e.GetPath()), Change: changeText(e.GetChange()), Critical: e.GetCriticalClass()}
		if r := e.GetOldRecord(); r != nil {
			ev.Old = recordText(r, e.GetNewRecord())
		}
		if r := e.GetNewRecord(); r != nil {
			ev.New = recordText(r, e.GetOldRecord())
		}
		v.Entries = append(v.Entries, ev)
	}
	if v.CLIOnly {
		v.CLICommand = "nebula integrity approve " + host + " " + v.Digest
		if v.Initial {
			v.CLICommand = "nebula integrity approve --initial " + host + " " + v.Digest
		}
	}
	return v
}

// integrityUnavailable reports whether err means the executor could not
// be asked.
func integrityUnavailable(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	switch status.Code(err) {
	case codes.Unavailable, codes.DeadlineExceeded:
		return true
	}
	return false
}

// integrityRefusal reports whether err is an executor refusal whose
// message the page may show.
func integrityRefusal(err error) bool {
	switch status.Code(err) {
	case codes.InvalidArgument, codes.FailedPrecondition, codes.ResourceExhausted, codes.NotFound, codes.AlreadyExists, codes.Aborted:
		return true
	}
	return false
}

// refusalText is the executor's refusal as safe, bounded text.
func refusalText(err error) string {
	if !integrityRefusal(err) {
		return "The executor failed."
	}
	return "The executor refused: " + integrityText(status.Convert(err).Message()) + "."
}

// integrityText makes executor text safe to show: valid UTF-8, no control
// or format characters, at most maxIntegrityText bytes.
func integrityText(s string) string {
	s = strings.ToValidUTF8(s, "?")
	var b strings.Builder
	for _, r := range s {
		if !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) {
			r = '?'
		}
		if b.Len()+utf8.RuneLen(r) > maxIntegrityText {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// validDigest returns d when it is a lowercase hex SHA-256, else "".
func validDigest(d string) string {
	if len(d) != 64 || strings.ToLower(d) != d {
		return ""
	}
	if _, err := hex.DecodeString(d); err != nil {
		return ""
	}
	return d
}

// displayHostPath returns the escaped display form of raw host bytes
// (fimscan.EscapePath, ADR 0015 D6 "Display"), cut to
// maxIntegrityDisplayBytes without splitting a rune or an escape.
func displayHostPath(raw []byte) string {
	s := fimscan.EscapePath(raw)
	if len(s) <= maxIntegrityDisplayBytes {
		return s
	}
	cut := maxIntegrityDisplayBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	if i := strings.LastIndexByte(s[max(0, cut-3):cut], '\\'); i >= 0 {
		cut = max(0, cut-3) + i
	}
	return fmt.Sprintf("%s… (truncated, %d raw bytes)", s[:cut], len(raw))
}

// hostComparisonText is comparisonText, or, when the executor has not
// answered and the server holds no list, that state.
func hostComparisonText(h IntegrityBaselineHost) string {
	if h.Comparison == "" && h.NoServerList {
		return "not compared: the server holds no approved list for this host (after a CLI approval, confirm it with the button on the host page; designfragen #12 B, #15 C)"
	}
	return comparisonText(h.Comparison)
}

func comparisonText(c string) string {
	switch c {
	case IntegrityComparisonMatch:
		return "approved: the executor confirmed the server's list"
	case IntegrityComparisonMismatch:
		return "tamper: the executor found the server's list changed (integrity.baseline_tamper)"
	case IntegrityComparisonNone:
		return "none: the executor holds no approved baseline"
	default:
		return "not compared yet"
	}
}

func changeText(c pb.BaselineChange) string {
	switch c {
	case pb.BaselineChange_BASELINE_CHANGE_ADDED:
		return "added"
	case pb.BaselineChange_BASELINE_CHANGE_CHANGED:
		return "changed"
	case pb.BaselineChange_BASELINE_CHANGE_REMOVED:
		return "removed"
	default:
		return "unknown"
	}
}

// recordText renders one record from the executor; other is the record it
// is compared with, or nil. The hash of a secret-bearing path is never
// shown, only whether the content changed.
func recordText(r, other *pb.BaselineListEntry) string {
	var typ string
	switch r.GetType() {
	case pb.BaselineEntryType_BASELINE_ENTRY_TYPE_FILE:
		typ = "file"
	case pb.BaselineEntryType_BASELINE_ENTRY_TYPE_DIR:
		typ = "dir"
	case pb.BaselineEntryType_BASELINE_ENTRY_TYPE_SYMLINK:
		typ = "symlink -> " + displayHostPath(r.GetLink())
	case pb.BaselineEntryType_BASELINE_ENTRY_TYPE_OTHER:
		typ = "other"
	default:
		typ = "unknown type"
	}
	return fmt.Sprintf("%s, size %d, mode %04o, uid %d, gid %d, mtime %s, %s", typ, r.GetSize(), r.GetMode(), r.GetUid(), r.GetGid(),
		time.Unix(r.GetMtime(), 0).UTC().Format(time.RFC3339), hashText(r, other))
}

func hashText(r, other *pb.BaselineListEntry) string {
	sum := r.GetHashSum()
	switch r.GetHashKind() {
	case pb.BaselineHashKind_BASELINE_HASH_KIND_NONE:
		return "no content hash"
	case pb.BaselineHashKind_BASELINE_HASH_KIND_PLAIN, pb.BaselineHashKind_BASELINE_HASH_KIND_KEYED:
	default:
		return "unknown hash kind"
	}
	if len(sum) != 32 {
		return "malformed content hash"
	}
	if r.GetSecretBearingPath() {
		switch {
		case other == nil:
			return "keyed content hash (secret-bearing path; not shown)"
		case string(other.GetHashSum()) == string(sum):
			return "content unchanged (secret-bearing path; hash not shown)"
		default:
			return "content changed (secret-bearing path; hash not shown)"
		}
	}
	if r.GetHashKind() == pb.BaselineHashKind_BASELINE_HASH_KIND_PLAIN {
		return "sha256:" + hex.EncodeToString(sum)
	}
	return "keyed:" + hex.EncodeToString(sum)
}
