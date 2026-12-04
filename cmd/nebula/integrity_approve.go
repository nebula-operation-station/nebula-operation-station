// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/nebula-operation-station/nebula-operation-station/internal/canonical"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

// `nebula integrity pending` and `nebula integrity approve` (ADR 0015 D7
// "Critical-class entries are approved only in the executor-local CLI",
// IG-06). Everything shown is the proposal as the executor stored it:
// ListPendingBaselines renders it from the executor's proposal store, and
// ApproveBaselineCLI approves exactly the stored proposal the shown digest
// selects. `approve` shows the host ID, the new digest and the previous
// (approved) digest, read over the admin connection with the admin-only
// GetApprovedBaselineDigest (ADR 0015 D7, Entscheidung 04.12.2026 #11); if
// that read fails, nothing is approved. The executor checks the previous
// digest when it stores the approval (compare-and-swap); a proposal built
// on a baseline that changed meanwhile is refused there. This file sends
// no record value, list or digest the executor would store.

// Display bounds for host data. Paths and link targets come from a managed
// host and are shown only in their escaped display form (ADR 0015 D6
// "Display"), cut to a bounded length; a rendered proposal lists at most
// maxRenderedEntries entries in `pending` and states how many it left
// out. `approve` shows every entry, paged, refuses a rendering that does
// not carry every entry it would approve, and refuses a stdin that is not
// a terminal.
const (
	// maxDisplayPathBytes bounds the escaped display form of one path or
	// link target.
	maxDisplayPathBytes = 512
	// maxRenderedEntries bounds the difference entries `pending` prints
	// for one proposal. `approve` is not bounded by it: it pages every
	// entry before it asks.
	maxRenderedEntries = 200
	// approvePageEntries is how many entries one page of the approval
	// screen shows before it waits for Enter.
	approvePageEntries = 25
	// maxConfirmBytes bounds the typed confirmation line.
	maxConfirmBytes = 64
	// baselineDigestHexLen is the length of a lowercase hex SHA-256 digest.
	baselineDigestHexLen = 64
)

const integrityBaselineUsage = "usage: nebula integrity pending HOST [DIGEST]\n" +
	"       nebula integrity approve [--initial] HOST DIGEST"

// integrityBaselineCmd runs `nebula integrity pending|approve ...`.
func integrityBaselineCmd(ctx context.Context, c pb.ExecutorServiceClient, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(integrityBaselineUsage)
	}
	switch args[0] {
	case "pending":
		return integrityPending(ctx, c, args[1:], out)
	case "approve":
		return integrityApprove(ctx, c, args[1:], in, out)
	default:
		return errors.New(integrityBaselineUsage)
	}
}

// validBaselineDigestArg reports whether d is a lowercase hex SHA-256
// digest, the only form the executor renders and accepts.
func validBaselineDigestArg(d string) bool {
	if len(d) != baselineDigestHexLen {
		return false
	}
	for i := 0; i < len(d); i++ {
		if (d[i] < '0' || d[i] > '9') && (d[i] < 'a' || d[i] > 'f') {
			return false
		}
	}
	return true
}

func checkBaselineArgs(host, digest string) error {
	if !canonical.ValidHostID(host) {
		return errors.New("integrity: HOST is not a valid host ID")
	}
	if digest != "" && !validBaselineDigestArg(digest) {
		return errors.New("integrity: DIGEST must be the 64-character lowercase hex digest shown by `nebula integrity pending`")
	}
	return nil
}

func integrityPending(ctx context.Context, c pb.ExecutorServiceClient, args []string, out io.Writer) error {
	if len(args) < 1 || len(args) > 2 {
		return errors.New(integrityBaselineUsage)
	}
	host, digest := args[0], ""
	if len(args) == 2 {
		digest = args[1]
		if digest == "" {
			return errors.New(integrityBaselineUsage)
		}
	}
	if err := checkBaselineArgs(host, digest); err != nil {
		return err
	}
	if digest != "" {
		p, err := executorProposal(ctx, c, host, digest)
		if err != nil {
			return err
		}
		printBaselineProposal(out, p, true)
		return nil
	}
	resp, err := c.ListPendingBaselines(ctx, &pb.ListPendingBaselinesRequest{HostId: host})
	if err != nil {
		return fmt.Errorf("integrity pending: %w", err)
	}
	ps := resp.GetProposals()
	if len(ps) == 0 {
		fmt.Fprintf(out, "no pending baseline proposal for %s\n", safeText(host))
		return nil
	}
	for _, p := range ps {
		if p.GetHostId() != host {
			return errors.New("integrity pending: the executor answered for another host")
		}
		printBaselineProposal(out, p, false)
	}
	return nil
}

// executorProposal returns the stored proposal of host with digest as the
// executor renders it, after checking the answer is exactly that one.
func executorProposal(ctx context.Context, c pb.ExecutorServiceClient, host, digest string) (*pb.BaselineProposal, error) {
	resp, err := c.ListPendingBaselines(ctx, &pb.ListPendingBaselinesRequest{HostId: host, ProposalDigest: digest})
	if err != nil {
		return nil, fmt.Errorf("integrity: no stored proposal rendered: %w", err)
	}
	ps := resp.GetProposals()
	if len(ps) != 1 || ps[0].GetHostId() != host || ps[0].GetProposalDigest() != digest {
		return nil, errors.New("integrity: the executor did not render exactly the selected proposal")
	}
	return ps[0], nil
}

func parseApproveArgs(args []string) (host, digest string, initial bool, err error) {
	var pos []string
	for _, a := range args {
		switch {
		case a == "--initial" || a == "-initial":
			if initial {
				return "", "", false, errors.New(integrityBaselineUsage)
			}
			initial = true
		case strings.HasPrefix(a, "-"):
			return "", "", false, fmt.Errorf("%s: unknown flag", integrityBaselineUsage)
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) != 2 {
		return "", "", false, errors.New(integrityBaselineUsage)
	}
	host, digest = pos[0], pos[1]
	if digest == "" {
		return "", "", false, errors.New(integrityBaselineUsage)
	}
	if err := checkBaselineArgs(host, digest); err != nil {
		return "", "", false, err
	}
	return host, digest, initial, nil
}

func integrityApprove(ctx context.Context, c pb.ExecutorServiceClient, args []string, in io.Reader, out io.Writer) error {
	host, digest, initial, err := parseApproveArgs(args)
	if err != nil {
		return err
	}
	if in == nil || !stdinIsTerminal(in) {
		return errApproveNoTerminal
	}
	p, err := executorProposal(ctx, c, host, digest)
	if err != nil {
		return err
	}
	switch {
	case p.GetInitial() && !initial:
		return errors.New("integrity approve: this is the initial baseline of the host; approve it with --initial")
	case !p.GetInitial() && initial:
		return errors.New("integrity approve: --initial is only for the first baseline of a host; this proposal changes an approved baseline")
	}
	if err := checkApprovalRenderingComplete(p); err != nil {
		return err
	}
	previous, err := approvedDigestOf(ctx, c, host)
	if err != nil {
		return err
	}
	lines := newConfirmReader(in)
	fmt.Fprintln(out, "Approve this baseline proposal? (as seen by the executor)")
	if initial {
		fmt.Fprintln(out, "WARNING: trust on first scan. NOS cannot know whether this host was already compromised")
		fmt.Fprintln(out, "when this run was taken; every later check of the host is compared against this baseline.")
	}
	printBaselineHeader(out, p, &previous)
	if err := pageBaselineEntries(out, lines, p); err != nil {
		return err
	}
	fmt.Fprintf(out, "Approving stores digest %s as the approved baseline of %s.\n", safeText(digest), safeText(host))
	if !initial {
		fmt.Fprintln(out, "The executor refuses it if the approved baseline changed since the proposal was built.")
	}
	want := "yes"
	if initial {
		want = host
		fmt.Fprintf(out, "Type the host ID (%s) to approve: ", safeText(host))
	} else {
		fmt.Fprint(out, "Type 'yes' to approve: ")
	}
	line, err := lines.line()
	if err != nil || strings.TrimSpace(line) != want {
		fmt.Fprintln(out)
		return errors.New("integrity approve: not approved")
	}
	resp, err := c.ApproveBaselineCLI(ctx, &pb.ApproveBaselineCLIRequest{HostId: host, ProposalDigest: digest, Initial: initial})
	if err != nil {
		return fmt.Errorf("integrity approve: not approved: %w", err)
	}
	if resp.GetHostId() != host || resp.GetDigest() != digest {
		return fmt.Errorf("integrity approve: the executor reports approved digest %s for %s, not the shown %s; check `nebula integrity status`",
			safeText(resp.GetDigest()), safeText(resp.GetHostId()), safeText(digest))
	}
	fmt.Fprintf(out, "approved: %s baseline digest %s\n", safeText(host), safeText(digest))
	return nil
}

// approvedDigestOf reads the approved digest the executor holds for host
// over the admin connection (GetApprovedBaselineDigest, admin-only; ADR
// 0015 D7, Entscheidung 04.12.2026 #11); empty means no approved baseline
// yet. A failed read or a malformed answer, or one for another host,
// refuses the approval: the admin never confirms without seeing both
// digests. Whether the shown previous digest is still the one the proposal
// was built on the executor checks itself when it stores the approval.
func approvedDigestOf(ctx context.Context, c pb.ExecutorServiceClient, host string) (string, error) {
	resp, err := c.GetApprovedBaselineDigest(ctx, &pb.GetApprovedBaselineDigestRequest{HostId: host})
	if err != nil {
		return "", fmt.Errorf("integrity approve: not approved: the previous approved digest could not be read: %w", err)
	}
	prev := resp.GetApprovedDigest()
	if resp.GetHostId() != host || (prev != "" && !validBaselineDigestArg(prev)) {
		return "", errors.New("integrity approve: not approved: the executor answered the previous digest malformed or for another host")
	}
	return prev, nil
}

// errApproveNoTerminal is returned when stdin is not a terminal: the
// approval is interactive only (ADR 0015 D7).
var errApproveNoTerminal = errors.New("integrity approve: stdin is not a terminal; approve interactively on the executor's terminal")

// errApproveIncomplete is returned when the executor's rendering does not
// carry every entry the approval covers, so the CLI cannot show them all.
var errApproveIncomplete = errors.New("integrity approve: the executor's rendering does not carry every entry the approval covers; nothing approved")

// errConfirmTooLong is returned for a typed line longer than
// maxConfirmBytes.
var errConfirmTooLong = errors.New("integrity approve: typed line too long")

// stdinIsTerminal reports whether in is a terminal. Tests replace it.
var stdinIsTerminal = readerIsTerminal

// readerIsTerminal reports whether in is a file descriptor that is a
// terminal; any other reader is not.
func readerIsTerminal(in io.Reader) bool {
	f, ok := in.(interface{ Fd() uintptr })
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

// checkApprovalRenderingComplete refuses a rendering that cannot show
// every entry the approval covers: for an initial proposal every
// critical-class entry of the proposed list (and only those, as added),
// for a change at least one difference entry.
func checkApprovalRenderingComplete(p *pb.BaselineProposal) error {
	es := p.GetEntries()
	if p.GetCriticalClassEntryCount() > p.GetEntryCount() {
		return errApproveIncomplete
	}
	if !p.GetInitial() {
		if len(es) == 0 {
			return errApproveIncomplete
		}
		return nil
	}
	if uint64(len(es)) != uint64(p.GetCriticalClassEntryCount()) {
		return errApproveIncomplete
	}
	for _, e := range es {
		if !e.GetCriticalClass() || e.GetChange() != pb.BaselineChange_BASELINE_CHANGE_ADDED {
			return errApproveIncomplete
		}
	}
	return nil
}

// pageBaselineEntries prints every entry of p, approvePageEntries at a
// time; between pages the admin presses Enter to continue. Anything else,
// or the end of input, aborts, so the approval is never asked for unless
// every entry was printed.
func pageBaselineEntries(out io.Writer, lines *confirmReader, p *pb.BaselineProposal) error {
	es := p.GetEntries()
	printEntriesTitle(out, p)
	for i, e := range es {
		if i > 0 && i%approvePageEntries == 0 {
			fmt.Fprintf(out, "-- entries 1-%d of %d shown. Press Enter for the next page (anything else aborts): ", i, len(es))
			line, err := lines.line()
			if err != nil || strings.TrimSpace(line) != "" {
				fmt.Fprintln(out)
				return errors.New("integrity approve: not approved (listing aborted before every entry was shown)")
			}
		}
		printBaselineEntry(out, e)
	}
	fmt.Fprintf(out, "-- all %d entries shown.\n", len(es))
	return nil
}

// confirmReader reads bounded, newline-terminated lines from the terminal.
// One reader serves every prompt of an approval, so no typed input is lost
// to buffering between prompts.
type confirmReader struct{ r *bufio.Reader }

func newConfirmReader(in io.Reader) *confirmReader {
	return &confirmReader{r: bufio.NewReader(in)}
}

// line returns the next line without its line ending; a line longer than
// maxConfirmBytes or one not ended by a newline is an error.
func (c *confirmReader) line() (string, error) {
	var b []byte
	for {
		ch, err := c.r.ReadByte()
		if err != nil {
			return "", err
		}
		if ch == '\n' {
			return strings.TrimSuffix(string(b), "\r"), nil
		}
		if len(b) == maxConfirmBytes {
			return "", errConfirmTooLong
		}
		b = append(b, ch)
	}
}

// displayHostBytes returns the escaped display form of raw host bytes (as
// integritystore.EscapePath and fimscan.EscapePath, which are
// byte-identical), cut to maxDisplayPathBytes without splitting a rune or
// an escape sequence.
func displayHostBytes(raw []byte) string {
	s := fimscan.EscapePath(raw)
	if len(s) <= maxDisplayPathBytes {
		return s
	}
	cut := maxDisplayPathBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	// Every backslash of the display form starts a \xNN escape.
	if i := strings.LastIndexByte(s[max(0, cut-3):cut], '\\'); i >= 0 {
		cut = max(0, cut-3) + i
	}
	return fmt.Sprintf("%s... (truncated, %d raw bytes)", s[:cut], len(raw))
}

func baselineChangeText(c pb.BaselineChange) string {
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

// printBaselineProposal prints p; full adds its difference entries, at
// most maxRenderedEntries of them. It is the review rendering of `pending`
// and approves nothing; `approve` pages every entry instead.
func printBaselineProposal(out io.Writer, p *pb.BaselineProposal, full bool) {
	printBaselineHeader(out, p, nil)
	if !full {
		fmt.Fprintf(out, "  render: nebula integrity pending %s %s\n", safeText(p.GetHostId()), safeText(p.GetProposalDigest()))
		return
	}
	es := p.GetEntries()
	printEntriesTitle(out, p)
	for i, e := range es {
		if i == maxRenderedEntries {
			fmt.Fprintf(out, "  ... %d more entries not shown here; `nebula integrity approve` shows every entry before it asks\n", len(es)-maxRenderedEntries)
			break
		}
		printBaselineEntry(out, e)
	}
}

// printBaselineHeader prints the host, digests, run and counts of p.
// previous is the approved digest the executor holds for the host, read by
// `approve` over the admin-only GetApprovedBaselineDigest ("" = none);
// `pending` passes nil and does not read it.
func printBaselineHeader(out io.Writer, p *pb.BaselineProposal, previous *string) {
	fmt.Fprintf(out, "proposal for host %s\n", safeText(p.GetHostId()))
	fmt.Fprintf(out, "  new digest      %s\n", safeText(p.GetProposalDigest()))
	switch {
	case previous != nil && *previous == "":
		fmt.Fprintln(out, "  previous digest keiner (Initial-Baseline)")
	case previous != nil:
		fmt.Fprintf(out, "  previous digest %s\n", safeText(*previous))
	case p.GetInitial():
		fmt.Fprintln(out, "  previous digest none (initial baseline); approve only with `nebula integrity approve --initial`")
	default:
		fmt.Fprintln(out, "  previous digest shown by `nebula integrity approve`")
	}
	fmt.Fprintf(out, "  run %s, created %s, expires %s\n", safeText(p.GetRunId()), unixText(p.GetCreatedUnix()), unixText(p.GetExpiryUnix()))
	approval := "browser or CLI approval"
	if p.GetCliOnly() {
		approval = "CLI approval only"
	}
	n, crit := p.GetEntryCount(), p.GetCriticalClassEntryCount()
	other := "?"
	if crit <= n {
		other = fmt.Sprint(n - crit)
	}
	fmt.Fprintf(out, "  entries %d in the proposed list: critical-class %d, not critical-class %s; %s\n", n, crit, other, approval)
}

func printEntriesTitle(out io.Writer, p *pb.BaselineProposal) {
	es := p.GetEntries()
	if p.GetInitial() {
		fmt.Fprintf(out, "  every critical-class entry of the proposed list (%d); other entries are counted only:\n", len(es))
	} else {
		fmt.Fprintf(out, "  difference from the approved baseline (%d entries):\n", len(es))
	}
}

func printBaselineEntry(out io.Writer, e *pb.BaselineProposalEntry) {
	class := "normal"
	if e.GetCriticalClass() {
		class = "critical"
	}
	fmt.Fprintf(out, "  %-8s %-9s %s\n", baselineChangeText(e.GetChange()), class, displayHostBytes(e.GetPath()))
	if r := e.GetOldRecord(); r != nil {
		fmt.Fprintf(out, "      old: %s\n", baselineRecordText(r, e.GetNewRecord()))
	}
	if r := e.GetNewRecord(); r != nil {
		fmt.Fprintf(out, "      new: %s\n", baselineRecordText(r, e.GetOldRecord()))
	}
}

// baselineRecordText renders one record; other is the record it is
// compared with, or nil. Keyed hashes of secret-bearing paths are never
// shown, only whether the content changed.
func baselineRecordText(r, other *pb.BaselineListEntry) string {
	var typ string
	switch r.GetType() {
	case pb.BaselineEntryType_BASELINE_ENTRY_TYPE_FILE:
		typ = "file"
	case pb.BaselineEntryType_BASELINE_ENTRY_TYPE_DIR:
		typ = "dir"
	case pb.BaselineEntryType_BASELINE_ENTRY_TYPE_SYMLINK:
		typ = "symlink -> " + displayHostBytes(r.GetLink())
	case pb.BaselineEntryType_BASELINE_ENTRY_TYPE_OTHER:
		typ = "other"
	default:
		typ = "unknown type"
	}
	s := fmt.Sprintf("%s size %d mode %04o uid %d gid %d inode %d mtime %s ctime %s",
		typ, r.GetSize(), r.GetMode(), r.GetUid(), r.GetGid(), r.GetInode(), unixText(r.GetMtime()), unixText(r.GetCtime()))
	return s + ", " + baselineHashText(r, other)
}

func baselineHashText(r, other *pb.BaselineListEntry) string {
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
