// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimretain"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	"github.com/nebula-operation-station/nebula-operation-station/internal/hostrun"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
)

// fim.scan intake (ADR 0015 D7 "The executor alone decides what goes into
// a baseline"; IG-05; docs/implementation/integrity-wiring-decisions.md,
// section 1 "Parser"/"Retention" and decision (c) option 1).
//
// The executor parses each fim.scan result it collects over its own SSH
// session as a stream (fimscan.Parse with the limits of ADR 0015 D6: 128
// MiB per document, 300,000 records, 16 KiB per record, path depth 64);
// the raw document is never buffered or stored. A complete run is merged
// into the host's retained records with fimretain and written to executor
// storage in batches (executordb.BeginFIMRetain). An incomplete run - a
// non-empty partial list, a non-zero exit status, a limit hit, a rejected
// document, a transport cut - replaces nothing and is reported as such in
// the run's detail and the audit log. Neither carries host bytes: reasons
// are fixed words, counts are numbers.
//
// Not here: the D6 SSH-configuration array beyond the parser's own check,
// the critical-class derivation, the expected-change match (IG-07) and the
// baseline proposal built from the retained set.

// fimIntakeReason names why a run was not retained. Every value is a fixed
// word; fimscan.Reason values are passed through as they are fixed too.
type fimIntakeReason string

const (
	fimReasonInvalidDocument fimIntakeReason = "invalid_document"
	fimReasonParseAborted    fimIntakeReason = "parse_aborted"
	fimReasonExitStatus      fimIntakeReason = "exit_status"
	fimReasonRunClass        fimIntakeReason = "run_not_successful"
	fimReasonTransportLimit  fimIntakeReason = "transport_limit"
	fimReasonNoOptions       fimIntakeReason = "no_frozen_options"
	fimReasonKeyInvalid      fimIntakeReason = "fim_key_invalid"
	fimReasonMergeRefused    fimIntakeReason = "merge_refused"
	fimReasonPlainHash       fimIntakeReason = "plain_hash_not_allowed"
	fimReasonStaleRun        fimIntakeReason = "older_than_retained"
	fimReasonConcurrent      fimIntakeReason = "retained_set_changed"
	fimReasonStoreError      fimIntakeReason = "store_error"
	fimReasonRetainedCorrupt fimIntakeReason = "retained_set_unreadable"
)

// errFimNoOptions means a fim.scan run has no usable frozen mode or
// profile (a run recorded before migration 0031, or a damaged row).
var errFimNoOptions = errors.New("fim.scan run has no frozen mode and profile")

// fimRetainMu serializes reading, merging and writing retained sets, so an
// incremental run is always merged against the set it replaces. Parsing
// runs outside it. It is package-wide because the store is one database.
var fimRetainMu sync.Mutex

// fimScanRunOptions returns the mode and profile that canonical fim.scan
// parameters freeze: exactly one of the two parameter documents the
// executor pins (permit.FimScanIncrementalParametersHash,
// permit.FimScanFullParametersHash), both of profile fim-default-v1.
func fimScanRunOptions(canonicalParams []byte) (mode fimscan.Mode, profile string, ok bool) {
	sum := sha256.Sum256(canonicalParams)
	switch hex.EncodeToString(sum[:]) {
	case permit.FimScanIncrementalParametersHash:
		return fimscan.ModeIncremental, fimscan.DefaultProfileID, true
	case permit.FimScanFullParametersHash:
		return fimscan.ModeFull, fimscan.DefaultProfileID, true
	}
	return "", "", false
}

// fimScanProfile returns the approved profile with ID id. Only the
// shipped fim-default-v1 exists.
func fimScanProfile(id string) (fimscan.Profile, bool) {
	if id != fimscan.DefaultProfileID {
		return fimscan.Profile{}, false
	}
	return fimscan.DefaultProfile(), true
}

// fimScanOptions returns the parse options of a stored fim.scan run: its
// frozen mode and profile and k_host. The key comes from fimHostKey only;
// the caller wipes opts.HostKey. errFimNoOptions means the run cannot be
// parsed at all; a key error is returned as fimHostKey reports it.
func (s *Service) fimScanOptions(ctx context.Context, run executordb.Run) (fimscan.Options, error) {
	mode := fimscan.Mode(run.FimMode)
	profile, ok := fimScanProfile(run.FimProfile)
	if !ok || (mode != fimscan.ModeFull && mode != fimscan.ModeIncremental) {
		return fimscan.Options{}, errFimNoOptions
	}
	k, err := s.fimHostKey(ctx, run.HostID)
	if err != nil {
		return fimscan.Options{}, err
	}
	key := make([]byte, len(k))
	copy(key, k[:])
	clear(k[:])
	return fimscan.Options{Profile: profile, Mode: mode, HostKey: key}, nil
}

// fimScanStream feeds the result bytes of one collect to fimscan.Parse
// through a pipe, so the document is validated as it arrives and never
// held whole. A stream without a parser (nil opts) discards the bytes.
type fimScanStream struct {
	pw   *io.PipeWriter
	done chan struct{}
	res  *fimscan.Result
	err  error
}

// startFimScanStream starts the parser. ctx ends it early; the stream then
// still accepts and discards the rest of the bytes, so the collect is
// never blocked by a parser that stopped reading.
func startFimScanStream(ctx context.Context, opts *fimscan.Options) *fimScanStream {
	pr, pw := io.Pipe()
	st := &fimScanStream{pw: pw, done: make(chan struct{})}
	go func() {
		defer close(st.done)
		if opts != nil {
			st.res, st.err = fimscan.Parse(ctx, pr, *opts)
		}
		// The parser stops at a limit or a rejected document; the rest is
		// read and dropped (bounded by the collect's own limit).
		_, _ = io.Copy(io.Discard, pr)
		_ = pr.Close()
	}()
	return st
}

// Write passes p to the parser.
func (st *fimScanStream) Write(p []byte) (int, error) { return st.pw.Write(p) }

// finish ends the stream with the collect's error (nil: end of document)
// and returns the parser's result.
func (st *fimScanStream) finish(collectErr error) (*fimscan.Result, error) {
	_ = st.pw.CloseWithError(collectErr)
	<-st.done
	return st.res, st.err
}

// fimIntakeOutcome is the result of one intake.
type fimIntakeOutcome struct {
	// Retained is true when the run's records became the host's set.
	Retained bool
	Mode     fimscan.Mode
	Records  int
	// Reasons say why the run was not retained (empty when Retained).
	Reasons []fimIntakeReason
}

// detail is the run detail for the outcome. It contains no host bytes.
func (o fimIntakeOutcome) detail(docBytes int64) string {
	if o.Retained {
		return fmt.Sprintf("fim-scan %s run complete: %d records retained from a document of %d bytes", o.Mode, o.Records, docBytes)
	}
	words := make([]string, len(o.Reasons))
	for i, r := range o.Reasons {
		words[i] = string(r)
	}
	return fmt.Sprintf("fim-scan run incomplete (%s): document of %d bytes, retained records unchanged", strings.Join(words, ", "), docBytes)
}

// fimIntakeInput is what one collect hands to the intake.
type fimIntakeInput struct {
	run executordb.Run
	// res and parseErr are the parser's result; noParse names why the run
	// was not parsed at all (then both are nil).
	res      *fimscan.Result
	parseErr error
	noParse  fimIntakeReason
	// class is the run's class from the collect (hostrun); exitCode is the
	// scan script's exit status; truncated reports that the transport cut
	// the document at its limit.
	class     string
	exitCode  int
	truncated bool
}

// intakeFimScan decides whether one collected run is complete and, if so,
// makes its records the host's retained set. A run is complete only when
// the parser, the exit status, the transport and the run's class
// (hostrun.ClassSuccess) all agree; an incomplete run changes nothing.
func (s *Service) intakeFimScan(in fimIntakeInput) fimIntakeOutcome {
	out := fimIntakeOutcome{Mode: fimscan.Mode(in.run.FimMode)}
	add := func(r fimIntakeReason) {
		if !slices.Contains(out.Reasons, r) {
			out.Reasons = append(out.Reasons, r)
		}
	}
	switch {
	case in.noParse != "":
		add(in.noParse)
	case errors.Is(in.parseErr, fimscan.ErrInvalidResult):
		add(fimReasonInvalidDocument)
	case in.parseErr != nil || in.res == nil:
		add(fimReasonParseAborted)
	default:
		for _, r := range in.res.Partial {
			add(fimIntakeReason(r))
		}
	}
	if in.class != hostrun.ClassSuccess {
		add(fimReasonRunClass)
	}
	if in.exitCode != 0 {
		add(fimReasonExitStatus)
	}
	if in.truncated {
		add(fimReasonTransportLimit)
	}
	if len(out.Reasons) > 0 {
		return out
	}
	return s.retainFimScan(in.run, in.res, in.exitCode, out)
}

// retainFimScan merges a complete run into the host's retained set and
// writes the result in batches.
func (s *Service) retainFimScan(run executordb.Run, res *fimscan.Result, exitCode int, out fimIntakeOutcome) fimIntakeOutcome {
	fail := func(r fimIntakeReason) fimIntakeOutcome {
		out.Reasons = append(out.Reasons, r)
		return out
	}
	fimRetainMu.Lock()
	defer fimRetainMu.Unlock()

	// A full run does not depend on the previous records, so only an
	// incremental run reads them; both write on top of the current
	// generation.
	var set executordb.FIMRetainedSet
	var prev []fimscan.Record
	var err error
	if res.Mode == fimscan.ModeIncremental {
		var rows []executordb.FIMRecord
		set, rows, err = s.db.FIMRetainedRecords(run.HostID)
		prev = make([]fimscan.Record, len(rows))
		for i := range rows {
			prev[i] = fimRecordFromStore(&rows[i])
		}
	} else {
		set, err = s.db.FIMRetainedSetOf(run.HostID)
	}
	switch {
	case errors.Is(err, executordb.ErrNoFIMRetainedSet):
		set, prev = executordb.FIMRetainedSet{}, nil
	case err != nil:
		s.log.Error("audit", "kind", "store_error", "op", "read_fim_retained", "execution", run.ExecutionID, "host", run.HostID, "detail", err.Error())
		return fail(fimReasonRetainedCorrupt)
	}
	merged, err := fimretain.Merge(prev, res, exitCode)
	if err != nil {
		return fail(fimReasonMergeRefused)
	}
	rows := make([]executordb.FIMRecord, len(merged))
	for i := range merged {
		r := &merged[i]
		// Defence in depth: a plain hash leaves the parser only for the
		// D6 allowlist; the plain hash of a keyed path is never written.
		if r.Hash.Kind == fimscan.HashPlain && !fimscan.PlainHashAllowed(r.Path) {
			return fail(fimReasonPlainHash)
		}
		rows[i] = fimRecordToStore(r)
	}
	w, err := s.db.BeginFIMRetain(executordb.FIMRetainedSet{HostID: run.HostID, ExecutionID: run.ExecutionID,
		ProfileID: res.ProfileID, Mode: string(res.Mode), RunCreatedAt: run.CreatedAt}, set.Generation)
	if r, done := s.fimStoreFailure(run, "begin", err); done {
		return fail(r)
	}
	for start := 0; start < len(rows); start += executordb.MaxFIMRetainBatch {
		err := w.Add(rows[start:min(start+executordb.MaxFIMRetainBatch, len(rows))])
		if r, done := s.fimStoreFailure(run, "add", err); done {
			if aerr := w.Abort(); aerr != nil {
				s.log.Error("audit", "kind", "store_error", "op", "abort_fim_retained", "host", run.HostID, "detail", aerr.Error())
			}
			return fail(r)
		}
	}
	stored, err := w.Commit()
	if r, done := s.fimStoreFailure(run, "commit", err); done {
		if aerr := w.Abort(); aerr != nil {
			s.log.Error("audit", "kind", "store_error", "op", "abort_fim_retained", "host", run.HostID, "detail", aerr.Error())
		}
		return fail(r)
	}
	out.Retained, out.Records = true, stored.Records
	return out
}

// fimStoreFailure maps a store error to an intake reason and audits it.
// The store's errors carry no host bytes.
func (s *Service) fimStoreFailure(run executordb.Run, op string, err error) (fimIntakeReason, bool) {
	switch {
	case err == nil:
		return "", false
	case errors.Is(err, executordb.ErrFIMRetainStale):
		return fimReasonStaleRun, true
	case errors.Is(err, executordb.ErrFIMRetainConflict):
		return fimReasonConcurrent, true
	}
	s.log.Error("audit", "kind", "store_error", "op", op+"_fim_retained", "execution", run.ExecutionID, "host", run.HostID, "detail", err.Error())
	return fimReasonStoreError, true
}

// auditFimIntake records the outcome of one intake.
func (s *Service) auditFimIntake(run executordb.Run, o fimIntakeOutcome) {
	if o.Retained {
		s.log.Info("audit", "kind", "fim_scan_retained", "execution", run.ExecutionID, "host", run.HostID,
			"mode", string(o.Mode), "records", o.Records)
		return
	}
	words := make([]string, len(o.Reasons))
	for i, r := range o.Reasons {
		words[i] = string(r)
	}
	s.log.Warn("audit", "kind", "fim_scan_incomplete", "execution", run.ExecutionID, "host", run.HostID,
		"mode", string(o.Mode), "reasons", words)
}

func fimRecordToStore(r *fimscan.Record) executordb.FIMRecord {
	return executordb.FIMRecord{Path: r.Path, Type: uint8(r.Type), Size: r.Size, Mode: r.Mode, UID: r.UID, GID: r.GID,
		Inode: r.Inode, Mtime: r.Mtime, Ctime: r.Ctime, HashKind: uint8(r.Hash.Kind), HashSecret: r.Hash.Secret,
		Hash: r.Hash.Sum, Link: r.Link}
}

func fimRecordFromStore(r *executordb.FIMRecord) fimscan.Record {
	return fimscan.Record{Path: r.Path, Type: fimscan.Type(r.Type), Size: r.Size, Mode: r.Mode, UID: r.UID, GID: r.GID,
		Inode: r.Inode, Mtime: r.Mtime, Ctime: r.Ctime,
		Hash: fimscan.Hash{Kind: fimscan.HashKind(r.HashKind), Secret: r.HashSecret, Sum: r.Hash}, Link: r.Link}
}
