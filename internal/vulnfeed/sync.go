// SPDX-License-Identifier: AGPL-3.0-or-later

package vulnfeed

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/vulnfinding"
)

// ErrSignedUnsupported: signed-mode verification is not available yet
// (va03), so signed feeds fail closed instead of falling back to unsigned.
var ErrSignedUnsupported = errors.New("vulnfeed: signed feeds need signature verification")

// DateFunc extracts a dated feed's content date from its bytes (the
// format parsers provide it).
type DateFunc func(r io.Reader) (time.Time, error)

// SyncOptions carries the per-format parts of a sync.
type SyncOptions struct {
	// ContentDate extracts the content date of a DateKindDated feed.
	// Required for dated feeds; ignored otherwise.
	ContentDate DateFunc
	// Sequence of a signed offline bundle; zero otherwise.
	Sequence uint64
	// Slim, if set, writes the snapshot to store instead of the origin's
	// bytes (ADR 0018 D1). If it fails, the original is stored as without
	// it and SyncResult.SlimError says why.
	Slim SlimFunc
}

// SyncResult is the outcome of a successful sync.
type SyncResult struct {
	// Manifest is the feed's accepted snapshot after the sync.
	Manifest Manifest
	// NotModified: the origin answered 304; Manifest is unchanged.
	NotModified bool
	// PreviousInvalid: the previous snapshot's object was missing or did
	// not verify, so the feed was fetched without validators (never
	// accepting a 304 over a broken object).
	PreviousInvalid bool
	// SlimError: the new snapshot could not be slimmed and is stored as the
	// origin sent it.
	SlimError error
}

// Syncer fetches feeds into the snapshot store.
type Syncer struct {
	fetcher *Fetcher
	store   *Store
	// checksumTimeout bounds one checksum companion fetch.
	checksumTimeout time.Duration
}

// NewSyncer builds a Syncer.
func NewSyncer(f *Fetcher, s *Store) (*Syncer, error) {
	if f == nil || s == nil {
		return nil, fmt.Errorf("new syncer: fetcher and store required: %w", ErrInvalidFeed)
	}
	return &Syncer{fetcher: f, store: s, checksumTimeout: ChecksumFetchTimeout}, nil
}

// Sync fetches feed, checks its integrity and content date, and commits it
// as the feed's new snapshot. On any failure the previous snapshot stays
// in use and nothing partial is kept. A proxy-dated feed's companions must
// be synced first; its date is their newest content date. An error
// wrapping ErrPruneFailed means the new snapshot was committed (the
// result is valid) but removing expired objects failed. Callers must not
// drop that error: they use the result and still surface the error (log,
// alert), since disk use is no longer bounded. A 304 (NotModified) never
// prunes, so leftovers are retried only by the next changed snapshot;
// a service should also call Store.Prune periodically.
func (s *Syncer) Sync(ctx context.Context, feed Feed, opt SyncOptions) (SyncResult, error) {
	if err := feed.validate(); err != nil {
		return SyncResult{}, err
	}
	if feed.Integrity == vulnfinding.IntegritySigned {
		return SyncResult{}, fmt.Errorf("sync %s: %w", feed.Name, ErrSignedUnsupported)
	}
	var proxyDate time.Time
	switch feed.DateKind {
	case DateKindDated:
		if opt.ContentDate == nil {
			return SyncResult{}, fmt.Errorf("sync %s: no date extractor: %w", feed.Name, ErrNoContentDate)
		}
	case DateKindProxy:
		d, err := s.store.ProxyDate(feed)
		if err != nil {
			return SyncResult{}, fmt.Errorf("sync %s: %w", feed.Name, err)
		}
		proxyDate = d
	}
	prev, err := s.store.Load(feed.Name)
	switch {
	case errors.Is(err, ErrNoSnapshot):
		prev = Manifest{}
	case err != nil:
		return SyncResult{}, fmt.Errorf("sync %s: %w", feed.Name, err)
	}

	// A 304 is only accepted for bytes we still hold intact: if the
	// previous object is missing or tampered with, fetch unconditionally.
	validators := prev.Validators
	var prevInvalid bool
	if validators != (Validators{}) {
		if err := s.store.Verify(prev); err != nil {
			validators, prevInvalid = Validators{}, true
		}
	}
	st, err := s.store.Stage(feed)
	if err != nil {
		return SyncResult{}, fmt.Errorf("sync %s: %w", feed.Name, err)
	}
	defer st.Abort() // no-op after Commit
	res, err := s.fetcher.Fetch(ctx, feed.URL, feed.MaxBytes, validators, st)
	if err != nil {
		return SyncResult{}, fmt.Errorf("sync %s: %w", feed.Name, err)
	}
	if res.NotModified {
		// The bytes are unchanged, but a proxy-dated feed's content date
		// follows its companions, which may have moved forward.
		if feed.DateKind == DateKindProxy && proxyDate.After(prev.ContentDate) {
			m, err := s.store.RedateProxy(feed, proxyDate)
			if err != nil {
				return SyncResult{}, fmt.Errorf("sync %s: %w", feed.Name, err)
			}
			return SyncResult{Manifest: m, NotModified: true}, nil
		}
		return SyncResult{Manifest: prev, NotModified: true}, nil
	}
	if feed.Integrity == vulnfinding.IntegrityChecksum {
		if err := s.verifyChecksum(ctx, feed, st); err != nil {
			return SyncResult{}, fmt.Errorf("sync %s: %w", feed.Name, err)
		}
	}
	acc := Accept{Sequence: opt.Sequence, Validators: res.Validators}
	var slimErr error
	store := st // what is committed: the slim form or the original
	if opt.Slim != nil {
		slim, date, err := s.slim(ctx, feed, st, opt.Slim)
		if err != nil {
			slimErr = err
		} else {
			defer slim.Abort() // no-op after Commit
			sha, _ := st.digest(ChecksumSHA256)
			acc.Format, acc.Origin, acc.ContentDate = FormatSlimV1, ObjectRef{SHA256: sha, Size: st.size}, date
			store = slim
			// Frees the disk space of the original before the commit.
			st.Abort()
		}
	}
	switch feed.DateKind {
	case DateKindDated:
		if acc.Format != FormatOrigin {
			break // the slim pass read the date
		}
		r, err := st.Reader()
		if err != nil {
			return SyncResult{}, fmt.Errorf("sync %s: %w", feed.Name, err)
		}
		d, err := opt.ContentDate(r)
		if err != nil {
			// Keep the parser's cause (a line limit, a malformed list)
			// next to ErrNoContentDate; the feed still fails closed.
			return SyncResult{}, fmt.Errorf("sync %s: content date from data: %w: %w", feed.Name, ErrNoContentDate, err)
		}
		if d.IsZero() {
			return SyncResult{}, fmt.Errorf("sync %s: content date from data: %w", feed.Name, ErrNoContentDate)
		}
		acc.ContentDate = d
	case DateKindProxy:
		acc.ContentDate = proxyDate
	}
	m, err := s.store.Commit(feed, store, acc)
	if errors.Is(err, ErrPruneFailed) {
		return SyncResult{Manifest: m, PreviousInvalid: prevInvalid, SlimError: slimErr}, fmt.Errorf("sync %s: %w", feed.Name, err)
	}
	if err != nil {
		return SyncResult{}, fmt.Errorf("sync %s: %w", feed.Name, err)
	}
	return SyncResult{Manifest: m, PreviousInvalid: prevInvalid, SlimError: slimErr}, nil
}

// slim stages the slim form of the staged original st.
func (s *Syncer) slim(ctx context.Context, feed Feed, st *Staged, f SlimFunc) (*Staged, time.Time, error) {
	out, err := s.store.Stage(feed)
	if err != nil {
		return nil, time.Time{}, err
	}
	date, err := f(ctx, st.f, st.size, out)
	if err == nil && feed.DateKind == DateKindDated && date.IsZero() {
		err = ErrNoContentDate
	}
	if err != nil {
		out.Abort()
		return nil, time.Time{}, err
	}
	return out, date, nil
}
