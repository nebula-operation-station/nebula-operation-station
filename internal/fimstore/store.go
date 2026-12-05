// SPDX-License-Identifier: AGPL-3.0-or-later

// Package fimstore keeps the per-host FIM baseline list on NOS (ADR 0015
// D7): the record list the executor approved, with the digest and entry
// count the executor named for it, in the server database. The server sends
// the list to the executor for comparison (CompareBaselineList), and the
// executor accepts it only if it hashes to the digest the executor holds
// (ADR 0015:1049-1052).
//
// The server computes no baseline digest and checks none (decision (c)
// option 1, docs/implementation/integrity-wiring-decisions.md; ADR
// 0015:1035-1037): the executor builds every proposal, computes its digest
// and binds that digest at approval. The only way to store a list as
// approved is RecordApproved, which needs the executor's digest. The list
// itself is validated (limits, path rules, a complete run, hashed files)
// but never hashed here. There are no server-side proposals any more
// (previously: Propose, Approve and Discard, with a digest computed and
// re-checked here).
package fimstore

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/nebula-operation-station/nebula-operation-station/internal/fimbaseline"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
)

// MaxRecordsPerHost is the record limit of one host's approved list (ADR
// 0015 "Consequences": about 300,000 records per host at most). A list above
// it is refused with fimbaseline.ErrLimit and a reason.
const MaxRecordsPerHost = fimbaseline.MaxEntries

// Errors callers branch on. Partial runs, unhashed files and limits are
// reported as the fimbaseline sentinels (fimbaseline.ErrPartialScan,
// ErrUnhashedFile, ErrLimit).
var (
	// ErrInvalidInput: a host ID, list, digest or database is missing or
	// malformed.
	ErrInvalidInput = errors.New("fimstore: invalid input")
	// ErrUnknownHost: the host ID names no host.
	ErrUnknownHost = errors.New("fimstore: unknown host")
	// ErrNoBaseline: the host has no approved list.
	ErrNoBaseline = errors.New("fimstore: no approved baseline")
	// ErrDigestMismatch: the previous approved digest the caller expected is
	// not the stored one.
	ErrDigestMismatch = errors.New("fimstore: digest mismatch")
)

// HostID is the server database ID of a host.
type HostID int64

func (h HostID) validate() error {
	if h <= 0 {
		return fmt.Errorf("%w: host ID %d", ErrInvalidInput, h)
	}
	return nil
}

// Store reads and writes approved lists. It is safe for concurrent use;
// writes are serialised by a mutex and by the database write lock.
type Store struct {
	db  *sql.DB
	now func() time.Time
	mu  sync.Mutex
}

// New returns a store on db. A nil now uses time.Now.
func New(db *sql.DB, now func() time.Time) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("fimstore: new: %w: nil database", ErrInvalidInput)
	}
	if now == nil {
		now = time.Now
	}
	return &Store{db: db, now: now}, nil
}

// Approved is the approved list of a host.
type Approved struct {
	// Version counts the lists stored for the host, starting at 1.
	Version int64
	// Digest is the digest the executor named for the list; the server
	// never computes it.
	Digest fimbaseline.Digest
	// ProfileID is the profile the list was taken with.
	ProfileID string
	// Entries is the number of records.
	Entries int
	// ApprovedAt is when the server stored the list, in whole seconds.
	ApprovedAt time.Time
}

// ExecutorApproval is a list the executor approved, as the executor
// answered it: the list, the digest and the entry count the executor named,
// and the approved digest the list replaces. Previous is nil only when the
// host has no approved list (the first one, trust on first scan).
type ExecutorApproval struct {
	Previous *fimbaseline.Digest
	Digest   fimbaseline.Digest
	Entries  int
	List     *fimscan.Result
}

// RecordApproved stores ap.List as the approved list of host, with the
// executor's digest ap.Digest, if the stored approved digest is ap.Previous
// (compare-and-swap). The list must be a complete run with ap.Entries
// records, every file hashed and every limit held. The digest is stored as
// the executor named it and is not recomputed: the executor compares the
// list with the digest it holds whenever the server sends it. A zero digest
// (no executor digest) or any refusal changes nothing.
func (s *Store) RecordApproved(ctx context.Context, host HostID, ap ExecutorApproval) (Approved, error) {
	if err := host.validate(); err != nil {
		return Approved{}, fmt.Errorf("record approved list: %w", err)
	}
	if ap.Digest == (fimbaseline.Digest{}) {
		return Approved{}, fmt.Errorf("record approved list: %w: no executor digest", ErrInvalidInput)
	}
	if err := checkList(ap.List, ap.Entries); err != nil {
		return Approved{}, fmt.Errorf("record approved list: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.writeTx(ctx)
	if err != nil {
		return Approved{}, fmt.Errorf("record approved list: %w", err)
	}
	defer tx.Rollback()
	if err := requireHost(ctx, tx, host); err != nil {
		return Approved{}, fmt.Errorf("record approved list: %w", err)
	}
	cur, err := readApproved(ctx, tx, host)
	if err != nil {
		return Approved{}, fmt.Errorf("record approved list: %w", err)
	}
	switch {
	case cur == nil && ap.Previous != nil:
		return Approved{}, fmt.Errorf("record approved list: %w: expected approved digest %s, host has none", ErrDigestMismatch, ap.Previous)
	case cur != nil && (ap.Previous == nil || *ap.Previous != cur.Digest):
		return Approved{}, fmt.Errorf("record approved list: %w: approved digest is %s", ErrDigestMismatch, cur.Digest)
	}
	next := Approved{
		Version:    versionOf(cur) + 1,
		Digest:     ap.Digest,
		ProfileID:  ap.List.ProfileID,
		Entries:    ap.Entries,
		ApprovedAt: time.Unix(s.now().Unix(), 0).UTC(),
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO fim_baselines
		(host_id, version, digest, profile_id, entry_count, approved_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (host_id) DO UPDATE SET version = excluded.version, digest = excluded.digest,
			profile_id = excluded.profile_id, entry_count = excluded.entry_count, approved_at = excluded.approved_at`,
		host, next.Version, next.Digest[:], next.ProfileID, next.Entries, next.ApprovedAt.Unix()); err != nil {
		return Approved{}, fmt.Errorf("record approved list: write baseline: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM fim_baseline_entries WHERE host_id = ?`, host); err != nil {
		return Approved{}, fmt.Errorf("record approved list: replace entries: %w", err)
	}
	n, err := insertEntries(ctx, tx, approvedEntries, host, ap.List.Records)
	if err != nil {
		return Approved{}, fmt.Errorf("record approved list: %w", err)
	}
	if n != int64(next.Entries) {
		return Approved{}, fmt.Errorf("record approved list: wrote %d entries, the executor named %d", n, next.Entries)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM fim_baseline_mounts WHERE host_id = ?`, host); err != nil {
		return Approved{}, fmt.Errorf("record approved list: replace mounts: %w", err)
	}
	if _, err := insertMounts(ctx, tx, approvedMounts, host, ap.List.Mounts); err != nil {
		return Approved{}, fmt.Errorf("record approved list: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Approved{}, fmt.Errorf("record approved list: commit: %w", err)
	}
	return next, nil
}

// GetApproved returns the approved list of host, or ErrNoBaseline.
func (s *Store) GetApproved(ctx context.Context, host HostID) (Approved, error) {
	if err := host.validate(); err != nil {
		return Approved{}, fmt.Errorf("get baseline: %w", err)
	}
	a, err := readApproved(ctx, s.db, host)
	if err != nil {
		return Approved{}, fmt.Errorf("get baseline: %w", err)
	}
	if a == nil {
		return Approved{}, fmt.Errorf("get baseline: %w", ErrNoBaseline)
	}
	return *a, nil
}

// ApprovedMounts returns the mount entries of the approved list of host,
// sorted by raw path bytes, or ErrNoBaseline. Together with ForEachApproved
// they hold everything the executor needs to rebuild the list and its digest.
func (s *Store) ApprovedMounts(ctx context.Context, host HostID) ([]fimscan.Mount, error) {
	if err := host.validate(); err != nil {
		return nil, fmt.Errorf("get baseline mounts: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("get baseline mounts: begin: %w", err)
	}
	defer tx.Rollback()
	cur, err := readApproved(ctx, tx, host)
	if err != nil {
		return nil, fmt.Errorf("get baseline mounts: %w", err)
	}
	if cur == nil {
		return nil, fmt.Errorf("get baseline mounts: %w", ErrNoBaseline)
	}
	ms, err := readMounts(ctx, tx, approvedMounts, host)
	if err != nil {
		return nil, fmt.Errorf("get baseline mounts: %w", err)
	}
	return ms, nil
}

// ForEachApproved calls fn for every record of the approved list of host,
// in raw path byte order, reading one row at a time from a read transaction.
// The records are copies owned by fn. The first error from fn stops the
// stream and is returned wrapped. fn must not write through the same database
// handle while the stream is open.
func (s *Store) ForEachApproved(ctx context.Context, host HostID, fn func(fimscan.Record) error) error {
	if err := host.validate(); err != nil {
		return fmt.Errorf("stream baseline: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("stream baseline: begin: %w", err)
	}
	defer tx.Rollback()
	cur, err := readApproved(ctx, tx, host)
	if err != nil {
		return fmt.Errorf("stream baseline: %w", err)
	}
	if cur == nil {
		return fmt.Errorf("stream baseline: %w", ErrNoBaseline)
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+entryReadColumns+` FROM `+approvedEntries+` WHERE host_id = ? ORDER BY path`, host)
	if err != nil {
		return fmt.Errorf("stream baseline: query: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		rec, err := scanEntry(rows)
		if err != nil {
			return fmt.Errorf("stream baseline: %w", err)
		}
		if err := fn(rec); err != nil {
			return fmt.Errorf("stream baseline: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("stream baseline: %w", err)
	}
	return nil
}

// writeTx starts a write transaction that holds the database write lock
// before it reads, as integritystore does: it bumps the lock row first.
func (s *Store) writeTx(ctx context.Context) (*sql.Tx, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE fim_store_state SET lock_counter = lock_counter + 1 WHERE id = 1`); err != nil {
		tx.Rollback()
		return nil, fmt.Errorf("lock: %w", err)
	}
	return tx, nil
}

// queryer is the read side shared by *sql.DB and *sql.Tx.
type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func requireHost(ctx context.Context, q queryer, host HostID) error {
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE id = ?`, host).Scan(&n); err != nil {
		return fmt.Errorf("check host: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("%w: %d", ErrUnknownHost, host)
	}
	return nil
}

// readApproved returns the approved list of host, or nil when there is
// none.
func readApproved(ctx context.Context, q queryer, host HostID) (*Approved, error) {
	var (
		a          Approved
		digest     []byte
		approvedAt int64
		entries    int64
	)
	err := q.QueryRowContext(ctx, `SELECT version, digest, profile_id, entry_count, approved_at
		FROM fim_baselines WHERE host_id = ?`, host).Scan(&a.Version, &digest, &a.ProfileID, &entries, &approvedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read baseline: %w", err)
	}
	if err := copyDigest(&a.Digest, digest); err != nil {
		return nil, fmt.Errorf("read baseline: %w", err)
	}
	a.Entries = int(entries)
	a.ApprovedAt = time.Unix(approvedAt, 0).UTC()
	return &a, nil
}

func copyDigest(dst *fimbaseline.Digest, src []byte) error {
	if len(src) != len(dst) {
		return fmt.Errorf("%w: digest of %d bytes", ErrInvalidInput, len(src))
	}
	copy(dst[:], src)
	return nil
}

func versionOf(a *Approved) int64 {
	if a == nil {
		return 0
	}
	return a.Version
}

// checkList validates a list before any row is written: a complete run,
// entries records, the limits of fimbaseline, the path rules of ADR 0015
// D6, unique paths and mounts, and a content hash on every file. It applies
// the same rules as fimbaseline.NewBaseline but computes no digest.
func checkList(res *fimscan.Result, entries int) error {
	if res == nil {
		return fmt.Errorf("%w: nil list", ErrInvalidInput)
	}
	if !res.Complete() {
		return fimbaseline.ErrPartialScan
	}
	if res.ProfileID == "" || len(res.ProfileID) > fimbaseline.MaxProfileIDBytes || !utf8.ValidString(res.ProfileID) {
		return fmt.Errorf("%w: bad profile ID", ErrInvalidInput)
	}
	if len(res.Records) > MaxRecordsPerHost {
		return fmt.Errorf("%w: %d records, the limit is %d per host",
			fimbaseline.ErrLimit, len(res.Records), MaxRecordsPerHost)
	}
	if len(res.Records) != entries {
		return fmt.Errorf("%w: %d records, the executor named %d", ErrInvalidInput, len(res.Records), entries)
	}
	if len(res.Mounts) > fimbaseline.MaxMounts {
		return fmt.Errorf("%w: %d mounts, the limit is %d", fimbaseline.ErrLimit, len(res.Mounts), fimbaseline.MaxMounts)
	}
	paths := make([][]byte, len(res.Records))
	for i := range res.Records {
		if err := checkRecord(&res.Records[i]); err != nil {
			return fmt.Errorf("record %d: %w", i, err)
		}
		paths[i] = res.Records[i].Path
	}
	if err := uniquePaths(paths); err != nil {
		return fmt.Errorf("records: %w", err)
	}
	paths = paths[:0]
	for i, m := range res.Mounts {
		if err := checkPath(m.Path); err != nil {
			return fmt.Errorf("mount %d: %w", i, err)
		}
		if m.FSType == "" || len(m.FSType) > fimbaseline.MaxFSTypeBytes || !utf8.ValidString(m.FSType) {
			return fmt.Errorf("mount %d: %w: bad fstype", i, ErrInvalidInput)
		}
		paths = append(paths, m.Path)
	}
	if err := uniquePaths(paths); err != nil {
		return fmt.Errorf("mounts: %w", err)
	}
	return nil
}

// checkPath applies the D6 path rules: absolute, no trailing slash, no NUL,
// no empty, "." or ".." component, and the length and depth limits.
func checkPath(p []byte) error {
	if len(p) > fimbaseline.MaxPathBytes {
		return fmt.Errorf("%w: path of %d bytes", fimbaseline.ErrLimit, len(p))
	}
	if len(p) < 2 || p[0] != '/' || p[len(p)-1] == '/' || bytes.IndexByte(p, 0) >= 0 {
		return fmt.Errorf("%w: malformed path", ErrInvalidInput)
	}
	comps := strings.Split(string(p[1:]), "/")
	if len(comps) > fimbaseline.MaxPathDepth {
		return fmt.Errorf("%w: path depth %d", fimbaseline.ErrLimit, len(comps))
	}
	for _, c := range comps {
		if c == "" || c == "." || c == ".." {
			return fmt.Errorf("%w: malformed path component", ErrInvalidInput)
		}
	}
	return nil
}

func checkRecord(r *fimscan.Record) error {
	if err := checkPath(r.Path); err != nil {
		return err
	}
	if r.Type < fimscan.TypeFile || r.Type > fimscan.TypeOther {
		return fmt.Errorf("%w: bad type", ErrInvalidInput)
	}
	if r.Mode > fimscan.MaxMode || r.Size < 0 {
		return fmt.Errorf("%w: field out of range", ErrInvalidInput)
	}
	if (r.Type == fimscan.TypeSymlink) != (r.Link != nil) {
		return fmt.Errorf("%w: link on wrong type", ErrInvalidInput)
	}
	if len(r.Link) > fimbaseline.MaxLinkBytes {
		return fmt.Errorf("%w: link of %d bytes", fimbaseline.ErrLimit, len(r.Link))
	}
	if r.Link != nil && (len(r.Link) == 0 || bytes.IndexByte(r.Link, 0) >= 0) {
		return fmt.Errorf("%w: malformed link", ErrInvalidInput)
	}
	if r.Hash.Kind > fimscan.HashKeyed || (r.Hash.Kind != fimscan.HashNone && r.Type != fimscan.TypeFile) {
		return fmt.Errorf("%w: bad hash", ErrInvalidInput)
	}
	if r.Type == fimscan.TypeFile && r.Hash.Kind == fimscan.HashNone {
		return fimbaseline.ErrUnhashedFile
	}
	return nil
}

// uniquePaths sorts paths by raw bytes (the slice, not the bytes) and
// refuses a duplicate.
func uniquePaths(paths [][]byte) error {
	slices.SortFunc(paths, bytes.Compare)
	for i := 1; i < len(paths); i++ {
		if bytes.Equal(paths[i-1], paths[i]) {
			return fmt.Errorf("%w: duplicate path", ErrInvalidInput)
		}
	}
	return nil
}
