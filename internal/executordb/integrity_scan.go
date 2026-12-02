// SPDX-License-Identifier: AGPL-3.0-or-later

package executordb

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/canonical"
)

// Retained fim.scan records (ADR 0015 D7 "The executor alone decides what
// goes into a baseline"; migration 0031; IG-05 intake).
//
// The executor keeps, per host, the validated records of the latest
// complete fim.scan run. A new set is written in batches under a fresh
// generation and becomes current only in Commit, which switches the
// generation and deletes the old rows in one transaction. Until then the
// previous set stays current and readable; an interrupted write (crash,
// error, Abort) replaces nothing, and its rows are removed by the next
// BeginFIMRetain of the host.
//
// The store holds content hashes only in their D6 form. That a plain hash
// belongs to a path on the plain-hash allowlist is checked by the caller
// (internal/fimscan owns that list); the store only refuses a plain hash on
// anything but a regular file and a secret flag on a plain hash.
const (
	// MaxFIMRetainedRecords is the most records a retained set may hold:
	// the per-run record limit of ADR 0015 D6 (fimscan.MaxRecords).
	MaxFIMRetainedRecords = 300_000
	// MaxFIMRetainBatch is the most records one Add call (one transaction)
	// writes, so a large set never holds the database for one long
	// transaction.
	MaxFIMRetainBatch = 2000
	// maxFIMPathBytes and maxFIMLinkBytes are the path and symlink target
	// limits of fim-scan-v1 (fimscan.MaxPathBytes, fimscan.MaxLinkBytes).
	maxFIMPathBytes = 4096
	maxFIMLinkBytes = 4096
	// maxFIMMode is the largest permission mode (07777).
	maxFIMMode = 0o7777
	// maxFIMID is the largest uid or gid (2^32-2).
	maxFIMID = 1<<32 - 2
)

// FIM record types, as fimscan.Type.
const (
	FIMTypeFile    uint8 = 1
	FIMTypeDir     uint8 = 2
	FIMTypeSymlink uint8 = 3
	FIMTypeOther   uint8 = 4
)

// FIM hash kinds, as fimscan.HashKind.
const (
	FIMHashNone  uint8 = 0
	FIMHashPlain uint8 = 1
	FIMHashKeyed uint8 = 2
)

// FIM scan modes of a retained set.
const (
	FIMModeFull        = "full"
	FIMModeIncremental = "incremental"
)

var (
	// ErrNoFIMRetainedSet is returned when a host has no retained set.
	ErrNoFIMRetainedSet = errors.New("executordb: no retained fim.scan records for host")
	// ErrFIMRetainConflict is returned when the host's retained set changed
	// after the caller read the one it merged against. Nothing is replaced.
	ErrFIMRetainConflict = errors.New("executordb: retained fim.scan records changed concurrently")
	// ErrFIMRetainStale is returned when the run is older than the run the
	// retained set came from. Nothing is replaced.
	ErrFIMRetainStale = errors.New("executordb: fim.scan run is older than the retained set")
	// ErrFIMRetainTooMany is returned when a set would exceed
	// MaxFIMRetainedRecords or a batch MaxFIMRetainBatch.
	ErrFIMRetainTooMany = errors.New("executordb: too many fim.scan records")
	// ErrFIMRetainBadRecord is returned for a record that breaks the
	// stored schema. The error never quotes host bytes.
	ErrFIMRetainBadRecord = errors.New("executordb: invalid fim.scan record")
	// ErrFIMRetainDone is returned by a writer after Commit or Abort.
	ErrFIMRetainDone = errors.New("executordb: fim.scan retain writer already finished")
)

// FIMRecord is one retained file record. Path and Link are raw host bytes;
// Hash is meaningful only when HashKind is not FIMHashNone.
type FIMRecord struct {
	Path       []byte
	Type       uint8
	Size       int64
	Mode       uint32
	UID        uint32
	GID        uint32
	Inode      uint64
	Mtime      int64
	Ctime      int64
	HashKind   uint8
	HashSecret bool
	Hash       [32]byte
	Link       []byte
}

// validate checks r against the stored schema without quoting it.
func (r *FIMRecord) validate() error {
	bad := func(what string) error { return fmt.Errorf("%w: %s", ErrFIMRetainBadRecord, what) }
	switch {
	case len(r.Path) == 0 || len(r.Path) > maxFIMPathBytes || r.Path[0] != '/':
		return bad("path")
	case r.Type < FIMTypeFile || r.Type > FIMTypeOther:
		return bad("type")
	case r.Size < 0:
		return bad("size")
	case r.Mode > maxFIMMode:
		return bad("mode")
	case r.UID > maxFIMID || r.GID > maxFIMID:
		return bad("owner")
	case (r.Type == FIMTypeSymlink) != (len(r.Link) > 0) || len(r.Link) > maxFIMLinkBytes:
		return bad("link")
	}
	switch r.HashKind {
	case FIMHashNone:
		if r.HashSecret {
			return bad("secret flag without hash")
		}
	case FIMHashPlain:
		if r.HashSecret || r.Type != FIMTypeFile {
			return bad("plain hash")
		}
	case FIMHashKeyed:
		if r.Type != FIMTypeFile {
			return bad("keyed hash")
		}
	default:
		return bad("hash kind")
	}
	return nil
}

// FIMRetainedSet describes a host's retained set.
type FIMRetainedSet struct {
	HostID      string
	ExecutionID string
	ProfileID   string
	Mode        string
	// Generation identifies the set; 0 means the host has none.
	Generation int64
	Records    int
	// RunCreatedAt is when the run the set came from was created.
	RunCreatedAt time.Time
	RetainedAt   time.Time
}

func (s *FIMRetainedSet) validateNew() error {
	switch {
	case !canonical.ValidHostID(s.HostID):
		return fmt.Errorf("%w: retained set host_id is malformed", ErrInvalid)
	case len(s.ExecutionID) != 36:
		return fmt.Errorf("%w: retained set execution_id is malformed", ErrInvalid)
	case !validFIMProfileID(s.ProfileID):
		return fmt.Errorf("%w: retained set profile is malformed", ErrInvalid)
	case s.Mode != FIMModeFull && s.Mode != FIMModeIncremental:
		return fmt.Errorf("%w: retained set mode is unknown", ErrInvalid)
	case s.RunCreatedAt.IsZero():
		return fmt.Errorf("%w: retained set has no run time", ErrInvalid)
	}
	return nil
}

func scanFIMSet(sc interface{ Scan(...any) error }, hostID string) (FIMRetainedSet, error) {
	s := FIMRetainedSet{HostID: hostID}
	var created, retained int64
	err := sc.Scan(&s.Generation, &s.ExecutionID, &s.ProfileID, &s.Mode, &s.Records, &created, &retained)
	if err != nil {
		return FIMRetainedSet{}, err
	}
	s.RunCreatedAt, s.RetainedAt = time.Unix(created, 0).UTC(), time.Unix(retained, 0).UTC()
	return s, nil
}

const fimSetColumns = `generation, execution_id, profile_id, mode, record_count, run_created_at, retained_at`

// FIMRetainedSetOf returns the host's retained set without its records, or
// ErrNoFIMRetainedSet.
func (db *DB) FIMRetainedSetOf(hostID string) (FIMRetainedSet, error) {
	if !canonical.ValidHostID(hostID) {
		return FIMRetainedSet{}, fmt.Errorf("%w: retained set host_id is malformed", ErrInvalid)
	}
	s, err := scanFIMSet(db.sql.QueryRow(`SELECT `+fimSetColumns+` FROM fim_retained_sets WHERE host_id = ?`, hostID), hostID)
	if errors.Is(err, sql.ErrNoRows) {
		return FIMRetainedSet{}, ErrNoFIMRetainedSet
	}
	if err != nil {
		return FIMRetainedSet{}, fmt.Errorf("executordb: read retained set of %s: %w", hostID, err)
	}
	return s, nil
}

// FIMRetainedRecords returns the host's retained set and its records,
// sorted by raw path bytes, read in one transaction. A host without a set
// returns ErrNoFIMRetainedSet. A stored set whose row count differs from
// its record count is an error, never a shorter set.
func (db *DB) FIMRetainedRecords(hostID string) (FIMRetainedSet, []FIMRecord, error) {
	if !canonical.ValidHostID(hostID) {
		return FIMRetainedSet{}, nil, fmt.Errorf("%w: retained set host_id is malformed", ErrInvalid)
	}
	tx, err := db.sql.Begin()
	if err != nil {
		return FIMRetainedSet{}, nil, fmt.Errorf("executordb: read retained records of %s: %w", hostID, err)
	}
	defer tx.Rollback()
	set, err := scanFIMSet(tx.QueryRow(`SELECT `+fimSetColumns+` FROM fim_retained_sets WHERE host_id = ?`, hostID), hostID)
	if errors.Is(err, sql.ErrNoRows) {
		return FIMRetainedSet{}, nil, ErrNoFIMRetainedSet
	}
	if err != nil {
		return FIMRetainedSet{}, nil, fmt.Errorf("executordb: read retained set of %s: %w", hostID, err)
	}
	rows, err := tx.Query(`SELECT path, type, size, mode, uid, gid, inode, mtime, ctime, hash_kind, hash_secret, hash, link
		FROM fim_retained_records WHERE host_id = ? AND generation = ? ORDER BY path`, hostID, set.Generation)
	if err != nil {
		return FIMRetainedSet{}, nil, fmt.Errorf("executordb: read retained records of %s: %w", hostID, err)
	}
	defer rows.Close()
	out := make([]FIMRecord, 0, min(set.Records, MaxFIMRetainedRecords))
	for rows.Next() {
		if len(out) >= set.Records {
			return FIMRetainedSet{}, nil, fmt.Errorf("executordb: retained records of %s: more rows than the set holds", hostID)
		}
		var r FIMRecord
		var inode int64
		var secret int
		var hash []byte
		if err := rows.Scan(&r.Path, &r.Type, &r.Size, &r.Mode, &r.UID, &r.GID, &inode, &r.Mtime, &r.Ctime,
			&r.HashKind, &secret, &hash, &r.Link); err != nil {
			return FIMRetainedSet{}, nil, fmt.Errorf("executordb: read retained records of %s: %w", hostID, err)
		}
		r.Inode, r.HashSecret = uint64(inode), secret == 1
		if r.HashKind != FIMHashNone {
			if len(hash) != len(r.Hash) {
				return FIMRetainedSet{}, nil, fmt.Errorf("executordb: retained records of %s: %w", hostID, ErrFIMRetainBadRecord)
			}
			copy(r.Hash[:], hash)
		}
		if err := r.validate(); err != nil {
			return FIMRetainedSet{}, nil, fmt.Errorf("executordb: retained records of %s: %w", hostID, err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return FIMRetainedSet{}, nil, fmt.Errorf("executordb: read retained records of %s: %w", hostID, err)
	}
	if len(out) != set.Records {
		return FIMRetainedSet{}, nil, fmt.Errorf("executordb: retained records of %s: %d rows for a set of %d", hostID, len(out), set.Records)
	}
	return set, out, nil
}

// FIMRetainWriter writes one new retained set in batches. It is not safe
// for concurrent use.
type FIMRetainWriter struct {
	db   *DB
	set  FIMRetainedSet
	base int64 // generation the caller merged against; 0 = none
	n    int
	done bool
}

// BeginFIMRetain starts writing a new retained set for set.HostID. base is
// the generation of the set the caller merged against (0 if the host had
// none); if the current generation differs, it fails with
// ErrFIMRetainConflict. A run older than the one the current set came from,
// or another run created in the same second, fails with ErrFIMRetainStale
// (fimRunNotNewer). Rows of an earlier write that never became
// current are removed first.
func (db *DB) BeginFIMRetain(set FIMRetainedSet, base int64) (*FIMRetainWriter, error) {
	if err := set.validateNew(); err != nil {
		return nil, err
	}
	tx, err := db.sql.Begin()
	if err != nil {
		return nil, fmt.Errorf("executordb: begin retained set of %s: %w", set.HostID, err)
	}
	defer tx.Rollback()
	cur, created, curExec, err := fimCurrent(tx, set.HostID)
	if err != nil {
		return nil, err
	}
	if cur != base {
		return nil, fmt.Errorf("%w: host %s", ErrFIMRetainConflict, set.HostID)
	}
	if cur != 0 && fimRunNotNewer(set.RunCreatedAt.Unix(), set.ExecutionID, created, curExec) {
		return nil, fmt.Errorf("%w: host %s", ErrFIMRetainStale, set.HostID)
	}
	if _, err := tx.Exec(`DELETE FROM fim_retained_records WHERE host_id = ? AND generation != ?`, set.HostID, cur); err != nil {
		return nil, fmt.Errorf("executordb: clear unfinished retained set of %s: %w", set.HostID, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("executordb: begin retained set of %s: %w", set.HostID, err)
	}
	set.Generation = base + 1
	return &FIMRetainWriter{db: db, set: set, base: base}, nil
}

// fimRunNotNewer reports whether a run (created at the Unix second
// created, execution exec) may not replace the set of the current run
// (curCreated, curExec). Run times are stored in whole seconds, so their
// order inside one second is unknown: a different run created in the same
// second as the current one is refused, not guessed newer. The current run
// itself may be retained again (a collect repeated after a crash).
func fimRunNotNewer(created int64, exec string, curCreated int64, curExec string) bool {
	if created != curCreated {
		return created < curCreated
	}
	return exec != curExec
}

// fimCurrent returns the host's current generation (0 if none) and the
// creation time and execution ID of its run.
func fimCurrent(tx *sql.Tx, hostID string) (gen, runCreated int64, execID string, err error) {
	err = tx.QueryRow(`SELECT generation, run_created_at, execution_id FROM fim_retained_sets WHERE host_id = ?`, hostID).Scan(&gen, &runCreated, &execID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, "", nil
	}
	if err != nil {
		return 0, 0, "", fmt.Errorf("executordb: read retained set of %s: %w", hostID, err)
	}
	return gen, runCreated, execID, nil
}

// Add writes one batch of at most MaxFIMRetainBatch records in one
// transaction. The new set stays invisible until Commit.
func (w *FIMRetainWriter) Add(recs []FIMRecord) error {
	if w.done {
		return ErrFIMRetainDone
	}
	if len(recs) > MaxFIMRetainBatch || w.n+len(recs) > MaxFIMRetainedRecords {
		return ErrFIMRetainTooMany
	}
	for i := range recs {
		if err := recs[i].validate(); err != nil {
			return err
		}
	}
	tx, err := w.db.sql.Begin()
	if err != nil {
		return fmt.Errorf("executordb: write retained records of %s: %w", w.set.HostID, err)
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO fim_retained_records
		(host_id, generation, path, type, size, mode, uid, gid, inode, mtime, ctime, hash_kind, hash_secret, hash, link)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("executordb: write retained records of %s: %w", w.set.HostID, err)
	}
	defer stmt.Close()
	for i := range recs {
		r := &recs[i]
		var hash, link any
		if r.HashKind != FIMHashNone {
			hash = r.Hash[:]
		}
		if len(r.Link) > 0 {
			link = r.Link
		}
		if _, err := stmt.Exec(w.set.HostID, w.set.Generation, r.Path, r.Type, r.Size, r.Mode, r.UID, r.GID, int64(r.Inode),
			r.Mtime, r.Ctime, r.HashKind, boolInt(r.HashSecret), hash, link); err != nil {
			// A duplicate path or a CHECK failure; the SQLite message
			// would quote nothing of the row, but stay generic anyway.
			return fmt.Errorf("executordb: write retained records of %s: %w", w.set.HostID, ErrFIMRetainBadRecord)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("executordb: write retained records of %s: %w", w.set.HostID, err)
	}
	w.n += len(recs)
	return nil
}

// Commit makes the written records the host's retained set and removes the
// previous set, in one transaction. It fails with ErrFIMRetainConflict if
// the current set changed since BeginFIMRetain; then nothing is replaced.
func (w *FIMRetainWriter) Commit() (FIMRetainedSet, error) {
	if w.done {
		return FIMRetainedSet{}, ErrFIMRetainDone
	}
	host := w.set.HostID
	tx, err := w.db.sql.Begin()
	if err != nil {
		return FIMRetainedSet{}, fmt.Errorf("executordb: commit retained set of %s: %w", host, err)
	}
	defer tx.Rollback()
	cur, _, _, err := fimCurrent(tx, host)
	if err != nil {
		return FIMRetainedSet{}, err
	}
	if cur != w.base {
		return FIMRetainedSet{}, fmt.Errorf("%w: host %s", ErrFIMRetainConflict, host)
	}
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM fim_retained_records WHERE host_id = ? AND generation = ?`, host, w.set.Generation).Scan(&n); err != nil {
		return FIMRetainedSet{}, fmt.Errorf("executordb: commit retained set of %s: %w", host, err)
	}
	if n != w.n {
		return FIMRetainedSet{}, fmt.Errorf("%w: host %s: %d rows written, %d stored", ErrFIMRetainConflict, host, w.n, n)
	}
	now := w.db.now().Unix()
	if _, err := tx.Exec(`INSERT INTO fim_retained_sets (host_id, generation, execution_id, profile_id, mode, record_count, run_created_at, retained_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (host_id) DO UPDATE SET generation = excluded.generation, execution_id = excluded.execution_id,
			profile_id = excluded.profile_id, mode = excluded.mode, record_count = excluded.record_count,
			run_created_at = excluded.run_created_at, retained_at = excluded.retained_at`,
		host, w.set.Generation, w.set.ExecutionID, w.set.ProfileID, w.set.Mode, n, w.set.RunCreatedAt.Unix(), now); err != nil {
		return FIMRetainedSet{}, fmt.Errorf("executordb: commit retained set of %s: %w", host, err)
	}
	if _, err := tx.Exec(`DELETE FROM fim_retained_records WHERE host_id = ? AND generation != ?`, host, w.set.Generation); err != nil {
		return FIMRetainedSet{}, fmt.Errorf("executordb: drop previous retained set of %s: %w", host, err)
	}
	if err := tx.Commit(); err != nil {
		return FIMRetainedSet{}, fmt.Errorf("executordb: commit retained set of %s: %w", host, err)
	}
	w.done = true
	out := w.set
	out.Records = n
	out.RunCreatedAt = time.Unix(w.set.RunCreatedAt.Unix(), 0).UTC()
	out.RetainedAt = time.Unix(now, 0).UTC()
	return out, nil
}

// Abort drops the records written so far. The current set is untouched.
// Abort after Commit or a second Abort does nothing.
func (w *FIMRetainWriter) Abort() error {
	if w.done {
		return nil
	}
	w.done = true
	// Never the current set, even if a concurrent writer committed this
	// generation.
	if _, err := w.db.sql.Exec(`DELETE FROM fim_retained_records WHERE host_id = ? AND generation = ?
		AND generation != COALESCE((SELECT generation FROM fim_retained_sets WHERE host_id = ?), 0)`,
		w.set.HostID, w.set.Generation, w.set.HostID); err != nil {
		return fmt.Errorf("executordb: abort retained set of %s: %w", w.set.HostID, err)
	}
	return nil
}
