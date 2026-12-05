// SPDX-License-Identifier: AGPL-3.0-or-later

// Package fwlogstore is the firewall log store of ADR 0012 D5 (spec 03
// v31-03-02 and v31-03-03; ticket NS-13): the hourly PAN-OS traffic and
// threat aggregates the netdev collector spools, their hour records, the
// opaque evidence IDs and the dedupe state of netsec.threat_critical.
//
// The store is its own SQLite file (fwlog.db), never tables in server.db,
// because the instance backup copies server.db whole and Q2 keeps the log
// aggregates out of every backup. It is opened in a private (0700)
// directory with a private (0600) file, like the ops notes.
//
// Rules the code enforces:
//   - an hour is written atomically with its fwlog_hours row, and a re-read
//     of the same hour replaces it in one transaction, so no hour is ever
//     counted twice;
//   - an hour older than FullAddressAge at ingest is stored with its
//     external addresses already reduced to /24 or /48, never in full;
//   - the hourly Prune job reduces external addresses after FullAddressAge
//     and deletes everything after Retention, within MaxPruneDuration and
//     in bounded transactions;
//   - readers apply the same boundaries by age, so a row the pruning has
//     not reached yet is shown reduced or not at all.
//
// Addresses are personal data: no error, log line or job state of this
// package carries one.
package fwlogstore

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/fsguard"
	_ "modernc.org/sqlite" // pure-Go SQLite driver, no CGO
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Retention and job limits (spec 03 v31-03-03 and v31-03-05). They are
// named constants, never configuration.
const (
	// Retention is how long aggregates, hour records, evidence IDs and
	// threat episodes are kept after their hour (Q2).
	Retention = 30 * 24 * time.Hour
	// FullAddressAge is how long external addresses are kept in full; after
	// it they are reduced to ReducedPrefixV4 or ReducedPrefixV6 (Q2).
	FullAddressAge = 7 * 24 * time.Hour
	// ReducedPrefixV4 is the prefix length of a reduced IPv4 address.
	ReducedPrefixV4 = 24
	// ReducedPrefixV6 is the prefix length of a reduced IPv6 address.
	ReducedPrefixV6 = 48
	// MaxPruneDuration is the wall-clock budget of one Prune run
	// (MaxNetsecPruneDuration).
	MaxPruneDuration = 10 * time.Minute
	// PruneBatchRows bounds the rows one deletion transaction removes
	// (NetsecPruneBatchRows).
	PruneBatchRows = 5000
	// MaxThreatEpisodes bounds the stored threat episodes
	// (MaxFWLogThreatEpisodes). At the cap no row is created and none is
	// evicted.
	MaxThreatEpisodes = 20000
	// EpisodeGap is how long after its last matching hour a threat episode
	// ends (spec 03 v31-03-03).
	EpisodeGap = 24 * time.Hour
	// busyTimeoutMS is how long a statement waits for a lock.
	busyTimeoutMS = 5000
)

// Sentinel errors callers branch on.
var (
	// ErrInvalidHour means an hour failed the contract validation or
	// carries a value the store cannot hold.
	ErrInvalidHour = errors.New("fwlogstore: invalid log hour")
	// ErrHourTooOld means the hour is older than Retention.
	ErrHourTooOld = errors.New("fwlogstore: hour older than the retention")
	// ErrHourInFuture means the hour has not ended yet by the store clock.
	ErrHourInFuture = errors.New("fwlogstore: hour has not ended")
)

// InternalPrefixes returns the IPAM networks: addresses inside any of them
// are internal (spec 03 v31-03-03). Nil means no IPAM network is known.
type InternalPrefixes func(ctx context.Context) ([]netip.Prefix, error)

// Store is the firewall log store. It is safe for concurrent use: the
// database holds one connection, so writes are serialised.
type Store struct {
	db       *sql.DB
	now      func() time.Time
	prefixes InternalPrefixes
	// layerBudget is the wall-clock budget of one TrafficLayer read
	// (MaxLayerDuration; tests lower it).
	layerBudget time.Duration
	// layerKeys is the folded-key cap of one TrafficLayer read
	// (MaxLayerKeys; tests lower it).
	layerKeys int
}

// Options configure Open.
type Options struct {
	// Now is the injected clock; nil means time.Now.
	Now func() time.Time
	// Internal lists the IPAM networks; nil means none.
	Internal InternalPrefixes
}

// Open opens or creates the store at path and applies pending migrations.
// path must be absolute and inside a private (0700) directory; the file is
// created 0600. The caller places it outside the backup set.
func Open(path string, o Options) (*Store, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("fwlogstore: path %q must be absolute", path)
	}
	// The pragmas travel in the DSN query string; '?' or '#' in the path
	// would start it early and change them.
	if strings.ContainsAny(path, "?#") {
		return nil, fmt.Errorf("fwlogstore: path %q must not contain '?' or '#'", path)
	}
	if err := fsguard.CheckPrivateDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("fwlogstore: %w", err)
	}
	if err := fsguard.EnsurePrivateFile(path); err != nil {
		return nil, fmt.Errorf("fwlogstore: %w", err)
	}
	dsn := fmt.Sprintf("%s?_pragma=busy_timeout(%d)&_pragma=foreign_keys(1)&_pragma=secure_delete(1)&_journal_mode=WAL&_synchronous=FULL",
		path, busyTimeoutMS)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("fwlogstore: open: %w", err)
	}
	db.SetMaxOpenConns(1)
	// Taking the write lock creates -wal and -shm now; SQLite gives them
	// the mode of the main file. Check that before data lands in them.
	if _, err := db.Exec(`BEGIN IMMEDIATE; COMMIT;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("fwlogstore: lock: %w", err)
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if err := fsguard.CheckPrivateFile(p); err != nil && !os.IsNotExist(err) {
			_ = db.Close()
			return nil, fmt.Errorf("fwlogstore: %w", err)
		}
	}
	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, now: o.Now, prefixes: o.Internal, layerBudget: MaxLayerDuration, layerKeys: MaxLayerKeys}, nil
}

// Close closes the database.
func (s *Store) Close() error {
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("fwlogstore: close: %w", err)
	}
	return nil
}

// migrate applies the embedded migrations in file-name order; the schema
// version is kept in user_version.
func migrate(db *sql.DB) error {
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return fmt.Errorf("fwlogstore: read schema version: %w", err)
	}
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return fmt.Errorf("fwlogstore: list migrations: %w", err)
	}
	if version > len(entries) {
		return fmt.Errorf("fwlogstore: schema version %d is newer than this build (%d)", version, len(entries))
	}
	for i, e := range entries {
		v := i + 1
		if v <= version {
			continue
		}
		script, err := migrationFS.ReadFile("migrations/" + e.Name())
		if err != nil {
			return fmt.Errorf("fwlogstore: read migration %s: %w", e.Name(), err)
		}
		if err := applyMigration(db, v, string(script)); err != nil {
			return fmt.Errorf("fwlogstore: migration %s: %w", e.Name(), err)
		}
	}
	return nil
}

func applyMigration(db *sql.DB, version int, script string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(script); err != nil {
		return err
	}
	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", version)); err != nil {
		return err
	}
	return tx.Commit()
}

// internalPrefixes returns the IPAM networks, nil without a source.
func (s *Store) internalPrefixes(ctx context.Context) ([]netip.Prefix, error) {
	if s.prefixes == nil {
		return nil, nil
	}
	p, err := s.prefixes(ctx)
	if err != nil {
		return nil, fmt.Errorf("fwlogstore: internal networks: %w", err)
	}
	return p, nil
}

// reduceDue reports whether the external addresses of hour must be reduced
// at now.
func reduceDue(hour, now time.Time) bool { return !now.Before(hour.Add(FullAddressAge)) }

// expired reports whether data of hour is past the retention at now.
func expired(hour, now time.Time) bool { return !now.Before(hour.Add(Retention)) }
