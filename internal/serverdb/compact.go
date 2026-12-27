// SPDX-License-Identifier: AGPL-3.0-or-later

package serverdb

import (
	"context"
	"database/sql"
	"fmt"
)

// compactMinFree is the least unused space, in bytes, for which Compact
// rewrites the database. A variable so tests need no large file.
var compactMinFree int64 = 128 << 20

// Compact rewrites the database file without its unused pages when they are
// at least compactMinFree and half of the file, and returns by how many
// bytes the file shrank. SQLite reuses unused pages but never returns them
// to the disk by itself. VACUUM needs free disk space for up to two copies
// of the live data and is atomic: on an error the database is unchanged.
//
// It locks out every other writer and must run before the database is used,
// at the start of the server.
func Compact(ctx context.Context, db *sql.DB) (int64, error) {
	size, free, err := fileSpace(ctx, db)
	if err != nil {
		return 0, fmt.Errorf("serverdb: compact: %w", err)
	}
	if free < compactMinFree || free < size/2 {
		return 0, nil
	}
	if _, err := db.ExecContext(ctx, `VACUUM`); err != nil {
		return 0, fmt.Errorf("serverdb: compact: %w", err)
	}
	// In WAL mode the file itself shrinks with the checkpoint.
	var busy, logged, moved int
	if err := db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logged, &moved); err != nil {
		return 0, fmt.Errorf("serverdb: compact: checkpoint: %w", err)
	}
	after, _, err := fileSpace(ctx, db)
	if err != nil {
		return 0, fmt.Errorf("serverdb: compact: %w", err)
	}
	return size - after, nil
}

// fileSpace returns the size of the database and its unused part in bytes.
func fileSpace(ctx context.Context, db *sql.DB) (size, free int64, err error) {
	var pages, unused, pageSize int64
	for q, dst := range map[string]*int64{"PRAGMA page_count": &pages, "PRAGMA freelist_count": &unused, "PRAGMA page_size": &pageSize} {
		if err := db.QueryRowContext(ctx, q).Scan(dst); err != nil {
			return 0, 0, err
		}
	}
	return pages * pageSize, unused * pageSize, nil
}
