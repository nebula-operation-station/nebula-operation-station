// SPDX-License-Identifier: AGPL-3.0-or-later

package serverdb

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCompactReturnsUnusedSpace(t *testing.T) {
	old := compactMinFree
	compactMinFree = 4 << 20
	t.Cleanup(func() { compactMinFree = old })
	path := filepath.Join(t.TempDir(), "server.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE compact_test (id INTEGER PRIMARY KEY, b BLOB)`)
	exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000)
		INSERT INTO compact_test SELECT i, randomblob(16000) FROM n`)

	// Little unused space: the file stays as it is.
	exec(`DELETE FROM compact_test WHERE id <= 100`)
	if freed, err := Compact(t.Context(), db); err != nil || freed != 0 {
		t.Fatalf("compacted for little: %d, %v", freed, err)
	}

	exec(`DELETE FROM compact_test WHERE id <= 990`)
	freed, err := Compact(t.Context(), db)
	if err != nil || freed < 12<<20 {
		t.Fatalf("freed %d, %v", freed, err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Size() > 4<<20 {
		t.Fatalf("the file still has %d bytes, %v", fi.Size(), err)
	}
	var rows, version int
	var check string
	if err := db.QueryRow(`SELECT count(*) FROM compact_test WHERE length(b) = 16000`).Scan(&rows); err != nil || rows != 10 {
		t.Fatalf("%d rows left, %v", rows, err)
	}
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&check); err != nil || check != "ok" {
		t.Fatalf("integrity: %s, %v", check, err)
	}
	if err := db.QueryRow(`SELECT max(version) FROM schema_migrations`).Scan(&version); err != nil || version == 0 {
		t.Fatalf("schema version %d, %v", version, err)
	}
	if freed, err := Compact(t.Context(), db); err != nil || freed != 0 {
		t.Fatalf("second time: %d, %v", freed, err)
	}
}
