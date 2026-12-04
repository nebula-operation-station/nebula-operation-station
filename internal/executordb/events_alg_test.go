// SPDX-License-Identifier: AGPL-3.0-or-later

package executordb

import (
	"bytes"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/events"
)

const eventAlgMigration = "0033_event_signature_alg.sql"

// sliceStore is an in-memory events.Store for building a chain outside
// the database.
type sliceStore struct{ recs []events.Record }

func (s *sliceStore) LastEvent() (int64, []byte, error) {
	if len(s.recs) == 0 {
		return 0, nil, nil
	}
	r := s.recs[len(s.recs)-1]
	return r.Seq, r.Hash, nil
}

func (s *sliceStore) InsertEvent(r events.Record) error { s.recs = append(s.recs, r); return nil }

func eventKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

// TestEventAlgMigrationOnExistingDatabase applies 0033 on a database whose
// events and keys predate it: every row reads as ed25519, the old chain
// verifies unchanged, and opening again applies nothing twice.
func TestEventAlgMigrationOnExistingDatabase(t *testing.T) {
	dir := privateDir(t)
	ms := mustMigrations(t)
	idx := -1
	for i, m := range ms {
		if m.name == eventAlgMigration {
			idx = i
		}
	}
	if idx < 1 || ms[idx-1].name != "0032_pve_remote_guest_provision.sql" {
		t.Fatalf("%s not shipped right after 0032 (index %d)", eventAlgMigration, idx)
	}
	if err := seedPrePveDatabase(t, dir, ms[:idx]); err != nil {
		t.Fatal(err)
	}

	// An old chain: events 1-2 by k1, 3 by k2, stored without alg.
	k1, k2 := eventKey(1), eventKey(2)
	st := &sliceStore{}
	for _, k := range []ed25519.PrivateKey{k1, k1, k2} {
		if _, err := events.NewChain(st, k).Append("old", map[string]string{"a": "b"}); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, FileName)
	sdb, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range st.recs {
		if _, err := sdb.Exec(`INSERT INTO events (seq, body, prev_hash, hash, sig) VALUES (?, ?, ?, ?, ?)`,
			r.Seq, r.Body, r.PrevHash, r.Hash, r.Sig); err != nil {
			sdb.Close()
			t.Fatal(err)
		}
	}
	for _, k := range []struct {
		first int64
		pub   ed25519.PublicKey
	}{{1, k1.Public().(ed25519.PublicKey)}, {3, k2.Public().(ed25519.PublicKey)}} {
		if _, err := sdb.Exec(`INSERT INTO event_keys (first_seq, public_key, added_at) VALUES (?, ?, 0)`, k.first, []byte(k.pub)); err != nil {
			sdb.Close()
			t.Fatal(err)
		}
	}
	if err := sdb.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path + "-wal", path + "-shm"} {
		_ = os.Remove(p)
	}

	check := func(db *DB) {
		t.Helper()
		keys, err := db.EventKeys()
		if err != nil || len(keys) != 2 {
			t.Fatalf("keys = %v, %v", keys, err)
		}
		recs, err := db.Events(0, 10)
		if err != nil || len(recs) != 3 {
			t.Fatalf("events = %d, %v", len(recs), err)
		}
		for _, k := range keys {
			if k.Alg != events.AlgEd25519 {
				t.Fatalf("migrated key alg = %q", k.Alg)
			}
		}
		for i, r := range recs {
			if r.Alg != events.AlgEd25519 {
				t.Fatalf("migrated event alg = %q", r.Alg)
			}
			o := st.recs[i]
			if !bytes.Equal(r.Body, o.Body) || !bytes.Equal(r.Hash, o.Hash) || !bytes.Equal(r.Sig, o.Sig) {
				t.Fatalf("event %d changed by the migration", r.Seq)
			}
		}
		if err := events.VerifyKeys(keys, recs, nil); err != nil {
			t.Fatalf("old chain after migration: %v", err)
		}
		if r, err := db.EventAt(2); err != nil || r.Alg != events.AlgEd25519 {
			t.Fatalf("EventAt = %q, %v", r.Alg, err)
		}
	}
	db := openT(t, dir)
	check(db)
	var applied int
	if err := db.sql.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = 33`).Scan(&applied); err != nil || applied != 1 {
		t.Fatalf("0033 recorded %d times: %v", applied, err)
	}
	// The chain goes on after the migration and still verifies.
	if _, err := events.NewChain(db, k2).Append("new", nil); err != nil {
		t.Fatal(err)
	}
	db.Close()

	db2 := openT(t, dir)
	if err := db2.sql.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = 33`).Scan(&applied); err != nil || applied != 1 {
		t.Fatalf("reopen: 0033 recorded %d times: %v", applied, err)
	}
	keys, err := db2.EventKeys()
	if err != nil {
		t.Fatal(err)
	}
	recs, err := db2.Events(0, 10)
	if err != nil || len(recs) != 4 {
		t.Fatalf("events = %d, %v", len(recs), err)
	}
	if err := events.VerifyKeys(keys, recs, nil); err != nil {
		t.Fatalf("after reopen: %v", err)
	}
}

func TestEventAlgWrittenAsEd25519(t *testing.T) {
	db := openT(t, privateDir(t))
	k := eventKey(3)
	if _, _, err := db.RegisterEventKey(k.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := events.NewChain(db, k).Append("x", nil); err != nil {
		t.Fatal(err)
	}
	// A record built without alg (a caller from before the field) is
	// stored as ed25519 as well.
	st := &sliceStore{}
	c := events.NewChain(st, k)
	seq, hash, _ := db.LastEvent()
	st.recs = append(st.recs, events.Record{Seq: seq, Hash: hash})
	r, err := c.Append("y", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Alg = ""
	if err := db.InsertEvent(r); err != nil {
		t.Fatal(err)
	}
	var keyAlg string
	if err := db.sql.QueryRow(`SELECT alg FROM event_keys`).Scan(&keyAlg); err != nil || keyAlg != events.AlgEd25519 {
		t.Fatalf("stored key alg = %q, %v", keyAlg, err)
	}
	rows, err := db.sql.Query(`SELECT alg FROM events ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil || a != events.AlgEd25519 {
			t.Fatalf("stored event alg = %q, %v", a, err)
		}
		n++
	}
	if n != 2 {
		t.Fatalf("%d events", n)
	}
}

func TestInsertEventRefusesUnknownAlg(t *testing.T) {
	db := openT(t, privateDir(t))
	st := &sliceStore{}
	r, err := events.NewChain(st, eventKey(4)).Append("x", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Alg = "ml-dsa-65"
	if err := db.InsertEvent(r); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
	if seq, _, _ := db.LastEvent(); seq != 0 {
		t.Fatal("event with an unknown alg stored")
	}
}

// TestStoredUnknownAlgFailsVerification: a row whose alg was changed in
// the file (by someone with write access) is read as it is and fails
// verification; it is never read as ed25519.
func TestStoredUnknownAlgFailsVerification(t *testing.T) {
	for _, table := range []string{"events", "event_keys"} {
		t.Run(table, func(t *testing.T) {
			db := openT(t, privateDir(t))
			k := eventKey(5)
			if _, _, err := db.RegisterEventKey(k.Public().(ed25519.PublicKey)); err != nil {
				t.Fatal(err)
			}
			if _, err := events.NewChain(db, k).Append("x", nil); err != nil {
				t.Fatal(err)
			}
			// The append-only triggers refuse UPDATE; drop them as an
			// attacker with the file would.
			for _, q := range []string{
				`DROP TRIGGER ` + table + `_no_update`,
				`UPDATE ` + table + ` SET alg = 'Ed25519'`,
			} {
				if _, err := db.sql.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			keys, err := db.EventKeys()
			if err != nil {
				t.Fatal(err)
			}
			recs, err := db.Events(0, 10)
			if err != nil {
				t.Fatal(err)
			}
			if err := events.VerifyKeys(keys, recs, nil); !errors.Is(err, events.ErrUnknownAlg) {
				t.Fatalf("err = %v, want ErrUnknownAlg", err)
			}
		})
	}
}

func TestEventAlgColumnLimits(t *testing.T) {
	db := openT(t, privateDir(t))
	long := string(bytes.Repeat([]byte{'a'}, maxEventAlg+1))
	if _, err := db.sql.Exec(`INSERT INTO event_keys (first_seq, public_key, added_at, alg) VALUES (1, ?, 0, ?)`,
		bytes.Repeat([]byte{1}, 32), long); err == nil {
		t.Fatal("overlong key alg stored")
	}
	if _, err := db.sql.Exec(`INSERT INTO event_keys (first_seq, public_key, added_at, alg) VALUES (1, ?, 0, '')`,
		bytes.Repeat([]byte{1}, 32)); err == nil {
		t.Fatal("empty key alg stored")
	}
}
