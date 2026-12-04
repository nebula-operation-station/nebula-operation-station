// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/events"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

// eventsEnv is a service with an event chain of three events in a real
// executor.db.
func eventsEnv(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := executordb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	if _, _, err := db.RegisterEventKey(key.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	chain := events.NewChain(db, key)
	for i := 0; i < 3; i++ {
		if _, err := chain.Append("x", nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return dir, key
}

func eventsService(t *testing.T, dir string, key ed25519.PrivateKey) *Service {
	t.Helper()
	db, err := executordb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s := &Service{db: db, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.SetEventKey(key.Public().(ed25519.PublicKey))
	return s
}

func TestListEventsServesEd25519ChainThatVerifies(t *testing.T) {
	dir, key := eventsEnv(t)
	s := eventsService(t, dir, key)
	resp, err := s.ListEvents(context.Background(), &pb.ListEventsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	var keys []events.Key
	for _, k := range resp.GetKeys() {
		keys = append(keys, events.Key{FirstSeq: k.GetFirstSeq(), PublicKey: k.GetPublicKey()})
	}
	var recs []events.Record
	for _, e := range resp.GetEvents() {
		recs = append(recs, events.Record{Seq: e.GetSeq(), Body: e.GetBody(), PrevHash: e.GetPrevHash(), Hash: e.GetHash(), Sig: e.GetSignature()})
	}
	if len(recs) != 3 {
		t.Fatalf("%d events", len(recs))
	}
	if err := events.VerifyKeys(keys, recs, nil); err != nil {
		t.Fatal(err)
	}
}

// TestListEventsRefusesUnknownAlg: the ListEvents messages cannot carry
// the identifier, so a stored key or event whose alg is not known is
// refused rather than served as if it were ed25519.
func TestListEventsRefusesUnknownAlg(t *testing.T) {
	for _, table := range []string{"events", "event_keys"} {
		t.Run(table, func(t *testing.T) {
			dir, key := eventsEnv(t)
			raw, err := sql.Open("sqlite", filepath.Join(dir, executordb.FileName))
			if err != nil {
				t.Fatal(err)
			}
			for _, q := range []string{
				`DROP TRIGGER ` + table + `_no_update`,
				`UPDATE ` + table + ` SET alg = 'ml-dsa-65'`,
			} {
				if _, err := raw.Exec(q); err != nil {
					_ = raw.Close()
					t.Fatal(err)
				}
			}
			if err := raw.Close(); err != nil {
				t.Fatal(err)
			}
			s := eventsService(t, dir, key)
			_, err = s.ListEvents(context.Background(), &pb.ListEventsRequest{})
			if status.Code(err) != codes.DataLoss {
				t.Fatalf("err = %v, want DataLoss", err)
			}
			if !strings.Contains(err.Error(), "signature algorithm") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}
