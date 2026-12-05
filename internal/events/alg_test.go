// SPDX-License-Identifier: AGPL-3.0-or-later

package events

import (
	"bytes"
	"errors"
	"testing"
)

// stripAlg returns copies of keys and records with Alg cleared, as every
// key and record written before the identifier existed.
func stripAlg(keys []Key, recs []Record) ([]Key, []Record) {
	ks := append([]Key(nil), keys...)
	for i := range ks {
		ks[i].Alg = ""
	}
	rs := append([]Record(nil), recs...)
	for i := range rs {
		rs[i].Alg = ""
	}
	return ks, rs
}

func TestAppendWritesEd25519Alg(t *testing.T) {
	st := &memStore{}
	r, err := keyedChain(st, testKey(1)).Append("x", map[string]string{"alg": "other"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Alg != AlgEd25519 || st.recs[0].Alg != AlgEd25519 {
		t.Fatalf("alg = %q, stored %q; want %q", r.Alg, st.recs[0].Alg, AlgEd25519)
	}
	// alg is not part of the signed body: an attribute named "alg" stays
	// an attribute and the body has no top-level alg.
	if bytes.Contains(r.Body, []byte(`"alg":"ed25519"`)) {
		t.Fatalf("body carries alg: %s", r.Body)
	}
	if b := decodeBody(t, r); b.Attrs["alg"] != "other" {
		t.Fatalf("attrs = %v", b.Attrs)
	}
}

func TestAlgDoesNotChangeBodyOrHash(t *testing.T) {
	st := &memStore{}
	r, err := keyedChain(st, testKey(1)).Append("x", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r.Hash, hashOf(r.PrevHash, r.Body)) {
		t.Fatal("hash is not SHA-256(prev || body)")
	}
	_, old := stripAlg(nil, st.recs)
	if !bytes.Equal(old[0].Hash, r.Hash) || !bytes.Equal(old[0].Sig, r.Sig) || !bytes.Equal(old[0].Body, r.Body) {
		t.Fatal("clearing alg changed the signed bytes")
	}
}

func TestOldChainWithoutAlgVerifies(t *testing.T) {
	k1, k2 := testKey(1), testKey(2)
	st := twoKeyChain(t, k1, k2)
	keys, recs := stripAlg([]Key{{FirstSeq: 1, PublicKey: pubOf(k1)}, {FirstSeq: 3, PublicKey: pubOf(k2)}}, st.recs)
	if err := VerifyKeys(keys, recs, nil); err != nil {
		t.Fatalf("old chain: %v", err)
	}
	if err := Verify(pubOf(k1), recs[:2], nil); err != nil {
		t.Fatalf("old chain, single key: %v", err)
	}
	if err := VerifyKeys(KeysOr(nil, pubOf(k1)), recs[:2], nil); err != nil {
		t.Fatalf("old chain, KeysOr: %v", err)
	}
}

func TestEd25519AlgVerifies(t *testing.T) {
	k1, k2 := testKey(1), testKey(2)
	st := twoKeyChain(t, k1, k2)
	keys := []Key{{FirstSeq: 1, PublicKey: pubOf(k1), Alg: AlgEd25519}, {FirstSeq: 3, PublicKey: pubOf(k2), Alg: AlgEd25519}}
	if err := VerifyKeys(keys, st.recs, nil); err != nil {
		t.Fatalf("explicit ed25519: %v", err)
	}
	// Mixed: an old key row without alg and new records with ed25519, and
	// the other way round, are the same algorithm.
	ks, _ := stripAlg(keys, nil)
	if err := VerifyKeys(ks, st.recs, nil); err != nil {
		t.Fatalf("key without alg, records with ed25519: %v", err)
	}
	_, rs := stripAlg(nil, st.recs)
	if err := VerifyKeys(keys, rs, nil); err != nil {
		t.Fatalf("key with ed25519, records without alg: %v", err)
	}
}

func TestUnknownAlgFailsVerification(t *testing.T) {
	k1, k2 := testKey(1), testKey(2)
	good := []Key{{FirstSeq: 1, PublicKey: pubOf(k1), Alg: AlgEd25519}, {FirstSeq: 3, PublicKey: pubOf(k2), Alg: AlgEd25519}}
	for _, alg := range []string{"ml-dsa-65", "Ed25519", "ED25519", " ed25519", "ed25519 ", "ed25519\x00", "none"} {
		t.Run("record "+alg, func(t *testing.T) {
			st := twoKeyChain(t, k1, k2)
			st.recs[2].Alg = alg
			err := VerifyKeys(good, st.recs, nil)
			if !errors.Is(err, ErrUnknownAlg) {
				t.Fatalf("err = %v, want ErrUnknownAlg", err)
			}
			if !bytes.Contains([]byte(err.Error()), []byte("event 3")) {
				t.Fatalf("err %q does not name event 3", err)
			}
		})
		t.Run("key "+alg, func(t *testing.T) {
			st := twoKeyChain(t, k1, k2)
			keys := append([]Key(nil), good...)
			keys[1].Alg = alg
			// Events 1-2 are signed by the first key and still verify.
			if err := VerifyKeys(keys, st.recs[:2], nil); err != nil {
				t.Fatalf("events of the known key: %v", err)
			}
			if err := VerifyKeys(keys, st.recs, nil); !errors.Is(err, ErrUnknownAlg) {
				t.Fatalf("err = %v, want ErrUnknownAlg", err)
			}
			// The same with records carrying the same unknown alg: never
			// a fallback to ed25519.
			for i := 2; i < 4; i++ {
				st.recs[i].Alg = alg
			}
			if err := VerifyKeys(keys, st.recs, nil); !errors.Is(err, ErrUnknownAlg) {
				t.Fatalf("matching unknown alg: err = %v, want ErrUnknownAlg", err)
			}
		})
	}
}

func TestRecordAlgMustMatchKeyAlg(t *testing.T) {
	// With ed25519 the only known identifier, a mismatch can only be an
	// unknown identifier on one side; the check is still its own rule.
	k := testKey(1)
	st := &memStore{}
	if _, err := keyedChain(st, k).Append("x", nil); err != nil {
		t.Fatal(err)
	}
	if err := checkAlg(Key{PublicKey: pubOf(k), Alg: AlgEd25519}, Record{Seq: 1, Alg: "other"}); !errors.Is(err, ErrUnknownAlg) {
		t.Fatalf("err = %v", err)
	}
}

func TestWrongKeyOrSignatureLengthFails(t *testing.T) {
	k := testKey(1)
	st := &memStore{}
	if _, err := keyedChain(st, k).Append("x", nil); err != nil {
		t.Fatal(err)
	}
	long := append(append([]byte(nil), pubOf(k)...), 0)
	if err := VerifyKeys([]Key{{FirstSeq: 1, PublicKey: long, Alg: AlgEd25519}}, st.recs, nil); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("33-byte key: err = %v", err)
	}
	r := st.recs[0]
	r.Sig = append(append([]byte(nil), r.Sig...), 0)
	if err := VerifyKeys([]Key{{FirstSeq: 1, PublicKey: pubOf(k), Alg: AlgEd25519}}, []Record{r}, nil); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("65-byte signature: err = %v", err)
	}
}

func TestNoKeyForRecordFails(t *testing.T) {
	k := testKey(1)
	st := &memStore{}
	if _, err := keyedChain(st, k).Append("x", nil); err != nil {
		t.Fatal(err)
	}
	if err := VerifyKeys([]Key{{FirstSeq: 2, PublicKey: pubOf(k)}}, st.recs, nil); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("err = %v", err)
	}
}

func TestKnownAlg(t *testing.T) {
	for alg, want := range map[string]bool{"": true, "ed25519": true, "Ed25519": false, "ml-dsa-65": false} {
		if got := KnownAlg(alg); got != want {
			t.Errorf("KnownAlg(%q) = %v, want %v", alg, got, want)
		}
	}
}
