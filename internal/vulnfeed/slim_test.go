// SPDX-License-Identifier: AGPL-3.0-or-later

package vulnfeed

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// slimOSVMixed has what an OSV export can hold beside plain records: texts
// NOS never reads, unsupported range types, entries without a package, a
// withdrawn record, and one record that the parser skips.
func slimOSVMixed(t testing.TB) []byte {
	t.Helper()
	big := strings.Repeat("unused text ", 2000)
	return makeZip(t,
		zipFile{"DSA-5793-1.json", readFixture(t, "parse_osv", "dsa.json")},
		zipFile{"GO-2024-3000.json", readFixture(t, "parse_osv", "go.json")},
		zipFile{"UBUNTU-CVE-2024-1.json", []byte(`{"id":"UBUNTU-CVE-2024-1","modified":"2025-02-03T04:05:06.123456789+01:00","published":"2024-01-01T00:00:00Z",
			"withdrawn":"2025-02-01T00:00:00Z","aliases":["CVE-2024-1","CVE-2024-1"],"details":"` + big + `","affected":[
			{"package":{"ecosystem":"Ubuntu:Pro:22.04:LTS","name":"openssl","purl":"pkg:deb/x"},"versions":["1","2"],"ecosystem_specific":{"binaries":[{"binary_name":"libssl3"}]},
			 "ranges":[{"type":"GIT","repo":"https://example.org","events":[{"introduced":"0"}]},
			  {"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.2-0ubuntu1.18"}]},
			  {"type":"SEMVER","events":[{"introduced":"1.0.0"},{"last_affected":"1.2.3"},{"limit":"*"}]},{"type":"NEW"}]},
			{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"openssl"}},
			{"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]},{}]}`)},
		zipFile{"BAD-1.json", []byte(`{"id":"BAD-1","modified":"not a date"}`)},
	)
}

func slimOSVBytes(t testing.TB, archive []byte) ([]byte, time.Time) {
	t.Helper()
	var out bytes.Buffer
	d, err := SlimOSV(context.Background(), bytes.NewReader(archive), int64(len(archive)), &out)
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), d
}

func parseSlim(b []byte) ([]OSVRecord, OSVArchiveSummary, error) {
	var got []OSVRecord
	sum, err := ParseOSVSlim(context.Background(), bytes.NewReader(b), func(r OSVRecord) error {
		got = append(got, r)
		return nil
	})
	return got, sum, err
}

func gunzip(t testing.TB, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func gz(t testing.TB, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := io.WriteString(zw, s); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// The slim form gives the same records, counts and content date as the
// archive, and the same bytes every time.
func TestSlimOSVParsesLikeTheArchive(t *testing.T) {
	archive := slimOSVMixed(t)
	want, wantSum, err := parseZip(archive)
	if err != nil {
		t.Fatal(err)
	}
	if len(want) != 3 || wantSum.Skipped != 1 || want[2].SkippedAffected != 2 || want[2].Affected[0].SkippedRanges != 2 {
		t.Fatalf("the fixture lost its special cases: %+v %+v", want, wantSum)
	}
	slim, date := slimOSVBytes(t, archive)
	got, sum, err := parseSlim(slim)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) || sum != wantSum || !date.Equal(wantSum.Newest) {
		t.Fatalf("slim: %+v %+v %v\nwant %+v %+v", got, sum, date, want, wantSum)
	}
	if again, _ := slimOSVBytes(t, archive); !bytes.Equal(again, slim) {
		t.Fatal("equal input gave different bytes")
	}
	if text := gunzip(t, slim); bytes.Contains(text, []byte("unused text")) || bytes.Contains(text, []byte("libssl3")) {
		t.Fatal("unread fields were kept")
	}
	// An archive the parser refuses is not slimmed.
	bad := makeZip(t, zipFile{"a.json", readFixture(t, "parse_osv", "go.json")}, zipFile{"b.json", readFixture(t, "parse_osv", "go.json")})
	if _, err := SlimOSV(context.Background(), bytes.NewReader(bad), int64(len(bad)), io.Discard); !errors.Is(err, ErrFeedMalformed) {
		t.Fatalf("duplicate IDs: %v", err)
	}
}

func TestParseOSVSlimRejectsDamage(t *testing.T) {
	slim, _ := slimOSVBytes(t, slimOSVMixed(t))
	lines := strings.SplitAfter(string(gunzip(t, slim)), "\n")
	lines = lines[:len(lines)-1] // header, 3 records, end
	if len(lines) != 5 {
		t.Fatalf("%d lines", len(lines))
	}
	join := func(l ...string) []byte { return gz(t, strings.Join(l, "")) }
	for name, b := range map[string][]byte{
		"not gzip":       []byte("{}"),
		"empty":          gz(t, ""),
		"other header":   join(append([]string{`{"slim":"osv","version":2}` + "\n"}, lines[1:]...)...),
		"no end":         join(lines[:4]...),
		"record missing": join(lines[0], lines[1], lines[2], lines[4]),
		"record twice":   join(lines[0], lines[1], lines[1], lines[2], lines[4]),
		"broken record":  join(lines[0], `{"id":"X"}`+"\n", lines[2], lines[3], lines[4]),
		"after the end":  join(append(slices.Clone(lines), lines[1])...),
		"cut stream":     slim[:len(slim)-20],
	} {
		if _, _, err := parseSlim(b); !errors.Is(err, ErrFeedMalformed) {
			t.Errorf("%s: %v, want ErrFeedMalformed", name, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ParseOSVSlim(ctx, bytes.NewReader(slim), func(OSVRecord) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
	stop := errors.New("stop")
	if _, err := ParseOSVSlim(context.Background(), bytes.NewReader(slim), func(OSVRecord) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("visit error: %v", err)
	}
}

func TestSlimDebianTrackerParsesLikeTheExport(t *testing.T) {
	fixture := string(readFixture(t, "parse_debian", "tracker.json"))
	mixed := `{"Bad Name":{"CVE-2024-1":{"releases":{"sid":{"status":"open"}}}},"aa":[1],"empty":{},` +
		`"zlib":{"../x":{"releases":{}},"CVE-2024-2222":{"releases":"x"},"CVE-2024-1111":{"description":"unused text","debianbug":7,` +
		`"releases":{"sid":{"status":"maybe"},"trixie":{"status":"open","nodsa":"minor","nodsa_reason":"ignored","repositories":{"trixie":"1"}},` +
		`"bookworm":{"status":"resolved","fixed_version":"1.2-3","urgency":"low"}}}}}`
	for name, in := range map[string]string{"fixture": fixture, "mixed": mixed} {
		want, wantSum, err := collectDebian(t, []byte(in))
		if err != nil || len(want) == 0 {
			t.Fatalf("%s: %d entries, %v", name, len(want), err)
		}
		var out bytes.Buffer
		if d, err := SlimDebianTracker(context.Background(), strings.NewReader(in), int64(len(in)), &out); err != nil || !d.IsZero() {
			t.Fatalf("%s: %v, %v", name, d, err)
		}
		text := gunzip(t, out.Bytes())
		got, sum, err := collectDebian(t, text)
		if err != nil || !slices.Equal(got, want) || sum.Entries != wantSum.Entries || sum.Issues != wantSum.Issues {
			t.Fatalf("%s: %+v %+v %v\nwant %+v %+v", name, got, sum, err, want, wantSum)
		}
		if bytes.Contains(text, []byte("unused text")) || bytes.Contains(text, []byte("repositories")) || bytes.Contains(text, []byte("description")) {
			t.Fatalf("%s: unread fields were kept", name)
		}
	}
	for name, in := range map[string]string{"cut": mixed[:len(mixed)-9], "duplicate package": `{"zlib":{},"zlib":{}}`, "not an object": `[]`} {
		if _, err := SlimDebianTracker(context.Background(), strings.NewReader(in), int64(len(in)), io.Discard); err == nil {
			t.Errorf("%s: slimmed", name)
		}
	}
	// A failing destination ends the pass; the check does not hang.
	full := errors.New("disk full")
	if _, err := SlimDebianTracker(context.Background(), strings.NewReader(fixture), int64(len(fixture)), failWriter{full}); !errors.Is(err, full) {
		t.Errorf("failing destination: %v", err)
	}
}

type failWriter struct{ err error }

func (f failWriter) Write([]byte) (int, error) { return 0, f.err }

func osvObjects(t *testing.T, dir, feed string) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(dir, "objects", feed))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// A slim sync stores only the slim object, names the snapshot by the
// origin's bytes, and still answers a 304.
func TestSyncStoresTheSlimForm(t *testing.T) {
	e := newSyncEnv(t)
	body := string(slimOSVMixed(t))
	e.fs.set("/all.zip", body)
	f := e.feed("osv-ubuntu", "/all.zip", DateKindDated)
	opt := SyncOptions{ContentDate: func(io.Reader) (time.Time, error) { return time.Time{}, errors.New("not used") }, Slim: SlimOSV}
	res, err := e.syncer.Sync(context.Background(), f, opt)
	if err != nil || res.SlimError != nil {
		t.Fatal(err, res.SlimError)
	}
	m := res.Manifest
	if m.Format != FormatSlimV1 || m.Origin != (ObjectRef{sha256Hex(body), int64(len(body))}) || m.SnapshotID() != "sha256:"+sha256Hex(body) ||
		!m.ContentDate.Equal(time.Date(2025, 2, 3, 3, 5, 6, 123456789, time.UTC)) {
		t.Fatalf("manifest %+v", m)
	}
	if got := osvObjects(t, e.dir, f.Name); !slices.Equal(got, []string{m.SHA256}) || m.SHA256 == m.Origin.SHA256 {
		t.Fatalf("objects %v, manifest %+v", got, m)
	}
	if err := e.store.Verify(m); err != nil {
		t.Fatal(err)
	}
	if res, err := e.syncer.Sync(context.Background(), f, opt); err != nil || !res.NotModified || !reflect.DeepEqual(res.Manifest, m) {
		t.Fatalf("second sync: %+v, %v", res, err)
	}
	if left := tmpFiles(t, e.dir); len(left) != 0 {
		t.Fatalf("temporary files: %v", left)
	}
}

// When slimming fails the original is stored as before, with the reason.
func TestSyncKeepsTheOriginalWhenSlimmingFails(t *testing.T) {
	boom := errors.New("boom")
	for name, slim := range map[string]SlimFunc{
		"error": func(_ context.Context, _ io.ReaderAt, _ int64, w io.Writer) (time.Time, error) {
			_, _ = io.WriteString(w, "half")
			return time.Time{}, boom
		},
		"no date": func(context.Context, io.ReaderAt, int64, io.Writer) (time.Time, error) { return time.Time{}, nil },
	} {
		e := newSyncEnv(t)
		body := dated(day1, "data")
		e.fs.set("/f", body)
		res, err := e.syncer.Sync(context.Background(), e.feed("kev", "/f", DateKindDated), SyncOptions{ContentDate: firstLineDate, Slim: slim})
		if err != nil || res.SlimError == nil {
			t.Fatalf("%s: %v, slim error %v", name, err, res.SlimError)
		}
		if m := res.Manifest; m.Format != FormatOrigin || m.SHA256 != sha256Hex(body) || !m.ContentDate.Equal(day1) {
			t.Fatalf("%s: manifest %+v", name, m)
		}
		if left := tmpFiles(t, e.dir); len(left) != 0 {
			t.Fatalf("%s: temporary files: %v", name, left)
		}
	}
}

// A slim snapshot obeys the rollback rule like an original.
func TestSyncSlimRollbackKeepsPrevious(t *testing.T) {
	e := newSyncEnv(t)
	f := e.feed("osv-ubuntu", "/all.zip", DateKindDated)
	opt := SyncOptions{ContentDate: firstLineDate, Slim: SlimOSV}
	e.fs.set("/all.zip", string(slimOSVMixed(t)))
	first, err := e.syncer.Sync(context.Background(), f, opt)
	if err != nil {
		t.Fatal(err)
	}
	e.fs.set("/all.zip", string(makeZip(t, zipFile{"DSA-5793-1.json", readFixture(t, "parse_osv", "dsa.json")})))
	if _, err := e.syncer.Sync(context.Background(), f, opt); !errors.Is(err, ErrRollback) {
		t.Fatalf("older snapshot: %v, want ErrRollback", err)
	}
	if m, err := e.store.Load(f.Name); err != nil || !reflect.DeepEqual(m, first.Manifest) || e.store.Verify(m) != nil {
		t.Fatalf("previous snapshot lost: %+v, %v", m, err)
	}
}

func TestConvertToSlim(t *testing.T) {
	s, _, dir := newTestStore(t)
	f := testFeed(DateKindDated)
	if n, err := s.ConvertToSlim(context.Background(), f, SlimOSV); n != 0 || err != nil {
		t.Fatalf("empty store: %d, %v", n, err)
	}
	older := string(makeZip(t, zipFile{"DSA-5793-1.json", readFixture(t, "parse_osv", "dsa.json")}))
	newer := string(slimOSVMixed(t))
	if _, err := commitBytes(t, s, f, older, Accept{ContentDate: day1}); err != nil {
		t.Fatal(err)
	}
	before, err := commitBytes(t, s, f, newer, Accept{ContentDate: day2, Validators: Validators{ETag: `"x"`}})
	if err != nil {
		t.Fatal(err)
	}

	// A failure on the current snapshot changes nothing.
	fail := func(context.Context, io.ReaderAt, int64, io.Writer) (time.Time, error) {
		return time.Time{}, ErrSlimMismatch
	}
	if n, err := s.ConvertToSlim(context.Background(), f, fail); n != 0 || !errors.Is(err, ErrSlimMismatch) {
		t.Fatalf("failing conversion: %d, %v", n, err)
	}
	if m, err := s.Load(f.Name); err != nil || !reflect.DeepEqual(m, before) {
		t.Fatalf("manifest changed: %+v, %v", m, err)
	}

	n, err := s.ConvertToSlim(context.Background(), f, SlimOSV)
	if err != nil || n != 2 {
		t.Fatalf("converted %d, %v", n, err)
	}
	m, err := s.Load(f.Name)
	if err != nil {
		t.Fatal(err)
	}
	if m.Format != FormatSlimV1 || m.SnapshotID() != before.SnapshotID() || !m.ContentDate.Equal(before.ContentDate) || m.Validators != before.Validators ||
		m.HighWater != before.HighWater || len(m.Previous) != 1 || m.Previous[0].Format != FormatSlimV1 || m.Previous[0].Origin.SHA256 != sha256Hex(older) {
		t.Fatalf("manifest %+v", m)
	}
	want := []string{m.SHA256, m.Previous[0].SHA256}
	slices.Sort(want)
	if got := osvObjects(t, dir, f.Name); !slices.Equal(got, want) {
		t.Fatalf("objects %v, want %v", got, want)
	}
	if err := s.Verify(m); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ConvertToSlim(context.Background(), f, fail); n != 0 || err != nil {
		t.Fatalf("second conversion: %d, %v", n, err)
	}
	if left := tmpFiles(t, dir); len(left) != 0 {
		t.Fatalf("temporary files: %v", left)
	}
}

// A damaged current original is not converted; a damaged earlier one stays
// as it is and does not hold back the current one.
func TestConvertToSlimVerifiesTheOriginal(t *testing.T) {
	s, _, dir := newTestStore(t)
	f := testFeed(DateKindDated)
	a := string(makeZip(t, zipFile{"DSA-5793-1.json", readFixture(t, "parse_osv", "dsa.json")}))
	b := string(slimOSVMixed(t))
	for i, body := range []string{a, b} {
		if _, err := commitBytes(t, s, f, body, Accept{ContentDate: day1.Add(time.Duration(i) * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	damage := func(body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "objects", f.Name, sha256Hex(body)), []byte(body[:len(body)-1]+"x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	damage(a)
	n, err := s.ConvertToSlim(context.Background(), f, SlimOSV)
	if n != 1 || !errors.Is(err, ErrCorruptSnapshot) {
		t.Fatalf("earlier damaged: %d, %v", n, err)
	}
	m, err := s.Load(f.Name)
	if err != nil || m.Format != FormatSlimV1 || m.Previous[0].Format != FormatOrigin {
		t.Fatalf("manifest %+v, %v", m, err)
	}

	s2, _, dir2 := newTestStore(t)
	if _, err := commitBytes(t, s2, f, b, Accept{ContentDate: day1}); err != nil {
		t.Fatal(err)
	}
	dir = dir2
	damage(b)
	if n, err := s2.ConvertToSlim(context.Background(), f, SlimOSV); n != 0 || !errors.Is(err, ErrCorruptSnapshot) {
		t.Fatalf("current damaged: %d, %v", n, err)
	}
}

// A slim object without its origin, or an unknown format, is refused.
func TestManifestFormatIsChecked(t *testing.T) {
	s, _, dir := newTestStore(t)
	f := testFeed(DateKindDated)
	for name, a := range map[string]Accept{
		"slim without origin": {ContentDate: day1, Format: FormatSlimV1},
		"origin without slim": {ContentDate: day1, Origin: ObjectRef{SHA256: sha256Hex("x"), Size: 1}},
		"unknown format":      {ContentDate: day1, Format: "slim-v9", Origin: ObjectRef{SHA256: sha256Hex("x"), Size: 1}},
	} {
		if _, err := commitBytes(t, s, f, "data", a); !errors.Is(err, ErrInvalidFeed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := commitBytes(t, s, f, "data", Accept{ContentDate: day1}); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "manifests", f.Name+".json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, bytes.Replace(b, []byte(`"size":`), []byte(`"format":"slim-v9","size":`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(f.Name); !errors.Is(err, ErrCorruptManifest) {
		t.Fatalf("unknown format loaded: %v", err)
	}
}

func FuzzParseOSVSlim(f *testing.F) {
	slim, _ := slimOSVBytes(f, slimOSVMixed(f))
	f.Add(gunzip(f, slim))
	f.Add([]byte(slimOSVHeader + "\n" + `{"end":true,"records":0,"skipped":0}` + "\n"))
	f.Fuzz(func(t *testing.T, text []byte) {
		n := 0
		sum, err := ParseOSVSlim(context.Background(), bytes.NewReader(gz(t, string(text))), func(OSVRecord) error { n++; return nil })
		if err == nil && sum.Records != n {
			t.Fatalf("%d records visited, summary %+v", n, sum)
		}
	})
}
