// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	"github.com/nebula-operation-station/nebula-operation-station/internal/hostrun"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
)

const fimIntakeHost = "pve-node-01"

// fimIntakeProfile is the profile of the fimscan test vectors
// (internal/fimscan/testdata).
func fimIntakeProfile() fimscan.Profile {
	return fimscan.Profile{ID: "fim-test-v1", Roots: []fimscan.Root{
		{Pattern: "/etc"},
		{Pattern: "/usr/bin"},
		{Pattern: "/boot"},
		{Pattern: "/boot/efi", Optional: true},
		{Pattern: "/home/*/.ssh/authorized_keys*", Optional: true},
		{Pattern: "/opt", Optional: true},
	}}
}

// fimIntakeEnv is an executor installation with an unlocked vault and an
// audit log buffer.
type fimIntakeEnv struct {
	*fimKeyEnv
	logs *logBuffer
	key  []byte
	runs int
}

func newFimIntakeEnv(t *testing.T) *fimIntakeEnv {
	t.Helper()
	// Not t.TempDir: a fuzz seed's name contains '#', which the database
	// path refuses.
	dir, err := os.MkdirTemp("", "fim-intake-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	db := openTestDB(t, dir)
	v := vault.New(db)
	v.SetMinParams(testVaultParams)
	if err := v.Init([]byte(fimTestPass), testVaultParams, "test"); err != nil {
		t.Fatal(err)
	}
	if err := v.Unlock([]byte(fimTestPass)); err != nil {
		t.Fatal(err)
	}
	e := &fimIntakeEnv{fimKeyEnv: &fimKeyEnv{dir: dir, db: db, v: v, svc: &Service{db: db, vault: v}}, logs: &logBuffer{}}
	e.svc.log = slog.New(e.logs)
	k := mustFIMHostKey(t, e.svc, fimIntakeHost)
	e.key = k[:]
	return e
}

func (e *fimIntakeEnv) reopen(t *testing.T) {
	t.Helper()
	e.fimKeyEnv.reopen(t)
	e.svc.log = slog.New(e.logs)
	k := mustFIMHostKey(t, e.svc, fimIntakeHost)
	if !bytes.Equal(k[:], e.key) {
		t.Fatal("k_host changed across the restart")
	}
}

// nextRun returns a new fim.scan run of the host, created after every
// earlier one.
func (e *fimIntakeEnv) nextRun(mode fimscan.Mode) executordb.Run {
	e.runs++
	return executordb.Run{ExecutionID: fmt.Sprintf("00000000-0000-4000-8000-%012d", e.runs), HostID: fimIntakeHost,
		ActionID: permit.FimScanActionID, FimMode: string(mode), FimProfile: "fim-test-v1",
		CreatedAt: time.Unix(1_800_000_000+int64(e.runs)*3600, 0)}
}

// intake streams doc through the parser as a collect does and hands the
// result to the intake.
func (e *fimIntakeEnv) intake(t testing.TB, run executordb.Run, doc io.Reader, exitCode int) fimIntakeOutcome {
	t.Helper()
	return e.intakeAs(t, run, doc, hostrun.ClassSuccess, exitCode)
}

// intakeAs is intake with the run class the collect reported.
func (e *fimIntakeEnv) intakeAs(t testing.TB, run executordb.Run, doc io.Reader, class string, exitCode int) fimIntakeOutcome {
	t.Helper()
	opts := fimscan.Options{Profile: fimIntakeProfile(), Mode: fimscan.Mode(run.FimMode), HostKey: e.key}
	st := startFimScanStream(context.Background(), &opts)
	_, cerr := io.Copy(st, doc)
	res, perr := st.finish(cerr)
	return e.svc.intakeFimScan(fimIntakeInput{run: run, res: res, parseErr: perr, class: class, exitCode: exitCode})
}

func (e *fimIntakeEnv) retained(t testing.TB) (executordb.FIMRetainedSet, map[string]executordb.FIMRecord) {
	t.Helper()
	set, recs, err := e.db.FIMRetainedRecords(fimIntakeHost)
	if errors.Is(err, executordb.ErrNoFIMRetainedSet) {
		return executordb.FIMRetainedSet{}, nil
	}
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]executordb.FIMRecord{}
	for _, r := range recs {
		out[string(r.Path)] = r
	}
	return set, out
}

func fimVector(t testing.TB, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "fimscan", "testdata", rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func replaceOnce(t testing.TB, doc, old, repl string) string {
	t.Helper()
	if strings.Count(doc, old) != 1 {
		t.Fatalf("anchor %q occurs %d times", old, strings.Count(doc, old))
	}
	return strings.Replace(doc, old, repl, 1)
}

func fimB64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func hexSum(t testing.TB, s string) [32]byte {
	t.Helper()
	var out [32]byte
	if _, err := hex.Decode(out[:], []byte(s)); err != nil {
		t.Fatal(err)
	}
	return out
}

func requireRetained(t *testing.T, o fimIntakeOutcome, records int) {
	t.Helper()
	if !o.Retained || o.Records != records || len(o.Reasons) != 0 {
		t.Fatalf("outcome %+v, want %d records retained", o, records)
	}
}

func TestFimIntakeCompleteFullRunIsRetained(t *testing.T) {
	e := newFimIntakeEnv(t)
	run := e.nextRun(fimscan.ModeFull)
	o := e.intake(t, run, strings.NewReader(fimVector(t, "valid.json")), 0)
	requireRetained(t, o, 11)
	if d := o.detail(1234); !strings.Contains(d, "full run complete: 11 records retained") {
		t.Fatalf("detail %q", d)
	}
	set, recs := e.retained(t)
	if set.ExecutionID != run.ExecutionID || set.Mode != "full" || set.ProfileID != "fim-test-v1" || set.Records != 11 {
		t.Fatalf("set %+v", set)
	}
	// D6: keyed hashes on disk, never the plain value of a keyed path; a
	// plain hash only on the allowlist.
	sshd := recs["/etc/ssh/sshd_config"]
	plain := hexSum(t, "e807422bad84e7926a98fb262153b3d9c84244080e69b0e5d20446c183ffafc4")
	if sshd.HashKind != executordb.FIMHashKeyed || sshd.Hash == plain {
		t.Fatalf("sshd_config stored as kind %d", sshd.HashKind)
	}
	if shadow := recs["/etc/shadow"]; shadow.HashKind != executordb.FIMHashKeyed || !shadow.HashSecret {
		t.Fatalf("/etc/shadow stored as kind %d secret %v", shadow.HashKind, shadow.HashSecret)
	}
	if ls := recs["/usr/bin/ls"]; ls.HashKind != executordb.FIMHashPlain ||
		ls.Hash != hexSum(t, "2222222222222222222222222222222222222222222222222222222222222222") {
		t.Fatalf("/usr/bin/ls stored as kind %d", ls.HashKind)
	}
	if sh := recs["/usr/bin/sh"]; sh.Type != executordb.FIMTypeSymlink || string(sh.Link) != "dash" {
		t.Fatalf("symlink %+v", sh)
	}
	e.svc.auditFimIntake(run, o)
	logs := e.logs.find("fim_scan_retained", run.ExecutionID)
	if len(logs) != 1 || logs[0].attrs["records"] != int64(11) {
		t.Fatalf("audit %+v", logs)
	}
	if strings.Contains(fmt.Sprint(e.logs.records), "/etc") {
		t.Fatal("audit log carries host paths")
	}
}

// An incremental run after a restart merges into the persisted set: a
// hashed path gets its new hash, an unhashed path keeps the old hash while
// its metadata is unchanged and loses it when the metadata changed, and a
// path missing from the run is dropped.
func TestFimIntakeIncrementalRunAfterRestart(t *testing.T) {
	e := newFimIntakeEnv(t)
	full := fimVector(t, "valid.json")
	requireRetained(t, e.intake(t, e.nextRun(fimscan.ModeFull), strings.NewReader(full), 0), 11)
	_, before := e.retained(t)

	e.reopen(t)

	inc := replaceOnce(t, full, `"mode": "full"`, `"mode": "incremental"`)
	// Hashed in this run: new value.
	inc = replaceOnce(t, inc, "2222222222222222222222222222222222222222222222222222222222222222", "6666666666666666666666666666666666666666666666666666666666666666")
	// Not hashed, metadata unchanged: keeps the old hash.
	inc = replaceOnce(t, inc, `"mtime": 1762934000, "ctime": 1762934000, "sha256": "4444444444444444444444444444444444444444444444444444444444444444"`,
		`"mtime": 1762934000, "ctime": 1762934000`)
	// Not hashed, metadata changed: the hash is dropped.
	inc = replaceOnce(t, inc, `"inode": 10, "mtime": 1762934000, "ctime": 1762934000, "sha256": "3333333333333333333333333333333333333333333333333333333333333333"`,
		`"inode": 10, "mtime": 1762934999, "ctime": 1762934000`)
	// Gone from the run.
	inc = replaceOnce(t, inc, `,
    {"path": "L2hvbWUvYWxpY2UvLnNzaC9hdXRob3JpemVkX2tleXM=", "type": "file", "size": 100, "mode": 384, "uid": 1000, "gid": 1000, "inode": 12, "mtime": 1762934000, "ctime": 1762934000, "sha256": "5555555555555555555555555555555555555555555555555555555555555555"}`, "")
	inc = replaceOnce(t, inc, `"records": 11,`, `"records": 10,`)

	run := e.nextRun(fimscan.ModeIncremental)
	requireRetained(t, e.intake(t, run, strings.NewReader(inc), 0), 10)
	set, after := e.retained(t)
	if set.ExecutionID != run.ExecutionID || set.Mode != "incremental" {
		t.Fatalf("set %+v", set)
	}
	if ls := after["/usr/bin/ls"]; ls.Hash != hexSum(t, "6666666666666666666666666666666666666666666666666666666666666666") {
		t.Fatal("hashed path kept its old hash")
	}
	grub, old := after["/boot/grub/grub.cfg"], before["/boot/grub/grub.cfg"]
	if grub.HashKind != executordb.FIMHashKeyed || grub.Hash != old.Hash {
		t.Fatalf("unchanged unhashed path lost its hash: kind %d", grub.HashKind)
	}
	if k := after["/boot/vmlinuz-6.1.0-18-amd64"]; k.HashKind != executordb.FIMHashNone || k.Mtime != 1762934999 {
		t.Fatalf("hash survived a metadata change: kind %d", k.HashKind)
	}
	if _, ok := after["/home/alice/.ssh/authorized_keys"]; ok {
		t.Fatal("path missing from the run was kept")
	}
}

// Every kind of incomplete run replaces nothing, is reported as such, and
// neither its detail nor the audit log carries host bytes.
func TestFimIntakeIncompleteRunReplacesNothing(t *testing.T) {
	e := newFimIntakeEnv(t)
	valid := fimVector(t, "valid.json")
	requireRetained(t, e.intake(t, e.nextRun(fimscan.ModeFull), strings.NewReader(valid), 0), 11)
	want, wantRecs := e.retained(t)

	hostBytes := "/etc/HOSTSECRET\x1b[2J"
	badType := replaceOnce(t, valid, `"records": [`, `"records": [
    {"path": "`+fimB64(hostBytes)+`", "type": "HOSTSECRET", "size": 1, "mode": 420, "uid": 0, "gid": 0, "inode": 99, "mtime": 1, "ctime": 1},`)
	cases := []struct {
		name   string
		doc    string
		exit   int
		cut    bool
		reason fimIntakeReason
	}{
		{"dropped record", badType, 0, false, fimIntakeReason(fimscan.ReasonInvalidRecord)},
		{"non-zero exit status", valid, 3, false, fimReasonExitStatus},
		{"host truncated", replaceOnce(t, valid, `"truncated": false`, `"truncated": true`), 0, false, fimIntakeReason(fimscan.ReasonHostTruncated)},
		{"counter mismatch", replaceOnce(t, valid, `"records": 11,`, `"records": 12,`), 0, false, fimIntakeReason(fimscan.ReasonCounterMismatch)},
		{"rejected document", replaceOnce(t, valid, `"format": "fim-scan-v1"`, `"format": "HOSTSECRET"`), 0, false, fimReasonInvalidDocument},
		{"wrong mode", replaceOnce(t, valid, `"mode": "full"`, `"mode": "incremental"`), 0, false, fimReasonInvalidDocument},
		// fimscan reports a broken stream as a malformed document; the
		// collect itself fails too and is retried, so this run is never
		// used either way.
		{"stream broken", valid[:len(valid)/2], 0, true, fimReasonInvalidDocument},
		{"partial vector bad-records", fimVector(t, "partial/bad-records.json"), 0, false, fimIntakeReason(fimscan.ReasonInvalidRecord)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			run := e.nextRun(fimscan.ModeFull)
			var doc io.Reader = strings.NewReader(c.doc)
			if c.cut {
				doc = io.MultiReader(doc, errReader{errors.New("connection lost")})
			}
			o := e.intake(t, run, doc, c.exit)
			if o.Retained || !slices.Contains(o.Reasons, c.reason) {
				t.Fatalf("outcome %+v, want not retained with %q", o, c.reason)
			}
			e.svc.auditFimIntake(run, o)
			if len(e.logs.find("fim_scan_incomplete", run.ExecutionID)) != 1 {
				t.Fatal("incomplete run not audited")
			}
			got, gotRecs := e.retained(t)
			if got.ExecutionID != want.ExecutionID || got.Generation != want.Generation || len(gotRecs) != len(wantRecs) {
				t.Fatalf("an incomplete run replaced the set: %+v", got)
			}
			d := o.detail(42)
			if !strings.Contains(d, "incomplete") || !strings.Contains(d, "retained records unchanged") {
				t.Fatalf("detail %q", d)
			}
			for _, leak := range []string{"HOSTSECRET", "\x1b"} {
				if strings.Contains(d, leak) || strings.Contains(fmt.Sprint(e.logs.records), leak) {
					t.Fatalf("host bytes %q in detail or log: %q", leak, d)
				}
			}
		})
	}
	// A parse cut off by the end of the collect context.
	run := e.nextRun(fimscan.ModeFull)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	st := startFimScanStream(ctx, &fimscan.Options{Profile: fimIntakeProfile(), Mode: fimscan.ModeFull, HostKey: e.key})
	if _, err := io.Copy(st, strings.NewReader(valid)); err != nil {
		t.Fatalf("a stopped parser blocked the collect: %v", err)
	}
	res, perr := st.finish(nil)
	if o := e.svc.intakeFimScan(fimIntakeInput{run: run, res: res, parseErr: perr, class: hostrun.ClassSuccess}); o.Retained || !slices.Equal(o.Reasons, []fimIntakeReason{fimReasonParseAborted}) {
		t.Fatalf("cancelled parse: %+v", o)
	}
	// The transport cut and an unparsable run (no frozen options, an
	// unusable key) are incomplete too.
	run = e.nextRun(fimscan.ModeFull)
	o := e.svc.intakeFimScan(fimIntakeInput{run: run, res: &fimscan.Result{Mode: fimscan.ModeFull, ProfileID: "fim-test-v1"}, class: hostrun.ClassSuccess, truncated: true})
	if o.Retained || !slices.Contains(o.Reasons, fimReasonTransportLimit) {
		t.Fatalf("transport cut: %+v", o)
	}
	for _, r := range []fimIntakeReason{fimReasonNoOptions, fimReasonKeyInvalid} {
		if o := e.svc.intakeFimScan(fimIntakeInput{run: e.nextRun(fimscan.ModeFull), noParse: r, class: hostrun.ClassSuccess}); o.Retained || !slices.Equal(o.Reasons, []fimIntakeReason{r}) {
			t.Fatalf("%s: %+v", r, o)
		}
	}
	if got, _ := e.retained(t); got.Generation != want.Generation {
		t.Fatal("set replaced")
	}
}

// A run older than the retained one replaces nothing, even if complete.
func TestFimIntakeOlderRunReplacesNothing(t *testing.T) {
	e := newFimIntakeEnv(t)
	older := e.nextRun(fimscan.ModeFull)
	newer := e.nextRun(fimscan.ModeFull)
	requireRetained(t, e.intake(t, newer, strings.NewReader(fimVector(t, "valid.json")), 0), 11)
	o := e.intake(t, older, strings.NewReader(fimVector(t, "valid.json")), 0)
	if o.Retained || !slices.Equal(o.Reasons, []fimIntakeReason{fimReasonStaleRun}) {
		t.Fatalf("older run: %+v", o)
	}
	if set, _ := e.retained(t); set.ExecutionID != newer.ExecutionID {
		t.Fatalf("set from %s", set.ExecutionID)
	}
}

// A run that hostrun did not class as success replaces nothing, even when
// the parser accepts its document and the exit status is zero: if
// hostrun's stream check and fimscan.Parse ever disagree, the run is
// incomplete and its detail does not claim otherwise.
func TestFimIntakeRunNotClassedSuccessReplacesNothing(t *testing.T) {
	e := newFimIntakeEnv(t)
	valid := fimVector(t, "valid.json")
	requireRetained(t, e.intake(t, e.nextRun(fimscan.ModeFull), strings.NewReader(valid), 0), 11)
	want, _ := e.retained(t)
	for _, class := range []string{hostrun.ClassScriptFailed, hostrun.ClassResultMissing, ""} {
		o := e.intakeAs(t, e.nextRun(fimscan.ModeFull), strings.NewReader(valid), class, 0)
		if o.Retained || !slices.Equal(o.Reasons, []fimIntakeReason{fimReasonRunClass}) {
			t.Fatalf("class %q: outcome %+v, want not retained with %q", class, o, fimReasonRunClass)
		}
		if d := o.detail(42); strings.Contains(d, "complete:") || !strings.Contains(d, "retained records unchanged") {
			t.Fatalf("class %q: detail %q", class, d)
		}
		if got, _ := e.retained(t); got.ExecutionID != want.ExecutionID || got.Generation != want.Generation {
			t.Fatalf("class %q replaced the set: %+v", class, got)
		}
	}
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

// genDoc streams a fim-scan-v1 document of the test profile with n
// generated directory records under /etc, each padded with an unknown
// member of pad bytes (unknown record members are skipped by the parser),
// without ever holding it whole.
func genDoc(n, pad int) io.Reader {
	head := `{"format": "fim-scan-v1", "profile": "fim-test-v1", "mode": "full", "started": 1, "roots": [` +
		`{"root": "/etc", "status": "scanned"}, {"root": "/usr/bin", "status": "scanned"}, {"root": "/boot", "status": "scanned"}], "records": [`
	tail := fmt.Sprintf(`], "mounts": [], "truncated": false, "ended": 2, "counters": {"records": %d, "mounts": 0, "ssh_config": 0, "unreadable": 0}}`, n)
	return io.MultiReader(strings.NewReader(head), &recordGen{n: n, pad: strings.Repeat("p", pad)}, strings.NewReader(tail))
}

type recordGen struct {
	n, i int
	pad  string
	buf  []byte
}

func (g *recordGen) Read(p []byte) (int, error) {
	for len(g.buf) == 0 {
		if g.i >= g.n {
			return 0, io.EOF
		}
		sep := ","
		if g.i == 0 {
			sep = ""
		}
		path := base64.StdEncoding.EncodeToString(fmt.Appendf(nil, "/etc/d%07d", g.i))
		g.buf = fmt.Appendf(g.buf[:0], `%s{"path":"%s","type":"dir","size":0,"mode":493,"uid":0,"gid":0,"inode":%d,"mtime":1,"ctime":1`, sep, path, g.i+1)
		if g.pad != "" {
			g.buf = fmt.Appendf(g.buf, `,"x":"%s"`, g.pad)
		}
		g.buf = append(g.buf, '}')
		g.i++
	}
	n := copy(p, g.buf)
	g.buf = g.buf[n:]
	return n, nil
}

// The ADR 0015 D6 run limits hold through the intake: a document over 128
// MiB and a document over 300,000 records are cut, reported and replace
// nothing.
func TestFimIntakeRunLimitsReplaceNothing(t *testing.T) {
	e := newFimIntakeEnv(t)
	requireRetained(t, e.intake(t, e.nextRun(fimscan.ModeFull), strings.NewReader(fimVector(t, "valid.json")), 0), 11)
	want, _ := e.retained(t)

	t.Run("document over 128 MiB", func(t *testing.T) {
		// About 14 KiB per record, below the 16 KiB record window and far
		// below the record cap: the byte limit is what cuts the run.
		const pad = 14 << 10
		n := fimscan.MaxDocumentBytes/pad + 64
		o := e.intake(t, e.nextRun(fimscan.ModeFull), genDoc(n, pad), 0)
		if o.Retained || !slices.Contains(o.Reasons, fimIntakeReason(fimscan.ReasonDocumentLimit)) {
			t.Fatalf("outcome %+v, want document_limit", o)
		}
	})
	t.Run("over 300000 records", func(t *testing.T) {
		o := e.intake(t, e.nextRun(fimscan.ModeFull), genDoc(fimscan.MaxRecords+1, 0), 0)
		if o.Retained || !slices.Contains(o.Reasons, fimIntakeReason(fimscan.ReasonRecordLimit)) {
			t.Fatalf("outcome %+v, want record_limit", o)
		}
	})
	if got, _ := e.retained(t); got.ExecutionID != want.ExecutionID || got.Generation != want.Generation {
		t.Fatalf("a run over a limit replaced the set: %+v", got)
	}
}

// fimCorpus returns every fimscan test vector (valid, partial, reject).
func fimCorpus(t testing.TB) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	root := filepath.Join("..", "fimscan", "testdata")
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(p) != ".json" {
			return err
		}
		b, err := os.ReadFile(p)
		if err == nil {
			rel, _ := filepath.Rel(root, p)
			out[rel] = b
		}
		return err
	})
	if err != nil || len(out) == 0 {
		t.Fatalf("fimscan corpus: %d files, %v", len(out), err)
	}
	return out
}

// checkFimIntakeProperty runs one document through the intake and checks
// the contract: a run that is not retained leaves the set as it was; a
// retained run is the set, with plain hashes only on the D6 allowlist.
func checkFimIntakeProperty(t testing.TB, e *fimIntakeEnv, doc []byte, exit int) fimIntakeOutcome {
	t.Helper()
	before, _ := e.retained(t)
	run := e.nextRun(fimscan.ModeFull)
	o := e.intake(t, run, bytes.NewReader(doc), exit)
	after, recs := e.retained(t)
	if !o.Retained {
		if len(o.Reasons) == 0 {
			t.Fatal("not retained without a reason")
		}
		if after.Generation != before.Generation || after.ExecutionID != before.ExecutionID {
			t.Fatalf("an incomplete run (%v) replaced the set", o.Reasons)
		}
		return o
	}
	if exit != 0 || after.ExecutionID != run.ExecutionID || after.Records != o.Records || len(recs) != o.Records {
		t.Fatalf("retained run %+v, set %+v", o, after)
	}
	for p, r := range recs {
		if r.HashKind == executordb.FIMHashPlain && !fimscan.PlainHashAllowed([]byte(p)) {
			t.Fatal("plain hash stored for a keyed path")
		}
	}
	return o
}

func TestFimIntakeCorpus(t *testing.T) {
	e := newFimIntakeEnv(t)
	for name, doc := range fimCorpus(t) {
		t.Run(name, func(t *testing.T) {
			o := checkFimIntakeProperty(t, e, doc, 0)
			if want := name == "valid.json"; o.Retained != want {
				t.Fatalf("retained = %v (%v), want %v", o.Retained, o.Reasons, want)
			}
			if o := checkFimIntakeProperty(t, e, doc, 1); o.Retained {
				t.Fatal("a run with a non-zero exit status was retained")
			}
		})
	}
}

// FuzzFimIntake runs the fimscan corpus and its mutations through the
// intake.
func FuzzFimIntake(f *testing.F) {
	for _, doc := range fimCorpus(f) {
		f.Add(doc, 0)
	}
	f.Add([]byte(`{}`), 1)
	f.Fuzz(func(t *testing.T, doc []byte, exit int) {
		if len(doc) > 1<<20 {
			return
		}
		e := newFimIntakeEnv(t)
		// A retained set first, so "replaces nothing" is checked against
		// a real set.
		requireRetained(t, e.intake(t, e.nextRun(fimscan.ModeFull), strings.NewReader(fimVector(t, "valid.json")), 0), 11)
		checkFimIntakeProperty(t, e, doc, exit)
	})
}

func TestFimScanRunOptionsArePinned(t *testing.T) {
	for _, c := range []struct {
		params string
		mode   fimscan.Mode
		ok     bool
	}{
		{`{"mode":"incremental","profile":"fim-default-v1"}`, fimscan.ModeIncremental, true},
		{`{"mode":"full","profile":"fim-default-v1"}`, fimscan.ModeFull, true},
		{`{"mode":"full","profile":"fim-other-v1"}`, "", false},
		{`{"profile":"fim-default-v1","mode":"full"}`, "", false}, // not canonical
		{``, "", false},
	} {
		mode, profile, ok := fimScanRunOptions([]byte(c.params))
		if ok != c.ok || mode != c.mode || (ok && profile != fimscan.DefaultProfileID) {
			t.Errorf("%s: %q %q %v", c.params, mode, profile, ok)
		}
	}
	sum := sha256.Sum256([]byte(`{"mode":"full","profile":"fim-default-v1"}`))
	if hex.EncodeToString(sum[:]) != permit.FimScanFullParametersHash {
		t.Fatal("full parameters do not hash to the pin")
	}
}

func TestFimScanOptionsNeedFrozenModeAndProfile(t *testing.T) {
	e := newFimIntakeEnv(t)
	for _, r := range []executordb.Run{
		{HostID: fimIntakeHost},
		{HostID: fimIntakeHost, FimMode: "full", FimProfile: "fim-test-v1"},
		{HostID: fimIntakeHost, FimMode: "fast", FimProfile: fimscan.DefaultProfileID},
	} {
		if _, err := e.svc.fimScanOptions(context.Background(), r); !errors.Is(err, errFimNoOptions) {
			t.Errorf("%q/%q: %v", r.FimMode, r.FimProfile, err)
		}
	}
	opts, err := e.svc.fimScanOptions(context.Background(), executordb.Run{HostID: fimIntakeHost, FimMode: "incremental", FimProfile: fimscan.DefaultProfileID})
	if err != nil || opts.Mode != fimscan.ModeIncremental || opts.Profile.ID != fimscan.DefaultProfileID || !bytes.Equal(opts.HostKey, e.key) {
		t.Fatalf("options %v", err)
	}
	e.v.Lock()
	if _, err := e.svc.fimScanOptions(context.Background(), executordb.Run{HostID: fimIntakeHost, FimMode: "full", FimProfile: fimscan.DefaultProfileID}); !errors.Is(err, ErrFIMKeyUnavailable) {
		t.Fatalf("locked vault: %v", err)
	}
}

// buildFimHostTree fills root (NEBULA_FIM_TEST_ROOT of the lease
// environment) with a minimal host on which every non-optional root of
// fim-default-v1 exists, so the real script reports a complete run.
func buildFimHostTree(t *testing.T, root string) map[string]string {
	t.Helper()
	files := map[string]string{
		"/etc/hostname":                     "host1\n",
		"/etc/ssh/sshd_config":              "Port 22\n",
		"/usr/bin/ls":                       "ELF-ls",
		"/usr/lib/systemd/system/x.service": "[Service]\n",
		"/boot/vmlinuz-6.1.0-18-amd64":      "kernel",
		"/proc/self/mountinfo":              "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n",
	}
	for _, d := range []string{"/etc/systemd/system", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for p, content := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"/bin": "usr/bin", "/sbin": "usr/sbin", "/lib": "usr/lib"} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

// TestFimScanLeaseCompleteRunIsRetained: the whole wired path. A fim.scan
// read is dispatched with the incremental mode frozen by its grant, the
// real script runs on the (loopback) host, the reconciler streams the
// result through the parser with k_host and retains the complete run.
func TestFimScanLeaseCompleteRunIsRetained(t *testing.T) {
	t.Setenv("NEBULA_FIM_TEST_RACY_SECONDS", "-1")
	f := newFimLeaseEnv(t, false)
	files := buildFimHostTree(t, os.Getenv("NEBULA_FIM_TEST_ROOT"))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	id := f.finishedScan(ctx)
	if r := f.getRun(id); r.FimMode != "incremental" || r.FimProfile != fimscan.DefaultProfileID {
		t.Fatalf("frozen options at dispatch: %q %q", r.FimMode, r.FimProfile)
	}
	run := f.reconcileUntilFinished(id)
	f.requireScanCollected(ctx, run)
	if !strings.Contains(run.Detail, "incremental run complete") {
		t.Fatalf("detail %q", run.Detail)
	}
	set, recs, err := f.db.FIMRetainedRecords(f.host)
	if err != nil || set.ExecutionID != id || set.Mode != "incremental" || set.ProfileID != fimscan.DefaultProfileID {
		t.Fatalf("retained set %+v %v", set, err)
	}
	byPath := map[string]executordb.FIMRecord{}
	for _, r := range recs {
		byPath[string(r.Path)] = r
	}
	k := mustFIMHostKey(t, f.svc, f.host)
	sum := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	sshd := byPath["/etc/ssh/sshd_config"]
	plain := sum(files["/etc/ssh/sshd_config"])
	if sshd.HashKind != executordb.FIMHashKeyed || sshd.Hash != hmacSHA256(k[:], plain[:]) {
		t.Fatalf("sshd_config: kind %d, not HMAC(k_host, sha256)", sshd.HashKind)
	}
	if ls := byPath["/usr/bin/ls"]; ls.HashKind != executordb.FIMHashPlain || ls.Hash != sum(files["/usr/bin/ls"]) {
		t.Fatalf("/usr/bin/ls: kind %d", ls.HashKind)
	}
	if n := len(f.logs.find("fim_scan_retained", id)); n != 1 {
		t.Fatalf("%d fim_scan_retained audit records", n)
	}
}

// collectOnce drives collectFimScan once for the finished run as a
// reconcile pass does (connect, check, hand over the connection) and
// returns the host commands the collect itself ran.
func (f *fimLeaseEnv) collectOnce(ctx context.Context, run executordb.Run) []string {
	f.t.Helper()
	eps, err := parseEndpoints(run.Endpoints)
	if err != nil {
		f.t.Fatal(err)
	}
	c, err := f.svc.connect(ctx, run.HostID, run.Fingerprint, eps)
	if err != nil {
		f.t.Fatal(err)
	}
	defer c.Close()
	st, err := hostrun.Check(ctx, c.Client, f.svc.jobs, run.ExecutionID)
	if err != nil || st.Phase != "finished" {
		f.t.Fatalf("check: phase %q, %v", st.Phase, err)
	}
	fin := executordb.Run{ExecutionID: run.ExecutionID, HostID: run.HostID, ExitCode: -1, Endpoint: run.Endpoint}
	before := len(f.ssh.commands())
	f.svc.collectFimScan(ctx, c, run, fin, st.ExitCode, c.Endpoint.String())
	return f.ssh.commands()[before:]
}

// collectFails is the number of failed collects counted for the run.
func (f *fimLeaseEnv) collectFails(id string) int {
	f.svc.reconcileBackoffMu.Lock()
	defer f.svc.reconcileBackoffMu.Unlock()
	if st, ok := f.svc.reconcileBackoff[id+"/"+f.host]; ok {
		return st.collectFails
	}
	return 0
}

// A locked vault while the keyring is unlocked: k_host cannot be derived,
// so the collect waits. It touches no host, counts no failed attempt and
// leaves the run open, however often it is tried - more often than
// maxFimCollectAttempts, so a wait counted as a failure would close the
// run as collect_failed. Once the vault is unlocked the run is collected
// and retained normally.
func TestFimScanCollectWaitsForVaultWithoutCountingAnAttempt(t *testing.T) {
	t.Setenv("NEBULA_FIM_TEST_RACY_SECONDS", "-1")
	f := newFimLeaseEnv(t, false)
	buildFimHostTree(t, os.Getenv("NEBULA_FIM_TEST_ROOT"))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	id := f.finishedScan(ctx)
	f.svc.vault.Lock()
	if !f.svc.keys.Unlocked() {
		t.Fatal("keyring locked: the test needs only the vault locked")
	}
	for i := 1; i <= maxFimCollectAttempts+1; i++ {
		if cmds := f.collectOnce(ctx, f.getRun(id)); len(cmds) != 0 {
			t.Fatalf("pass %d: a collect waiting for the vault ran host commands %q", i, cmds)
		}
		f.requireOpen(id)
		if n := len(f.logs.find("reconcile_waits_for_vault", id)); n != i {
			t.Fatalf("pass %d: %d reconcile_waits_for_vault audit records", i, n)
		}
		if n := f.collectFails(id); n != 0 {
			t.Fatalf("pass %d: the vault wait counted %d failed collects", i, n)
		}
	}
	// The wired path waits the same way.
	f.svc.ReconcileOnce(ctx)
	f.waitLogs("reconcile_waits_for_vault", id, maxFimCollectAttempts+2)
	f.waitCollectEnded(id)
	f.requireOpen(id)
	for _, kind := range []string{"reconcile_collect_started", "reconcile_collect_failed", "reconcile_collect_gave_up", "fim_scan_incomplete"} {
		if n := len(f.logs.find(kind, id)); n != 0 {
			t.Fatalf("%d %s audit records while the vault was locked", n, kind)
		}
	}
	if _, err := os.Stat(filepath.Join(f.jobs.JobRoot, id)); err != nil {
		t.Fatalf("job directory gone while waiting for the vault: %v", err)
	}

	if err := f.svc.vault.Unlock([]byte(fimTestPass)); err != nil {
		t.Fatal(err)
	}
	run := f.reconcileUntilFinished(id)
	f.requireScanCollected(ctx, run)
	if !strings.Contains(run.Detail, "run complete") {
		t.Fatalf("detail %q", run.Detail)
	}
	if set, err := f.db.FIMRetainedSetOf(f.host); err != nil || set.ExecutionID != id {
		t.Fatalf("retained set %+v %v", set, err)
	}
}

// A run that can never be parsed - no frozen mode and profile (recorded
// before migration 0031), or an installation key the executor did not
// write - is still collected: its job is removed and the run is closed,
// reported incomplete with the fixed reason, at the first collect and
// without a failed attempt. It does not stay open and replaces nothing.
func TestFimScanCollectUnparsableRunIsClosedIncomplete(t *testing.T) {
	for _, c := range []struct {
		name   string
		prep   func(t *testing.T, f *fimLeaseEnv, run *executordb.Run)
		reason fimIntakeReason
	}{
		{"no frozen options", func(_ *testing.T, _ *fimLeaseEnv, run *executordb.Run) {
			// What GetRun returns for a run stored before the columns.
			run.FimMode, run.FimProfile = "", ""
		}, fimReasonNoOptions},
		{"fim key invalid", func(t *testing.T, f *fimLeaseEnv, _ *executordb.Run) {
			if _, err := f.svc.vault.Put(fimInstallationKeyID, bytes.Repeat([]byte{7}, fimInstallationKeySize), "admin:uid0"); err != nil {
				t.Fatal(err)
			}
		}, fimReasonKeyInvalid},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("NEBULA_FIM_TEST_RACY_SECONDS", "-1")
			f := newFimLeaseEnv(t, false)
			buildFimHostTree(t, os.Getenv("NEBULA_FIM_TEST_ROOT"))
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			id := f.finishedScan(ctx)
			run := f.getRun(id)
			c.prep(t, f, &run)
			if cmds := f.collectOnce(ctx, run); len(cmds) == 0 {
				t.Fatal("an unparsable run was not collected")
			}
			got := f.getRun(id)
			if got.State != executordb.RunFinished {
				t.Fatalf("an unparsable run stayed open: %+v", got)
			}
			f.requireScanCollected(ctx, got)
			want := fmt.Sprintf("fim-scan run incomplete (%s)", c.reason)
			if !strings.HasPrefix(got.Detail, want) || !strings.Contains(got.Detail, "retained records unchanged") {
				t.Fatalf("detail %q, want %q", got.Detail, want)
			}
			if _, err := f.db.FIMRetainedSetOf(f.host); !errors.Is(err, executordb.ErrNoFIMRetainedSet) {
				t.Fatalf("an unparsable run was retained: %v", err)
			}
			if n := len(f.logs.find("fim_scan_incomplete", id)); n != 1 {
				t.Fatalf("%d fim_scan_incomplete audit records", n)
			}
			if n := len(f.logs.find("reconcile_waits_for_vault", id)) + len(f.logs.find("reconcile_collect_failed", id)) + f.collectFails(id); n != 0 {
				t.Fatalf("an unparsable run waited or counted a failed collect (%d)", n)
			}
		})
	}
}

// The authority admits only the two pinned fim.scan parameter documents,
// but dispatchDurableRead does not rely on it: a grant whose parameters are
// not one of them is refused with InvalidArgument before CreateRun, so no
// run is recorded, no job is sent and no host command runs.
func TestFimScanDispatchWithUnpinnedParametersRecordsNoRun(t *testing.T) {
	f := newFimLeaseEnv(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, params := range []string{
		`{"mode":"full","profile":"fim-other-v1"}`,
		`{"profile":"fim-default-v1","mode":"full"}`, // not canonical
		`{"mode":"fast","profile":"fim-default-v1"}`,
		``,
	} {
		t.Run(params, func(t *testing.T) {
			eps, err := parseEndpoints([]string{f.ssh.addr})
			if err != nil {
				t.Fatal(err)
			}
			c, err := f.svc.connect(ctx, f.host, f.fp, eps)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			before := len(f.ssh.commands())
			id := newTestUUID()
			req := &pb.RunScheduledRequest{GrantId: f.grantID, Run: f.request(40 * time.Minute).GetRun(), Endpoints: []string{f.ssh.addr}}
			dispatched := false
			dispatch := func(_ permit.Grant, fn func() error) error { dispatched = true; return fn() }
			recheck := func(context.Context) error { return nil }
			resp := &pb.RunAttachedResponse{}
			out, err := f.svc.dispatchDurableRead(ctx, dispatch, permit.Grant{ExecutionID: id, Parameters: []byte(params)},
				req, c, recheck, resp, time.Now(), "grant:"+f.grantID, 40*time.Minute)
			if !dispatched || out != nil || status.Code(err) != codes.InvalidArgument {
				t.Fatalf("dispatch with unpinned parameters: %v, %v (dispatched %v)", out, err, dispatched)
			}
			if resp.GetClass() != classNotExecuted {
				t.Fatalf("response class %q", resp.GetClass())
			}
			if _, err := f.db.GetRun(id, f.host); !errors.Is(err, executordb.ErrNoRun) {
				t.Fatalf("a run was recorded: %v", err)
			}
			if got := f.ssh.commands(); len(got) != before {
				t.Fatalf("host commands for a refused dispatch: %q", got[before:])
			}
			if _, err := os.Stat(filepath.Join(f.jobs.JobRoot, id)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("job directory for a refused dispatch: %v", err)
			}
			if n := len(f.logs.find("run_dispatching", id)); n != 0 {
				t.Fatalf("%d run_dispatching audit records", n)
			}
		})
	}
}

func hmacSHA256(key, msg []byte) [32]byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	var out [32]byte
	copy(out[:], m.Sum(nil))
	return out
}
