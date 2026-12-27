// SPDX-License-Identifier: AGPL-3.0-or-later

package backup

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

// diskFile returns a File whose content is an unlinked file of b.
func diskFile(t *testing.T, path string, b []byte) File {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	f, err := FileFrom(path, 0o600, fd)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func content(t *testing.T, f File) []byte {
	t.Helper()
	b, err := io.ReadAll(f.Reader())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A large file goes from disk to disk, leaves nothing in the spool
// directory, and has the same content as with the in-memory Read.
func TestReadToKeepsLargeFilesOnDisk(t *testing.T) {
	big := make([]byte, 3*maxInline+17)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	files := []File{diskFile(t, ServerDB, big), {Path: "server/config/server.json", Mode: 0o640, Data: []byte("{}")}}
	if err := Write(&out, Manifest{Host: "h"}, files, []age.Recipient{id.Recipient()}); err != nil {
		t.Fatal(err)
	}
	ids := []age.Identity{id}
	dir := t.TempDir()
	_, got, err := ReadTo(bytes.NewReader(out.Bytes()), ids, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer CloseAll(got)
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("left in the spool directory: %v", left)
	}
	_, mem, err := Read(bytes.NewReader(out.Bytes()), ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(mem) != 2 {
		t.Fatalf("%d and %d files", len(got), len(mem))
	}
	for i, f := range got {
		if onDisk := f.disk != nil; onDisk != (f.Path == ServerDB) {
			t.Fatalf("%s: on disk %v", f.Path, onDisk)
		}
		if f.Path != mem[i].Path || f.Mode != mem[i].Mode || !bytes.Equal(content(t, f), mem[i].Data) {
			t.Fatalf("%s differs", f.Path)
		}
	}
	if m, err := Verify(bytes.NewReader(out.Bytes()), ids); err != nil || m.Host != "h" {
		t.Fatal(m, err)
	}
	if _, _, err := ReadTo(bytes.NewReader(out.Bytes()), ids, ""); err == nil {
		t.Fatal("ReadTo without a directory")
	}
	if _, _, err := ReadTo(bytes.NewReader(out.Bytes()), ids, filepath.Join(dir, "missing")); err == nil || strings.Contains(err.Error(), "truncated") {
		t.Fatalf("missing spool directory: %v", err)
	}
}

// ReadTo and Verify refuse what Read refuses.
func TestReadToRefusesTampering(t *testing.T) {
	big := bytes.Repeat([]byte("nebula"), maxInline/3)
	files := []File{{Path: ExecutorDB, Data: big}, {Path: ServerDB, Data: big}}
	var out bytes.Buffer
	if err := Write(&out, Manifest{}, files, nil); err != nil {
		t.Fatal(err)
	}
	m, err := Verify(bytes.NewReader(out.Bytes()), nil)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(big)
	changed[len(changed)-1] ^= 1
	for name, c := range map[string]struct {
		archive []byte
		want    string
	}{
		"changed":   {writeRaw(t, m, []File{files[0], {Path: ServerDB, Data: changed}}), "checksum"},
		"shorter":   {writeRaw(t, m, []File{files[0], {Path: ServerDB, Data: big[1:]}}), "unexpected entry"},
		"missing":   {writeRaw(t, m, files[:1]), "missing"},
		"truncated": {out.Bytes()[:out.Len()/2], ""},
	} {
		dir := t.TempDir()
		_, got, err := ReadTo(bytes.NewReader(c.archive), nil, dir)
		if err == nil || got != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: ReadTo: %d files, %v", name, len(got), err)
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("%s: left in the spool directory: %v", name, left)
		}
		if _, err := Verify(bytes.NewReader(c.archive), nil); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: Verify: %v", name, err)
		}
	}
}

// The limits hold before any content is read: a sparse file over
// MaxFileSize is refused by Write, and a manifest that lists too much by
// each reader according to its own limit.
func TestSizeLimits(t *testing.T) {
	fd, err := os.Create(filepath.Join(t.TempDir(), "sparse"))
	if err != nil {
		t.Fatal(err)
	}
	if err := fd.Truncate(MaxFileSize + 1); err != nil {
		t.Fatal(err)
	}
	f, err := FileFrom(ServerDB, 0o600, fd)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := Write(io.Discard, Manifest{}, []File{f}, nil); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("Write: %v", err)
	}
	list := func(sizes ...int64) []byte {
		m := Manifest{Format: Format}
		for i, s := range sizes {
			m.Files = append(m.Files, Entry{Path: []string{ServerDB, ExecutorDB, "executor/keys/a.key"}[i], Size: s})
		}
		return writeRaw(t, m, nil)
	}
	// Bigger than the old limit of 512 MiB: accepted, only the content is missing.
	if _, err := Verify(bytes.NewReader(list(800<<20)), nil); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("800 MiB: %v", err)
	}
	if _, _, err := Read(bytes.NewReader(list(MaxMemoryFile+1)), nil); err == nil || !strings.Contains(err.Error(), "the manifest lists") {
		t.Fatalf("Read over its memory limit: %v", err)
	}
	if _, err := Verify(bytes.NewReader(list(MaxFileSize+1)), nil); err == nil || !strings.Contains(err.Error(), "the manifest lists") {
		t.Fatalf("file over the limit: %v", err)
	}
	if _, err := Verify(bytes.NewReader(list(MaxFileSize, MaxFileSize, 1)), nil); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("total over the limit: %v", err)
	}
}

func TestReceiverChecksTheSize(t *testing.T) {
	dir := t.TempDir()
	for _, size := range []int64{3, maxInline + 3} {
		r, err := NewReceiver(dir, ServerDB, 0o600, size)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Write(make([]byte, size-1)); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Write([]byte("ab")); err == nil {
			t.Fatal("took more than announced")
		}
		if _, err := r.File(); err == nil {
			t.Fatal("a truncated file was accepted")
		}
	}
	for _, size := range []int64{-1, MaxFileSize + 1} {
		if _, err := NewReceiver(dir, ServerDB, 0o600, size); err == nil {
			t.Fatalf("size %d accepted", size)
		}
	}
}

// Restore works from files on disk.
func TestRestoreFromDisk(t *testing.T) {
	m, files := sample(t)
	want := map[string][]byte{}
	for i, f := range files {
		want[f.Path] = f.Data
		files[i] = diskFile(t, f.Path, f.Data)
	}
	l := Layout{Root: t.TempDir()}
	if _, err := Restore(m, files, l, &fakeSystem{}, m.Schemas, time.Now()); err != nil {
		t.Fatal(err)
	}
	for p, dst := range map[string]string{ServerDB: filepath.Join(l.ServerDir(), "server.db"), ExecutorDB: filepath.Join(l.ExecutorDir(), "executor.db")} {
		b, err := os.ReadFile(dst)
		if err != nil || !bytes.Equal(b, want[p]) {
			t.Fatalf("%s: %v", dst, err)
		}
		if fi, _ := os.Stat(dst); fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: mode %v", dst, fi.Mode())
		}
	}
	if left, _ := filepath.Glob(filepath.Join(l.Root, "var/lib/nebula/.restore-*")); len(left) != 0 {
		t.Fatalf("stage left behind: %v", left)
	}
	if errors.Is(files[0].Close(), os.ErrClosed) {
		t.Fatal("Restore closed the caller's file")
	}
}
