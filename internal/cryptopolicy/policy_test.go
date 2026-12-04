// SPDX-License-Identifier: AGPL-3.0-or-later

// Package cryptopolicy holds tests that guard the key exchange policy of NOS.
// It consists of _test.go files only, so it is never production code and
// needs no importer.
//
// NOS relies on the Go default X25519MLKEM768 under TLS 1.3 and on the
// golang.org/x/crypto/ssh default key exchanges, both of which negotiate a
// hybrid post-quantum key exchange. Code that pins the TLS curve preferences
// or the SSH key exchange list replaces those defaults and silently switches
// the hybrid post-quantum key exchange off. The tests in this package
// therefore fail when non-test code pins either, unless an allowlisted and
// documented exception exists (see docs/implementation/crypto-inventory.md),
// and they check that the toolchain in use still negotiates X25519MLKEM768
// by default.
package cryptopolicy

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// guardedFields are the configuration fields that, once set, replace the
// library defaults for the key exchange and thereby silently drop the hybrid
// post-quantum key exchange (crypto/tls CurvePreferences, x/crypto/ssh
// Config.KeyExchanges).
var guardedFields = []string{"CurvePreferences", "KeyExchanges"}

// inventoryDoc is where every deliberate deviation from the default key
// exchange has to be justified.
const inventoryDoc = "docs/implementation/crypto-inventory.md"

// allowlistEntry permits one guarded field in one file. Reason must say why
// the default key exchange is not good enough there.
type allowlistEntry struct {
	File   string // slash-separated path relative to the module root
	Field  string // one of guardedFields
	Reason string
}

// allowlist is intentionally empty: NOS relies on the library defaults
// everywhere. Adding an entry needs a maintainer decision and an entry in
// inventoryDoc.
var allowlist = []allowlistEntry{}

// finding is one occurrence of a guarded field in a non-test Go file.
type finding struct {
	File  string // slash-separated, relative to the scanned root
	Line  int
	Field string
}

func (f finding) String() string {
	return fmt.Sprintf("%s:%d: %s", f.File, f.Line, f.Field)
}

// skippedDir reports whether the walk must not descend into a directory.
// vendor/ and testdata/ are excluded by the policy; directories starting with
// "." or "_" are ignored by the go tool and node_modules holds no NOS code.
func skippedDir(name string) bool {
	switch name {
	case "vendor", "testdata", "node_modules":
		return true
	}
	return strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
}

// scanTree returns every occurrence of a guarded field in the non-test .go
// files below root, sorted by file and line.
func scanTree(root string) ([]finding, error) {
	var out []finding
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && skippedDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return fmt.Errorf("relative path of %s: %w", path, err)
		}
		found, err := scanFile(path, filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		out = append(out, found...)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan %s: %w", root, err)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out, nil
}

// scanFile reports the guarded fields in one file, line by line.
func scanFile(path, rel string) ([]finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", rel, err)
	}
	defer f.Close()
	var out []finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		for _, field := range guardedFields {
			if strings.Contains(text, field) {
				out = append(out, finding{File: rel, Line: line, Field: field})
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", rel, err)
	}
	return out, nil
}

// violations returns the findings that no allowlist entry covers.
func violations(found []finding, allow []allowlistEntry) []finding {
	var out []finding
	for _, f := range found {
		if !allowed(f, allow) {
			out = append(out, f)
		}
	}
	return out
}

func allowed(f finding, allow []allowlistEntry) bool {
	for _, a := range allow {
		if a.File == f.File && a.Field == f.Field {
			return true
		}
	}
	return false
}

// moduleRoot walks up from the package directory to the directory holding
// go.mod.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("working directory: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		} else if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("stat go.mod in %s: %v", dir, err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the package directory")
		}
		dir = parent
	}
}

// TestNoPinnedKeyExchangeInRepository fails as soon as production code pins
// TLS curves or SSH key exchanges outside the allowlist.
func TestNoPinnedKeyExchangeInRepository(t *testing.T) {
	root := moduleRoot(t)
	found, err := scanTree(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range violations(found, allowlist) {
		t.Errorf("%s: pinning the key exchange silently disables the hybrid post-quantum key exchange (X25519MLKEM768 / mlkem768x25519-sha256); "+
			"remove it or justify it in %s and the allowlist in internal/cryptopolicy/policy_test.go", v, inventoryDoc)
	}
}

// TestAllowlistEntriesAreJustifiedAndUsed keeps the allowlist honest: every
// entry names a guarded field, carries a reason and still matches code.
func TestAllowlistEntriesAreJustifiedAndUsed(t *testing.T) {
	root := moduleRoot(t)
	found, err := scanTree(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range allowlist {
		known := false
		for _, g := range guardedFields {
			known = known || a.Field == g
		}
		if !known {
			t.Errorf("allowlist entry %s: unknown field %q", a.File, a.Field)
		}
		if strings.TrimSpace(a.Reason) == "" {
			t.Errorf("allowlist entry %s %s: missing reason", a.File, a.Field)
		}
		used := false
		for _, f := range found {
			used = used || (f.File == a.File && f.Field == a.Field)
		}
		if !used {
			t.Errorf("allowlist entry %s %s: stale, no such occurrence any more", a.File, a.Field)
		}
	}
}

// TestScannerDetectsPinnedKeyExchange proves the guard bites: a synthetic
// tree with pinned curves and key exchanges yields exactly the expected
// findings, while test files, vendor/ and testdata/ are ignored.
func TestScannerDetectsPinnedKeyExchange(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.test\n",
		"internal/tlsx/tls.go": "package tlsx\n\nimport \"crypto/tls\"\n\n" +
			"var C = &tls.Config{\n\tCurvePreferences: []tls.CurveID{tls.X25519},\n}\n",
		"internal/sshx/ssh.go":        "package sshx\n\n// set KeyExchanges below\nvar x = 1\n",
		"internal/tlsx/tls_test.go":   "package tlsx\n\n// CurvePreferences KeyExchanges\n",
		"vendor/v/v.go":               "package v\n\n// CurvePreferences\n",
		"internal/x/testdata/t.go":    "package t\n\n// KeyExchanges\n",
		".hidden/h.go":                "package h\n\n// CurvePreferences\n",
		"internal/tlsx/notes.md":      "CurvePreferences\n",
		"internal/clean/clean.go":     "package clean\n",
		"internal/both/both.go":       "package both\n\nvar s = \"CurvePreferences KeyExchanges\"\n",
		"internal/both/both_other.go": "package both\n",
	}
	for name, content := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	found, err := scanTree(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []finding{
		{File: "internal/both/both.go", Line: 3, Field: "CurvePreferences"},
		{File: "internal/both/both.go", Line: 3, Field: "KeyExchanges"},
		{File: "internal/sshx/ssh.go", Line: 3, Field: "KeyExchanges"},
		{File: "internal/tlsx/tls.go", Line: 6, Field: "CurvePreferences"},
	}
	if fmt.Sprint(found) != fmt.Sprint(want) {
		t.Fatalf("findings:\n got  %v\n want %v", found, want)
	}

	allow := []allowlistEntry{{File: "internal/sshx/ssh.go", Field: "KeyExchanges", Reason: "test"}}
	got := violations(found, allow)
	wantV := []finding{want[0], want[1], want[3]}
	if fmt.Sprint(got) != fmt.Sprint(wantV) {
		t.Fatalf("violations:\n got  %v\n want %v", got, wantV)
	}
	// An allowlist entry for one field does not cover the other field.
	allow = []allowlistEntry{{File: "internal/both/both.go", Field: "CurvePreferences", Reason: "test"}}
	got = violations(found, allow)
	if len(got) != 3 || got[0] != want[1] {
		t.Fatalf("allowlist must match file and field, got %v", got)
	}
}
