// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestServiceImportsOnlyAllowlist keeps the import boundary of ADR 0014
// rule A1: the service may reach the standard library and the help
// libraries only. In particular it must never import the executor client,
// internal/permit, the operations, proposals, schedules or leases
// packages, or internal/vault or internal/keyring. The assistant advises;
// it does not execute and does not hold credentials.
func TestServiceImportsOnlyAllowlist(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	// Allow-listed module packages, by path after the module prefix.
	allowed := []string{
		"internal/helpassist/answer",
		"internal/helpassist/prompt",
		"internal/helpassist/ratelimit",
		"internal/helpassist/secretguard",
		"internal/helpassist/turns",
		"internal/helpcmd",
		"internal/helpdocs",
		"internal/helpfacts",
		"internal/helpsearch",
		"internal/llmclient",
	}
	// Forbidden module packages, by their last two path elements or by
	// name, so that a rename or a new sibling cannot slip in silently.
	forbidden := []string{
		"executorclient", "permit", "vault", "keyring",
		"operations", "proposals", "schedules", "leases",
	}
	const module = "github.com/nebula-operation-station/nebula-operation-station/"
	checked := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("unquote import in %s: %v", file, err)
			}
			checked++
			switch {
			case isStdlib(path):
				// Standard library: allowed.
			case strings.HasPrefix(path, module):
				rel := strings.TrimPrefix(path, module)
				if containsForbidden(forbidden, rel) {
					t.Errorf("%s imports forbidden package %s (ADR 0014 A1)", file, path)
					continue
				}
				if !containsString(allowed, rel) && !hasAllowedPrefix(rel, allowed) {
					t.Errorf("%s imports %s, which is not on the ADR 0014 A1 allow list", file, path)
				}
			default:
				t.Errorf("%s imports non-standard, non-module package %s", file, path)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no imports checked; the test would pass vacuously")
	}
}

// isStdlib reports whether path names the standard library: the first
// element of its path has no dot.
func isStdlib(path string) bool {
	first := path
	if i := strings.IndexByte(path, '/'); i >= 0 {
		first = path[:i]
	}
	return !strings.Contains(first, ".")
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// containsForbidden reports whether any element of rel (the module-relative
// import path, split on "/") names a forbidden package.
func containsForbidden(forbidden []string, rel string) bool {
	for _, elem := range strings.Split(rel, "/") {
		if containsString(forbidden, elem) {
			return true
		}
	}
	return false
}

// hasAllowedPrefix reports whether rel is inside one of the allowed
// package trees, for example internal/helpassist/turns under
// internal/helpassist.
func hasAllowedPrefix(rel string, allowed []string) bool {
	for _, a := range allowed {
		if strings.HasPrefix(rel, a+"/") {
			return true
		}
	}
	return false
}
