// SPDX-License-Identifier: AGPL-3.0-or-later

package executordb

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func fimRun(id, mode, profile string) Run {
	return Run{ExecutionID: id, HostID: "web-1", Digest: "grant:" + id, Endpoints: []string{"10.0.0.1:22"},
		Fingerprint: "SHA256:x", Timeout: 40 * time.Minute, ActionID: "fim.scan", FimMode: mode, FimProfile: profile}
}

// A fim.scan run keeps the mode and profile frozen by its grant across a
// restart (migration 0030), so the collect parses with the same options.
func TestRunKeepsFimModeAndProfileAcrossRestart(t *testing.T) {
	dir := privateDir(t)
	db := openT(t, dir)
	full := fimRun("00000000-0000-4000-9000-0000000000f1", "full", "fim-default-v1")
	incr := fimRun("00000000-0000-4000-9000-0000000000f2", "incremental", "fim-default-v1")
	plain := fimRun("00000000-0000-4000-9000-0000000000f3", "", "")
	plain.ActionID = ""
	for _, r := range []Run{full, incr, plain} {
		if err := db.CreateRun(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openT(t, dir)
	for _, want := range []Run{full, incr, plain} {
		got, err := db.GetRun(want.ExecutionID, want.HostID)
		if err != nil || got.FimMode != want.FimMode || got.FimProfile != want.FimProfile {
			t.Fatalf("run %s: mode %q profile %q (%v), want %q %q", want.ExecutionID, got.FimMode, got.FimProfile, err, want.FimMode, want.FimProfile)
		}
	}
	open, err := db.OpenRuns()
	if err != nil || len(open) != 3 {
		t.Fatalf("open runs %d %v", len(open), err)
	}
	for _, r := range open {
		if r.ExecutionID == full.ExecutionID && (r.FimMode != "full" || r.FimProfile != "fim-default-v1") {
			t.Fatalf("open run lost its frozen options: %+v", r)
		}
	}
}

func TestCreateRunRefusesBadFimOptions(t *testing.T) {
	db := openT(t, privateDir(t))
	cases := []struct{ name, mode, profile string }{
		{"unknown mode", "fast", "fim-default-v1"},
		{"mode without profile", "full", ""},
		{"profile without mode", "", "fim-default-v1"},
		{"profile too long", "full", strings.Repeat("a", 65)},
		{"profile upper case", "full", "FIM-default-v1"},
		{"profile with slash", "incremental", "fim/default"},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			id := "00000000-0000-4000-9000-00000000010" + string(rune('0'+i))
			err := db.CreateRun(fimRun(id, c.mode, c.profile))
			if !errors.Is(err, ErrBadFimRunOptions) {
				t.Fatalf("err = %v, want ErrBadFimRunOptions", err)
			}
			if _, err := db.GetRun(id, "web-1"); !errors.Is(err, ErrNoRun) {
				t.Fatalf("refused run was stored: %v", err)
			}
		})
	}
}
