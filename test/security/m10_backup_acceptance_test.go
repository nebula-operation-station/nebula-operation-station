// SPDX-License-Identifier: AGPL-3.0-or-later

package security

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/nebula-operation-station/nebula-operation-station/internal/backup"
	"github.com/nebula-operation-station/nebula-operation-station/internal/peercred"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

// M10-2: the executor's part of a backup is a checked snapshot and the SSH
// key files as they are on disk (encrypted); never the event key, never a
// decrypted key, even while unlocked; only the admin role gets it.
func TestBackupExecutorPart(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	h.unlock()
	resp, err := h.client.BackupExecutor(h.ctx(), &pb.BackupExecutorRequest{})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string][]byte{}
	for _, f := range resp.GetFiles() {
		names[f.GetName()] = f.GetData()
	}
	if names["executor.db"] == nil || names["keys/"+credRef+".key"] == nil {
		t.Fatalf("files: %v", keys(names))
	}
	for n, b := range names {
		if strings.Contains(n, "events") || bytes.Contains(b, []byte("PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU")) {
			t.Fatalf("%s must not be in a backup", n)
		}
	}
	onDisk, _ := os.ReadFile(filepath.Join(h.dataDir, "testkeys", credRef+".key"))
	if !bytes.Equal(onDisk, names["keys/"+credRef+".key"]) {
		t.Fatal("the key file is not the encrypted file on disk")
	}
	snap := filepath.Join(t.TempDir(), "executor.db")
	_ = os.WriteFile(snap, names["executor.db"], 0o600)
	if v, err := backup.CheckSQLite(snap); err != nil || v != int(resp.GetSchemaVersion()) {
		t.Fatal(v, err)
	}
	if !strings.Contains(h.logs.String(), `"kind":"backup_made"`) {
		t.Fatal("no audit line")
	}
	// The server role cannot take a backup.
	uid := uint32(os.Getuid())
	hs := newHarness(t, harnessOptions{uidRoles: map[uint32][]peercred.Role{uid: {peercred.RoleServer}}})
	_, err = hs.client.BackupExecutor(hs.ctx(), &pb.BackupExecutorRequest{})
	wantCode(t, err, codes.PermissionDenied, "")
}

// The stream carries the same files as BackupExecutor, in pieces that a
// client with gRPC's default receive limit takes, and only for the admin.
func TestBackupExecutorStream(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	h.unlock()
	// More than one response of BackupExecutor holds (48 MiB).
	big := make([]byte, 1<<20)
	for i := range 50 {
		if err := os.WriteFile(filepath.Join(h.dataDir, "testkeys", fmt.Sprintf("bulk-%d.pub", i)), big, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, err := h.client.BackupExecutor(h.ctx(), &pb.BackupExecutorRequest{})
	wantCode(t, err, codes.ResourceExhausted, "")

	stream, err := h.client.BackupExecutorStream(h.ctx(), &pb.BackupExecutorStreamRequest{})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	sizes := map[string]int64{}
	schema, name := 0, ""
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case msg.GetHeader() != nil:
			schema = int(msg.GetHeader().GetSchemaVersion())
		case msg.GetFile() != nil:
			name = msg.GetFile().GetName()
			sizes[name] = msg.GetFile().GetSize()
		default:
			files[name] = append(files[name], msg.GetData()...)
		}
	}
	if len(files) != 52 && len(files) != 53 { // 50 bulk files, executor.db, the harness key (with its .pub)
		t.Fatalf("files: %v", keys(files))
	}
	for n, b := range files {
		if int64(len(b)) != sizes[n] {
			t.Fatalf("%s: %d of %d bytes", n, len(b), sizes[n])
		}
		if strings.Contains(n, "events") {
			t.Fatalf("%s must not be in a backup", n)
		}
	}
	onDisk, err := os.ReadFile(filepath.Join(h.dataDir, "testkeys", credRef+".key"))
	if err != nil || !bytes.Equal(onDisk, files["keys/"+credRef+".key"]) {
		t.Fatal("the key file is not the encrypted file on disk", err)
	}
	snap := filepath.Join(t.TempDir(), "executor.db")
	if err := os.WriteFile(snap, files["executor.db"], 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := backup.CheckSQLite(snap); err != nil || v != schema || v == 0 {
		t.Fatal(v, schema, err)
	}
	if !strings.Contains(h.logs.String(), `"kind":"backup_made"`) {
		t.Fatal("no audit line")
	}
	if left, _ := filepath.Glob(filepath.Join(h.dataDir, ".backup-*")); len(left) != 0 {
		t.Fatalf("snapshot left behind: %v", left)
	}

	uid := uint32(os.Getuid())
	hs := newHarness(t, harnessOptions{uidRoles: map[uint32][]peercred.Role{uid: {peercred.RoleServer}}})
	refused, err := hs.client.BackupExecutorStream(hs.ctx(), &pb.BackupExecutorStreamRequest{})
	if err == nil {
		_, err = refused.Recv()
	}
	wantCode(t, err, codes.PermissionDenied, "")
}

func keys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
