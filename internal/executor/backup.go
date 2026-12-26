// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/version"
)

// MaxBackupTotal is the largest total of file data BackupExecutor returns
// (M10-2): the whole part must fit one response of MaxResponseSize. A backup
// whose files add up to more is refused with ResourceExhausted.
const MaxBackupTotal = 48 << 20

// MaxBackupStreamTotal is the largest total of file data
// BackupExecutorStream sends.
const MaxBackupStreamTotal = 8 << 30

// backupPiece is the size of one data message of BackupExecutorStream; it
// fits gRPC's default receive limit of 4 MiB.
const backupPiece = 1 << 20

// maxBackupKeyFile is the largest key file BackupExecutor reads; larger files
// are never key files and are skipped.
const maxBackupKeyFile = 1 << 20

var backupKeyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}\.(key|pub)$`)

// SetBackupDirs tells the service where executor.db and the SSH key files
// live, for BackupExecutor. Unset, BackupExecutor is refused.
func (s *Service) SetBackupDirs(dataDir, keysDir string) { s.dataDir, s.keysDir = dataDir, keysDir }

// BackupExecutor returns the executor's part of a backup: a snapshot of
// executor.db checked with PRAGMA integrity_check, and the SSH key files
// as they are on disk (encrypted with the passphrase). The event key and
// anything decrypted are never part of it.
//
// It is one response of at most MaxBackupTotal bytes and stays for callers
// older than BackupExecutorStream.
func (s *Service) BackupExecutor(ctx context.Context, _ *pb.BackupExecutorRequest) (*pb.BackupExecutorResponse, error) {
	snap, schema, cleanup, err := s.backupSnapshot()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	b, err := readBounded(snap, MaxBackupTotal)
	if err != nil {
		return nil, status.Error(codes.ResourceExhausted, "executor.db is too large for this backup call; use a nebula command of the same version as the executor")
	}
	resp := &pb.BackupExecutorResponse{SchemaVersion: int32(schema), Version: version.String(),
		Files: []*pb.BackupFile{{Name: executordb.FileName, Mode: 0o600, Data: b}}}
	total := len(b)
	keyFiles, err := s.backupKeyFiles(int64(MaxBackupTotal - total))
	if err != nil {
		return nil, err
	}
	for _, f := range keyFiles {
		total += len(f.GetData())
	}
	resp.Files = append(resp.Files, keyFiles...)
	s.auditBackup(ctx, len(resp.Files), int64(total), schema)
	return resp, nil
}

// BackupExecutorStream sends the same files as BackupExecutor in pieces of
// backupPiece bytes, so executor.db is never held in memory and may be up to
// MaxBackupStreamTotal bytes.
func (s *Service) BackupExecutorStream(_ *pb.BackupExecutorStreamRequest, out grpc.ServerStreamingServer[pb.BackupExecutorStreamResponse]) error {
	snap, schema, cleanup, err := s.backupSnapshot()
	if err != nil {
		return err
	}
	defer cleanup()
	db, err := os.OpenFile(snap, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return s.adminStoreError("backup", err)
	}
	defer db.Close()
	fi, err := db.Stat()
	if err != nil {
		return s.adminStoreError("backup", err)
	}
	total := fi.Size()
	if total > MaxBackupStreamTotal {
		return status.Error(codes.ResourceExhausted, "executor.db is too large for an online backup; stop the executor and copy the data directory")
	}
	keyFiles, err := s.backupKeyFiles(MaxBackupStreamTotal - total)
	if err != nil {
		return err
	}
	if err := out.Send(&pb.BackupExecutorStreamResponse{Part: &pb.BackupExecutorStreamResponse_Header{
		Header: &pb.BackupStreamHeader{SchemaVersion: int32(schema), Version: version.String()}}}); err != nil {
		return err
	}
	if err := s.sendBackupFile(out, executordb.FileName, 0o600, total, db); err != nil {
		return err
	}
	for _, f := range keyFiles {
		size := int64(len(f.GetData()))
		total += size
		if err := s.sendBackupFile(out, f.GetName(), f.GetMode(), size, bytes.NewReader(f.GetData())); err != nil {
			return err
		}
	}
	s.auditBackup(out.Context(), len(keyFiles)+1, total, schema)
	return nil
}

// sendBackupFile sends the start of one file and then exactly size bytes.
func (s *Service) sendBackupFile(out grpc.ServerStreamingServer[pb.BackupExecutorStreamResponse], name string, mode uint32, size int64, r io.Reader) error {
	if err := out.Send(&pb.BackupExecutorStreamResponse{Part: &pb.BackupExecutorStreamResponse_File{
		File: &pb.BackupStreamFile{Name: name, Mode: mode, Size: size}}}); err != nil {
		return err
	}
	for left := size; left > 0; {
		// A new buffer per message: gRPC may still hold the last one.
		b := make([]byte, min(left, backupPiece))
		if _, err := io.ReadFull(r, b); err != nil {
			return s.adminStoreError("backup", err)
		}
		if err := out.Send(&pb.BackupExecutorStreamResponse{Part: &pb.BackupExecutorStreamResponse_Data{Data: b}}); err != nil {
			return err
		}
		left -= int64(len(b))
	}
	return nil
}

// backupSnapshot writes a checked snapshot of executor.db to a private
// directory, which cleanup removes.
func (s *Service) backupSnapshot() (snap string, schema int, cleanup func(), err error) {
	if s.dataDir == "" || s.keysDir == "" {
		return "", 0, nil, status.Error(codes.FailedPrecondition, "backup is not set up")
	}
	tmp, err := os.MkdirTemp(s.dataDir, ".backup-")
	if err != nil {
		return "", 0, nil, s.adminStoreError("backup", err)
	}
	snap = filepath.Join(tmp, executordb.FileName)
	if schema, err = s.db.Snapshot(snap); err != nil {
		os.RemoveAll(tmp)
		return "", 0, nil, s.adminStoreError("backup", err)
	}
	return snap, schema, func() { os.RemoveAll(tmp) }, nil
}

// backupKeyFiles reads the SSH key files, together at most limit bytes.
func (s *Service) backupKeyFiles(limit int64) ([]*pb.BackupFile, error) {
	entries, err := os.ReadDir(s.keysDir)
	if err != nil {
		return nil, s.adminStoreError("backup", err)
	}
	var files []*pb.BackupFile
	var total int64
	for _, e := range entries {
		if !backupKeyRe.MatchString(e.Name()) {
			continue
		}
		kb, err := readBounded(filepath.Join(s.keysDir, e.Name()), maxBackupKeyFile)
		if err != nil {
			continue // not a regular file, or too large: never a key file
		}
		total += int64(len(kb))
		if total > limit {
			return nil, status.Error(codes.ResourceExhausted, "the backup is too large")
		}
		mode := uint32(0o600)
		if filepath.Ext(e.Name()) == ".pub" {
			mode = 0o644
		}
		files = append(files, &pb.BackupFile{Name: "keys/" + e.Name(), Mode: mode, Data: kb})
	}
	return files, nil
}

func (s *Service) auditBackup(ctx context.Context, files int, size int64, schema int) {
	s.log.Info("audit", "kind", "backup_made", "by", callerName(ctx), "files", files, "bytes", size, "schema", schema)
}

// readBounded reads a regular file (no symlink) of at most limit bytes.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, os.ErrInvalid
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, os.ErrInvalid
	}
	return b, nil
}
