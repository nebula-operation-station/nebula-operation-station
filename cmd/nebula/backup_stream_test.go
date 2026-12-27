// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"

	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

type backupMsg = pb.BackupExecutorStreamResponse

func headerMsg(schema int32) *backupMsg {
	return &backupMsg{Part: &pb.BackupExecutorStreamResponse_Header{Header: &pb.BackupStreamHeader{SchemaVersion: schema}}}
}

func fileMsg(name string, size int64) *backupMsg {
	return &backupMsg{Part: &pb.BackupExecutorStreamResponse_File{File: &pb.BackupStreamFile{Name: name, Mode: 0o600, Size: size}}}
}

func dataMsg(b []byte) *backupMsg {
	return &backupMsg{Part: &pb.BackupExecutorStreamResponse_Data{Data: b}}
}

// fakeBackupClient plays an executor: msgs then end (io.EOF if nil).
type fakeBackupClient struct {
	pb.ExecutorServiceClient
	msgs  []*backupMsg
	end   error
	unary int
}

type fakeBackupStream struct {
	grpc.ClientStream
	c *fakeBackupClient
}

func (c *fakeBackupClient) BackupExecutorStream(context.Context, *pb.BackupExecutorStreamRequest, ...grpc.CallOption) (grpc.ServerStreamingClient[backupMsg], error) {
	return &fakeBackupStream{c: c}, nil
}

func (c *fakeBackupClient) BackupExecutor(context.Context, *pb.BackupExecutorRequest, ...grpc.CallOption) (*pb.BackupExecutorResponse, error) {
	c.unary++
	return &pb.BackupExecutorResponse{SchemaVersion: 7, Files: []*pb.BackupFile{{Name: "executor.db", Mode: 0o600, Data: []byte("old")}}}, nil
}

func (s *fakeBackupStream) Recv() (*backupMsg, error) {
	if len(s.c.msgs) == 0 {
		if s.c.end != nil {
			return nil, s.c.end
		}
		return nil, io.EOF
	}
	m := s.c.msgs[0]
	s.c.msgs = s.c.msgs[1:]
	return m, nil
}

func TestExecutorPartStream(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 1<<20)
	dir := t.TempDir()
	c := &fakeBackupClient{msgs: []*backupMsg{headerMsg(9), fileMsg("executor.db", 2<<20), dataMsg(big), dataMsg(big), fileMsg("keys/a.key", 1), dataMsg([]byte("k")), fileMsg("keys/b.pub", 0)}}
	files, schema, err := executorPart(t.Context(), c, dir)
	if err != nil || schema != 9 || len(files) != 3 || c.unary != 0 {
		t.Fatalf("%d files, schema %d, %d unary calls, %v", len(files), schema, c.unary, err)
	}
	b, err := io.ReadAll(files[0].Reader())
	if err != nil || !bytes.Equal(b, append(bytes.Clone(big), big...)) || files[0].Path != "executor/executor.db" {
		t.Fatalf("%s: %d bytes, %v", files[0].Path, len(b), err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("left in the spool directory: %v", left)
	}
}

// An executor from before the stream call is asked the old way.
func TestExecutorPartFallsBackToTheOldCall(t *testing.T) {
	c := &fakeBackupClient{end: grpcstatus.Error(codes.Unimplemented, "unknown method")}
	files, schema, err := executorPart(t.Context(), c, t.TempDir())
	if err != nil || schema != 7 || len(files) != 1 || string(files[0].Data) != "old" {
		t.Fatalf("%d files, schema %d, %v", len(files), schema, err)
	}
}

// Any other failure or a stream that does not add up is an error, never a
// backup with parts missing, and never a reason for the old call.
func TestExecutorPartRefusesABrokenStream(t *testing.T) {
	for name, c := range map[string]struct {
		msgs []*backupMsg
		end  error
		want string
	}{
		"empty":           {nil, nil, "sent no backup"},
		"no header":       {[]*backupMsg{fileMsg("executor.db", 1)}, nil, "one header"},
		"two headers":     {[]*backupMsg{headerMsg(1), headerMsg(1)}, nil, "one header"},
		"data first":      {[]*backupMsg{headerMsg(1), dataMsg([]byte("x"))}, nil, "before a file"},
		"short at end":    {[]*backupMsg{headerMsg(1), fileMsg("executor.db", 2), dataMsg([]byte("x"))}, nil, "truncated"},
		"short then file": {[]*backupMsg{headerMsg(1), fileMsg("executor.db", 2), fileMsg("keys/a.key", 0)}, nil, "truncated"},
		"too long":        {[]*backupMsg{headerMsg(1), fileMsg("executor.db", 1), dataMsg([]byte("xy"))}, nil, "longer"},
		"other path":      {[]*backupMsg{headerMsg(1), fileMsg("../server/server.db", 1)}, nil, "unexpected file"},
		"event key":       {[]*backupMsg{headerMsg(1), fileMsg("events.key", 1)}, nil, "unexpected file"},
		"too large":       {[]*backupMsg{headerMsg(1), fileMsg("executor.db", 1<<40)}, nil, "more than a backup holds"},
		"breaks off":      {[]*backupMsg{headerMsg(1), fileMsg("executor.db", 2), dataMsg([]byte("x"))}, grpcstatus.Error(codes.Unavailable, "gone"), "gone"},
	} {
		f := &fakeBackupClient{msgs: c.msgs, end: c.end}
		files, _, err := executorPart(t.Context(), f, t.TempDir())
		if err == nil || files != nil || !strings.Contains(err.Error(), c.want) || f.unary != 0 {
			t.Errorf("%s: %d files, %d unary calls, %v", name, len(files), f.unary, err)
		}
	}
}
