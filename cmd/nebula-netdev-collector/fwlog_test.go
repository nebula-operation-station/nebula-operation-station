// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"google.golang.org/grpc"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executorclient"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcollect"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

// The production client must carry the hour of a log read.
var _ netdevcollect.FWLogClient = (*executorclient.Client)(nil)

func TestFWLogFlagIsOffByDefault(t *testing.T) {
	o, err := parseFlags(nil)
	if err != nil || o.fwlog {
		t.Fatalf("defaults %+v %v", o, err)
	}
	o, err = parseFlags([]string{"-fwlog"})
	if err != nil || !o.fwlog {
		t.Fatalf("-fwlog %+v %v", o, err)
	}
}

func TestFWLogRaisesTheCallTimeoutToTheLogBudget(t *testing.T) {
	var got executorclient.Options
	d := testDeps(newFakeClient(), &memSpool{}, 1000)
	d.newClient = func(_ context.Context, o executorclient.Options) (collectorClient, error) {
		got = o
		return nil, errors.New("stop after capturing the options")
	}
	o := validOptions()
	o.fwlog = true
	if err := run(context.Background(), o, slog.New(slog.DiscardHandler), d); err == nil {
		t.Fatal("run returned nil with a failing client")
	}
	if got.DefaultTimeout < netdevcollect.FWLogReadTimeout {
		t.Fatalf("DefaultTimeout = %v, below the log read budget %v", got.DefaultTimeout, netdevcollect.FWLogReadTimeout)
	}
}

func TestFWLogNeedsALogCapableClient(t *testing.T) {
	o := validOptions()
	o.fwlog = true
	c := newFakeClient()
	if err := run(context.Background(), o, slog.New(slog.DiscardHandler), testDeps(c, &memSpool{}, 1000)); !errors.Is(err, errNoLogClient) {
		t.Fatalf("run = %v, want errNoLogClient", err)
	}
	if !c.closed.Load() {
		t.Fatal("client not closed")
	}
	// A client with the pass-through is accepted.
	lc := &logFakeClient{fakeClient: newFakeClient()}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := run(ctx, o, slog.New(slog.DiscardHandler), testDeps2(lc)); err != nil {
		t.Fatalf("run = %v", err)
	}
}

type logFakeClient struct{ *fakeClient }

func (logFakeClient) ReadNetDevice(context.Context, *pb.ReadNetDeviceRequest, ...grpc.CallOption) (*pb.ReadNetDeviceResponse, error) {
	return nil, errors.New("not used")
}

func testDeps2(c *logFakeClient) deps {
	d := testDeps(c.fakeClient, &memSpool{}, 1000)
	d.newClient = func(context.Context, executorclient.Options) (collectorClient, error) { return c, nil }
	return d
}
