// SPDX-License-Identifier: AGPL-3.0-or-later

package ui_test

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui"
)

type failingEvents struct{ err error }

func (f failingEvents) ListEvents(context.Context, *pb.ListEventsRequest, ...grpc.CallOption) (*pb.ListEventsResponse, error) {
	return nil, f.err
}

// TestHistoryNeverShowsRefusedAlgChainAsVerified: the executor refuses a
// chain with an unknown signature algorithm (DataLoss); the page does not
// show it as verified (it shows the executor as unavailable).
func TestHistoryNeverShowsRefusedAlgChainAsVerified(t *testing.T) {
	ev := failingEvents{err: status.Error(codes.DataLoss, "event 3 names an unknown signature algorithm")}
	h := newTestHandler(t, ui.Options{PublicOrigin: "https://nebula.example.org", Events: ev}).Handler()
	page := getBody(t, h, "/history")
	if strings.Contains(page, "the newest page verified") {
		t.Fatal("refused chain shown as verified")
	}
	if !strings.Contains(page, "Executor unavailable") {
		t.Fatal("refused chain not reported")
	}
}
