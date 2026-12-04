// SPDX-License-Identifier: AGPL-3.0-or-later

package executorclient

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimbaseline"
	"github.com/nebula-operation-station/nebula-operation-station/internal/fimscan"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

const baselineHost = "dockerflux"

// testBaselineList returns a valid approved list of n file records and two
// mounts, in raw path order, and its digest as the executor computes it.
func testBaselineList(t *testing.T, n int) (*fimscan.Result, string) {
	t.Helper()
	res := &fimscan.Result{
		ProfileID: fimscan.DefaultProfileID, Mode: fimscan.ModeFull,
		Mounts: []fimscan.Mount{{Path: []byte("/boot"), FSType: "vfat"}, {Path: []byte("/srv"), FSType: "ext4"}},
	}
	for i := range n {
		r := fimscan.Record{
			Path: fmt.Appendf(nil, "/etc/nos/f%05d", i), Type: fimscan.TypeFile, Size: int64(i), Mode: 0o644,
			Inode: uint64(1000 + i), Mtime: 1_700_000_000, Ctime: 1_700_000_000,
		}
		r.Hash.Kind = fimscan.HashKeyed
		r.Hash.Sum = sha256.Sum256(r.Path)
		res.Records = append(res.Records, r)
	}
	b, err := fimbaseline.NewBaseline(res)
	if err != nil {
		t.Fatal(err)
	}
	return res, b.Digest().String()
}

func baselineEntryProto(r fimscan.Record) *pb.BaselineListEntry {
	e := &pb.BaselineListEntry{
		Path: r.Path, Type: pb.BaselineEntryType(r.Type), Size: r.Size, Mode: r.Mode, Uid: r.UID, Gid: r.GID,
		Inode: r.Inode, Mtime: r.Mtime, Ctime: r.Ctime, HashKind: pb.BaselineHashKind(r.Hash.Kind + 1),
		SecretBearingPath: r.Hash.Secret, Link: r.Link,
	}
	if r.Hash.Kind != fimscan.HashNone {
		e.HashSum = r.Hash.Sum[:]
	}
	return e
}

// sendTestList streams res through SendBaselineList and counts the
// entries the source handed to the client.
func sendTestList(h *harness, c *Client, res *fimscan.Result) (pb.BaselineDigestComparison, int, error) {
	hdr := &pb.CompareBaselineListHeader{HostId: baselineHost, ProfileId: res.ProfileID,
		EntryCount: uint32(len(res.Records)), MountCount: uint32(len(res.Mounts))}
	var mounts []*pb.BaselineListMount
	for _, m := range res.Mounts {
		mounts = append(mounts, &pb.BaselineListMount{Path: m.Path, FsType: m.FSType})
	}
	sent := 0
	got, err := c.SendBaselineList(h.ctx(), hdr, mounts, func(send func(*pb.BaselineListEntry) error) error {
		for _, r := range res.Records {
			if err := send(baselineEntryProto(r)); err != nil {
				return err
			}
			sent++
		}
		return nil
	})
	return got, sent, err
}

func approveDigest(t *testing.T, h *harness, digest string) {
	t.Helper()
	if _, err := h.db.StoreApprovedBaselineDigest(executordb.BaselineDigest{
		HostID: baselineHost, Digest: digest, Kind: executordb.BaselineApprovalInitial,
	}); err != nil {
		t.Fatal(err)
	}
}

func tamperFindings(t *testing.T, h *harness, c *Client) []*pb.BaselineTamperFinding {
	t.Helper()
	st, err := c.GetIntegrityStatus(h.ctx(), &pb.GetIntegrityStatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	return st.GetBaselineTamperFindings()
}

// The list spans several stream messages; MATCH proves the executor
// rebuilt every entry and mount, because the digest covers all of them.
func TestSendBaselineListStreamsTheWholeList(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	c := h.client()
	res, digest := testBaselineList(t, 3*baselineChunkEntries+7)
	approveDigest(t, h, digest)
	got, sent, err := sendTestList(h, c, res)
	if err != nil {
		t.Fatal(err)
	}
	if sent != len(res.Records) {
		t.Fatalf("sent %d entries, want %d", sent, len(res.Records))
	}
	if got != pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MATCH {
		t.Fatalf("result %v, want MATCH", got)
	}
	if f := tamperFindings(t, h, c); len(f) != 0 {
		t.Fatalf("tamper findings after a match: %v", f)
	}
}

// Without an approved digest the executor answers after the header and
// stops reading; the client reports NONE, not a send error.
func TestSendBaselineListWithoutExecutorDigestIsNone(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	c := h.client()
	res, _ := testBaselineList(t, 4*baselineChunkEntries)
	got, _, err := sendTestList(h, c, res)
	if err != nil {
		t.Fatal(err)
	}
	if got != pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_NONE {
		t.Fatalf("result %v, want NONE", got)
	}
}

// A changed entry is a mismatch at the executor: it holds the finding and
// keeps its approved digest.
func TestSendBaselineListChangedEntryIsMismatch(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	c := h.client()
	res, digest := testBaselineList(t, 40)
	approveDigest(t, h, digest)
	res.Records[17].Size++
	got, _, err := sendTestList(h, c, res)
	if err != nil {
		t.Fatal(err)
	}
	if got != pb.BaselineDigestComparison_BASELINE_DIGEST_COMPARISON_MISMATCH {
		t.Fatalf("result %v, want MISMATCH", got)
	}
	f := tamperFindings(t, h, c)
	if len(f) != 1 || f[0].GetHostId() != baselineHost {
		t.Fatalf("tamper findings %v, want one for %s", f, baselineHost)
	}
	held, err := h.db.ApprovedBaselineDigest(baselineHost)
	if err != nil || held.Digest != digest {
		t.Fatalf("approved digest %q (%v), want unchanged %q", held.Digest, err, digest)
	}
}

// A source that fails part-way cancels the stream: the executor never
// compares the short list, so no finding is opened.
func TestSendBaselineListSourceErrorAborts(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	c := h.client()
	res, digest := testBaselineList(t, 2*baselineChunkEntries)
	approveDigest(t, h, digest)
	boom := errors.New("read stored list")
	hdr := &pb.CompareBaselineListHeader{HostId: baselineHost, ProfileId: res.ProfileID, EntryCount: uint32(len(res.Records))}
	_, err := c.SendBaselineList(h.ctx(), hdr, nil, func(send func(*pb.BaselineListEntry) error) error {
		for i, r := range res.Records {
			if i == baselineChunkEntries+3 {
				return boom
			}
			if err := send(baselineEntryProto(r)); err != nil {
				return err
			}
		}
		return nil
	})
	if !errors.Is(err, boom) {
		t.Fatalf("error %v, want the source error", err)
	}
	if f := tamperFindings(t, h, c); len(f) != 0 {
		t.Fatalf("tamper findings after an aborted list: %v", f)
	}
}

// A list whose header counts do not match what follows is malformed.
func TestSendBaselineListCountMismatchIsInvalid(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	c := h.client()
	res, digest := testBaselineList(t, 10)
	approveDigest(t, h, digest)
	hdr := &pb.CompareBaselineListHeader{HostId: baselineHost, ProfileId: res.ProfileID, EntryCount: 11}
	_, err := c.SendBaselineList(h.ctx(), hdr, nil, func(send func(*pb.BaselineListEntry) error) error {
		for _, r := range res.Records {
			if err := send(baselineEntryProto(r)); err != nil {
				return err
			}
		}
		return nil
	})
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("error %v, want ErrInvalidRequest", err)
	}
}

func TestSendBaselineListNeedsHeaderAndSource(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	c := h.client()
	if _, err := c.SendBaselineList(h.ctx(), nil, nil, func(func(*pb.BaselineListEntry) error) error { return nil }); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nil header: %v", err)
	}
	if _, err := c.SendBaselineList(h.ctx(), &pb.CompareBaselineListHeader{}, nil, nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nil source: %v", err)
	}
}

// unavailableCompare refuses every comparison as Unavailable.
type unavailableCompare struct {
	pb.UnimplementedExecutorServiceServer
}

func (unavailableCompare) GetStatus(context.Context, *pb.GetStatusRequest) (*pb.GetStatusResponse, error) {
	return &pb.GetStatusResponse{}, nil
}

func (unavailableCompare) CompareBaselineList(grpc.ClientStreamingServer[pb.CompareBaselineListRequest, pb.CompareBaselineListResponse]) error {
	return status.Error(codes.Unavailable, "executor shutting down")
}

func TestSendBaselineListUnavailable(t *testing.T) {
	h := newHarness(t, harnessOptions{handler: unavailableCompare{}})
	c := h.client()
	res, _ := testBaselineList(t, 3)
	_, _, err := sendTestList(h, c, res)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("error %v, want ErrUnavailable", err)
	}
}
