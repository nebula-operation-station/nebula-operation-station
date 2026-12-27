// SPDX-License-Identifier: AGPL-3.0-or-later

package vulnfeed

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"time"
)

// Slim snapshots (ADR 0018 D1): the fields the parsers read, without the
// rest of the origin's file, gzip-compressed. Every slim writer parses what
// it wrote and compares it with the original, so a slim snapshot that would
// give other matches is never produced; the sync then keeps the original.

// Format says how a snapshot object is stored.
type Format string

// Format values.
const (
	// FormatOrigin: the bytes as the origin sent them.
	FormatOrigin Format = ""
	// FormatSlimV1: written by SlimOSV or SlimDebianTracker.
	FormatSlimV1 Format = "slim-v1"
)

const (
	// MaxSlimOSVBytes caps the decompressed bytes of a slim OSV snapshot.
	// Measured on 2026-12-27: 596 MB for osv-ubuntu, the largest feed.
	MaxSlimOSVBytes int64 = 4 << 30
	// slimOSVHeader is the first line of a slim OSV snapshot.
	slimOSVHeader = `{"slim":"osv","version":1}`
	// slimOSVEndPrefix starts its last line; a record starts with its id.
	slimOSVEndPrefix = `{"end":`
)

// ErrSlimMismatch: a slim snapshot does not parse to the same content as
// its original.
var ErrSlimMismatch = errors.New("vulnfeed: slim snapshot differs from the original")

// SlimFunc writes the slim form of the size bytes of src to dst. It returns
// the content date in the data, zero for a feed that has none.
type SlimFunc func(ctx context.Context, src io.ReaderAt, size int64, dst io.Writer) (time.Time, error)

type slimOSVEnd struct {
	End     bool `json:"end"`
	Records int  `json:"records"`
	Skipped int  `json:"skipped"`
}

type slimOSVRecord struct {
	ID        string            `json:"id"`
	Modified  time.Time         `json:"modified"`
	Published time.Time         `json:"published,omitzero"`
	Withdrawn time.Time         `json:"withdrawn,omitzero"`
	Aliases   []string          `json:"aliases,omitempty"`
	Affected  []slimOSVAffected `json:"affected,omitempty"`
}

type slimOSVAffected struct {
	Package *slimOSVPackage `json:"package,omitempty"`
	Ranges  []slimOSVRange  `json:"ranges,omitempty"`
}

type slimOSVPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type slimOSVRange struct {
	Type   string              `json:"type"`
	Events []map[string]string `json:"events,omitempty"`
}

// slimOSVLine encodes rec as one OSV JSON object that ParseOSV reads back
// to the same record. Skipped ranges and affected entries stay as empty
// placeholders, so their counts survive.
func slimOSVLine(rec OSVRecord) ([]byte, error) {
	out := slimOSVRecord{ID: rec.ID, Modified: rec.Modified, Published: rec.Published, Withdrawn: rec.Withdrawn, Aliases: rec.Aliases}
	for _, a := range rec.Affected {
		sa := slimOSVAffected{Package: &slimOSVPackage{Ecosystem: a.Ecosystem, Name: a.Name}}
		for _, r := range a.Ranges {
			sr := slimOSVRange{Type: string(r.Type)}
			for _, e := range r.Events {
				sr.Events = append(sr.Events, map[string]string{string(e.Kind): e.Version})
			}
			sa.Ranges = append(sa.Ranges, sr)
		}
		for range a.SkippedRanges {
			sa.Ranges = append(sa.Ranges, slimOSVRange{Type: "GIT"})
		}
		out.Affected = append(out.Affected, sa)
	}
	for range rec.SkippedAffected {
		out.Affected = append(out.Affected, slimOSVAffected{})
	}
	line, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("slim osv %s: %w", rec.ID, err)
	}
	back, err := ParseOSV(line)
	if err != nil {
		return nil, fmt.Errorf("slim osv %s: %w: %w", rec.ID, ErrSlimMismatch, err)
	}
	if !reflect.DeepEqual(back, rec) {
		return nil, fmt.Errorf("slim osv %s: %w", rec.ID, ErrSlimMismatch)
	}
	return line, nil
}

// SlimOSV is the SlimFunc of an OSV bulk export (all.zip): one record per
// line in archive order, between a header line and an end line with the
// counts. Records ParseOSVArchive skips are left out and counted.
func SlimOSV(ctx context.Context, src io.ReaderAt, size int64, dst io.Writer) (time.Time, error) {
	zw := gzip.NewWriter(dst)
	if _, err := io.WriteString(zw, slimOSVHeader+"\n"); err != nil {
		return time.Time{}, fmt.Errorf("slim osv: %w", err)
	}
	sum, err := ParseOSVArchive(ctx, src, size, func(rec OSVRecord) error {
		line, err := slimOSVLine(rec)
		if err != nil {
			return err
		}
		_, err = zw.Write(append(line, '\n'))
		return err
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("slim osv: %w", err)
	}
	end, err := json.Marshal(slimOSVEnd{End: true, Records: sum.Records, Skipped: sum.Skipped})
	if err != nil {
		return time.Time{}, fmt.Errorf("slim osv: %w", err)
	}
	if _, err := zw.Write(append(end, '\n')); err != nil {
		return time.Time{}, fmt.Errorf("slim osv: %w", err)
	}
	if err := zw.Close(); err != nil {
		return time.Time{}, fmt.Errorf("slim osv: %w", err)
	}
	return sum.Newest, nil
}

// ParseOSVSlim reads a snapshot SlimOSV wrote and calls visit per record,
// like ParseOSVArchive. NOS wrote the file itself, so nothing in it is
// skippable: a record that does not parse, a duplicate ID, or a missing or
// wrong end line fails the snapshot.
func ParseOSVSlim(ctx context.Context, r io.Reader, visit func(OSVRecord) error) (OSVArchiveSummary, error) {
	var sum OSVArchiveSummary
	zr, err := DecompressGzip(r, MaxSlimOSVBytes)
	if err != nil {
		return sum, fmt.Errorf("slim osv: %w", err)
	}
	defer func() { _ = zr.Close() }()
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 0, 64<<10), MaxOSVRecordBytes+1)
	if !sc.Scan() || sc.Text() != slimOSVHeader {
		return sum, fmt.Errorf("slim osv: header: %w", ErrFeedMalformed)
	}
	ids := make(map[string]struct{})
	ended := false
	for sc.Scan() {
		if ended {
			return sum, fmt.Errorf("slim osv: data after the end: %w", ErrFeedMalformed)
		}
		if sum.Records%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return sum, fmt.Errorf("slim osv: %w", err)
			}
		}
		line := sc.Bytes()
		if bytes.HasPrefix(line, []byte(slimOSVEndPrefix)) {
			var end slimOSVEnd
			if err := json.Unmarshal(line, &end); err != nil || !end.End || end.Records != sum.Records || end.Skipped < 0 {
				return sum, fmt.Errorf("slim osv: end line: %w", ErrFeedMalformed)
			}
			sum.Skipped, ended = end.Skipped, true
			continue
		}
		rec, err := ParseOSV(line)
		if err != nil {
			return sum, fmt.Errorf("slim osv line %d: %w", sum.Records+2, err)
		}
		if _, dup := ids[rec.ID]; dup {
			return sum, fmt.Errorf("slim osv %s: duplicate id: %w", rec.ID, ErrFeedMalformed)
		}
		ids[rec.ID] = struct{}{}
		if err := visit(rec); err != nil {
			return sum, fmt.Errorf("slim osv %s: %w", rec.ID, err)
		}
		sum.Records++
		if rec.Modified.After(sum.Newest) {
			sum.Newest = rec.Modified
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			err = ErrFeedLimit
		}
		return sum, fmt.Errorf("slim osv: %w", err)
	}
	if !ended {
		return sum, fmt.Errorf("slim osv: no end line: %w", ErrFeedMalformed)
	}
	return sum, nil
}

type slimDebianIssue struct {
	Releases map[string]slimDebianRelease `json:"releases"`
}

type slimDebianRelease struct {
	Status       string  `json:"status,omitempty"`
	FixedVersion *string `json:"fixed_version,omitempty"`
	Urgency      string  `json:"urgency,omitempty"`
	NoDSA        *string `json:"nodsa,omitempty"`
	NoDSAReason  *string `json:"nodsa_reason,omitempty"`
}

// SlimDebianTracker is the SlimFunc of the Debian Security Tracker export:
// the same JSON layout with only the release fields of debianReleaseJSON.
// Packages and issues the parser skips are left out. The export has no
// content date.
func SlimDebianTracker(ctx context.Context, src io.ReaderAt, size int64, dst io.Writer) (time.Time, error) {
	// The full parse comes first: it enforces every limit, so the simpler
	// walk below only sees input that has passed them.
	want, wantSum, err := debianDigest(ctx, io.NewSectionReader(src, 0, size))
	if err != nil {
		return time.Time{}, fmt.Errorf("slim debian tracker: %w", err)
	}
	pr, pw := io.Pipe()
	type result struct {
		digest [sha256.Size]byte
		sum    DebianTrackerSummary
		err    error
	}
	checked := make(chan result, 1)
	go func() {
		var res result
		res.digest, res.sum, res.err = readBackDebian(ctx, pr)
		// Unblocks the writer if the check stopped early.
		_ = pr.CloseWithError(errors.Join(ErrSlimMismatch, res.err))
		checked <- res
	}()
	zw := gzip.NewWriter(io.MultiWriter(dst, pw))
	werr := slimDebian(ctx, io.NewSectionReader(src, 0, size), zw)
	if werr == nil {
		werr = zw.Close()
	}
	_ = pw.CloseWithError(werr) // nil: end of file
	got := <-checked
	if werr != nil {
		return time.Time{}, fmt.Errorf("slim debian tracker: %w", werr)
	}
	if got.err != nil {
		return time.Time{}, fmt.Errorf("slim debian tracker: %w: %w", ErrSlimMismatch, got.err)
	}
	if got.digest != want || got.sum.Entries != wantSum.Entries || got.sum.Issues != wantSum.Issues {
		return time.Time{}, fmt.Errorf("slim debian tracker: %w", ErrSlimMismatch)
	}
	return time.Time{}, nil
}

func readBackDebian(ctx context.Context, r io.Reader) ([sha256.Size]byte, DebianTrackerSummary, error) {
	zr, err := DecompressGzip(r, MaxDebianTrackerBytes)
	if err != nil {
		return [sha256.Size]byte{}, DebianTrackerSummary{}, err
	}
	defer func() { _ = zr.Close() }()
	return debianDigest(ctx, zr)
}

// debianDigest hashes every entry the parser delivers, in order.
func debianDigest(ctx context.Context, r io.Reader) ([sha256.Size]byte, DebianTrackerSummary, error) {
	h := sha256.New()
	sum, err := ParseDebianTracker(ctx, r, func(e DebianEntry) error {
		_, err := fmt.Fprintf(h, "%q %q %q %q %q %q\n", e.Package, e.IssueID, e.Release, e.State, e.FixedVersion, e.Urgency)
		return err
	})
	return [sha256.Size]byte(h.Sum(nil)), sum, err
}

// slimDebian copies the tracker JSON of r to w with the known release
// fields only. What it cannot read is dropped; SlimDebianTracker then
// compares the result with the original.
func slimDebian(ctx context.Context, r io.Reader, w io.Writer) error {
	dec := json.NewDecoder(r)
	if _, err := dec.Token(); err != nil { // the opening brace
		return fmt.Errorf("read: %w", err)
	}
	out := &errWriter{w: w}
	out.str("{")
	for first := true; dec.More(); {
		if err := ctx.Err(); err != nil {
			return err
		}
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("read: %w", err)
		}
		pkg, _ := tok.(string)
		if tok, err = dec.Token(); err != nil {
			return fmt.Errorf("read: %w", err)
		}
		if d, ok := tok.(json.Delim); !ok || d != '{' || !debianPackageRe.MatchString(pkg) {
			if err := skipValueRest(dec, tok); err != nil {
				return fmt.Errorf("read: %w", err)
			}
			continue
		}
		if !first {
			out.str(",\n")
		}
		first = false
		out.json(pkg)
		out.str(":{")
		for firstIssue := true; dec.More(); {
			tok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("read: %w", err)
			}
			id, _ := tok.(string)
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return fmt.Errorf("read: %w", err)
			}
			var issue debianIssueJSON
			if !feedVulnIDRe.MatchString(id) || decodeChecked(raw, &issue, debianIssuePaths) != nil {
				continue
			}
			slim := slimDebianIssue{Releases: make(map[string]slimDebianRelease, len(issue.Releases))}
			for name, rel := range issue.Releases {
				slim.Releases[name] = slimDebianRelease(rel)
			}
			if !firstIssue {
				out.str(",")
			}
			firstIssue = false
			out.json(id)
			out.str(":")
			out.json(slim)
		}
		if _, err := dec.Token(); err != nil { // the closing brace
			return fmt.Errorf("read: %w", err)
		}
		out.str("}")
		if out.err != nil {
			return out.err
		}
	}
	out.str("}\n")
	return out.err
}

// errWriter keeps the first write error.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) str(s string) {
	if e.err == nil {
		_, e.err = io.WriteString(e.w, s)
	}
}

func (e *errWriter) json(v any) {
	b, err := json.Marshal(v)
	if err != nil && e.err == nil {
		e.err = err
	}
	e.str(string(b))
}
