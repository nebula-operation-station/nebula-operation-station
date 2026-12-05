// SPDX-License-Identifier: AGPL-3.0-or-later

package netdevcollect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
)

// FWLogImporter is the nebula-server side of the firewall log spool (NS-13).
// It follows the two-phase rule of the dataset Importer: a log hour is
// taken (read and revalidated, the file stays), strictly decoded and
// validated, stored by the sink in one transaction, and only after that
// commit is the file confirmed (removed). A crash or a failed confirm leaves
// the file; the next pass hands the same hour to the sink again, which
// treats the same collection time as a duplicate, so an hour is never stored
// twice and never lost between spool and store.
//
// A record that is itself at fault moves to kept/ with a fixed reason; a
// failure that says nothing about the record (an unreadable file, a store
// error) leaves it for a retry. Logs carry spool file names and fixed codes
// only, never payload, address or error text from decoders or the store.
type FWLogImporter struct {
	Spool *Spool
	Sink  FWLogSink
	// Devices checks the device of a record; nil accepts every device the
	// sink accepts.
	Devices FWLogDevices
	Log     *slog.Logger

	mu sync.Mutex
}

// MaxFWLogRecordsPerRun bounds the log hours one Run stores: two per
// device and hour, so a pass keeps up with 24 devices per hour and still
// bounds the memory of large hours read one after another.
const MaxFWLogRecordsPerRun = 48

// Sentinel errors a FWLogSink wraps to say the record is at fault.
var (
	// ErrFWLogInvalid: the hour fails the store's validation.
	ErrFWLogInvalid = errors.New("netdevcollect: firewall log hour invalid")
	// ErrFWLogTooOld: the hour is past the store's retention.
	ErrFWLogTooOld = errors.New("netdevcollect: firewall log hour too old")
	// ErrFWLogNotEnded: the hour has not ended by the store clock (clock
	// skew); the record waits.
	ErrFWLogNotEnded = errors.New("netdevcollect: firewall log hour has not ended")
)

// FWLogSink stores one validated log hour atomically. observedAt is the
// record's collection time, the version of the hour.
type FWLogSink interface {
	IngestFWLogHour(ctx context.Context, h netdevcontract.FWLogHour, observedAt time.Time) error
}

// FWLogDevice is what FWLogDevices knows about a device.
type FWLogDevice struct {
	Family          netdevcontract.Family
	TrustGeneration uint64
}

// FWLogDevices looks up the stored device of a record; ok is false for an
// unknown device.
type FWLogDevices interface {
	FWLogDevice(ctx context.Context, deviceID string) (d FWLogDevice, ok bool, err error)
}

// FWLogImportReport summarizes one FWLogImporter.Run.
type FWLogImportReport struct {
	// Files is the number of log hour files listed.
	Files int
	// Imported counts hours handed to the sink and confirmed.
	Imported int
	// Kept counts records moved to kept/ (or removed when kept/ was
	// unusable) because the record itself is at fault.
	Kept int
	// Replayed counts records removed as replays.
	Replayed int
	// Retry counts records the sink failed on; they stay.
	Retry int
	// Failed counts records that could not be read or confirmed; they stay.
	Failed int
	// Deferred counts records left for a later pass.
	Deferred int
	// Errors holds one "<file>: <code>" line per kept, retried or failed
	// record.
	Errors []string
}

func (im *FWLogImporter) log() *slog.Logger {
	if im.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return im.Log
}

// Run imports the oldest log hours once. It returns an error only when the
// importer is not configured, the spool cannot be listed or ctx ends.
func (im *FWLogImporter) Run(ctx context.Context) (FWLogImportReport, error) {
	if im.Spool == nil || im.Sink == nil {
		return FWLogImportReport{}, ErrImporterNotConfigured
	}
	im.mu.Lock()
	defer im.mu.Unlock()
	names, err := im.Spool.List(ctx)
	if err != nil {
		return FWLogImportReport{}, fmt.Errorf("netdevcollect: log import: %w", err)
	}
	var rep FWLogImportReport
	taken := 0
	for _, name := range names {
		if !IsFWLogSpoolName(name) {
			continue
		}
		rep.Files++
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		if taken >= MaxFWLogRecordsPerRun {
			rep.Deferred++
			continue
		}
		taken++
		if stop := im.importOne(ctx, name, &rep); stop {
			// The sink failed for a reason outside the record (its database):
			// later hours wait for the next pass.
			break
		}
	}
	if rep.Retry+rep.Failed+rep.Kept > 0 {
		im.log().Warn("netdev log import: records not imported", "kept", rep.Kept, "store_failed", rep.Retry,
			"read_failed", rep.Failed, "deferred", rep.Deferred)
	}
	return rep, nil
}

// importOne handles one log hour file. It returns true when the pass should
// stop (a sink failure).
func (im *FWLogImporter) importOne(ctx context.Context, name string, rep *FWLogImportReport) bool {
	t, err := im.Spool.Take(ctx, name)
	switch {
	case errors.Is(err, ErrReplayed):
		im.drop(ctx, name, rep)
		return false
	case errors.Is(err, ErrInvalidRecord), errors.Is(err, ErrBadName):
		im.reject(ctx, name, ReasonInvalidRecord, rep)
		return false
	case err != nil:
		rep.Failed++
		rep.Errors = append(rep.Errors, name+": read_failed")
		return false
	}
	rec := t.Record
	h, err := DecodeFWLogHour(rec.Data)
	if err != nil {
		im.reject(ctx, name, ReasonInvalidPayload, rep)
		return false
	}
	if h.DeviceID != rec.DeviceID || h.Type != fwlogSpoolType[rec.Read] || h.Incomplete() != rec.Incomplete {
		im.reject(ctx, name, ReasonInvalidPayload, rep)
		return false
	}
	if im.Devices != nil {
		d, ok, err := im.Devices.FWLogDevice(ctx, rec.DeviceID)
		switch {
		case err != nil:
			rep.Retry++
			rep.Errors = append(rep.Errors, name+": device_lookup_failed")
			return true
		case !ok:
			im.reject(ctx, name, ReasonUnknownDevice, rep)
			return false
		case d.Family != netdevcontract.FamilyPANOS:
			im.reject(ctx, name, ReasonWrongFamily, rep)
			return false
		case rec.TrustGeneration < d.TrustGeneration:
			im.reject(ctx, name, ReasonTrustGenerationRegressed, rep)
			return false
		case rec.TrustGeneration > d.TrustGeneration:
			// The device metadata with the new generation is not stored
			// yet; the dataset importer writes it first.
			rep.Deferred++
			return false
		}
	}
	err = im.Sink.IngestFWLogHour(ctx, h, rec.ObservedAt)
	switch {
	case errors.Is(err, ErrFWLogInvalid):
		im.reject(ctx, name, ReasonInvalidRows, rep)
		return false
	case errors.Is(err, ErrFWLogTooOld):
		im.reject(ctx, name, ReasonObservationTooOld, rep)
		return false
	case errors.Is(err, ErrFWLogNotEnded):
		rep.Deferred++
		return false
	case err != nil:
		rep.Retry++
		rep.Errors = append(rep.Errors, name+": store_failed")
		return true
	}
	if err := t.Confirm(ctx); err != nil {
		// Stored but not removed: the next pass redelivers it and the sink
		// reports a duplicate, so nothing is counted twice.
		rep.Failed++
		rep.Errors = append(rep.Errors, name+": confirm_failed")
		return false
	}
	rep.Imported++
	return false
}

// reject moves a record that is at fault to kept/ with its reason, or
// removes it when kept/ is unusable.
func (im *FWLogImporter) reject(ctx context.Context, name, reason string, rep *FWLogImportReport) {
	if err := im.Spool.moveToKept(ctx, name, reason); err != nil {
		if derr := spoolDiscard(im.Spool, ctx, name); derr != nil {
			rep.Failed++
			rep.Errors = append(rep.Errors, name+": keep_failed")
			return
		}
		im.log().Warn("netdev log import: rejected record removed, kept/ unavailable", "file", name, "reason", reason)
	} else {
		im.log().Info("netdev log import: record kept", "file", name, "reason", reason)
	}
	rep.Kept++
	rep.Errors = append(rep.Errors, name+": "+reason)
}

// drop removes a replayed record: for log hours only the exact name of a
// confirmed record (see Spool.checkReplay). Every removal is logged with its
// reason.
func (im *FWLogImporter) drop(ctx context.Context, name string, rep *FWLogImportReport) {
	if err := spoolDiscard(im.Spool, ctx, name); err != nil {
		rep.Failed++
		rep.Errors = append(rep.Errors, name+": remove_failed")
		im.log().Warn("netdev log import: replayed record not removed", "file", name, "reason", "replayed")
		return
	}
	im.log().Info("netdev log import: record removed", "file", name, "reason", "replayed")
	rep.Replayed++
}
