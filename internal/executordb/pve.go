// SPDX-License-Identifier: AGPL-3.0-or-later

package executordb

import (
	"database/sql"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/pvecontract"
)

// PVE remote states (ADR 0006: active, blocked, removed).
const (
	StateActive  = "active"
	StateBlocked = "blocked"
	StateRemoved = "removed"
)

// PVE trust pin kinds: which certificate the pin identifies.
const (
	PinKindCA   = "ca"   // cluster CA certificate (kind cluster)
	PinKindLeaf = "leaf" // served leaf certificate (kind standalone)
)

// PVE remote change types recorded in the append-only trail.
const (
	ChangeCreated        = "created"
	ChangeReAdded        = "re_added"
	ChangeEndpointChange = "endpoint_change"
	ChangeTrustRepin     = "trust_repin"
	ChangeBlocked        = "blocked"
	ChangeUnblocked      = "unblocked"
	ChangeCredentials    = "credentials"
	ChangeRemoved        = "removed"
	ChangeSite           = "site"
	ChangeImagePrepare   = "image_prepare"
	ChangeGuestProvision = "guest_provision"
)

// PVE remote site markers (admin-set, ADR 0006 P2-01). SiteUnset means the
// admin has not said where the remote is: callers that depend on the site
// treat it as unknown, never as onsite.
const (
	SiteUnset   = ""
	SiteOnsite  = "onsite"
	SiteOffsite = "offsite"
)

// ValidPveSite reports whether s is a site marker an admin may set.
func ValidPveSite(s string) bool { return s == SiteOnsite || s == SiteOffsite }

var (
	// ErrRemoteNotFound is returned when a remote id is not in the registry.
	ErrRemoteNotFound = errors.New("executordb: pve remote not found")
	// ErrRemoteExists is returned when the id exists and is not a tombstone.
	ErrRemoteExists = errors.New("executordb: a pve remote with this id already exists")
	// ErrRemoteTombstoned is returned when a removed id is re-added under a
	// different trust identity.
	ErrRemoteTombstoned = errors.New("executordb: the pve remote id is tombstoned under a different trust identity")
	// ErrRemoteState is returned when the remote is not in the state the
	// operation requires.
	ErrRemoteState = errors.New("executordb: the pve remote is not in the required state")
	// ErrTrustPinInUse is returned when the trust identity is registered
	// for another remote, including tombstones.
	ErrTrustPinInUse = errors.New("executordb: the trust identity is already registered for another remote")
)

const (
	maxPveRemoteName    = pvecontract.MaxLabelBytes
	maxPveBlockedReason = 512
	// maxPveChangeDetail bounds one trail entry; it holds an old and a new
	// guest provisioning scope in full (migration 0032; before: 2560, and
	// 512 before migration 0030).
	maxPveChangeDetail = 6144
)

var pveCredentialRefRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// PveRemoteCredentials holds opaque vault references only. Secret values
// live in the vault (spec 06) and never in this registry; an empty ref
// with version 0 means "no credential of this kind registered".
type PveRemoteCredentials struct {
	ReadRef       string
	ReadVersion   int64
	ActionRef     string
	ActionVersion int64
}

// PveRemote is the executor-owned identity of one PVE cluster or
// standalone host, as stored in the registry (ADR 0006).
type PveRemote struct {
	RemoteID        string
	Name            string
	Kind            pvecontract.Kind
	Endpoints       []pvecontract.Endpoint
	TrustPinKind    string
	TrustPin        string
	TrustGeneration uint64
	State           string
	BlockedAt       *time.Time
	BlockedBy       string
	BlockedReason   string
	RemovedAt       *time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
	UpdatedBy       string
	Credentials     PveRemoteCredentials
	// Site is the admin-set site marker (SiteOnsite, SiteOffsite) or
	// SiteUnset.
	Site string
	// ImagePrepare is the admin-set scope of the action token's image
	// preparation extension; the zero value is off.
	ImagePrepare PveImagePrepare
	// GuestProvision is the admin-set scope of the action token's guest
	// provisioning profile; the zero value is off (migration 0032).
	GuestProvision PveGuestProvision
}

// PveRemoteChange is one entry of the append-only change trail. Detail is
// structured, nonsecret text.
type PveRemoteChange struct {
	RemoteID   string
	ChangeType string
	Detail     string
	Actor      string
	At         time.Time
}

func pvePinKind(kind pvecontract.Kind) (string, error) {
	switch kind {
	case pvecontract.KindCluster:
		return PinKindCA, nil
	case pvecontract.KindStandalone:
		return PinKindLeaf, nil
	}
	return "", fmt.Errorf("executordb: %w: pve kind %q is unknown", ErrInvalid, kind)
}

func validatePveCredentials(field, ref string, version int64) error {
	switch {
	case ref == "":
		if version != 0 {
			return fmt.Errorf("executordb: %w: pve %s credential version %d without a reference", ErrInvalid, field, version)
		}
		return nil
	case !pveCredentialRefRe.MatchString(ref):
		return fmt.Errorf("executordb: %w: pve %s credential reference %q is malformed", ErrInvalid, field, ref)
	case version < 1:
		return fmt.Errorf("executordb: %w: pve %s credential version %d outside 1..max", ErrInvalid, field, version)
	}
	return nil
}

// AddRemote registers a new PVE remote, or explicitly re-adds a
// tombstoned one.
//
// r is validated with pvecontract; a new remote must start at trust
// generation 1. The trust identity (pin) must not be registered for
// another remote, including tombstones. A tombstoned remote_id may only be
// re-added under the same trust identity; that re-add is the explicit
// operation the ADR requires, returns the remote to active and continues
// the trust generation. creds holds opaque vault references only.
func (db *DB) AddRemote(r pvecontract.Remote, creds PveRemoteCredentials, by string) (PveRemote, error) {
	return db.AddRemoteWithImagePrepare(r, creds, PveImagePrepare{}, by)
}

// AddRemoteWithImagePrepare is AddRemote with the remote's image
// preparation scope (the zero value is off). An enabled scope is recorded
// in the change trail in the same transaction. A re-added tombstone gets
// image, never the scope it had before its removal, and its guest
// provisioning profile is off again (it is only set on an existing remote,
// SetRemoteGuestProvision).
func (db *DB) AddRemoteWithImagePrepare(r pvecontract.Remote, creds PveRemoteCredentials, image PveImagePrepare, by string) (PveRemote, error) {
	image, err := image.normalize()
	if err != nil {
		return PveRemote{}, err
	}
	v, err := pvecontract.ValidateRemote(r)
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: %w: %v", ErrInvalid, err)
	}
	if v.TrustGeneration != 1 {
		return PveRemote{}, fmt.Errorf("executordb: %w: a new pve remote must start at trust generation 1, got %d", ErrInvalid, v.TrustGeneration)
	}
	pinKind, err := pvePinKind(v.Kind)
	if err != nil {
		return PveRemote{}, err
	}
	if err := checkText("name", v.Name, maxPveRemoteName, true); err != nil {
		return PveRemote{}, err
	}
	if err := validatePveCredentials("read", creds.ReadRef, creds.ReadVersion); err != nil {
		return PveRemote{}, err
	}
	if err := validatePveCredentials("action", creds.ActionRef, creds.ActionVersion); err != nil {
		return PveRemote{}, err
	}
	if err := checkText("actor", by, maxActorLen, false); err != nil {
		return PveRemote{}, err
	}

	tx, err := db.sql.Begin()
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: add pve remote: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		exists  bool
		state   string
		tombPin string
		tombGen int64
	)
	err = tx.QueryRow(`SELECT state, trust_pin, trust_generation FROM pve_remotes WHERE remote_id = ?`, v.RemoteID).
		Scan(&state, &tombPin, &tombGen)
	switch {
	case err == nil:
		exists = true
	case !errors.Is(err, sql.ErrNoRows):
		return PveRemote{}, fmt.Errorf("executordb: add pve remote: %w", err)
	}

	var gen int64
	if exists {
		if state != StateRemoved {
			return PveRemote{}, fmt.Errorf("%w: id %s is %s", ErrRemoteExists, v.RemoteID, state)
		}
		// Explicit re-add: the tombstone's trust identity must match.
		if v.TrustPin != tombPin {
			return PveRemote{}, fmt.Errorf("%w: id %s was removed under a different trust identity", ErrRemoteTombstoned, v.RemoteID)
		}
		gen = tombGen + 1
	} else {
		var other string
		err = tx.QueryRow(`SELECT remote_id FROM pve_remotes WHERE trust_pin = ?`, v.TrustPin).Scan(&other)
		switch {
		case err == nil:
			return PveRemote{}, fmt.Errorf("%w: %s is registered for %s", ErrTrustPinInUse, v.TrustPin, other)
		case !errors.Is(err, sql.ErrNoRows):
			return PveRemote{}, fmt.Errorf("executordb: add pve remote: %w", err)
		}
		gen = 1
	}
	if gen > int64(pvecontract.MaxTrustGeneration) {
		return PveRemote{}, fmt.Errorf("executordb: %w: pve trust generation %d out of range", ErrInvalid, gen)
	}

	now := db.now().Truncate(time.Second)
	var (
		remote PveRemote
	)
	if exists {
		if _, err := tx.Exec(`UPDATE pve_remotes SET name = ?, kind = ?, trust_pin_kind = ?, trust_generation = ?, state = ?,
			read_credential_ref = ?, read_credential_version = ?, action_credential_ref = ?, action_credential_version = ?,
			blocked_at = NULL, blocked_by = NULL, blocked_reason = NULL, removed_at = NULL,
			image_storages = ?, image_pool = ?, image_min_vmid = ?, image_max_vmid = ?,
			guest_template_pool = '', guest_min_vmid = 0, guest_max_vmid = 0, guest_storages = '', guest_bridges = '',
			updated_at = ?, updated_by = ? WHERE remote_id = ?`,
			v.Name, string(v.Kind), pinKind, gen, StateActive,
			creds.ReadRef, creds.ReadVersion, creds.ActionRef, creds.ActionVersion,
			strings.Join(image.Storages, ","), image.Pool, image.MinVMID, image.MaxVMID,
			now.Unix(), by, v.RemoteID); err != nil {
			return PveRemote{}, fmt.Errorf("executordb: re-add pve remote: %w", err)
		}
	} else {
		if _, err := tx.Exec(`INSERT INTO pve_remotes (remote_id, name, kind, trust_pin_kind, trust_pin, trust_generation, state,
			read_credential_ref, read_credential_version, action_credential_ref, action_credential_version,
			image_storages, image_pool, image_min_vmid, image_max_vmid,
			created_at, updated_at, updated_by)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			v.RemoteID, v.Name, string(v.Kind), pinKind, v.TrustPin, gen, StateActive,
			creds.ReadRef, creds.ReadVersion, creds.ActionRef, creds.ActionVersion,
			strings.Join(image.Storages, ","), image.Pool, image.MinVMID, image.MaxVMID,
			now.Unix(), now.Unix(), by); err != nil {
			return PveRemote{}, fmt.Errorf("executordb: add pve remote: %w", err)
		}
	}
	if err := db.setPveEndpoints(tx, v.RemoteID, v.Endpoints); err != nil {
		return PveRemote{}, err
	}
	changeType := ChangeCreated
	if exists {
		changeType = ChangeReAdded
	}
	if err := db.logPveChange(tx, v.RemoteID, changeType,
		fmt.Sprintf("pin=%s gen=%d endpoints=%d", v.TrustPin, gen, len(v.Endpoints)), by, now); err != nil {
		return PveRemote{}, err
	}
	if image.Enabled() {
		if err := db.logPveChange(tx, v.RemoteID, ChangeImagePrepare, imagePrepareDetail(image, PveImagePrepare{}), by, now); err != nil {
			return PveRemote{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: add pve remote: %w", err)
	}
	remote, _, err = db.GetRemote(v.RemoteID)
	return remote, err
}

// GetRemote returns the registry record of a remote in any state,
// including tombstones.
func (db *DB) GetRemote(remoteID string) (PveRemote, bool, error) {
	tx, err := db.sql.Begin()
	if err != nil {
		return PveRemote{}, false, fmt.Errorf("executordb: get pve remote: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rm, err := scanPveRemote(tx.QueryRow(`SELECT `+pveRemoteColumns+` FROM pve_remotes WHERE remote_id = ?`, remoteID))
	if errors.Is(err, sql.ErrNoRows) {
		return PveRemote{}, false, nil
	}
	if err != nil {
		return PveRemote{}, false, fmt.Errorf("executordb: get pve remote: %w", err)
	}
	if err := db.loadPveEndpoints(tx, &rm); err != nil {
		return PveRemote{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return PveRemote{}, false, fmt.Errorf("executordb: get pve remote: %w", err)
	}
	return rm, true, nil
}

// ListRemotes returns every registry record, including tombstones,
// ordered by remote_id.
func (db *DB) ListRemotes() ([]PveRemote, error) {
	tx, err := db.sql.Begin()
	if err != nil {
		return nil, fmt.Errorf("executordb: list pve remotes: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.Query(`SELECT ` + pveRemoteColumns + ` FROM pve_remotes ORDER BY remote_id`)
	if err != nil {
		return nil, fmt.Errorf("executordb: list pve remotes: %w", err)
	}
	var out []PveRemote
	for rows.Next() {
		rm, err := scanPveRemote(rows)
		if err != nil {
			rows.Close()
			return nil, fmt.Errorf("executordb: list pve remotes: %w", err)
		}
		out = append(out, rm)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("executordb: list pve remotes: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("executordb: list pve remotes: %w", err)
	}
	// Endpoints are loaded only after the list rows are closed: the
	// database runs on a single connection.
	for i := range out {
		if err := db.loadPveEndpoints(tx, &out[i]); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("executordb: list pve remotes: %w", err)
	}
	return out, nil
}

// RemoteByTrustPin returns the remote whose current trust identity is
// pin, in any state, or ("", false, nil) if no remote has it.
func (db *DB) RemoteByTrustPin(pin string) (PveRemote, bool, error) {
	if !pvecontract.ValidTrustPin(pin) {
		return PveRemote{}, false, nil
	}
	tx, err := db.sql.Begin()
	if err != nil {
		return PveRemote{}, false, fmt.Errorf("executordb: pve remote by pin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rm, err := scanPveRemote(tx.QueryRow(`SELECT `+pveRemoteColumns+` FROM pve_remotes WHERE trust_pin = ?`, pin))
	if errors.Is(err, sql.ErrNoRows) {
		return PveRemote{}, false, nil
	}
	if err != nil {
		return PveRemote{}, false, fmt.Errorf("executordb: pve remote by pin: %w", err)
	}
	if err := db.loadPveEndpoints(tx, &rm); err != nil {
		return PveRemote{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return PveRemote{}, false, fmt.Errorf("executordb: pve remote by pin: %w", err)
	}
	return rm, true, nil
}

// BlockRemote persistently blocks an active remote (ADR 0006: a changed
// pin, an invalid chain or a SAN mismatch blocks the whole remote and
// stops failover). The first block is recorded with reason and actor;
// emitting the executor event and the notification is the caller's job.
func (db *DB) BlockRemote(remoteID, reason, by string) (PveRemote, error) {
	if err := checkText("blocked_reason", reason, maxPveBlockedReason, false); err != nil {
		return PveRemote{}, err
	}
	if err := checkText("actor", by, maxActorLen, false); err != nil {
		return PveRemote{}, err
	}
	tx, err := db.sql.Begin()
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: block pve remote: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	now := db.now().Truncate(time.Second)
	res, err := tx.Exec(`UPDATE pve_remotes SET state = ?, blocked_at = ?, blocked_by = ?, blocked_reason = ?,
		updated_at = ?, updated_by = ? WHERE remote_id = ? AND state = ?`,
		StateBlocked, now.Unix(), by, reason, now.Unix(), by, remoteID, StateActive)
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: block pve remote: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return PveRemote{}, db.pveRemoteStateError(tx, remoteID, StateActive)
	}
	if err := db.logPveChange(tx, remoteID, ChangeBlocked, reason, by, now); err != nil {
		return PveRemote{}, err
	}
	rm, err := scanPveRemote(tx.QueryRow(`SELECT `+pveRemoteColumns+` FROM pve_remotes WHERE remote_id = ?`, remoteID))
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: block pve remote: %w", err)
	}
	if err := db.loadPveEndpoints(tx, &rm); err != nil {
		return PveRemote{}, err
	}
	if err := tx.Commit(); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: block pve remote: %w", err)
	}
	return rm, nil
}

// UnblockRemote clears a block set by BlockRemote. It is an explicit
// admin decision; a re-pin does not imply it.
func (db *DB) UnblockRemote(remoteID, by string) (PveRemote, error) {
	if err := checkText("actor", by, maxActorLen, false); err != nil {
		return PveRemote{}, err
	}
	tx, err := db.sql.Begin()
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: unblock pve remote: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	now := db.now().Truncate(time.Second)
	res, err := tx.Exec(`UPDATE pve_remotes SET state = ?, blocked_at = NULL, blocked_by = NULL, blocked_reason = NULL,
		updated_at = ?, updated_by = ? WHERE remote_id = ? AND state = ?`,
		StateActive, now.Unix(), by, remoteID, StateBlocked)
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: unblock pve remote: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return PveRemote{}, db.pveRemoteStateError(tx, remoteID, StateBlocked)
	}
	if err := db.logPveChange(tx, remoteID, ChangeUnblocked, "", by, now); err != nil {
		return PveRemote{}, err
	}
	rm, err := scanPveRemote(tx.QueryRow(`SELECT `+pveRemoteColumns+` FROM pve_remotes WHERE remote_id = ?`, remoteID))
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: unblock pve remote: %w", err)
	}
	if err := db.loadPveEndpoints(tx, &rm); err != nil {
		return PveRemote{}, err
	}
	if err := tx.Commit(); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: unblock pve remote: %w", err)
	}
	return rm, nil
}

// RepinRemote replaces the trust pin of a remote with newPin, an explicit
// admin operation that increments the trust generation (ADR 0006). It
// requires the current pin (oldPin), works on active and blocked remotes,
// and on a blocked remote also clears the block: re-pin is the recovery
// path after a pin mismatch. Re-pinning to the same pin is refused. The
// new pin must not be the trust identity of another remote.
func (db *DB) RepinRemote(remoteID, oldPin, newPin, by string) (PveRemote, error) {
	if !pvecontract.ValidTrustPin(newPin) {
		return PveRemote{}, fmt.Errorf("executordb: %w: pve new trust pin is malformed", ErrInvalid)
	}
	if oldPin == newPin {
		return PveRemote{}, fmt.Errorf("executordb: %w: pve new trust pin equals the current pin", ErrInvalid)
	}
	if err := checkText("actor", by, maxActorLen, false); err != nil {
		return PveRemote{}, err
	}
	tx, err := db.sql.Begin()
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: repin pve remote: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rm, err := scanPveRemote(tx.QueryRow(`SELECT `+pveRemoteColumns+` FROM pve_remotes WHERE remote_id = ?`, remoteID))
	if errors.Is(err, sql.ErrNoRows) {
		return PveRemote{}, fmt.Errorf("%w: %s", ErrRemoteNotFound, remoteID)
	}
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: repin pve remote: %w", err)
	}
	if rm.State == StateRemoved {
		return PveRemote{}, fmt.Errorf("%w: %s is removed", ErrRemoteState, remoteID)
	}
	if rm.TrustPin != oldPin {
		return PveRemote{}, fmt.Errorf("executordb: %w: %s is pinned to %s, not %s", ErrInvalid, remoteID, rm.TrustPin, oldPin)
	}
	if rm.TrustGeneration >= pvecontract.MaxTrustGeneration {
		return PveRemote{}, fmt.Errorf("executordb: %w: pve trust generation %d out of range", ErrInvalid, rm.TrustGeneration)
	}
	var other string
	err = tx.QueryRow(`SELECT remote_id FROM pve_remotes WHERE trust_pin = ? AND remote_id != ?`, newPin, remoteID).Scan(&other)
	switch {
	case err == nil:
		return PveRemote{}, fmt.Errorf("%w: %s is registered for %s", ErrTrustPinInUse, newPin, other)
	case !errors.Is(err, sql.ErrNoRows):
		return PveRemote{}, fmt.Errorf("executordb: repin pve remote: %w", err)
	}
	newGen := rm.TrustGeneration + 1
	state := rm.State
	if state == StateBlocked {
		state = StateActive
	}
	now := db.now().Truncate(time.Second)
	if _, err := tx.Exec(`UPDATE pve_remotes SET trust_pin = ?, trust_generation = ?, state = ?,
		blocked_at = NULL, blocked_by = NULL, blocked_reason = NULL, updated_at = ?, updated_by = ? WHERE remote_id = ?`,
		newPin, newGen, state, now.Unix(), by, remoteID); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: repin pve remote: %w", err)
	}
	if err := db.logPveChange(tx, remoteID, ChangeTrustRepin,
		fmt.Sprintf("from=%s to=%s gen=%d", oldPin, newPin, newGen), by, now); err != nil {
		return PveRemote{}, err
	}
	if err := db.loadPveEndpoints(tx, &rm); err != nil {
		return PveRemote{}, err
	}
	if err := tx.Commit(); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: repin pve remote: %w", err)
	}
	rm.TrustPin = newPin
	rm.TrustGeneration = newGen
	rm.State = state
	rm.BlockedAt = nil
	rm.BlockedBy = ""
	rm.BlockedReason = ""
	rm.UpdatedAt = now
	rm.UpdatedBy = by
	return rm, nil
}

// SetEndpoints replaces the ordered endpoints of an active remote and
// records the change. The new set is validated with pvecontract against
// the remote's kind (a standalone remote keeps exactly one endpoint).
func (db *DB) SetEndpoints(remoteID string, eps []pvecontract.Endpoint, by string) (PveRemote, error) {
	if err := checkText("actor", by, maxActorLen, false); err != nil {
		return PveRemote{}, err
	}
	tx, err := db.sql.Begin()
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve remote endpoints: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rm, err := scanPveRemote(tx.QueryRow(`SELECT `+pveRemoteColumns+` FROM pve_remotes WHERE remote_id = ?`, remoteID))
	if errors.Is(err, sql.ErrNoRows) {
		return PveRemote{}, fmt.Errorf("%w: %s", ErrRemoteNotFound, remoteID)
	}
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve remote endpoints: %w", err)
	}
	if rm.State != StateActive {
		return PveRemote{}, fmt.Errorf("%w: %s is %s", ErrRemoteState, remoteID, rm.State)
	}
	if _, err := pvecontract.ValidateRemote(pvecontract.Remote{
		RemoteID: rm.RemoteID, Name: rm.Name, Kind: rm.Kind,
		Endpoints: eps, TrustPin: rm.TrustPin, TrustGeneration: rm.TrustGeneration,
	}); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: %w: %v", ErrInvalid, err)
	}
	if err := db.setPveEndpoints(tx, remoteID, eps); err != nil {
		return PveRemote{}, err
	}
	now := db.now().Truncate(time.Second)
	if _, err := tx.Exec(`UPDATE pve_remotes SET updated_at = ?, updated_by = ? WHERE remote_id = ?`, now.Unix(), by, remoteID); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve remote endpoints: %w", err)
	}
	if err := db.logPveChange(tx, remoteID, ChangeEndpointChange,
		fmt.Sprintf("endpoints=%d", len(eps)), by, now); err != nil {
		return PveRemote{}, err
	}
	if err := tx.Commit(); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve remote endpoints: %w", err)
	}
	rm.Endpoints = eps
	rm.UpdatedAt = now
	rm.UpdatedBy = by
	return rm, nil
}

// SetRemoteSite records the admin-set site marker of a remote that is not
// removed (SiteOnsite or SiteOffsite; it cannot be cleared) and logs the
// change with the previous value.
func (db *DB) SetRemoteSite(remoteID, site, by string) (PveRemote, error) {
	if err := checkText("actor", by, maxActorLen, false); err != nil {
		return PveRemote{}, err
	}
	if !ValidPveSite(site) {
		return PveRemote{}, fmt.Errorf("executordb: %w: pve site %q is not onsite or offsite", ErrInvalid, site)
	}
	tx, err := db.sql.Begin()
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve remote site: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rm, err := scanPveRemote(tx.QueryRow(`SELECT `+pveRemoteColumns+` FROM pve_remotes WHERE remote_id = ?`, remoteID))
	if errors.Is(err, sql.ErrNoRows) {
		return PveRemote{}, fmt.Errorf("%w: %s", ErrRemoteNotFound, remoteID)
	}
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve remote site: %w", err)
	}
	if rm.State == StateRemoved {
		return PveRemote{}, fmt.Errorf("%w: %s is %s", ErrRemoteState, remoteID, rm.State)
	}
	now := db.now().Truncate(time.Second)
	if _, err := tx.Exec(`UPDATE pve_remotes SET site = ?, updated_at = ?, updated_by = ? WHERE remote_id = ?`, site, now.Unix(), by, remoteID); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve remote site: %w", err)
	}
	prev := rm.Site
	if prev == SiteUnset {
		prev = "unset"
	}
	if err := db.logPveChange(tx, remoteID, ChangeSite, fmt.Sprintf("site=%s (was %s)", site, prev), by, now); err != nil {
		return PveRemote{}, err
	}
	if err := db.loadPveEndpoints(tx, &rm); err != nil {
		return PveRemote{}, err
	}
	if err := tx.Commit(); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve remote site: %w", err)
	}
	rm.Site, rm.UpdatedAt, rm.UpdatedBy = site, now, by
	return rm, nil
}

// Limits of a stored image preparation scope (spec 06 v23-06-03; the
// executor enforces the same limits before it calls the registry).
const (
	// MaxPveImageStorages bounds the enabled storage IDs of one remote.
	MaxPveImageStorages = 16
	// MaxPveImageIDBytes bounds one storage ID or pool ID.
	MaxPveImageIDBytes = 64
	// MaxPveImageVMID is the highest VMID of an image preparation range:
	// the 32-bit range of the /vms/<vmid> ACL path check.
	MaxPveImageVMID = math.MaxUint32
)

// pveImageIDRe allowlists a storage or pool ID: one ACL path segment that
// starts with a letter or digit (never "." or ".."), without a comma.
var pveImageIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// PveImagePrepare is the stored scope of a remote's image preparation
// extension (spec 06 v23-06-03). The zero value is off. An enabled scope
// has one to MaxPveImageStorages storage IDs and a template pool and/or a
// VMID range [MinVMID, MaxVMID].
type PveImagePrepare struct {
	// Storages are the enabled storage IDs, sorted, without duplicates.
	Storages []string
	// Pool is the template pool ID; empty means none.
	Pool string
	// MinVMID and MaxVMID bound the VMID range (inclusive); both zero
	// means none.
	MinVMID, MaxVMID uint32
}

// Enabled reports whether any field of s is set.
func (s PveImagePrepare) Enabled() bool {
	return len(s.Storages) != 0 || s.Pool != "" || s.MinVMID != 0 || s.MaxVMID != 0
}

// String is the nonsecret audit form of s: "off" or
// "storages=<a,b> [pool=<p>] [vmids=<min>-<max>]".
func (s PveImagePrepare) String() string {
	if !s.Enabled() {
		return "off"
	}
	out := "storages=" + strings.Join(s.Storages, ",")
	if s.Pool != "" {
		out += " pool=" + s.Pool
	}
	if s.MinVMID != 0 || s.MaxVMID != 0 {
		out += fmt.Sprintf(" vmids=%d-%d", s.MinVMID, s.MaxVMID)
	}
	return out
}

// Equal reports whether s and o are the same scope.
func (s PveImagePrepare) Equal(o PveImagePrepare) bool {
	return slices.Equal(s.Storages, o.Storages) && s.Pool == o.Pool && s.MinVMID == o.MinVMID && s.MaxVMID == o.MaxVMID
}

// normalize checks s and returns it with sorted storage IDs. Any
// malformed or incomplete enabled scope is ErrInvalid.
func (s PveImagePrepare) normalize() (PveImagePrepare, error) {
	if !s.Enabled() {
		return PveImagePrepare{}, nil
	}
	if len(s.Storages) == 0 || len(s.Storages) > MaxPveImageStorages {
		return PveImagePrepare{}, fmt.Errorf("executordb: %w: image prepare needs 1 to %d storage IDs", ErrInvalid, MaxPveImageStorages)
	}
	validID := func(id string) bool { return len(id) <= MaxPveImageIDBytes && pveImageIDRe.MatchString(id) }
	storages := slices.Clone(s.Storages)
	slices.Sort(storages)
	for i, id := range storages {
		if !validID(id) || (i > 0 && storages[i-1] == id) {
			return PveImagePrepare{}, fmt.Errorf("executordb: %w: image prepare storage ID %q is malformed or repeated", ErrInvalid, id)
		}
	}
	if s.Pool != "" && !validID(s.Pool) {
		return PveImagePrepare{}, fmt.Errorf("executordb: %w: image prepare pool ID %q is malformed", ErrInvalid, s.Pool)
	}
	hasRange := s.MinVMID != 0 || s.MaxVMID != 0
	if hasRange && (s.MinVMID < pvecontract.MinVMID || s.MinVMID > s.MaxVMID) {
		return PveImagePrepare{}, fmt.Errorf("executordb: %w: image prepare VMID range %d-%d", ErrInvalid, s.MinVMID, s.MaxVMID)
	}
	if s.Pool == "" && !hasRange {
		return PveImagePrepare{}, fmt.Errorf("executordb: %w: image prepare needs a template pool or a VMID range", ErrInvalid)
	}
	return PveImagePrepare{Storages: storages, Pool: s.Pool, MinVMID: s.MinVMID, MaxVMID: s.MaxVMID}, nil
}

func imagePrepareDetail(next, prev PveImagePrepare) string {
	return "image_prepare=" + next.String() + " (was " + prev.String() + ")"
}

// SetRemoteImagePrepare changes the image preparation scope of a remote
// that is not removed and records the change (actor, old and new scope)
// in the trail. expected is the remote as the caller checked it: a changed
// trust, credential or scope since then refuses the write with
// ErrSecretVersion. withdrawAction also clears the action credential
// reference in the same transaction (the caller removes the vault secret);
// it is used when the existing action token no longer fits a narrowed
// scope. An unchanged scope without withdrawal writes nothing.
func (db *DB) SetRemoteImagePrepare(expected PveRemote, image PveImagePrepare, withdrawAction bool, by string) (PveRemote, error) {
	image, err := image.normalize()
	if err != nil {
		return PveRemote{}, err
	}
	if err := checkText("actor", by, maxActorLen, false); err != nil {
		return PveRemote{}, err
	}
	remoteID := expected.RemoteID
	tx, err := db.sql.Begin()
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve image prepare: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rm, err := scanPveRemote(tx.QueryRow(`SELECT `+pveRemoteColumns+` FROM pve_remotes WHERE remote_id = ?`, remoteID))
	if errors.Is(err, sql.ErrNoRows) {
		return PveRemote{}, fmt.Errorf("%w: %s", ErrRemoteNotFound, remoteID)
	}
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve image prepare: %w", err)
	}
	if rm.State == StateRemoved {
		return PveRemote{}, fmt.Errorf("%w: %s is %s", ErrRemoteState, remoteID, rm.State)
	}
	if rm.TrustPin != expected.TrustPin || rm.TrustGeneration != expected.TrustGeneration || rm.Credentials != expected.Credentials || !rm.ImagePrepare.Equal(expected.ImagePrepare) || !rm.GuestProvision.Equal(expected.GuestProvision) {
		return PveRemote{}, ErrSecretVersion
	}
	if err := db.loadPveEndpoints(tx, &rm); err != nil {
		return PveRemote{}, err
	}
	if rm.ImagePrepare.Equal(image) && !withdrawAction {
		return rm, nil
	}
	now := db.now().Truncate(time.Second)
	prev := rm.ImagePrepare
	if _, err := tx.Exec(`UPDATE pve_remotes SET image_storages = ?, image_pool = ?, image_min_vmid = ?, image_max_vmid = ?,
		updated_at = ?, updated_by = ? WHERE remote_id = ?`,
		strings.Join(image.Storages, ","), image.Pool, image.MinVMID, image.MaxVMID, now.Unix(), by, remoteID); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve image prepare: %w", err)
	}
	if !prev.Equal(image) {
		if err := db.logPveChange(tx, remoteID, ChangeImagePrepare, imagePrepareDetail(image, prev), by, now); err != nil {
			return PveRemote{}, err
		}
	}
	if withdrawAction {
		rm.Credentials.ActionRef, rm.Credentials.ActionVersion = "", 0
		if _, err := tx.Exec(`UPDATE pve_remotes SET action_credential_ref = '', action_credential_version = 0 WHERE remote_id = ?`, remoteID); err != nil {
			return PveRemote{}, fmt.Errorf("executordb: pve image prepare: %w", err)
		}
		if err := db.logPveChange(tx, remoteID, ChangeCredentials,
			fmt.Sprintf("read=%s@%d action=@0 (action token withdrawn: image prepare scope narrowed)", rm.Credentials.ReadRef, rm.Credentials.ReadVersion), by, now); err != nil {
			return PveRemote{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve image prepare: %w", err)
	}
	rm.ImagePrepare, rm.UpdatedAt, rm.UpdatedBy = image, now, by
	return rm, nil
}

// Limits of a stored guest provisioning scope (spec 06 v23-06-03 "Guest
// provisioning profile"; the executor enforces the same limits before it
// calls the registry).
const (
	// MaxPveGuestStorages bounds the target storage IDs of one remote.
	MaxPveGuestStorages = 16
	// MaxPveGuestBridges bounds the bridge entries of one remote.
	MaxPveGuestBridges = 16
	// MaxPveGuestIDBytes bounds the template pool ID, one storage ID and
	// one bridge entry ("<bridge>" or "<zone>/<vnet>").
	MaxPveGuestIDBytes = 64
)

// pveGuestBridgeRe allowlists a bridge entry: a bridge of the local
// network zone ("vmbr0") or an SDN VNet with its zone ("zone1/vnet1").
// Each segment is one ACL path segment that starts with a letter or digit
// (never "." or ".."), without a comma.
var pveGuestBridgeRe = regexp.MustCompile(`^(?:[A-Za-z0-9][A-Za-z0-9_.-]*/)?[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// PveGuestProvision is the stored scope of a remote's guest provisioning
// profile (spec 06 v23-06-03, maintainer decision 2026-12-03). The zero
// value is off. An enabled scope has every field: the template pool, the
// VMID range [MinVMID, MaxVMID] of new guests, one to MaxPveGuestStorages
// target storage IDs and one to MaxPveGuestBridges bridge entries.
type PveGuestProvision struct {
	// TemplatePool is the pool whose /pool/<pool> may carry VM.Clone.
	TemplatePool string
	// MinVMID and MaxVMID bound the VMIDs of new guests (inclusive).
	MinVMID, MaxVMID uint32
	// Storages are the target storage IDs, sorted, without duplicates.
	Storages []string
	// Bridges are the allowed bridge entries, sorted, without duplicates.
	Bridges []string
}

// Enabled reports whether any field of s is set.
func (s PveGuestProvision) Enabled() bool {
	return s.TemplatePool != "" || s.MinVMID != 0 || s.MaxVMID != 0 || len(s.Storages) != 0 || len(s.Bridges) != 0
}

// String is the nonsecret audit form of s: "off" or
// "pool=<p> vmids=<min>-<max> storages=<a,b> bridges=<x,y>".
func (s PveGuestProvision) String() string {
	if !s.Enabled() {
		return "off"
	}
	return fmt.Sprintf("pool=%s vmids=%d-%d storages=%s bridges=%s",
		s.TemplatePool, s.MinVMID, s.MaxVMID, strings.Join(s.Storages, ","), strings.Join(s.Bridges, ","))
}

// Equal reports whether s and o are the same scope.
func (s PveGuestProvision) Equal(o PveGuestProvision) bool {
	return s.TemplatePool == o.TemplatePool && s.MinVMID == o.MinVMID && s.MaxVMID == o.MaxVMID &&
		slices.Equal(s.Storages, o.Storages) && slices.Equal(s.Bridges, o.Bridges)
}

// normalize checks s and returns it with sorted storage IDs and bridge
// entries. Any malformed or incomplete enabled scope is ErrInvalid.
func (s PveGuestProvision) normalize() (PveGuestProvision, error) {
	if !s.Enabled() {
		return PveGuestProvision{}, nil
	}
	if len(s.TemplatePool) > MaxPveGuestIDBytes || !pveImageIDRe.MatchString(s.TemplatePool) {
		return PveGuestProvision{}, fmt.Errorf("executordb: %w: guest provision template pool %q is malformed or missing", ErrInvalid, s.TemplatePool)
	}
	if s.MinVMID < pvecontract.MinVMID || s.MinVMID > s.MaxVMID {
		return PveGuestProvision{}, fmt.Errorf("executordb: %w: guest provision VMID range %d-%d", ErrInvalid, s.MinVMID, s.MaxVMID)
	}
	sortedIDs := func(kind string, ids []string, limit int, re *regexp.Regexp) ([]string, error) {
		if len(ids) == 0 || len(ids) > limit {
			return nil, fmt.Errorf("executordb: %w: guest provision needs 1 to %d %s", ErrInvalid, limit, kind)
		}
		out := slices.Clone(ids)
		slices.Sort(out)
		for i, id := range out {
			if len(id) > MaxPveGuestIDBytes || !re.MatchString(id) || (i > 0 && out[i-1] == id) {
				return nil, fmt.Errorf("executordb: %w: guest provision %s entry %q is malformed or repeated", ErrInvalid, kind, id)
			}
		}
		return out, nil
	}
	storages, err := sortedIDs("storage IDs", s.Storages, MaxPveGuestStorages, pveImageIDRe)
	if err != nil {
		return PveGuestProvision{}, err
	}
	bridges, err := sortedIDs("bridges", s.Bridges, MaxPveGuestBridges, pveGuestBridgeRe)
	if err != nil {
		return PveGuestProvision{}, err
	}
	return PveGuestProvision{TemplatePool: s.TemplatePool, MinVMID: s.MinVMID, MaxVMID: s.MaxVMID, Storages: storages, Bridges: bridges}, nil
}

func guestProvisionDetail(next, prev PveGuestProvision) string {
	return "guest_provision=" + next.String() + " (was " + prev.String() + ")"
}

// SetRemoteGuestProvision changes the guest provisioning scope of a remote
// that is not removed and records the change (actor, old and new scope) in
// the trail. expected is the remote as the caller checked it: a changed
// trust, credential, image preparation or guest provisioning scope since
// then refuses the write with ErrSecretVersion. withdrawAction also clears
// the action credential reference in the same transaction (the caller
// removes the vault secret); it is used when the existing action token no
// longer fits a narrowed scope. An unchanged scope without withdrawal
// writes nothing.
func (db *DB) SetRemoteGuestProvision(expected PveRemote, guest PveGuestProvision, withdrawAction bool, by string) (PveRemote, error) {
	guest, err := guest.normalize()
	if err != nil {
		return PveRemote{}, err
	}
	if err := checkText("actor", by, maxActorLen, false); err != nil {
		return PveRemote{}, err
	}
	remoteID := expected.RemoteID
	tx, err := db.sql.Begin()
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve guest provision: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rm, err := scanPveRemote(tx.QueryRow(`SELECT `+pveRemoteColumns+` FROM pve_remotes WHERE remote_id = ?`, remoteID))
	if errors.Is(err, sql.ErrNoRows) {
		return PveRemote{}, fmt.Errorf("%w: %s", ErrRemoteNotFound, remoteID)
	}
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve guest provision: %w", err)
	}
	if rm.State == StateRemoved {
		return PveRemote{}, fmt.Errorf("%w: %s is %s", ErrRemoteState, remoteID, rm.State)
	}
	if rm.TrustPin != expected.TrustPin || rm.TrustGeneration != expected.TrustGeneration || rm.Credentials != expected.Credentials ||
		!rm.ImagePrepare.Equal(expected.ImagePrepare) || !rm.GuestProvision.Equal(expected.GuestProvision) {
		return PveRemote{}, ErrSecretVersion
	}
	if err := db.loadPveEndpoints(tx, &rm); err != nil {
		return PveRemote{}, err
	}
	if rm.GuestProvision.Equal(guest) && !withdrawAction {
		return rm, nil
	}
	now := db.now().Truncate(time.Second)
	prev := rm.GuestProvision
	if _, err := tx.Exec(`UPDATE pve_remotes SET guest_template_pool = ?, guest_min_vmid = ?, guest_max_vmid = ?, guest_storages = ?, guest_bridges = ?,
		updated_at = ?, updated_by = ? WHERE remote_id = ?`,
		guest.TemplatePool, guest.MinVMID, guest.MaxVMID, strings.Join(guest.Storages, ","), strings.Join(guest.Bridges, ","),
		now.Unix(), by, remoteID); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve guest provision: %w", err)
	}
	if !prev.Equal(guest) {
		if err := db.logPveChange(tx, remoteID, ChangeGuestProvision, guestProvisionDetail(guest, prev), by, now); err != nil {
			return PveRemote{}, err
		}
	}
	if withdrawAction {
		rm.Credentials.ActionRef, rm.Credentials.ActionVersion = "", 0
		if _, err := tx.Exec(`UPDATE pve_remotes SET action_credential_ref = '', action_credential_version = 0 WHERE remote_id = ?`, remoteID); err != nil {
			return PveRemote{}, fmt.Errorf("executordb: pve guest provision: %w", err)
		}
		if err := db.logPveChange(tx, remoteID, ChangeCredentials,
			fmt.Sprintf("read=%s@%d action=@0 (action token withdrawn: guest provision scope narrowed)", rm.Credentials.ReadRef, rm.Credentials.ReadVersion), by, now); err != nil {
			return PveRemote{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve guest provision: %w", err)
	}
	rm.GuestProvision, rm.UpdatedAt, rm.UpdatedBy = guest, now, by
	return rm, nil
}

// RemoveRemote tombstones a remote (ADR 0006): it is disabled and its id
// and trust identity stay reserved. The record, endpoints and change
// trail are kept as nonsecret audit data. Revoking the remote's
// authorizations and removing its vault secrets are the caller's job and
// happen before this call is used.
func (db *DB) RemoveRemote(remoteID, by string) (PveRemote, error) {
	if err := checkText("actor", by, maxActorLen, false); err != nil {
		return PveRemote{}, err
	}
	tx, err := db.sql.Begin()
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: remove pve remote: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rm, err := scanPveRemote(tx.QueryRow(`SELECT `+pveRemoteColumns+` FROM pve_remotes WHERE remote_id = ?`, remoteID))
	if errors.Is(err, sql.ErrNoRows) {
		return PveRemote{}, fmt.Errorf("%w: %s", ErrRemoteNotFound, remoteID)
	}
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: remove pve remote: %w", err)
	}
	if rm.State == StateRemoved {
		return PveRemote{}, fmt.Errorf("%w: %s is removed", ErrRemoteState, remoteID)
	}
	now := db.now().Truncate(time.Second)
	if _, err := tx.Exec(`UPDATE pve_remotes SET state = ?, removed_at = ?, updated_at = ?, updated_by = ? WHERE remote_id = ?`,
		StateRemoved, now.Unix(), now.Unix(), by, remoteID); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: remove pve remote: %w", err)
	}
	if err := db.logPveChange(tx, remoteID, ChangeRemoved, "", by, now); err != nil {
		return PveRemote{}, err
	}
	if err := db.loadPveEndpoints(tx, &rm); err != nil {
		return PveRemote{}, err
	}
	if err := tx.Commit(); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: remove pve remote: %w", err)
	}
	rm.State = StateRemoved
	rm.RemovedAt = &now
	rm.UpdatedAt = now
	rm.UpdatedBy = by
	return rm, nil
}

// SetRemoteCredentials atomically changes the opaque credential
// references of an active remote (rotation, spec 06). Secret values are
// never accepted here; they live in the vault.
func (db *DB) SetRemoteCredentials(remoteID string, creds PveRemoteCredentials, by string) (PveRemote, error) {
	return db.setRemoteCredentials(remoteID, creds, by, nil, nil)
}

// RotateRemoteSecret commits an encrypted vault secret and its registry
// version together. Stale remote trust or credentials reject the whole write.
func (db *DB) RotateRemoteSecret(expected PveRemote, purpose string, secret VaultSecret, by string) (PveRemote, error) {
	creds := expected.Credentials
	var ref string
	var version int64
	switch purpose {
	case "read":
		ref, version = creds.ReadRef, creds.ReadVersion
		creds.ReadRef, creds.ReadVersion = secret.ID, secret.Version
	case "action":
		ref, version = creds.ActionRef, creds.ActionVersion
		creds.ActionRef, creds.ActionVersion = secret.ID, secret.Version
	default:
		return PveRemote{}, ErrInvalid
	}
	if (ref != "" && ref != secret.ID) || secret.Version != version+1 || len(secret.WrappedDEK) == 0 || len(secret.Sealed) == 0 {
		return PveRemote{}, ErrSecretVersion
	}
	return db.setRemoteCredentials(expected.RemoteID, creds, by, &expected, &secret)
}

func (db *DB) setRemoteCredentials(remoteID string, creds PveRemoteCredentials, by string, expected *PveRemote, secret *VaultSecret) (PveRemote, error) {
	if err := validatePveCredentials("read", creds.ReadRef, creds.ReadVersion); err != nil {
		return PveRemote{}, err
	}
	if err := validatePveCredentials("action", creds.ActionRef, creds.ActionVersion); err != nil {
		return PveRemote{}, err
	}
	if err := checkText("actor", by, maxActorLen, false); err != nil {
		return PveRemote{}, err
	}
	tx, err := db.sql.Begin()
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve remote credentials: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rm, err := scanPveRemote(tx.QueryRow(`SELECT `+pveRemoteColumns+` FROM pve_remotes WHERE remote_id = ?`, remoteID))
	if errors.Is(err, sql.ErrNoRows) {
		return PveRemote{}, fmt.Errorf("%w: %s", ErrRemoteNotFound, remoteID)
	}
	if err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve remote credentials: %w", err)
	}
	if rm.State != StateActive {
		return PveRemote{}, fmt.Errorf("%w: %s is %s", ErrRemoteState, remoteID, rm.State)
	}
	if expected != nil && (rm.TrustPin != expected.TrustPin || rm.TrustGeneration != expected.TrustGeneration || rm.Credentials != expected.Credentials) {
		return PveRemote{}, ErrSecretVersion
	}
	now := db.now().Truncate(time.Second)
	if secret != nil {
		if err := putSecret(tx, *secret, now); err != nil {
			return PveRemote{}, err
		}
	}
	if _, err := tx.Exec(`UPDATE pve_remotes SET read_credential_ref = ?, read_credential_version = ?,
		action_credential_ref = ?, action_credential_version = ?, updated_at = ?, updated_by = ? WHERE remote_id = ?`,
		creds.ReadRef, creds.ReadVersion, creds.ActionRef, creds.ActionVersion, now.Unix(), by, remoteID); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve remote credentials: %w", err)
	}
	if err := db.logPveChange(tx, remoteID, ChangeCredentials,
		fmt.Sprintf("read=%s@%d action=%s@%d", creds.ReadRef, creds.ReadVersion, creds.ActionRef, creds.ActionVersion), by, now); err != nil {
		return PveRemote{}, err
	}
	if err := db.loadPveEndpoints(tx, &rm); err != nil {
		return PveRemote{}, err
	}
	if err := tx.Commit(); err != nil {
		return PveRemote{}, fmt.Errorf("executordb: pve remote credentials: %w", err)
	}
	rm.Credentials = creds
	rm.UpdatedAt = now
	rm.UpdatedBy = by
	return rm, nil
}

// RemoteChanges returns the append-only change trail of a remote, oldest
// first.
func (db *DB) RemoteChanges(remoteID string) ([]PveRemoteChange, error) {
	rows, err := db.sql.Query(`SELECT remote_id, change_type, detail, actor, at
		FROM pve_remote_changes WHERE remote_id = ? ORDER BY id`, remoteID)
	if err != nil {
		return nil, fmt.Errorf("executordb: pve remote changes: %w", err)
	}
	defer rows.Close()
	var out []PveRemoteChange
	for rows.Next() {
		var c PveRemoteChange
		var at int64
		if err := rows.Scan(&c.RemoteID, &c.ChangeType, &c.Detail, &c.Actor, &at); err != nil {
			return nil, fmt.Errorf("executordb: pve remote changes: %w", err)
		}
		c.At = time.Unix(at, 0)
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("executordb: pve remote changes: %w", err)
	}
	return out, nil
}

const pveRemoteColumns = `remote_id, name, kind, trust_pin_kind, trust_pin, trust_generation, state,
	read_credential_ref, read_credential_version, action_credential_ref, action_credential_version,
	blocked_at, blocked_by, blocked_reason, removed_at, created_at, updated_at, updated_by, site,
	image_storages, image_pool, image_min_vmid, image_max_vmid,
	guest_template_pool, guest_min_vmid, guest_max_vmid, guest_storages, guest_bridges`

func scanPveRemote(r rowScanner) (PveRemote, error) {
	var (
		rm            PveRemote
		kind, pinKind string
		gen           int64
		blockedAt     sql.NullInt64
		blockedBy     sql.NullString
		blockedReason sql.NullString
		removedAt     sql.NullInt64
		created, up   int64
		storages      string
		guestStorages string
		guestBridges  string
	)
	if err := r.Scan(&rm.RemoteID, &rm.Name, &kind, &pinKind, &rm.TrustPin, &gen, &rm.State,
		&rm.Credentials.ReadRef, &rm.Credentials.ReadVersion, &rm.Credentials.ActionRef, &rm.Credentials.ActionVersion,
		&blockedAt, &blockedBy, &blockedReason, &removedAt, &created, &up, &rm.UpdatedBy, &rm.Site,
		&storages, &rm.ImagePrepare.Pool, &rm.ImagePrepare.MinVMID, &rm.ImagePrepare.MaxVMID,
		&rm.GuestProvision.TemplatePool, &rm.GuestProvision.MinVMID, &rm.GuestProvision.MaxVMID, &guestStorages, &guestBridges); err != nil {
		return PveRemote{}, err
	}
	if storages != "" {
		rm.ImagePrepare.Storages = strings.Split(storages, ",")
	}
	if guestStorages != "" {
		rm.GuestProvision.Storages = strings.Split(guestStorages, ",")
	}
	if guestBridges != "" {
		rm.GuestProvision.Bridges = strings.Split(guestBridges, ",")
	}
	rm.Kind = pvecontract.Kind(kind)
	rm.TrustPinKind = pinKind
	rm.TrustGeneration = uint64(gen)
	rm.CreatedAt = time.Unix(created, 0)
	rm.UpdatedAt = time.Unix(up, 0)
	if blockedAt.Valid {
		at := time.Unix(blockedAt.Int64, 0)
		rm.BlockedAt = &at
		rm.BlockedBy = blockedBy.String
		rm.BlockedReason = blockedReason.String
	}
	if removedAt.Valid {
		at := time.Unix(removedAt.Int64, 0)
		rm.RemovedAt = &at
	}
	return rm, nil
}

func (db *DB) loadPveEndpoints(tx *sql.Tx, rm *PveRemote) error {
	rows, err := tx.Query(`SELECT host, port FROM pve_remote_endpoints WHERE remote_id = ? ORDER BY seq`, rm.RemoteID)
	if err != nil {
		return fmt.Errorf("executordb: pve remote endpoints: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var ep pvecontract.Endpoint
		if err := rows.Scan(&ep.Host, &ep.Port); err != nil {
			return fmt.Errorf("executordb: pve remote endpoints: %w", err)
		}
		rm.Endpoints = append(rm.Endpoints, ep)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("executordb: pve remote endpoints: %w", err)
	}
	return nil
}

func (db *DB) setPveEndpoints(tx *sql.Tx, remoteID string, eps []pvecontract.Endpoint) error {
	if _, err := tx.Exec(`DELETE FROM pve_remote_endpoints WHERE remote_id = ?`, remoteID); err != nil {
		return fmt.Errorf("executordb: pve remote endpoints: %w", err)
	}
	for i, ep := range eps {
		if _, err := tx.Exec(`INSERT INTO pve_remote_endpoints (remote_id, seq, host, port) VALUES (?, ?, ?, ?)`,
			remoteID, i+1, ep.Host, ep.Port); err != nil {
			return fmt.Errorf("executordb: pve remote endpoints: %w", err)
		}
	}
	return nil
}

func (db *DB) logPveChange(tx *sql.Tx, remoteID, changeType, detail, by string, at time.Time) error {
	detail = strings.ToValidUTF8(detail, "?")
	if len(detail) > maxPveChangeDetail {
		detail = detail[:maxPveChangeDetail]
	}
	if _, err := tx.Exec(`INSERT INTO pve_remote_changes (remote_id, change_type, detail, actor, at) VALUES (?, ?, ?, ?, ?)`,
		remoteID, changeType, detail, by, at.Unix()); err != nil {
		return fmt.Errorf("executordb: pve remote change: %w", err)
	}
	return nil
}

// pveRemoteStateError reports ErrRemoteNotFound or ErrRemoteState for a
// remote that is missing or not in want. It queries through the caller's
// transaction: the database runs on a single connection, so a query on
// db.sql while a transaction is open would deadlock.
func (db *DB) pveRemoteStateError(tx *sql.Tx, remoteID, want string) error {
	var state string
	err := tx.QueryRow(`SELECT state FROM pve_remotes WHERE remote_id = ?`, remoteID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: %s", ErrRemoteNotFound, remoteID)
	}
	if err != nil {
		return fmt.Errorf("executordb: pve remote state: %w", err)
	}
	return fmt.Errorf("%w: %s is %s, want %s", ErrRemoteState, remoteID, state, want)
}
