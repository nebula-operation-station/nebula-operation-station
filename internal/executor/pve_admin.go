// SPDX-License-Identifier: AGPL-3.0-or-later

// Package executor — PVE admin credential lifecycle (ADR 0006, P1-06).
//
// PveAdmin implements the local, admin-only credential lifecycle for the
// PVE remotes registered in the executor's remote registry:
//
//   - add:      probe every endpoint WITHOUT credentials, show the
//     presented certificate chain fingerprints, require the admin to type
//     the trust-identity fingerprint back, validate the presented PVE API
//     token against the pinned endpoint, envelope-encrypt the token in the
//     vault and store only the opaque ref+version in the registry.
//   - rotate:   validate the new token against the pinned endpoint first;
//     the old version stays authoritative until the new one is validated
//     and stored, then the registry switches atomically.
//   - remove:   disable the remote, revoke its dependent grants, remove
//     the vault secrets, tombstone the id — in that order.
//   - repin:    require the current pin and a typed confirmation of the
//     newly presented trust identity, then bump the trust generation.
//   - list:     metadata only; secrets never leave the vault.
//
// Secrets (token values) never appear in replies, logs, errors or audit
// records: the registry stores opaque vault refs, and every error and log
// line here carries only ids, refs, versions and fingerprints.
package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nebula-operation-station/nebula-operation-station/internal/canonical"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/pvecontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/pvetransport"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
)

// Sentinel errors of the PVE admin lifecycle.
var (
	// ErrPvePinMismatch is returned when the trust identity presented by
	// the endpoints does not equal the fingerprint the admin confirmed
	// (typed confirmation) or the pin stored in the registry.
	ErrPvePinMismatch = errors.New("executor: presented trust identity does not match the confirmed fingerprint")
	// ErrPveTokenInvalid is returned when the pinned endpoint rejects the
	// presented PVE API token (401/403). The token value is not part of
	// the error.
	ErrPveTokenInvalid = errors.New("executor: pve token rejected by the pinned endpoint")
	// ErrPveTokenFormat is returned for malformed token strings. The
	// token value is not part of the error.
	ErrPveTokenFormat = errors.New("executor: malformed pve api token (want USER@REALM!TOKENID=VALUE)")
	// ErrPveTokenRejected is returned for tokens whose profile is refused
	// by policy (password realm, built-in admin users). The token value is
	// not part of the error.
	ErrPveTokenRejected = errors.New("executor: pve token profile is not accepted")
	// ErrPvePurpose is returned for a purpose other than read|action.
	ErrPvePurpose = errors.New("executor: pve purpose must be read or action")
	// ErrPveApprovalRequired means re-pinning has no bound HIGH approval.
	ErrPveApprovalRequired = errors.New("executor: pve re-pin requires a bound HIGH approval")
	// ErrPveResponse is a sanitized failure of an authenticated request.
	ErrPveResponse = errors.New("executor: pve authenticated request failed")
	// ErrPveImageScopeInvalid is returned for a misconfigured image
	// preparation scope (no or too many storage IDs, a malformed or
	// repeated ID, neither pool nor VMID range, an inverted or out-of-range
	// VMID range). It is about the admin's input, not the token: it is
	// never ErrPveTokenRejected.
	ErrPveImageScopeInvalid = errors.New("executor: pve image preparation scope is invalid")
	// ErrPveActionTokenWithdrawn is returned when a narrowed image
	// preparation scope was stored but the existing action token did not
	// pass the new check (too many privileges, or the check could not be
	// done): the token was withdrawn like a failed rotation, never kept.
	ErrPveActionTokenWithdrawn = errors.New("executor: pve action token withdrawn: it does not fit the narrowed image preparation scope")
	// ErrPveImageOutOfScope is returned by image preparation when the
	// storage or VMID lies outside the remote's enabled scope; nothing is
	// sent to PVE.
	ErrPveImageOutOfScope = errors.New("executor: pve image preparation target is outside the enabled scope")
	// ErrPveGuestScopeInvalid is returned for a misconfigured guest
	// provisioning scope (no or malformed template pool, a missing,
	// inverted or out-of-range VMID range, no or too many storage IDs or
	// bridges, a malformed or repeated entry). It is about the admin's
	// input, not the token: it is never ErrPveTokenRejected.
	ErrPveGuestScopeInvalid = errors.New("executor: pve guest provisioning scope is invalid")
	// ErrPveGuestTokenWithdrawn is returned when a narrowed guest
	// provisioning scope was stored but the existing action token did not
	// pass the new check. It names the guest scope in its own text and
	// matches ErrPveActionTokenWithdrawn with errors.Is.
	ErrPveGuestTokenWithdrawn error = &pveWithdrawnError{msg: "executor: pve action token withdrawn: it does not fit the narrowed guest provisioning scope", parent: ErrPveActionTokenWithdrawn}
	// ErrPveTemplatePoolUnreadable is returned when an action token holds
	// VM.Clone on a /vms/<vmid> path but the members of the enabled
	// template pool could not be read (PVE's /pools/<pool> with the read
	// token). Without the membership VM.Clone on a VM is never admitted.
	ErrPveTemplatePoolUnreadable = errors.New("executor: pve template pool members could not be read; VM.Clone on a VM is not admitted")
)

// pveWithdrawnError is a withdrawal error with its own text that still
// matches its parent with errors.Is.
type pveWithdrawnError struct {
	msg    string
	parent error
}

func (e *pveWithdrawnError) Error() string { return e.msg }
func (e *pveWithdrawnError) Unwrap() error { return e.parent }

// Credential purposes of a PVE remote.
const (
	// PvePurposeRead is the token purpose for the read-only phase-1 API.
	PvePurposeRead = "read"
	// PvePurposeAction is the token purpose for the phase-2 action API.
	PvePurposeAction = "action"
)

// maxPveTokenLen bounds a PVE API token string (USER@REALM!TOKENID=VALUE).
const maxPveTokenLen = 256

const maxPveProfileBytes = canonical.MaxParametersSize

const maxPveACLPathBytes = 256

var pveTokenPattern = regexp.MustCompile(`^([A-Za-z0-9_.-]+@[A-Za-z][A-Za-z0-9_.-]*)!([A-Za-z][A-Za-z0-9_.-]*)=([A-Za-z0-9._~-]+)$`)

var pveACLPathPattern = regexp.MustCompile(`^/(?:[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)?$`)

// probeTimeout bounds the credential-free TLS probe of one endpoint.
const probeTimeout = 10 * time.Second

// PveVaultID is the deterministic vault id of one remote's credential for
// one purpose. It is opaque to the registry: the registry stores it as a
// ref and never sees the secret.
func PveVaultID(remoteID, purpose string) string {
	sum := sha256.Sum256([]byte(remoteID))
	return "pve-" + hex.EncodeToString(sum[:8]) + "-" + purpose
}

// PveProbeEndpoint is the presented chain of one probed endpoint,
// credential-free.
type PveProbeEndpoint struct {
	// Host and Port of the endpoint.
	Host string
	Port uint16
	// Leaf is the presented leaf certificate.
	Leaf *x509.Certificate
	// LeafFingerprint is the hex-encoded SHA-256 of the leaf DER.
	LeafFingerprint string
	// CA is the self-signed root of the presented chain, if any.
	CA *x509.Certificate
	// CAFingerprint is the hex-encoded SHA-256 of the CA DER, "" if none.
	CAFingerprint string
}

// PveProbeResult is the presented chain of every endpoint of a remote.
type PveProbeResult struct {
	// Endpoints is one entry per probed endpoint, in input order.
	Endpoints []PveProbeEndpoint
}

// TrustIdentity derives the trust identity of the probe for a remote kind:
// a cluster is identified by its CA (identical on every endpoint), a
// standalone by its leaf. It returns the fingerprint to confirm and pin
// and the pvetransport trust that enforces it.
func (r PveProbeResult) TrustIdentity(kind pvecontract.Kind) (string, pvetransport.Trust, error) {
	if len(r.Endpoints) == 0 {
		return "", pvetransport.Trust{}, errors.New("executor: no endpoints probed")
	}
	switch kind {
	case pvecontract.KindCluster:
		pin, ca := "", (*x509.Certificate)(nil)
		for i, ep := range r.Endpoints {
			if ep.CA == nil {
				return "", pvetransport.Trust{}, fmt.Errorf("%w (endpoint %s:%d)", ErrPveClusterNoCA, ep.Host, ep.Port)
			}
			if i == 0 {
				pin, ca = ep.CAFingerprint, ep.CA
			} else if ep.CAFingerprint != pin {
				return "", pvetransport.Trust{}, fmt.Errorf("%w: endpoints disagree on the cluster CA fingerprint", ErrPvePinMismatch)
			}
		}
		return pin, pvetransport.Trust{CA: ca}, nil
	case pvecontract.KindStandalone:
		pin, fp := "", [32]byte{}
		for i, ep := range r.Endpoints {
			if ep.Leaf == nil {
				return "", pvetransport.Trust{}, fmt.Errorf("executor: endpoint %s:%d presented no leaf certificate", ep.Host, ep.Port)
			}
			if i == 0 {
				pin, fp = ep.LeafFingerprint, pvetransport.Fingerprint(ep.Leaf)
			} else if ep.LeafFingerprint != pin {
				return "", pvetransport.Trust{}, fmt.Errorf("%w: endpoints disagree on the standalone leaf fingerprint", ErrPvePinMismatch)
			}
		}
		return pin, pvetransport.Trust{LeafFingerprint: fp}, nil
	default:
		return "", pvetransport.Trust{}, fmt.Errorf("executor: unknown pve kind %q", kind)
	}
}

// PveProbeFunc fetches the presented certificate chain of each endpoint
// without sending any credentials.
type PveProbeFunc func(ctx context.Context, endpoints []pvecontract.Endpoint) (PveProbeResult, error)

// DefaultPveProbe is the PveProbeFunc used when PveAdmin.Probe is nil: it
// performs a TLS handshake with each endpoint and parses the presented
// chain. No HTTP request is made, no credentials are sent, and no trust
// is established — trust is created only when the admin confirms the
// fingerprint out of band.
func DefaultPveProbe(ctx context.Context, endpoints []pvecontract.Endpoint) (PveProbeResult, error) {
	if len(endpoints) == 0 {
		return PveProbeResult{}, pvetransport.ErrNoEndpoints
	}
	res := PveProbeResult{}
	for _, ep := range endpoints {
		certs, err := fetchPresentedChain(ctx, ep.Host, ep.Port)
		if err != nil {
			return PveProbeResult{}, fmt.Errorf("executor: probe pve endpoint %s:%d: %w", ep.Host, ep.Port, err)
		}
		info := PveProbeEndpoint{Host: ep.Host, Port: ep.Port, Leaf: certs[0]}
		leafFP := pvetransport.Fingerprint(certs[0])
		info.LeafFingerprint = hex.EncodeToString(leafFP[:])
		for i := len(certs) - 1; i >= 0; i-- {
			if bytes.Equal(certs[i].RawIssuer, certs[i].RawSubject) {
				info.CA = certs[i]
				caFP := pvetransport.Fingerprint(certs[i])
				info.CAFingerprint = hex.EncodeToString(caFP[:])
				break
			}
		}
		res.Endpoints = append(res.Endpoints, info)
	}
	return res, nil
}

// fetchPresentedChain dials host:port and returns the certificates the
// server presented. The handshake skips verification on purpose: this is
// the credential-free fetch step of pinning, and the admin confirms the
// fingerprint afterwards.
func fetchPresentedChain(ctx context.Context, host string, port uint16) ([]*x509.Certificate, error) {
	dialer := &net.Dialer{Timeout: probeTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true, // fetch-only; trust is the confirmed pin
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
	})
	hctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(hctx); err != nil {
		tlsConn.Close()
		return nil, err
	}
	certs := tlsConn.ConnectionState().PeerCertificates
	tlsConn.Close()
	if len(certs) == 0 {
		return nil, errors.New("no certificate presented")
	}
	return certs, nil
}

// PveTokenValidateFunc validates a presented token against the pinned
// endpoint. It must not return the token value in any error.
type PveTokenValidateFunc func(ctx context.Context, endpoints []pvecontract.Endpoint, trust pvetransport.Trust, token []byte) error

// DefaultPveTokenValidate is the PveTokenValidateFunc used when
// PveAdmin.ValidateToken is nil for a read token. It verifies the version,
// token metadata and complete effective permission tree through pinned TLS.
// Unverifiable, expired, non-separated or excessive profiles are refused.
func DefaultPveTokenValidate(ctx context.Context, endpoints []pvecontract.Endpoint, trust pvetransport.Trust, token []byte) error {
	return defaultPveTokenValidate(ctx, endpoints, trust, token, PvePurposeRead, time.Now, token, PveImagePrepareScope{}, PveGuestProvisionScope{})
}

// defaultPveTokenValidate validates token for purpose; image and guest are
// the remote's enabled image preparation and guest provisioning scopes
// (zero: off), passed to the permission check of an action token.
func defaultPveTokenValidate(ctx context.Context, endpoints []pvecontract.Endpoint, trust pvetransport.Trust, token []byte, purpose string, now func() time.Time, metadataToken []byte, image PveImagePrepareScope, guest PveGuestProvisionScope) error {
	if err := validatePveTokenFormat(token); err != nil {
		return err
	}
	if purpose != PvePurposeRead && purpose != PvePurposeAction {
		return ErrPvePurpose
	}
	urls := make([]*url.URL, 0, len(endpoints))
	for _, ep := range endpoints {
		u, err := pvetransport.ParseEndpoint("https://" + net.JoinHostPort(ep.Host, strconv.Itoa(int(ep.Port))))
		if err != nil {
			return fmt.Errorf("executor: pve token validate: %w", err)
		}
		urls = append(urls, u)
	}
	client, err := pvetransport.NewClient(pvetransport.Options{
		Trust:            trust,
		Endpoints:        urls,
		Auth:             func(context.Context) (string, error) { return "PVEAPIToken=" + string(token), nil },
		MaxResponseBytes: maxPveProfileBytes,
		Now:              now,
	})
	if err != nil {
		return fmt.Errorf("executor: pve token validate: %w", err)
	}
	var version struct {
		Version string `json:"version"`
	}
	if err := pveProfileGET(ctx, client, "/api2/json/version", &version); err != nil {
		return err
	}
	if version.Version == "" {
		return ErrPveTokenRejected
	}
	var permissions map[string]map[string]int
	if err := pveProfileGET(ctx, client, "/api2/json/access/permissions", &permissions); err != nil {
		return err
	}
	if err := validatePveTokenFormat(metadataToken); err != nil {
		return ErrPveTokenRejected
	}
	// The token-info endpoint's self rule does not apply to API token IDs.
	// NOSRead's Sys.Audit on / permits the full user/token metadata listing,
	// and its Pool.Audit on /pool the template pool's member list.
	metadataClient, err := pvetransport.NewClient(pvetransport.Options{Trust: trust, Endpoints: urls, Auth: func(context.Context) (string, error) { return "PVEAPIToken=" + string(metadataToken), nil }, MaxResponseBytes: maxPveProfileBytes, Now: now})
	if err != nil {
		return ErrPveResponse
	}
	// PVE lists VM.Clone propagated from the template pool on /vms/<vmid>
	// of every pool member; those paths are admitted only for members the
	// read token reports, so the list is read only when such a path occurs.
	var members map[uint32]bool
	if pveNeedsTemplateMembers(permissions, purpose, guest) {
		members, err = fetchPveTemplateMembers(ctx, metadataClient, guest.TemplatePool)
		if err != nil {
			return err
		}
	}
	// image and guest are the remote's admin-enabled scopes (pi14t, pi16);
	// zero scopes keep the baseline.
	if err := validatePvePermissions(permissions, purpose, image, guest, members); err != nil {
		return err
	}
	var users []pveProfileUser
	if err := pveProfileGET(ctx, metadataClient, "/api2/json/access/users?full=1", &users); err != nil {
		return err
	}
	return validatePveTokenMetadata(users, token, now())
}

type pveProfileUser struct {
	UserID string `json:"userid"`
	Enable *int   `json:"enable"`
	Expire *int64 `json:"expire"`
	Tokens []struct {
		TokenID string `json:"tokenid"`
		Privsep *int   `json:"privsep"`
		Expire  *int64 `json:"expire"`
	} `json:"tokens"`
}

func validatePveTokenMetadata(users []pveProfileUser, token []byte, now time.Time) error {
	parts := pveTokenPattern.FindSubmatch(token)
	foundUser, foundToken := false, false
	for _, user := range users {
		if user.UserID != string(parts[1]) {
			continue
		}
		if foundUser || (user.Enable != nil && *user.Enable != 1) || (user.Expire != nil && *user.Expire != 0 && *user.Expire <= now.Unix()) {
			return ErrPveTokenRejected
		}
		foundUser = true
		for _, meta := range user.Tokens {
			if meta.TokenID != string(parts[2]) {
				continue
			}
			if foundToken || meta.Privsep == nil || *meta.Privsep != 1 {
				return ErrPveTokenRejected
			}
			expiry := meta.Expire
			if expiry == nil {
				expiry = user.Expire
			}
			if expiry == nil || *expiry <= now.Unix() {
				return ErrPveTokenRejected
			}
			foundToken = true
		}
	}
	if !foundUser || !foundToken {
		return ErrPveTokenRejected
	}
	return nil
}

// Never wrap errors from HTTP parsing or body decoding: a peer may reflect
// the Authorization header into a status line, header, chunk or JSON value.
func pveProfileGET(ctx context.Context, client *http.Client, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://pve.invalid"+path, nil)
	if err != nil {
		return ErrPveResponse
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, pvetransport.ErrTrustMismatch) {
			return pvetransport.ErrTrustMismatch
		}
		return ErrPveResponse
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return ErrPveTokenInvalid
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return ErrPveResponse
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPveProfileBytes+1))
	if err != nil || len(raw) > maxPveProfileBytes || !utf8.Valid(raw) {
		return ErrPveResponse
	}
	if _, err := canonical.HashParameters(raw); err != nil {
		return ErrPveTokenRejected
	}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &envelope) != nil || len(envelope.Data) == 0 || bytes.Equal(envelope.Data, []byte("null")) || json.Unmarshal(envelope.Data, out) != nil {
		return ErrPveTokenRejected
	}
	return nil
}

// pveGuestAgentAuditPrivilege is the only privilege a read token may hold
// beyond the four required audit privileges (spec 06, ADR 0006).
const pveGuestAgentAuditPrivilege = "VM.GuestAgent.Audit"

// isPveVMIDPath reports whether path is exactly /vms/<vmid> with a canonical
// non-zero 32-bit VMID.
func isPveVMIDPath(path string) bool {
	vmid, ok := strings.CutPrefix(path, "/vms/")
	if !ok {
		return false
	}
	id, err := strconv.ParseUint(vmid, 10, 32)
	return err == nil && id != 0 && strconv.FormatUint(id, 10) == vmid
}

// Limits of a PveImagePrepareScope (the same as the registry's).
const (
	// MaxPveImageScopeStorages bounds the enabled storage IDs (for the
	// CLI's early check).
	MaxPveImageScopeStorages = maxPveImageScopeStorages
	// maxPveImageScopeStorages bounds the enabled storage IDs.
	maxPveImageScopeStorages = executordb.MaxPveImageStorages
	// maxPveImageScopeIDBytes bounds one storage ID or pool ID.
	maxPveImageScopeIDBytes = executordb.MaxPveImageIDBytes
)

// pveImageScopeIDPattern allowlists a storage or pool ID: one ACL path
// segment, starting with a letter or digit (so never "." or "..").
var pveImageScopeIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// pveImageStoragePrivileges are the image preparation extension's
// privileges on an enabled /storage/<id> (spec 06 v23-06-03): the image
// download (AllocateTemplate) and the disk, cloud-init drive and import
// volume of the new guest (AllocateSpace). Datastore.Allocate (deletion)
// is never part of it. Sorted.
var pveImageStoragePrivileges = []string{"Datastore.AllocateSpace", "Datastore.AllocateTemplate"}

// pveImageVMPrivileges are the image preparation extension's privileges on
// the enabled template pool /pool/<pool> or an enabled /vms/<vmid> (spec 06
// v23-06-03), derived from the write calls of pve.image.prepare
// (pveapi.Writer.CreateImageVM and ConvertToTemplate): VM.Allocate (create,
// template conversion), VM.Config.CPU (cores), VM.Config.Memory (memory),
// VM.Config.Disk (scsi0, ide2 cloud-init drive, boot), VM.Config.HWType
// (ostype, scsihw, vga, serial0 socket) and VM.Config.Options (name,
// agent). Sorted.
var pveImageVMPrivileges = []string{"VM.Allocate", "VM.Config.CPU", "VM.Config.Disk", "VM.Config.HWType", "VM.Config.Memory", "VM.Config.Options"}

// PveImagePrepareScope is the enabled scope of the PVE action token's
// image preparation extension (spec 06 v23-06-03). The zero value means
// disabled: the action token check is then exactly the baseline. When
// enabled, Storages must be non-empty and at least one of Pool or the VMID
// range [MinVMID, MaxVMID] must be set; any other shape is
// ErrPveImageScopeInvalid. The VMID range is 32-bit, the same range as
// the /vms/<vmid> path check (isPveVMIDPath).
type PveImagePrepareScope struct {
	// Storages are the storage IDs whose /storage/<id> may carry the
	// extension's datastore privileges.
	Storages []string
	// Pool is the template pool whose /pool/<pool> may carry the
	// extension's VM privileges; empty means none.
	Pool string
	// MinVMID and MaxVMID bound the /vms/<vmid> paths that may carry the
	// extension's VM privileges (inclusive); both zero means none.
	MinVMID, MaxVMID uint32
}

// NewPveImagePrepareScope builds a scope from admin input (CLI, RPC). The
// VMID bounds arrive as 64-bit values and are refused with
// ErrPveImageScopeInvalid above the 32-bit range of the /vms/<vmid> path
// check; an enabled scope must also pass the shape check. All-empty input
// is the "off" scope.
func NewPveImagePrepareScope(storages []string, pool string, minVMID, maxVMID uint64) (PveImagePrepareScope, error) {
	if minVMID > math.MaxUint32 || maxVMID > math.MaxUint32 {
		return PveImagePrepareScope{}, fmt.Errorf("%w: VMID range %d-%d exceeds %d", ErrPveImageScopeInvalid, minVMID, maxVMID, uint64(math.MaxUint32))
	}
	s := PveImagePrepareScope{Storages: slices.Clone(storages), Pool: pool, MinVMID: uint32(minVMID), MaxVMID: uint32(maxVMID)}
	if !s.enabled() {
		return PveImagePrepareScope{}, nil
	}
	if err := s.validate(); err != nil {
		return PveImagePrepareScope{}, err
	}
	slices.Sort(s.Storages)
	return s, nil
}

// pveImageScopeOf is the executor form of a stored scope.
func pveImageScopeOf(s executordb.PveImagePrepare) PveImagePrepareScope {
	return PveImagePrepareScope{Storages: slices.Clone(s.Storages), Pool: s.Pool, MinVMID: s.MinVMID, MaxVMID: s.MaxVMID}
}

// registryScope is the registry form of s, storage IDs sorted; its
// String is the nonsecret audit form. (No String method on the executor
// type: test/security's read-path guard resolves calls by name inside
// this package, and a new String would capture the read path's calls.)
func (s PveImagePrepareScope) registryScope() executordb.PveImagePrepare {
	if !s.enabled() {
		return executordb.PveImagePrepare{}
	}
	storages := slices.Clone(s.Storages)
	slices.Sort(storages)
	return executordb.PveImagePrepare{Storages: storages, Pool: s.Pool, MinVMID: s.MinVMID, MaxVMID: s.MaxVMID}
}

// enabled reports whether any field of s is set.
func (s PveImagePrepareScope) enabled() bool {
	return len(s.Storages) != 0 || s.Pool != "" || s.MinVMID != 0 || s.MaxVMID != 0
}

// hasRange reports whether s has a VMID range.
func (s PveImagePrepareScope) hasRange() bool { return s.MinVMID != 0 || s.MaxVMID != 0 }

// validate checks an enabled scope's shape. A misconfigured scope is
// ErrPveImageScopeInvalid, never ErrPveTokenRejected: it says nothing
// about the token.
func (s PveImagePrepareScope) validate() error {
	if len(s.Storages) == 0 || len(s.Storages) > maxPveImageScopeStorages {
		return fmt.Errorf("%w: 1 to %d storage IDs required, got %d", ErrPveImageScopeInvalid, maxPveImageScopeStorages, len(s.Storages))
	}
	validID := func(id string) bool {
		return len(id) <= maxPveImageScopeIDBytes && pveImageScopeIDPattern.MatchString(id)
	}
	seen := make(map[string]bool, len(s.Storages))
	for _, id := range s.Storages {
		if !validID(id) || seen[id] {
			return fmt.Errorf("%w: storage ID %q is malformed or repeated", ErrPveImageScopeInvalid, id)
		}
		seen[id] = true
	}
	if s.Pool != "" && !validID(s.Pool) {
		return fmt.Errorf("%w: pool ID %q is malformed", ErrPveImageScopeInvalid, s.Pool)
	}
	if s.hasRange() && (s.MinVMID < pvecontract.MinVMID || s.MinVMID > s.MaxVMID) {
		return fmt.Errorf("%w: VMID range %d-%d (need %d <= min <= max)", ErrPveImageScopeInvalid, s.MinVMID, s.MaxVMID, pvecontract.MinVMID)
	}
	if s.Pool == "" && !s.hasRange() {
		return fmt.Errorf("%w: a template pool or a VMID range is required", ErrPveImageScopeInvalid)
	}
	return nil
}

// covers reports whether s admits everything old admits: every storage,
// the pool and the whole VMID range of old. A scope that does not cover
// the previous one narrows it, and the existing action token is checked
// again (PveAdmin.SetImagePrepare).
func (s PveImagePrepareScope) covers(old PveImagePrepareScope) bool {
	if !old.enabled() {
		return true
	}
	if !s.enabled() {
		return false
	}
	for _, id := range old.Storages {
		if !slices.Contains(s.Storages, id) {
			return false
		}
	}
	if old.Pool != "" && s.Pool != old.Pool {
		return false
	}
	if old.hasRange() && (!s.hasRange() || s.MinVMID > old.MinVMID || s.MaxVMID < old.MaxVMID) {
		return false
	}
	return true
}

// admitsVMID reports whether vmid lies in the enabled VMID range of s.
func (s PveImagePrepareScope) admitsVMID(vmid uint64) bool {
	return s.hasRange() && vmid >= uint64(s.MinVMID) && vmid <= uint64(s.MaxVMID)
}

// allows reports whether the enabled scope s admits privilege on path.
func (s PveImagePrepareScope) allows(path, privilege string) bool {
	if slices.Contains(pveImageStoragePrivileges, privilege) {
		id, ok := strings.CutPrefix(path, "/storage/")
		return ok && slices.Contains(s.Storages, id)
	}
	if !slices.Contains(pveImageVMPrivileges, privilege) {
		return false
	}
	if s.Pool != "" && path == "/pool/"+s.Pool {
		return true
	}
	// A /vms/<vmid> path is admitted only inside the VMID range, with the
	// same 32-bit parse as isPveVMIDPath. Members of the enabled pool are
	// not admitted by membership: PVE's effective permission listing
	// names /pool/<pool> and ACL paths, not the pool's members, and a
	// member outside the range stays refused (fail closed).
	if !isPveVMIDPath(path) {
		return false
	}
	id, _ := strconv.ParseUint(strings.TrimPrefix(path, "/vms/"), 10, 32)
	return s.admitsVMID(id)
}

// Limits of a PveGuestProvisionScope (the same as the registry's).
const (
	// MaxPveGuestScopeStorages bounds the target storage IDs.
	MaxPveGuestScopeStorages = executordb.MaxPveGuestStorages
	// MaxPveGuestScopeBridges bounds the bridge entries.
	MaxPveGuestScopeBridges = executordb.MaxPveGuestBridges
	// maxPveGuestScopeIDBytes bounds the pool ID, one storage ID and one
	// bridge entry.
	maxPveGuestScopeIDBytes = executordb.MaxPveGuestIDBytes
)

// pveGuestLocalZone is the SDN zone under which PVE checks SDN.Use for a
// plain Linux bridge that is not an SDN VNet: /sdn/zones/localnetwork/<bridge>.
const pveGuestLocalZone = "localnetwork"

// pveGuestCloneOnPoolPrivilege is the guest provisioning profile's only
// privilege on the template pool /pool/<pool>: cloning a template. PVE's
// effective permission listing also shows it, propagated, on /vms/<vmid>
// of each pool member; only those members are admitted besides the pool.
const pveGuestCloneOnPoolPrivilege = "VM.Clone"

// maxPveTemplatePoolMembers bounds the member list of the template pool
// read for the VM.Clone check; a longer list is refused.
const maxPveTemplatePoolMembers = 4096

// pveTemplatePoolMember is one entry of PVE's /pools/<pool> member list.
// Only guests (qemu, lxc) count; storage members are ignored.
type pveTemplatePoolMember struct {
	Type string  `json:"type"`
	VMID *uint64 `json:"vmid"`
}

// pveTemplateMembersOf checks a member list from PVE (untrusted) and
// returns the guest VMIDs. Every guest needs a VMID in
// [pvecontract.MinVMID, MaxUint32]; anything else refuses the list.
func pveTemplateMembersOf(list []pveTemplatePoolMember) (map[uint32]bool, error) {
	if len(list) > maxPveTemplatePoolMembers {
		return nil, fmt.Errorf("%w: more than %d members", ErrPveTemplatePoolUnreadable, maxPveTemplatePoolMembers)
	}
	members := make(map[uint32]bool, len(list))
	for _, m := range list {
		if m.Type != "qemu" && m.Type != "lxc" {
			continue
		}
		if m.VMID == nil || *m.VMID < pvecontract.MinVMID || *m.VMID > math.MaxUint32 {
			return nil, fmt.Errorf("%w: guest member without a valid VMID", ErrPveTemplatePoolUnreadable)
		}
		members[uint32(*m.VMID)] = true
	}
	return members, nil
}

// fetchPveTemplateMembers reads the guest members of pool through client
// (the read token). Any failure is ErrPveTemplatePoolUnreadable joined
// with the cause (a trust mismatch stays itself); the caller then refuses
// the token.
func fetchPveTemplateMembers(ctx context.Context, client *http.Client, pool string) (map[uint32]bool, error) {
	var out struct {
		Members []pveTemplatePoolMember `json:"members"`
	}
	if err := pveProfileGET(ctx, client, "/api2/json/pools/"+url.PathEscape(pool), &out); err != nil {
		if errors.Is(err, pvetransport.ErrTrustMismatch) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrPveTemplatePoolUnreadable, err)
	}
	return pveTemplateMembersOf(out.Members)
}

// pveNeedsTemplateMembers reports whether checking perms needs the member
// list of the guest scope's template pool: an action token, a valid
// enabled guest scope and VM.Clone on some /vms/<vmid>.
func pveNeedsTemplateMembers(perms map[string]map[string]int, purpose string, guest PveGuestProvisionScope) bool {
	if purpose != PvePurposeAction || !guest.enabled() || guest.validate() != nil {
		return false
	}
	for path, rights := range perms {
		if _, ok := rights[pveGuestCloneOnPoolPrivilege]; ok && isPveVMIDPath(path) {
			return true
		}
	}
	return false
}

// pveGuestVMPrivileges are the guest provisioning profile's privileges on
// /vms/<vmid> inside the enabled VMID range (maintainer decision
// 2026-12-03): creating the clone (VM.Allocate) and configuring its disk,
// CPU, memory, network and cloud-init. Sorted.
var pveGuestVMPrivileges = []string{"VM.Allocate", "VM.Config.CPU", "VM.Config.Cloudinit", "VM.Config.Disk", "VM.Config.Memory", "VM.Config.Network"}

// pveGuestStoragePrivilege is the guest provisioning profile's only
// privilege on an enabled /storage/<id>: the clone's disks.
const pveGuestStoragePrivilege = "Datastore.AllocateSpace"

// pveGuestBridgePrivilege is the guest provisioning profile's only
// privilege on an enabled bridge or VNet path /sdn/zones/<zone>/<bridge>.
const pveGuestBridgePrivilege = "SDN.Use"

// PveGuestProvisionScope is the enabled scope of the PVE action token's
// guest provisioning profile ("Gast-Provisionierung", spec 06 v23-06-03,
// maintainer decision 2026-12-03). The zero value means disabled: the
// action token check then never admits a privilege of the profile. When
// enabled, every field is required; any other shape is
// ErrPveGuestScopeInvalid. Each privilege is admitted only on its own
// target: VM.Clone on /pool/<TemplatePool> (and, as PVE propagates it,
// on /vms/<vmid> of the pool's guest members), the VM privileges on
// /vms/<vmid> inside [MinVMID, MaxVMID], Datastore.AllocateSpace on
// /storage/<id> of Storages, SDN.Use on the path of a Bridges entry.
type PveGuestProvisionScope struct {
	// TemplatePool is the pool of the templates that may be cloned.
	TemplatePool string
	// MinVMID and MaxVMID bound the VMIDs of new guests (inclusive).
	MinVMID, MaxVMID uint32
	// Storages are the target storage IDs.
	Storages []string
	// Bridges are the allowed bridge entries: "<bridge>" for a Linux bridge
	// (/sdn/zones/localnetwork/<bridge>) or "<zone>/<vnet>" for an SDN VNet
	// (/sdn/zones/<zone>/<vnet>).
	Bridges []string
}

// NewPveGuestProvisionScope builds a scope from admin input (CLI, RPC).
// The VMID bounds arrive as 64-bit values and are refused with
// ErrPveGuestScopeInvalid above the 32-bit range of the /vms/<vmid> path
// check; an enabled scope must also pass the shape check. All-empty input
// is the "off" scope.
func NewPveGuestProvisionScope(pool string, minVMID, maxVMID uint64, storages, bridges []string) (PveGuestProvisionScope, error) {
	if minVMID > math.MaxUint32 || maxVMID > math.MaxUint32 {
		return PveGuestProvisionScope{}, fmt.Errorf("%w: VMID range %d-%d exceeds %d", ErrPveGuestScopeInvalid, minVMID, maxVMID, uint64(math.MaxUint32))
	}
	s := PveGuestProvisionScope{TemplatePool: pool, MinVMID: uint32(minVMID), MaxVMID: uint32(maxVMID), Storages: slices.Clone(storages), Bridges: slices.Clone(bridges)}
	if !s.enabled() {
		return PveGuestProvisionScope{}, nil
	}
	if err := s.validate(); err != nil {
		return PveGuestProvisionScope{}, err
	}
	slices.Sort(s.Storages)
	slices.Sort(s.Bridges)
	return s, nil
}

// pveGuestScopeOf is the executor form of a stored scope.
func pveGuestScopeOf(s executordb.PveGuestProvision) PveGuestProvisionScope {
	return PveGuestProvisionScope{TemplatePool: s.TemplatePool, MinVMID: s.MinVMID, MaxVMID: s.MaxVMID, Storages: slices.Clone(s.Storages), Bridges: slices.Clone(s.Bridges)}
}

// registryGuest is the registry form of s, lists sorted; its String is the
// nonsecret audit form (no String method here, see registryScope).
func (s PveGuestProvisionScope) registryGuest() executordb.PveGuestProvision {
	if !s.enabled() {
		return executordb.PveGuestProvision{}
	}
	storages, bridges := slices.Clone(s.Storages), slices.Clone(s.Bridges)
	slices.Sort(storages)
	slices.Sort(bridges)
	return executordb.PveGuestProvision{TemplatePool: s.TemplatePool, MinVMID: s.MinVMID, MaxVMID: s.MaxVMID, Storages: storages, Bridges: bridges}
}

// enabled reports whether any field of s is set.
func (s PveGuestProvisionScope) enabled() bool {
	return s.TemplatePool != "" || s.MinVMID != 0 || s.MaxVMID != 0 || len(s.Storages) != 0 || len(s.Bridges) != 0
}

// pveGuestBridgePath is the ACL path of a well-formed bridge entry.
func pveGuestBridgePath(entry string) string {
	zone, bridge, ok := strings.Cut(entry, "/")
	if !ok {
		zone, bridge = pveGuestLocalZone, entry
	}
	return "/sdn/zones/" + zone + "/" + bridge
}

// validate checks an enabled scope's shape. A misconfigured scope is
// ErrPveGuestScopeInvalid, never ErrPveTokenRejected.
func (s PveGuestProvisionScope) validate() error {
	validID := func(id string) bool {
		return len(id) <= maxPveGuestScopeIDBytes && pveImageScopeIDPattern.MatchString(id)
	}
	if !validID(s.TemplatePool) {
		return fmt.Errorf("%w: template pool %q is malformed or missing", ErrPveGuestScopeInvalid, s.TemplatePool)
	}
	if s.MinVMID < pvecontract.MinVMID || s.MinVMID > s.MaxVMID {
		return fmt.Errorf("%w: VMID range %d-%d (need %d <= min <= max)", ErrPveGuestScopeInvalid, s.MinVMID, s.MaxVMID, pvecontract.MinVMID)
	}
	if len(s.Storages) == 0 || len(s.Storages) > MaxPveGuestScopeStorages {
		return fmt.Errorf("%w: 1 to %d storage IDs required, got %d", ErrPveGuestScopeInvalid, MaxPveGuestScopeStorages, len(s.Storages))
	}
	seen := make(map[string]bool, len(s.Storages)+len(s.Bridges))
	for _, id := range s.Storages {
		if !validID(id) || seen[id] {
			return fmt.Errorf("%w: storage ID %q is malformed or repeated", ErrPveGuestScopeInvalid, id)
		}
		seen[id] = true
	}
	if len(s.Bridges) == 0 || len(s.Bridges) > MaxPveGuestScopeBridges {
		return fmt.Errorf("%w: 1 to %d bridges required, got %d", ErrPveGuestScopeInvalid, MaxPveGuestScopeBridges, len(s.Bridges))
	}
	clear(seen)
	for _, entry := range s.Bridges {
		zone, bridge, hasZone := strings.Cut(entry, "/")
		ok := len(entry) <= maxPveGuestScopeIDBytes && validID(zone) && (!hasZone || validID(bridge))
		if !ok || seen[pveGuestBridgePath(entry)] {
			return fmt.Errorf("%w: bridge %q is malformed or repeated (want BRIDGE or ZONE/VNET)", ErrPveGuestScopeInvalid, entry)
		}
		seen[pveGuestBridgePath(entry)] = true
	}
	return nil
}

// covers reports whether s admits everything old admits: the same
// template pool, the whole VMID range, every storage and every bridge of
// old. A scope that does not cover the previous one narrows it, and the
// existing action token is checked again (PveAdmin.SetGuestProvision).
func (s PveGuestProvisionScope) covers(old PveGuestProvisionScope) bool {
	if !old.enabled() {
		return true
	}
	if !s.enabled() || s.TemplatePool != old.TemplatePool || s.MinVMID > old.MinVMID || s.MaxVMID < old.MaxVMID {
		return false
	}
	for _, id := range old.Storages {
		if !slices.Contains(s.Storages, id) {
			return false
		}
	}
	for _, b := range old.Bridges {
		if !slices.Contains(s.Bridges, b) {
			return false
		}
	}
	return true
}

// allows reports whether the enabled scope s admits privilege on path:
// each privilege only on its own target, compared exactly. members are
// the guest VMIDs of s.TemplatePool as PVE reports them (nil: unknown);
// VM.Clone on /vms/<vmid> is admitted only for one of them.
func (s PveGuestProvisionScope) allows(path, privilege string, members map[uint32]bool) bool {
	switch {
	case privilege == pveGuestCloneOnPoolPrivilege:
		if path == "/pool/"+s.TemplatePool {
			return true
		}
		if !isPveVMIDPath(path) {
			return false
		}
		id, _ := strconv.ParseUint(strings.TrimPrefix(path, "/vms/"), 10, 32)
		return members[uint32(id)]
	case slices.Contains(pveGuestVMPrivileges, privilege):
		// Same 32-bit parse as isPveVMIDPath; pool members are not
		// admitted by membership.
		if !isPveVMIDPath(path) {
			return false
		}
		id, _ := strconv.ParseUint(strings.TrimPrefix(path, "/vms/"), 10, 32)
		return id >= uint64(s.MinVMID) && id <= uint64(s.MaxVMID)
	case privilege == pveGuestStoragePrivilege:
		id, ok := strings.CutPrefix(path, "/storage/")
		return ok && slices.Contains(s.Storages, id)
	case privilege == pveGuestBridgePrivilege:
		for _, entry := range s.Bridges {
			if path == pveGuestBridgePath(entry) {
				return true
			}
		}
	}
	return false
}

// validatePvePermissions checks a token's effective permission tree
// against its purpose's profile (spec 06 v23-06-03). image is the enabled
// image preparation scope of an action token, guest its enabled guest
// provisioning scope; zero values keep the action check to the baseline,
// so every privilege of a profile that is not enabled refuses the token,
// and so does every privilege of an enabled profile outside its own
// target. members are the guest VMIDs of guest's template pool from PVE
// (nil: unknown, then VM.Clone on any /vms/<vmid> refuses the token). All
// three are ignored for a read token.
func validatePvePermissions(perms map[string]map[string]int, purpose string, image PveImagePrepareScope, guest PveGuestProvisionScope, members map[uint32]bool) error {
	read := map[string]string{"Sys.Audit": "/", "VM.Audit": "/vms", "Datastore.Audit": "/storage", "Pool.Audit": "/pool"}
	if len(perms) == 0 {
		return ErrPveTokenRejected
	}
	imageOn := purpose == PvePurposeAction && image.enabled()
	if imageOn {
		if err := image.validate(); err != nil {
			return err
		}
	}
	guestOn := purpose == PvePurposeAction && guest.enabled()
	if guestOn {
		if err := guest.validate(); err != nil {
			return err
		}
	}
	action := false
	for path, rights := range perms {
		if len(path) > maxPveACLPathBytes || !pveACLPathPattern.MatchString(path) || strings.Contains(path, "/../") || strings.HasSuffix(path, "/..") || strings.Contains(path, "/./") || strings.HasSuffix(path, "/.") {
			return ErrPveTokenRejected
		}
		if len(rights) == 0 {
			continue
		}
		for privilege, propagate := range rights {
			if propagate != 0 && propagate != 1 {
				return ErrPveTokenRejected
			}
			if purpose == PvePurposeRead {
				if privilege == pveGuestAgentAuditPrivilege {
					// Optional PVE 9 informational guest-agent extension
					// (spec 06, ADR 0006): only on /vms or one /vms/<vmid>.
					// PVE 8's broader VM.Monitor stays rejected below.
					if path != "/vms" && !isPveVMIDPath(path) {
						return ErrPveTokenRejected
					}
					continue
				}
				base, ok := read[privilege]
				if !ok || !(path == base || (base == "/" && strings.HasPrefix(path, "/")) || strings.HasPrefix(path, base+"/")) {
					return ErrPveTokenRejected
				}
			} else {
				if privilege == "VM.PowerMgmt" && isPveVMIDPath(path) {
					action = true
					continue
				}
				// Image preparation extension and guest provisioning
				// profile: each only when enabled and only its
				// privileges on exactly its paths.
				if imageOn && image.allows(path, privilege) {
					continue
				}
				if guestOn && guest.allows(path, privilege, members) {
					continue
				}
				return ErrPveTokenRejected
			}
		}
	}
	if purpose == PvePurposeRead {
		for privilege, path := range read {
			if perms[path][privilege] != 1 {
				return ErrPveTokenRejected
			}
		}
	} else if !action {
		return ErrPveTokenRejected
	}
	return nil
}

// validatePveTokenFormat checks the shape of a PVE API token and the
// profile policy (password realm and built-in admin users are refused).
// The token value never appears in the returned error.
func validatePveTokenFormat(token []byte) error {
	if len(token) == 0 || len(token) > maxPveTokenLen {
		return ErrPveTokenFormat
	}
	parts := pveTokenPattern.FindSubmatch(token)
	if parts == nil {
		return ErrPveTokenFormat
	}
	user := string(parts[1])
	switch {
	case strings.HasSuffix(user, "@pam"):
		return fmt.Errorf("%w: password-realm user is refused", ErrPveTokenRejected)
	case strings.HasPrefix(user, "Administrator@") || strings.HasPrefix(user, "PVEVMAdmin@"):
		return fmt.Errorf("%w: built-in admin user is refused", ErrPveTokenRejected)
	}
	return nil
}

// PveAdmin implements the admin-only PVE credential lifecycle. It runs
// inside the executor; only the authenticated admin UID may reach it
// (peercred at the RPC boundary).
type PveAdmin struct {
	// DB is the executor database (remote registry, change trail).
	DB *executordb.DB
	// Vault is the executor's secret vault.
	Vault *vault.Vault
	// Probe fetches the presented chain without credentials.
	// Default: DefaultPveProbe.
	Probe PveProbeFunc
	// ValidateToken validates a token against the pinned endpoint.
	// Default: DefaultPveTokenValidate.
	ValidateToken PveTokenValidateFunc
	// TokenPermissions, if set together with ValidateToken (tests),
	// supplies a token's effective permission tree in place of PVE's
	// /access/permissions; the tree is then checked with
	// validatePvePermissions and the remote's image preparation scope,
	// exactly as the default validation does. Nil: ValidateToken alone
	// decides.
	TokenPermissions func(token []byte) (map[string]map[string]int, error)
	// TemplatePoolMembers, used only together with TokenPermissions
	// (tests), supplies the guest VMIDs of a template pool in place of
	// PVE's /pools/<pool>. Nil: the membership is unknown and VM.Clone on
	// a /vms/<vmid> path refuses the token with
	// ErrPveTemplatePoolUnreadable.
	TemplatePoolMembers func(pool string) ([]uint32, error)
	// AuthorizeRepin consumes an approval bound to the current remote,
	// old/new fingerprints, endpoints and generations. Nil refuses re-pin.
	AuthorizeRepin func(context.Context, executordb.PveRemote, PveRepin) error
	// RevokeGrants revokes the provider read grants that depend on the
	// remote's credentials or trust. Nil revokes nothing (tests); the
	// executor service wires permit.Authority.RevokeProviderGrants.
	RevokeGrants func(remoteID, reason string) error
	// TrustGate, if set, refuses a connection to a registered remote
	// whose trust is fenced (Service.pveTrustFenceGate). Token rotation
	// calls it before it opens a secret or connects. Re-pin and the probe
	// of new endpoints do not: they only fetch the presented chain
	// credential-free, and re-pin is the way out of a fenced trust.
	TrustGate func(executordb.PveRemote) error
	// TrustFailed, if set, handles a trust failure that token rotation
	// detects on a registered remote (Service.pveTrustFailed: block keyed
	// by pin and trust generation, revocation, fence when the block
	// cannot be recorded). by is the admin whose rotation detected the
	// failure; the block names them in blocked_by. Nil blocks the remote
	// directly (blockTrustFailure).
	TrustFailed func(rm executordb.PveRemote, by string) error
	// Mutations is the engine that runs this executor's PVE mutations.
	// CloseOpenJobs requires it and never closes a step of a run still
	// in flight there.
	Mutations *PveMutations
	// Now is the clock. Default: time.Now.
	Now func() time.Time
	// Log receives non-secret lifecycle events. Default: a discarding
	// logger.
	Log *slog.Logger
}

// checkDeps verifies the required dependencies.
func (a *PveAdmin) checkDeps() error {
	if err := a.checkDB(); err != nil {
		return err
	}
	if a.Vault == nil {
		return errors.New("executor: pve admin: Vault is required")
	}
	st, err := a.Vault.State()
	if err != nil {
		return fmt.Errorf("executor: pve vault state: %w", err)
	}
	if st != vault.StateUnlocked {
		return vault.ErrLocked
	}
	return nil
}

// checkDB verifies the dependencies of the metadata-only operations.
func (a *PveAdmin) checkDB() error {
	if a.DB == nil {
		return errors.New("executor: pve admin: DB is required")
	}
	return nil
}

func (a *PveAdmin) probeFn() PveProbeFunc {
	if a.Probe == nil {
		return DefaultPveProbe
	}
	return a.Probe
}

// validateTokenFn validates a token for purpose; image and guest are the
// remote's image preparation and guest provisioning scopes, which only an
// action token's check uses.
func (a *PveAdmin) validateTokenFn(purpose string, metadataToken []byte, image PveImagePrepareScope, guest PveGuestProvisionScope) PveTokenValidateFunc {
	return func(ctx context.Context, eps []pvecontract.Endpoint, trust pvetransport.Trust, token []byte) error {
		if err := a.checkDeps(); err != nil {
			return err
		}
		if a.ValidateToken != nil {
			if err := a.ValidateToken(ctx, eps, trust, token); err != nil {
				return err
			}
			if a.TokenPermissions == nil {
				return nil
			}
			perms, err := a.TokenPermissions(token)
			if err != nil {
				return err
			}
			var members map[uint32]bool
			if pveNeedsTemplateMembers(perms, purpose, guest) {
				if a.TemplatePoolMembers == nil {
					return ErrPveTemplatePoolUnreadable
				}
				list, err := a.TemplatePoolMembers(guest.TemplatePool)
				if err != nil {
					return fmt.Errorf("%w: %w", ErrPveTemplatePoolUnreadable, err)
				}
				members = make(map[uint32]bool, len(list))
				for _, id := range list {
					members[id] = true
				}
			}
			return validatePvePermissions(perms, purpose, image, guest, members)
		}
		now := a.Now
		if now == nil {
			now = time.Now
		}
		return defaultPveTokenValidate(ctx, eps, trust, token, purpose, now, metadataToken, image, guest)
	}
}

func (a *PveAdmin) revoke(remoteID, reason string) error {
	if a.RevokeGrants == nil {
		return nil
	}
	return a.RevokeGrants(remoteID, reason)
}

func (a *PveAdmin) log() *slog.Logger {
	if a.Log == nil {
		return slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return a.Log
}

// compensateVault removes a vault secret that this call just stored, but
// only if the stored version is still current, so a failed registry write
// leaves no orphaned secret and never deletes a newer version.
func (a *PveAdmin) compensateVault(id string, version int64) {
	infos, err := a.Vault.List()
	if err != nil {
		return
	}
	for _, info := range infos {
		if info.ID == id && info.Version == version {
			_ = a.Vault.Delete(id)
			return
		}
	}
}

// PveAddRemote carries one `pve remote add` request.
type PveAddRemote struct {
	// RemoteID is the new remote id.
	RemoteID string
	// Name is the optional label.
	Name string
	// Kind is cluster or standalone.
	Kind pvecontract.Kind
	// Endpoints is the endpoint set.
	Endpoints []pvecontract.Endpoint
	// ConfirmedPin is the trust-identity fingerprint the admin typed back
	// after out-of-band comparison. It must equal the presented identity.
	ConfirmedPin string
	// ReadToken is the PVE API token for the read purpose (required).
	ReadToken []byte
	// ActionToken is the optional PVE API token for the action purpose.
	ActionToken []byte
	// CAPEM is the optional admin-supplied cluster CA (PEM), copied out of
	// band from /etc/pve/pve-root-ca.pem. Cluster only. Its fingerprint
	// is the trust identity the admin confirms; it is kept in the vault.
	CAPEM []byte
	// ImagePrepare is the optional image preparation scope of the action
	// token (spec 06 v23-06-03); the zero value keeps it off.
	ImagePrepare PveImagePrepareScope
	// By is the authenticated admin identity. The RPC layer sets it from
	// peercred and ignores any client-supplied value.
	By string
}

// AddRemote registers a new PVE remote: it probes the endpoints without
// credentials, requires the confirmed pin to equal the presented trust
// identity, validates the token(s) against the pinned endpoint, stores
// the secrets in the vault and the opaque refs in the registry.
func (a *PveAdmin) AddRemote(ctx context.Context, in PveAddRemote) (executordb.PveRemote, error) {
	if err := a.checkDeps(); err != nil {
		return executordb.PveRemote{}, err
	}
	if len(in.ReadToken) == 0 {
		return executordb.PveRemote{}, errors.New("executor: pve add remote: the read token is required")
	}
	// A misconfigured scope is refused before anything else happens.
	if in.ImagePrepare.enabled() {
		if err := in.ImagePrepare.validate(); err != nil {
			return executordb.PveRemote{}, err
		}
	}
	remote, err := pvecontract.ValidateRemote(pvecontract.Remote{
		RemoteID:        in.RemoteID,
		Name:            in.Name,
		Kind:            in.Kind,
		Endpoints:       in.Endpoints,
		TrustPin:        in.ConfirmedPin,
		TrustGeneration: 1,
	})
	if err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve add remote: %w", err)
	}
	if old, ok, err := a.DB.GetRemote(remote.RemoteID); err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve add remote: %w", err)
	} else if ok && old.State != executordb.StateRemoved {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve add remote: %w", executordb.ErrRemoteExists)
	}
	// Refuse the token profile before touching the network: password-realm
	// and built-in admin tokens are never accepted, whatever the endpoint.
	if err := validatePveTokenFormat(in.ReadToken); err != nil {
		return executordb.PveRemote{}, err
	}
	if len(in.ActionToken) > 0 {
		if err := validatePveTokenFormat(in.ActionToken); err != nil {
			return executordb.PveRemote{}, err
		}
	}
	if len(in.ActionToken) > 0 && bytes.Equal(pveTokenPattern.FindSubmatch(in.ReadToken)[1], pveTokenPattern.FindSubmatch(in.ActionToken)[1]) {
		return executordb.PveRemote{}, ErrPveTokenRejected
	}
	ca, err := a.suppliedCA(in.CAPEM)
	if err != nil {
		return executordb.PveRemote{}, err
	}
	res, err := a.probeFn()(ctx, remote.Endpoints)
	if err != nil {
		return executordb.PveRemote{}, err
	}
	pin, trust, err := res.TrustIdentityWithCA(remote.Kind, ca, a.now())
	if err != nil {
		return executordb.PveRemote{}, err
	}
	if pin != remote.TrustPin {
		return executordb.PveRemote{}, fmt.Errorf("%w: presented %s, confirmed %s", ErrPvePinMismatch, pin, remote.TrustPin)
	}
	if err := a.validateTokenFn(PvePurposeRead, in.ReadToken, PveImagePrepareScope{}, PveGuestProvisionScope{})(ctx, remote.Endpoints, trust, in.ReadToken); err != nil {
		return executordb.PveRemote{}, err
	}
	// The supplied CA is the pinned trust of every later connection: keep
	// it with the remote's secrets, removed again if the add fails.
	compensateCA := func() {}
	if ca != nil {
		undo, err := a.storeClusterCA(remote.RemoteID, pin, ca, in.By)
		if err != nil {
			return executordb.PveRemote{}, fmt.Errorf("executor: pve add remote: %w", err)
		}
		compensateCA = undo
	}
	readID := PveVaultID(remote.RemoteID, PvePurposeRead)
	readVersion, err := a.Vault.Put(readID, in.ReadToken, in.By)
	if err != nil {
		compensateCA()
		return executordb.PveRemote{}, fmt.Errorf("executor: pve add remote: store read token: %w", err)
	}
	creds := executordb.PveRemoteCredentials{ReadRef: readID, ReadVersion: readVersion}
	if len(in.ActionToken) > 0 {
		if err := validatePveTokenFormat(in.ActionToken); err != nil {
			a.compensateVault(readID, readVersion)
			compensateCA()
			return executordb.PveRemote{}, err
		}
		// A new remote has guest provisioning off (it is only enabled on
		// an existing remote, SetGuestProvision): baseline plus image.
		if err := a.validateTokenFn(PvePurposeAction, in.ReadToken, in.ImagePrepare, PveGuestProvisionScope{})(ctx, remote.Endpoints, trust, in.ActionToken); err != nil {
			a.compensateVault(readID, readVersion)
			compensateCA()
			return executordb.PveRemote{}, err
		}
		actionID := PveVaultID(remote.RemoteID, PvePurposeAction)
		actionVersion, err := a.Vault.Put(actionID, in.ActionToken, in.By)
		if err != nil {
			a.compensateVault(readID, readVersion)
			compensateCA()
			return executordb.PveRemote{}, fmt.Errorf("executor: pve add remote: store action token: %w", err)
		}
		creds.ActionRef, creds.ActionVersion = actionID, actionVersion
	}
	rm, err := a.DB.AddRemoteWithImagePrepare(remote, creds, in.ImagePrepare.registryScope(), in.By)
	if err != nil {
		a.compensateVault(readID, readVersion)
		if creds.ActionRef != "" {
			a.compensateVault(creds.ActionRef, creds.ActionVersion)
		}
		compensateCA()
		return executordb.PveRemote{}, fmt.Errorf("executor: pve add remote: %w", err)
	}
	a.log().Info("pve remote added",
		"remote", rm.RemoteID, "pin", pin, "gen", rm.TrustGeneration,
		"read", fmt.Sprintf("%s@%d", readID, readVersion))
	if rm.ImagePrepare.Enabled() {
		a.auditImagePrepare(rm.RemoteID, in.By, executordb.PveImagePrepare{}, rm.ImagePrepare, actionTokenState(rm, "checked"))
	}
	return rm, nil
}

// PveRotateToken carries one `pve remote rotate-token` request.
type PveRotateToken struct {
	// RemoteID is the remote to rotate.
	RemoteID string
	// Purpose is read or action.
	Purpose string
	// Token is the new PVE API token.
	Token []byte
	// By is the authenticated admin identity.
	By string
}

// RotateToken replaces one purpose's token. The new token is validated
// against the pinned endpoint before anything changes; the old version
// stays authoritative in the registry until the new one is stored, then
// the registry switches atomically. Dependent grants bound to the old
// version are revoked afterwards.
func (a *PveAdmin) RotateToken(ctx context.Context, in PveRotateToken) (executordb.PveRemote, error) {
	if err := a.checkDeps(); err != nil {
		return executordb.PveRemote{}, err
	}
	if in.Purpose != PvePurposeRead && in.Purpose != PvePurposeAction {
		return executordb.PveRemote{}, ErrPvePurpose
	}
	if len(in.Token) == 0 {
		return executordb.PveRemote{}, errors.New("executor: pve rotate token: the token is required")
	}
	if err := validatePveTokenFormat(in.Token); err != nil {
		return executordb.PveRemote{}, err
	}
	rm, ok, err := a.DB.GetRemote(in.RemoteID)
	if err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve rotate token: %w", err)
	}
	if !ok {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve rotate token: %w: %s", executordb.ErrRemoteNotFound, in.RemoteID)
	}
	if rm.State != executordb.StateActive {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve rotate token: %w: %s is %s", executordb.ErrRemoteState, in.RemoteID, rm.State)
	}
	if a.TrustGate != nil {
		if err := a.TrustGate(rm); err != nil {
			return executordb.PveRemote{}, fmt.Errorf("executor: pve rotate token: %w", err)
		}
	}
	metadataToken := in.Token
	otherRef := rm.Credentials.ActionRef
	if in.Purpose == PvePurposeAction {
		otherRef = rm.Credentials.ReadRef
	}
	if otherRef != "" {
		other, err := a.Vault.Open(otherRef)
		if err != nil {
			return executordb.PveRemote{}, err
		}
		defer clear(other)
		if validatePveTokenFormat(other) != nil || bytes.Equal(pveTokenPattern.FindSubmatch(in.Token)[1], pveTokenPattern.FindSubmatch(other)[1]) {
			return executordb.PveRemote{}, ErrPveTokenRejected
		}
		if in.Purpose == PvePurposeAction {
			metadataToken = other
		}
	}
	trust, err := a.pinnedTrust(ctx, rm, in.By, "pve rotate token")
	if err != nil {
		return executordb.PveRemote{}, err
	}
	// The action token is checked against the remote's enabled image
	// preparation and guest provisioning scopes (zero: off); a read token
	// ignores them.
	image, guest := PveImagePrepareScope{}, PveGuestProvisionScope{}
	if in.Purpose == PvePurposeAction {
		image, guest = pveImageScopeOf(rm.ImagePrepare), pveGuestScopeOf(rm.GuestProvision)
	}
	if err := a.validateTokenFn(in.Purpose, metadataToken, image, guest)(ctx, rm.Endpoints, trust, in.Token); err != nil {
		if errors.Is(err, pvetransport.ErrTrustMismatch) {
			return executordb.PveRemote{}, a.rotateTrustFailure(rm, in.By, pvetransport.ErrTrustMismatch)
		}
		return executordb.PveRemote{}, err
	}
	id := PveVaultID(in.RemoteID, in.Purpose)
	var rotated executordb.PveRemote
	version, err := a.Vault.PutWithCommit(id, in.Token, in.By, func(secret executordb.VaultSecret) error {
		var err error
		rotated, err = a.DB.RotateRemoteSecret(rm, in.Purpose, secret, in.By)
		return err
	})
	if err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve rotate token: store token: %w", err)
	}
	rm = rotated
	if err := a.revoke(in.RemoteID, "pve credential rotation: "+in.Purpose+" token version "+strconv.FormatInt(version, 10)); err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve rotate token: revoke grants: %w", err)
	}
	a.log().Info("pve token rotated", "remote", in.RemoteID, "purpose", in.Purpose, "ref", id, "version", version)
	return rm, nil
}

// pinnedTrust probes rm's endpoints credential-free and returns the trust
// of its current pin, for a connection that sends a token (rotation, the
// re-check of a narrowed image preparation scope). op names the operation
// in errors. A trust failure blocks the remote through rotateTrustFailure,
// in the name of by.
func (a *PveAdmin) pinnedTrust(ctx context.Context, rm executordb.PveRemote, by, op string) (pvetransport.Trust, error) {
	res, err := a.probeFn()(ctx, rm.Endpoints)
	if err != nil {
		if errors.Is(err, pvetransport.ErrTrustMismatch) {
			return pvetransport.Trust{}, a.rotateTrustFailure(rm, by, err)
		}
		return pvetransport.Trust{}, err
	}
	pin, trust, err := res.TrustIdentity(rm.Kind)
	if errors.Is(err, ErrPveClusterNoCA) {
		// A cluster added with a CA file: its leaf-only endpoints are
		// verified against that stored CA; nothing is sent when it cannot
		// be loaded. A missing or unusable stored CA is a local failure,
		// not a trust failure (as for read and mutation, errPveStoredCA):
		// the endpoints presented nothing different, so the remote is not
		// blocked and keeps its grants, and the admin restores the CA by
		// a re-pin to the unchanged pin, which needs it active. The cause
		// is not wrapped, so that it is not reported as a pin or CA-file
		// error.
		ca, caErr := a.StoredClusterCA(rm)
		switch {
		case errors.Is(caErr, vault.ErrLocked):
			return pvetransport.Trust{}, fmt.Errorf("executor: %s: load stored cluster CA: %w", op, caErr)
		case caErr != nil:
			return pvetransport.Trust{}, fmt.Errorf("executor: %s: %s: %w: %v", op, rm.RemoteID, errPveStoredCA, caErr)
		case ca == nil:
			return pvetransport.Trust{}, fmt.Errorf("executor: %s: %s: %w: none stored for the pin", op, rm.RemoteID, errPveStoredCA)
		}
		pin, trust, err = res.TrustIdentityWithCA(rm.Kind, ca, a.now())
	}
	if err != nil {
		return pvetransport.Trust{}, a.rotateTrustFailure(rm, by, ErrPvePinMismatch)
	}
	if pin != rm.TrustPin {
		return pvetransport.Trust{}, a.rotateTrustFailure(rm, by, ErrPvePinMismatch)
	}
	return trust, nil
}

// rotateTrustFailure handles a trust failure (cause) that token rotation
// detected on rm, through TrustFailed when set, and returns cause joined
// with the failing step of the block. Either way the block names by, the
// admin who requested the rotation, in blocked_by.
func (a *PveAdmin) rotateTrustFailure(rm executordb.PveRemote, by string, cause error) error {
	if a.TrustFailed == nil {
		return a.blockTrustFailure(rm.RemoteID, by, cause)
	}
	if err := a.TrustFailed(rm, by); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

func (a *PveAdmin) blockTrustFailure(remoteID, by string, cause error) error {
	if _, err := a.DB.BlockRemote(remoteID, "pve trust verification failed", by); err != nil {
		return fmt.Errorf("executor: persist pve trust block: %w", errors.Join(cause, err))
	}
	if err := a.revoke(remoteID, "pve trust verification failed"); err != nil {
		return fmt.Errorf("executor: revoke blocked pve authority: %w", errors.Join(cause, err))
	}
	a.log().Warn("pve remote blocked", "remote", remoteID, "reason", "trust verification failed")
	return cause
}

// PveSetSite records where a remote is.
type PveSetSite struct {
	// RemoteID is the remote to mark.
	RemoteID string
	// Site is executordb.SiteOnsite or executordb.SiteOffsite.
	Site string
	// By is the authenticated admin identity.
	By string
}

// SetSite records the admin-set site marker of a remote that is not
// removed. A node reboot of an offsite remote, or of one whose site is not
// set, is refused (ADR 0006: an offsite node reboot is CRITICAL, manual
// and needs an agreed recovery path, which NOS does not provide).
func (a *PveAdmin) SetSite(ctx context.Context, in PveSetSite) (executordb.PveRemote, error) {
	if err := a.checkDB(); err != nil {
		return executordb.PveRemote{}, err
	}
	rm, err := a.DB.SetRemoteSite(in.RemoteID, in.Site, in.By)
	if err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve remote site: %w", err)
	}
	a.log().Info("audit", "kind", "pve_remote_site", "remote", in.RemoteID, "site", in.Site, "by", in.By)
	return rm, nil
}

// PveSetImagePrepare carries one `pve remote image-prepare` request.
type PveSetImagePrepare struct {
	// RemoteID is the remote to change.
	RemoteID string
	// Scope is the new image preparation scope; the zero value turns the
	// extension off.
	Scope PveImagePrepareScope
	// By is the authenticated admin identity.
	By string
}

// SetImagePrepare changes the image preparation scope of a remote that
// is not removed (spec 06 v23-06-03; only the local admin reaches it).
// Every change is audited with the admin, the remote and the old and new
// scope, never a token value.
//
// A scope that does not cover the previous one (narrowed or off) checks
// the existing action token again against the new scope. If it passes,
// the token stays. If it fails, for too many privileges or because the
// check cannot be done (remote not active, trust failure, PVE
// unreachable), the new scope is stored and the token is withdrawn like
// a failed rotation: its vault secret is removed, its registry reference
// cleared and the remote's grants revoked; the error wraps
// ErrPveActionTokenWithdrawn. It is never kept silently. A locked vault
// refuses the narrowing before anything changes.
func (a *PveAdmin) SetImagePrepare(ctx context.Context, in PveSetImagePrepare) (executordb.PveRemote, error) {
	if err := a.checkDB(); err != nil {
		return executordb.PveRemote{}, err
	}
	if in.Scope.enabled() {
		if err := in.Scope.validate(); err != nil {
			return executordb.PveRemote{}, err
		}
	}
	rm, ok, err := a.DB.GetRemote(in.RemoteID)
	if err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve image prepare: %w", err)
	}
	if !ok {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve image prepare: %w: %s", executordb.ErrRemoteNotFound, in.RemoteID)
	}
	if rm.State == executordb.StateRemoved {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve image prepare: %w: %s is removed", executordb.ErrRemoteState, in.RemoteID)
	}
	old := rm.ImagePrepare
	next := in.Scope.registryScope()
	if in.Scope.covers(pveImageScopeOf(old)) || rm.Credentials.ActionRef == "" {
		// Widened, unchanged or without an action token: nothing to check.
		out, err := a.DB.SetRemoteImagePrepare(rm, next, false, in.By)
		if err != nil {
			return executordb.PveRemote{}, fmt.Errorf("executor: pve image prepare: %w", err)
		}
		if !old.Equal(out.ImagePrepare) {
			a.auditImagePrepare(rm.RemoteID, in.By, old, out.ImagePrepare, actionTokenState(out, "kept"))
		}
		return out, nil
	}
	if err := a.checkDeps(); err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve image prepare: %w", err)
	}
	cause := a.recheckActionToken(ctx, rm, in.Scope, pveGuestScopeOf(rm.GuestProvision), in.By)
	if cause == nil {
		out, err := a.DB.SetRemoteImagePrepare(rm, next, false, in.By)
		if err != nil {
			return executordb.PveRemote{}, fmt.Errorf("executor: pve image prepare: %w", err)
		}
		a.auditImagePrepare(rm.RemoteID, in.By, old, out.ImagePrepare, "rechecked")
		return out, nil
	}
	if errors.Is(cause, vault.ErrLocked) {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve image prepare: %w", cause)
	}
	// The token does not fit the narrowed scope, or that cannot be shown:
	// withdraw it. The secret goes first, so a failed registry write
	// leaves a reference that fails closed and a retry withdraws again.
	if err := a.Vault.Delete(rm.Credentials.ActionRef); err != nil && !errors.Is(err, vault.ErrNotFound) {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve image prepare: withdraw action token: %w", err)
	}
	// The trust check may have blocked the remote meanwhile; that changes
	// neither pin, credentials nor scope, so rm is still the expected
	// state.
	out, err := a.DB.SetRemoteImagePrepare(rm, next, true, in.By)
	if err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve image prepare: withdraw action token: %w", err)
	}
	a.auditImagePrepare(rm.RemoteID, in.By, old, out.ImagePrepare, "withdrawn")
	if err := a.revoke(rm.RemoteID, "pve image prepare scope narrowed: action token withdrawn"); err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve image prepare: revoke grants: %w", errors.Join(ErrPveActionTokenWithdrawn, err))
	}
	return out, fmt.Errorf("executor: pve image prepare: scope stored: %w: %w", ErrPveActionTokenWithdrawn, cause)
}

// recheckActionToken validates rm's stored action token against the image
// preparation scope image and the guest provisioning scope guest through
// the pinned trust, as a rotation validates a new one. Any failure,
// including a remote that is not active, is returned.
func (a *PveAdmin) recheckActionToken(ctx context.Context, rm executordb.PveRemote, image PveImagePrepareScope, guest PveGuestProvisionScope, by string) error {
	if rm.State != executordb.StateActive {
		return fmt.Errorf("%w: %s is %s", executordb.ErrRemoteState, rm.RemoteID, rm.State)
	}
	if a.TrustGate != nil {
		if err := a.TrustGate(rm); err != nil {
			return err
		}
	}
	action, err := a.Vault.Open(rm.Credentials.ActionRef)
	if err != nil {
		return err
	}
	defer clear(action)
	metadataToken := action
	if rm.Credentials.ReadRef != "" {
		read, err := a.Vault.Open(rm.Credentials.ReadRef)
		if err != nil {
			return err
		}
		defer clear(read)
		metadataToken = read
	}
	trust, err := a.pinnedTrust(ctx, rm, by, "pve action scope re-check")
	if err != nil {
		return err
	}
	if err := a.validateTokenFn(PvePurposeAction, metadataToken, image, guest)(ctx, rm.Endpoints, trust, action); err != nil {
		if errors.Is(err, pvetransport.ErrTrustMismatch) {
			return a.rotateTrustFailure(rm, by, pvetransport.ErrTrustMismatch)
		}
		return err
	}
	return nil
}

// actionTokenState is the audit word for rm's action token: none when it
// has none, else state.
func actionTokenState(rm executordb.PveRemote, state string) string {
	if rm.Credentials.ActionRef == "" {
		return "none"
	}
	return state
}

// auditImagePrepare writes the audit line of an image preparation scope
// change: admin, remote, old and new scope and what happened to the
// action token (none, checked, kept, rechecked, withdrawn). Never a token
// value.
func (a *PveAdmin) auditImagePrepare(remoteID, by string, old, next executordb.PveImagePrepare, actionToken string) {
	a.log().Info("audit", "kind", "pve_image_prepare_scope", "remote", remoteID, "by", by,
		"old", old.String(), "new", next.String(), "action_token", actionToken)
}

// PveSetGuestProvision carries one `pve remote guest-provision` request.
type PveSetGuestProvision struct {
	// RemoteID is the remote to change.
	RemoteID string
	// Scope is the new guest provisioning scope; the zero value turns the
	// profile off.
	Scope PveGuestProvisionScope
	// By is the authenticated admin identity. The RPC layer sets it from
	// peercred and ignores any client-supplied value.
	By string
}

// SetGuestProvision changes the guest provisioning scope of a remote that
// is not removed (spec 06 v23-06-03; only the local admin reaches it).
// Every change is audited with the admin, the remote and the old and new
// scope, never a token value.
//
// As for SetImagePrepare, a scope that does not cover the previous one
// (narrowed or off) checks the existing action token again, against the
// new guest scope together with the remote's current image preparation
// scope. A token that fails, or cannot be checked, is withdrawn like a
// failed rotation and the error wraps ErrPveGuestTokenWithdrawn (and so
// ErrPveActionTokenWithdrawn). A locked vault refuses the narrowing before
// anything changes.
func (a *PveAdmin) SetGuestProvision(ctx context.Context, in PveSetGuestProvision) (executordb.PveRemote, error) {
	if err := a.checkDB(); err != nil {
		return executordb.PveRemote{}, err
	}
	if in.Scope.enabled() {
		if err := in.Scope.validate(); err != nil {
			return executordb.PveRemote{}, err
		}
	}
	rm, ok, err := a.DB.GetRemote(in.RemoteID)
	if err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve guest provision: %w", err)
	}
	if !ok {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve guest provision: %w: %s", executordb.ErrRemoteNotFound, in.RemoteID)
	}
	if rm.State == executordb.StateRemoved {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve guest provision: %w: %s is removed", executordb.ErrRemoteState, in.RemoteID)
	}
	old := rm.GuestProvision
	next := in.Scope.registryGuest()
	if in.Scope.covers(pveGuestScopeOf(old)) || rm.Credentials.ActionRef == "" {
		// Widened, unchanged or without an action token: nothing to check.
		out, err := a.DB.SetRemoteGuestProvision(rm, next, false, in.By)
		if err != nil {
			return executordb.PveRemote{}, fmt.Errorf("executor: pve guest provision: %w", err)
		}
		if !old.Equal(out.GuestProvision) {
			a.auditGuestProvision(rm.RemoteID, in.By, old, out.GuestProvision, actionTokenState(out, "kept"))
		}
		return out, nil
	}
	if err := a.checkDeps(); err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve guest provision: %w", err)
	}
	cause := a.recheckActionToken(ctx, rm, pveImageScopeOf(rm.ImagePrepare), in.Scope, in.By)
	if cause == nil {
		out, err := a.DB.SetRemoteGuestProvision(rm, next, false, in.By)
		if err != nil {
			return executordb.PveRemote{}, fmt.Errorf("executor: pve guest provision: %w", err)
		}
		a.auditGuestProvision(rm.RemoteID, in.By, old, out.GuestProvision, "rechecked")
		return out, nil
	}
	if errors.Is(cause, vault.ErrLocked) {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve guest provision: %w", cause)
	}
	// The token does not fit the narrowed scope, or that cannot be shown:
	// withdraw it, secret first (see SetImagePrepare).
	if err := a.Vault.Delete(rm.Credentials.ActionRef); err != nil && !errors.Is(err, vault.ErrNotFound) {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve guest provision: withdraw action token: %w", err)
	}
	out, err := a.DB.SetRemoteGuestProvision(rm, next, true, in.By)
	if err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve guest provision: withdraw action token: %w", err)
	}
	a.auditGuestProvision(rm.RemoteID, in.By, old, out.GuestProvision, "withdrawn")
	if err := a.revoke(rm.RemoteID, "pve guest provision scope narrowed: action token withdrawn"); err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve guest provision: revoke grants: %w", errors.Join(ErrPveGuestTokenWithdrawn, err))
	}
	return out, fmt.Errorf("executor: pve guest provision: scope stored: %w: %w", ErrPveGuestTokenWithdrawn, cause)
}

// auditGuestProvision writes the audit line of a guest provisioning scope
// change: admin, remote, old and new scope and what happened to the
// action token (none, kept, rechecked, withdrawn). Never a token value.
func (a *PveAdmin) auditGuestProvision(remoteID, by string, old, next executordb.PveGuestProvision, actionToken string) {
	a.log().Info("audit", "kind", "pve_guest_provision_scope", "remote", remoteID, "by", by,
		"old", old.String(), "new", next.String(), "action_token", actionToken)
}

// PveRemove carries one `pve remote remove` request.
type PveRemove struct {
	// RemoteID is the remote to remove.
	RemoteID string
	// By is the authenticated admin identity.
	By string
}

// RemoveRemote removes a PVE remote in the mandated order: disable,
// revoke dependent grants, remove the vault secrets, tombstone the id.
// A locked vault refuses the whole operation before any side effect.
func (a *PveAdmin) RemoveRemote(ctx context.Context, in PveRemove) (executordb.PveRemote, error) {
	if err := a.checkDeps(); err != nil {
		return executordb.PveRemote{}, err
	}
	rm, ok, err := a.DB.GetRemote(in.RemoteID)
	if err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve remove remote: %w", err)
	}
	if !ok {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve remove remote: %w: %s", executordb.ErrRemoteNotFound, in.RemoteID)
	}
	if rm.State == executordb.StateRemoved {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve remove remote: %w: %s is already removed", executordb.ErrRemoteState, in.RemoteID)
	}
	if rm.Credentials.ReadRef != "" || rm.Credentials.ActionRef != "" {
		st, err := a.Vault.State()
		if err != nil {
			return executordb.PveRemote{}, fmt.Errorf("executor: pve remove remote: %w", err)
		}
		if st != vault.StateUnlocked {
			return executordb.PveRemote{}, fmt.Errorf("executor: pve remove remote: %w", vault.ErrLocked)
		}
	}
	if rm.State == executordb.StateActive {
		if _, err := a.DB.BlockRemote(in.RemoteID, "remote removed: disabling and revoking authorizations", in.By); err != nil {
			return executordb.PveRemote{}, fmt.Errorf("executor: pve remove remote: disable: %w", err)
		}
	}
	if err := a.revoke(in.RemoteID, "pve remote removed"); err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve remove remote: revoke grants: %w", err)
	}
	for _, purpose := range []string{PvePurposeRead, PvePurposeAction} {
		err := a.Vault.Delete(PveVaultID(in.RemoteID, purpose))
		if errors.Is(err, vault.ErrNotFound) {
			continue
		}
		if err != nil {
			return executordb.PveRemote{}, fmt.Errorf("executor: pve remove remote: remove vault secret: %w", err)
		}
	}
	if err := a.deleteStoredCAs(in.RemoteID, ""); err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve remove remote: %w", err)
	}
	rm, err = a.DB.RemoveRemote(in.RemoteID, in.By)
	if err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve remove remote: %w", err)
	}
	a.log().Info("pve remote removed", "remote", in.RemoteID)
	return rm, nil
}

// PveRepin carries one `pve remote repin` request.
type PveRepin struct {
	// RemoteID is the remote to re-pin.
	RemoteID string
	// OldPin is the current pin from the registry (typed by the admin).
	OldPin string
	// ConfirmedNewPin is the newly presented trust identity the admin
	// typed back after out-of-band comparison.
	ConfirmedNewPin string
	// By is the authenticated admin identity.
	By string
	// ApprovalDigest identifies the approved, single-use HIGH permit.
	ApprovalDigest string
	// CAPEM is the optional admin-supplied cluster CA (PEM) of the new
	// trust identity; see PveAddRemote.CAPEM.
	CAPEM []byte
}

// Repin re-pins a remote to the trust identity its endpoints present
// now. The admin must type the current pin and the newly presented
// fingerprint; the trust generation is bumped and the remote is
// unblocked.
func (a *PveAdmin) Repin(ctx context.Context, in PveRepin) (executordb.PveRemote, error) {
	if err := a.checkDeps(); err != nil {
		return executordb.PveRemote{}, err
	}
	rm, ok, err := a.DB.GetRemote(in.RemoteID)
	if err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve repin: %w", err)
	}
	if !ok {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve repin: %w: %s", executordb.ErrRemoteNotFound, in.RemoteID)
	}
	if rm.State == executordb.StateRemoved {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve repin: %w: %s is removed", executordb.ErrRemoteState, in.RemoteID)
	}
	if in.OldPin != rm.TrustPin {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve repin: %w: the remote is pinned to %s", executordb.ErrInvalid, rm.TrustPin)
	}
	ca, err := a.suppliedCA(in.CAPEM)
	if err != nil {
		return executordb.PveRemote{}, err
	}
	// A re-pin to the unchanged pin never changes trust: it is only
	// accepted as the restore of a missing or unusable stored cluster CA.
	restore := in.ConfirmedNewPin == rm.TrustPin
	if restore {
		if err := a.pveCheckCARestore(rm, ca); err != nil {
			return executordb.PveRemote{}, fmt.Errorf("executor: pve repin: %w", err)
		}
	}
	res, err := a.probeFn()(ctx, rm.Endpoints)
	if err != nil {
		return executordb.PveRemote{}, err
	}
	pin, _, err := res.TrustIdentityWithCA(rm.Kind, ca, a.now())
	if err != nil {
		return executordb.PveRemote{}, err
	}
	if pin != in.ConfirmedNewPin {
		return executordb.PveRemote{}, fmt.Errorf("%w: presented %s, confirmed %s", ErrPvePinMismatch, pin, in.ConfirmedNewPin)
	}
	if a.AuthorizeRepin == nil {
		return executordb.PveRemote{}, ErrPveApprovalRequired
	}
	if err := a.AuthorizeRepin(ctx, rm, in); err != nil {
		return executordb.PveRemote{}, err
	}
	if err := a.checkDeps(); err != nil {
		return executordb.PveRemote{}, err
	}
	if restore {
		return a.restoreClusterCA(rm, ca, in.By)
	}
	// The new CA is stored under the new pin before the registry switches,
	// so the current pin's CA stays intact if the switch fails; a failed
	// switch removes the new one again. Once the registry is switched, the
	// new CA is the trust of the current pin and is kept whatever fails
	// later.
	compensateCA := func() {}
	if ca != nil {
		undo, err := a.storeClusterCA(in.RemoteID, pin, ca, in.By)
		if err != nil {
			return executordb.PveRemote{}, fmt.Errorf("executor: pve repin: %w", err)
		}
		compensateCA = undo
	}
	rm, err = a.DB.RepinRemote(in.RemoteID, in.OldPin, pin, in.By)
	if err != nil {
		compensateCA()
		return executordb.PveRemote{}, fmt.Errorf("executor: pve repin: %w", err)
	}
	keep := ""
	if ca != nil {
		keep = pin
	}
	if err := a.deleteStoredCAs(in.RemoteID, keep); err != nil {
		a.log().Warn("pve repin: stale cluster CA not removed", "remote", in.RemoteID, "error", err.Error())
	}
	if err := a.revoke(in.RemoteID, "pve trust re-pin: generation "+strconv.FormatUint(rm.TrustGeneration, 10)); err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve repin: revoke grants: %w", err)
	}
	a.log().Info("pve remote re-pinned", "remote", in.RemoteID, "pin", pin, "gen", rm.TrustGeneration)
	return rm, nil
}

// restoreClusterCA stores ca, the admin-supplied CA whose fingerprint is
// rm's unchanged pin and to which every endpoint's leaf chains (checked by
// Repin), as rm's stored cluster CA. Pin, trust generation, state and
// authority stay as they are: the trust identity did not change.
func (a *PveAdmin) restoreClusterCA(rm executordb.PveRemote, ca *x509.Certificate, by string) (executordb.PveRemote, error) {
	if _, err := a.storeClusterCA(rm.RemoteID, rm.TrustPin, ca, by); err != nil {
		return executordb.PveRemote{}, fmt.Errorf("executor: pve repin: restore cluster CA: %w", err)
	}
	a.log().Info("pve cluster CA restored", "remote", rm.RemoteID, "pin", rm.TrustPin, "gen", rm.TrustGeneration)
	return rm, nil
}

// ListRemotes returns the registry metadata of every remote. Secrets
// never leave the vault: the result carries opaque refs only.
func (a *PveAdmin) ListRemotes(ctx context.Context) ([]executordb.PveRemote, error) {
	if err := a.checkDB(); err != nil {
		return nil, err
	}
	return a.DB.ListRemotes()
}
