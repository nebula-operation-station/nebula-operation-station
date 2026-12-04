// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevredact"
	"github.com/nebula-operation-station/nebula-operation-station/internal/panapi"
	"github.com/nebula-operation-station/nebula-operation-station/internal/pvetransport"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
)

// PAN-OS device reads (ADR 0010 D3, D4; ND-14 device I/O).
//
// After ReadNetDevice has authorized and spent a read (checkNetDeviceGrant,
// unchanged), readPANOS:
//
//  1. opens the device's read credential (the API key) from the executor
//     vault at exactly the version the paying lease froze;
//  2. sends one fixed, typed request (panapi request constructors: no
//     caller xpath, cmd or URL) over the pinned TLS client: leaf pin of
//     the registry row, private address re-checked at every dial, no
//     redirect, no proxy, the key in the X-PAN-KEY header only, response
//     caps before parsing, one request per device at a time;
//  3. reduces the reply to the element allowlist of the read
//     (netdevredact) before anything parses it, parses it with the ND-09
//     parser and its limits, and validates the result against
//     netdevcontract;
//  4. discards the result if the vault was locked or the device's trust,
//     credential or state changed while the request ran.
//
// Errors are fixed codes and messages without device text. A served
// certificate that does not match the pin blocks the device.

// netDevPANOSReadTimeout bounds one whole PAN-OS read of n requests: dial
// with handshake, the requests one after another, and parsing.
func netDevPANOSReadTimeout(n int) time.Duration {
	return panapi.DialTimeout + time.Duration(n)*panapi.RequestTimeout + 10*time.Second
}

// netDevPANOSPinMismatchReason is the block reason recorded when the device
// served a certificate that does not match its pin.
const netDevPANOSPinMismatchReason = "tls certificate did not match the pin on a read"

// netDevReadInFlight holds the devices with a device read in flight: one
// request per device at a time (ADR 0010 D3, D4). A second read is refused,
// not queued, before its lease is spent; the caller retries.
var netDevReadInFlight sync.Map

// SetDeviceDialer replaces the TCP dialer of the executor's outbound
// connections: the SSH transport of hosts and network devices and the
// PAN-OS read path, which take it from the same transport configuration.
// Nil restores net.Dialer. The PAN-OS client still checks the address
// before every call of the dialer. It exists for tests that must keep device
// reads off the network (a loopback or a failing dialer); call it before
// the service serves requests.
func (s *Service) SetDeviceDialer(dial func(ctx context.Context, network, address string) (net.Conn, error)) {
	s.transport.DialContext = dial
}

// acquireNetDevRead takes the device's read slot. It returns false if a
// read of the device is in flight; after true the caller must call
// releaseNetDevRead.
func acquireNetDevRead(id string) bool {
	_, busy := netDevReadInFlight.LoadOrStore(id, struct{}{})
	return !busy
}

// releaseNetDevRead frees the device's read slot.
func releaseNetDevRead(id string) {
	netDevReadInFlight.Delete(id)
}

// panosReadSpec is the fixed request, allowlist and mapping of one typed
// PAN-OS read.
type panosReadSpec struct {
	// requests are sent one after another over the same client; each
	// reply is redacted on its own.
	requests []func() (panapi.Request, error)
	view     netdevredact.PANOSView
	// parse maps the redacted replies, in request order, to the contract
	// observation datasets and the reply payload.
	parse func(bodies [][]byte) (panosResult, error)
}

// one adapts a parser of a single reply.
func one(parse func(body []byte) (panosResult, error)) func([][]byte) (panosResult, error) {
	return func(bodies [][]byte) (panosResult, error) {
		if len(bodies) != 1 {
			return panosResult{}, errors.New("want one reply")
		}
		return parse(bodies[0])
	}
}

// panosResult is one parsed read: the contract datasets it is validated
// with and the reply payload built from the same values.
type panosResult struct {
	policy     *netdevcontract.FirewallPolicy
	hits       []netdevcontract.HitCount
	incomplete bool
	// reasons are fixed labels (never device text) of rule conditions the
	// reply cannot carry; each marks the read incomplete. They go to the
	// audit line.
	reasons []string
	set     func(*pb.ReadNetDeviceResponse)
}

// runningConfig returns the requests of the running-config subtrees ss.
func runningConfig(ss ...panapi.Subtree) []func() (panapi.Request, error) {
	out := make([]func() (panapi.Request, error), 0, len(ss))
	for _, s := range ss {
		out = append(out, func() (panapi.Request, error) { return panapi.RunningConfigRequest(s) })
	}
	return out
}

// panosReadSpecs maps every PAN-OS read to its spec. Objects read each
// vsys1 object container (addresses, address groups, services, service
// groups, tags) on its own, never the whole vsys with its rulebases and
// profiles: each reply stays under the configuration reply cap whenever
// its objects do, and another vsys is never fetched.
var panosReadSpecs = map[pb.NetDeviceRead]panosReadSpec{
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES: {
		requests: runningConfig(panapi.SubtreeZones), view: netdevredact.PANOSZones, parse: one(parsePANOSZones),
	},
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_OBJECTS: {
		requests: runningConfig(panapi.ObjectSubtrees...), view: netdevredact.PANOSObjects, parse: parsePANOSObjects,
	},
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_SECURITY_RULES: {
		requests: runningConfig(panapi.SubtreeSecurityRules), view: netdevredact.PANOSSecurityRules, parse: one(parsePANOSSecurityRules),
	},
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_NAT_RULES: {
		requests: runningConfig(panapi.SubtreeNATRules), view: netdevredact.PANOSNATRules, parse: one(parsePANOSNATRules),
	},
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_RULE_HIT_COUNTS: {
		requests: []func() (panapi.Request, error){func() (panapi.Request, error) { return panapi.RuleHitCountRequest(), nil }},
		view:     netdevredact.PANOSRuleHitCounts, parse: one(parsePANOSHitCounts),
	},
}

// Fixed refusals of the PAN-OS read path.
var (
	errNetDevPANOSUnsupportedPin = status.Error(codes.FailedPrecondition,
		"read network device: reads of a CA-pinned PAN-OS device are not supported yet; pin the leaf certificate")
	errNetDevPANOSVaultLocked = status.Error(codes.FailedPrecondition, "read network device: the executor vault is locked")
	errNetDevPANOSCredential  = status.Error(codes.FailedPrecondition, "read network device: the read credential is unavailable or changed")
	errNetDevPANOSChanged     = status.Error(codes.FailedPrecondition,
		"read network device: the vault, the device or its credential changed during the read; the result was discarded")
	errNetDevPANOSPin = status.Error(codes.FailedPrecondition,
		"read network device: the device presented a certificate that does not match its pin; the device is blocked")
	errNetDevPANOSRefusedKey  = status.Error(codes.FailedPrecondition, "read network device: the device refused the read credential")
	errNetDevPANOSOverLimit   = status.Error(codes.FailedPrecondition, "read network device: the device reply exceeds a limit and was refused")
	errNetDevPANOSMalformed   = status.Error(codes.FailedPrecondition, "read network device: the device reply is malformed or invalid and was refused")
	errNetDevPANOSAPIError    = status.Error(codes.Unavailable, "read network device: the device reported an error")
	errNetDevPANOSUnreachable = status.Error(codes.Unavailable, "read network device: the device is unreachable or did not answer")
)

// checkPANOSReadable refuses, before the lease is spent, a PAN-OS device
// the read path cannot verify: the executor keeps only the digest of a
// pinned CA, not the certificate the chain check needs.
func checkPANOSReadable(dev executordb.NetDevice) error {
	if dev.PinKind != netdevcontract.PinTLSLeaf {
		return errNetDevPANOSUnsupportedPin
	}
	return nil
}

// readPANOS runs one authorized PAN-OS read of dev. g is the spent grant.
// A log read goes to readPANOSLog with hour (checked by ReadNetDevice);
// every other read ignores hour, which ValidateReadNetDeviceRequest
// requires to be unset for it.
func (s *Service) readPANOS(ctx context.Context, dev executordb.NetDevice, g netDeviceGrant, read pb.NetDeviceRead,
	hour time.Time) (*pb.ReadNetDeviceResponse, error) {
	if _, isLog := fwlogReadType(read); isLog {
		return s.readPANOSLog(ctx, dev, g, read, hour)
	}
	spec, ok := panosReadSpecs[read]
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "read network device: unknown read")
	}
	if err := checkPANOSReadable(dev); err != nil {
		return nil, err
	}
	if s.vault == nil {
		return nil, s.netDevReadFailed(ErrNetDevNoStore)
	}
	vaultGen := s.vault.LockGeneration()
	if st, err := s.vault.State(); err != nil || st != vault.StateUnlocked {
		return nil, errNetDevPANOSVaultLocked
	}
	var pin [32]byte
	if n, err := hex.Decode(pin[:], []byte(dev.PinValue)); err != nil || n != len(pin) || dev.PinValue != g.Target.TrustPin {
		return nil, s.netDevReadFailed(errors.New("network device pin is not a hex SHA-256 or differs from the lease"))
	}
	ap, err := DialAddr(dev)
	if err != nil {
		return nil, s.netDevReadFailed(err)
	}
	key, err := s.openPANOSReadKey(dev, g.Target.CredentialVersion)
	if err != nil {
		return nil, err
	}
	reqs := make([]panapi.Request, 0, len(spec.requests))
	for _, build := range spec.requests {
		req, err := build()
		if err != nil {
			return nil, s.netDevReadFailed(err)
		}
		reqs = append(reqs, req)
	}
	client, err := panapi.New(panapi.Options{
		Endpoint: ap,
		Trust:    pvetransport.Trust{LeafFingerprint: pin},
		Key:      func(context.Context) (string, error) { return key, nil },
		Logger:   s.log,
		Now:      s.clock,
		Dial:     s.transport.DialContext,
	})
	if err != nil {
		return nil, s.netDevReadFailed(err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(ctx, netDevPANOSReadTimeout(len(reqs)))
	defer cancel()
	var rep netdevredact.PANOSReport
	bodies := make([][]byte, 0, len(reqs))
	for _, req := range reqs {
		resp, err := client.Do(ctx, req)
		if err != nil {
			return nil, s.panosTransportFailed(ctx, dev.ID, g.Read, err)
		}
		// Redaction comes first: nothing outside the allowlist reaches the
		// parser, the reply or a log.
		body, r, err := netdevredact.RedactPANOS(spec.view, resp.Body)
		clear(resp.Body)
		if err != nil {
			return nil, s.panosContentRefused(dev.ID, g.Read, err)
		}
		rep.Dropped += r.Dropped
		rep.Unknown += r.Unknown
		bodies = append(bodies, body)
	}
	res, err := spec.parse(bodies)
	if err != nil {
		return nil, s.panosContentRefused(dev.ID, g.Read, err)
	}
	observed := s.clock()
	obs := netdevcontract.Observation{DeviceID: dev.ID, Family: netdevcontract.FamilyPANOS,
		TrustGeneration: g.Target.TrustGeneration, ObservedAt: observed}
	switch {
	case res.policy != nil && res.incomplete:
		obs.FirewallPolicy = netdevcontract.IncompleteDataset(*res.policy)
	case res.policy != nil:
		obs.FirewallPolicy = netdevcontract.AvailableDataset(*res.policy)
	case res.incomplete:
		obs.HitCounts = netdevcontract.IncompleteDataset(res.hits)
	default:
		obs.HitCounts = netdevcontract.AvailableDataset(res.hits)
	}
	if _, err := netdevcontract.ValidateObservation(obs); err != nil {
		return nil, s.panosContentRefused(dev.ID, g.Read, err)
	}

	// A read in flight across a vault lock, a block, a removal, a re-pin or
	// a credential change is discarded.
	if s.vault.LockGeneration() != vaultGen {
		return nil, errNetDevPANOSChanged
	}
	if st, err := s.vault.State(); err != nil || st != vault.StateUnlocked {
		return nil, errNetDevPANOSChanged
	}
	cur, credVersion, err := s.netDevLiveIdentity(dev.ID)
	if err != nil || !netDevTargetMatches(g.Target, cur, credVersion) {
		return nil, errNetDevPANOSChanged
	}

	out := &pb.ReadNetDeviceResponse{DeviceId: dev.ID, TrustGeneration: g.Target.TrustGeneration,
		ObservedAtUnix: observed.Unix(), Incomplete: res.incomplete}
	res.set(out)
	if s.log != nil {
		s.log.Info("audit", "kind", "netdev_read", "device", dev.ID, "read", g.Read, "grant", g.GrantID,
			"incomplete", res.incomplete, "incomplete_reasons", strings.Join(res.reasons, ","),
			"dropped_elements", rep.Dropped, "redacted_unknown", rep.Unknown)
	}
	return out, nil
}

// openPANOSReadKey opens the device's read credential at exactly version
// and returns its secret, the API key. The vault value is wiped; errors
// carry neither the key nor the vault reference.
func (s *Service) openPANOSReadKey(dev executordb.NetDevice, version int64) (string, error) {
	value, got, err := s.vault.OpenVersion(netDevReadCredRef(dev))
	defer clear(value)
	switch {
	case errors.Is(err, vault.ErrLocked):
		return "", errNetDevPANOSVaultLocked
	case err != nil || got != version:
		return "", errNetDevPANOSCredential
	}
	_, secret, err := decodeNetDevCredential(netDevPurposeRead, value)
	if err != nil || len(secret) == 0 || len(secret) > panapi.MaxKeyLength {
		return "", errNetDevPANOSCredential
	}
	return string(secret), nil
}

// panosErrorClass is a fixed label of a read failure for the log.
func panosErrorClass(err error) string {
	for _, c := range []struct {
		err   error
		label string
	}{
		{panapi.ErrTrustMismatch, "trust_mismatch"},
		{panapi.ErrAddressRefused, "address_refused"},
		{panapi.ErrRedirect, "redirect"},
		{panapi.ErrUnauthorized, "unauthorized"},
		{panapi.ErrAPIStatus, "api_error"},
		{panapi.ErrHTTPStatus, "http_status"},
		{panapi.ErrResponseTooLarge, "too_large"},
		{panapi.ErrXMLLimit, "xml_limit"},
		{netdevredact.ErrOverLimit, "xml_limit"},
		{panapi.ErrMalformedResponse, "malformed"},
		{netdevredact.ErrMalformed, "malformed"},
		{panapi.ErrInvalidConfig, "invalid_content"},
		{panapi.ErrInvalidHitCount, "invalid_content"},
		{panapi.ErrInvalidKey, "invalid_key"},
		{panapi.ErrKeyUnavailable, "key_unavailable"},
		{context.DeadlineExceeded, "timeout"},
		{context.Canceled, "canceled"},
	} {
		if errors.Is(err, c.err) {
			return c.label
		}
	}
	var verr *netdevcontract.ValidationError
	if errors.As(err, &verr) {
		return "contract"
	}
	return "transport"
}

// panosTransportFailed maps a failed request to its fixed status. The log
// line carries the device, the read and a fixed class, never the error
// text. A pin mismatch blocks the device.
func (s *Service) panosTransportFailed(ctx context.Context, deviceID, read string, err error) error {
	class := panosErrorClass(err)
	if s.log != nil {
		s.log.Warn("netdev: device read failed", "device", deviceID, "read", read, "class", class)
	}
	switch {
	case errors.Is(err, panapi.ErrTrustMismatch):
		s.blockNetDevOnPinMismatch(deviceID, netDevPANOSPinMismatchReason)
		return errNetDevPANOSPin
	case errors.Is(err, panapi.ErrUnauthorized):
		return errNetDevPANOSRefusedKey
	case errors.Is(err, panapi.ErrInvalidKey), errors.Is(err, panapi.ErrKeyUnavailable):
		return errNetDevPANOSCredential
	case errors.Is(err, panapi.ErrResponseTooLarge), errors.Is(err, panapi.ErrXMLLimit):
		return errNetDevPANOSOverLimit
	case errors.Is(err, panapi.ErrMalformedResponse):
		return errNetDevPANOSMalformed
	case errors.Is(err, panapi.ErrAPIStatus):
		return errNetDevPANOSAPIError
	case errors.Is(err, panapi.ErrAddressRefused):
		return status.Error(codes.FailedPrecondition, "read network device: the device address is not an allowed management address")
	case errors.Is(err, context.Canceled) && ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded):
		return status.FromContextError(context.Canceled).Err()
	}
	return errNetDevPANOSUnreachable
}

// panosContentRefused maps a refused reply (redaction, parser or contract)
// to its fixed status: over a limit, or malformed or invalid.
func (s *Service) panosContentRefused(deviceID, read string, err error) error {
	class := panosErrorClass(err)
	if s.log != nil {
		s.log.Warn("netdev: device reply refused", "device", deviceID, "read", read, "class", class)
	}
	// netdevcontract.ValidationError matches ErrOverLimit for a count over
	// its contract limit.
	if errors.Is(err, netdevredact.ErrOverLimit) || errors.Is(err, panapi.ErrXMLLimit) ||
		errors.Is(err, netdevcontract.ErrOverLimit) {
		return errNetDevPANOSOverLimit
	}
	return errNetDevPANOSMalformed
}

// blockNetDevOnPinMismatch blocks the device durably with the fixed
// reason (PAN-OS certificate or CBS host key). The block refuses every
// further read; Unblock revokes the device's leases before it lifts the
// block.
func (s *Service) blockNetDevOnPinMismatch(deviceID, reason string) {
	if s.db == nil {
		return
	}
	if _, err := s.db.BlockNetDevice(deviceID, reason); err != nil && !errors.Is(err, executordb.ErrNetDeviceState) {
		if s.log != nil {
			s.log.Error("netdev: block after pin mismatch failed", "device", deviceID)
		}
		return
	}
	if s.log != nil {
		s.log.Info("audit", "kind", "netdev_admin", "action", "blocked_pin_mismatch", "device", deviceID)
	}
}

// --- mapping: panapi → netdevcontract and pb ---

var panosZoneTypes = map[panapi.ZoneType]pb.NetDevZoneType{
	panapi.ZoneLayer3:      pb.NetDevZoneType_NET_DEV_ZONE_TYPE_LAYER3,
	panapi.ZoneLayer2:      pb.NetDevZoneType_NET_DEV_ZONE_TYPE_LAYER2,
	panapi.ZoneVirtualWire: pb.NetDevZoneType_NET_DEV_ZONE_TYPE_VIRTUAL_WIRE,
	panapi.ZoneTap:         pb.NetDevZoneType_NET_DEV_ZONE_TYPE_TAP,
}

// parsePANOSZones maps the zones. A zone whose network type is outside the
// allowlist has no known interfaces and no stored type; it is left out and
// the read is marked incomplete.
func parsePANOSZones(body []byte) (panosResult, error) {
	set, err := panapi.ParseZones(body)
	if err != nil {
		return panosResult{}, err
	}
	var policy netdevcontract.FirewallPolicy
	msg := &pb.NetDevZones{}
	incomplete := set.Incomplete
	for _, z := range set.List {
		typ, ok := panosZoneTypes[z.Type]
		if !ok {
			incomplete = true
			continue
		}
		ifs := slices.Clone(z.Interfaces)
		policy.Zones = append(policy.Zones, netdevcontract.Zone{Name: z.Name, Interfaces: ifs})
		msg.Zones = append(msg.Zones, &pb.NetDevZone{Name: z.Name, Type: typ, Interfaces: ifs})
	}
	return panosResult{policy: &policy, incomplete: incomplete,
		set: func(r *pb.ReadNetDeviceResponse) { r.Payload = &pb.ReadNetDeviceResponse_PanosZones{PanosZones: msg} }}, nil
}

var panosAddressTypes = map[netdevcontract.AddressType]pb.NetDevAddressType{
	netdevcontract.AddressNetmask:  pb.NetDevAddressType_NET_DEV_ADDRESS_TYPE_IP_NETMASK,
	netdevcontract.AddressRange:    pb.NetDevAddressType_NET_DEV_ADDRESS_TYPE_IP_RANGE,
	netdevcontract.AddressWildcard: pb.NetDevAddressType_NET_DEV_ADDRESS_TYPE_IP_WILDCARD,
	netdevcontract.AddressFQDN:     pb.NetDevAddressType_NET_DEV_ADDRESS_TYPE_FQDN,
}

func pbGroups(gs []netdevcontract.Group) []*pb.NetDevGroup {
	out := make([]*pb.NetDevGroup, 0, len(gs))
	for _, g := range gs {
		out = append(out, &pb.NetDevGroup{Name: g.Name, StaticMembers: g.Static, DynamicFilter: g.DynamicFilter,
			Description: g.Description, Tags: g.Tags})
	}
	return out
}

// parsePANOSObjects maps the objects of one reply per object container
// (panapi.ObjectSubtrees).
func parsePANOSObjects(bodies [][]byte) (panosResult, error) {
	o, err := panapi.ParseObjectsParts(bodies...)
	if err != nil {
		return panosResult{}, err
	}
	policy := o.Policy()
	msg := &pb.NetDevObjects{Tags: o.Tags, AddressGroups: pbGroups(o.AddressGroups), ServiceGroups: pbGroups(o.ServiceGroups),
		InvalidAddressGroups: o.InvalidAddressGroups, InvalidServiceGroups: o.InvalidServiceGroups}
	for _, a := range o.Addresses {
		typ, ok := panosAddressTypes[a.Type]
		if !ok {
			return panosResult{}, errors.New("address object of unknown type")
		}
		msg.Addresses = append(msg.Addresses, &pb.NetDevAddressObject{Name: a.Name, Type: typ, Value: a.Value,
			Description: a.Description, Tags: a.Tags})
	}
	for _, sv := range o.Services {
		msg.Services = append(msg.Services, &pb.NetDevServiceObject{Name: sv.Name, Protocol: sv.Protocol, Port: sv.Port,
			SourcePort: sv.SourcePort, Description: sv.Description, Tags: sv.Tags})
	}
	return panosResult{policy: &policy, incomplete: o.Incomplete,
		set: func(r *pb.ReadNetDeviceResponse) {
			r.Payload = &pb.ReadNetDeviceResponse_PanosObjects{PanosObjects: msg}
		}}, nil
}

var panosRuleActions = map[netdevcontract.RuleAction]pb.NetDevRuleAction{
	netdevcontract.ActionAllow:       pb.NetDevRuleAction_NET_DEV_RULE_ACTION_ALLOW,
	netdevcontract.ActionDeny:        pb.NetDevRuleAction_NET_DEV_RULE_ACTION_DENY,
	netdevcontract.ActionDrop:        pb.NetDevRuleAction_NET_DEV_RULE_ACTION_DROP,
	netdevcontract.ActionResetClient: pb.NetDevRuleAction_NET_DEV_RULE_ACTION_RESET_CLIENT,
	netdevcontract.ActionResetServer: pb.NetDevRuleAction_NET_DEV_RULE_ACTION_RESET_SERVER,
	netdevcontract.ActionResetBoth:   pb.NetDevRuleAction_NET_DEV_RULE_ACTION_RESET_BOTH,
}

// panosRuleExpressible reports whether the reply format (pb and
// netdevcontract) carries the full match of r (panosRuleUnexpressed is
// empty).
func panosRuleExpressible(r panapi.Rule) bool {
	return len(panosRuleUnexpressed(r)) == 0
}

// panosRuleUnexpressed returns, as fixed labels, the parts of r's match
// the reply format cannot carry. Neither pb nor netdevcontract has a
// negation flag or a rule type: a negated rule, and every rule type other
// than universal, matches traffic other than its from/to/source/
// destination lists say (an interzone rule from [a,b] to [a,b] does not
// match a→a, an intrazone rule only matches within one zone). An unknown
// or empty type is never taken as universal. Every other condition the
// parser found without a field (schedule, HIP, 5G, target, and any
// unreviewed element) narrows the match as well (r.Unmapped).
func panosRuleUnexpressed(r panapi.Rule) []string {
	var out []string
	if r.Type != panapi.RuleTypeUniversal {
		out = append(out, "rule-type")
	}
	if r.NegateSource {
		out = append(out, "negate-source")
	}
	if r.NegateDestination {
		out = append(out, "negate-destination")
	}
	return append(out, r.Unmapped...)
}

// parsePANOSSecurityRules maps the security rules in device order. A rule
// the reply cannot express (panosRuleExpressible) is kept in place, and the
// read is marked incomplete, so it is never taken as the complete policy.
func parsePANOSSecurityRules(body []byte) (panosResult, error) {
	set, err := panapi.ParseSecurityRules(body)
	if err != nil {
		return panosResult{}, err
	}
	var policy netdevcontract.FirewallPolicy
	msg := &pb.NetDevSecurityRules{}
	incomplete := set.Incomplete
	var reasons []string
	for _, r := range set.Rules {
		action, ok := panosRuleActions[r.Action]
		if !ok {
			return panosResult{}, errors.New("security rule with unknown action")
		}
		for _, why := range panosRuleUnexpressed(r) {
			incomplete = true
			if !slices.Contains(reasons, why) {
				reasons = append(reasons, why)
			}
		}
		policy.SecurityRules = append(policy.SecurityRules, netdevcontract.SecurityRule{Name: r.Name, UUID: r.UUID,
			From: r.From, To: r.To, Source: r.Source, Destination: r.Destination, SourceUser: r.SourceUser,
			Application: r.Application, Service: r.Service, Category: r.Category, Action: r.Action,
			Disabled: r.Disabled, Description: r.Description, Tags: r.Tags})
		msg.Rules = append(msg.Rules, &pb.NetDevSecurityRule{Name: r.Name, Uuid: r.UUID, FromZones: r.From, ToZones: r.To,
			Source: r.Source, Destination: r.Destination, SourceUser: r.SourceUser, Application: r.Application,
			Service: r.Service, Category: r.Category, Action: action, Disabled: r.Disabled,
			Description: r.Description, Tags: r.Tags})
	}
	slices.Sort(reasons)
	return panosResult{policy: &policy, incomplete: incomplete, reasons: reasons,
		set: func(r *pb.ReadNetDeviceResponse) {
			r.Payload = &pb.ReadNetDeviceResponse_PanosSecurityRules{PanosSecurityRules: msg}
		}}, nil
}

// panosTranslationText renders a translation as display text. Text over
// the contract limit is replaced by its type with a marker, and reported,
// so the read is marked incomplete instead of refused.
func panosTranslationText(parts ...string) (string, bool) {
	s := strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == "" }), " ")
	if len(s) <= netdevcontract.MaxDescriptionBytes {
		return s, true
	}
	return parts[0] + " (not shown: over limit)", false
}

func panosSourceTranslation(st panapi.SourceTranslation) (string, bool) {
	partial := ""
	if st.Partial {
		partial = "(partial)"
	}
	switch st.Type {
	case panapi.SourceNone:
		return "", true
	case panapi.SourceDynamicIPAndPort, panapi.SourceDynamicIP:
		if st.Interface != "" {
			ip := ""
			if st.InterfaceIP != "" {
				ip = "ip " + st.InterfaceIP
			}
			return panosTranslationText(string(st.Type), "interface "+st.Interface, ip, partial)
		}
		return panosTranslationText(string(st.Type), "addresses "+strings.Join(st.TranslatedAddresses, " "), partial)
	case panapi.SourceStaticIP:
		bi := ""
		if st.BiDirectional {
			bi = "bi-directional"
		}
		return panosTranslationText(string(st.Type), "address "+strings.Join(st.TranslatedAddresses, " "), bi, partial)
	}
	return "unknown", true
}

func panosDestinationTranslation(dt panapi.DestinationTranslation) (string, bool) {
	if !dt.Enabled {
		return "", true
	}
	kind := "static"
	if dt.Dynamic {
		kind = "dynamic"
	}
	port := ""
	if dt.TranslatedPort != "" {
		port = "port " + dt.TranslatedPort
	}
	return panosTranslationText(kind, "address "+dt.TranslatedAddress, port)
}

// parsePANOSNATRules maps the NAT rules in device order. A rule whose match
// or translation the reply cannot express (r.Unmapped: to-interface,
// nat-type, target, active-active binding, dns-rewrite, or any unreviewed
// element, the redaction marker included) is kept in place and the read
// is marked incomplete with the labels as reasons, as for security rules
// (panosRuleUnexpressed), so it is never taken as the complete NAT policy.
func parsePANOSNATRules(body []byte) (panosResult, error) {
	set, err := panapi.ParseNATRules(body)
	if err != nil {
		return panosResult{}, err
	}
	var policy netdevcontract.FirewallPolicy
	msg := &pb.NetDevNATRules{}
	incomplete := set.Incomplete
	var reasons []string
	for _, r := range set.Rules {
		src, ok1 := panosSourceTranslation(r.SourceTranslation)
		dst, ok2 := panosDestinationTranslation(r.DestinationTranslation)
		if !ok1 || !ok2 {
			incomplete = true
		}
		for _, why := range r.Unmapped {
			incomplete = true
			if !slices.Contains(reasons, why) {
				reasons = append(reasons, why)
			}
		}
		policy.NATRules = append(policy.NATRules, netdevcontract.NATRule{Name: r.Name, UUID: r.UUID, From: r.From, To: r.To,
			Source: r.Source, Destination: r.Destination, Service: r.Service, SourceTranslation: src,
			DestinationTranslation: dst, Disabled: r.Disabled, Description: r.Description, Tags: r.Tags})
		msg.Rules = append(msg.Rules, &pb.NetDevNATRule{Name: r.Name, Uuid: r.UUID, FromZones: r.From, ToZones: r.To,
			Source: r.Source, Destination: r.Destination, Service: r.Service, SourceTranslation: src,
			DestinationTranslation: dst, Disabled: r.Disabled, Description: r.Description, Tags: r.Tags})
	}
	slices.Sort(reasons)
	return panosResult{policy: &policy, incomplete: incomplete, reasons: reasons,
		set: func(r *pb.ReadNetDeviceResponse) {
			r.Payload = &pb.ReadNetDeviceResponse_PanosNatRules{PanosNatRules: msg}
		}}, nil
}

// unixPtr returns the Unix seconds of t, nil for the zero time ("never" or
// "not reported").
func unixPtr(t time.Time) *int64 {
	if t.IsZero() {
		return nil
	}
	v := t.Unix()
	return &v
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

// parsePANOSHitCounts maps the hit counts, ordered by rule name. The reset
// time is set only when the device reported one other than "never". A
// counter at zero carries no hit times: they predate the last reset.
func parsePANOSHitCounts(body []byte) (panosResult, error) {
	set, err := panapi.ParseRuleHitCounts(body)
	if err != nil {
		return panosResult{}, err
	}
	names := make([]string, 0, len(set.Rules))
	for n := range set.Rules {
		names = append(names, n)
	}
	slices.Sort(names)
	hits := make([]netdevcontract.HitCount, 0, len(names))
	msg := &pb.NetDevRuleHitCounts{}
	for _, n := range names {
		h := set.Rules[n]
		first, last, reset := h.FirstHit, h.LastHit, time.Time{}
		if h.HitCount == 0 {
			first, last = time.Time{}, time.Time{}
		}
		if h.ResetKnown {
			reset = h.LastReset
		}
		hits = append(hits, netdevcontract.HitCount{RuleName: n, Hits: h.HitCount, FirstHit: timePtr(first),
			LastHit: timePtr(last), ResetAt: timePtr(reset)})
		msg.Entries = append(msg.Entries, &pb.NetDevRuleHitCount{RuleName: n, Hits: h.HitCount,
			FirstHitUnix: unixPtr(first), LastHitUnix: unixPtr(last), ResetAtUnix: unixPtr(reset)})
	}
	return panosResult{hits: hits, incomplete: set.Incomplete,
		set: func(r *pb.ReadNetDeviceResponse) {
			r.Payload = &pb.ReadNetDeviceResponse_PanosRuleHitCounts{PanosRuleHitCounts: msg}
		}}, nil
}
