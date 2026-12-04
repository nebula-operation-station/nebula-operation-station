// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/cbscli"
	"github.com/nebula-operation-station/nebula-operation-station/internal/cbsparse"
	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevredact"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/sshtransport"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vault"
)

// CBS switch reads (ADR 0010 D3, D4; ND-14 device I/O).
//
// After ReadNetDevice has authorized and spent a read (checkNetDeviceGrant,
// unchanged), readCBS:
//
//  1. opens the device's read credential (user name and OpenSSH private
//     key) from the executor vault at exactly the version the paying lease
//     froze; an empty user name or a secret that is not an unencrypted
//     SSH private key is refused before any I/O;
//  2. reads the device's host key without authenticating and requires its
//     SHA-256 to equal the registry pin, then logs in pinned to exactly
//     that key (cbscli.OpenPinned over internal/sshtransport: spec 08
//     algorithms, only the pinned key type, the address re-checked);
//     a mismatch sends no user name, key or command and blocks the device;
//  3. drives one shell session through cbscli: first prompt, "terminal
//     datadump", then the fixed allowlisted commands of the read; any
//     pager, confirmation, in-band login or other prompt aborts the
//     session (handbook "Fallstricke bei CBS-Auto-Login und Prompt");
//  4. parses the output with internal/cbsparse (the typed fields are the
//     structural allowlist), applies the fail-closed keyword rule to the
//     remaining free-text labels (netdevredact.RedactCBSFields), validates
//     the result against netdevcontract and wipes the raw output;
//  5. discards the result if the vault was locked or the device's trust,
//     credential or state changed while the session ran.
//
// Errors are fixed codes and messages without device text; logs carry the
// device, the read and a fixed class, never the credential or the output.

// netDevCBSReadTimeout bounds one whole CBS read of n commands: the host
// key probe and the login, the first prompt, terminal datadump and the
// commands one after another with their pacing, and parsing.
func netDevCBSReadTimeout(n int) time.Duration {
	return 2*sshtransport.ConnectTimeout + cbscli.PromptTimeout +
		time.Duration(n+1)*(cbscli.CommandTimeout+cbscli.MinCommandInterval) + 10*time.Second
}

// netDevCBSPinMismatchReason is the block reason recorded when the switch
// presented a host key that does not match its pin.
const netDevCBSPinMismatchReason = "ssh host key did not match the pin on a read"

// Fixed refusals of the CBS read path. The vault, change, over-limit,
// malformed and unreachable refusals are shared with PAN-OS.
var (
	errNetDevCBSCredential = status.Error(codes.FailedPrecondition,
		"read network device: the read credential is unavailable, changed, or not a user name with an unencrypted SSH private key")
	errNetDevCBSPin = status.Error(codes.FailedPrecondition,
		"read network device: the device presented an SSH host key that does not match its pin; the device is blocked")
	errNetDevCBSRefusedKey = status.Error(codes.FailedPrecondition, "read network device: the device refused the read credential")
	errNetDevCBSPrompt     = status.Error(codes.FailedPrecondition,
		"read network device: the device asked for input (pager, confirmation, login or another prompt); the session was aborted without an answer")
	errNetDevCBSDatadump = status.Error(codes.FailedPrecondition, "read network device: the device did not accept terminal datadump (paging off)")
)

// cbsReadSpec is the fixed command list and mapping of one typed CBS read.
type cbsReadSpec struct {
	commands []cbscli.Command
	// parse maps the outputs, in command order, to the observation and
	// the reply payload.
	parse func(outs [][]byte) (cbsResult, error)
}

// cbsResult is one parsed CBS read.
type cbsResult struct {
	// obs sets the read's dataset on the observation.
	obs        func(*netdevcontract.Observation)
	incomplete bool
	redacted   netdevredact.CBSReport
	set        func(*pb.ReadNetDeviceResponse)
}

// cbsReadSpecs maps every CBS read to its commands, all from the cbscli
// allowlist.
var cbsReadSpecs = map[pb.NetDeviceRead]cbsReadSpec{
	pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION: {
		commands: []cbscli.Command{cbscli.ShowVersion()}, parse: cbsOne(parseCBSVersion),
	},
	pb.NetDeviceRead_NET_DEVICE_READ_CBS_VLANS: {
		commands: []cbscli.Command{cbscli.ShowVLAN()}, parse: cbsOne(parseCBSVLANs),
	},
	pb.NetDeviceRead_NET_DEVICE_READ_CBS_INTERFACES: {
		commands: []cbscli.Command{cbscli.ShowInterfacesStatus(), cbscli.ShowInterfacesDescription()},
		parse:    parseCBSInterfaces,
	},
	pb.NetDeviceRead_NET_DEVICE_READ_CBS_MAC_TABLE: {
		commands: []cbscli.Command{cbscli.ShowMACAddressTable()}, parse: cbsOne(parseCBSMACTable),
	},
	pb.NetDeviceRead_NET_DEVICE_READ_CBS_LLDP: {
		commands: []cbscli.Command{cbscli.ShowLLDPNeighbors()}, parse: cbsOne(parseCBSLLDP),
	},
}

// cbsOne adapts a parser of a single output.
func cbsOne(parse func(out []byte) (cbsResult, error)) func([][]byte) (cbsResult, error) {
	return func(outs [][]byte) (cbsResult, error) {
		if len(outs) != 1 {
			return cbsResult{}, errors.New("want one output")
		}
		return parse(outs[0])
	}
}

// readCBS runs one authorized CBS read of dev. g is the spent grant.
func (s *Service) readCBS(ctx context.Context, dev executordb.NetDevice, g netDeviceGrant, read pb.NetDeviceRead) (*pb.ReadNetDeviceResponse, error) {
	spec, ok := cbsReadSpecs[read]
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "read network device: unknown read")
	}
	if s.vault == nil {
		return nil, s.netDevReadFailed(ErrNetDevNoStore)
	}
	vaultGen := s.vault.LockGeneration()
	if st, err := s.vault.State(); err != nil || st != vault.StateUnlocked {
		return nil, errNetDevPANOSVaultLocked
	}
	var pin [sha256.Size]byte
	if n, err := hex.Decode(pin[:], []byte(dev.PinValue)); err != nil || n != len(pin) ||
		dev.PinKind != netdevcontract.PinSSHHostKey || dev.PinValue != g.Target.TrustPin {
		return nil, s.netDevReadFailed(errors.New("network device pin is not an SSH host key SHA-256 or differs from the lease"))
	}
	ap, err := DialAddr(dev)
	if err != nil {
		return nil, s.netDevReadFailed(err)
	}
	user, signer, err := s.openCBSReadKey(dev, g.Target.CredentialVersion)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, netDevCBSReadTimeout(len(spec.commands)))
	defer cancel()
	// Rate limiting uses the wall clock: it paces the device, not a test.
	drv := &cbscli.Driver{Transport: sshtransport.Config{DialContext: s.transport.DialContext}}
	target := sshtransport.Target{HostID: dev.ID, User: user,
		Endpoints: []sshtransport.Endpoint{{Host: ap.Addr().String(), Port: ap.Port()}}}
	sess, err := drv.OpenPinned(ctx, target, pin, signer, cbscli.Options{})
	if err != nil {
		return nil, s.cbsSessionFailed(ctx, dev.ID, g.Read, err)
	}
	outs := make([][]byte, 0, len(spec.commands))
	defer func() {
		for _, o := range outs {
			clear(o)
		}
	}()
	for _, c := range spec.commands {
		out, err := sess.Run(ctx, c)
		if err != nil {
			sess.Close()
			return nil, s.cbsSessionFailed(ctx, dev.ID, g.Read, err)
		}
		outs = append(outs, out)
	}
	sess.Close()

	// The parsers keep only typed fields; the keyword rule runs on the
	// free-text labels inside each parse function before anything is
	// validated or returned.
	res, err := spec.parse(outs)
	if err != nil {
		return nil, s.cbsContentRefused(dev.ID, g.Read, err)
	}
	observed := s.clock()
	obs := netdevcontract.Observation{DeviceID: dev.ID, Family: netdevcontract.FamilyCBS,
		TrustGeneration: g.Target.TrustGeneration, ObservedAt: observed}
	res.obs(&obs)
	if _, err := netdevcontract.ValidateObservation(obs); err != nil {
		return nil, s.cbsContentRefused(dev.ID, g.Read, err)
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
			"incomplete", res.incomplete, "redacted_unknown", res.redacted.Unknown)
	}
	return out, nil
}

// openCBSReadKey opens the device's read credential at exactly version and
// returns the user name and a signer for the private key. The vault value
// is wiped; errors carry neither the key nor the vault reference. A key
// with a passphrase is refused: the executor has no passphrase for it.
func (s *Service) openCBSReadKey(dev executordb.NetDevice, version int64) (string, ssh.Signer, error) {
	value, got, err := s.vault.OpenVersion(netDevReadCredRef(dev))
	defer clear(value)
	switch {
	case errors.Is(err, vault.ErrLocked):
		return "", nil, errNetDevPANOSVaultLocked
	case err != nil || got != version:
		return "", nil, errNetDevCBSCredential
	}
	user, secret, err := decodeNetDevCredential(netDevPurposeRead, value)
	if err != nil || user == "" || len(secret) == 0 {
		return "", nil, errNetDevCBSCredential
	}
	signer, err := ssh.ParsePrivateKey(secret)
	if err != nil {
		return "", nil, errNetDevCBSCredential
	}
	return user, signer, nil
}

// cbsErrorClass is a fixed label of a CBS read failure for the log.
func cbsErrorClass(err error) string {
	switch sshtransport.ClassOf(err) {
	case sshtransport.ClassHostKeyMismatch:
		return "host_key_mismatch"
	case sshtransport.ClassAuth:
		return "auth_failed"
	case sshtransport.ClassUnreachable:
		return "unreachable"
	case sshtransport.ClassInvalid:
		return "invalid_target"
	case sshtransport.ClassCanceled:
		return "canceled"
	}
	for _, c := range []struct {
		err   error
		label string
	}{
		{cbscli.ErrUnexpectedPrompt, "unexpected_prompt"},
		{cbscli.ErrBannerChanged, "banner_changed"},
		{cbscli.ErrDatadump, "datadump"},
		{cbscli.ErrOutputTooLarge, "too_large"},
		{cbscli.ErrLineTooLong, "too_large"},
		{cbscli.ErrTooManyLines, "too_large"},
		{netdevcontract.ErrOverLimit, "over_limit"},
		{cbscli.ErrMalformedOutput, "malformed"},
		{cbscli.ErrUnexpectedEcho, "malformed"},
		{cbsparse.ErrNoTable, "malformed"},
		{cbsparse.ErrUnrecognizedTable, "malformed"},
		{cbsparse.ErrDuplicate, "malformed"},
		{cbsparse.ErrInvalidValue, "malformed"},
		{cbscli.ErrTimeout, "timeout"},
		{cbscli.ErrSessionClosed, "session_closed"},
		{cbscli.ErrDeviceBusy, "busy"},
		{cbscli.ErrNotAllowed, "not_allowed"},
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
	return "session"
}

// cbsSessionFailed maps a failed login or command to its fixed status. The
// log line carries the device, the read and a fixed class, never the error
// text (which may name the address or the command). A host key that does
// not match the pin blocks the device.
func (s *Service) cbsSessionFailed(ctx context.Context, deviceID, read string, err error) error {
	class := cbsErrorClass(err)
	if s.log != nil {
		s.log.Warn("netdev: device read failed", "device", deviceID, "read", read, "class", class)
	}
	switch {
	case sshtransport.ClassOf(err) == sshtransport.ClassHostKeyMismatch:
		s.blockNetDevOnPinMismatch(deviceID, netDevCBSPinMismatchReason)
		return errNetDevCBSPin
	case sshtransport.ClassOf(err) == sshtransport.ClassAuth:
		return errNetDevCBSRefusedKey
	case errors.Is(err, cbscli.ErrUnexpectedPrompt), errors.Is(err, cbscli.ErrBannerChanged):
		return errNetDevCBSPrompt
	case errors.Is(err, cbscli.ErrDatadump):
		return errNetDevCBSDatadump
	case errors.Is(err, cbscli.ErrOutputTooLarge), errors.Is(err, cbscli.ErrLineTooLong), errors.Is(err, cbscli.ErrTooManyLines):
		return errNetDevPANOSOverLimit
	case errors.Is(err, cbscli.ErrMalformedOutput), errors.Is(err, cbscli.ErrUnexpectedEcho):
		return errNetDevPANOSMalformed
	case sshtransport.ClassOf(err) == sshtransport.ClassInvalid, errors.Is(err, cbscli.ErrNotAllowed):
		return s.netDevReadFailed(errors.New("cbs read: invalid target or command (" + class + ")"))
	case ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled):
		return status.FromContextError(context.Canceled).Err()
	}
	return errNetDevPANOSUnreachable
}

// cbsContentRefused maps refused output (parser or contract) to its fixed
// status: over a limit, or malformed or invalid.
func (s *Service) cbsContentRefused(deviceID, read string, err error) error {
	class := cbsErrorClass(err)
	if s.log != nil {
		s.log.Warn("netdev: device reply refused", "device", deviceID, "read", read, "class", class)
	}
	if errors.Is(err, netdevcontract.ErrOverLimit) {
		return errNetDevPANOSOverLimit
	}
	return errNetDevPANOSMalformed
}

// --- mapping: cbsparse → netdevcontract and pb ---

var cbsLinkStates = map[netdevcontract.LinkState]pb.NetDevLinkState{
	netdevcontract.LinkUp:      pb.NetDevLinkState_NET_DEV_LINK_STATE_UP,
	netdevcontract.LinkDown:    pb.NetDevLinkState_NET_DEV_LINK_STATE_DOWN,
	netdevcontract.LinkUnknown: pb.NetDevLinkState_NET_DEV_LINK_STATE_UNKNOWN,
}

var cbsMACTypes = map[netdevcontract.MACType]pb.NetDevMACType{
	netdevcontract.MACDynamic: pb.NetDevMACType_NET_DEV_MAC_TYPE_DYNAMIC,
	netdevcontract.MACStatic:  pb.NetDevMACType_NET_DEV_MAC_TYPE_STATIC,
	netdevcontract.MACOther:   pb.NetDevMACType_NET_DEV_MAC_TYPE_OTHER,
}

var cbsLLDPCapabilities = map[netdevcontract.LLDPCapability]pb.NetDevLLDPCapability{
	netdevcontract.CapOther:       pb.NetDevLLDPCapability_NET_DEV_LLDP_CAPABILITY_OTHER,
	netdevcontract.CapRepeater:    pb.NetDevLLDPCapability_NET_DEV_LLDP_CAPABILITY_REPEATER,
	netdevcontract.CapBridge:      pb.NetDevLLDPCapability_NET_DEV_LLDP_CAPABILITY_BRIDGE,
	netdevcontract.CapWLANAP:      pb.NetDevLLDPCapability_NET_DEV_LLDP_CAPABILITY_WLAN_ACCESS_POINT,
	netdevcontract.CapRouter:      pb.NetDevLLDPCapability_NET_DEV_LLDP_CAPABILITY_ROUTER,
	netdevcontract.CapTelephone:   pb.NetDevLLDPCapability_NET_DEV_LLDP_CAPABILITY_TELEPHONE,
	netdevcontract.CapDOCSIS:      pb.NetDevLLDPCapability_NET_DEV_LLDP_CAPABILITY_DOCSIS_CABLE_DEVICE,
	netdevcontract.CapStationOnly: pb.NetDevLLDPCapability_NET_DEV_LLDP_CAPABILITY_STATION_ONLY,
}

// parseCBSVersion maps "show version". Facts need a model and a firmware
// version; without both the facts dataset is unavailable (parse_error)
// and the reply carries what was read, marked incomplete.
func parseCBSVersion(out []byte) (cbsResult, error) {
	v, err := cbsparse.ParseVersion(out)
	if err != nil {
		return cbsResult{}, err
	}
	rep := netdevredact.RedactCBSFields(&v.Model, &v.Firmware, &v.Serial)
	facts := netdevcontract.Facts{Model: v.Model, FirmwareVersion: v.Firmware, Serial: v.Serial}
	msg := &pb.NetDevCBSVersion{Model: v.Model, Firmware: v.Firmware, Serial: v.Serial}
	return cbsResult{
		obs: func(o *netdevcontract.Observation) {
			if v.Model == "" || v.Firmware == "" {
				o.Facts = netdevcontract.UnavailableDataset[netdevcontract.Facts](netdevcontract.ReasonParseError)
				return
			}
			o.Facts = netdevcontract.AvailableDataset(facts)
		},
		incomplete: v.Incomplete, redacted: rep,
		set: func(r *pb.ReadNetDeviceResponse) { r.Payload = &pb.ReadNetDeviceResponse_CbsVersion{CbsVersion: msg} },
	}, nil
}

// listDataset wraps a list read as complete or incomplete.
func listDataset[T any](v T, incomplete bool) *netdevcontract.Dataset[T] {
	if incomplete {
		return netdevcontract.IncompleteDataset(v)
	}
	return netdevcontract.AvailableDataset(v)
}

// parseCBSVLANs maps "show vlan": ID and name. Port memberships are not
// part of the reply (ports come from the interfaces read).
func parseCBSVLANs(out []byte) (cbsResult, error) {
	vs, incomplete, err := cbsparse.ParseVLANs(out)
	if err != nil {
		return cbsResult{}, err
	}
	var rep netdevredact.CBSReport
	vlans := make([]netdevcontract.VLAN, 0, len(vs))
	msg := &pb.NetDevVLANs{}
	for _, v := range vs {
		name := v.Name
		rep.Unknown += netdevredact.RedactCBSFields(&name).Unknown
		vlans = append(vlans, netdevcontract.VLAN{ID: v.ID, Name: name})
		msg.Vlans = append(msg.Vlans, &pb.NetDevVLAN{Id: uint32(v.ID), Name: name})
	}
	return cbsResult{
		obs:        func(o *netdevcontract.Observation) { o.VLANs = listDataset(vlans, incomplete) },
		incomplete: incomplete, redacted: rep,
		set: func(r *pb.ReadNetDeviceResponse) { r.Payload = &pb.ReadNetDeviceResponse_CbsVlans{CbsVlans: msg} },
	}, nil
}

// parseCBSInterfaces maps "show interfaces status" merged with "show
// interfaces description". The status table shows the link state, not the
// administrative state, and no switchport mode: admin state and mode are
// unknown and no VLAN is attached (a port of unknown mode carries none in
// the contract). The VLAN membership of a port comes from the VLAN and
// MAC table reads.
func parseCBSInterfaces(outs [][]byte) (cbsResult, error) {
	if len(outs) != 2 {
		return cbsResult{}, errors.New("want two outputs")
	}
	ifaces, inc1, err := cbsparse.ParseInterfaces(outs[0])
	if err != nil {
		return cbsResult{}, err
	}
	descs, inc2, err := cbsparse.ParseInterfaceDescriptions(outs[1])
	if err != nil {
		return cbsResult{}, err
	}
	merged, inc3 := cbsparse.MergeDescriptions(ifaces, descs)
	incomplete := inc1 || inc2 || inc3
	var rep netdevredact.CBSReport
	ports := make([]netdevcontract.Port, 0, len(merged))
	msg := &pb.NetDevPorts{}
	for _, it := range merged {
		desc := it.Description
		rep.Unknown += netdevredact.RedactCBSFields(&desc).Unknown
		oper, ok := cbsLinkStates[it.Status]
		if !ok {
			return cbsResult{}, errors.New("interface with unknown link state")
		}
		var speed *uint64
		if it.SpeedMbps > 0 {
			sp := it.SpeedMbps
			speed = &sp
		}
		ports = append(ports, netdevcontract.Port{Name: it.Name, AdminState: netdevcontract.LinkUnknown,
			OperState: it.Status, SpeedMbps: speed, Mode: netdevcontract.ModeUnknown, Description: desc})
		msg.Ports = append(msg.Ports, &pb.NetDevPort{Name: it.Name, AdminState: pb.NetDevLinkState_NET_DEV_LINK_STATE_UNKNOWN,
			OperState: oper, SpeedMbps: speed, Mode: pb.NetDevPortMode_NET_DEV_PORT_MODE_UNKNOWN, Description: desc})
	}
	return cbsResult{
		obs:        func(o *netdevcontract.Observation) { o.Ports = listDataset(ports, incomplete) },
		incomplete: incomplete, redacted: rep,
		set: func(r *pb.ReadNetDeviceResponse) {
			r.Payload = &pb.ReadNetDeviceResponse_CbsInterfaces{CbsInterfaces: msg}
		},
	}, nil
}

// parseCBSMACTable maps "show mac address-table" (at most
// netdevcontract.MaxMACEntriesPerDevice entries; more mark it incomplete).
// It holds no free text: VLAN, MAC, port and type are format-checked.
func parseCBSMACTable(out []byte) (cbsResult, error) {
	es, incomplete, err := cbsparse.ParseMACTable(out)
	if err != nil {
		return cbsResult{}, err
	}
	msg := &pb.NetDevMACTable{}
	for _, e := range es {
		typ, ok := cbsMACTypes[e.Type]
		if !ok {
			return cbsResult{}, errors.New("mac entry of unknown type")
		}
		msg.Entries = append(msg.Entries, &pb.NetDevMACEntry{Vlan: uint32(e.VLAN), Mac: e.MAC, Port: e.Port, Type: typ})
	}
	return cbsResult{
		obs:        func(o *netdevcontract.Observation) { o.MACTable = listDataset(es, incomplete) },
		incomplete: incomplete,
		set:        func(r *pb.ReadNetDeviceResponse) { r.Payload = &pb.ReadNetDeviceResponse_CbsMacTable{CbsMacTable: msg} },
	}, nil
}

// parseCBSLLDP maps "show lldp neighbors". Chassis ID, port ID and system
// name were sent by the neighbor and pass the keyword rule.
func parseCBSLLDP(out []byte) (cbsResult, error) {
	ns, incomplete, err := cbsparse.ParseLLDPNeighbors(out)
	if err != nil {
		return cbsResult{}, err
	}
	var rep netdevredact.CBSReport
	msg := &pb.NetDevLLDPNeighbors{}
	for i := range ns {
		n := &ns[i]
		rep.Unknown += netdevredact.RedactCBSFields(&n.ChassisID, &n.PortID, &n.SystemName).Unknown
		caps := make([]pb.NetDevLLDPCapability, 0, len(n.Capabilities))
		for _, c := range n.Capabilities {
			pc, ok := cbsLLDPCapabilities[c]
			if !ok {
				return cbsResult{}, errors.New("lldp neighbor with unknown capability")
			}
			caps = append(caps, pc)
		}
		msg.Neighbors = append(msg.Neighbors, &pb.NetDevLLDPNeighbor{LocalPort: n.LocalPort, ChassisId: n.ChassisID,
			PortId: n.PortID, SystemName: n.SystemName, ManagementAddress: n.ManagementAddress, Capabilities: caps})
	}
	return cbsResult{
		obs:        func(o *netdevcontract.Observation) { o.LLDPNeighbors = listDataset(ns, incomplete) },
		incomplete: incomplete, redacted: rep,
		set: func(r *pb.ReadNetDeviceResponse) { r.Payload = &pb.ReadNetDeviceResponse_CbsLldp{CbsLldp: msg} },
	}, nil
}
