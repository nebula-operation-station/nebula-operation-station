// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"context"
	"fmt"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
)

// Network device typed reads (ADR 0010 D4; ND-12 part 1).
//
// ReadNetDevice is callable by the netdev-collector and the admin only
// (MethodRoles). It validates the request, refuses unknown reads, unknown,
// removed and blocked devices and a read of the other device family,
// refuses every read while a credential set or rotation has not yet
// revoked the device's leases (netDevCredWriteMu), then
// requires an approved device read lease and spends it
// (checkNetDeviceGrant, ND-13). The read then runs the device I/O of
// netdev_read_panos.go or netdev_read_cbs.go (ND-14).

// netDeviceReadFamilies maps every typed read to the one device family it
// applies to. A value missing here is not a read and is refused.
var netDeviceReadFamilies = map[pb.NetDeviceRead]netdevcontract.Family{
	pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION:           netdevcontract.FamilyCBS,
	pb.NetDeviceRead_NET_DEVICE_READ_CBS_VLANS:             netdevcontract.FamilyCBS,
	pb.NetDeviceRead_NET_DEVICE_READ_CBS_INTERFACES:        netdevcontract.FamilyCBS,
	pb.NetDeviceRead_NET_DEVICE_READ_CBS_MAC_TABLE:         netdevcontract.FamilyCBS,
	pb.NetDeviceRead_NET_DEVICE_READ_CBS_LLDP:              netdevcontract.FamilyCBS,
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES:           netdevcontract.FamilyPANOS,
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_OBJECTS:         netdevcontract.FamilyPANOS,
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_SECURITY_RULES:  netdevcontract.FamilyPANOS,
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_NAT_RULES:       netdevcontract.FamilyPANOS,
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_RULE_HIT_COUNTS: netdevcontract.FamilyPANOS,
	// Firewall log reads (netdev_log.go, NS-12).
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_LOG_TRAFFIC_HOURLY: netdevcontract.FamilyPANOS,
	pb.NetDeviceRead_NET_DEVICE_READ_PANOS_LOG_THREAT_HOURLY:  netdevcontract.FamilyPANOS,
}

// netDeviceReadFamily returns the device family of a typed read and false
// for UNSPECIFIED or any value outside the closed set.
func netDeviceReadFamily(r pb.NetDeviceRead) (netdevcontract.Family, bool) {
	f, ok := netDeviceReadFamilies[r]
	return f, ok
}

// ValidateReadNetDeviceRequest validates a ReadNetDevice request and
// returns a codes.InvalidArgument status error for a nil request, a
// malformed device_id (netdevcontract.ValidDeviceID), a read outside the
// closed NetDeviceRead set, a log read whose hour_unix is not the start of
// a UTC hour, or any other read with an hour_unix. It reads no state; the
// hour's age against the executor clock is checked by ReadNetDevice.
func ValidateReadNetDeviceRequest(req *pb.ReadNetDeviceRequest) error {
	if req == nil {
		return status.Error(codes.InvalidArgument, "read network device: request is nil")
	}
	if !netdevcontract.ValidDeviceID(req.DeviceId) {
		return status.Error(codes.InvalidArgument, "read network device: malformed device_id")
	}
	if _, ok := netDeviceReadFamily(req.Read); !ok {
		return status.Error(codes.InvalidArgument, "read network device: unknown read")
	}
	if _, isLog := fwlogReadType(req.Read); !isLog {
		if req.HourUnix != 0 {
			return status.Error(codes.InvalidArgument, "read network device: hour is only valid for a log read")
		}
	} else if _, ok := netdevcontract.FWLogHourFromUnix(req.HourUnix); !ok {
		return status.Error(codes.InvalidArgument, "read network device: hour is not the start of a UTC hour")
	}
	return nil
}

// ReadNetDevice runs one typed read against one registered device. It
// refuses every request it cannot serve or that no device read lease
// authorizes. A PAN-OS read is served by readPANOS, a CBS read by readCBS,
// both after the spend.
//
// ReadNetDeviceResponse bounds none of its repeated or string fields; both
// paths enforce the per-read limits of ADR 0010 D3/D4 (for CBS the
// cbscli output caps, the cbsparse limits such as the 8,192 MAC-entry
// cap) and netdevcontract.ValidateObservation.
func (s *Service) ReadNetDevice(ctx context.Context, in *pb.ReadNetDeviceRequest) (*pb.ReadNetDeviceResponse, error) {
	if err := ValidateReadNetDeviceRequest(in); err != nil {
		return nil, err
	}
	// No read is authorized while a credential write is between its vault
	// commit and its lease revocation (netDevCredWriteMu): the new version
	// is visible then while a lease approved ahead of the registry for it
	// may still be active. Refused, not queued: the caller retries.
	if !netDevCredWriteMu.TryRLock() {
		return nil, status.Error(codes.Unavailable, "read network device: a credential change is in progress; retry later")
	}
	defer netDevCredWriteMu.RUnlock()
	if s.db == nil {
		return nil, s.netDevReadFailed(ErrNetDevNoStore)
	}
	dev, ok, err := s.db.GetNetDevice(in.DeviceId)
	if err != nil {
		return nil, s.netDevReadFailed(fmt.Errorf("load network device %s: %w", in.DeviceId, err))
	}
	switch {
	case !ok || dev.TombstonedAt != nil:
		return nil, status.Error(codes.NotFound, "read network device: device not found")
	case dev.Blocked:
		return nil, status.Error(codes.FailedPrecondition, "read network device: device is blocked")
	}
	if fam, _ := netDeviceReadFamily(in.Read); fam != dev.Family {
		return nil, status.Error(codes.InvalidArgument, "read network device: read does not apply to the device family")
	}
	// A log read names a completed UTC hour within the 30-day retention by
	// the executor clock; anything else is refused before the lease is spent.
	_, isLog := fwlogReadType(in.Read)
	hour, _ := netdevcontract.FWLogHourFromUnix(in.HourUnix)
	if isLog && !netdevcontract.CheckFWLogHourRequest(hour, s.clock()) {
		return nil, status.Error(codes.InvalidArgument, "read network device: hour is not a completed UTC hour of the last 30 days")
	}
	// Refusals that need no lease come before the spend: a device the read
	// path cannot verify, and a device with a read in flight (one session
	// or request per device at a time, ADR 0010 D3).
	if dev.Family == netdevcontract.FamilyPANOS {
		if err := checkPANOSReadable(dev); err != nil {
			return nil, err
		}
	}
	if !acquireNetDevRead(dev.ID) {
		return nil, status.Error(codes.Unavailable, "read network device: another read of the device is in progress; retry later")
	}
	defer releaseNetDevRead(dev.ID)
	grant, err := s.checkNetDeviceGrant(ctx, in.DeviceId, in.Read, s.clock())
	if err != nil {
		st := netDeviceGrantStatus(err)
		if status.Code(st) == codes.Internal {
			return nil, s.netDevReadFailed(err)
		}
		return nil, st
	}
	// The read is authorized and its spend is recorded. readPANOS serves the
	// log reads too (readPANOSLog), so device I/O has the same two entries.
	if dev.Family == netdevcontract.FamilyPANOS {
		return s.readPANOS(ctx, dev, grant, in.Read, hour)
	}
	return s.readCBS(ctx, dev, grant, in.Read)
}

// netDevReadFailed logs an internal read failure and returns the fixed
// message; store errors are not passed to the caller.
func (s *Service) netDevReadFailed(err error) error {
	if s.log != nil {
		s.log.Error("netdev: read failed", "error", err.Error())
	}
	return status.Error(codes.Internal, netDevRPCFailed)
}
