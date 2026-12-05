// SPDX-License-Identifier: AGPL-3.0-or-later

package fwlogstore

import "net/netip"

// specialRanges are the private and special ranges of ADR 0012 D2 (spec 03
// v31-03-03): an address inside one of them is internal, as is every
// address inside an IPAM network. Everything else is external. The list is
// deliberately no wider than the spec names: every address counted as
// internal keeps its full form for 30 days instead of 7.
var specialRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // unspecified, "this network"
	netip.MustParsePrefix("10.0.0.0/8"),         // RFC 1918
	netip.MustParsePrefix("100.64.0.0/10"),      // CGNAT
	netip.MustParsePrefix("127.0.0.0/8"),        // loopback
	netip.MustParsePrefix("169.254.0.0/16"),     // link-local
	netip.MustParsePrefix("172.16.0.0/12"),      // RFC 1918
	netip.MustParsePrefix("192.0.0.0/24"),       // reserved (IETF protocol assignments)
	netip.MustParsePrefix("192.0.2.0/24"),       // documentation
	netip.MustParsePrefix("192.168.0.0/16"),     // RFC 1918
	netip.MustParsePrefix("198.18.0.0/15"),      // reserved (benchmarking)
	netip.MustParsePrefix("198.51.100.0/24"),    // documentation
	netip.MustParsePrefix("203.0.113.0/24"),     // documentation
	netip.MustParsePrefix("224.0.0.0/4"),        // multicast
	netip.MustParsePrefix("240.0.0.0/4"),        // reserved
	netip.MustParsePrefix("255.255.255.255/32"), // limited broadcast
	netip.MustParsePrefix("::/128"),             // unspecified
	netip.MustParsePrefix("::1/128"),            // loopback
	netip.MustParsePrefix("::ffff:0:0/96"),      // IPv4-mapped (never stored)
	netip.MustParsePrefix("100::/64"),           // reserved (discard-only)
	netip.MustParsePrefix("2001:db8::/32"),      // documentation
	netip.MustParsePrefix("3fff::/20"),          // documentation
	netip.MustParsePrefix("fc00::/7"),           // ULA
	netip.MustParsePrefix("fe80::/10"),          // link-local
	netip.MustParsePrefix("ff00::/8"),           // multicast
}

// classifier tells internal from external addresses for one operation.
type classifier struct {
	ipam []netip.Prefix
}

// external reports whether a is external: outside every IPAM network and
// outside every special range.
func (c classifier) external(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() {
		return false
	}
	for _, p := range specialRanges {
		if p.Contains(a) {
			return false
		}
	}
	for _, p := range c.ipam {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// reducedPrefix returns the /24 (IPv4) or /48 (IPv6) prefix of a.
func reducedPrefix(a netip.Addr) netip.Prefix {
	bits := ReducedPrefixV6
	if a.Is4() {
		bits = ReducedPrefixV4
	}
	p, _ := a.Prefix(bits)
	return p
}

// storedAddr is one address column: the canonical address text, or the
// reduced prefix text with the reduced flag.
type storedAddr struct {
	text    string
	reduced bool
}

// storeAddr returns how a is stored: reduced to its prefix if reduce is set
// and a is external, otherwise in full.
func (c classifier) storeAddr(a netip.Addr, reduce bool) storedAddr {
	if reduce && c.external(a) {
		return storedAddr{text: reducedPrefix(a).String(), reduced: true}
	}
	return storedAddr{text: a.String()}
}

// reduceStored reduces an already stored address column if it is a full
// external address. A reduced column or an unparsable value is returned as
// it is.
func (c classifier) reduceStored(s storedAddr) storedAddr {
	if s.reduced {
		return s
	}
	a, err := netip.ParseAddr(s.text)
	if err != nil {
		return s
	}
	return c.storeAddr(a, true)
}

// displayAddr is the fail-safe reading of a stored address at an age: a
// full external address whose hour is due for reduction is shown reduced.
func (c classifier) displayAddr(s storedAddr, due bool) storedAddr {
	if !due {
		return s
	}
	return c.reduceStored(s)
}
