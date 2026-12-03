// SPDX-License-Identifier: AGPL-3.0-or-later

package netdevredact

// CBS part for the typed reads of ND-14 (version, VLANs, interfaces, MAC
// table, LLDP). These reads never return device text as such: the
// internal/cbsparse parsers keep only the typed fields of each table (the
// structural allowlist), and the MAC, port, VLAN and address fields are
// format-checked there and in netdevcontract. What remains as free text is
// a short list of labels (model, firmware, serial, VLAN names, port
// descriptions, LLDP chassis ID, port ID and system name). An admin may
// have typed a secret into one of them, so the fail-closed keyword rule of
// ADR 0010 D4 applies to each: a value that matches it is replaced as a
// whole by CBSRedactedMarker and counted as redacted:unknown. The rule is
// deliberately coarse ("key" also matches "monkey"); a false positive
// costs a label, a false negative would leak a secret.
//
// Configuration text (show running-config, the keyword list, the keyed
// fingerprints and digests of ND-07) is not handled here.

// CBSRedactedMarker replaces a free-text field of a typed CBS read whose
// value matches the fail-closed keyword rule. It carries no device text,
// does not itself match the rule and is printable ASCII.
const CBSRedactedMarker = "<redacted:unknown>"

// CBSReport counts what RedactCBSFields replaced. It holds numbers only.
type CBSReport struct {
	// Unknown counts the fields replaced by CBSRedactedMarker.
	Unknown int
}

// RedactCBSFields replaces, in place, every field whose value matches the
// fail-closed keyword rule (case-insensitive key, pass, secret, community,
// hash, psk, private, token or cert anywhere in the value) with
// CBSRedactedMarker. Nil pointers and empty values are left alone.
func RedactCBSFields(fields ...*string) CBSReport {
	var rep CBSReport
	for _, f := range fields {
		if f == nil || *f == "" {
			continue
		}
		if keywordRule.MatchString(*f) {
			*f = CBSRedactedMarker
			rep.Unknown++
		}
	}
	return rep
}
