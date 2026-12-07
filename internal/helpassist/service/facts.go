// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"
	"errors"
	"net/netip"
	"strings"

	"github.com/nebula-operation-station/nebula-operation-station/internal/helpfacts"
)

// Facts supplies the inventory data of the opt-in questions of ADR 0014
// D3. The server implements it later: it returns the inventory source
// and the authorisation check of the inventory page, so that the
// projector sees exactly the hosts and the visibility the user already
// has. This package never imports an inventory package (ADR 0014 A1);
// this interface is the seam.
//
// When Config.Facts is nil, a question with FactsOptIn is refused with
// ErrFactsUnavailable: the service never silently drops an explicit
// opt-in.
type Facts interface {
	// Input returns the helpfacts request input for one user: the
	// inventory source that lists the hosts, and the Visibility check
	// the inventory page uses for the asker. A nil source or a nil
	// Visibility check makes the projection fail closed.
	Input(ctx context.Context, user string) (helpfacts.Source, helpfacts.Visibility, error)
}

// ErrFactsUnavailable reports that a question opted in to inventory
// facts but the configuration holds no Facts. The text is fixed; it
// never names the question.
var ErrFactsUnavailable = errors.New("help assistant: inventory facts requested but not configured")

// ErrTooManySourceAddresses reports a configuration with more NOS source
// addresses than helpfacts.MaxSourceAddresses allows. The text is fixed;
// it never echoes an address.
var ErrTooManySourceAddresses = errors.New("help assistant: too many NOS source addresses")

// ErrInvalidSourceAddress reports a configuration with a NOS source
// address that is not a valid IP address. The text is fixed; it never
// echoes an address.
var ErrInvalidSourceAddress = errors.New("help assistant: invalid NOS source address")

// hostSet is the V5 trusted host set of one question (ADR 0014 D4): the
// host values a command of an answer may carry without the V5 check
// flagging it. Its sources are exactly the three of the ADR: the exact
// host literals of the question, the endpoint addresses of the projected
// fact hosts and the admin-set NOS source addresses. Display names,
// inventory IDs and OS strings are never added, and a CIDR in a question
// admits no address by itself.
type hostSet map[string]bool

// newHostSet returns an empty trusted host set.
func newHostSet() hostSet { return hostSet{} }

// addSourceAddresses records the admin-set NOS source addresses (ADR
// 0014 Q6). They are already canonical strings from the configuration.
func (h hostSet) addSourceAddresses(addrs []string) {
	for _, a := range addrs {
		h.add(a)
	}
}

// addQuestionTokens records the exact host literals of the question: its
// IP literals and its DNS-style names, both through the same matcher the
// fact projector uses, so the set and the facts see the same hosts. The
// CIDR literals of the question are deliberately not added: a CIDR alone
// admits no host value.
func (h hostSet) addQuestionTokens(question string) {
	q := helpfacts.ParseQuestionHostValues(question)
	for _, a := range q.Addresses {
		h.add(a)
	}
	for _, n := range q.Names {
		h.add(n)
	}
}

// addFacts records the endpoint addresses of the projected fact hosts. A
// nil result adds nothing.
func (h hostSet) addFacts(res *helpfacts.Result) {
	if res == nil {
		return
	}
	for _, f := range res.Hosts {
		for _, ep := range f.Endpoints {
			h.add(ep.Address)
		}
	}
}

// add records one host value in its canonical comparison form. An empty
// value is dropped: it could never pass the host placeholder class and
// must not sit in the set.
func (h hostSet) add(value string) {
	if value == "" {
		return
	}
	h[normalizeHostValue(value)] = true
}

// admits reports whether every value is in the set. An empty value list
// is admitted (there is nothing to check).
func (h hostSet) admits(values []string) bool {
	for _, v := range values {
		if !h.has(v) {
			return false
		}
	}
	return true
}

// has reports whether the canonical form of value is in the set.
func (h hostSet) has(value string) bool {
	if value == "" {
		return false
	}
	return h[normalizeHostValue(value)]
}

// normalizeHostValue returns the canonical comparison form of one host
// value: an IP literal becomes its canonical text form, a name is
// lower-cased. Both sides of every V5 comparison — every set entry and
// every checked value — pass through this one function, so an address
// written as an IP and a name that spells the same host stay distinct
// forms by construction.
func normalizeHostValue(value string) string {
	if addr, err := netip.ParseAddr(value); err == nil {
		return addr.String()
	}
	return strings.ToLower(value)
}
