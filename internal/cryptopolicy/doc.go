// SPDX-License-Identifier: AGPL-3.0-or-later

// Package cryptopolicy holds tests that guard the key exchange policy of NOS
// and contains no production code.
//
// NOS relies on the Go default X25519MLKEM768 under TLS 1.3 and on the
// golang.org/x/crypto/ssh default key exchanges, both of which negotiate a
// hybrid post-quantum key exchange. Code that pins the TLS curve preferences
// or the SSH key exchange list replaces those defaults and silently switches
// the hybrid post-quantum key exchange off. The tests in this package
// therefore fail when non-test code pins either, unless an allowlisted and
// documented exception exists (see docs/implementation/crypto-inventory.md),
// and they check that the toolchain in use still negotiates X25519MLKEM768
// by default.
package cryptopolicy
