// SPDX-License-Identifier: AGPL-3.0-or-later

package nosclient

import (
	"errors"
	"net"
	"strings"
)

// ErrTLSVersion: the server (normally the operator's reverse proxy) does
// not offer TLS 1.3. The agents require TLS 1.3 toward NOS because only
// TLS 1.3 negotiates the hybrid post-quantum key exchange. It is not
// retried.
var ErrTLSVersion = errors.New("reverse proxy must offer TLS 1.3")

// Texts crypto/tls gives for a protocol version mismatch. crypto/tls has no
// exported error for them on a TCP connection, so the text is matched.
const (
	// tlsAlertProtocolVersion is the text of a protocol_version alert (70)
	// that the server sent: it supports no version the client offered.
	tlsAlertProtocolVersion = "tls: protocol version not supported"
	// tlsServerPickedOldVersion starts the error of a server that answered
	// with a version below the client's minimum.
	tlsServerPickedOldVersion = "tls: server selected unsupported protocol version"
)

// IsTLSVersionError reports whether err is a TLS handshake failure because
// client and server share no protocol version: the server sent a
// protocol_version alert, or it chose a version below TLS 1.3. Every other
// TLS failure (certificate, handshake_failure, ...) reports false.
func IsTLSVersionError(err error) bool {
	if err == nil {
		return false
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" && op.Err != nil && op.Err.Error() == tlsAlertProtocolVersion {
		return true
	}
	return strings.Contains(err.Error(), tlsServerPickedOldVersion)
}
