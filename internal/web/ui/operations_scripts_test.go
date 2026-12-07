// SPDX-License-Identifier: AGPL-3.0-or-later

package ui_test

import (
	"strings"
	"testing"
)

// operations.js reads the global nebulaWebAuthn on load, so the list page
// must load webauthn.js first; without it the browser reports
// "nebulaWebAuthn is not defined" as a page error.
func TestOperationsListLoadsWebAuthnBeforeOperationsJS(t *testing.T) {
	body := getBody(t, opsHandler(t, &fakeOps{}, nil), "/operations")
	wa := strings.Index(body, `src="/static/webauthn.js"`)
	ops := strings.Index(body, `src="/static/operations.js"`)
	if wa < 0 || ops < 0 || wa > ops {
		t.Errorf("webauthn.js must load before operations.js (webauthn %d, operations %d)", wa, ops)
	}
}
