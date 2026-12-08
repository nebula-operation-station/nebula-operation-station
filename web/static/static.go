// SPDX-License-Identifier: AGPL-3.0-or-later

// Package static holds the web UI's static assets, embedded into the
// binary. Vendored third-party files are pinned and recorded in
// VENDORED.md; the test in internal/web/ui verifies the recorded hash
// against the embedded bytes.
package static

import "embed"

// FS contains the static assets served under /static/. The self-hosted
// fonts (fonts/*.woff2, SIL OFL 1.1) are embedded; their licence texts stay
// in the repository next to them and are not served.
//
//go:embed htmx.min.js app.css chart-indicators.css icons.svg webauthn.js login.js setup.js nav.js time.js settings.js dashboard.js inventory.js bulkbar.js operations.js inventory-import.js repin.js inventory-enroll.js enroll-onestep.js schedules.js runbooks.js modules.js network.js discovery.js host.js formpost.js runop.js pinhosts.js software.js deployprofiles.js trafficmap-bridge.js trafficmap/*.js vuln.js assistant-ops.js assistant.js table.js fonts/*.woff2
var FS embed.FS
