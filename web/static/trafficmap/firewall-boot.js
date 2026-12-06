// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Boot script of the Firewall layer renderer document (ADR 0009 D1,
// served admin-only as /traffic/frame?firewall=on&window=W), loaded as
// <script type="module"> under the frame's strict CSP. It starts the
// traffic map in the element with id "trafficmap" with the layer read from
// its data-firewall attribute. The traffic model still arrives from the
// parent page through the bridge.

import { startTrafficMap } from "./main.js";
import { readFirewall, REJECTED } from "./firewall.js";

const root = document.getElementById("trafficmap");
// This document always carries a layer; a missing one is a rejection,
// never a silently normal map.
if (root) startTrafficMap(root, { firewall: readFirewall(root) || REJECTED });
