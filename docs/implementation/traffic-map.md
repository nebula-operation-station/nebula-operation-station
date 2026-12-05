# Traffic map (ADR 0009): final state

The traffic map shows the network as a node graph built from the server's
own inventory records plus bounded, validated reports. The operator-facing
walkthrough is in the admin guide, section 9.9; the design decisions and
their rationale are in [`../adr/0009-traffic-map.md`](../adr/0009-traffic-map.md);
the untrusted-input rules are in
[`../spec/09-untrusted-host-data.md`](../spec/09-untrusted-host-data.md).

## What is implemented

### `net.facts` (built-in read-only action)

`internal/executions/actions/scripts/net_facts.sh` collects a fixed network
snapshot on the managed host: endpoints (`ip addr`, `ip link`), routes,
neighbors, sockets (`ss -tinuaH`, including the TCP byte counters) and,
where the tools exist, bridge VLANs, LLDP and conntrack. Every section is
marked `ok`, `unavailable` or `absent`, so a missing tool is distinguishable
from a failure.

- **No process names, no sudo.** `ss` runs without `-p`. The optional sudo
  rule for `ss -p` (ADR 0009, open question Q3) was **not adopted**: the
  action needs no root or sudo on the host, and a sockets report that
  contains a `users:((…))` column — that is, one from a wrapped or replaced
  `ss` — is rejected as `invalid` with an empty table, so a compromised host
  cannot inject process names.
- **Read-only allowlist.** `net.facts` is a built-in LOW-risk action on the
  read-only allowlist (`internal/permit/lease.go`), so it can be leased
  under a read grant (admin guide 9.4): 7- or 30-day duration, 15-minute
  minimum interval per action, 24 runs per host per rolling hour by default
  (max 240), shared across all leased actions, no catch-up. The executor
  re-checks the allowlist and the LOW rating on every run.

### Decoding and ingest

- `internal/netfacts` decodes the report: bounded JSON, explicit section
  schemas, size limits, UTF-8 checks. Anything malformed is rejected, not
  partially accepted.
- `internal/trafficingest` turns an accepted report into store writes:
  endpoint reports (MAC → owner, with the server's own records winning
  disputes), hourly flow buckets and gateway claims. Raw LLDP and conntrack
  sections are not parsed; they stay in the execution result (its normal
  lifecycle), not in the traffic store.

### Store and retention

`internal/trafficstore` (SQLite) holds the tables `net_endpoints`,
`net_endpoint_reporters`, `net_endpoint_addresses`, `flow_buckets`,
`traffic_counts` and `traffic_store_lock`, plus the guest-NIC tables
(migration 0034) that keep Proxmox provider claims separate from observed
tiers.

- **Retention is configurable: `traffic.retention_days`, 1–21 days, default
  21** (previously: not exposed; `nebula-server` always opened the store with
  the 21-day default). The value is read from the server config:
  `internal/serverconfig/config.go` (`TrafficConfig.RetentionDays`,
  `TrafficConfig.EffectiveRetentionDays`, `DefaultTrafficRetentionDays`;
  `Config.Validate` rejects values outside 1–21).
  `trafficRetention` in `cmd/nebula-server/config.go` re-checks the range and
  returns the duration. `cmd/nebula-server/main.go` passes that one value to
  every reader and writer: the traffic ingest (`newTrafficIngest` in
  `cmd/nebula-server/traffic.go`), the PVE import (`newPVEImport` in
  `cmd/nebula-server/pveimport.go`), the connections pages
  (`newConnectionsPages` in `cmd/nebula-server/connections.go`) and the
  traffic map (`mountTrafficMap` in `cmd/nebula-server/trafficmap.go`).
- **Ceiling is 21 days**: `trafficstore.DefaultRetention` (= `flowagg.Retention`).
  `trafficstore.NewWithRetention` accepts only a retention in `(0, 21 d]`, so
  the setting can shorten retention but never extend it (ADR 0009 D3).
  Pruning runs during a full Sync, which happens at least once per clock hour
  (see Server wiring).
- The map's and the connections pages' windows (1 h / 24 h / 7 d / 21 d,
  default 24 h) are clamped to the configured retention.

### Server wiring

`cmd/nebula-server/trafficmap.go` and `traffic.go` mount the map. A cheap
change check runs every `trafficCheckInterval` (30 s); a full Sync — which
reconciles ownership and prunes — runs only when a `net.facts` host run
finished since the last one, the server's host records changed, or a clock
hour passed.

### Web UI

- `internal/web/api/trafficmap` builds the graph and the per-node
  connections; `internal/web/ui/trafficmap` renders the page at `/traffic`.
  The graph is drawn in a sandboxed iframe without cookies, so the renderer
  cannot read the session.
- `internal/web/ui/connections` renders the *Connections* tab of the host
  page (`/hosts/ID/connections`) and the asset page
  (`/network/a/ID/connections`): peer (linked when the peer is a managed
  host or asset), direction, protocol and port, process name (always empty:
  no process names are collected, see *Privacy* below; previously: "process
  name when known"), bytes in/out, first and last seen, source tier and the
  reporting host.
  Byte counts from socket snapshots are lower bounds and are marked as
  such; flows whose endpoints are not inventory nodes are counted as
  unmapped, not drawn.

### Firewall layer (ADR 0009 D1, ADR 0012 D5 amendment 2026-12-01; ticket ns-tm02)

An admin-only, switchable layer "Firewall" that draws the hourly firewall
log aggregates (`fwlog.db`, ADR 0012 D5) over the map (previously: the
traffic map had no firewall-log data).

- **Store read.** `fwlogstore.(*Store).TrafficLayer` streams the traffic
  rows of a window newest hour first from the covering index
  `fwlog_traffic_layer` (migration `0003_fwlog_traffic_layer.sql`: hour
  first, then every column the read needs; SQLite picks it on its own, no
  row lookup, no sort) and folds them in Go per internal source, internal
  destination, action and rule (previously, fix round 1: one SQL
  `GROUP BY` of the raw addresses through the non-covering index
  `fwlog_traffic_hour`, whose temporary B-tree was built before the first
  row arrived, so at lab volume the budget could pass with nothing read).
  Every external address (outside the IPAM networks and the special
  ranges, or stored as a reduced /24 or /48 prefix) becomes the one
  external end inside the store, so no external address leaves it
  through this read. Hours past the 30-day retention are never read, also
  before the pruning ran. Bounds: `MaxLayerEdges` (4,000), `MaxLayerKeys`
  (50,000 folded keys held; past it the largest half so far stays and
  the rest is left out, each left-out key counted once and its later rows
  skipped; previously: new keys dropped in scan order and counted once
  per row), at most 200,000 left-out keys remembered, `MaxLayerRows`
  (10,080,000 = 21 days at the per-hour key cap of one device;
  previously `MaxLayerGroups`, 500,000) and a wall-clock budget
  `MaxLayerDuration` (5 s, a context deadline); a cut is reported
  (`OmittedEdges`, `ScanCut`; with `ScanCut` the edges cover the newest
  hours read), never silent. The index is a second copy of these columns
  on disk. Measured (`TestTrafficLayerReadsTwentyOneDays`, development
  host, 2026-12-05): 21 days at 1,000 keys per hour (504,000 rows, 5 % of
  the per-hour key cap) in 1.25 s against 0.9 to 1.0 s for one plain read
  of the same rows; the previous read needed 2.8 s for its SQL alone. The
  test bounds the read at 2.5 times the plain read on the same machine
  and, without the race detector, at `MaxLayerDuration`; under the race
  detector it runs a tenth of the volume.
- **Server side, admin-only.** `internal/web/ui/trafficmap`
  (`firewall.go`) takes `Options.Firewall` (`FirewallOptions`: `IsAdmin`,
  `Source`, `Nodes`, `Now`). For admins the page shows the switch
  "Firewall layer: on/off" next to the windows (`?firewall=on`); with it
  on, the iframe loads `GET /traffic/frame?firewall=on&window=W`, the
  renderer document with the layer data in its `data-firewall`
  attribute (same CSP and sandbox as the plain renderer document). For
  everyone else the layer does not exist: no switch, `firewall` is an
  unknown parameter (400), the layer frame answers 404 and the store is
  never read. The layer is never part of `GET /api/v1/trafficmap`.
- **Default off.** The layer is off when the map opens (spec 12
  v31-12-05, "spec choice, most restrictive"; `firewallDefaultOn`).
- **Mapping.** Internal ends are mapped to map node IDs through the node
  addresses from the server's own records (inventory hosts and IPAM
  assets, the same records the map API uses); an address claimed by more
  than one node, or by none, is not drawn and is counted
  (`unmatched_addresses`, `not_drawn`). This is current-state matching;
  ADR 0012 FW-1 (point-in-time matching) is still open. External ends go
  to the collective node "Internet/extern" (ADR 0012 FW-2 still open).
- **Edges.** One edge per source end, destination end and allowed/denied;
  allowed and denied are never merged. Each edge carries the logged
  actions, up to 4 rule names, up to 4 firewall device IDs, sessions,
  bytes and an `incomplete` flag. At most `MaxFirewallEdges` (1,000)
  edges and `MaxFirewallBytes` (512 KiB); cuts are counted: `omitted`
  counts map edges left out here, `omitted_log_keys` the folded log keys
  the store left out before the mapping (previously, fix round 1: both
  added into `omitted`, mixing units), and a store read stopped early is
  shown as "the log read stopped early".
- **Renderer.** `web/static/trafficmap/firewall.js` (booted by
  `firewall-boot.js`) validates the data like the model and draws the
  node "Internet/extern" outside the ring of zones, allowed edges solid,
  denied edges dashed, red and labelled "denied" in text, a notice with
  every count that is not drawn ("only traffic the firewall logged") and,
  on hover, a tooltip with ends, source ("Firewall log" and device IDs),
  action, sessions, bytes and rule. Text is drawn with `fillText` only;
  the data holds no address, so nothing can be copied out. The layer
  builds no links (ADR 0012 FW-3 still open).
- **Not wired yet.** `cmd/nebula-server` does not pass
  `FirewallOptions` to the page yet (outside the ns-tm02 scope), so the
  layer is not visible in a running server until that wiring lands.

### Data tiers

- **Tier 1 — managed hosts.** `net.facts` reports (above).
- **Tier 2 — Proxmox.** `cmd/nebula-pve-collector` reports each guest NIC's
  bridge, VLAN and MAC; the server maps the MAC to the tap interface. These
  are the provider's claims about guest configuration, not observations of
  traffic (stored in the guest-NIC tables, never in the observed tiers).
- **Tiers 3–4 — sensors and DNS.** Planned, not implemented.

Every stored row names its reporter and its tier, because a host can lie
about its connections (spec 09).

### Software catalog and icons

- `internal/web/ui/software` + `cmd/nebula-server/software.go` serve the
  software catalog (`/software`), the unknown queue
  (`/software/unknown`) and the icon pages (`/software/icon/KEY`, per asset
  `/software/assets/icon?id=ASSET`).
- `cmd/nebula-server/software.go` holds the icon service wiring
  (`newIconWiring`: store in `<data_dir>/icons`, spool, import loop every
  15 s), `run` starts it, and `software.Handler` mounts `/icons/` with it.
  The icon pages offer fetch, upload and rollback; each change logs an
  `audit` event. The wiring is tested through the full middleware and
  session chain (`cmd/nebula-server/software_icons_test.go`) and through
  the real `run` (`cmd/nebula-server/software_run_icons_test.go`).
- Admin means a web session with a user name: sessions have no roles. The
  change routes are refused without a session (401), without a user name
  (403) and without the public `Origin` (403, the CSRF check of all forms).
- `internal/iconfetch` + `cmd/nebula-iconfetch` is the one-shot fetcher
  (like `nebula-discovery`): spool `/var/lib/nebula/iconfetch`, results kept
  24 h, host allowlist via `-allow` (default `avatars.githubusercontent.com`
  and `upload.wikimedia.org`). The server checks the same URL policy with the
  default list; it has no allowlist setting, so `-allow` can only narrow
  what is fetched. Fetch URLs with a query string are refused: the catalog
  records none (signed URLs carry their secret there).
- `deploy/install.sh` does not provision the spool. Without it a fetch
  answers 503 and uploads and rollbacks still work. Provisioning needs what
  `nebula-iconfetch.service` lists, plus `ReadWritePaths` for `jobs/` in the
  server's drop-in (the server unit is `ProtectSystem=strict`).
- `internal/iconstore` sanitizes every icon: only PNG, JPEG or GIF input up
  to 256 KiB and 1024 px is accepted, re-encoded as fresh 64×64 and 128×128
  PNGs (SVG, WebP, ICO and BMP are rejected), stored and served keyed by
  SHA-256.

## Privacy

The traffic store holds hourly aggregates only: endpoint addresses and MACs,
protocol, port, byte counts, connection counts and the reporting host. It
holds no packet contents, no DNS names, no process names and no
credentials. Host-reported data (names, banners, LLDP text) is untrusted:
size-limited, validated and rendered as text only.

## Not implemented

- The server wiring of the Firewall layer (`cmd/nebula-server`:
  `FirewallOptions` with the firewall log store, the admin rule and the
  map nodes).
- Threat aggregates in the Firewall layer (the layer shows traffic
  aggregates only).
- Tiers 3–4 (sensors, DNS) and their parsers.
- An allowlist setting in the server configuration.
- A sudo rule for `ss -p` (deliberately not adopted; see above).
