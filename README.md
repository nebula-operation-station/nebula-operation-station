# Nebula Operation Station

A self-hosted operations control plane for Linux homelabs (about 5 to 100 hosts). It keeps an inventory of your hosts, Proxmox VE clusters, VMs and containers, patches and operates them over SSH, rolls changes out in stages and records every privileged action in a signed audit trail. Credentials live in a separate executor that checks every action on its own, so a compromised web server does not hand out your keys.

> **Status: alpha, 0.9 Beta in preparation.** The code for Release 0.9 (inventory, patching, services, Docker, staged rollouts, runbooks, signed modules, IPAM, discovery, signed events, backup and restore, Debian packages and containers) is complete and passes the test suite; the lab run on real hosts is still pending. Since then the Proxmox VE integration has grown into day-to-day operations, guest provisioning and batch approval are merged, the server side of vulnerability management is merged, and read-only support for network devices (Cisco CBS switches, Palo Alto firewalls) is being built. Try it in a lab, not in production.

## What it does

- **Inventory and org chart.** Hosts, Proxmox nodes, VMs, LXC containers, Compose stacks and Docker containers in one tree, with patch state, container update status, datastores and their fill level, live CPU, RAM and disk values, and a details panel per box.
- **Patching and operations.** OS updates, service and container actions, reboots and your own runbooks, run agentless over SSH against pinned host keys.
- **Staged rollouts.** Plans run stage by stage with failure thresholds, postchecks and gates. A whole plan (for example twelve updates and three restarts) is approved once with a security key, and the executor still checks every member.
- **Proxmox VE.** Clusters and standalone hosts are added once with a least-privilege API token and a pinned TLS certificate; the executor reads them through bounded, approved read grants. Guest power (shutdown, reboot, stop, reset) and guest snapshots (create, delete, rollback) are approved like any other change, with risk classes from MEDIUM to CRITICAL. Both are set in nebula-server (`cmd/nebula-server/main.go:589-590`), and the chart shows a Power section on running guests of active remotes (`internal/web/ui/guestactions.go:32-33,193-200`). The snapshot page `/pve/guests/snapshots` is registered (`internal/web/ui/ui.go:720`), but no link from the chart to it was found in `internal/web/ui`, and the chart rendering was not checked in a browser. Backup now, migration and node reboot have executor code (`internal/executor/pve_guest_backup.go`, `pve_guest_migrate.go`, `pve_node_reboot.go`) but no RPC in `proto/nebula/executor/v1/executor.proto`, so the chart cannot offer them. OS updates work from the chart for a guest that is linked to a managed host (`internal/web/ui/chart.go:421-434`); a PVE node and an unlinked guest are read-only (`chart.go:374-375,427,431`). See the [Proxmox operator guide](docs/operator/proxmox.md) for setup (previously: "From the chart you can propose guest shutdown, reboot, stop and reset, snapshots (create, delete, rollback), a backup now, a migration within the cluster, a node reboot and OS updates").
- **Guest provisioning.** Versioned deploy profiles with presets, a signed image catalog, cloud-init provisioning through a deploy wizard and enrollment of the new guest ([ADR 0008](docs/adr/0008-guest-provisioning.md)).
- **Network.** IPAM, discovery scans and device lists. Network devices (Cisco CBS switches, Palo Alto PAN-OS firewalls) are to be read with a dedicated read-only account through the executor: VLANs, ports, LLDP neighbours, zones, rules and hit counts. The read path is not wired yet: the executor's device read returns `Unimplemented` (ND-14, `internal/executor/netdev_read.go:112`), and nebula-server does not register the device pages (`NetDevPages` has no caller). Previously: "are read ... with a device inventory in the UI and a firewall view in progress". See [ADR 0010](docs/adr/0010-network-devices.md).
- **Vulnerability management.** CVE findings per host, container image and network device, prioritised by NOS (KEV, EPSS, CVSS, criticality), with attack path pages mounted in nebula-server but no path computation yet (the source reports no paths, `cmd/nebula-server/attackpaths.go:19-26`); feeds are fetched and matched by a separate, minimal agent with fixed tools, never by the server ([ADR 0011](docs/adr/0011-vulnerability-management.md)). Advisory only: nothing here proposes or runs a change.
- **Audit and recovery.** Signed events, backup and restore with `age`, and release manifests signed with an offline hardware key ([release signing](docs/admin/release-signing.md)).

How-tos and a FAQ for running it: the [operator handbook](docs/handbook/README.md).

## Screenshots

Taken from the test harness's preview mode with demo data (`go run ./test/browser/harness -preview PORT /absolute/empty/dir`, then open `http://localhost:PORT`), dark theme.

| Dashboard | Inventory |
| --- | --- |
| ![Dashboard with a host-key mismatch alert, host overview tiles and executor state](docs/screenshots/dashboard-dark.png) | ![Inventory with status, updates, containers and pinned key per host](docs/screenshots/inventory-dark.png) |
| **Host: containers** | **Host: pending updates** |
| ![Host page, containers tab with update status per image](docs/screenshots/host-containers-dark.png) | ![Host page, updates tab](docs/screenshots/host-updates-dark.png) |
| **Operations** | **Proxmox VE remotes** |
| ![Operations with an approval waiting, running and finished operations and read refreshes](docs/screenshots/operations-dark.png) | ![Proxmox remotes: a cluster and a standalone node with pinned TLS trust and collector state](docs/screenshots/pve-remotes-dark.png) |

Org chart: a Proxmox node with its guests (backup state, vulnerability summary, actions to propose security or all updates) and its datastore with fill level; below it the staged OS update across DEV, QA and PROD:

![Org chart with guests, datastore and staged OS update](docs/screenshots/chart-dark.png)

Network, quick mode (scan, devices, usage), and the deploy runs of guest provisioning:

| Network | Deploy runs |
| --- | --- |
| ![Network page in quick mode](docs/screenshots/network-dark.png) | ![Deployment runs with target node, VMID, risk and state](docs/screenshots/deploy-dark.png) |

On a phone: [inventory](docs/screenshots/inventory-phone-light.png). Light, dark or system theme under Settings → Appearance; the sidebar collapses to icons.

## Coming next: traffic map

A zoomable map of who talks to whom ([ADR 0009](https://github.com/nebula-operation-station/nebula-operation-station/pull/232), proposed). Zoomed out you see each VLAN and the traffic it sends through the router hop; closer in, the individual connections; a click on a host shows its top connections, and its inventory page lists every connection with peer, port, bytes and when it was last seen.

![Traffic map prototype with demo data: VLANs as coloured nebulae, hosts as stars, connections as light beams through the router hop](docs/screenshots/trafficmap-preview.png)

*Prototype with generated demo data for 100 hosts.* Hosts are stars sized by their assigned resources, connections are beams whose width and brightness follow the traffic volume (top 5 per host, 21 days of history), and the spikes of a star show patches, general health, disk and load. Software symbols appear as you zoom in: first per Proxmox host, then per guest, then the containers under Docker. The data comes agentlessly from read grants (neighbor tables, routes, VLANs, sockets) and the Proxmox collector; devices NOS sees but does not manage show up as unknown until you add them. Icons are only ever served by NOS itself after being re-encoded, never loaded from other sites. The parsers, the flow store, the software catalog, the icon pipeline and the WebGL2 renderer (with a Canvas 2D fallback) are merged; the API, the page and the connections tab are mounted in nebula-server (`cmd/nebula-server/main.go:636-655`, `:706`). Previously: "the API, the page and the connections tab are in progress".

## How it is built

`nebula-server` serves the web UI and plans work but holds no keys and cannot execute anything. `nebula-executor` holds SSH keys and Proxmox tokens, listens only on a Unix socket, identifies callers by their kernel-reported UID, and authorizes each run against a permit bound to the exact artifact, targets, parameters and credentials that a human approved with WebAuthn (a YubiKey or another security key) or the `nebula` CLI. Standing read grants let routine reads (facts, updates, container and Proxmox status) run without a prompt each time, within a fixed scope, budget and expiry. Managed hosts need no agent. Details: [`docs/spec/00-index.md`](docs/spec/00-index.md), decisions in [`docs/adr/`](docs/adr/).

## Roadmap

Current day-to-day status, work in progress and open maintainer decisions: [docs/status.md](docs/status.md).

| Area | State |
| --- | --- |
| Release 0.9 (milestones 0–10) | code complete; release draft v0.9.0-beta.1 prepared on 2026-11-04, not yet published; release notes updated (#992) and release build pipeline merged (#1001, #1003, #1004); CI on GitHub-hosted runners (#1010); running in the reference lab since then, formal integration run on clean VMs pending |
| Proxmox VE, phase 1 (read-only inventory, datastores, org chart, live values) | merged ([ADR 0006](docs/adr/0006-proxmox-integration.md)) |
| Proxmox VE, phase 2 (guest and node actions, updates from the chart) | guest power and snapshot controls wired in nebula-server (`cmd/nebula-server/main.go:589-590`); backup now, migration and node reboot: executor code only, no RPC (`proto/nebula/executor/v1/executor.proto`); OS updates from the chart for linked guests (`internal/web/ui/chart.go:421-434`) ([operator guide](docs/operator/proxmox.md)) (previously: "guest power, snapshots, backup now, migration, node reboot and OS updates from the chart merged; follow-ups in progress") |
| Approval ergonomics (read grants, batch approval, sessions) | merged; reject pending proposals (amendment 2026-11-17) complete: executor RPC, UI (#687) and CLI `nebula reject` (#755) ([ADR 0007](docs/adr/0007-approval-ergonomics.md)) |
| Guest provisioning (deploy profiles, image catalog, cloud-init, enrollment) | image preparation available: the Images page (`/deploy/images`) prepares a template from the signed catalog or a local entry (HIGH, security key approval or `nebula approve`), and the wizard provisions from prepared templates (PV-03a–i; #871, #891, #900–#902, #905, #907, #908, #910, #912, #915); PVE privileges for preparation decided, token extension merged off by default (#920); per-remote opt-in (#924), end-to-end test (#942) and the per-remote permission profile "Gast-Provisionierung" (#961) merged; preset host keys (amendment 1) still proposed ([ADR 0008](docs/adr/0008-guest-provisioning.md), [operator guide](docs/operator/proxmox.md#guest-provisioning)) (previously: "executor image RPCs, handlers and CLI merged, server forwarding in progress") |
| Network devices, phase 1 (CBS and PAN-OS read path, collector, inventory, device pages) | collector, deployment and store merged; read chain (ADR 0010 amendment 2026-11-21) complete: spool importer and device pages mounted in nebula-server (#878, `cmd/nebula-server/netdev.go`), end-to-end test (#886); the executor device read RPC serves PAN-OS reads (#935, #943) and CBS reads (#950) ([ADR 0010](docs/adr/0010-network-devices.md)) |
| Vulnerability management (findings, priority, attack paths, notifications) | server side merged; attack path pages mounted, paths computed from stored data every 15 minutes (#849); in-repo vulnerability agent merged; per-host package inventory stored and exported (#766, #777, #779, #792), classifier closes runs by the inventory (#815), end-to-end test from script output to a stored finding (#838); container image package inventories through an `image.packages` read lease (#852–#866); maintainer decisions accepted with a login assertion bound to the decision digest (#903), human states re-checked in every sweep (#909, #916), end-to-end test over real HTTP (#917); run keys pruned after a run and `server.db` compacted at start (#1007); slim feed snapshots in the agent (#1009, [ADR 0018](docs/adr/0018-vulnerability-feed-bundle.md) step 1; step 2, a signed feed bundle, proposed) ([ADR 0011](docs/adr/0011-vulnerability-management.md)) |
| Network security advisor (reachability, rule and segmentation advice, firewall logs, IP reputation) | accepted; libraries (netreach, netadvisor, edl, reputation) merged, no importer outside them, so not wired; firewall logs: spec revision (#934, #940, #945, #947), typed PAN-OS log reads (#959, #969), collector schedule and 30-day aggregate store in nebula-server (#970), `budget_exhausted` rule for hours cut by the lease budget in the spec (#975) and in executor and collector (#983), firewall layer on the traffic map (#974), PAN-OS log key set/rotate (`nebula netdev log-credential`, #1006) ([ADR 0012](docs/adr/0012-network-security-advisor.md)) |
| One-step host enrollment (pairing code, optional NetBird join) | accepted; scripts and renderers merged; dialog switched on in nebula-server (#782, #785); NetBird option pending ([ADR 0013](docs/adr/0013-one-step-enrollment.md)) |
| Handbook, FAQ and in-app help | planned |
| Traffic map (communication map, observed endpoints, software symbols) | proposed; libraries, store, catalog, icon pipeline and renderer merged; API, page and connections tab mounted in nebula-server (`cmd/nebula-server/main.go:636-655`, `:706`) ([ADR 0009](docs/adr/0009-traffic-map.md)) |
| Help assistant (local search, command checks) | accepted; wired into nebula-server, off by default (#988); settings form (#986), assistant panel with language, facts opt-in, citations, copy and flags (#989), security acceptance tests (#991) and operator guide and FAQ (#990) merged; browser tests after the 0.9.0-beta.1 release, see [status](docs/status.md) (previously: "not yet wired into nebula-server, settings form and panel completion in progress") ([ADR 0014](docs/adr/0014-help-assistant.md)) |
| Integrity monitoring (file integrity, sshd configuration baselines) | accepted; libraries merged; I1/I2 wiring decided 2026-11-21; server self-check and `/integrity/status` (#893), `fim.scan` through read leases (#896) and the notification gate (#906) wired, D6 installation key merged (#921), scan result intake in the executor merged (#923), executor baseline proposal and approval RPCs merged (#953, #957), CLI `nebula integrity pending/approve` (#963), approved list in fimstore (#964), approval screen from the executor's proposal (#968) and executor-only digest (#971) merged; admin-only approved-digest RPC (#967), approved list recorded on UI approval (#972) and browser confirmation of CLI approvals (#977) merged; end-to-end test merged (#978), chain complete ([ADR 0015](docs/adr/0015-integrity-monitoring.md)) |
| Ops agent (notes, digest, notifications; no execution) | accepted; implementation chain complete (27/27, see [status](docs/status.md)); wired: Ops tab set in nebula-server (#887, `cmd/nebula-server/ops_assistant.go`), projection fed from stored findings and socket facts (#883, #880) ([ADR 0016](docs/adr/0016-ops-agent.md)) |
| Segment watch and management address directory | proposed ([ADR 0017](docs/adr/0017-segment-watch.md), #922, #941, #946, #948); not implemented |

## Repository layout

```
cmd/            nebula-server, nebula-executor, nebula-discovery, nebula-pve-collector, nebula-iconfetch, nebula (CLI)
internal/       implementation (no exported API)
modules/        first-party modules (bootstrap components)
proto/          executor RPC contract
web/            templates and static assets (no third-party code except vendored htmx and icons)
docs/spec/      specification, one file per section
docs/adr/       architecture decision records
docs/admin/     installation, operations and release-signing handbooks
docs/operator/  integration guides (Proxmox VE)
test/security/  security acceptance tests
```

## Building and testing

```
make build             # static binaries in bin/
make check             # format, vet, staticcheck, buf lint, tests, govulncheck
sudo -E make test-privileged   # multi-UID security tests
```

Requires Go 1.26 or later and `buf` for code generation.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) and the
[getting-started guide](docs/dev/getting-started.md) for the toolchain,
`make check`, the privileged tests and running the executor locally.

## License

AGPL-3.0-or-later. See [`LICENSE`](LICENSE).
