# Project status

Last updated 2026-12-06 (evening; previously 2026-12-05 evening)

This page is the short, frequently updated view of where Nebula Operation Station stands. The
[README roadmap](../README.md#roadmap) gives the area overview; the ADRs in [docs/adr](adr/) hold
the decisions, and [docs/implementation](implementation/) the per-area plans.

## Where we are

| Area | ADR | State |
| --- | --- | --- |
| Release 0.9 (milestones 0–10) | – | code complete; release draft v0.9.0-beta.1 prepared on 2026-11-04, not yet published; running in the reference lab since then, formal integration run on clean VMs pending |
| Proxmox VE phase 1 / phase 2 | [0006](adr/0006-proxmox-integration.md) | phase 1 wired; PVE inventory retention runs beside the spool import (#786); collector call timeout covers the read budget (#794); phase 2 guest power and snapshot controls wired in nebula-server; backup, migration and node reboot executor code only, no RPC |
| Approval ergonomics | [0007](adr/0007-approval-ergonomics.md) | merged; reject pending proposals complete (#687, #753, #755); read grants with network device targets compare those targets (#795) and need CLI approval in every mode (#813, rule A1-0b) |
| Guest provisioning | [0008](adr/0008-guest-provisioning.md) | image preparation available; chain pi complete (14/14, #924, #942) with follow-ups #949 and #951; **pi16 merged: per-remote opt-in permission profile "Gast-Provisionierung" (scoped `VM.Clone`, `VM.Allocate`, `VM.Config.*`, `Datastore.AllocateSpace`, `SDN.Use`) in the executor and CLI (#961)**; preset host keys (amendment 1) still proposed (previously: "pi16 in PR #961, waiting for merge") |
| Traffic map | [0009](adr/0009-traffic-map.md) | proposed; API and pages mounted in nebula-server; end-to-end test from real `net.facts` output to the map API (#798); ADR 0012/0009 amendment for firewall log aggregates as an optional layer merged (#939, export limits #944); the firewall layer toggle (ns-tm02, off when the map opens per spec, maintainer decision 2026-12-06) is in PR #974, waiting for the maintainer's merge |
| Network devices | [0010](adr/0010-network-devices.md) | accepted; read chain nx complete (11/11); chain nd23 complete (3/3): the executor serves PAN-OS device reads (#935, NAT fail-closed #943) and CBS switch reads (#950) |
| Vulnerability management | [0011](adr/0011-vulnerability-management.md) | accepted; package inventory stored on the server and exported (`vuln-inventory-v1`); chains iv (12/12), img (9/9) and va (6/6) complete; host criticality in the vulnerability tier (#889) and the ops finding score (#899); reference lab still needs an approved `package.list_installed` read lease (0 subjects) and an upgrade for image package reads |
| Network security advisor | [0012](adr/0012-network-security-advisor.md) | accepted; advisor libraries (netreach, netadvisor, edl, reputation) merged, not imported by nebula-server; **chain ns (firewall logs) complete (5/5):** spec revision (#934, #940, #945, #947); typed PAN-OS log reads for traffic and threat, hourly aggregates (#959); every log job counts against the lease's request budget, budget end gives `incomplete`/`job_failed` per spec 07 (#969); the collector schedules the hourly log reads and the server stores the aggregates for 30 days (#970); **spec: an hour cut by the lease budget is `incomplete` with reason `budget_exhausted` and is re-read only on admin request (#975, design question #13 B); implementation ns13h queued** |
| One-step enrollment | [0013](adr/0013-one-step-enrollment.md) | accepted; dialog switched on in nebula-server (#782, #785); public `GET /enroll/<offer-id>` route outside the session gate (#841, ADR 0013 D7); NetBird option still open |
| Help assistant | [0014](adr/0014-help-assistant.md) | accepted; AS-09 libraries merged, service and wiring open |
| Integrity monitoring | [0015](adr/0015-integrity-monitoring.md) | accepted; **chain fi 14/15:** `nebula integrity pending/approve` for the executor-stored proposal (#963, fi11); the server keeps the approved baseline list in fimstore and sends it to the executor after every scan and at start (#964, fi12); the baseline approval screen is rendered from the executor's proposal and the assertion binds the executor-computed digest (#968, fi13); the server-computed baseline digest and its proposal check are removed, the executor's digest is the only one (#971, fi14); **follow-ups merged:** admin-only RPC for the approved digest, CLI and approve screen show both digests (#967, fi11g); the approved list is recorded when the UI approval commits (#972, fi13b); the admin confirms a CLI approval on the baseline page and the server stores the list only on an executor match (#977, fi13d, design questions #12 B and #15 C); fi15 (end-to-end test) in PR #978, fix round 1 (previously: "fi11g and fi13b open, fi15 waits") |
| Post-quantum readiness (chain pq) | – | **complete (5/5):** cryptographic inventory per use ([crypto-inventory.md](implementation/crypto-inventory.md), #954, #955); agents require TLS 1.3 toward the server (#958); guard test against pinned TLS curves or SSH key exchanges (#960); executor SSH client negotiates `mlkem768x25519-sha256` (#962); spec (#956) and implementation (#966): event keys and records carry a signature algorithm identifier, the verifier accepts only known ones, missing = ed25519 (previously: "4/5, pq05 queued") |
| Ops agent | [0016](adr/0016-ops-agent.md) | accepted; implementation chain (27/27) and live chain uh (11/11) complete and wired (#880, #883, #887, #894, #895) |
| Web UI look and tables (chain nl) | – | complete (6/6): theme, page headers, sidebar navigation, filter bar, per-user table layout, column menu (#926, #928, #929, #931, #933, #937) |
| Read lease mismatch notice (ls01) | – | refused read lease runs (`artifact_mismatch`) shown in the UI with a Refresh offer (#936) |
| Quickstart TLS | – | `setup-nebula.sh` can use an operator-provided certificate instead of Caddy's internal CA (#927) |
| Segment watch and management address directory | [0017](adr/0017-segment-watch.md) (proposed) | ADR merged as proposed (#922) with limits (#941, #946) and the D7/T1 maintainer decision (#948); not implemented, ADR still proposed |

### Landed since the last update (5 PRs, 2026-12-05 19:12 to 2026-12-06 12:04 UTC)

- **Integrity monitoring (fi, 14/15):** admin-only RPC for the approved baseline digest, the CLI
  and approve screen show both digests (#967, fi11g); the approved list is recorded in fimstore when
  the UI approval commits (#972, fi13b); the admin confirms a CLI baseline approval on the baseline
  page, and the server stores the list only when the executor's digest matches (#977, fi13d,
  design questions #12 B and #15 C: no new CLI-to-server channel).
- **Firewall logs (spec):** an hour cut by the lease budget is `incomplete` with reason
  `budget_exhausted` and is re-read only on admin request (#975, design question #13 B).
- **Docs:** status page for 2026-12-05 (#973).

### Landed in the last 7 days

Merged per day (UTC): 4 (11-30), 6 (12-01), 8 (12-02), 12 (12-03), 17 (12-04), 8 (12-05), 1
(12-06, until 19:00). Main themes: integrity check from `fim.scan` intake to the CLI and UI
approval of the executor-side baseline proposal, including the browser confirmation of CLI
approvals (ADR 0015); firewall logs from typed PAN-OS reads to the 30-day aggregate store and the
`budget_exhausted` rule (ADR 0012); executor device reads for PAN-OS and CBS complete (ADR 0010
ND-14); post-quantum readiness complete; guest provisioning permission profile (ADR 0008).

## Wired in nebula-server (updated from merged PRs 2026-12-06; re-checked 2026-11-21 evening; network devices and ops agent re-checked 2026-11-26; integrity status and image RPCs 2026-11-27; vulnerability decisions 2026-11-28)

"Merged" in the table above means code is on `main`, not that the server uses it. Per area:

| Area | Wired in nebula-server? | Evidence |
| --- | --- | --- |
| Proxmox VE phase 1 (read-only pages, inventory, live values) | yes, the `/pve` pages and the PVE part of the chart; inventory retention runs beside the spool import (#786) | `cmd/nebula-server/main.go` (`pveStore`) |
| Proxmox VE guest power and snapshots | yes: `GuestPower: exec`, `GuestSnapshot: exec`; rendering not checked in a browser | `cmd/nebula-server/guestactions_wiring_test.go` |
| Proxmox VE backup now, migration, node reboot | no: executor code only; no RPC for them in `proto/nebula/executor/v1/executor.proto` | grep of `executor.proto`, 2026-11-21 |
| Traffic map API, page and connections tab | yes, mounted; end-to-end test (#798) | `cmd/nebula-server/main.go` |
| Attack paths (vulnerability management) | yes: pages mounted; paths computed from stored data every 15 minutes (#849, ADR 0011 D10); rendering not checked in a browser | `cmd/nebula-server/attackpaths.go`, `cmd/nebula-server/attackpaths_source.go` |
| Vulnerability inventory export | yes: served from the stored package inventory (#792) | PR #792 |
| Vulnerability maintainer decisions | yes: accepted with a login assertion bound to the decision digest (#903); human states re-checked in every sweep (#909, #916); end-to-end test over real HTTP (#917) | `cmd/nebula-server/vuln.go`, PR #917 |
| Network devices (import and device pages) | yes: spool importer started as a server background run and device and PAN-OS firewall pages mounted (#878); end-to-end test (#886). The executor device read RPC serves PAN-OS reads (#935, #943) and CBS reads (#950) (ND-14); the decided read path is the collector spool (variant 1) | `cmd/nebula-server/netdev.go` (`startNetDevImport`, `mountNetDevPages`), `internal/executor/netdev_read.go:112` |
| Firewall log aggregates (ADR 0012 NS-12/NS-13) | yes, per #970: the collector schedules the hourly PAN-OS log reads and the server stores the aggregates for 30 days (`internal/fwlogstore`); not re-checked in a browser or the reference lab | PR #970 (`cmd/nebula-server`, `cmd/nebula-netdev-collector`, `internal/fwlogstore`) |
| Network security advisor (netreach, netadvisor, edl, reputation) | no: libraries exist, nothing outside their own packages imports them | `internal/netadvisor/`, `internal/edl/`, `internal/reputation/` |
| One-step enrollment | yes, the dialog: `Enroll: exec`, and `lazyExecutor` implements `ui.EnrollOffers` (#785); the executor installs the loaded configuration (#782); the public `GET /enroll/<offer-id>` route sits outside the session gate (#841). The NetBird option still waits for EN-16g | `cmd/nebula-server/main.go`, `cmd/nebula-server/executor_onestep.go` |
| Help assistant | panel routes mounted; the `internal/helpassist` libraries are not imported | `internal/web/ui/assistant.go`, `internal/web/ui/ui.go` |
| Ops agent | yes: API wired; projection gets stored findings (#883) and listeners from stored socket facts (#880); Ops tab set (`o.AssistantOps`, #887); end-to-end test (#895) | `cmd/nebula-server/ops_assistant.go` (`wireOpsAssistant`), `cmd/nebula-server/main.go:672` |
| Integrity monitoring | mostly: the server self-check (I1) runs at start and on an interval and serves `/integrity/status` (#893); `fim.scan` is proposed and run through read leases (#896); the notification gate is wired to the notifier (#906); the D6 installation key is merged (#921); the executor parses and retains `fim.scan` results (#923), has the baseline proposal and approval RPCs (#953) and builds the proposal itself (#957); CLI pending/approve (#963); the server keeps the approved list in fimstore and sends it to the executor after every scan and at start (#964); approval screen from the executor's proposal (#968); server-side digest removed (#971); the approved list is recorded when the UI approval commits (#972); admin-only approved-digest RPC (#967); browser confirmation of a CLI approval, stored only on an executor match (#977). Open: end-to-end test (fi15, PR #978) | `cmd/nebula-server/integrity.go` |
| Image preparation (PV-03) | yes: the Images page (`/deploy/images`) proposes, approves and runs preparations, and the wizard offers the prepared records; server forwarding (#910, PV-03g) and the Images page (#912, PV-03h) merged; the image preparation token extension is merged, off by default (#920); the per-remote opt-in is merged (#924), the chain has an end-to-end test (#942), and the per-remote permission profile is merged (#961) | `cmd/nebula-server/executor.go` (`ProposePVEImagePrepare`, `CommitPVEImagePrepare`, `ListPVEImages`), `internal/web/ui/deploy_images.go` |

Not re-checked in this pass: release 0.9, approval ergonomics. The
[wiring audit](implementation/wiring-audit.md) (2026-11-21) still lists the network device pages
and the Ops tab as gaps; both are closed since #878 and #887.

## In progress

| Chain | Topic | Progress | Running now |
| --- | --- | --- | --- |
| fi | Integrity check wiring (ADR 0015 I1/I2) | 14/15 | follow-ups fi11g (#967), fi13b (#972) and fi13d (#977) merged; fi15 (end-to-end test: I1 status from a real executor, I2 chain from a leased durable `fim.scan` to an approved baseline and a tamper finding) in PR #978; review found 2 MEDIUM (revoke test without a running job, no-repeat check passes trivially), fix round fi15f1 running |
| ns-tm | Firewall layer on the traffic map (ADR 0012/0009 amendment) | 1/2 | ns-tm01 merged (#939, #944); ns-tm02 (toggle, admin-only, off when the map opens) in PR #974 after its fix round, waiting for the maintainer's merge |
| ns (follow-up) | `budget_exhausted` for log hours cut by the lease budget (design question #13 B) | spec merged (#975) | implementation ns13h queued; it waits for #974 because the paths overlap (`internal/fwlogstore/`) |
| cib | Browser end-to-end suite (`make test-browser`) | 0/2 | cib01 (the "host edited" step clicks the endpoint "Make primary" button) in PR #976; cib01f1 (advisory text on `/vulnerabilities`, WebAuthn page errors) queued behind #974 (path overlap) |
| ns / pq / pi / nd23 / sw / nl / ls / va / uf / nx / uh / iv / img / ug / vf | earlier chains | complete | see changelog |

Autopilot: one agent running (fi15f1), two agent PRs open (#974, #976), two tickets queued
(ns13h, cib01f1), one test PR in a fix round (#978).

## Next

- **Integrity check (fi, 14/15):** finish the fi15f1 fix round and land fi15 (#978); this closes
  the chain.
- **Firewall layer on the traffic map:** merge ns-tm02 (#974); then ns13h (`budget_exhausted` in
  executor, collector and store) and cib01f1 can start.
- **Browser end-to-end suite:** land cib01 (#976), then cib01f1 for a fully green
  `make test-browser`.
- **Release 0.9 Beta:** beta.2 was planned after the iv chain and vf04; both are merged, and the
  pi, va, nl, nd23, ns and pq chains are complete too.

## Blocked / needs maintainer

- **#974 (ns-tm02, firewall layer of the traffic map):** design question #14 is decided (A: off
  when the map opens, as the spec says); the automated merge was refused, so the maintainer has to
  merge it. ns13h and cib01f1 wait for it.
- **ADR 0017:** still "proposed"; implementation waits for the maintainer's acceptance.
- **fi05 follow-up:** whether `fim.scan` belongs in `ReadGrantActionIDs` was not re-checked in this
  pass.
- **Open PRs:** dependabot #647, #648, #867 and #930 (modernc.org/sqlite 1.63.0) wait for review.
- **Vulnerability inventory, open questions Q1–Q3 and Q6:** see
  [vuln-inventory-decisions.md](implementation/vuln-inventory-decisions.md).
- **ADR 0009 (traffic map):** still "proposed".
- **ADR 0008 amendment 1 (preset host keys):** still "proposed"; see
  [preset-host-key.md](implementation/preset-host-key.md).
- **Implementation notes:** [pve-image-prepare-wiring.md](implementation/pve-image-prepare-wiring.md)
  still names pi14 as open in its header and section 7; pi14 is merged (#942).
  [integrity-wiring-decisions.md](implementation/integrity-wiring-decisions.md) section 3 still
  lists the approval as missing (no approval RPC, screen or CLI); fi09–fi14 and the follow-ups
  #967, #972 and #977 are merged. Not changed here because both notes carry maintainer decisions.
- **Wiring gaps:** help assistant service; network security advisor libraries; PVE backup,
  migration and node reboot RPCs.
- **Read lease for `package.list_installed` on the reference lab:** needs approval; until then the
  vuln agent reports 0 subjects.
- **Reference lab upgrade for image package reads:** the reference lab still runs the previous
  build; it must be upgraded before image package reads can run there.

## Changelog

- **2026-12-06 (evening):** 5 PRs since the last update; fi follow-ups merged (approved-digest
  RPC #967, list recorded on UI approval #972, browser confirmation of CLI approvals #977); firewall
  log spec `budget_exhausted` (#975). Design questions #12–#15 decided. Open: #978 (fi15, fix
  round), #974 (maintainer merge), #976.
- **2026-12-05 (evening):** 10 PRs since the last update; fi 14/15 (CLI #963, fimstore list #964,
  approval screen #968, server digest removed #971); chain ns complete (#959, #969, #970); chain pq
  complete (#966); pi16 merged (#961). Open: #967 (protected), #972; design questions #12 and #13.
- **2026-12-04 (evening):** 11 PRs; chain nd23 complete (CBS reads #950); fi 10/15 (baseline
  RPCs #953, executor proposal #957); post-quantum readiness pq 4/5 (#954–#956, #958, #960, #962);
  maintainer decisions #947 (ns02e) and #948 (sw01e) merged. Open: #959, #961, #963, #964.
- **2026-12-03 (evening):** 15 PRs; chain pi complete (#924, #942, follow-ups #949, #951); PAN-OS
  device reads (#935, #943); `fim.scan` result intake (#923); firewall log spec (#934, #940, #945)
  and traffic-map amendment (#939, #944); ADR 0017 proposed (#922, #941, #946). Open: #950, #947,
  #948.
- **2026-12-02 (evening):** 3 PRs; web UI chain nl complete 6/6 (per-user table layout #933,
  column menu and resize #937); read lease mismatch notice (#936). New in review: #935 (PAN-OS
  device reads, nd23) and #934 (ADR 0012 firewall log spec, ns). Still open: #924, #923, #922.
- **2026-12-01 (evening):** 5 PRs; web UI chain nl 4/6 (theme #926, page headers and buttons #928,
  sidebar navigation #929, filter bar #931); quickstart with an operator-provided certificate (#927).
  Still open: #924 (pi14t), #923 (fi06), #922 (ADR 0017).
- **2026-11-30 (evening):** 4 PRs since 2026-11-28 evening; PVE privileges for image preparation
  decided and the spec 06 token extension merged (#920); #914 (pi04g) merged; D6 installation key
  (#921) unblocks fi06; `fim.scan` mode on the read-lease page (#919). Open: #924 (pi14t), #923
  (fi06, fix round), #922 (ADR 0017, proposed).
- **2026-11-28 (evening):** 6 PRs; va chain complete (#909, #913, #916, #917); pi chain 13/14
  (Images page #912, docs #915); pi14 blocked on PVE privileges; #914 (pi04g) waits for the
  maintainer; fi06 still on hold.
- **2026-11-27 (evening):** 15 PRs; pi chain 10/14 (executor image RPCs #891, image entries and
  handlers #900, #901, #905, catalog load at start #907, CLI #902, client #908); fi chain 7/15
  (lease runner #896, #904, `/integrity/status` #893, notification gate #906); va13 merged (#903,
  decisions with login assertion); uf17g (#899), fc06b (#898), status page (#897). va14 and pi11
  in fix rounds; fi06 still on hold.
- **2026-11-26 (evening):** 13 PRs; ops agent wired (uh chain complete: #883, #887, #894, #895);
  network device chain complete (nx10 #878, nx10g #885, nx11 #886, nx12g #888); fi04 merged
  (#884); ADR 0008 amendment 2 merged by the maintainer (#871); host criticality in the tier
  (#889); server test timeout split (#892); stale notes removed (#890); status page (#882). fi06
  on hold for the D6 key decision.
- **2026-11-25 (evening):** 7 PRs; fi01 merged (#870: `fim.scan` limits and read-lease rule);
  pi02 merged (#872); va11 and va12 merged (#875, #876); nx10a and nx10b merged (#874, #877);
  status page for 2026-11-24 late (#873). Maintainer decisions recorded
  on 2026-11-25: `fim.scan` retry and catalog, uh02 listener source (option a), ADR 0008
  amendment 2, device staleness.
- **2026-11-24 (late evening):** 3 PRs; ug chain complete 12/12 (notifications end to end #803);
  nx08g hardening merged (#868); status page (#869); fi01, pi01, pi02 in review (#870–#872);
  README roadmap: attack path computation marked as wired (#849).
- **2026-11-24 (evening):** 10 PRs; img chain complete 9/9 (image observer #864, image subjects in
  the export #861, snapshot fairness #860, end-to-end test #865, admin guide #866); nx chain 9/11
  (device rows from imported metadata #814, device targets in the read-grant preview #858); iv03gg
  (#862) and gd01g (#863) merged; status page for 2026-11-23 (#859).
- **2026-11-23 (evening):** 15 PRs; img chain 5 of 9 numbered (ADR 0011 amendment #852, wording
  #854, image lease propose and page #855, #856, lease runner #857, image inventories in snapshots
  #853); ops notes accept handbook chunk citations (#787); attack paths computed from stored data
  (#849); guide on the inventory and the read-lease start (#851); iv03g (#850) and iv05g (#830)
  merged; vf04 (#842) complete; uf08, uf15g, ug10g (#848, #845, #846) merged; reference lab upgraded
  and vuln agent timer on, still 0 subjects until a read lease is approved.
