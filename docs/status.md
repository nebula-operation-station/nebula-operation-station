# Project status

Last updated 2026-12-02 (evening; previously 2026-12-01 evening)

This page is the short, frequently updated view of where Nebula Operation Station stands. The
[README roadmap](../README.md#roadmap) gives the area overview; the ADRs in [docs/adr](adr/) hold
the decisions, and [docs/implementation](implementation/) the per-area plans.

## Where we are

| Area | ADR | State |
| --- | --- | --- |
| Release 0.9 (milestones 0–10) | – | code complete; release draft v0.9.0-beta.1 prepared on 2026-11-04, not yet published; running in the reference lab since then, formal integration run on clean VMs pending |
| Proxmox VE phase 1 / phase 2 | [0006](adr/0006-proxmox-integration.md) | phase 1 wired; PVE inventory retention runs beside the spool import (#786); collector call timeout covers the read budget (#794); phase 2 guest power and snapshot controls wired in nebula-server; backup, migration and node reboot executor code only, no RPC |
| Approval ergonomics | [0007](adr/0007-approval-ergonomics.md) | merged; reject pending proposals complete (#687, #753, #755); read grants with network device targets compare those targets (#795) and need CLI approval in every mode (#813, rule A1-0b) |
| Guest provisioning | [0008](adr/0008-guest-provisioning.md) | image preparation available: amendment 2 (PV-03j, #871) and the PV-03 chain merged (PV-03a–i: #891, #900–#902, #905, #907, #908, #910, #912, #915); the Images page under `/deploy/images` prepares a template with HIGH approval, and the wizard provisions from the prepared records; **chain pi 13/14 plus follow-ups:** the maintainer decided the PVE privileges for image preparation (2026-11-29); local image RPCs stay integrity-locked (#914, pi04g); spec 06 image preparation extension for the PVE action token, narrowly scoped and off by default (#920); per-remote opt-in in executor and CLI in review (#924, pi14t, protected); pi14 (end-to-end acceptance) waits behind it; preset host keys (amendment 1) still proposed (previously: "pi14 blocked on PVE privileges") |
| Traffic map | [0009](adr/0009-traffic-map.md) | proposed; API and pages mounted in nebula-server; end-to-end test from real `net.facts` output to the map API (#798) |
| Network devices | [0010](adr/0010-network-devices.md) | accepted; read chain nx complete (11/11): device importer and device pages mounted in nebula-server (#878), end-to-end test (#886); the executor `ReadNetworkDevice` RPC itself still answers `Unimplemented` (ND-14); **chain nd23:** PAN-OS device reads (zones, objects, rules, NAT, hit counts) in review (#935, nd23af2, protected); NAT fail-closed follow-up nd23ag and CBS switch reads nd23b queued |
| Vulnerability management | [0011](adr/0011-vulnerability-management.md) | accepted; package inventory stored on the server and exported (`vuln-inventory-v1`); chains iv (12/12) and img (9/9) complete; host criticality used in the vulnerability tier (#889) and in the ops finding score (#899, uf17g); **security key chain va complete (6/6)**: maintainer decisions accepted with a login assertion bound to the decision digest (#903), human states re-checked in every sweep and mark resets notified (#909), basis errors count as unknown unless they are a named transient error (#916), admin guide updated (#913), end-to-end test over real HTTP with a real executor and a virtual security key (#917); reference lab still needs an approved `package.list_installed` read lease (0 subjects) and an upgrade for image package reads |
| Network security advisor | [0012](adr/0012-network-security-advisor.md) | accepted; pure libraries merged, none imported by nebula-server (not wired); **chain ns (firewall logs):** spec revision for ADR 0012 (log aggregates, retention, methods, scopes) in review (#934, ns02f2, protected `docs/spec/`, review verdict CHANGES); budgets follow-up ns02g, typed log reads ns12, collector and store ns13 and the traffic-map layer (ns-tm01/02) queued |
| One-step enrollment | [0013](adr/0013-one-step-enrollment.md) | accepted; dialog switched on in nebula-server (#782, #785); public `GET /enroll/<offer-id>` route outside the session gate (#841, ADR 0013 D7); NetBird option still open |
| Help assistant | [0014](adr/0014-help-assistant.md) | accepted; AS-09 libraries merged, service and wiring open |
| Integrity monitoring | [0015](adr/0015-integrity-monitoring.md) | accepted; I1/I2 wiring decided 2026-11-21; **chain fi 7/15 plus follow-ups**: `fim.scan` limits, catalog and result limit (#870, #881, #879); `fim.scan` from a read lease as a durable job (#884); proposed and run through read leases (#896, #904); `/integrity/status` with two labelled sources (#893); notification gate wired to the notifier (#906); the read-lease page offers `fim.scan` with a required mode (#919, fi05h); D6 installation key in the vault and per-host `k_host` via HKDF (#921); fi06 (`fim.scan` result intake, #923, protected) in a fix round; fi09–fi15 wait behind it (previously: "fi06 on hold for a maintainer decision") |
| Ops agent | [0016](adr/0016-ops-agent.md) | accepted; implementation chain (27/27) and live chain uh (11/11) complete and wired (#880, #883, #887, #894, #895) |
| Web UI look and tables (chain nl) | – | **chain nl complete (6/6):** Nebula theme, page headers and button levels, grouped sidebar navigation, one filter bar (#926, #928, #929, #931); per-user table layout stored on the server (#933) and column menu, resize, reorder, density and auto-hide for all tables (#937) |
| Read lease mismatch notice (ls01) | – | refused read lease runs (`artifact_mismatch`) shown in the UI with a Refresh offer; executions back off and throttle their logs (#936) |
| Quickstart TLS | – | `setup-nebula.sh` can use an operator-provided certificate instead of Caddy's internal CA (#927) |
| Segment watch and management address directory | 0017 (proposed, #922) | ADR proposed (new devices per segment, management address directory); waits for maintainer review; follow-up sw01g queued |

### Landed since the last update (3 PRs, 2026-12-01 18:59 to 2026-12-02 13:03 UTC)

- **Web UI (chain nl, complete 6/6):** per-user table layout stored on the server: columns,
  order, widths, density (#933, nl05a); column menu, resize, reorder, density and auto-hide for
  all NOS tables (#937, nl05b with fix round nl05bf1).
- **Read leases:** a run refused because the lease no longer matches its action
  (`artifact_mismatch`) is shown with a Refresh offer; refused runs back off and throttle their
  logs (#936, ls01).
- **New PRs in review:** PAN-OS device reads for ND-14 (#935, nd23af2) and the spec revision for
  ADR 0012 firewall logs (#934, ns02f2); both protected.
- No change in the pi, fi and sw chains: #924, #923 and #922 still wait (see below).

### Landed in the last 7 days

Merged per day (UTC): 16 (11-26), 12 (11-27), 7 (11-28), 1 (11-29), 4 (11-30), 6 (12-01), 3
(12-02, until 13:03). Main themes: image preparation (ADR 0008 PV-03) available in the UI and its
PVE privileges decided; integrity check wiring (ADR 0015) with the D6 installation key; maintainer
decisions with a security key assertion complete (ADR 0011 Q4); web UI redesign complete (theme,
navigation, filter bar, per-user table layout); quickstart with an operator-provided certificate;
first PAN-OS device reads and the firewall log spec in review.

## Wired in nebula-server (re-checked 2026-11-21 evening; network devices and ops agent re-checked 2026-11-26; integrity status and image RPCs 2026-11-27; vulnerability decisions 2026-11-28)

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
| Network devices (import and device pages) | yes: spool importer started as a server background run and device and PAN-OS firewall pages mounted (#878); end-to-end test (#886). The executor device read RPC still answers `Unimplemented` (ND-14); the decided read path is the collector spool (variant 1) | `cmd/nebula-server/netdev.go` (`startNetDevImport`, `mountNetDevPages`), `internal/executor/netdev_read.go:112` |
| Network security advisor (netreach, netadvisor, edl, reputation) | no: libraries exist, nothing outside their own packages imports them | `internal/netadvisor/`, `internal/edl/`, `internal/reputation/` |
| One-step enrollment | yes, the dialog: `Enroll: exec`, and `lazyExecutor` implements `ui.EnrollOffers` (#785); the executor installs the loaded configuration (#782); the public `GET /enroll/<offer-id>` route sits outside the session gate (#841). The NetBird option still waits for EN-16g | `cmd/nebula-server/main.go`, `cmd/nebula-server/executor_onestep.go` |
| Help assistant | panel routes mounted; the `internal/helpassist` libraries are not imported | `internal/web/ui/assistant.go`, `internal/web/ui/ui.go` |
| Ops agent | yes: API wired; projection gets stored findings (#883) and listeners from stored socket facts (#880); Ops tab set (`o.AssistantOps`, #887); end-to-end test (#895) | `cmd/nebula-server/ops_assistant.go` (`wireOpsAssistant`), `cmd/nebula-server/main.go:672` |
| Integrity monitoring | partly: the server self-check (I1) runs at start and on an interval and serves `/integrity/status` with the executor status labelled by source (#893); `fim.scan` is proposed and run through read leases (#896); the notification gate is wired to the notifier (#906). the D6 installation key is merged (#921); `fim.scan` result parsing is in review (#923) | `cmd/nebula-server/integrity.go` |
| Image preparation (PV-03) | yes: the Images page (`/deploy/images`) proposes, approves and runs preparations, and the wizard offers the prepared records; server forwarding (#910, PV-03g) and the Images page (#912, PV-03h) merged; the image preparation token extension is merged, off by default (#920); the per-remote opt-in is in review (#924, pi14t) | `cmd/nebula-server/executor.go` (`ProposePVEImagePrepare`, `CommitPVEImagePrepare`, `ListPVEImages`), `internal/web/ui/deploy_images.go` |

Not re-checked in this pass: release 0.9, approval ergonomics. The
[wiring audit](implementation/wiring-audit.md) (2026-11-21) still lists the network device pages
and the Ops tab as gaps; both are closed since #878 and #887.

## In progress

| Chain | Topic | Progress | Running now |
| --- | --- | --- | --- |
| pi | Image preparation wiring (ADR 0008 PV-03) | 13/14 | pi01–pi13 merged plus follow-ups pi04g (#914) and pi14s (#920); pi14t (#924, protected) waits for the maintainer; pi14 queued behind it |
| fi | Integrity check wiring (ADR 0015 I1/I2) | 7/15 | fi01–fi05, fi07, fi08 merged plus fi05g (#904), fi05h (#919) and the D6 key (#921); fi06 (#923) has review findings, fix round fi06f1 queued behind pi14t (path conflict: both add executor migration 0030); fi09–fi15 queued |
| nd23 | Network device reads in the executor (ADR 0010 ND-14 device I/O) | 0/3 | nd23a PAN-OS reads in PR #935 (round 2, local review APPROVE with one MEDIUM: NAT rules not fail-closed); nd23ag (NAT fail-closed) and nd23b (CBS switch reads) queued behind it |
| ns | Firewall logs (ADR 0012 NS-02, NS-12, NS-13) | 0/4 | ns02 spec revision in PR #934 (round 2, local review CHANGES: executor memory budget, endpoint retention 30 vs 21 days, missing D8 budgets); ns02g, ns12, ns13 queued |
| ns-tm | Firewall layer on the traffic map (ADR 0012/0009 amendment) | 0/2 | ns-tm01 (ADR amendment) waits for a path conflict with sw01f2; ns-tm02 after ns13 |
| sw | Segment watch (ADR 0017, proposed) | ADR in review | sw01 (#922, protected `docs/adr/`) waits for the maintainer; sw01g queued |
| nl | Web UI look and tables | complete (6/6) | #926, #928, #929, #931, #933, #937 |
| ls | Read lease mismatch notice | complete (1/1) | #936 |
| va / uf / nx / uh / iv / img / ug / vf | earlier chains | complete | see changelog |

Nothing is running in the autopilot right now: four chains wait on protected PRs (#922, #924,
#934, #935), 17 tickets are queued behind them.

## Next

- **Image preparation (pi):** merge #924 (per-remote opt-in), then pi14 (end-to-end acceptance).
- **Integrity check (fi, 7/15):** after #924, fi06f1 fixes the #923 findings on top of the new
  migration numbering; fi09–fi15 follow fi06.
- **Network device reads (nd23):** after #935, nd23ag makes PAN-OS NAT rules fail closed on
  unmapped elements, then nd23b adds CBS switch reads; ns12 also waits for #935.
- **Firewall logs (ns):** after #934, ns02g (budgets, endpoint retention, memory bound), then
  ns12 (typed PAN-OS log reads) and ns13 (collector schedule, 30-day aggregates); ns-tm02 adds
  the traffic-map layer.
- **Segment watch (ADR 0017):** sw01g starts once #922 is accepted.
- **Release 0.9 Beta:** beta.2 was planned after the iv chain and vf04; both are merged, and the va
  and nl chains are complete too.

## Blocked / needs maintainer

- **#924 (pi14t, protected: `internal/executor/`, `proto/`, `cmd/nebula/`):** per-remote opt-in
  for the image preparation extension (storage IDs, template pool or VMID range); CI green apart
  from the protected-change label. Merge it first: #923 adds a migration with the same number
  (0030).
- **#922 (sw01, protected `docs/adr/`):** ADR 0017 segment watch and management address directory
  (proposed); needs review and a decision before sw01g.
- **#935 (nd23af2, protected `internal/executor/`):** PAN-OS device reads; local review
  APPROVE with one MEDIUM (NAT fail-closed), handled by the queued follow-up nd23ag. Needs the
  protected-change merge; nd23ag, nd23b and ns12 wait for it.
- **#934 (ns02f2, protected `docs/spec/`, `docs/threat-model.md`):** spec revision for ADR 0012
  firewall logs; local review CHANGES with three MEDIUM findings (executor memory budget,
  `fwlog_endpoints` retention 30 days vs 21-day flow retention of ADR 0009 D3, missing D8 budgets).
  Decide: merge with the follow-up ns02g, or another fix round first. The 30 vs 21 day retention
  for endpoints also seen only in flows may need a maintainer decision.
- **#923 (fi06, protected `internal/executor/`):** not ready yet; review findings go into fi06f1,
  which runs after #924.
- **fi05 follow-up:** the mode selection is done (#919); whether `fim.scan` belongs in
  `ReadGrantActionIDs` was not re-checked in this pass.
- **Open PRs:** dependabot #647, #648, #867 and #930 (modernc.org/sqlite 1.63.0) wait for review.
- **Vulnerability inventory, open questions Q1–Q3 and Q6:** see
  [vuln-inventory-decisions.md](implementation/vuln-inventory-decisions.md).
- **ADR 0009 (traffic map):** still "proposed".
- **ADR 0008 amendment 1 (preset host keys):** still "proposed"; see
  [preset-host-key.md](implementation/preset-host-key.md).
- **Wiring gaps:** help assistant service; network security advisor libraries; PVE backup,
  migration and node reboot RPCs.
- **Read lease for `package.list_installed` on the reference lab:** needs approval; until then the
  vuln agent reports 0 subjects.
- **Reference lab upgrade for image package reads:** the reference lab still runs the previous
  build; it must be upgraded before image package reads can run there.

## Changelog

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
- **2026-11-22 (late evening):** 3 PRs; iv chain complete (end-to-end test #838, image read per
  execution #844); server config guide keys checked against the strict loader (#828).
- **2026-11-22 (evening):** 27 PRs; iv chain 11/12 (classifier by inventory, maximum read age,
  host inventory status, image inventories); nx chain 7/11 (device grants, device leases, collector
  metadata per device); public `/enroll/` route (#841); server feature registry (#829); ue06h,
  ue07, ue08 merged; vulnerability classifier and kernel closure fixes (#815, #831).
- **2026-11-21 (evening):** 42 PRs; maintainer decisions for PV-03, device read chain, assertion
  binding and integrity wiring (#805), inventory decisions E1–E4 (#776); package inventory stored
  and exported (iv 7/12); one-step enrollment dialog wired; device read grant security fixes
  (#795, #813); many end-to-end tests.
- **2026-11-21:** wiring re-check of README, status and implementation notes (#789); decision
  papers uf04, uf13, uf14.
- **2026-11-20 (evening):** 31 PRs; first live run of the vuln agent: four integration bugs fixed
  and deployed, missing package inventory found (iv chain started); end-to-end and lab-VM tests;
  ops agent chain and reject-pending complete; help assistant AS-09 libraries merged, service and
  wiring open.
- **2026-11-19 (evening):** 31 PRs; ag chain 24/27 (settings, notifications list, admin answers,
  browser tests, operator docs); registry redirect decision resolved by ADR 0006 amendment (#717);
  uc wave 7/8; ud chain (help assistant service) started.
