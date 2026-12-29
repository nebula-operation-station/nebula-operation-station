# Project status

Last updated 2026-12-28 (previously 2026-12-27)

This page is the short, frequently updated view of where Nebula Operation Station stands. The
[README roadmap](../README.md#roadmap) gives the area overview; the ADRs in [docs/adr](adr/) hold
the decisions, and [docs/implementation](implementation/) the per-area plans.

## Where we are

| Area | ADR | State |
| --- | --- | --- |
| Release 0.9 (milestones 0–10) | – | code complete; release draft v0.9.0-beta.1 (prepared 2026-11-04) not yet published; **release notes brought up to date with main (#992); Go pinned to 1.26.11 for release, CI and lint (#993), release `make check` passes (#994); release build moved to the nos runner with per-run caches (#1001), agent .debs staged (#1003), staging uploaded as one tar (#1004)**; **CI (`test`, `lint`, `vuln`) moved to GitHub-hosted runners with the race tests in six parallel jobs (#1010); the release workflow still builds on the nos runner**; formal integration run on clean VMs pending |
| Backup and restore | – | **databases are streamed instead of held in memory: the 512 MiB `server.db` limit is lifted (now 8 GiB per file, 16 GiB in total), new admin-only executor RPC `BackupExecutorStream`, restore streams as well, archive format unchanged (#1005)**; known limit: the pre-upgrade backup asks the running executor, so an upgrade from 0.9.0-beta.1 or older with a larger `executor.db` still needs `NEBULA_SKIP_BACKUP=1` plus a machine snapshot |
| Proxmox VE phase 1 / phase 2 | [0006](adr/0006-proxmox-integration.md) | phase 1 wired; PVE inventory retention runs beside the spool import (#786); collector call timeout covers the read budget (#794); phase 2 guest power and snapshot controls wired in nebula-server; backup, migration and node reboot executor code only, no RPC |
| Approval ergonomics | [0007](adr/0007-approval-ergonomics.md) | merged; reject pending proposals complete (#687, #753, #755); read grants with network device targets compare those targets (#795) and need CLI approval in every mode (#813, rule A1-0b) |
| Guest provisioning | [0008](adr/0008-guest-provisioning.md) | image preparation available; chain pi complete (14/14, #924, #942) with follow-ups #949 and #951; **pi16 merged: per-remote opt-in permission profile "Gast-Provisionierung" (scoped `VM.Clone`, `VM.Allocate`, `VM.Config.*`, `Datastore.AllocateSpace`, `SDN.Use`) in the executor and CLI (#961)**; preset host keys (amendment 1) still proposed (previously: "pi16 in PR #961, waiting for merge") |
| Traffic map | [0009](adr/0009-traffic-map.md) | proposed; API and pages mounted in nebula-server; end-to-end test from real `net.facts` output to the map API (#798); ADR 0012/0009 amendment for firewall log aggregates as an optional layer merged (#939, export limits #944); **the firewall layer toggle (ns-tm02, admin-only, off when the map opens per spec) is merged (#974)** (previously: "in PR #974, waiting for the maintainer's merge") |
| Network devices | [0010](adr/0010-network-devices.md) | accepted; read chain nx complete (11/11); chain nd23 complete (3/3): the executor serves PAN-OS device reads (#935, NAT fail-closed #943) and CBS switch reads (#950) |
| Vulnerability management | [0011](adr/0011-vulnerability-management.md) | accepted; package inventory stored on the server and exported (`vuln-inventory-v1`); chains iv (12/12), img (9/9) and va (6/6) complete; host criticality in the vulnerability tier (#889) and the ops finding score (#899); **the keys in `vuln_run_reported` are dropped once a run has ended, and nebula-server compacts `server.db` at start when at least 128 MiB and half of it are unused (#1007)**; reference lab still needs an approved `package.list_installed` read lease (0 subjects) and an upgrade for image package reads |
| Network security advisor | [0012](adr/0012-network-security-advisor.md) | accepted; advisor libraries (netreach, netadvisor, edl, reputation) merged, not imported by nebula-server; **chain ns (firewall logs) complete (5/5):** spec revision (#934, #940, #945, #947); typed PAN-OS log reads for traffic and threat, hourly aggregates (#959); every log job counts against the lease's request budget, budget end gives `incomplete`/`job_failed` per spec 07 (#969); the collector schedules the hourly log reads and the server stores the aggregates for 30 days (#970); **spec: an hour cut by the lease budget is `incomplete` with reason `budget_exhausted` and is re-read only on admin request (#975, design question #13 B); implemented in executor and collector, no automatic re-read (#983, ns13h)**; **the separate PAN-OS log key can now be stored and rotated: `nebula netdev log-credential set|rotate` and admin-only executor RPCs; a write ends every read lease of the device (#1006)** (previously: "no command could store the log key") |
| One-step enrollment | [0013](adr/0013-one-step-enrollment.md) | accepted; dialog switched on in nebula-server (#782, #785); public `GET /enroll/<offer-id>` route outside the session gate (#841, ADR 0013 D7); NetBird option still open |
| Help assistant | [0014](adr/0014-help-assistant.md) | accepted; **chain ha 10/11:** settings form with fresh assertion (#986, AS-08 part 2); service wired into nebula-server, off by default (#988, ha06); panel completed with language, facts opt-in, citations, copy and flags (#989, AS-10); security acceptance tests (#991, AS-12 security part); operator guide and FAQ (#990, AS-13); browser tests (ha10, AS-12 browser part) deferred until after the 0.9.0-beta.1 release (previously: "chain ha 5/8, not yet wired") |
| Integrity monitoring | [0015](adr/0015-integrity-monitoring.md) | accepted; **chain fi complete (15/15): end-to-end test merged (#978, fi15: I1 status from a real executor, I2 chain from a leased durable `fim.scan` to an approved baseline and a tamper finding);** earlier: `nebula integrity pending/approve` for the executor-stored proposal (#963, fi11); the server keeps the approved baseline list in fimstore and sends it to the executor after every scan and at start (#964, fi12); the baseline approval screen is rendered from the executor's proposal and the assertion binds the executor-computed digest (#968, fi13); the server-computed baseline digest and its proposal check are removed, the executor's digest is the only one (#971, fi14); **follow-ups merged:** admin-only RPC for the approved digest, CLI and approve screen show both digests (#967, fi11g); the approved list is recorded when the UI approval commits (#972, fi13b); the admin confirms a CLI approval on the baseline page and the server stores the list only on an executor match (#977, fi13d, design questions #12 B and #15 C) (previously: "14/15, fi15 in PR #978, fix round 1") |
| Post-quantum readiness (chain pq) | – | **complete (5/5):** cryptographic inventory per use ([crypto-inventory.md](implementation/crypto-inventory.md), #954, #955); agents require TLS 1.3 toward the server (#958); guard test against pinned TLS curves or SSH key exchanges (#960); executor SSH client negotiates `mlkem768x25519-sha256` (#962); spec (#956) and implementation (#966): event keys and records carry a signature algorithm identifier, the verifier accepts only known ones, missing = ed25519 (previously: "4/5, pq05 queued") |
| Ops agent | [0016](adr/0016-ops-agent.md) | accepted; implementation chain (27/27) and live chain uh (11/11) complete and wired (#880, #883, #887, #894, #895) |
| Web UI look and tables (chain nl) | – | complete (6/6): theme, page headers, sidebar navigation, filter bar, per-user table layout, column menu (#926, #928, #929, #931, #933, #937) |
| Read lease mismatch notice (ls01) | – | refused read lease runs (`artifact_mismatch`) shown in the UI with a Refresh offer (#936) |
| Quickstart TLS | – | `setup-nebula.sh` can use an operator-provided certificate instead of Caddy's internal CA (#927) |
| Segment watch and management address directory | [0017](adr/0017-segment-watch.md) (proposed) | ADR merged as proposed (#922) with limits (#941, #946) and the D7/T1 maintainer decision (#948); not implemented, ADR still proposed |
| Slim vulnerability feeds and signed feed bundle | [0018](adr/0018-vulnerability-feed-bundle.md) | **step 1 merged:** ADR with step 1 accepted (#1008); the vulnerability agent stores the large feeds (OSV Ubuntu/Debian/Go/Alpine, Debian tracker) slim, gzip-compressed, with a per-record check and fallback to the original (#1009; about 1.2 GB to about 23 MB in the reference lab); step 2 (central signed bundle) proposed, Q3–Q5 open (previously: "ADR in PR #1008, step 1 in PR #1009") |

### Landed since the last update (6 PRs, 2026-12-27 20:16 to 22:19 UTC)

- **Backup:** databases streamed, 512 MiB limit lifted, executor RPC `BackupExecutorStream`
  (#1005).
- **Firewall logs:** store and rotate the PAN-OS log key (`nebula netdev log-credential`, #1006).
- **Vulnerability management:** run keys dropped after a run ends, `server.db` compacted at start
  (#1007); ADR 0018 with step 1 accepted (#1008) and slim feed snapshots (#1009).
- **CI:** GitHub-hosted runners, race tests in six parallel jobs (#1010).

All six touched protected paths.

## Wired in nebula-server (updated from merged PRs 2026-12-28; previously 2026-12-27; help assistant importer re-checked by grep 2026-12-27; help assistant importers re-checked by grep 2026-12-07; re-checked 2026-11-21 evening; network devices and ops agent re-checked 2026-11-26; integrity status and image RPCs 2026-11-27; vulnerability decisions 2026-11-28)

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
| Firewall log aggregates (ADR 0012 NS-12/NS-13) | yes, per #970: the collector schedules the hourly PAN-OS log reads and the server stores the aggregates for 30 days (`internal/fwlogstore`); hours cut by the lease budget carry `budget_exhausted` (#983); the traffic map shows the firewall layer (#974); the log key each PAN-OS device needs can be set with `nebula netdev log-credential` (#1006), without it every log read fails closed; not re-checked in a browser or the reference lab | PR #970 (`cmd/nebula-server`, `cmd/nebula-netdev-collector`, `internal/fwlogstore`) |
| Network security advisor (netreach, netadvisor, edl, reputation) | no: libraries exist, nothing outside their own packages imports them | `internal/netadvisor/`, `internal/edl/`, `internal/reputation/` |
| One-step enrollment | yes, the dialog: `Enroll: exec`, and `lazyExecutor` implements `ui.EnrollOffers` (#785); the executor installs the loaded configuration (#782); the public `GET /enroll/<offer-id>` route sits outside the session gate (#841). The NetBird option still waits for EN-16g | `cmd/nebula-server/main.go`, `cmd/nebula-server/executor_onestep.go` |
| Help assistant | yes, off by default: the assistant service is wired into nebula-server (#988, ha06); settings form (#986) and panel (#989) merged; not re-checked in a browser | `cmd/nebula-server/assistant_help.go` |
| Ops agent | yes: API wired; projection gets stored findings (#883) and listeners from stored socket facts (#880); Ops tab set (`o.AssistantOps`, #887); end-to-end test (#895) | `cmd/nebula-server/ops_assistant.go` (`wireOpsAssistant`), `cmd/nebula-server/main.go:672` |
| Integrity monitoring | mostly: the server self-check (I1) runs at start and on an interval and serves `/integrity/status` (#893); `fim.scan` is proposed and run through read leases (#896); the notification gate is wired to the notifier (#906); the D6 installation key is merged (#921); the executor parses and retains `fim.scan` results (#923), has the baseline proposal and approval RPCs (#953) and builds the proposal itself (#957); CLI pending/approve (#963); the server keeps the approved list in fimstore and sends it to the executor after every scan and at start (#964); approval screen from the executor's proposal (#968); server-side digest removed (#971); the approved list is recorded when the UI approval commits (#972); admin-only approved-digest RPC (#967); browser confirmation of a CLI approval, stored only on an executor match (#977); end-to-end test (#978, fi15) | `cmd/nebula-server/integrity.go` |
| Image preparation (PV-03) | yes: the Images page (`/deploy/images`) proposes, approves and runs preparations, and the wizard offers the prepared records; server forwarding (#910, PV-03g) and the Images page (#912, PV-03h) merged; the image preparation token extension is merged, off by default (#920); the per-remote opt-in is merged (#924), the chain has an end-to-end test (#942), and the per-remote permission profile is merged (#961) | `cmd/nebula-server/executor.go` (`ProposePVEImagePrepare`, `CommitPVEImagePrepare`, `ListPVEImages`), `internal/web/ui/deploy_images.go` |

Not re-checked in this pass: release 0.9, approval ergonomics. The
[wiring audit](implementation/wiring-audit.md) (2026-11-21) still lists the network device pages
and the Ops tab as gaps; both are closed since #878 and #887.

## In progress

| Chain | Topic | Progress | Running now |
| --- | --- | --- | --- |
| ha | Help assistant (ADR 0014 AS-07 to AS-13) | 10/11 | all merged except ha10 (browser tests, AS-12 browser part): on hold in the autopilot until after the 0.9.0-beta.1 release, not restarted without the maintainer |
| Help assistant fix | questions in Safari and Firefox (`Origin: null` with htmx 4 and `no-referrer`), form hidden while the assistant is off | PR #1012 open, CI green except `protected-paths` | interactive session |
| Release 0.9.0-beta.1 | release pipeline and notes | build pipeline merged (#1001, #1003, #1004) | draft not yet published |
| ADR 0018 | slim feeds and signed bundle | step 1 merged (#1008, #1009) | step 2 waits for Q3–Q5 |
| ag / tw / vu / ep / op / lg / iv / fi / ns / pq / pi / nd23 / nl and earlier | earlier chains | complete | see changelog and git history |

Autopilot: loop running, queue empty, nothing running; one ticket on hold (ha10). The open PR
above comes from an interactive session, not from the autopilot.

## Next

- **Release 0.9.0-beta.1:** publish the draft once the pipeline run is green; signing with the
  YubiKey is the maintainer's step. Then ha10 (assistant browser tests) can start.
- **Help assistant in Safari and Firefox (#1012):** merge, then the assistant works outside
  Chromium.
- **Firewall logs in the reference lab:** set the log key per PAN-OS device with
  `nebula netdev log-credential set` (#1006); the write ends the device's read leases, so a new
  lease is needed before the hourly log reads succeed.
- **Space on existing installations:** after an update the first vulnerability sweep frees the
  run keys and the next nebula-server start shrinks `server.db` (#1007); the vulnerability agent
  converts its feeds to the slim format on the next fetch (#1009).
- **ADR 0018 step 2 (central signed feed bundle):** needs the maintainer's answers to Q3–Q5.

## Blocked / needs maintainer

- **Protected PR waiting for the maintainer's merge:** #1012 (help assistant in Safari and
  Firefox; touches `test/browser/`; the only failing check is `protected-paths`; the branch is
  behind main).
- **#1011 (status for 2026-12-27):** superseded by this update and can be closed unmerged.
- **Release 0.9.0-beta.1:** when to publish and sign the draft (YubiKey) is the maintainer's
  decision.
- **ha10 (assistant browser tests):** held until after the release by the maintainer's decision.
- **ADR 0017:** still "proposed"; implementation waits for the maintainer's acceptance.
- **ADR 0009 (traffic map):** still "proposed".
- **ADR 0008 amendment 1 (preset host keys):** still "proposed"; see
  [preset-host-key.md](implementation/preset-host-key.md).
- **Dependabot PRs:** #647, #648, #867, #996, #997 (modernc.org/sqlite 1.64.0), #998
  (filippo.io/age 1.4.0), #999 (golang.org/x group) and #1002 (grpc 1.86.0) wait for review.
- **fi05 follow-up:** whether `fim.scan` belongs in `ReadGrantActionIDs` was not re-checked.
- **Vulnerability inventory, open questions Q1–Q3 and Q6:** see
  [vuln-inventory-decisions.md](implementation/vuln-inventory-decisions.md).
- **Implementation notes:** [pve-image-prepare-wiring.md](implementation/pve-image-prepare-wiring.md)
  still names pi14 as open (merged, #942);
  [integrity-wiring-decisions.md](implementation/integrity-wiring-decisions.md) section 3 still
  lists the approval as missing (fi09–fi15 merged). Not changed because both notes carry
  maintainer decisions.
- **README roadmap row "Handbook, FAQ and in-app help":** still "planned"; the assistant FAQ entry
  (#990) and the in-app assistant (#988, #989) exist now. Whether the row counts as started is
  for the maintainer to say.
- **Wiring gaps:** network security advisor libraries; PVE backup, migration and node reboot RPCs.
- **Reference lab:** the `package.list_installed` read lease still needs approval (vuln agent
  reports 0 subjects), and the lab must be upgraded before image package reads can run there.

## Changelog

Entries older than 14 days are removed; see the git history of this file.

- **2026-12-28:** 6 PRs on 2026-12-27 evening, all protected: backup streaming without the
  512 MiB limit (#1005), PAN-OS log key set/rotate (#1006), vuln run key pruning and `server.db`
  compaction (#1007), ADR 0018 with step 1 accepted (#1008) and slim feed snapshots (#1009), CI on
  GitHub-hosted runners with six race shards (#1010). Open: #1012 (assistant in Safari/Firefox,
  protected). #1011 superseded.
- **2026-12-27:** 12 PRs since 2026-12-07 evening; help assistant ha 10/11 (settings form #986,
  wiring #988, panel #989, operator guide and FAQ #990, security tests #991); release 0.9.0-beta.1
  pipeline and notes (#992, #993, #994, #1001, #1003, #1004); netdev inventory test fix (#1000).
  No merges since 2026-12-23. Open, all protected: #1005–#1010 (backup streaming, PAN-OS log key,
  vuln run key pruning, ADR 0018 and step 1, CI on GitHub runners).
