# Release notes: Nebula Operation Station 0.9.0-beta.1

> **Draft, not published.** Maintainer review required before the GitHub draft release `v0.9.0-beta.1` is published. Statements are checked against the repository state on `main` as of 2026-12-08 (commit `8c9ba0b7`); each one names its source in brackets. Where [docs/status.md](../status.md) (dated 2026-12-07) lags behind `main`, this draft follows `main` and says so.

This is a **pre-release (beta)**. Read the open items before you install it. Several parts of the release trust chain are not finished, and this release does not provide the checks described in the final design.

## Trust: what establishes that a file is genuine

**Target design (not implemented in this release):** only the signature counts. The release manifest `release-manifest.json` and its signature `release-manifest.json.sig` are to be checked against the root public keys compiled into the NOS binaries, and only after that is the SHA-256 of `installed-files.json` to be compared with the manifest ([ADR 0015](../adr/0015-integrity-monitoring.md) D2: "GitHub is only a distribution channel, never a trust anchor"; [release-signing.md](release-signing.md) "Publish manifest, signature and installed-files.json on GitHub"). In this release, no process checks `installed-files.json` (see open items 9, 10 and 11).

The following establish **no trust** on their own:

- the GitHub release page, its download URLs and its asset names;
- the checksums file `nebula_0.9.0-beta.1_checksums.txt` ([release-0.9.md](release-0.9.md) section 3: "a convenience file; it establishes no trust");
- SHA-256 values shown beside the files on GitHub, and the staging artifact's `SHA256SUMS` (a transfer check only, [release-0.9.md](release-0.9.md) section 4);
- public keys published beside the files.

A matching hash that is not checked against a valid signature proves nothing. Two commands compare files with the signed manifest, and neither one checks a download for an end user. `nebula artifact trust-builtins` reviews the bundle on one installation (manifest and `builtins.tar`, see below). `cmd/nebula-release-check` ([source](../../cmd/nebula-release-check/main.go), added in #538) is a maintainer tool: it checks a staged release directory against the manifest, including every listed payload, `builtins.tar` and `installed-files.json`. It runs on a maintainer's machine and is not part of the release packages. No command lets an end user verify a downloaded release against the compiled root keys. The maintainer procedure in [release-signing.md](release-signing.md) still says that no maintainer-side verifier exists; that is out of date (see item 6 under "Ships open").

What this release does check, and how far it goes:

- `ssh-keygen -Y verify` does not enforce user presence and is not a trust check ([release-signing.md](release-signing.md), "Verification limitation").
- Two security-key-aware checks exist in the repository. The first is the executor's admission review in `nebula artifact trust-builtins`, which works on one installation. The second is `cmd/nebula-release-check`, which the maintainer runs offline on a staged release. It verifies the manifest signature (namespace `nebula-release`, user presence required) against the root anchors compiled into the binary, with no rotation applied and no key read from the staging directory. Then it checks the size and SHA-256 of every payload the manifest lists, `builtins.tar` (`VerifyBundle`) and `installed-files.json` (`VerifyInstalledFiles`). It does not consult `module-bytes/`, `installed/` or `SHA256SUMS` ([package comment](../../cmd/nebula-release-check/main.go)).
- For `nebula artifact trust-builtins` on an installation, the administrator must put the three bundle files (`release-manifest.json`, `release-manifest.json.sig`, `builtins.tar`) into `/usr/share/nebula/release` and run the command as the admin user. `deploy/install.sh` always creates that directory, but it copies the three files into it only when they sit next to the script or are passed with `--release-bundle-dir` (or `NEBULA_RELEASE_BUNDLE_DIR`). Otherwise the directory stays empty, and the web banner "Built-in trust status is unreachable" remains. The `.deb` creates `/usr/share/nebula/release` as an empty directory (`.goreleaser.yaml`, `nfpms` contents, line 160) and does not ship the three bundle files, which are separate release attachments (comment at `.goreleaser.yaml` lines 158-159). On a first install, `deploy/deb/postinst` only points to `install.sh`. On an upgrade of a host that `install.sh` has already configured, it also refreshes the server drop-in `/etc/systemd/system/nebula-server.service.d/20-discovery.conf`, provisions the pve and netdev spool directories and their collector users (`deploy/deb/postinst`, `refresh_server_drop_in`, `refresh_netdev_spool`). It never writes to `/usr/share/nebula/release`. The release workflow stops at unsigned staging and signing stays manual ([release-signing.md](release-signing.md) "Missing" item 3), so no signed `release-manifest.json` and `.sig` are supplied with this release. The executor verifies the manifest signature (user presence required) against its durable root state, which is bootstrapped from the compiled anchors, and `builtins.tar` against the manifest. It covers nothing else, in particular not `installed-files.json` or the other release payloads. [release-signing.md](release-signing.md) "Missing" item 4 (line 19) and [release-0.9.md](release-0.9.md) section 7, "OPEN: maintainer verifier" (line 66), still say that the executor's admission review is the only security-key-aware check until a dedicated tool exists. Both are out of date since #538 and do not mention `cmd/nebula-release-check`. The "Executor admission of built-ins" paragraph (release-signing.md line 11) says nothing of the kind.

## What is in the beta

Milestone by milestone, as recorded in the repository on `main`:

- **Milestone 0 (security prototype): implemented.** UID separation, `SO_PEERCRED` method sets, canonical requests (RFC 8785), permit digests, executor-side artifact hashing, executor-side WebAuthn verification, CLI unlock into the in-process keyring. Acceptance criteria are covered by tests in `test/security/`. [m0.md](../implementation/m0.md) ("What exists").
- **Milestones 2 to 5: implemented.** Web UI and login, TOTP recovery, vault, inventory page, notifications, attached and durable runs, operations in the web UI, and the os-debian update check, install and reboot actions. [m0.md](../implementation/m0.md) ("What exists", rows M2 to M5).
- **Milestone 6 (stage engine): no milestone status is recorded as closed.** The closing note under m0.md "Known gaps" lists "stages, gates and scheduled checks exist (decisions 59–62)" among the gap items closed since the earlier list ([m0.md](../implementation/m0.md) "Known gaps"). It does not declare the milestone done. Decisions 59 and 60 record the executor stage engine (M6-1) and the server presets and gates (M6-2). Decisions 61 and 62 record schedule grants and scheduled read-only checks ([m0.md](../implementation/m0.md) "Decisions taken during implementation"). [m6-plan.md](../implementation/m6-plan.md) is "approved 2026-10-15"; its "Status" section records only steps 1 and 2 (decisions 59 and 60), not the schedule work of decisions 61 and 62.
- **Milestone 7 (runbooks and modules): implemented 2026-10-19.** [m7-plan.md](../implementation/m7-plan.md).
- **Milestone 8 (Docker): code on `main`; no milestone status is recorded in the repository.** Spec 16 (item 8, "Release 0.4") lists detection, standalone and Compose inventory, logs, start/stop/restart, digest checks and manual Compose update with postflight. The built-in actions on `main` that cover these are `docker.list`, `docker.logs`, `docker.inspect`, `docker.start`, `docker.stop`, `docker.restart`, `docker.check_updates` and `docker.compose_update` (registered as 2.0.0), and also `docker.stats`, `docker.update_preview` and `docker.update_prepare` ([actions.go](../../internal/executions/actions/actions.go)). The operator handbook describes the container operations ([containers.md](../handbook/containers.md)). The README status line lists Docker among the 0.9 code that is complete. m0.md decision 58 ([m0.md](../implementation/m0.md) "Decisions taken during implementation", decision 58) is out of date: it calls `docker.list` "the first part of Milestone 8", documents `docker.compose_update` as 1.0.0, and does not mention `docker.stats`, `docker.update_preview` or `docker.update_prepare`. It records no milestone status, so whether Milestone 8 is complete is an open point for the maintainer.
- **Milestone 9 (network inventory, IPAM and discovery): implemented 2026-10-19.** [m9-plan.md](../implementation/m9-plan.md).
- **Milestone 10 (hardening): implemented 2026-10-19.** The scope is the list in the plan's "What the spec asks for" section (for example executor-signed events, the optional audit hash chain, backup and restore). The plan states that the beta "waits for the reference-lab run" ([m10-plan.md](../implementation/m10-plan.md)). [spec 16](../spec/16-milestones.md) lists the same milestone as "Release 0.9 beta".
- **Release signing, verifying side.** Security-key signature verification (`internal/sshsig`), the release document parsers and verifiers (`internal/release`) and executor admission of the built-in bundle through `nebula artifact trust-builtins` ([release-signing.md](release-signing.md), "Implemented and tested on `main`"). The maintainer's offline check of a staged release, `cmd/nebula-release-check` (#538), is not described in that section; its package comment is the source ([cmd/nebula-release-check/main.go](../../cmd/nebula-release-check/main.go)).
- **Release workflow.** `.github/workflows/release.yml` builds the unsigned payloads on a `v*` tag with a pinned GoReleaser and attaches them to a draft release. Signing and publication stay manual ([release-signing.md](release-signing.md) "Missing" item 3; [release-0.9.md](release-0.9.md) section 3).
- **Proxmox provider actions (P2-01) and tree-staged OS updates (P2-02): done**, per the introduction of [container-updates.md](../implementation/container-updates.md) ("P2-01 … and P2-02 … are done"). These are not container updates.
- **Container update and rollback (ADR 0006 P2-03 to P2-05): not finished.** The plan header reads "decided, cu01 in progress" ([container-updates.md](../implementation/container-updates.md)). The executor actions `docker.update`, `docker.rollback` and `docker.compose_rollback` exist on `main`, but m0.md "Known gaps" (row on standalone containers, [m0.md](../implementation/m0.md)) says standalone updates stay unavailable until a `docker.update` batch planner exists. Which of these actions the beta exposes to users is not recorded in the repository and needs the maintainer's answer before publication.

The [README](../../README.md) roadmap says "Release 0.9 (milestones 0–10): code complete; lab run on real hosts pending". The milestones above agree with that. Two points need the maintainer before publication, and the repository does not settle either one:

- Whether Milestone 6 and Milestone 8 are complete. The repository records no closed status for either. The closing note under m0.md "Known gaps" and decision 58 in m0.md do not record one, and decision 58 is out of date (see Milestone 8 above).
- Whether container updates with rollback (ADR 0006 P2-03 to P2-05) belong to the 0.9 scope.

This draft does not change the README. The lab run on real hosts is pending.

Not finished, per the status page and the code on `main`:

- **Network devices.** The read chain (nx, 11/11) and the device read chain (nd23, 3/3) are complete, and the PAN-OS firewall view is wired ([status](../status.md), "Where we are"). The IPAM integration is not covered by the status page, and these notes make no claim about it. The CBS parser's known gap is listed under Known gaps.
- **Vulnerability management.** The chains iv (12/12), img (9/9) and va (6/6) are complete on `main`, and the server side is wired into `nebula-server` ([vuln.go](../../cmd/nebula-server/vuln.go)). The reference lab still needs an approved read lease and an upgrade before package reads work there (see Known gaps).
- **Container updates with rollback** (ADR 0006 P2-03 to P2-05), as described above.

## Feature areas on main

One or two sentences per area. "Wired" means `nebula-server` uses the code; code that is merged but not wired is labelled as such. Sources: [docs/status.md](../status.md) ("Where we are" and "Wired in nebula-server"), checked against `main`.

- **Proxmox VE, phases 1 and 2 ([ADR 0006](../adr/0006-proxmox-integration.md)).** Phase 1 (read-only `/pve` pages and inventory) is wired. Guest power and snapshot controls are wired in nebula-server; they are not yet checked in a browser. Backup now, migration and node reboot exist as executor code only, with no RPC, so they are **not wired** and not available in the UI.
- **Approval ergonomics ([ADR 0007](../adr/0007-approval-ergonomics.md)).** Rejecting pending proposals is complete. Read grants with network device targets compare those targets, and they need CLI approval in every mode.
- **Guest provisioning ([ADR 0008](../adr/0008-guest-provisioning.md)).** Image preparation is available on the Images page, and the chain pi is complete. The per-remote opt-in permission profile "Gast-Provisionierung" is merged. The ADR is still **proposed**, and its amendment 1 (preset guest host keys) is **proposed** too.
- **Traffic map ([ADR 0009](../adr/0009-traffic-map.md)).** The map API, page and connections tab are mounted in nebula-server. The firewall layer, built from the firewall log aggregates, is merged with an admin-only toggle that is off when the map opens. The ADR is still **proposed**.
- **Network devices ([ADR 0010](../adr/0010-network-devices.md)).** Accepted. The spool importer and the device and PAN-OS firewall pages are wired. The executor serves PAN-OS and CBS device reads.
- **Vulnerability management ([ADR 0011](../adr/0011-vulnerability-management.md)).** Accepted. The package inventory is stored on the server and exported. Attack paths are computed every 15 minutes, and host criticality counts in the vulnerability tier.
- **Network security advisor ([ADR 0012](../adr/0012-network-security-advisor.md)).** Accepted. The firewall log chain is wired: typed PAN-OS log reads, hourly aggregates kept for 30 days, and `budget_exhausted` for hours cut by the lease budget. The advisor libraries (netreach, netadvisor, edl, reputation) are merged but **not wired**: nothing in nebula-server imports them.
- **One-step enrollment ([ADR 0013](../adr/0013-one-step-enrollment.md)).** Wired: the enrollment dialog, the executor's installation of the loaded configuration, and the public `GET /enroll/<offer-id>` route. The NetBird option is still open.
- **Help assistant ([ADR 0014](../adr/0014-help-assistant.md)).** Accepted and wired into nebula-server, **off by default**: no question reaches a model until the admin enables it in the `assistant` block of `server.json` (see the admin guide, 10.7). The panel is wired; the settings page is in the code but not mounted in this release. Security acceptance tests (AS-12) and the admin guide and FAQ sections (AS-13) are included; a browser end-to-end spec for the panel is not.
- **Integrity monitoring ([ADR 0015](../adr/0015-integrity-monitoring.md)).** Accepted. The `fim.scan` chain is complete (15/15, with an end-to-end test): the executor proposes the baseline, it is approved from the CLI or the UI, and the server keeps the approved list. The I1 self-check runs in nebula-server; see Ships open for what it cannot yet do.
- **Post-quantum readiness.** Chain pq is complete: a cryptographic inventory ([crypto-inventory.md](../implementation/crypto-inventory.md)), TLS 1.3 required between agents and the server, the executor's SSH client negotiates `mlkem768x25519-sha256`, and event keys and records carry a signature algorithm identifier (a missing identifier means ed25519). This is readiness, not a claim that every key is post-quantum.
- **Ops agent ([ADR 0016](../adr/0016-ops-agent.md)).** Accepted and wired: the Ops tab, findings and listeners from stored facts, and an end-to-end test.
- **Web UI look and tables.** Chain nl is complete: theme, page headers, sidebar navigation, filter bar, per-user table layout and column menu. The read-lease mismatch notice (`artifact_mismatch`, with a Refresh offer) is shown in the UI, and quickstart can use an operator-provided certificate instead of Caddy's internal CA.
- **Segment watch and management address directory ([ADR 0017](../adr/0017-segment-watch.md)).** **Proposed; not implemented.**

## Known gaps and limits

Factual list. Sources: [m0.md](../implementation/m0.md) "Known gaps", [status.md](../status.md) "Blocked / needs maintainer". Items with a second source in "Ships open" or "Testing gaps" are only cross-referenced.

- **Real OpenSSH** is tested only on the test VMs (Debian 12, Ubuntu 22.04 and 24.04), not in CI. The run against the three VMs and the full install in the reference lab are not yet recorded (Testing gaps, 13).
- **Reference lab integration run** for milestone 10 is pending (Testing gaps, 14). The lab still runs the previous build and must be upgraded before image package reads can run there.
- **Branch protection** with required code-owner review is not confirmed. The protected-path checks are tripwires until it is configured on GitHub (maintainer; Ships open, 15).
- **Read lease for `package.list_installed`** on the reference lab needs approval; until then the vulnerability agent reports 0 subjects.
- **Release 0.9 beta.2** and when to cut and sign it are the maintainer's decision (YubiKey).
- **Proposed ADRs:** ADR 0008 (and amendment 1, preset host keys), ADR 0009 (traffic map), ADR 0017 (segment watch).
- **Help assistant:** configured in `server.json` only (the settings page is not mounted); no browser end-to-end spec for the panel yet; it stays off until the admin enables it.
- **Proxmox VE backup now, migration and node reboot:** executor code only, no RPC, not wired.
- **Network security advisor libraries:** merged, not wired (see Feature areas).
- **CBS `show vlan` parsing (ND-06):** a VLAN name that ends fewer than three runes before the end of its column is dropped and the dataset marked incomplete. Real names of 15 runes or more in a row with ports or a type can be dropped with the synthetic fixture's widths. This is to be confirmed against real CBS250/350 output from the lab (ND-03).
- **Re-pinning from the UI** covers only a block with a presented key of the pinned type; other cases are re-pinned on the executor host.
- **Attached timeouts:** a remote process can outlive the closed session, because OpenSSH may ignore the signal. Durable jobs need `sudo -n` and systemd on the host.
- **Standalone container updates** stay unavailable: there is no `docker.update` batch planner yet. The container tree shows a standalone container's definition status as unknown, with a pointer to `nebula container definition list`.
- **TOTP secret** is stored unencrypted in `executor.db`, readable only by the executor user (decision 42); backups hold it only age-encrypted.
- **Web unlock** is not implemented; unlock is CLI only.
- **Container installs** are backed up by copying the volumes with the stack stopped; `nebula backup` covers host installs.
- **Root-2** is not generated or enrolled, and no `root-rotation.json` ships with this release (Ships open, 1 and 2).

## Ships open

These items are open in this release. Items 3, 4 and 6 are partly closed in code on `main`; each entry says what is closed and what is not, and names the maintainer sources that still say otherwise.

### Signing and release chain

Sources: [release-signing.md](release-signing.md) "Missing" list and [release-0.9.md](release-0.9.md) items marked **OPEN**.

1. **Root-2 is not generated or enrolled.** `rootkeys.txt` holds an empty `root-2` placeholder. If root-1 or its key handle is lost, there is no recovery path ([release-0.9.md](release-0.9.md) section 6).
2. **No rotation is shipped.** Admission exists on `main`: the executor's admin-only `ReviewRootRotation` and `CommitRootRotation` RPCs verify a local `root-rotation.json` against the durable root state and apply it once the admin confirms the digest ([executor.proto](../../proto/nebula/executor/v1/executor.proto), "Release root rotation"). Root-2 is not enrolled yet, so this release ships without a `root-rotation.json` ([release-signing.md](release-signing.md) "Missing" item 6, which is out of date on this point).
3. **`builtins.tar`: a builder exists in code, but the offline signing around it stays manual.** `nebula-release-stage` builds `builtins.tar` from the module tree (`internal/release/stage/builtins.go`) and is run by `make release-stage` in the release workflow. The output is checked and signed by hand ([release-signing.md](release-signing.md) "Build and review the release manifest"). [release-signing.md](release-signing.md) "Missing" item 1 and [release-0.9.md](release-0.9.md) section 3 say that no builder exists; they are out of date on this point.
4. **`installed-files.json`: a producer exists in code, and it covers all five flavours.** `expectedFlavours` lists `container:amd64`, `deb:amd64`, `deb:arm64`, `tarball:amd64` and `tarball:arm64` ([flavours.go](../../internal/release/stage/flavours.go), lines 99-106). `nebula-release-stage` fails when any of their files is missing, stages each one's tree under `installed/`, and calls `release.GenerateInstalledFiles` ([stage.go](../../internal/release/stage/stage.go), `stageAll` and `installedFiles`). `installedFiles` fails unless the generated flavours equal those five. `make release-stage` always exports the container tar ([Makefile](../../Makefile), line 108), so the container flavour is required today; item 18 covers whether the image is published. Still open: nothing in this review has run the staging on a built release or compared the generated list with the packages, a maintainer has not yet reviewed the staged trees, and the offline recheck (`check-installed-files.py` in [release-signing.md](release-signing.md)) has not been run for this release. [release-signing.md](release-signing.md) "Missing" item 2 and [release-0.9.md](release-0.9.md) section 3 say that no producer exists; they are out of date on this point.
5. **Manifest completeness is not enforced.** Spec 10 makes `installed-files.json` mandatory, but `ParseManifest` and `make-manifest.py` require only `builtins.tar`. The release maintainer checks its presence by hand ([release-signing.md](release-signing.md) "Missing" item 5).
6. **No end-user verifier for a downloaded release.** `cmd/nebula-release-check` (#538) is the maintainer's offline check of a staged release against the compiled root anchors (see Trust above). It is not an end-user command and is not part of the release packages. No command verifies a downloaded release's payloads, `installed-files.json` included, for an installation. [release-signing.md](release-signing.md) "Missing" item 4 and [release-0.9.md](release-0.9.md) "OPEN: maintainer verifier" still describe a missing maintainer-side verifier; both are out of date since #538 and are not changed by this draft.
7. **Open question on bundle files.** `deploy/install.sh` copies the manifest, its signature and `builtins.tar` into `/usr/share/nebula/release` when they are supplied next to it or with `--release-bundle-dir`. `installed-files.json` cannot list them, and how they are treated is not yet decided ([release-0.9.md](release-0.9.md) section 3).
8. **No signed image catalog.** `PveImageCatalog.LoadSigned` is not called by any process, there is no catalog signing procedure, and this release ships no catalog ([release-signing.md](release-signing.md) "Missing" item 8).

### Integrity checks

Source: [release-signing.md](release-signing.md) "Missing" item 7; [ADR 0015](../adr/0015-integrity-monitoring.md) IG-03, IG-04, IG-11.

9. **The I1 self-check reports `incomplete` on release builds.** `nebula-server` runs it at start and every 60 minutes and serves the result at `/integrity/status` (session only). It does not react to findings yet (IG-04). It checks only against an executor-admitted copy of `installed-files.json`, and nothing admits that copy yet, so every release build reports `incomplete` / `no-admitted-reference` at ERROR and hashes no file. It is never `ok` on a release build.
10. **`nebula verify` does not exist.** There is no such command in `cmd/nebula`. Installations cannot check their installed files against `installed-files.json` (IG-04).
11. **Admission of `installed-files.json` during upgrade does not exist.**
12. **Reproducible builds are not done** (IG-11).

### Testing gaps

Sources: [m0.md](../implementation/m0.md) "Known gaps", risk Medium; [release-0.9.md](release-0.9.md) section 1; [m10-plan.md](../implementation/m10-plan.md).

13. **Real OpenSSH is tested only on the test VMs**, on Debian 12, Ubuntu 22.04 and 24.04. It is not run in CI. The run against the three VMs and the full install in the reference lab are not yet recorded.
14. **The reference-lab run for milestone 10 is pending.**

### Medium-risk gaps in milestone 0

Source: [m0.md](../implementation/m0.md) "Known gaps", rows with risk Medium.

15. **Branch protection** with required code-owner review is not confirmed. The protected-path checks are tripwires only until this is configured on GitHub (maintainer).
16. **A fully compromised server sees the one-time WebAuthn registration code.** This is detection only: the admin's own attempt fails, and `nebula webauthn list` shows it. It is a documented limit of the threat model.
17. **The event chain and the server's audit live on the Nebula machine.** Root there can rewrite them with the event key. Mitigation is offsite copies (`nebula events list --json`) and backups.

### Container image

18. **Maintainer: keep exactly one of the two sentences below and delete the other.**
    - *Option A:* The container image `ghcr.io/nebula-operation-station/nebula:0.9.0-beta.1` is published with this release. It is **amd64 only** (no arm64 image). The container image push stays manual ([release-signing.md](release-signing.md) "Missing" item 3; [release-0.9.md](release-0.9.md) section 8). Under this option `installed-files.json` lists the `container:amd64` flavour, which the staging already produces (item 4).
    - *Option B:* Release 0.9.0-beta.1 ships without a container image. [release-0.9.md](release-0.9.md) section 3 lists the `container:amd64` flavour "if the image is published". The code does not follow that today: `make release-stage` always exports the container tar and `expectedFlavours` requires it (item 4). Option B therefore also needs a change to `make release-stage` and `expectedFlavours`, not only this choice.

## Install and verify

- Install instructions: [operator handbook](guide.md), section 3 "Installation" (3.3 "In containers" and section 12.4 "Container installs" for container installs).
- **How the payloads are built:** the release workflow `.github/workflows/release.yml` (build job on the self-hosted `nos` runner with fresh per-run caches) builds the unsigned payloads on a `v*` tag and attaches them to a draft release. It never signs and never publishes. Signing is offline with a security key, and publication is manual ([release-signing.md](release-signing.md), "Release workflow (source of the payloads)" and "Sign offline and verify").
- **Upgrades:** the `.deb` postinst on an upgrade of a host that `install.sh` has already configured refreshes the server drop-in and provisions the PVE and netdev spool directories and their collector users. It never writes to `/usr/share/nebula/release`. A first install only points to `install.sh`.
- Offline release signing and the verification steps: [release-signing.md](release-signing.md).

This draft adds no new commands. An installation can run `nebula artifact trust-builtins` to check the manifest signature (user presence required) against its durable root state, which is bootstrapped from the compiled anchors, and `builtins.tar` against the manifest. This works only if the three bundle files were placed in `/usr/share/nebula/release` (see Trust above). This is not a check of a downloaded release: it covers only the bundle in `/usr/share/nebula/release`, not `installed-files.json` or the other payloads. The maintainer's offline check of a staged release is `cmd/nebula-release-check` (see Trust above). The repository does not yet define an end-user command that verifies a whole downloaded release against the compiled root keys (see items 6 and 10 above). Until it does, that verification is the maintainer procedure in [release-signing.md](release-signing.md) with `cmd/nebula-release-check`.
