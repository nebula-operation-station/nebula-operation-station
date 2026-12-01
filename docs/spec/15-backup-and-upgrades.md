<!-- Source: Nebula Operation Station Technical Specification v2.2 (Decision-Frozen). Edits need an architecture revision. -->

# Backup, restore and upgrades

Nebula backs itself up with one CLI command, and a backup never contains anything that unlocks the vault or the SSH keys.

**Backup.** `nebula backup [--full]` runs as admin, because it needs both server and executor data.

- Each database is copied with SQLite's online backup API and checked with `PRAGMA integrity_check`.
- The archive carries a manifest with Nebula version, schema versions and SHA-256 per file, and is verified after writing.
- Config backup: server and executor databases, encrypted vault, encrypted SSH key files, configuration, modules, runbooks, trust metadata.
- Full backup adds execution logs and immutable artifacts.
- Never included: the passphrase, the plaintext vault master key, any plaintext secret.
- The archive also holds inventory and audit data, which reveal the lab's layout. It is therefore encrypted by default to an `age` recipient key chosen at setup.
- Offsite copies are left to existing tools; the docs show a restic example.

**Restore.** CRITICAL and CLI-only: `nebula restore <archive>` stops the services, verifies manifest, checksums and schema compatibility, restores, starts the services locked and requires `nebula unlock`.

**Upgrades.** No self-updater. Upgrades come through APT, a new container image or a new tarball.

1. Pre-upgrade backup: the `.deb` runs `nebula backup --pre-upgrade`; the container entrypoint does the same before migrating.
2. Stop services, replace binaries.
3. Run versioned, forward-only migrations, each in a transaction; any failure rolls back and aborts the start.
4. Start and run a self-check: the I1 integrity check of every covered file against the admitted `installed-files.json` of the new release ([v26-15-01](#v26-15-01); previously: "a self-check" without a defined reference).

<a id="v26-15-01"></a>
<!-- Spec revision (ADR 0015, IG-01): v26-15-01 -->
**Upgrade integrity reference (ADR 0015 D2, D4).** Every update bundle, so that offline installations have them too, carries the signed `release-manifest.json`, its `release-manifest.json.sig` and `installed-files.json` ([10-modules.md](10-modules.md#v26-10-01)) (previously: no such files in the bundle). Before installing, the upgrade admits them into executor-owned storage (signature against the executor's root state, artifact SHA-256 against the manifest, no lower `release_version` than the last admitted one); every later I1 check uses that local copy. The NOS machine never fetches them from GitHub itself. Step 4 is this I1 check: a mismatch of a covered binary, unit, built-in module file or root key is a critical finding and the executor refuses `nebula unlock` and all mutation and read-grant dispatch until `nebula integrity ack` ([06-credentials.md](06-credentials.md#v26-06-01)); nothing is rolled back automatically, and going back still uses the pre-upgrade backup.

An automatic downgrade is not provided; the pre-upgrade backup is the way back. Remote job files carry a `schema_version`, so a newer executor can still reconcile jobs started by the previous version.

<a id="v27-15-01"></a>
<!-- Spec revision (ADR 0014, AS-02): v27-15-01 -->
**Help assistant conversations (ADR 0014 D5, Q10).** The opt-in stored conversations of the help assistant live in `/var/lib/nebula/server/assistant.db`, not in `nebula.db` ([03-processes-and-data.md](03-processes-and-data.md#v27-03-01)), and are not one of the "server databases" above: neither the config nor the full backup contains them (ADR 0014: "never exported in backups by default"; an option to include them is not part of this revision; previously: no such file). A separate file instead of tables in `nebula.db` (ADR 0014: "in the server DB") is a spec choice of review round 2, because the online backup copies `nebula.db` whole. The assistant audit key `/var/lib/nebula/server/assistant-audit.key` (the HMAC key of the keyed question hash, [03-processes-and-data.md](03-processes-and-data.md#v27-03-01)) is not backed up either, so a backup that holds the audit entries never holds the key that would let a reader test guesses against their question hashes; a restore does not touch the key file: a restore onto a new or rebuilt host has no key file, so the server generates a new key at startup and only correlation with older entries is lost, while a restore onto the same host keeps the existing key, which then also covers the restored entries (previously: "after a restore the server generates a new key", true only without a key file; originally: no such file). An admin who wants a new key after a restore deletes the key file before starting the server. The assistant settings are in `nebula.db` and are backed up with it; the LLM credential is backed up with the server configuration like the notification provider tokens.

<a id="v31-15-01"></a>
<!-- Spec revision (ADR 0012, NS-02): v31-15-01 -->
**Firewall log aggregates (ADR 0012 D5, Q2).** The firewall log aggregates live in `/var/lib/nebula/server/fwlog.db`, not in `nebula.db` ([03-processes-and-data.md](03-processes-and-data.md#v31-03-02)), and are not one of the "server databases" above: neither the config nor the full backup contains them, and `nebula backup` does not copy the file (Q2, decided 2026-11-11; previously: no such file). A restore therefore brings back no log aggregates; collection starts again with the next hour, and references to aggregates in reputation hits and advisor findings that the restore brings back show the endpoint count and totals only, as after pruning. If the backup code copies the file without a change in `cmd/nebula/` (protected), the implementing ticket (NS-13) stops and reports. The other network security tables are in `nebula.db` and are backed up ([03-processes-and-data.md](03-processes-and-data.md#v31-03-03)).

<a id="v28-15-01"></a>
<!-- Spec revision (ADR 0016, ag01): v28-15-01 -->
**Ops agent notes (ADR 0016 D7).** The ops agent's notes and the admin questions live in their own SQLite file, `/var/lib/nebula/opsnotes/notes.db` (path to be verified by its ticket; [03-processes-and-data.md](03-processes-and-data.md#v28-03-01)), not in the server database, and the notes file is **not part of any backup**: neither the config nor the full backup contains it, and `nebula backup` does not copy it (previously: no such file). If the backup code copies it without a change in `cmd/nebula/` (protected), the implementing ticket stops and reports. A restore therefore brings back no notes; the agent writes new ones for the groups that are due.
