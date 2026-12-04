# Proxmox VE operator guide

This guide covers the Proxmox VE (PVE) integration as merged in ADR 0006
(`docs/adr/0006-proxmox-integration.md`). It describes what the integration
does today, how to create the least-privilege PVE API tokens, how to manage
remotes with the `nebula` CLI, what the collector reads, how to read the
staleness labels in the web UI, and how to troubleshoot common problems.

Features that are designed but **not merged yet** are marked **planned**.
Code that is merged but that no release build can reach is marked **not
available**. [What you can use today](#what-you-can-use-today) lists both.

## What the integration does today

The integration gives Nebula Operation Station a **read-only** view of one or
more Proxmox VE environments:

- A **remote** is exactly one PVE cluster with its ordered node API endpoints,
  or one standalone PVE host with a single endpoint. VPN routing does not
  create another remote.
- The **executor** is the only component that talks to PVE. It owns the
  approved endpoints, the TLS trust pin, the credential references and the
  remote state. The tokens are envelope-encrypted in the executor vault and
  are decrypted only there.
- **`nebula-pve-collector`** runs as its own Unix user and schedules typed
  read requests over the executor socket. It never talks to a PVE endpoint
  itself, opens no network listener, touches no database and holds no
  credentials. It writes sanitized observations to a spool directory.
- **`nebula-server`** imports the spool into its own database and renders the
  PVE pages. It starts the import itself, reads the spool every 30 seconds and
  removes each file once it has processed it. It never performs PVE API calls.
- The web UI shows a remote list (`/pve`) and a detail page per remote
  (`/pve/<id>`) with nodes, guests and per-dataset availability, plus deep
  links into the PVE web UI built only from the approved endpoint metadata.

Everything PVE returns is treated as untrusted input: responses are size- and
schema-bounded, and secret-bearing fields (Cloud-Init passwords, SSH keys,
snippets, descriptions, hook scripts, storage credentials) are discarded
before anything is spooled.

## What you can use today

| Capability | Status | Where |
| --- | --- | --- |
| Remote management: add, rotate token, re-pin, remove, site marker, list | Available | `nebula pve remote` on the executor host |
| Inventory collection and spool import | Available once you approve a [read lease](#read-lease-for-a-remote) | `nebula-pve-collector`, `nebula-server` |
| PVE pages and the PVE part of the inventory chart | Available | `/pve`, `/pve/<id>`, `/inventory/chart` |
| Read leases and live values | Available | `/leases`, `/pve/<id>` |
| Deploy profiles (saved presets; nothing is deployed from them today) | Available | `/deploy` |
| Image preparation and guest provisioning | **Available, with a gap:** prepare a template on the Images page, then provision from the wizard; cloning needs the per-remote [guest provisioning profile](#enabling-the-guest-provisioning-profile) (off by default) | [Guest provisioning](#guest-provisioning) |
| Guest power: start, graceful shutdown, hard stop | **Available:** Power section on the inventory chart; each action is proposed, then approved on its proposal page | `/inventory/chart` (Power section), `/pve/guests/power/<digest>` (proposal) |
| Guest snapshots: create, delete, rollback | **Available:** each action is proposed, then approved on its proposal page | `/pve/guests/snapshots` |
| Guest backup, intra-cluster migration, node reboot | **Not available:** executor code only, no RPC, page or CLI command | none |
| Guest configuration changes | **Planned** | none |

NOS changes PVE only through approved actions: image preparation and guest
provisioning (ADR 0008), and guest power and snapshots (ADR 0006 phase 2).
Backup, migration and node reboot remain open work under ADR 0006 phase 2.

**Guest power and snapshots.** `nebula-server` sets both actions
(`cmd/nebula-server/main.go:643-644`), the routes are mounted
(`internal/web/ui/ui.go:727-735`), and the inventory chart (`/inventory/chart`)
builds the Power section only for the chart page with PVE nodes:
`if data.Content == "chart" && data.Chart != nil && len(data.Chart.PVENodes) > 0`
(`internal/web/ui/ui.go:1086`). The PVE detail page `/pve/<id>` does not
show it. Each action
is proposed, shown with the executor's binding and risk, then approved on its
proposal page and run. The `nebula` CLI has no power or snapshot command of
its own. (Previously: "not available, the routes answer 404".)

## Creating a least-privilege PVE API token

Use separate non-interactive PVE users per remote and per purpose. The
executor enforces the following, so a token that does not match is rejected
before anything is stored:

- Token format `USER@REALM!TOKENID=VALUE` (max 256 characters).
- Password-realm users (`*@pam`), `Administrator@*` and `PVEVMAdmin@*` are
  refused.
- The user must be enabled and not expired; the token must have
  `privsep=1` and must have an expiry (its own or inherited from the user).
- The **effective** permission profile (intersection of the user's and the
  token's ACLs) must match the purpose exactly.

### Read-only token (required)

The read token must have exactly these four audit privileges and nothing
else, apart from the optional guest-agent extension described below. Granting a broader built-in role (for example `PVEAuditor`, which
includes additional audit privileges) fails validation. On the PVE side:

```sh
# One role per audit privilege, so that each privilege is granted only on
# its own path. A single role with all four privileges granted on `/` would
# propagate VM.Audit, Datastore.Audit and Pool.Audit to paths the executor
# does not allow, and the token would be rejected.
pveum role add NOSSysAudit       --privs "Sys.Audit"
pveum role add NOSVMAudit        --privs "VM.Audit"
pveum role add NOSDatastoreAudit --privs "Datastore.Audit"
pveum role add NOSPoolAudit      --privs "Pool.Audit"

# Non-interactive user. --expire takes a Unix timestamp (0 = never), so
# compute one in the future, for example one year from now:
EXPIRE=$(date -d '+1 year' +%s)
pveum user add nos-read@pve --expire "$EXPIRE"

# Privilege-separated, expiring API token with the ID nosread1. Note the
# token secret printed once by this command.
pveum user token add nos-read@pve nosread1 --privsep 1 --expire "$EXPIRE"

# Grant every ACL to the user and to the token: with privilege separation
# the effective rights are the intersection, so both need the same entries.
# Token ACLs use --tokens, user ACLs use --users.
pveum acl modify /        --users nos-read@pve --roles NOSSysAudit
pveum acl modify /vms     --users nos-read@pve --roles NOSVMAudit
pveum acl modify /storage --users nos-read@pve --roles NOSDatastoreAudit
pveum acl modify /pool    --users nos-read@pve --roles NOSPoolAudit
pveum acl modify /        --tokens 'nos-read@pve!nosread1' --roles NOSSysAudit
pveum acl modify /vms     --tokens 'nos-read@pve!nosread1' --roles NOSVMAudit
pveum acl modify /storage --tokens 'nos-read@pve!nosread1' --roles NOSDatastoreAudit
pveum acl modify /pool    --tokens 'nos-read@pve!nosread1' --roles NOSPoolAudit
```

The four required entries are `Sys.Audit` on `/`, `VM.Audit` on `/vms`,
`Datastore.Audit` on `/storage` and `Pool.Audit` on `/pool`. Sub-path grants
of the same four privileges are accepted; any other privilege or path is
rejected.

#### Optional: guest-agent extension (PVE 9)

The collector's `guest_agent` method (guest IPs, MACs, hostname, OS and
filesystem summary) needs one more privilege on PVE 9:
`VM.GuestAgent.Audit`, which allows only the informational guest-agent
methods. Grant it on `/vms`, or only on selected `/vms/<vmid>`, to both the
user and the token:

```sh
pveum role add NOSGuestAgentAudit --privs "VM.GuestAgent.Audit"
pveum acl modify /vms --users nos-read@pve --roles NOSGuestAgentAudit
pveum acl modify /vms --tokens 'nos-read@pve!nosread1' --roles NOSGuestAgentAudit
```

The executor accepts `VM.GuestAgent.Audit` only on `/vms` or on an exact
`/vms/<vmid>`; on `/` or any other path the token is rejected. Never grant
`VM.Monitor` (PVE 8's way to reach the guest agent, much broader) or any
other `VM.GuestAgent.*` privilege (for example `VM.GuestAgent.Unrestricted`
or `VM.GuestAgent.FileRead`) to the read token: the executor rejects it.
On PVE 8 there is no such privilege, so leave the extension out there.

The guest itself must run `qemu-guest-agent`, and the VM's QEMU guest agent
option must be enabled (`qm set <vmid> --agent enabled=1`, takes effect
after a full stop and start of the VM). Without that, `guest_agent` reports
the agent as unavailable even with the privilege.

### Action token (optional, nothing uses it yet)

No action that would use this token is reachable today (see [What you can use
today](#what-you-can-use-today)). You can store one now so that a later
version does not need a second onboarding pass; `--action-token` below does
that.

The action token must be a **different PVE user** from the read token and may
carry only `VM.PowerMgmt` on explicitly enabled `/vms/<vmid>` paths. The
executor rejects every other privilege at `add` and `rotate-token`, including
the extensions ADR 0006 describes for later (`VM.Snapshot`, `VM.Backup`,
`VM.Migrate`, `Sys.PowerMgmt`):

```sh
pveum role add NOSAction --privs "VM.PowerMgmt"
EXPIRE=$(date -d '+1 year' +%s)
pveum user add nos-action@pve --expire "$EXPIRE"
pveum user token add nos-action@pve nosaction1 --privsep 1 --expire "$EXPIRE"
pveum acl modify /vms/101 --users nos-action@pve --roles NOSAction
pveum acl modify /vms/101 --tokens 'nos-action@pve!nosaction1' --roles NOSAction
```

Add one `/vms/<vmid>` entry per guest you want to be able to operate later.
No console, guest exec, guest file access, permission administration,
storage deletion or HA-configuration privileges belong to either token.

### Guest provisioning profile (optional, off by default)

Cloning a guest from a prepared template needs more than `VM.PowerMgmt`. The
executor accepts these extra privileges on the action token only after you
enable the guest provisioning profile for the remote on the executor host
(see [Enabling the guest provisioning profile](#enabling-the-guest-provisioning-profile)),
and each one only on exactly the target you registered there
([spec 06](../spec/06-credentials.md#v33-06-01)):

| Privilege | Only on |
| --- | --- |
| `VM.Clone` | `/pool/<template pool>`, and as PVE propagates it `/vms/<vmid>` of each guest in that pool |
| `VM.Allocate`, `VM.Config.Disk`, `VM.Config.CPU`, `VM.Config.Memory`, `VM.Config.Network`, `VM.Config.Cloudinit` | `/vms/<vmid>` for each VMID in the enabled range |
| `Datastore.AllocateSpace` | `/storage/<id>` for each target storage |
| `SDN.Use` | `/sdn/zones/localnetwork/<bridge>` for a Linux bridge, `/sdn/zones/<zone>/<vnet>` for an SDN VNet |

Any of these privileges on another path (for example `/vms`, `/pool`,
`/storage`, a whole zone, a VLAN path under a bridge, or a VMID outside the
range), and any privilege not in the table, makes the executor refuse the
token. Without the opt-in every privilege of the table refuses it. Create one
role per target class and grant it on exactly those paths, to both the user
and the token (the example uses the template pool `nos-templates`, the VMIDs
9100 to 9109, the storage `local-lvm` and the bridge `vmbr0`):

```sh
pveum role add NOSGuestClone   --privs "VM.Clone"
pveum role add NOSGuestVM      --privs "VM.Allocate VM.Config.Disk VM.Config.CPU VM.Config.Memory VM.Config.Network VM.Config.Cloudinit"
pveum role add NOSGuestStorage --privs "Datastore.AllocateSpace"
pveum role add NOSGuestBridge  --privs "SDN.Use"

pveum acl modify /pool/nos-templates --users nos-action@pve --roles NOSGuestClone
pveum acl modify /pool/nos-templates --tokens 'nos-action@pve!nosaction1' --roles NOSGuestClone
for vmid in $(seq 9100 9109); do
  pveum acl modify /vms/$vmid --users nos-action@pve --roles NOSGuestVM
  pveum acl modify /vms/$vmid --tokens 'nos-action@pve!nosaction1' --roles NOSGuestVM
done
pveum acl modify /storage/local-lvm --users nos-action@pve --roles NOSGuestStorage
pveum acl modify /storage/local-lvm --tokens 'nos-action@pve!nosaction1' --roles NOSGuestStorage
pveum acl modify /sdn/zones/localnetwork/vmbr0 --users nos-action@pve --roles NOSGuestBridge --propagate 0
pveum acl modify /sdn/zones/localnetwork/vmbr0 --tokens 'nos-action@pve!nosaction1' --roles NOSGuestBridge --propagate 0
```

For an SDN VNet use its path instead, for example
`/sdn/zones/zone1/vnet1`. `--propagate 0` on the bridge keeps the privilege
off its VLAN paths. The pool ACL is propagated (the default; previously this
guide set `--propagate 0` there too): PVE checks `VM.Clone` on
`/vms/<template vmid>` and reaches it only through the pool, so the token's
effective permissions then also list `VM.Clone` on `/vms/<vmid>` of every
guest in the pool. The executor accepts `VM.Clone` there only for guests that
PVE reports as members of the registered template pool, read with the read
token (`GET /pools/<pool>`, covered by its `Pool.Audit` on `/pool`); if that
list cannot be read, the token is refused. Keep only templates in the
template pool, and no storage: a storage member would also get `VM.Clone`
listed on `/storage/<id>`, which the executor refuses. Pool membership never
widens the other privileges: `VM.Config.*` or `VM.Allocate` on a template, or
on any `/vms/<vmid>` outside the range, is refused even if the guest is in the
template pool. Never grant these roles on
`/`, `/vms`, `/pool`, `/storage` or `/sdn`. Whether every supported PVE minor
version checks exactly these privileges for a clone is still to be verified
([spec 06](../spec/06-credentials.md#v23-06-04)).

### NOS automation key (guest provisioning)

[Guest provisioning](#guest-provisioning) needs this key. The executor checks
it before it looks at the template.

Guest provisioning (ADR 0008) installs exactly one SSH public key into a new
guest: the NOS automation key. The executor accepts only the keyring
credential reference `nos-automation`, so the key must be in the executor
keyring as `keys/nos-automation.key` (same format, mode and passphrase as
every other keyring file; see section 3.4 of the admin guide). A provisioning
that names any other reference is refused with `PermissionDenied`, and one
whose keyring lacks `nos-automation.key` fails with `NotFound`. The file name
is fixed by the implementation, not by the ADR.

The deploy wizard sends this reference (it uses the executor's value, not a
copy) for the provisioning and for the guest's enrollment afterwards. When
the key is missing, the wizard says so and names the file and the
`ssh-keygen` command instead of showing the executor's raw answer.
`setup-nebula.sh` creates `nos-automation.key` next to `nebula-default.key`
and keeps either file if it exists; after `install.sh` create it as the
installer's next steps and section 3.4 of the admin guide show. Enrollment of
existing hosts keeps using `nebula-default`.

## Adding a remote with the nebula CLI

Run these commands on the **executor host** as the configured local admin
UID, through the peer-credential-authenticated executor socket.

- Socket: `NEBULA_EXECUTOR_SOCKET` (default `/run/nebula/executor.sock`).
- The socket must be served by the user in `NEBULA_EXECUTOR_USER`
  (default `nebula-executor`); the CLI verifies this before sending anything.
- Add, rotate, remove and repin need the executor vault **unlocked**:
  `nebula unlock` first. `list` is metadata only and works while locked.

```sh
nebula pve remote add <id> --kind cluster|standalone \
  --endpoint host:port [--endpoint host:port ...] \
  [--name NAME] [--action-token]
```

| Flag | Meaning |
| --- | --- |
| `<id>` | Immutable remote ID (first bare argument). |
| `--kind` | `cluster` (ordered node endpoints) or `standalone` (one endpoint). Required. |
| `--endpoint` | One `host:port` endpoint (normally port 8006). Repeatable; order is the failover order. At least one. |
| `--name` | Display label only; names never authenticate a remote. |
| `--action-token` | Also ask for the action-purpose token (see above). |

### Fingerprint confirmation

The command first probes every endpoint **without credentials** and prints
the presented leaf and CA SHA-256 fingerprints:

```text
presented trust identities (compare out of band):
  pve1.lab:8006  leaf <64 hex chars>
  pve1.lab:8006  ca   <64 hex chars>
Type the trust fingerprint to confirm:
```

Compare the fingerprint out of band (for example over the PVE console or a
second channel) and type it back. It must match exactly; on a mismatch
nothing is stored. For a **cluster** all endpoints must present the same
self-signed CA and the pin is that CA's fingerprint; for a **standalone**
host the served leaf is pinned. A server-supplied CA or an unauthenticated
API response can never establish trust.

After confirmation the CLI asks for the read token (and the action token if
`--action-token` was given) **without echo**. Tokens are never taken from
argv or environment. The executor then validates the token against the
pinned TLS identity and its permission profile and stores it
envelope-encrypted. Success prints:

```text
remote <id> added: active, pin generation 1, read credential <ref>@1
```

### Clusters whose nodes serve only their leaf (`--ca-file`)

A default PVE cluster node serves only its own certificate
(`pve-ssl.pem`), not the cluster CA that issued it, so the probe shows no
CA and `add` refuses with `cluster endpoint presents no CA; pass --ca-file`.
Copy `/etc/pve/pve-root-ca.pem` from a node **out of band** (scp over a
trusted SSH session, or the console) and pass it:

```sh
nebula pve remote add <id> --kind cluster --endpoint pve1.lab:8006 --ca-file pve-root-ca.pem
```

The file never establishes trust on its own: the CLI prints its
fingerprint, you type it back after comparing it out of band, and every
endpoint's leaf must chain to it. The pin is the CA's fingerprint. The
executor stores the CA in its vault under that pin and verifies every
later connection's leaf against it; `repin --ca-file` works the same way
for a cluster whose CA changed.

## Rotating a token

```sh
nebula pve remote rotate-token <id> --purpose read|action
```

The CLI asks for the new token without echo. The executor validates the new
token against the pinned TLS identity and the permission profile **before**
any change; the old credential version stays authoritative until the new one
is validated and stored (atomic swap). Read grants and permits bound to the
old version are revoked. If the trust pin no longer matches at rotation
time, the remote is blocked and its grants are revoked. After a successful
rotation, revoke the old token in PVE yourself.

## Re-pinning the trust identity

A changed pin, an invalid chain or a SAN mismatch **blocks the whole remote
persistently**, emits an executor event and stops endpoint failover.
Re-pin is an explicit admin operation:

```sh
nebula pve remote repin <id>
```

The CLI re-probes the stored endpoints, prints the presented fingerprints,
then asks you to type (1) the current pin from the registry and (2) the new
trust fingerprint. It creates a **HIGH-risk permit** bound to the exact
remote, old/new fingerprints, endpoints and generations, shows the permit as
seen by the executor (digest, action, parameters, targets, expiry) and asks
for typed `yes` to approve. After commit, the trust generation is
incremented, affected grants and permits are revoked, and the remote is
unblocked.

A leaf renewal that preserves the cluster CA does **not** require a re-pin.

### Restoring a missing or unusable stored cluster CA

If the CA stored for a leaf-only cluster is missing or unusable (for
example a lost or damaged vault entry), every connection to the remote is
refused before a token is sent, with an error such as:

```text
read pve: the stored cluster CA of the remote is missing or unusable; restore it with `nebula pve remote repin <id> --ca-file pve-root-ca.pem` …
```

The remote is **not** blocked: its endpoints presented nothing different.
Restore the CA with the same command as a re-pin, typing the **unchanged
current pin** as the new fingerprint:

```sh
nebula pve remote repin <id> --ca-file pve-root-ca.pem
```

Copy `pve-root-ca.pem` from a node out of band as for `add`. The executor
accepts a re-pin to the current pin only in this case: the remote is an
active cluster, a CA file is given, the stored CA is missing or unusable,
the CA file's fingerprint equals the pin and every endpoint's leaf chains
to it. It still needs the HIGH-risk approval. On success the CLI prints
`stored cluster CA restored from --ca-file (pin … and generation N
unchanged)`; pin, trust generation, grants and permits stay as they are.
Every other re-pin to the current pin is refused (`the new fingerprint
equals the current pin: that is only accepted with --ca-file to restore a
missing or unusable stored cluster CA …`). If the restore is not possible
(for example the remote is blocked), remove the remote and add it again
with `--ca-file`.

## Removing a remote

```sh
nebula pve remote remove <id>
```

Type `yes` to confirm. The executor then, in order: disables (blocks) the
remote, revokes its authorizations, deletes the vault secrets and writes a
tombstone. Nonsecret audit/tombstone data is kept. Revoking the PVE-side
tokens is still your job. Removal cannot undo PVE tasks that are already
running.

## Recording the site of a remote

```sh
nebula pve remote set-site <id> onsite|offsite
```

Type `yes` to confirm. The marker is executor-owned and set only by the
local admin; it starts unset. Node reboot is not available today, but the
marker is already stored for it: the executor's reboot code refuses a remote
marked `offsite` (ADR 0006: an offsite node reboot is CRITICAL, manual and
needs an agreed recovery path, so NOS does not offer it) and a remote whose
site is still unset, even when the remote has an action token. Mark offsite
hosts such as `ProxmoxOFS1` `offsite`.

## Enabling the guest provisioning profile

The [guest provisioning profile](#guest-provisioning-profile-optional-off-by-default)
is off for every remote, also for one re-added after removal. Only the local
admin turns it on, on the executor host, for a remote that is already added:

```sh
nebula pve remote guest-provision <id> --template-pool nos-templates --vmids 9100-9109 \
  --storage local-lvm --bridge vmbr0 [--bridge zone1/vnet1 ...]
nebula pve remote guest-provision <id> --off
```

All four parts are required: one template pool, one VMID range
(100 ≤ MIN ≤ MAX), 1 to 16 `--storage` and 1 to 16 `--bridge`. A bridge is
`BRIDGE` for a Linux bridge or `ZONE/VNET` for an SDN VNet. Type `yes` to
confirm. A malformed scope is refused before anything is asked. `nebula pve
remote list` shows the scope in the **GUEST PROVISIONING** column.

- **Enabling or widening** checks nothing in PVE. Afterwards rotate in an
  action token that has the profile's privileges
  (`nebula pve remote rotate-token <id> --purpose action`); before the opt-in,
  such a token is refused at `add` and `rotate-token`.
- **Narrowing or `--off`** (another pool, a smaller range, a storage or bridge
  removed) checks the stored action token again against the new scope. If it
  still fits, it stays. If it holds a privilege outside the new scope, or the
  check cannot be done (remote blocked, PVE unreachable, trust failure), the
  new scope is stored and the token is **withdrawn**: its secret is deleted,
  its reference cleared and the remote's grants revoked. Remove the extra
  ACLs in PVE, then rotate in a token that fits. With a locked vault the
  narrowing is refused and nothing changes.
- **Audit.** Every change is in the remote's change trail (`guest_provision`)
  and the audit log with your UID, the remote, the old and new scope and what
  happened to the action token. Token values are never written.

## Listing remotes

```sh
nebula pve remote list
```

Metadata only (ID, kind, site, state, pin prefix with generation, endpoints,
read credential reference and version, updated time). It never prints secrets and
works while the vault is locked.

## What the collector reads

The executor answers these reads only under an approved [read
lease](#read-lease-for-a-remote) that covers the remote and the method.
Without one the collector runs, but every read is refused.

`nebula-pve-collector` polls every **active** remote once per interval.
Blocked or removed remotes are skipped. One pass per remote issues two
phases of typed reads:

- Phase 1 (node-scoped): **nodes**, **guests**, **storage**, **cluster**
  (membership, quorum, HA states where readable), **tasks** (bounded
  metadata: actor, type, time, target, exit status — never raw task logs).
- Phase 2 (per guest, only when the guest list is usable): **guest
  configuration** (CPU, RAM, disk/storage references, NIC MAC/bridge/VLAN,
  boot order, `hostpci` passthrough mappings, tags, pool membership),
  **guest agent** data (IP/MAC/hostname/OS/filesystem summary; on PVE 8 the
  informational agent methods are not available with a read-only token, so
  these fields stay unavailable), **snapshots** (names, time, parent, RAM
  flag) and **backups** (available nonsecret `vzdump`/PBS metadata and recent
  task summaries).

Defaults (from the code):

| Setting | Default |
| --- | --- |
| Base interval per remote | 60 s |
| Concurrent reads per remote | 2 |
| Read timeout | 30 s |
| Backoff after a failed poll | exponential from 1 m, capped at 15 m, with jitter |

Collector flags:

```sh
nebula-pve-collector [-socket /run/nebula/executor.sock]
                     [-executor-user nebula-executor]
                     [-spool /var/lib/nebula/pve]
                     [-interval 1m] [-once] [-live=true]
```

`-once` runs a single collection pass and exits (useful for testing).
`-live=false` turns the [live values](#live-values-and-their-lease) off. The
collector logs JSON to stderr, including a per-pass report with remote,
polled, skipped, failed and error counts.

A partial poll does not erase unseen guests; only a complete enumeration can
tombstone them. A dataset that could not be read is marked unavailable with a
reason instead of being dropped silently.

The collector runs as its own Unix user `nebula-pve-collector` with the
`pve-collector` peercred role, no capabilities and no network (Unix sockets
only). `deploy/systemd/nebula-pve-collector.service` ships with the tarball
and the package; `install.sh`, also with `--from-package`, creates the user
and enables the unit. In containers `compose.yaml` runs it as the
`pve-collector` service.

## Spool import

`nebula-server` imports `results/` (observations) and `guestnet/` (guest NIC
records) below the spool root. There is nothing to start: the import runs as
long as the server runs, and a missing spool is logged once and tried again.

`pve_spool_dir` in `/etc/nebula/server.json` names the spool root. It defaults
to `/var/lib/nebula/pve` and must match the collector's `-spool`. The server
keeps a file only until it has processed it, so it needs these rights:

| Path | Mode (owner `nebula-pve-collector`, group `nebula-rpc`) | Server |
| --- | --- | --- |
| `pve/` | 2750 | reads, never writes |
| `pve/results/`, `pve/guestnet/` | 2770 | lists, reads, unlinks |
| `pve/requests/` | 2770 | writes the live want-list |
| `pve/live/` | 2750 | reads only |

- `install.sh` provisions these directories and writes
  `nebula-server.service.d/20-discovery.conf`, whose `ReadWritePaths` open
  `pve/results`, `pve/guestnet` and `pve/requests` for the server under
  `ProtectSystem=strict`. The drop-in names these three default paths, so a
  custom `pve_spool_dir` also needs your own directories with these modes and
  your own drop-in.
- A Debian package upgrade of a host where `install.sh` has run writes the
  same drop-in and looks after the directories, without `install.sh`. It
  creates `results/`, `guestnet/`, `requests/` and `live/` if they are missing
  and repairs existing ones: a directory whose mode differs from the table is
  set to that mode at once, one with the right mode stays untouched. `pve/`
  itself is only created if it is missing; its mode is not changed.
- The new drop-in applies when you restart the server after your backup (admin
  guide, section 13); until then the running server keeps the old paths and
  `results/` grows. If the upgrade warns that it could not update the drop-in,
  run `install.sh --from-package`.
- A new collector binary runs only after `sudo systemctl restart
  nebula-pve-collector`: the package does not restart the collector, and
  `install.sh` restarts it only when its unit file changed.
- `compose.yaml` shares the `pve-results` and `pve-guestnet` volumes between
  the collector and the server, writable because the server unlinks there.
  When you update an older compose deployment, files still pending in the
  `pve-spool` volume are not imported; the collector publishes fresh ones
  within one interval.

If the server cannot unlink, it logs one warning (`remove spool file`, or
`remove guest nic record`, with `reason=remove_failed` and the number of
files) and keeps importing new files, but `results/` grows until the rights
are fixed. The backlog then drains without a restart.

## Read lease for a remote

**Why it is needed.** The executor answers a collector read for a remote only
when an approved, unexpired **provider read lease** covers that remote and
method. Registering a remote and storing its read token is not enough: without
a lease every read is refused (`read_grant_does_not_cover`) and the PVE pages
keep showing no or stale data. The lease is the operator's explicit approval
of *what* the collector may read and *for how long*.

**How to request it.**

1. Open `/pve/<id>`. For an active remote that no active provider read
   lease lists, the page says "no approved read lease" and offers **Request
   read lease**. When every active read lease that lists the remote is stale
   (the remote was re-pinned or its read token rotated since the approval),
   the page says "Read lease stale" and offers **Renew read lease** instead.
   A live-values lease (see [Live values and their
   lease](#live-values-and-their-lease)) is not a read lease and does not
   hide the request. The same form is at `/leases/new`, scope **Proxmox
   remote**.
2. Choose the remotes (only `active` remotes are offered, at most 16), the
   methods and the lifetime (7 or 30 days). The defaults are what the
   collector reads on every pass: `nodes`, `guests`, `storage`, `cluster`,
   `tasks`. The per-guest methods `guest_config`, `guest_agent`, `snapshots`
   and `backups` are optional; check them only if you want those datasets
   (see [What the collector reads](#what-the-collector-reads)).
3. **Preview** freezes the request and shows the complete lease as the
   executor will hold it: every remote with its full trust pin, trust
   generation and read credential version, the methods, the trigger, the rate
   profile with the per-remote request budget, the expiry and the digest.
   Nothing is approved yet.

**How to approve it.** On the preview page, approve with your security key.
If the executor runs in hardened mode, the page shows the command instead;
run it on the executor host, it shows the complete lease again before it
asks for approval:

```sh
nebula read-grant approve <digest>
```

**What it covers.** Exactly the frozen remotes and methods, nothing else:
no SSH hosts, actions or credentials, no write methods, and no other remote.
A remote that is re-pinned (new trust generation) or whose read token is
rotated (new credential version) is no longer covered; the reads fail with
`read_grant_does_not_cover` until a new lease is approved.

**Renewal and revoke.** `/leases` lists provider leases with their remotes
and methods; the detail page shows each remote with pin prefix, trust
generation, credential version and methods. **Refresh** (on an active or
expired lease) opens the form pre-filled with the same remotes, methods and
lifetime and proposes a *new* lease, which needs its own approval; the old
one stays until it expires or is revoked. **Revoke** ends a lease at once.
Renew before the expiry shown in the list, and after every re-pin or token
rotation. The lease detail page marks a remote whose frozen binding no longer
matches the executor's registry as "Lease stale".

**Budget limit with per-guest methods.** The executor counts every read of
a remote against the lease's per-remote budget per rolling hour. Without
per-guest methods the budget is twice what the 60-second collection needs.
As soon as one per-guest method (`guest_config`, `guest_agent`,
`snapshots`, `backups`) is chosen, the number of guests is not known when
the lease is proposed and the budget is the executor's maximum, **4096
requests per remote per hour** (about 68 per 60-second pass). One pass
spends one request per remote-wide method plus one per guest and chosen
per-guest method, so with all four per-guest methods a remote with more than
about **15 guests** runs out of budget within the hour (about 60 guests with
one per-guest method). Reads past the budget are refused until the rolling
hour frees requests; the affected datasets then show as unavailable or
stale. On larger remotes choose only the per-guest methods you need.

## Live values and their lease

**What they are.** The 10-second live values on a Proxmox node or guest box
are read by `nebula-pve-collector` through
the executor while the box is on screen; the server never reads Proxmox
itself (see the admin guide, "Live values for Proxmox nodes and guests").
They need their own **live-values lease** (a provider telemetry lease): the
inventory read lease above does not cover them, and a live-values lease
covers nothing else.

**How to request it.**

1. Open `/pve/<id>` of an active remote. The **Live values** section and the
   **Live** column of the node and guest tables list every stored node and
   guest with a checkbox. By default every node and every *running* guest is
   checked, at most **64** per lease (the page says so when it had to stop
   there). Change the selection and the lifetime (7 or 30 days).
2. **Enable live values** proposes the lease and opens the same preview page
   as every other lease. Each guest checkbox posts the incarnation
   **generation** the page showed. The server checks the selection against
   the stored inventory: a node must be stored for the remote; a guest must
   have exactly one active incarnation of the chosen kind on the chosen node
   with the posted generation, and is bound with that generation. A guest
   that was removed, moved or recreated (same VMID, new generation) since
   the page was loaded is refused ("reload the page"); it is never bound to
   the new incarnation without you seeing it on a reloaded page.
3. The preview shows the remote with its full trust pin, trust generation
   and read credential version, the single method `metrics`, every node and
   guest (node, kind, VMID, generation), the trigger `on_demand`, the 10 s
   interval and the budget. Nothing is read before you approve it with your
   security key (or `nebula read-grant approve <digest>` in hardened mode).

**What it covers.** Live reads (trigger `on_demand`, no scheduled history
reads) of exactly the listed nodes and guests on that remote, each at most
every 10 seconds. The executor additionally serves at most four live boxes
per remote at once, so the budget is `min(targets, 4) × 360` requests per
remote per hour (at most 1440, below the 4096 limit of the profile). The
server sizes the budget from the same live-box limit the executor enforces,
so the two cannot drift apart.

**When it stops covering.** Like a read lease, a live-values lease no
longer covers anything after the remote is re-pinned or its read token is
rotated. A guest recreated with the same VMID gets a new generation and is
not covered either; other guests of the lease keep working. A guest that
migrates to another node is not covered on the new node. The **Live** column
shows **on** for a node or guest that a current lease covers exactly and
**lease stale, renew** for one that only an outdated lease lists; the
section above the tables counts both.

**Renewal and revoke.** Choose the nodes and guests again on `/pve/<id>` and
**Enable live values**: the new lease is built from the current inventory
and needs its own approval; the old one stays until it expires or is
revoked. **Refresh** on a live-values lease in `/leases` opens `/pve/<id>`
for exactly that. **Revoke** stops the live reads within about 10 seconds.

## Guest provisioning

The executor clones only a template it prepared and recorded itself. The
flow has four steps:

1. **Catalog.** The signed image catalog (`image-catalog.json` and its
   `image-catalog.json.sig`) is staged into the release bundle when a release
   is built with `nebula-release-stage --catalog FILE --catalog-sig FILE`. The
   executor loads it from the bundle at
   start, verifies it against the active release roots and refuses an older
   catalog than the one it loaded before. Each entry names a vendor cloud-image
   URL (https) and its SHA-256.
2. **Local entries (optional).** On the executor host, `nebula pve image add
   <local-id> --os OS --release RELEASE --arch amd64|arm64 --url https://...
   --sha256 HEX --disk-format qcow2|raw` adds your own image. The ID must start
   with `local-`. `nebula pve image remove <local-id>` removes it and `nebula pve
   image list` shows the signed and local entries. The executor stores local
   entries itself, so they survive a restart. A local entry carries trust
   `Local`; preparing it is HIGH, like any other image.
3. **Prepare on the Images page** (`/deploy/images`). Pick a catalog or local
   entry, the remote, the node and the storage, and propose the preparation
   (action `pve.image.prepare`, risk HIGH). Approve it with your security key on
   the page. If the policy requires CLI approval instead, run `nebula approve`
   on the executor host, then **Run** on the page. The executor downloads the
   image with the catalog SHA-256, makes a template from it and records the
   VMID, the generation and the SHA-256.
4. **Provision in the wizard** (`/deployments/new`). Template VMID, OS image
   and template SHA-256 are drop-downs that offer only prepared records and the
   catalog entries they came from. A stopped guest without a record is not
   offered. The generation is the executor's record generation.

The deploy pages are `/deploy` (profiles, and the Images page under it),
`/deployments` (runs) and the wizard at `/deployments/new`. **Deploy here** on
the chart's nodes of active remotes is a second way into the wizard.

**Missing or invalid catalog.** If the signed catalog is missing, its
signature does not verify, or it is older than the one loaded before, the
executor still starts but loads no signed catalog, and the failure is written
to the audit log. The list call still succeeds: `CatalogListing` skips the
signed entries and returns the local ones (`internal/executor/pve_images.go:360`),
so the Images page stays available and local entries keep working there and in
the wizard. A signed image is refused when you propose its preparation with
"image is not in the catalog" (`ErrPveImageUnknown`, `internal/executor/pve_images.go:576-578`),
and the wizard offers no template built from it: the record is counted as
prepared from an image the catalog no longer lists (`internal/web/ui/deploy_images.go:238-255`).
The messages "nothing can be prepared" and "no prepared template can be
chosen" (`internal/web/ui/deploy_images.go:476`, `deploy_images.go:229`) appear
only when the executor's list call fails, its answer is refused
(`internal/web/ui/deploy_images.go:143-151`) or the server has no image
capability (`internal/web/ui/deploy_images.go:138-141`); they do not mean a
missing catalog. Nothing is persisted on these paths. Fix the release bundle
and restart the executor.

**Preparing again.** A template that is gone from PVE, changed outside NOS, or
prepared for a remote that was re-pinned is prepared again: propose and approve
a new preparation on the Images page. The executor records it with the next
generation. While the old record still binds (template present and unchanged,
catalog still lists the image, remote unchanged), a new preparation is refused
with "image is already prepared on this storage". If the template cannot be
read (transport error, timeout, server error or malformed answer) or the remote
is not active, the proposal is refused and the record stays as it is.

A missing or unusable template is refused before any permit is created, before
a VMID is reserved and before PVE is changed. A static address from the IPAM is
the one thing that can stay: the message then adds that the address stays
reserved, and you clear it on the network page.

**Clone privileges.** Provisioning runs with the action token. Without the
[guest provisioning profile](#enabling-the-guest-provisioning-profile) the
token may hold only `VM.PowerMgmt` (and the image preparation privileges),
which is not enough to clone a guest, and a provisioning fails when PVE
refuses the clone (previously: an open gap without a profile). Enable the
profile for the remote and rotate in a token with its privileges.

## Linking guests to hosts

A VM or LXC on a remote can be linked to the managed NOS host it really is,
even when the names differ. The **Managed host** column of the guest table
on `/pve/<remote>` shows, per guest, either the current link (host, since
when, linked by whom) or the suggested hosts.

**Where the suggestions come from.** Suggestions are computed from stored
data only:

- **MAC**: a NIC MAC from the guest configuration matches the MAC of an
  IPAM asset that is linked to a managed host (assets get their MAC from the
  network page or a discovery import). The guest's MACs are only known when
  the [read lease](#read-lease-for-a-remote) for the remote includes the
  per-guest method `guest_config`; without it there are no MAC suggestions.
- **POSSIBLE MATCH**: a guest IP matches an endpoint of a managed host or an
  address of its IPAM asset. Guest IPs come from the guest agent
  (`guest_agent`; unavailable with a read-only token on PVE 8), the
  interface data and the cloud-init IP in the guest configuration. An IP
  match is never more than a possible match.

Conflicts are shown, never resolved: a MAC present on two guests of the same
remote (for example a cloned VM) or an IP that is an endpoint of several
managed hosts. Linking a guest or candidate with a conflict needs the
"I reviewed the conflict" confirmation. When a VMID was reused (the guest
was recreated, new incarnation), an active link of the old incarnation is
shown as a notice on the new guest and does not apply to it; release it
with **Lösen**.

Suggestions are computed for at most 100 unlinked guests per page and
within a short time budget, so a large lab or a slow database never keeps
the rest of the page (nodes, datasets) from loading. Guests beyond the
budget show "Suggestions skipped"; reload the page to try again.

**Linking and releasing.** Nothing is linked automatically, not by MAC, IP,
hostname or VMID. **Verknüpfen** links the guest to that candidate,
**Lösen** releases a link and needs a reason of 1 to 200 bytes (UTF-8):
an ASCII character is one byte, umlauts and other non-ASCII characters
count twice or more, so at most 100 umlauts fit. The released link stays in the link
history with the reason. Both buttons need a logged-in user and an open
privileged session, and each change is written to the server log as an
audit line (`pve_guest_linked` / `pve_guest_unlinked`, with the user). A
host can be linked to one guest at a time.

Suggestions are help, not a restriction: the server accepts a link to any
host in the inventory, not only to a suggested one (the page shows buttons
only for suggestions). The conflict confirmation still applies when the
guest has a conflict or the chosen host is a conflicting candidate.

**Who may link.** Only the web session that opened the current
privileged session may link and release guests: the same login, the same
credential, and the executor still reporting the expiry that this session
opened. Another logged-in user, a second web session of the same
credential, a privileged session opened or reopened outside the web (for
example with the CLI), an expired session and one ended by a web lock are
refused. After a server restart nobody may link until the privileged
session is opened again from the web. The audit line records the user.
Earlier versions let every logged-in web user link while any admin had a
privileged session open; that gap is closed. Close the privileged session
when you are done.

**What a link means.** A link is display and drift information only: the
inventory chart shows the host inside the guest box. It is never an SSH identity: the host keeps its own SSH
enrollment, endpoints and pinned host key, and guest IPs never replace its
SSH endpoints.

**No CLI for links.** Links can only be managed on the PVE page; there is
no `nebula pve link` command. Links live in the server database, and the
`nebula` CLI talks only to the executor socket, which cannot reach that
database. The server has no local admin endpoint, and a CLI path would
need its own binding to the privileged session, equal to the web rule
above. Do not edit `pve_host_links` in the server database by hand: that
skips the privileged-session check, the conflict confirmation and the
audit line.

## Staleness and unknown labels in the UI

The PVE pages show only stored observations, never live API data. Every row
carries a label:

- **no label** — fresh: the observation is recent.
- **`stale`** — the last observation is older than three poll intervals
  (3 minutes for the 60 s default), or the node version details are older
  than 45 minutes.
- **`unknown`** — no observation ever arrived for that remote, node or
  guest.

`unknown` and `stale` are explicit states: they never render as healthy,
running or off, and an expected-off parent cannot mask a known problem in a
child.

- **`/pve`** lists remotes with kind, stored nodes, trust pin, registry
  state (`active`, `blocked`, or `—` when not reported), staleness label,
  last observation age and the collector that made it.
- **`/pve/<id>`** shows the remote's nodes and guests (VMID, kind, name,
  node, status, label, age) and a per-dataset status table. Datasets that
  could not be read show `unavailable` with a reason.
- Deep links into the PVE web UI are built from the approved endpoint
  metadata with encoded identifiers only (never host-provided URLs) and open
  with `noopener noreferrer`. PVE performs its own login and MFA; no token,
  ticket or SSO credential travels in a link. The browser must independently
  trust PVE TLS.

With a read-only token, full backup listings are **not guaranteed**: storage
content is filtered by PVE using `VM.Backup` and `Datastore.AllocateSpace`
checks, so the backup dataset may show `unavailable: insufficient read
privileges`. That is expected and must not be read as "no backups"; task
history is merely evidence of a past run.

## Troubleshooting

| Symptom | Likely cause / action |
| --- | --- |
| `confirmation does not match the presented trust identity; nothing stored` | The typed fingerprint was wrong. Re-run `add`; compare the fingerprint out of band again. |
| Token rejected at `add` or `rotate-token` | Check the effective permission profile: read tokens need exactly the four audit privileges on `/`, `/vms`, `/storage`, `/pool`; action tokens need only `VM.PowerMgmt` on `/vms/<vmid>`. The user must be enabled and not expired; the token needs `privsep=1` and an expiry; `*@pam`, `Administrator@*` and `PVEVMAdmin@*` are refused. Read and action tokens must use different PVE users. |
| Remote state `blocked` in `list` / UI | The trust identity changed (new CA or leaf), the chain is invalid, or a SAN does not match. Verify the presented certificate out of band, then `nebula pve remote repin <id>`. A CA-preserving leaf renewal needs no re-pin. |
| Remote missing from `/pve` ("No PVE remotes observed yet." when none has been imported) and `/pve/<id>` answers 404 | No observation of this remote was ever imported: `/pve` lists only stored remotes, and a remote is stored with its first import, not at registration. A missing read lease does not cause this (see the `read_grant_does_not_cover` row). Check `nebula pve remote list` (the collector skips a remote that is not `active`), that `nebula-pve-collector` is running (`sudo -u nebula-pve-collector nebula-pve-collector -once` logs one pass with its `polled` and `failed` counts; run it as the service user, since root holds no role and is dropped at the executor handshake), and the importer: files piling up in the spool's `results/`, or `PVE spool unavailable, retrying` instead of `PVE import started` in `journalctl -u nebula-server`. |
| Collector exits at start: `verify executor at /run/nebula/executor.sock: … connection reset by peer` | The executor does not know the collector's UID and drops the connection. The collector must run as the executor's `-pve-collector-user` (default `nebula-pve-collector`): a missing default user leaves the role unassigned (warning `pve-collector user not found` in `journalctl -u nebula-executor`), and a missing non-default user stops the executor at start. Create the user, restart `nebula-executor`, run `nebula unlock` and restart `nebula-pve-collector`. |
| Collector exits at start: `chmod spool root: … operation not permitted` (or the same for `results`, `requests`, `live`, `guestnet`) | A spool directory does not have its final mode. The collector unit forbids setting the setgid bit (`RestrictSUIDSGID=yes`), so the directories must be created with their modes beforehand: re-run `install.sh` (it creates `/var/lib/nebula/pve` 2750, `results`, `guestnet`, `requests` 2770 and `live` 2750, owner `nebula-pve-collector`, group `nebula-rpc`). A package upgrade repairs the four directories below the root too, but not the root. |
| Datasets `unavailable` or `partial` on `/pve/<id>`; `read_grant_does_not_cover` in `journalctl -u nebula-executor`; PVE page says "no approved read lease" | Refused reads still produce an observation, so the remote stays listed on `/pve` with source `pve-api` and is not labelled `unknown` (it turns `stale` while the collector backs off). The **Datasets** table on `/pve/<id>` shows the effect: a refused `nodes`, `guests`, `storage`, `cluster` or `tasks` read is `unavailable` with a reason such as `nodes unavailable`, and any refused read leaves the node, guest, storage and task lists that were read `partial` with `one or more datasets were not read`. These reasons do not name the cause (a locked vault or an unreachable remote looks the same), and the collector does not log it. Confirm it in the executor log: an audit line with `"kind":"denied"`, `"digest":"provider:<id>"`, `"code":"read_grant_does_not_cover"` and the method in `detail`. No active provider read lease covers this remote and method: none was approved, it expired or was revoked, the remote was re-pinned, the read token was rotated, or the method (for example `snapshots`) was not chosen. Request a lease from `/pve/<id>` (**Request read lease**) or refresh the old one on `/leases`, with the methods you need, and approve it (see [Read lease for a remote](#read-lease-for-a-remote)). |
| Rows labelled `stale` | The collector is down, backing off after failures, or the remote is blocked. Backoff is exponential from 1 m to 15 m after failed polls; a single pass can be forced with `sudo -u nebula-pve-collector nebula-pve-collector -once` (as the service user, not root). |
| Dataset `unavailable: insufficient read privileges` (backups) | Expected with a read-only token (see above). Do not borrow the action token or add write privileges for inventory. |
| Guest agent fields unavailable on PVE 8 | PVE 8's legacy `VM.Monitor` is too broad for a read-only token; agent-derived fields stay unavailable unless a separately reviewed mechanism is provided. On PVE 9 the informational agent methods work with the read token once it holds the optional `VM.GuestAgent.Audit` extension (see [Read-only token](#read-only-token-required)). |
| `add`/`rotate-token`/`remove`/`repin` refuse to run | The executor vault is locked: run `nebula unlock` on the executor host first. |
| `the stored cluster CA of the remote is missing or unusable` | The vault entry of a leaf-only cluster's CA is lost or damaged. Copy `/etc/pve/pve-root-ca.pem` out of band and run `nebula pve remote repin <id> --ca-file pve-root-ca.pem`, typing the unchanged current pin as the new fingerprint (see [Restoring a missing or unusable stored cluster CA](#restoring-a-missing-or-unusable-stored-cluster-ca)). |
| CLI cannot dial the executor | Check `NEBULA_EXECUTOR_SOCKET` and that the socket is served by the `NEBULA_EXECUTOR_USER` user (default `nebula-executor`). |
| `the template is not prepared or changed; prepare it again` on the deployment wizard | The template for this image and node is missing or was changed, or the catalog now lists a different SHA-256 for the image (`internal/executor/pve_images.go:781-783`). A re-pinned remote does not give this message: it gives `the node, storage or remote changed; propose again` (`internal/executor/pve_rpc.go:1194-1195`), and the template must be prepared again in the same way. PVE was not changed. Prepare it again on the Images page (`/deploy/images`, see [Guest provisioning](#guest-provisioning)). Clear a static address on the network page if the message says it stays reserved. |
