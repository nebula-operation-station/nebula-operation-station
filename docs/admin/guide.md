# Installation and operations handbook (Release 0.9)

This handbook takes you from an empty machine to daily operation of
Nebula Operation Station and covers everything an operator needs
afterwards: configuration, backups, upgrades, troubleshooting and
removal. Developers building from source start with
[`docs/dev/getting-started.md`](../dev/getting-started.md) instead.
Task-oriented how-tos and a FAQ are in the [operator handbook](../handbook/README.md).

Contents:

1. [What Nebula is](#1-what-nebula-is)
2. [Planning](#2-planning)
3. [Installation](#3-installation)
4. [Reverse proxy and TLS](#4-reverse-proxy-and-tls)
5. [First login and security keys](#5-first-login-and-security-keys)
6. [Configuration reference](#6-configuration-reference)
7. [Adding and enrolling hosts](#7-adding-and-enrolling-hosts)
8. [Trusting actions, signers and modules](#8-trusting-actions-signers-and-modules)
9. [Daily operation](#9-daily-operation)
10. [Notifications, API and history](#10-notifications-api-and-history)
11. [Operating securely](#11-operating-securely)
12. [Backup and restore](#12-backup-and-restore)
13. [Upgrades](#13-upgrades)
14. [Monitoring and logs](#14-monitoring-and-logs)
15. [Troubleshooting](#15-troubleshooting)
16. [Uninstalling](#16-uninstalling)
17. [Reference](#17-reference)
18. [Limits you should know](#18-limits-you-should-know)

## 1. What Nebula is

Nebula is a self-hosted operations control plane for Linux homelabs of
about 5 to 100 hosts: inventory, SSH-based patching and service
operations, staged rollouts, Docker and Compose, runbooks and modules,
IPAM and network discovery, and a signed audit trail. Managed hosts need
no agent; Nebula logs in over SSH.

It runs as three services on one machine, each as its own OS user:

| Service | OS user | Job | Holds |
| --- | --- | --- | --- |
| `nebula-executor` | `nebula-executor` | Decides and runs every privileged step | SSH keys and vault secrets (in memory, only while unlocked), permits, host-key pins, the risk floor, the event key. No network listener: a Unix socket only. |
| `nebula-server` | `nebula-server` | Web UI, inventory, IPAM, planning, history view | No keys. It can only *propose*; it never authorizes. |
| `nebula-discovery` | `nebula-discovery` | Runs queued Nmap scans | Raw sockets only; no credentials, no database, no listener. |

The `nebula` CLI is run by an **admin user** (a normal login on the
Nebula machine) to unlock the executor, approve on the hardened path,
trust scripts, manage signers and run backups.

Every run is bound to a **permit**: the executor computes a digest over
the exact script, parameters, target hosts with their pinned host keys,
credentials and rollout stages, and runs only what a human approved for
that digest, either with a FIDO2 security key in the browser or with
`nebula approve` on the machine. The executor rates each operation
(LOW, MEDIUM, HIGH, CRITICAL) from its own data; the web server cannot
lower that rating.

Release 0.9 covers: inventory (manual, CSV import), SSH enrollment with
host-key pinning, update checks and installation (Debian, Ubuntu, Proxmox
VE), reboots that wait for the host, services, Docker and Compose,
rollouts in stages, scheduled read-only checks, runbooks with typed
parameters and vault secrets, signed modules with declarative UI, the
Safety Scanner, IPAM, network discovery, global search, notifications, a
read-only API, signed executor events, backup and restore, Debian packages
and container images.

## 2. Planning

### The Nebula machine

- A small VM or host running **Debian 12** (Ubuntu 22.04 and 24.04 work
  too) with systemd, used for nothing else. It holds SSH keys that are
  root on every managed host: keep it patched, give it encrypted or no
  swap, and restrict who can log in.
- **A hostname and TLS.** The UI is served over HTTPS under one fixed,
  lowercase hostname, the WebAuthn *RP ID* (for example
  `nebula.lab.example.org`). You need a reverse proxy with a certificate
  for it (section 4). The RP ID cannot be changed later without
  registering every security key again.
- **Security keys.** At least one FIDO2 key with a PIN (user
  verification), better two: the second is your backup.
- **Admin accounts.** One normal login on the Nebula machine for each
  person who unlocks and approves. Not root, and not one of the Nebula
  system users.
- **Passphrases.** One passphrase for the SSH keys (all key files share
  it), and optionally the vault passphrase (at least 32 characters; using
  the same one is recommended). Keep them in your password manager: no
  backup contains them.
- **A backup recipient.** An [age](https://age-encryption.org) key pair
  created on a machine you keep safe, not on the Nebula machine
  (section 12).

### Network flows

Nebula needs no inbound port other than the one of your reverse proxy.

| From | To | Protocol | Purpose |
| --- | --- | --- | --- |
| Browser | Reverse proxy | HTTPS 443 | Web UI under `https://<rp-id>` |
| Reverse proxy | `nebula-server` | HTTP, `127.0.0.1:8080` | Never expose this port itself |
| `nebula-server` | `nebula-executor` | Unix socket `/run/nebula/executor.sock` | Proposals, status, results |
| `nebula-executor` | Managed hosts | SSH, TCP 22 or the endpoint's port | Every action; outbound only |
| `nebula-server` | Webhook, ntfy, Telegram | HTTPS | Notifications, if configured |
| `nebula-discovery` | Your known networks | ICMP, TCP, UDP (Nmap) | Discovery scans you queued |
| Managed hosts | Package mirrors, container registries | HTTPS | Updates, image checks (from the hosts, not from Nebula) |
| `nebula-executor` | Approved private container registries, their token realms and blob hosts | HTTPS | Only if you enable private registries (section 9.3): digest reads and image transfer with the vault credential |

### Managed hosts

- Debian 12, Ubuntu 22.04 or 24.04, or Proxmox VE, with OpenSSH server,
  `sudo` and systemd. Durable jobs (updates, Compose updates, durable
  runbooks) need `sudo -n` and systemd on the host.
- An endpoint is an IP address or DNS name, optionally with a port
  (`192.168.0.21`, `web-01.lan:2222`, `[fd00::21]:22`). A host may have
  several endpoints, for example LAN and VPN; Nebula tries them in order
  and falls back on a TCP failure.
- *Check image updates* needs `curl` and HTTPS from the host to the
  registries. Attached runbooks with secrets need `$XDG_RUNTIME_DIR` (a
  tmpfs) for the SSH user; otherwise make the runbook durable.
- If you use fail2ban, add the Nebula machine's addresses to `ignoreip`
  (as IPs, not hostnames).

## 3. Installation

**For a lab, the shortest path** is
[`deploy/quickstart/`](../../deploy/quickstart/README.md): one script on the
Nebula machine (packages, Go, build, `install.sh`, backup key, SSH key,
Caddy with an internal CA, unlock, first code) and one on each managed
host. The rest of this section describes the steps it automates.

There are three ways to install. All three create the same separation of
users and data.

| Way | Use it when | Upgrades |
| --- | --- | --- |
| Release tarball and `install.sh` | Default for a dedicated VM | Run `install.sh` from the new tarball |
| Debian package | You run the APT repository | `apt upgrade`, then back up and restart yourself |
| Containers (Compose) | Your Nebula machine runs Docker anyway | New image, volume copy first |

### 3.1 From the release tarball

Download `nebula_<version>_linux_<arch>.tar.gz` and
`nebula_<version>_checksums.txt` from the release, check and extract:

```
sha256sum --ignore-missing -c nebula_<version>_checksums.txt
mkdir nebula && tar -xzf nebula_<version>_linux_amd64.tar.gz -C nebula
cd nebula
sudo ./deploy/install.sh --admin-users alice --rp-id nebula.lab.example.org
```

`--admin-users` is a comma-separated list of existing OS users
(`alice,bob`); `--rp-id` is the lowercase hostname. Both are required. The
script is idempotent and changes nothing on a dry run:
`NEBULA_INSTALL_DRY_RUN=1 ./deploy/install.sh --admin-users alice --rp-id nebula.lab.example.org`.

What it does (details in [section 17](#17-reference)):

- creates the system users `nebula-executor`, `nebula-server`,
  `nebula-discovery` and the group `nebula-rpc`, and adds each admin user
  to `nebula-rpc` (**log out and in again** for that to take effect);
- creates the data directories under `/var/lib/nebula` with their modes;
- installs the four binaries to `/usr/bin` and the units to
  `/etc/systemd/system` (unit files you edited are left alone, the others
  follow the shipped version; section 13);
- writes the executor drop-in
  `/etc/systemd/system/nebula-executor.service.d/10-local.conf` with your
  admin users and RP ID (rewritten on every run: never edit it; see
  section 6.2) and the server drop-in `nebula-server.service.d/20-discovery.conf`;
- writes `/etc/nebula/server.json` only if it does not exist yet (later
  runs never overwrite it);
- on an upgrade, makes a backup first (section 13);
- enables and starts `nebula-executor`, `nebula-server` and the discovery
  path unit and timer.

For network discovery also install Nmap (`sudo apt install nmap`);
without it scans fail with a clear message and everything else works.

Continue with [3.4](#34-the-ssh-key-for-managed-hosts).

### 3.2 From the Debian package

Set up the repository with its key in a keyring file of its own (never
`apt-key`), as described in [`deploy/apt/README.md`](../../deploy/apt/README.md),
then:

```
sudo apt update && sudo apt install nebula-operation-station
sudo /usr/share/nebula/deploy/install.sh --from-package --admin-users alice --rp-id nebula.lab.example.org
```

The package installs the binaries to `/usr/bin`, the units to
`/lib/systemd/system`, the deployment scripts to
`/usr/share/nebula/deploy` and this handbook to
`/usr/share/doc/nebula-operation-station/`, and recommends `nmap`. It
starts nothing on its own: the services stay off until
`install.sh --from-package` has created the users, directories, drop-ins
and `server.json`, exactly as the tarball path does.

Continue with [3.4](#34-the-ssh-key-for-managed-hosts).

### 3.3 In containers

`deploy/container/compose.yaml` runs the executor, the server and
discovery as three containers from one image, each with a fixed UID
(executor 10001, server 10002, discovery 10003; group `nebula-rpc` 10010;
the admin `nebula-admin` 10100), read-only, with all capabilities dropped
(discovery keeps `NET_RAW`) and `no-new-privileges`. Read the container
section of [`docs/threat-model.md`](../threat-model.md) first: the
executor and discovery use the host network, and whoever can use Docker
on the machine is root over Nebula.

1. **Get the image.** If the release publishes an image, pull it by
   digest. Otherwise build it yourself from a checked-out release tag (the
   build context holds the four binaries):

   ```
   make build
   docker build -t nebula:<version> -f deploy/container/Dockerfile bin/
   ```

2. **Configure.** In `deploy/container/`, set `public_origin` in
   `server.json` to `https://<rp-id>` and create a file `.env` next to
   `compose.yaml`, so that every later `docker compose` command finds the
   values:

   ```
   NEBULA_RP_ID=nebula.lab.example.org
   NEBULA_IMAGE=nebula:<version>
   ```

3. **Start.** `docker compose up -d`, then `docker compose ps`: all
   three containers run, and `docker compose logs executor` shows
   `"locked":true`.

4. **Install the SSH keys.** The image contains no `ssh-keygen`. Create
   both keys (`nebula-default` and `nos-automation`, section 3.4 explains
   what each is for and the requirements) on the Docker host, with the
   same passphrase, and copy them into the executor's volume with a
   short-lived helper container that sets the executor's UID and mode:

   ```
   ssh-keygen -t ed25519 -C nebula-default -f ./nebula-default.key
   ssh-keygen -t ed25519 -C nos-automation -f ./nos-automation.key
   docker run --rm -v nebula_executor-data:/data -v "$PWD:/k:ro" debian:12-slim \
     install -o 10001 -g 10001 -m 0600 /k/nebula-default.key /k/nos-automation.key /data/keys/
   shred -u ./nebula-default.key ./nos-automation.key    # the copies in the volume are the ones Nebula uses
   ```

   Keep `nebula-default.key.pub` and `nos-automation.key.pub`; they are
   the public keys. The volume name is
   `<project>_executor-data`; the project is `nebula`
   (`docker volume ls` shows it).

5. **Use the CLI** inside the executor container as `nebula-admin`, with
   a terminal (`docker compose exec` allocates one; the passphrase prompt
   needs it):

   ```
   docker compose exec -u nebula-admin executor nebula unlock
   docker compose exec -u nebula-admin executor nebula status
   docker compose exec -u nebula-admin executor nebula webauthn code
   ```

The server is published on `127.0.0.1:8080` only; put your reverse proxy
in front (section 4). Discovery runs with `-watch=10s` and picks up queued
scans by itself. Every other `nebula …` command in this handbook runs the
same way, prefixed with `docker compose exec -u nebula-admin executor`.
Backups of a container install are volume copies (section 12.4);
`nebula backup` is for host installs.

### 3.4 The SSH key for managed hosts

The executor logs in to managed hosts with keys in
`/var/lib/nebula/executor/keys/`, one file per credential reference:
`<ref>.key`, where the reference is lowercase letters, digits, `_` and
`-`. Two references have a fixed purpose:

| File | Reference | Used for |
|---|---|---|
| `nebula-default.key` | `nebula-default` | The default key for enrolling and running actions on existing hosts (sections 7.1 and 7.4). |
| `nos-automation.key` | `nos-automation` | The NOS automation key of guest provisioning: the deploy wizard has its public key installed into every new guest and enrolls the guest with it. The executor accepts no other reference for provisioning ([Proxmox guide](../operator/proxmox.md#nos-automation-key-guest-provisioning)). |

`setup-nebula.sh` creates both and keeps a file that already exists.
After `install.sh` or a manual install, create them as the executor user,
with the same long passphrase from your password manager for both. If a
file already exists, skip its command (`ssh-keygen` would ask to
overwrite it):

```
sudo -u nebula-executor ssh-keygen -t ed25519 -C nebula-default \
  -f /var/lib/nebula/executor/keys/nebula-default.key
sudo -u nebula-executor ssh-keygen -t ed25519 -C nos-automation \
  -f /var/lib/nebula/executor/keys/nos-automation.key
```

When `nos-automation.key` is missing, the deploy wizard refuses a new
deployment with "the executor's keyring has no NOS automation key
nos-automation.key". Create the key as above, with the passphrase of the
existing keys, and run `nebula unlock` again.

The executor refuses a key that does not meet these rules:

- OpenSSH format with a passphrase (`ssh-keygen` creates that; convert
  older PEM keys with `ssh-keygen -p -o -f FILE`). Unencrypted keys are
  refused.
- Owned by the executor user, not accessible by group or others (0600).
- All key files share one passphrase: `nebula unlock` decrypts all of
  them at once and fails if one does not match.

### 3.5 First start

Log out and in again (for the `nebula-rpc` group), then:

```
nebula status        # executor running, locked
nebula unlock        # asks for the key passphrase
nebula vault init    # optional: the vault for runbook secrets (passphrase of at least 32 characters)
nebula events key    # note this fingerprint somewhere outside the machine (section 10.3)
```

**After every restart of the executor** (reboot, upgrade, crash) it
starts locked: nothing runs until an admin runs `nebula unlock` on the
machine. With notifications set up you get a message when that happens.

## 4. Reverse proxy and TLS

`nebula-server` listens on `127.0.0.1:8080` and serves plain HTTP. Put a
TLS proxy in front that serves exactly `https://<rp-id>` and passes
requests unchanged, including the `Origin` header: state-changing
requests whose origin is not `public_origin` are refused, and WebAuthn
works only under the RP ID.

Caddy (obtains and renews the certificate itself):

```
nebula.lab.example.org {
    reverse_proxy 127.0.0.1:8080
}
```

nginx:

```
server {
    listen 443 ssl;
    server_name nebula.lab.example.org;
    ssl_certificate     /etc/ssl/nebula/fullchain.pem;
    ssl_certificate_key /etc/ssl/nebula/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        client_max_body_size 1m;    # Nebula refuses larger request bodies anyway
    }
}
```

Do not expose port 8080. `public_origin` in `/etc/nebula/server.json`
must be `https://<rp-id>`, lowercase, without a path; the installer sets
it. If the proxy runs on another machine, see `allow_remote_listen` in
section 6.1 and restrict port 8080 to the proxy with a firewall.

## 5. First login and security keys

1. On the Nebula machine: `nebula webauthn code` prints a one-time code
   (single use, valid for 15 minutes).
2. Open `https://<rp-id>/setup`, enter the code and register your first
   security key.
3. Log in at `https://<rp-id>/login`.
4. Add a second key in *Settings* → *Sign-in and security keys*:
   *Add a security key* takes a fresh one-time code (run
   `nebula webauthn code` on the Nebula machine) and a label, then asks
   for the new key and confirmation with an already registered one. A
   hardware key (YubiKey) and a passkey (Touch ID, Windows Hello) both
   work; two keys are recommended.
5. Recommended: `nebula totp setup` on the machine. TOTP lets you log in
   when every key is lost; Nebula then forces a new key registration,
   which you confirm on the machine with `nebula totp finish-recovery`.

`nebula webauthn list` shows the registered keys (with the key that
confirmed each one). Removing a key is CLI-only:
`nebula webauthn remove ID` removes one and locks the executor; the
Settings page shows the exact command for every key.

**Recovery.** TOTP setup and removal are CLI-only: `nebula totp setup`,
`nebula totp status`, `nebula totp remove`. The *Recovery* section in
Settings shows the current status and the commands.

**Privileged session.** On the dashboard, *Open privileged session*
(security key with user verification) lets LOW actions run for the
session without a further prompt. The session lasts 60 minutes by
default (`-session-minutes`, section 6.2). *Lock* (or `nebula lock`)
wipes the keys from memory, ends the session and revokes every permit.

## 6. Configuration reference

### 6.1 `/etc/nebula/server.json`

Owned `root:nebula-server`, mode 0640. Restart `nebula-server` after a
change (`sudo systemctl restart nebula-server`). Unknown keys are an
error, and the server lists every problem at once when it refuses to
start.

| Key | Default | Meaning |
| --- | --- | --- |
| `listen` | `127.0.0.1:8080` | Address the server listens on (`host:port`). |
| `allow_remote_listen` | `false` | Must be `true` for a non-loopback `listen` address. Only for a proxy on another machine; firewall the port. |
| `public_origin` | (required) | `https://<rp-id>`: a bare, lowercase https origin (no path, query or fragment). |
| `data_dir` | (required) | Server data, `/var/lib/nebula/server`. |
| `executor_socket` | (required) | `/run/nebula/executor.sock`. |
| `executor_user` | (required) | `nebula-executor`; the server checks that the socket is served by this user. |
| `discovery_dir` | `/var/lib/nebula/discovery` | Discovery spool (`jobs/`, `results/`). Without the directory, discovery shows as not installed. |
| `pve_spool_dir` | `/var/lib/nebula/pve` | Root of the PVE spool; an absolute path that must match the collector's `-spool`. The drop-in `20-discovery.conf` names the default paths, so another root needs your own directories and drop-in. |
| `audit_hash_chain` | `false` | Chain the server's own audit lines by hash (section 10.3). |
| `trusted_proxies` | `[]` | Reverse proxies whose `X-Forwarded-For` names the client of the enrollment routes (section 7.4). Each entry is one address: bare, `/32` or `/128`; a port, an IPv6 zone and the IPv4-mapped form are stripped. Any other prefix, a duplicate or more than 16 entries stops the start. Empty: the TCP peer is the client. |
| `trusted_proxy_networks` | `[]` | Networks that contain reverse proxies **and no clients** (for example a container network used only by the proxy), as `address/bits` without host bits; at most 16, no duplicates. Each one is logged at startup. Never list the LAN or the NetBird range here. |
| `traffic` | 21 days | Traffic map retention: `"traffic": {"retention_days": N}` keeps N days of flow data (1-21). A value outside the range stops the start. |
| `notifications` | none | Providers, section 10.1. |
| `api` | disabled | Read-only API, section 10.2. |

A file with notification secrets must not be readable or writable by
others; the server refuses to start otherwise (the installer's 0640 is
fine). The keys `listen`, `allow_remote_listen`, `public_origin`,
`data_dir`, `executor_socket` and `executor_user` can also be given as
flags of the same name, which override the file (the other keys have no
flag), for example
`nebula-server -config /etc/nebula/server.json -listen 127.0.0.1:8081`.
Other `nebula-server` flags: `-version`, `-notify-test`,
`-export-actions DIR` and `-api-token NAME:SCOPE[,SCOPE]` (sections 8.1
and 10).

Example: nginx on the same machine and a second proxy in a container
network that holds only proxies (section 7.4):

```json
{
  "trusted_proxies": ["127.0.0.1", "::1"],
  "trusted_proxy_networks": ["172.18.0.0/16"]
}
```

### 6.2 Executor flags

The executor is configured by flags in its unit. `install.sh` writes
`10-local.conf` on every run with these values:

| Flag | Value from `install.sh` | Meaning |
| --- | --- | --- |
| `-data-dir` | `/var/lib/nebula/executor` | Private state, mode 0700 |
| `-socket` | `/run/nebula/executor.sock` | The only interface |
| `-socket-group` | `nebula-rpc` | Group of the socket file |
| `-server-user` | `nebula-server` | Gets the server role |
| `-admin-users` | `--admin-users` | Get the admin role (unlock, approve, trust, backup) |
| `-pve-collector-user` | `nebula-pve-collector` | Gets the pve-collector role (typed PVE reads only); must be a dedicated user. A configured non-default user that does not exist stops the executor at start; a missing default user leaves the role unassigned (warned at start); `''` disables it |
| `-rp-id` | `--rp-id` | WebAuthn RP ID |
| `-origin` | `https://<rp-id>` | Allowed WebAuthn origin (repeatable) |
| `-hardened` | off | HIGH and CRITICAL operations need `nebula approve` on the machine; trusting from the browser is refused |
| `-session-minutes` | 60 | Length of the privileged session |
| `-builtin-bundle-dir` | `/usr/share/nebula/release` | Locally verified release bundle that `nebula artifact trust-builtins` reviews (section 8.2) |
| `-builtin-trust-dir` | `<data-dir>/trust` | Built-in trust store (retained built-in bytes and provenance) |

Every other caller UID is refused. The executor refuses to start as root,
with root or a Nebula system user as admin, or without `-rp-id` and an
`-origin`.

To change a flag, do not edit the unit or `10-local.conf`. Create
`/etc/systemd/system/nebula-executor.service.d/20-local.conf`, which
`install.sh` never touches and which systemd applies after
`10-local.conf`. It must clear and repeat the whole command line:

```
[Service]
ExecStart=
ExecStart=/usr/bin/nebula-executor \
  -data-dir /var/lib/nebula/executor \
  -socket /run/nebula/executor.sock \
  -socket-group nebula-rpc \
  -server-user nebula-server \
  -admin-users alice,bob \
  -rp-id nebula.lab.example.org \
  -origin https://nebula.lab.example.org \
  -hardened \
  -session-minutes 30
```

Then `sudo systemctl daemon-reload && sudo systemctl restart nebula-executor`
and `nebula unlock`. Keep the admin users and RP ID in it in step with
what you pass to `install.sh`.

### 6.3 Discovery and the CLI

`nebula-discovery` takes `-spool DIR` (default `/var/lib/nebula/discovery`),
`-nmap PATH` (default `/usr/bin/nmap`), `-timeout` (time limit per scan,
default 1 hour) and `-watch INTERVAL` (keep running and poll, used in the
container; on a host, systemd starts it per job).

The `nebula` CLI finds the executor at `/run/nebula/executor.sock`, or at
`$NEBULA_EXECUTOR_SOCKET`.

## 7. Adding and enrolling hosts

Add hosts under **Inventory**, one by one or with **Import CSV**. A host
has an ID, endpoints in the order to try, an environment (used by
DEV → QA → PROD rollouts), a criticality, tags and groups.

The **Endpoints** section on the host's **Settings** tab shows the primary
endpoint and the alternates in the order Nebula tries them. You can add an
alternate (up to 4 endpoints per host), move one up or down, or remove one;
the last endpoint cannot be removed. Two spellings of one address
(`fd00::9` and `fd00:0::9`, or a missing port and `:22`) count as the same
endpoint, and an endpoint another host already uses is refused here (the
settings form warns and asks for confirmation). All
endpoints of a host must present the same host key: the key is pinned per
host, and a different key on any endpoint stops the run instead of
falling back. Every endpoint change — in this section, in the settings
form or through the JSON API — is written to the audit log with the
endpoint order before and after. A host imported with more than 4
endpoints keeps them and stays editable, but cannot get new ones in the
web UI.

### 7.1 The enrollment script

Enrolling gives Nebula a restricted login on the host:

```
nebula host enroll-script --from 192.168.0.10,100.64.0.10 > enroll.sh
```

`--from` lists the addresses (IPs or CIDR ranges) the Nebula machine
connects *from*. The script creates a `nebula` user (`--user` for
another name), installs the executor's public key with
`from="…",no-agent-forwarding,no-port-forwarding,no-X11-forwarding`, adds
a NOPASSWD sudo rule `/etc/sudoers.d/nebula` (checked with `visudo`; this
makes the `nebula` user effectively root, as the specification states)
and a cleanup rule `/etc/tmpfiles.d/nebula.conf` for job directories
older than 14 days. `--no-sudo` leaves out sudo: then only read-only
actions work. `--key REF` uses another credential than `nebula-default`.

If sshd limits logins with `AllowUsers` or `AllowGroups` (hardening
baselines often do), the script adds the user in
`/etc/ssh/sshd_config.d/10-nebula.conf`: `AllowUsers nebula@<each --from
address>` and/or `AllowGroups nebula`, only for the directives already in
use. sshd merges these lists with the existing ones, so everyone allowed
before stays allowed. `AllowGroups` names the user's own group, which the
script creates (also where `USERGROUPS_ENAB=no`); if that group has other
members it adds nothing and tells you. The script checks the result with
`sshd -t` and reloads sshd (it applies to new connections); if sshd does
not read `sshd_config.d` (no `Include`), it prints the line to add
yourself. Restrictions inside a `Match` block (for example `Match Address`)
are only reported: the script checks the configuration sshd applies to
connections from each `--from` address and tells you what to add there.
Delete the drop-in if you later remove `AllowUsers`/`AllowGroups`
elsewhere: on its own it would let only Nebula in. A `DenyUsers`/
`DenyGroups` entry that names the user, and an sshd configuration that
`sshd -T` cannot read, are reported as well.

**Read the script**, copy it to the host and run it there as root.

### 7.2 Pinning host keys

Compare every fingerprint with
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the host's console
first: that comparison is what protects you from a machine in between.

**In the web UI (many hosts at once):** Inventory → **Enroll hosts**
lists the hosts without a pinned key. Select hosts, pick the endpoint and
SSH user, **Read host keys**: the executor connects to each endpoint and
shows the key it got (no credential is sent). Compare, tick the
confirmation and approve with your security key (an open privileged
session is needed). The executor reads every key once more, pins only
unchanged ones and tries a login, so the table tells you whether the
enrollment script ran. Hosts pinned this way count as HIGH until you set
their criticality on the executor host.

**On the executor host (one host, or from a `known_hosts` file you trust
with `--known-hosts`):**

```
nebula host probe 192.168.0.21                 # shows the key, sends no credential
nebula host pin --criticality MEDIUM web-01 192.168.0.21 100.64.0.21
nebula host test web-01 192.168.0.21           # logs in (keys must be unlocked)
```

The criticality on the executor (`nebula host pin --criticality` or
`nebula host criticality HOST LEVEL`) decides how strong an approval must
be; the inventory's value is only for display. `nebula host keys` lists
pins and blocked hosts, `nebula host list` the criticality records.

### 7.3 A changed host key

If a host presents another key (reinstall, or an attack), Nebula stops
using it, blocks the host, shows it on the dashboard and notifies. Check
the new key on the host's console, then press **Re-pin…** next to the
host on the dashboard: it shows the pinned and the presented key, asks
you to confirm the comparison and needs your security key with user
verification. Nebula reads the key again before it pins it; the host's
criticality stays. On the executor host the same is
`nebula host unpin web-01`, then `nebula host pin` again.

### 7.4 One-step enrollment from the web UI

The dialog **Add host (one step)** (`/inventory/enroll/onestep`) enrolls a
host without a separate `known_hosts` step. NOS creates a single-use offer
that is valid for 15 minutes. You run one command on the new host; the
script prints a pairing code, which you type into the dialog. The executor
checks that the key the host presents matches the code, and you approve the
pin with your security key. Sections 7.1 to 7.3 stay valid for hosts you
enroll from the command line.

**Status on this release.**

- `nebula-server` passes the dialog's requests on to the executor. While
  the executor is not connected, those requests fail; nothing is created.
- The executor installs the enrollment sources from `-enroll-source` at
  start. Without one it refuses to create offers, and an invalid value
  stops its start.
- `nebula-server` serves `GET /enroll/<offer-id>` without a login, so the
  command block downloads the script on the host. Every other page still
  needs a login.
- Behind a reverse proxy, list the proxy in `trusted_proxies` (section 6.1
  and "Reverse proxy for `/enroll/`" below). Otherwise every client shares
  the proxy's download limit and the audit record names the proxy.
- NetBird is not offered in the dialog. NetBird for one-step offers follows
  with EN-12.

**Before you start**

- The executor needs at least one enrollment source address
  (`-enroll-source`, the IP address or CIDR range the Nebula machine
  connects from, the same value as `--from` in section 7.1). Without one,
  the executor refuses to create offers.
- Open a privileged session on the dashboard with your security key first.
  The dialog says so when it is missing.
- The host must be in the inventory without a pinned key. The **Host**
  list shows only such hosts; otherwise add the host under **Inventory**.

**The steps**

1. Open **Add host (one step)**, pick the **Host**, and check the **SSH
   user** (prefilled `nebula`) and **Credential** (prefilled
   `nebula-default`). **Grant the user sudo without password** adds the
   NOPASSWD sudo rule that section 7.1 describes; without it the user can
   only run read-only actions, as with `--no-sudo` in section 7.1.
2. Click **Create offer**. The offer page shows the command, the script's
   SHA-256 and the time until which the offer is valid.
3. On the host, run the command for your account (see below). The script
   prints a pairing code.
4. Type the code into **Pairing code** and choose the endpoint to probe.
   Use one of the inventory endpoints, or the address the script printed.
   Then click **Check code**.
5. The approval page shows **Code matched**, the endpoint, the key type and
   the full fingerprint. Compare the fingerprint with the host's own key
   (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`, run on the host's
   console), then **Approve with security key**. NOS pins the key, logs in
   once to test it, and adds a new endpoint to the inventory host if you
   entered one.
6. If you stop before step 5, **Revoke offer** ends the offer.

**The command the dialog shows**

Paste the command into a POSIX shell (bash, dash or zsh; in fish, start
`sh` first). Use the variant for your account:

- **1. Run this on the host**, as a user with sudo (`sudo` variant):

```
( umask 077
  for t in /dev/shm "${XDG_RUNTIME_DIR:-}" "${TMPDIR:-/tmp}"; do
    [ -n "$t" ] && [ -d "$t" ] && [ -w "$t" ] && break; done
  d=$(mktemp -d "$t/nos-enroll.XXXXXXXX") || exit 1
  trap 'rm -rf "$d"' EXIT; trap 'exit 130' HUP INT TERM
  cd "$d" &&
  printf 'url = "https://<host>/enroll/%s"\noutput = "nos-enroll.sh"\n' \
    '<offer-id>' |
    curl --proto '=https' --tlsv1.2 -fsS -K - &&
  echo '<sha256>  nos-enroll.sh' | sha256sum -c - &&
  sudo sh nos-enroll.sh )
```

- **Logged in as root without sudo:** the same block, except that the last
  line is `  sh nos-enroll.sh )`.

The dialog fills in `<host>` (the host part of `public_origin`),
`<offer-id>` and `<sha256>`. Do not edit the block. It runs in a private
directory (`umask 077`, removed on exit or interrupt), downloads the script
over HTTPS only, checks its SHA-256 and runs it only after the check passed.
The offer ID goes to `curl` on standard input, not on the command line.

**Show script** displays the script for review and does not use up the
offer. The setup-key line, if any, reads `<netbird-setup-key-withheld>`.

**Download in browser** is only for hosts that cannot reach NOS, such as a
remote VPS when NOS is LAN-only. It uses up the offer. Copy the file to the
host once (scp or paste), check it with `sha256sum nos-enroll.sh` against
the SHA-256 shown on the offer page, and run it as root with
`sh nos-enroll.sh`. The browser download is not offered for NetBird offers.
Hosts that cannot reach NOS and need NetBird join NetBird by hand first;
the NetBird section follows with EN-12.

**Trust on first use**

The pairing code is derived from the host key that the script reads on the
host. A matching code shows that the key the executor sees is the key the
script printed. It does not show that the code reached you unchanged, so
read the code in a session you trust:

- For a host on your own network, read the code on the host's console.
- For an internet-facing or remote host, read the code on the provider's
  web console, or over SSH with a `known_hosts` entry you verified. Do not
  read it over a first SSH login whose host key you accepted without
  checking.

**Use `--cacert`, never `-k`**

The dialog's command does not contain `-k`, and you must not add it. `-k`
turns off certificate checks, so anyone on the path can serve the script.
If the NOS origin uses a private CA, the download fails with a certificate
error on the host. Then add the CA to the host's trust store, or, when you
test the URL by hand, use `curl --cacert <ca.pem>`.

**A code mismatch**

If the key the host presents does not match the code, the offer fails at
once and the endpoint is not pinned. The dialog shows:

> The host at this endpoint presents a key that does not match the code from
> the host. Either the endpoint is a different machine, or something is in
> between. Check the endpoint, then create a new offer.

One well-formed code submission is accepted per offer, and one mismatch ends
the offer. A probe that fails to connect, for example an endpoint without an
ed25519 key or a timeout, does not use up the submission; each offer allows
5 probes. Three codes the executor rejects as malformed (for example a
mistyped check character) end the offer as well. Create a new offer and run the script again: it is
safe to run again and prints a new code.

**Reverse proxy for `/enroll/`**

The download route is unauthenticated, so it is the one path on the proxy
that handles offer IDs. Give it its own location. A specific prefix wins
over `location /` in section 4.

The route sends these response headers on `200` and on every `404` (the
`404` body is `not found`), so the proxy must pass them through unchanged:

```
Content-Type: text/plain; charset=utf-8
Content-Disposition: attachment; filename="nebula-enroll.sh"
Cache-Control: no-store
X-Content-Type-Options: nosniff
Content-Security-Policy: default-src 'none'; sandbox
X-Accel-Buffering: no
```

The browser download of the dialog sends the same headers, with
`filename="nos-enroll.sh"` in `Content-Disposition`.


```
location /enroll/ {
    access_log off;                       # the path carries the offer ID
    proxy_buffering off;                  # no buffering of the script to disk
    proxy_max_temp_file_size 0;           # the same, if buffering is ever enabled
    proxy_cache off;                      # never cache the script
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;   # overwrite, never append
    proxy_pass http://127.0.0.1:8080;
}
```

- **No access log for `/enroll/`.** An offer ID in a log is a capability
  that someone can use. Keep the rule for error logs too: nginx writes the
  request line into the error log for some errors, so do not raise the
  error log to `debug`.
- **`X-Forwarded-For` is overwritten by the proxy.** `$remote_addr` replaces
  any value the client sent. Do not append to a client-supplied header.
- **Trusted proxies.** List the proxy in `server.json` (section 6.1), for
  nginx on the same machine `"trusted_proxies": ["127.0.0.1"]`, and restart
  `nebula-server`. The dialog and the download route then use the same
  rule:
  - From an address in `trusted_proxies` or `trusted_proxy_networks`, the
    server reads `X-Forwarded-For` (never `Forwarded`). The rightmost entry
    that is not a trusted proxy is the client. The download limit counts per
    client, and the audit record `enroll_script_downloaded` names the
    client, the proxy as peer, and that the header was used.
  - From any other address, `X-Forwarded-For` and `Forwarded` are ignored.
    The TCP peer is the client.
  - A trusted proxy's request without a usable `X-Forwarded-For` (missing,
    over 1 KiB, over 16 entries, an entry that is not an IP address, or only
    trusted proxies) gets the uniform `404`. It charges no limit, and there
    is no fallback to the proxy's address.
  - Without the setting (the default), the TCP peer is the client. Behind a
    reverse proxy, all clients then share the proxy's address and one
    download limit; the server logs a warning at start when the listener is
    loopback, private or a wildcard address.

  List only single proxy addresses. A network belongs in
  `trusted_proxy_networks`, and only if it contains no clients: any address
  in either list can name any client and so use up another operator's
  limit.

For other proxies, apply the same four points (no access log for the path,
no buffering to disk, no cache, `X-Forwarded-For` overwritten). This guide
does not give Caddy directives yet; check them against your Caddy version.

**Offers on the executor host**

```
nebula host offers                 # state, host, expiry, script SHA-256, download address
nebula host offers --json          # the same as one JSON object
nebula host offer-revoke OFFER     # OFFER: the hash from "host offers" (64 hex or a unique prefix of at least 8)
```

Both commands need the executor's admin UID. `offer-revoke` works in every
state that is not final, including `awaiting_approval`. The list never shows
an offer ID, salt, script or setup key.

**NetBird:** the NetBird join for offers follows with EN-12. Until then,
a host that must join NetBird joins by hand, with a setup key you create in
NetBird.

## 8. Trusting actions, signers and modules

The executor treats every script it does not know as at least HIGH. Trust
says who vouches for exact bytes; it is recorded on the executor and
cannot come from the web server.

### 8.1 The built-in actions

To run the built-in actions at their declared risk, read and trust them
once per release (the directory must not exist yet):

```
nebula-server -export-actions ~/nebula-actions-0.9   # writes the scripts, prints one trust command per action
less ~/nebula-actions-0.9/*.sh
# then run the printed `nebula artifact trust ...` commands
```

| Action | Risk | Kind |
| --- | --- | --- |
| `core.facts` Collect facts | LOW | read-only |
| `package.list_updates` Check updates | LOW | read-only |
| `package.refresh` Refresh package lists | LOW | |
| `package.install_security` Install security updates | MEDIUM | durable job |
| `package.install_all` Install all updates (`full-upgrade` on Proxmox VE) | MEDIUM | durable job |
| `system.reboot` Reboot | HIGH | waits for a new boot ID |
| `service.list`, `service.status` | LOW | read-only |
| `service.restart`, `.start`, `.stop`, `.reload` | MEDIUM | one unit |
| `docker.list`, `.logs`, `.inspect`, `.check_updates` | LOW | read-only |
| `docker.start`, `.stop`, `.restart` | MEDIUM | one container |
| `docker.compose_update` Update Compose project | MEDIUM | durable job |

Without this, every operation needs a user-verified approval.
`nebula artifact list` shows what is trusted, `nebula artifact untrust`
withdraws a trust. Trust again after every upgrade that changes an
action's version: one action at a time as shown here, or all built-ins of
the release at once with `nebula artifact trust-builtins` (section 8.2).
Both write the same exact entries (action, version, artifact SHA-256 and
declared risk) to the executor's trusted-artifact table, the only trust
the executor's risk decision reads; `nebula artifact list` shows them
either way.

The executor also runs the **Safety Scanner** over every script, trusted
or not: downloading and executing, `eval` or encoded payloads,
destructive disk commands and bootloader changes make a script at least
HIGH; users and groups, firewall and network changes, package removal,
reboots and Docker removals at least MEDIUM; a line it cannot read counts
HIGH. The scanner only ever raises the risk, and a clean scan proves
nothing. The planning and operation pages show its findings; `nebula
approve` shows them and the script's first 40 lines (at most 4 KiB)
before you confirm. The web pages scan the script the server holds; `nebula
approve` shows the executor's own scan of the bytes it will authorize and
says "not scanned by the executor" when the proposal carried no script
bytes (the executor still scans them before the run).

### 8.2 Trusting the built-ins together after an upgrade

> **Changed (previously a limitation):** `trust-builtins` used to record
> the reviewed release only in the built-in trust store, so the built-ins
> stayed untrusted for risk, and the web banner always said "Built-in
> trust status is unreachable". Now the commit also writes the exact
> per-action trust entries that `nebula artifact trust` writes (section
> 8.1), the executor serves the trust status, and the commit is audited.
> Built-in versions committed with the earlier `sudo` command before this
> change have no trust entries: their actions stay untrusted until the next
> release you commit, or until you trust them with `nebula artifact trust`.

`nebula artifact trust-builtins` reviews the whole new release's
built-ins in one step and commits that review atomically. Run it on the
executor host as your admin user (not with `sudo`; the command refuses
root). It talks to the executor over its socket, and the executor does
the work under its own identity: it reads its configured release bundle,
reviews it against its built-in trust store, and on commit records the
trust:

```
nebula artifact trust-builtins
```

The executor reads the bundle only from its own configuration
(`-builtin-bundle-dir`, default `/usr/share/nebula/release`; the store is
`-builtin-trust-dir`, default `/var/lib/nebula/executor/trust`). The
directory must hold the new release's verified built-in bundle — exactly
`builtins.tar`, `release-manifest.json` and its signature
`release-manifest.json.sig` — taken from the locally verified NOS release,
not a server-exported directory (a server directory alone is not proof of
built-in provenance; neither the server nor the command can pass a path).
The directory is provisioned as follows; it is root-owned with mode 0755
and is empty by default:

| Install path | Where `/usr/share/nebula/release` comes from |
| --- | --- |
| Debian package | The package owns the empty directory; `install.sh --from-package` also ensures it exists. |
| Release tarball | `deploy/install.sh` creates the directory on installation. |
| Source / quickstart | The same installer creates the directory; a source build has no signed release attachments. |
| Container | The image creates the directory, readable on the executor's read-only root. Mount an operator-provided bundle there read-only. |

Packages, tarballs and images contain none of the three bundle files. The
manifest records the exact hashes of the published payloads, so embedding
it in those payloads would make it reference itself. Obtain the three
separate attachments from the **same release** through your normal release
verification procedure. Never generate a substitute manifest or signature
for a source build.

For a host install, put all three regular files beside `deploy/install.sh`
before running it, or select a directory explicitly:

```sh
sudo ./deploy/install.sh --admin-users alice --rp-id nebula.lab.example.org \
  --release-bundle-dir /path/to/release-attachments
# For a package install, add --from-package and use
# /usr/share/nebula/deploy/install.sh instead.
```

`NEBULA_RELEASE_BUNDLE_DIR` is the equivalent environment variable (pass it
through `sudo env NEBULA_RELEASE_BUNDLE_DIR=/path/to/release-attachments ...`
for quickstart). The option takes precedence. The installer copies only
`release-manifest.json`, `release-manifest.json.sig` and `builtins.tar` as
root:root 0644, refuses symlinks and incomplete sets, and never downloads
attachments or verifies their trust. Without a source it preserves any
existing bundle. To provision an already installed host, rerun the matching
installer with the directory option, or place exactly those three regular
files in `/usr/share/nebula/release` as root:root 0644.

For Compose, prepare a root-owned directory such as `/srv/nebula/release`
(mode 0755) with exactly the three attachments (root:root 0644). Add this
bind mount under the **executor** service's `volumes` and recreate it:

```yaml
- /srv/nebula/release:/usr/share/nebula/release:ro
```

Keep `read_only: true` and the existing hardening settings. No mount is
needed for an empty directory; it is already present in the image.

While the bundle directory is missing, or is a real directory that holds
none of the three files, the web banner says **No release bundle is
installed on this executor host**, `nebula artifact trust-builtins` fails
because there is nothing to review, and the built-ins stay untrusted. This is the normal
state of a source or quickstart install without release attachments; it is
not an error, and creating an empty directory does not grant trust.

Every other problem shows **Built-in trust status is unreachable**: a
partial set (one or two of the files), a symlinked bundle directory or
bundle file, an unreadable directory or file, attachments from different
releases, a bundle that fails signature verification, or a trust store the
executor cannot open (this last case wins even when no bundle is
installed). The executor log names the cause; check the files' ownership
and readability, that all three come from the same release, and the trust
store.

The executor checks the bundle against the release trust root, then the
command shows, action by action: the old and new version, the
first 12 hex characters of both hashes, the artifact SHA-256 that will be
trusted, the risk, the full script diff and
the executor Safety Scanner's findings. Each displayed diff line is cut at
4000 bytes (control characters are shown escaped); a longer line is
truncated on screen only, the executor reviews and hashes the complete
bytes. New actions are shown in full and
removed actions explicitly; on first use every byte is shown, and a
missing previous version is always reviewed, never "unchanged". Actions
whose bytes did not change need no confirmation. Same-version changed
bytes or invalid provenance are rejected.

One local confirmation — the reviewed manifest digest typed back — commits
all the displayed additions and changes at once. At commit time the
executor reads the bundle once more into memory, re-reviews and rehashes
it and compares the trust store's generation: a bundle whose manifest
digest is no longer the reviewed one (swapped between review and commit)
or a concurrent commit is refused. From that read on, the commit uses only
the bytes in memory — they are what is verified, hashed and stored — so a
bundle file swapped on disk during the commit is not refused but simply
not used. It does not rehash the objects already in the store.
(Previously this section said any swap after the review is refused.)

The commit trusts every action of every new, changed or reactivated
built-in version exactly as `nebula artifact trust` would: one entry per
action with its module version, the SHA-256 of the exact artifact bytes
and the declared risk, labelled `built-in release <version>` in `nebula
artifact list`. Nothing else is trusted — no version range, no other
bytes — and unchanged modules keep the entries they got when they were
committed. The store commit happens only after the executor has checked
these entries, written a pending record of the change (in the trust store
directory), and revoked the trust of every version you retire, so a
failure never leaves a retired version trusted. If something fails after
that, the command prints the exact state and you repair it by running
`nebula artifact trust-builtins` again — there is no file to find and no
entry to type by hand:

- *Store committed, new entries not recorded* (`builtin_trust_artifacts_failed`):
  the retired versions are untrusted and the new versions stay untrusted
  for risk (HIGH, as before). The next `trust-builtins` run records the
  listed entries from the pending record before it shows the review.
- *Store commit failed* (`builtin_trust_store_failed`): the executor puts
  the revoked entries back at once and nothing has changed; review and
  commit again. If putting them back fails too, the command lists them and
  the next `trust-builtins` run restores them.
- *Revoking failed*: nothing is committed; review and commit again.

Each failure record lists the generation, the retired versions and every
revoked, restored and unrecorded (action, version, SHA-256, risk) entry;
the repair is audited as `builtin_trust_pending_recovered`. A corrupt
pending record blocks the review until you restore the trust store
directory from backup.

For each old version you decide to keep it (`--pin name@version`) or
retire it (`--retire name@version`). **Retaining** keeps the old version's
trust entries and protects its bytes from this commit's garbage
collection. **Retiring** revokes every trust entry of that module version
in the same commit (whoever created it) and leaves its bytes unprotected.
Trust is never retargeted to the new bytes. The executor rechecks trust
before every run, so permits, read leases and schedule grants bound to a
retired version no longer run at their old risk: an untrusted action is
at least HIGH, which a lease never covers. Revoke those leases and grants
to tidy up (*Revoke* on the Read leases page or `nebula read-grant revoke
<id>`, section 9.4; `nebula schedule revoke <id>` for a legacy schedule
grant) and approve replacements for the new versions; a lease is never
amended to new versions.

> **Changed (previously a limitation):** the pin used to apply to the one
> commit only, so a later commit could collect a version pinned earlier.

A pin is saved in the built-in trust store with the version: no later
commit collects a pinned version, whatever its age or depth, until it is
unpinned or retired. To unpin, run as your admin user (not with sudo;
the executor commits it, like `trust-builtins`):

```sh
nebula artifact unpin docker@1.0.0
```

Unpinning deletes and revokes nothing; the version falls back to normal
retention and the next commit may collect it. The command prints the new
store generation, your admin UID and the pins that remain; the executor
audits it as `builtin_trust_unpinned` (admin UID, version, generation,
remaining pins). A version that is not pinned is refused and nothing
changes; so is an unpin while an interrupted commit is pending (run
`nebula artifact trust-builtins` first). An unpin changes the store
generation, so a review shown before it must be repeated before you
commit. Retiring a version (`--retire`) also clears its pin, for example
for a pinned version that was reactivated and is superseded again. An old
version that is not pinned is collected once it is no longer among the
two most recent predecessors and its 90-day retention has passed. A trust
store that holds a pin cannot be read by an executor older than this
change (it refuses the unknown field as corrupt), so before a downgrade
unpin every saved pin with `nebula artifact unpin MODULE@VERSION` (the
remaining pins are listed after each unpin).
`nebula artifact untrust` still withdraws any single trust entry later.

The flow is CLI-only in both modes — there is no browser bulk-trust
endpoint — and the individual `nebula artifact trust`/`untrust` commands
still work. Scanner and host floors still apply. The executor writes an
audit record (`builtin_trust_committed` in the signed event log, see
`nebula events`) with your admin UID (taken from the socket's peer
credentials), the manifest digest and new generation, every old/new module
tuple, every trusted and revoked (action, version, SHA-256, risk) entry,
and the retained, retired and collected versions; a failure to record the
trust is audited as `builtin_trust_artifacts_failed`. The command prints
the same summary. Non-interactive (a script, or the upgrade step):
`nebula artifact trust-builtins --yes-digest DIGEST --pin … --retire …`.
With `--yes-digest`, every old version the review lists needs exactly one
decision: one `--pin name@version` or one `--retire name@version` (not
both, none missing, no version the review does not list); otherwise
nothing is committed. Run it once without `--yes-digest` to see the digest
and the old versions.

### 8.3 Module signers

Modules signed by someone you trust run at their declared risk. Get the
author's public key (`ssh-ed25519 …`) and its fingerprint on two
different channels, then on the executor host:
`nebula signer add --name "Who" key.pub` and type the fingerprint to
confirm (CRITICAL: every module this key signs is trusted).
`nebula signer list` shows them; `nebula signer remove SHA256:…`
withdraws a key and the trust of every module it signed. If a new version
of a module is signed by another key, Nebula refuses it until you have
checked why and run `nebula module confirm-signer MODULE SHA256:…` (it
shows the current and the new signer and asks you to type the new
fingerprint). Unsigned modules always need your security key (at least
HIGH).

### 8.4 Writing and importing modules

A module bundles actions others wrote. Its author keeps a `module.yaml`
(name, version, title, actions with script, risk, timeout, parameters,
secret slots, declarations) and the scripts, runs
`nebula module pack DIR`, signs the printed lock with
`ssh-keygen -Y sign -f KEY -n nebula-module DIR/module.lock.json` and
builds the archive (at most 1 MiB) with
`nebula module pack --archive OUT.tar.gz DIR`. Import it under
*Runbooks → Modules*. The page shows whether the executor verified it and
every script it runs; plan its actions like any other. A module may also
show a tab on each host's page with values from its actions' latest
results; scripts write their result as one JSON object to the file
`$NEBULA_RESULT` (runbooks can too).

## 9. Daily operation

### 9.1 Patching

1. Dashboard: **Open privileged session** (security key). LOW actions such
   as checking updates run within the session without a further prompt.
2. **Operations → New**: choose **Check updates**, select hosts, plan. The
   inventory then shows `2 security / 9 total, reboot required, checked …`.
3. **Install security updates** (or all updates) on the hosts you want,
   approve with your key. The job runs on the host under systemd with
   prechecks (free space on `/` and `/var`, `dpkg` state, writable disk,
   apt lock) and postchecks (dpkg state, reboot required, newly failed
   units). A precheck failure installs nothing. **Install all updates**
   uses `full-upgrade` on Proxmox VE nodes, as Proxmox requires.
4. **Reboot** where the result says a reboot is required. Nebula waits for
   the host to come back with a new boot ID; after 20 minutes the result
   is `host_not_returned`.

Results stay on the operation page; host output is shown as text only.
The executor never runs anything twice: if Nebula restarts during a job,
it collects the result afterwards. If no endpoint of a host answered
(`network_unreachable`: nothing was sent, nothing ran), read-only actions
are retried automatically after 20 seconds and after 1 minute with the
same approval; other actions report the host as unreachable, and you plan
the operation again. A host that was reached uses up the approval for that
host, whatever the result.

### 9.2 Rollouts in stages

Under *Rollout* on the planning page you choose how the hosts run: all at
once (the default), *canary first* (the first N hosts alone, the rest
only after them), *in waves* of N hosts, or *DEV → QA → PROD* by the
inventory environment. Each stage allows a number of failed and of
unreachable hosts (a canary allows none); a stage with more failed hosts
stops the rollout for good, and the hosts after it do not run. After a
stage passed, the rollout waits for you ("Continue to stage N") or, for a
LOW or MEDIUM operation, continues by itself if you chose so. The stages
are part of what you approve: the executor enforces them, not the web
server. Opening a stage of a HIGH or CRITICAL operation needs your
security key again (in hardened mode `nebula approve --stage N <digest>`
on the executor host). A host that could not be reached can be retried or
skipped (skipping needs the same approval as opening a stage);
*Abort rollout* stops every host that has not run. A restart of the
executor ends the rollout like any approval.
You can also abort from the operations overview (Operations). Each row of a
staged rollout that is running and neither stopped nor aborted has an
*Abort…* button and a checkbox; select one or more rows and choose *Abort
selected rollouts*. A confirmation page lists the operations and says which
ones cannot be aborted there; only its form aborts. Each operation is
reported on its own row, and every abort writes the same
`execution_aborted` audit line with your user as the detail page does.

**Held batch targets.** While a batch member runs on a host, and
afterwards while its run may still be running there (for example after a
timeout), the executor holds the host: no other batch member starts
there until the host shows that run gone. Holds are kept in
`batch-held-targets.json` in the executor's data directory, from before
the member starts, so a crash or restart keeps them. After 24 hours
without the host showing the run gone a hold expires and is no longer
rechecked by itself. To see and recover holds, stop the executor and run,
as the executor user:

```
sudo systemctl stop nebula-executor
sudo -u nebula-executor nebula-executor batch-holds list
sudo -u nebula-executor nebula-executor batch-holds rearm \
  -execution <execution-id> -by alice -reason "checked on the console" web-1
sudo systemctl start nebula-executor && nebula unlock
```

`rearm` returns an expired hold to automatic rechecks (audited in the
event history); it never frees the host by itself: the next batch member
there starts only once the host shows the run gone. Never edit the file
by hand: a malformed file stops every batch member on every host.

### 9.3 Services and Docker

**Services:** List services, Service status (unit plus last journal
lines) and Restart/Start/Stop/Reload take a unit name such as
`nginx.service`.

**Docker:** List containers shows every container with image, state,
health, published ports and its Compose project, and says when a host has
no Docker. Container logs takes a container name or ID and shows its
state and last 100 log lines; Container details shows its image and
repository digest, state, health, restart policy, mounts, published ports
and networks (never its environment, command line or labels, which often
hold secrets). All three read through the `docker` group if the SSH user
is in it, otherwise through `sudo -n`; both are root on the host. Start,
Stop and Restart container (MEDIUM) run `docker start|stop|restart` of one
container and show its state before and after; nothing is recreated,
pulled or updated, and they are never retried automatically. Check image
updates (LOW) asks each registry, from the host, for the current digest
of every running container's image tag (a manifest HEAD request:
anonymous, nothing is pulled, Docker Hub pull limits are not used) and
lists the images with an update available. Private registries that need
credentials show as "unknown". Update Compose project (MEDIUM, a durable
job) takes the project name, finds its working directory and files from
the container labels, runs `docker compose pull` and then
`docker compose up -d`, and compares the containers before and after:
fewer running containers, a failed command or a container that was
healthy and is not anymore is FAILED; a container that is not healthy,
changed published ports or a different number of containers is a
WARNING. Run Check image updates first to see what will change.

**Container and Compose updates and rollbacks.** Each host box on the
inventory chart links to *Container and Compose updates and rollbacks*
(`/inventory/containers`). Before it offers anything, a host needs:

1. the built-ins trusted (section 8.2);
2. *Prepare container updates* (`docker.update_prepare`, MEDIUM) run once;
   until then the page says the host is not prepared and links to the
   proposal;
3. a *Preview container updates* run (`docker.update_preview`, LOW,
   read-only) that finished at most one hour ago and is the host's newest.
   The page links to a fresh preview when there is none or it is older. To
   change a tag, give the target tags in the preview's `target_tags`
   parameter: only tags the preview resolved are offered.

The page shows each Compose project of the preview with its services and
containers. Every service that can be updated has its own checkbox;
selecting a project selects nothing below it, and services that share a
namespace must be selected together. A service that cannot be updated
shows why and has no checkbox: pinned by digest, built locally (`build:`),
hand-scaled, a stopped replica, a pending file edit or another applied
configuration, a Docker-chosen host port, an unknown local digest, a
private image (not yet supported), a project cut off by a preview limit,
override drift, or "up to date" when the running tag has no new digest.
Standalone containers are not offered here yet. Hosts that are not
enrolled, blocked or without a DEV, QA or PROD environment offer nothing.

A tag change is chosen per service from the resolved tags; a major
version change also needs the checkbox "I confirm a major version change",
and a variant change (for example `1.27` to `1.27-alpine`) or tags that
cannot be compared are refused. Tag changes need the executor's tag
policy; while the server has none, only same-tag digest refreshes are
offered and the page says so.

*Review the plan* shows exactly what will be proposed, per member: per
image the repository, platform, current tag, image and digests, the
approved tag, index and platform digest, and for a tag change the tag
policy and whether it is a major change; the source and configuration
digests; the containers that are recreated; the dependencies that are
affected but not recreated; the stage; and the risk. A same-tag refresh
is at least MEDIUM, a tag change (or a rollback across tags) at least
HIGH with user verification and manual stage gates. The executor decides
the final class on the batch page and may raise it; a CRITICAL member is
refused, and there is no separate approval for it. Nothing is proposed
before *Confirm and propose batch*; if the preview, the inventory or the
selection changed since you reviewed it, the confirmation is refused and
you review again. The batch runs by environment (DEV, then QA, then PROD)
with a manual gate between stages and no tolerated failure: the first
failed member or failed postcheck stops all work not yet started. Approve
it on the batch page, which also shows the progress of every member.

**Rollback.** The old images are kept on the host (`nos-retained`) for the
rollback window. Recorded updates appear under *Rollback* on the same
page; a rollback is a new proposal, approved like an update and bound to
the containers that update created. It is not offered when the window is
over (the retained image may be gone), no recovery plan or no baseline was
recorded, the update was already rolled back, or its outcome is uncertain:
an administrator must resolve an uncertain recreation first. A rollback
also needs a fresh preview that shows the project exactly as the update
left it. **Volume and database migrations are not undone** by an update
or a rollback; back up data that a new version migrates. NOS deletes no
retained image; remove them on the host when you no longer need them.

**Private registries.** An image from a registry that needs credentials
is never pulled by the host: the host gets no credential, no token, no
`docker login` and no Docker configuration. Instead the executor reads
the registry with the credential from its vault, and for an update it
fetches the approved digest, verifies every manifest and layer, and
streams the image over SSH into `docker load` on the host (threat model,
"Private image transfer"). Enabling it takes four things:

1. **The registry record.** The record names the HTTPS origin (for
   example `https://registry.example.org`), the auth mode (`basic`, or
   `token` with the token realm and service the registry's challenge
   names), the repositories NOS may read (at most 64; nothing else is
   ever requested), optionally a CA certificate, and whether the
   registry is on a private network (RFC 1918 or ULA addresses are
   refused otherwise; loopback and link-local always). It is an admin
   action on the executor (`AddPrivateRegistry`, admin role only); the
   server cannot add, change or read a credential. There is no `nebula`
   command or web page for it yet.
2. **The credential in the vault.** It is given with the record, needs an
   initialised and unlocked vault (`nebula vault init`, section 3.5) and
   an expiry, and is stored only in the
   vault. Use a read-only (pull-only) account or token scoped to those
   repositories. `RotatePrivateRegistryCredential` replaces it;
   rotation, removal, expiry and a vault lock stop every read and
   transfer that was bound to the old credential, and leases bound to it
   must be proposed again. No page, result, log, audit line or backup
   shows the user name or secret; the pages show only the credential's
   identity, version and expiry.
3. **A registry read lease.** *Operations → Read leases → New read
   lease*, scope *Private registry*, proposes a lease for the registry's
   approved repositories (7 days at most, on demand only, one read per
   registry, repository, method and tag every 15 minutes, 24 reads per
   registry and rolling hour by default). Approve it like any lease. It
   binds the record digest and the credential identity and version, never
   the credential. Without it, *Check image updates* keeps showing
   private images as "unknown"; with it the operation page and the chart
   show the digest the executor read.
4. **Egress from the executor.** The executor, not the hosts, now needs
   HTTPS to the registry origin, the token realm and any blob host the
   registry redirects downloads to (see Network flows in section 2).
   Allow exactly these from the Nebula machine. The executor spools one
   layer at a time (at most 8 GiB) in its private `/tmp`, so keep that
   much free disk.

The target host needs the containerd image store of Docker (`docker info`
lists `driver-type io.containerd.snapshotter.v1`). The classic image store
records no repository digest after `docker load`, so NOS cannot check the
loaded image there and refuses the member before any layer is fetched.

**Current state:** the reads and the transfer are in the executor, but
batch admission still refuses every member bound to a private registry,
so the container update page keeps showing such images as "private
image (not yet supported)". Setting up the record, credential, lease and
egress now gives you the private digests in *Check image updates*;
updates follow when a maintainer enables admission.

### 9.4 Read leases and scheduled checks

A **read lease** (a read grant) is a standing, executor-held authority to
run a fixed set of read-only actions on a fixed set of hosts for a
bounded time and a bounded number of runs. A lease names its triggers:
`scheduled` and `on_demand` (runs requested outside a schedule). Leases
created on the Read leases page allow both, with the fixed 15-minute
per-action floor as their interval. The server's scheduler runs every
approved, unexpired, unrevoked ordinary lease with a `scheduled` trigger:
each action on each frozen host once per 15-minute interval, within the
host's rolling-hour run budget (see Budgets below), checking once a
minute. A host whose key was re-pinned or that was blocked or removed is
skipped; it needs a new lease. Telemetry leases are run by the telemetry
collector instead (5-minute history and the 10-second live view), legacy
schedule grants by the same scheduler as before (see Legacy schedules
below). There is no button yet that runs an ordinary lease on demand.
Both triggers share the same executor authorization, the same
revocation and the same run budget, so a lease cannot outlive the consent
that created it.

Creating one. *Operations → Read leases → New read lease* proposes a
lease from a scope (all hosts, a tag or an environment; the matching hosts
are frozen into the lease), the read-only actions and a duration of 7 or
30 days (7 is the default). There is no interval field: every lease gets
the 15-minute minimum interval and the default run budget. *Refresh*
(on an active or expired lease scoped to all hosts, a tag or an
environment, in the list and on its page) is renewal:
it opens the new-lease form pre-filled with that lease's scope, actions
and duration, and submitting it proposes a new lease that needs a fresh
approval — the old one stays until it expires or is revoked. *Refresh*
never runs anything. Approve it
once with your security key; in hardened mode run `nebula read-grant
approve <digest>` on the executor host, which lists the complete grant
first (a full digest, never a prefix). Note: the proposal page currently
prints this command as `nebula lease approve <digest>`, which the CLI does
not have — use `nebula read-grant approve` with the same digest (`nebula
read-grant pending` lists it). The
executor accepts only actions it rates LOW on every chosen host and that
are on the read allowlist — `core.facts`, `package.list_updates`,
`package.list_installed`, `image.packages`, `docker.list`, `docker.inspect`,
`docker.check_updates`, `service.list`, `service.status`, `net.facts`,
`fim.scan`, plus the reviewed telemetry actions. Each one must be rated LOW
(section 8.1) on every chosen host: that needs a trusted artifact and a host
recorded at a criticality (`nebula host pin --criticality`).
`package.refresh`, `docker.logs` and secret-bearing actions are excluded even
when rated LOW.

The general action list of the form offers only actions that take no
parameters. `docker.inspect` and `image.packages` take a parameter and are
offered only together, in the separate *Image packages* section (see *Image
package leases* below). `fim.scan` is on the allowlist, but the form does not
offer it: it is not in the action catalogue the form reads. (Previously: the
form offered none of the three.)

When the executor refuses a proposal because something is not LOW, its
refusal (`schedule_grant_invalid`) now names every blocking host, not just
the first one. For a read lease that is every blocking host of the first
blocked action. For a legacy schedule grant it is every blocking (action,
host) pair. Up to 50 are listed, then "… and N more". Each entry names
only the action, the host and the level (for example
`core.facts@1.0.0 is MEDIUM on web-01`), or says that a container
mutation cannot be granted on any host. The reason (no criticality
record, CRITICAL host, artifact not trusted, trusted above LOW, safety
scanner finding) is not in the refusal: like every risk reason it goes to
the executor's audit log only. Leaving the listed actions or hosts out
always makes the proposal acceptable; to keep them in, look up the reason
in the audit log and fix that instead (`nebula host criticality`,
`nebula artifact trust-builtins` or `nebula artifact trust`, sections 8.1
and 8.2).

The rule itself is unchanged: one pair that is not LOW refuses the
whole lease. The executor's audit log has one `rejected` entry per
pair the risk policy refused, with the full reason, up to 50 entries,
then one entry "N more action/host pairs not LOW". If the risk policy
fails after a refusal was found, the refusal says the remaining pairs
were not checked, and the failure has its own `rejected` entry
(`storage_error`). The
web form still shows only "the executor did not accept the read grant
proposal". It does not yet list the blocking hosts before submitting or
offer to leave them out.

Budgets. Each host may run the lease at most 24 times in a rolling hour by
default, at most 240; the allowance is shared across actions and both
triggers. Failed or disconnected attempts spend budget once claimed, and
there is no catch-up burst.

Per-action floors. A lease's interval is at least 15 minutes. Two actions
have their own per-host floors on top of it, and a lease does not shorten
either one:

- `package.list_installed` has a floor of **6 hours per host**
  (`PackageListInstalledMinInterval`). A lease with any interval runs it at
  most once every 6 hours per host, so at most four times a day.
- `fim.scan` has a floor of **1 hour per host** for an incremental run and
  about **7 days** for a full run (`FimScanIncrementalMinInterval`,
  `FimScanFullMinInterval`). A lease binds one mode.

`image.packages` and `core.facts` have no floor of their own beyond the
lease's interval (an image lease's interval is 24 hours, see below).
Telemetry is a separately approved profile (10-second live reads,
5-minute history, its own budget).

Running. Each run gets a fresh execution ID, is audited like any run, and
rechecks the lease's expiry, revocation, parameters, artifact bytes, LOW
risk and pin state before it runs; the executor's refusal always wins
over the server's schedule. Results of scheduled ordinary lease runs and
of legacy scheduled checks appear as operations created by "schedule";
telemetry results feed the host charts. A lease survives restarts of the
executor, but nothing runs while it is locked (section 11); the
scheduler retries on its next check after an unlock, without catching up
missed runs. Runs with secrets cannot be leased.

Managing. *Revoke* (on the lease page) stops a lease at once and needs no
assertion; on the executor host `nebula read-grant revoke <id>` does the
same. `nebula read-grant pending` shows leases awaiting approval.

Image package leases. An image package lease reads the package list of one
container image on one host for the vulnerability inventory (section 10.4).
Create it on *Operations → Read leases → New read lease*, section *Image
packages*: choose the host, click *Show containers*, pick one container and
image, choose 7 or 30 days and click *Preview*.

- **Before you start.** Trivy must be installed on the host by you, the
  operator; NOS never installs it. A successful `docker.inspect` of the
  container must have finished in the **last 24 hours**: run it with the
  *inspect* link next to the container on the host page. Without such a
  result the section offers no image and says "No container image is known
  for this host yet". The section lists at most 200 container and image
  pairs, taken from the newest 500 `docker.inspect` results of the host.
- **What one lease covers.** One host, one container and one image, pinned
  by digest as `repository@sha256:<digest>`. The lease binds two actions:
  `docker.inspect` with the container name and `image.packages` with the
  image reference. Each parameter is bound by its hash in the lease; the
  preview page shows both values in plain text under *Parameters (plain
  text)*. Check the host, the container and the image there before you
  approve.
- **Fixed values.** Interval **24 hours**; run budget **2 runs per host in
  a rolling hour**; duration **7 or 30 days**; triggers `scheduled` and
  `on_demand`, like every lease from this page. There are no fields for
  them.
- **Approval.** As for every read lease: approve it with your security key;
  in hardened mode run `nebula read-grant approve <digest>` on the executor
  host with the full digest.
- **Running.** Each due run executes `docker.inspect` first. `image.packages`
  runs in the same scheduler pass only when that `docker.inspect` succeeded;
  otherwise it waits for the next due run.
- **After an image update.** The lease keeps the digest it was approved
  for. A container that now runs a new image (new digest) needs a new lease
  for that digest. *Refresh* on an image lease opens the *Image packages*
  section for the same host, and the new digest is offered there once a
  `docker.inspect` of the last 24 hours names it.

Safety rules of image package leases:

- The executor accepts the lease only when both actions are rated LOW on the
  chosen host (section 8.1), like every read lease. It checks the parameter
  hashes, the artifact and the LOW rating again on every run.
- `image.packages` runs the host's own Trivy offline on the local image: no
  pull, no installation and no vulnerability database update. Only the
  package lists leave the host: ecosystem, name, version and source package
  of each entry, plus the image's OS and its digest references.
- The server stores a read only when a successful `docker.inspect` result of
  the same host, finished in the 24 hours before the `image.packages` run
  finished, names that image (repository and digest). Otherwise nothing is
  stored and the server log has an `audit` line `vuln_image_read_refused`
  with reason `digest_not_in_inspect`. The lease's own `docker.inspect` runs
  keep this window filled while the container runs the image.

Legacy schedules. The *Operations → Scheduled checks* page (`/schedules`)
still proposes `read-schedule-v1` grants: chosen hosts and actions, an
interval (15 minutes to 7 days, default a day), schedule-only, up to 90
days (default 30). The server's scheduler runs these. Those grants keep
their original scope and expiry — including existing 90-day grants — and
are never reinterpreted as on-demand permission. New leases and renewals
use the 7/30-day policy. Legacy grants are listed with the new leases,
share the executor's target ceiling, and can be revoked or replaced by an
explicitly approved new lease.

#### Live values for Proxmox nodes and guests

The 10-second live values on a Proxmox node or guest box come from
`nebula-pve-collector`, never from the server: **the server never reads
Proxmox itself** and has no way to. Only the executor holds the Proxmox
API credentials; the collector asks it for each read, and the executor
re-checks every read against the approved lease.

How it flows:

1. While a node or guest box is visible in a browser, the server writes
   the want-list `/var/lib/nebula/pve/requests/live.json` (the visible
   boxes, with a short expiry; rewritten every 10 seconds, emptied when
   the server stops).
2. The collector reads the want-list every second. A box is read only if
   an approved, unexpired, unrevoked read lease with the `on_demand`
   trigger covers exactly that remote, node and guest, and the remote is
   configured and active. The want-list itself grants nothing.
3. The collector reads the metrics through the executor (at most every
   10 seconds per box, at most four live boxes per remote, within the
   lease's budget) and writes `/var/lib/nebula/pve/live/<remote>.json`.
4. The server reads that file and shows the values.

| Directory | Mode | Collector | Server |
| --- | --- | --- | --- |
| `/var/lib/nebula/pve/requests/` | `nebula-pve-collector:nebula-rpc`, 2770 | reads | writes (via the `20-discovery.conf` drop-in) |
| `/var/lib/nebula/pve/live/` | `nebula-pve-collector:nebula-rpc`, 2750 | writes | reads only |

`install.sh` (also with `--from-package`) and the container image create
both directories; in containers the server mounts the `pve-requests` volume
and `pve-live` read-only. The collector runs the live reads by default;
`-live=false` on its command line turns them off. `results/` and `guestnet/`
next to them belong to the spool import, not to the live values: the server
may also unlink there (section 17.1, and "Spool import" in the
[Proxmox operator guide](../operator/proxmox.md#spool-import)).

A read lease is required: without an approved lease with the `on_demand`
trigger that lists the box, the box shows no live values. Revoking the
lease, or a box leaving the screen, stops its reads within about
10 seconds; stale samples are removed after 30 seconds and all of them
when the collector stops.

Troubleshooting (no live values on a Proxmox box):

- `systemctl status nebula-pve-collector` — the collector must be running.
- `journalctl -u nebula-pve-collector` — `live want-list refused` (the
  server's file is malformed or too large), `live lease refresh` (the
  executor is locked or unreachable), `live leases refused` / `live target
  requests refused` (no lease covers the box, or the live limits are
  reached), `publish live samples` (cannot write `live/`).
- `ls -ld /var/lib/nebula/pve/requests /var/lib/nebula/pve/live` — both
  must exist with the modes above. A package upgrade creates and repairs
  them (section 13); otherwise re-run `install.sh`.
- `systemctl cat nebula-server` — the drop-in must list
  `ReadWritePaths=/var/lib/nebula/pve/requests`; otherwise the server
  cannot publish the want-list (re-run `install.sh`).
- Check the lease on *Operations → Read leases*: approved, not expired,
  `on_demand` trigger, and the box among its targets.

### 9.5 Runbooks

*Runbooks → New runbook* holds your own scripts (POSIX `sh`). A runbook
has a name (its action becomes `runbook.<name>`), a declared risk, a
timeout (10 seconds to 10 minutes attached, up to 6 hours durable),
attached or durable, and typed parameters: `name` (letters, digits and
`_.@:-`, not starting with `-`), `int`, `path` (absolute) or `choice`
(fixed words). The script reads them as `$NEBULA_P_<NAME>`; before it
starts, the host checks every value again with the same pattern. Its
output goes to the operation log. An attached runbook runs as the SSH user
and calls `sudo -n` where it needs root; a durable one runs as root under
systemd. A script that is not valid shell (`sh -n`) is refused when you
save it, as are scripts with control characters or invisible formatting
characters (such as bidi overrides), so what you review is what runs.

Saving creates a new version; versions never change, and an operation
always runs the version it was planned with. The executor does not know
your script, so a runbook is HIGH (security key each time) until you
trust that exact version on the executor host with the command shown on
its page (download the script, read it, then `nebula artifact trust …`),
or with *Trust this version* on the runbook page and your security key
(standard mode only); the Safety Scanner can raise it further.

### 9.6 Secrets in runbooks

Store a secret in the executor's vault (`nebula secret set <id>` on the
executor host; the value comes from the terminal or stdin, never from an
argument), declare a secret slot in the runbook (for example
`influx_token`) and name the vault secret when you plan the operation.
The executor reads the value and sends it to the host only: an attached
run keeps it in a private file under the SSH user's runtime directory
(`$XDG_RUNTIME_DIR`, which must be a tmpfs), a durable job under
`/run/nebula/<execution>/` (must be a tmpfs too), and both remove it when
the script ends; a killed or interrupted job is cleaned up by the
executor. The script reads the value from the file
`$NEBULA_SECRET_<SLOT>`. A run with secrets is at least MEDIUM and cannot
be scheduled. Known secret values are removed from its log and result (a
safeguard, not the protection); if the vault is locked when a durable job
finishes, the result waits on the host until you unlock, and if a secret
was deleted meanwhile, the output is withheld rather than stored.
`nebula secret list` shows IDs and versions, never values;
`nebula secret rm ID` deletes one.

### 9.7 Network (IPAM)

Under *Network* you keep your networks (prefix, VLAN, gateway, pools such
as `servers 192.168.10.10-192.168.10.49`) and the devices in them
(*assets*: NAS, printer, switch, …, managed or not). Nebula computes each
address's status from what claims it: an asset or a managed host's IP
endpoint (ASSIGNED), your reservation (RESERVED), your exclusion and the
network and broadcast address (EXCLUDED), a discovery sighting nobody
claims (DISCOVERED), or two claimants or a different MAC (CONFLICT).
Networks up to /22 show every address as a grid; larger ones and IPv6
list only the addresses something claims. The network page suggests free
addresses (of the whole network or one pool) that discovery has not seen
in 30 days: a suggestion, not a guarantee, because a device may be
switched off. Nebula never manages DHCP or DNS. **Add to managed hosts**
on an asset opens the inventory form with its values and links the new
host to the asset; enroll it as in section 7.

### 9.8 Discovery

*Network → Discovery* scans known networks with Nmap: host discovery,
selected ports, service discovery (top 100 ports with versions), all TCP
ports, or a custom scan from a fixed set of options (no free-form Nmap
arguments). Targets must lie inside a network you added, at most a /16
(IPv4) or /112 (IPv6) each. Queue a scan now, once at a time, or every N
hours (at least one); there is no default schedule. The scan runs in the
separate `nebula-discovery` service, started when a job is queued (and
every 10 minutes as a fallback). Its results land in staging: each host
is NEW, EXISTING (same MAC as an asset), POSSIBLE MATCH (same address,
but no MAC to compare, as across VPNs and routed networks) or CONFLICT
(the MAC or address belongs to another asset). Select the hosts and
import them: a new host becomes an asset (kind unknown; set its kind
afterwards), an existing one gets the address, MAC or hostname it lacks.
Conflicts are never imported. Every host seen also feeds the address
status. Names and banners come from the network and may lie.

### 9.9 Traffic map

The *Traffic map* in the sidebar (`/traffic`) shows your network as a node
graph: one node per managed host, IPAM asset and network, and one edge per
aggregated flow between two of them, with byte counts for the selected
window. The window is 1 h, 24 h, 7 d or 21 d (default 24 h) and is clamped
to the store's retention (below). Clicking a node shows its top
connections and a link to the host or asset page. The graph is rendered in
a sandboxed iframe without cookies, so it cannot read your session.

**What the map shows.** Each edge is an aggregated flow: the two
endpoints, the protocol, the server port and the byte count. The
*Connections* tab of a host page (`/hosts/ID/connections`) and of an asset
page (`/network/a/ID/connections`) lists the flows individually: peer
(linked when the peer is a managed host or asset), direction, protocol and
port, the process name when known, bytes in and out, first and last seen,
the source tier and the host that reported the flow. Byte counts from
socket snapshots are lower bounds and are marked as such; flows whose
endpoints are not inventory nodes (for example internet peers) are counted
as unmapped, not drawn.

**Data sources and tiers.** The map is built from the server's own
inventory records plus reports, and every row names its reporter and its
tier, because a host can lie about its connections (spec 09):

- *Managed hosts (tier 1)* — the built-in read-only action `net.facts`
  (below): endpoints (`ip addr`/`ip link`), routes, neighbors, sockets
  (`ss -tinuaH`, including TCP byte counters) and, where the tools exist,
  bridge VLANs, LLDP and conntrack.
- *Proxmox (tier 2)* — `nebula-pve-collector` reports each guest NIC's
  bridge, VLAN and MAC; the server maps the MAC to the tap interface.
  These are the provider's claims about guest configuration, not
  observations of traffic.
- *Sensors and DNS (tiers 3–4)* — planned, not implemented.

**`net.facts`: lease and budget.** `net.facts` is a built-in LOW-risk
read-only action on the read-only allowlist. Create a read lease
(*Operations → Read leases → New read lease*, section 9.4) that includes
`net.facts` with a 7- or 30-day duration and approve it with a security
key (hardened: `nebula read-grant approve <digest>`). The server's
scheduler then runs it under the lease's budget: a 15-minute minimum
interval per action, 24 runs per host per rolling hour by default (max
240), shared across all leased actions, no catch-up. The executor re-checks
the allowlist and the LOW rating on every run.

**Process names: no sudo rule.** `net.facts` runs `ss` without `-p`, so
process names are never collected and the action needs no root or sudo on
the host. The optional sudo rule for `ss -p` (ADR 0009, open question Q3)
was not adopted: a sockets report that contains a process column — that is,
one from a wrapped or replaced `ss` — is rejected as invalid, so a
compromised host cannot inject process names.

**Retention: 21 days by default, configurable.** The server stores hourly
flow buckets and endpoint reports and prunes them during a full sync (at
least once per clock hour). The retention is 21 days by default; the
map's and the connections pages' windows are clamped to it. To shorten
it, set `"traffic": {"retention_days": N}` in `server.json` (1-21 days,
default 21); a value outside the range stops the start with an error
naming the key. The store itself only accepts a shorter retention
(minimum 1 h), never a longer one.

**Icons.** Nodes and software entries can carry an icon from the software
catalog (*Software* page, `/software`). The icon pages
(`/software/icon/KEY`, per asset `/software/assets/icon?id=ASSET`) change
them. Icons are fetched by the
one-shot `nebula-iconfetch` service from a host allowlist (default
`avatars.githubusercontent.com` and `upload.wikimedia.org`; spool
`/var/lib/nebula/iconfetch`, results kept 24 h) or uploaded directly. The
server applies the default allowlist too, so the helper's `-allow` flag can
narrow it but not extend it. Fetch URLs must not have a query string (for
GitHub avatars, leave off `?v=4`). `deploy/install.sh` does not set up the
spool; without it a fetch reports that the fetcher is not installed, while
uploads and rollbacks still work. To use fetches, follow the provisioning
notes in `nebula-iconfetch.service` and add
`ReadWritePaths=/var/lib/nebula/iconfetch/jobs` to the `nebula-server`
drop-in. Every icon is sanitized: only PNG, JPEG or GIF input up to 256 KiB
and 1024 px is accepted, re-encoded as fresh 64×64 and 128×128 PNGs (SVG,
WebP, ICO and BMP are rejected), and stored in `<data_dir>/icons` and served
keyed by SHA-256. Every change is an audited admin action and can be rolled
back from the icon page.

**Privacy.** The traffic store holds hourly aggregates only: endpoint
addresses and MACs, protocol, port, byte counts, connection counts and the
reporting host. It holds no packet contents, no DNS names, no process
names and no credentials. Host-reported data (names, banners, LLDP text)
is untrusted: size-limited, validated and rendered as text only. Raw LLDP
and conntrack sections are not parsed and stay in the execution result
(its normal lifecycle), not in the traffic store.

### 9.10 Search

The search box in the navigation finds hosts (ID, name, endpoint, tag
`key=value`, group), assets (name, hostname, MAC, address), networks
(name, prefix, `vlan 10`), an address with its status, executions (ID
prefix, at least 4 characters, or action), runbooks and modules. Quick
actions (*Plan an operation* for a host, *Plan* for a runbook,
*Add to managed hosts* for an asset) only open the page that does the
work; nothing runs without the usual review and approval.

### 9.11 Day-to-day checklist

| Situation | What to do |
| --- | --- |
| Nebula machine rebooted or executor restarted | `nebula unlock` |
| Leaving the UI | Dashboard → **Lock** (or `nebula lock`) |
| A host key changed | Compare on the host console, then dashboard → **Re-pin…** (section 7.3) |
| A security key is lost | `nebula webauthn list`, `nebula webauthn remove ID` (locks the executor) |
| Every security key is lost | Log in with TOTP, register a new key, `nebula totp finish-recovery` |
| Operation shows `precheck_failed` | Read the reason on the operation page; nothing was installed |
| Host `UNREACHABLE` | Check the endpoints; `nebula host test HOST ENDPOINT` |
| Waiting approvals on the hardened path | `nebula pending`, then `nebula approve <digest>` |
| After an upgrade | `nebula unlock`; re-trust built-ins whose version changed with `nebula artifact trust-builtins` (section 8.2) or per action with `nebula artifact trust` (section 8.1) |
| Weekly | Look at the dashboard and *History*; copy `nebula events list --json` offsite |
| Monthly | Test a restore of the latest backup on a spare VM |

### 9.12 Firewall logs (PAN-OS)

Nebula can keep hourly summaries of a PAN-OS firewall's traffic and threat
logs. The feature is off until you set it up. It only reads and reports:
it never changes the firewall, blocks anything or adds an EDL entry.

**What is stored.** For each firewall, log type and UTC hour, Nebula stores
one row per key and a record of the hour:

- traffic: source, destination, protocol, destination port, action, rule
  UUID, sessions, bytes, first and last seen, up to 8 rule names,
  applications and zones each (more are only counted);
- threats: source, destination, threat ID, action, sessions, bytes, first
  and last seen, up to 8 threat names, rule names, applications and zones,
  severities and directions;
- the hour record: `complete` or `incomplete` with its reasons (`key_cap`,
  `nlogs_cap`, `invalid_records`, `job_failed`, `memory_cap`), the dropped
  keys and records and the pages read.

Nothing else is kept: no user names or User-ID, URLs, file names or hashes,
packet captures, host names, session IDs or NAT ports. Addresses are
personal data: inform the people who use your network (household members,
guests).

**Retention.** External addresses (outside your IPAM networks and the
private and special ranges) are kept in full for 7 days, then shortened to
their /24 (IPv4) or /48 (IPv6) network; rows that become equal are merged.
Everything is deleted 30 days after its hour. An hour that is read when it
is already older than 7 days is stored shortened right away. A retention
job runs every hour; when it cannot finish within 10 minutes it continues in
the next run, and the status line shows "retention overdue" (audited once,
kind `fwlog.retention_overdue`). Pages that show the data apply the 7- and
30-day rules by age even before the job has run.

**Where, and the backup.** The data lives in
`<data_dir>/fwlog/fwlog.db` (directory 0700, file 0600), never in
`server.db`. `nebula backup` copies only `server.db`, so firewall logs are
**not in any backup**; after a restore collection starts again with the next
hour. `nebula restore` moves the old data directory aside
(`*.pre-restore-<time>`), and with it the old `fwlog/fwlog.db`. The
hourly retention job also runs on the `fwlog/fwlog.db` of every
`<data_dir>.pre-restore-<time>` copy, so the 7- and 30-day rules hold
there too (each run logs one line per copy; a copy without a store is left
alone). Once you no longer need the rollback, delete the whole
`*.pre-restore-<time>` directory. (Before this, the copy kept full
external addresses until it was deleted by hand.)

**Who can see it.** Admins only. There is no API scope and no export for
firewall logs. The status line is at `/firewall-logs/status` (plain text):

```
Firewall logs: last hour 2026-12-05 13:00 UTC, 1 incomplete, 2 missing (last 30 days)
fw1 threat: last hour 2026-12-05 13:00 UTC, last complete 2026-12-05 13:00 UTC, 312 stored, 1 incomplete, 2 missing
```

*Missing* counts the hours of the last 30 days, from the first hour the
firewall ever delivered up to the last completed hour, that have no
record: gaps before, between and after stored hours (the collector was
stopped, fell more than 48 hours behind, or lost its log key). A firewall
that has delivered nothing for more than 30 days stays in the list with
every hour missing. A firewall that never delivered an hour is not listed
yet. An hour that ended less than
an hour ago is still pending and not counted. Gaps are never filled
silently; they stay visible here.

**Set it up.**

1. On the firewall, create a separate admin role for Nebula's log reads
   that allows only the XML API log queries (no configuration, no
   operational commands, no commit), and a user with that role. Generate
   an API key for that user. Do not reuse the read key of the device
   registration: Nebula keeps the two keys apart and uses the log key for
   nothing else.
2. Store the log key in the executor, as admin and with the vault unlocked:

   ```sh
   nebula netdev log-credential set <device-id>
   ```

   The key is asked without echo; `--secret-fd N` reads it from an open
   file or pipe instead. The executor refuses the device's read key here.
   `nebula netdev list` then shows `log v1`. Replace the key later with
   `nebula netdev log-credential rotate <device-id>`. Without a log key
   every log read fails closed with "log credential unavailable", and the
   collector retries with backoff.
3. Storing or replacing the log key ends every read lease of the device.
   Propose a new one that names the two log reads next to the reads you
   already use:

   ```sh
   nebula netdev lease <device-id> --days 30 \
     --reads <your reads>,panos_log_traffic_hourly,panos_log_threat_hourly
   ```
4. Turn the log reads on in the collector with a drop-in, then restart it:

   ```sh
   sudo systemctl edit nebula-netdev-collector
   # [Service]
   # ExecStart=
   # ExecStart=/usr/bin/nebula-netdev-collector -socket /run/nebula/executor.sock \
   #   -executor-user nebula-executor -spool /var/lib/nebula/netdev -interval 1m -fwlog
   sudo systemctl restart nebula-netdev-collector
   ```

**How the collector reads.** Each completed hour is read once per firewall
and log type, 10 to 20 minutes after it ends, through the executor (the
collector holds no key and talks to no firewall). A firewall never has more
than one request in flight; a read may take up to 12 minutes. After an
outage the collector catches up hour by hour, at most one read per log
type every 15 minutes, up to 48 hours back; older hours are skipped and
show as missing. After a restart it starts with the last completed hour.

**Notifications.** A threat with action `allow` or `alert` and severity
`critical` is meant to send `netsec.threat_critical` once per (threat,
internal endpoint, external address) episode; an episode ends 24 hours
after its last hour. Messages carry the threat ID and name, severity,
action, direction, firewall and "internal endpoint in zone X", **never the
external address**. At most 10 such messages per hour; the rest, and
threats that found no room in the 20,000-episode store, are counted in an
hourly digest. In this build the per-threat message is **held back** and
only counted in the digest, because the notification log cannot record it
yet (follow-up); the digest itself is sent and logged.

### 9.13 Integrity baselines: confirm a CLI approval once on the page

The executor keeps the approved file baseline of each host; the server
keeps a copy of the approved list and sends it to the executor for
comparison after every scan. Initial baselines and critical-class changes
are approved only on the executor host with
`nebula integrity approve [--initial] HOST DIGEST`. The CLI talks only to
the executor; the server does not learn of that approval by itself.

So after every CLI approval, confirm it **once** on the baseline page
(admins only: open `/integrity` and select the host):

1. Request the proposal on the host page (or open the host page while the
   proposal is pending), so the page holds the executor's rendering of it.
2. Approve it on the executor host with the command the page shows.
3. Reload the host page and press **Take over the server list** under
   "Approved with the CLI".

The server sends the list of that proposal to the executor and stores it
only if the executor confirms it (match); the page then shows
"CLI approval taken over" and the comparison shows "approved". Otherwise
nothing is taken over and the page says why: the executor holds no
approved baseline (approve with the CLI first), the executor could not be
reached (try again), or the executor approved another list, which it
reports as tamper (`integrity.baseline_tamper`). Until you confirm, the
host shows "the server holds no approved list" (after an initial
approval) or a tamper mismatch (after a change). Confirm soon after the
approval: the page keeps one proposal per host, and requesting a new one
replaces it.

## 10. Notifications, API and history

### 10.1 Notifications

Add a `notifications` block to `/etc/nebula/server.json`, keep the file
0640 `root:nebula-server`, restart `nebula-server` and test with
`nebula-server -config /etc/nebula/server.json -notify-test`:

```json
"notifications": {
  "webhook":  {"url": "https://hooks.example.org/nebula", "secret": "<at least 32 random characters>"},
  "ntfy":     {"url": "https://ntfy.sh", "topic": "<random topic>", "token": "<optional>"},
  "telegram": {"bot_token": "<123456:ABC...>", "chat_id": "<chat id or @channel>"}
}
```

Each provider is optional. The webhook is an HTTP `POST` with a JSON
body (`Content-Type: application/json`) and two headers:

- `X-Nebula-Timestamp`: the send time as Unix seconds in decimal digits,
  for example `1795000000`.
- `X-Nebula-Signature`: `sha256=` followed by the lowercase hex encoding
  of an HMAC-SHA256.

The HMAC key is the bytes of `secret` from `server.json` as written there.
The signed string is the value of `X-Nebula-Timestamp`, a `.`, and the
raw request body bytes exactly as received, with nothing added or
removed: `<timestamp>.<body>`. To verify a request, a receiver
recomputes this HMAC, compares it with the hex after `sha256=` in
constant time, and rejects the request if they differ. Because the
timestamp is signed, a receiver should also reject requests whose
timestamp is more than 5 minutes away from its own clock; that stops a
captured request from being replayed later. The server does not follow
redirects: any answer outside 2xx, a redirect included, counts as a
failed send. An ntfy topic is 1 to 64 characters
`A-Za-z0-9_-`. You are notified about: a changed host key, an Ops State
change (worse or recovered), an operation that finished with failed
hosts, and the executor found locked after a restart. Messages never
contain host output. Vulnerability events use the same providers once
vulnerability management is set up (section 10.4).

Two lease events are sent without any LLM or agent: `lease.expiring`
(a read lease or schedule grant expires within 7 days, and again within
1 day; one message per grant and threshold) and `lease.run_failed` (a
leased run failed; one message per grant, action and host until the next
success).

The daily digest is optional and off by default. Enable it with
`notifications.daily_digest` in `server.json`: `"enabled": true`, a
`"time"` as `"HH:MM"` (default `"07:00"`, local server time) and
`"skip_empty": true` to send nothing on a day when every count is zero.
An enabled digest needs at least one provider. It contains counts only:
open updates, reboots pending, hosts not READY, grants expiring within 7
days, open findings per tier and the KEV count, and failed executions of
the last 24 hours.

The notification list page in the web UI is not in this release, and no
CLI command reads the log either. The server writes every sent, held and
failed event to the `notify_log` table in `server.db`, keeping 30 days and
at most 5,000 entries. Nothing reads that table yet. Section 10.3 does not
cover it.

### 10.2 Read-only API (Home Assistant, status pages)

The API is off by default. Create a token on the Nebula machine:

```
nebula-server -api-token homeassistant:inventory.read
```

It prints the token once and a JSON entry. Add the entry to `server.json`
under `"api": {"enabled": true, "tokens": [ ... ]}` (the file keeps only
the token's SHA-256) and restart `nebula-server`. Clients send
`Authorization: Bearer <token>`:

| Scope | Endpoints |
| --- | --- |
| `inventory.read` | `GET /api/v1/hosts`, `GET /api/v1/hosts/{id}`: Ops State, update counts, reboot required |
| `operations.read` | `GET /api/v1/operations`, `GET /api/v1/operations/{id}`: action, state, result classes |
| `execution_logs.read` | adds host output (result, log) to `/operations/{id}`; give it only where needed |

These scopes cannot change anything. The only write scope,
`vuln.findings.write`, belongs to the one vulnerability agent token and
writes only into the findings store (section 10.4). To revoke a token,
remove its entry and restart. Token names are lowercase letters, digits,
`_` and `-`.

**Home Assistant example** (`configuration.yaml`, one host; repeat the
block per host or use `/api/v1/hosts` with a template over the list):

```yaml
rest:
  - resource: https://nebula.lab.example.org/api/v1/hosts/web-01
    scan_interval: 300
    headers:
      Authorization: !secret nebula_api_auth
    sensor:
      - name: "web-01 Ops State"
        value_template: "{{ value_json.ops_state }}"
      - name: "web-01 security updates"
        value_template: "{{ value_json.updates.security if value_json.updates is defined else 0 }}"
        unit_of_measurement: "updates"
    binary_sensor:
      - name: "web-01 reboot required"
        value_template: "{{ value_json.updates.reboot_required if value_json.updates is defined else false }}"
```

with `nebula_api_auth: "Bearer nos_..."` in `secrets.yaml`. Ops State is
`READY`, `WARNING`, `UNREACHABLE` or `UNKNOWN`; an automation on
`WARNING`/`UNREACHABLE` is a cheap second channel next to the
notifications. The update counts are as fresh as the last **Check
updates** run (`checked_at`).

### 10.3 History and events

Every security-relevant step of the executor (unlock, logins, approvals,
runs, trust, signers, host keys, vault) is recorded as an event, signed
with the executor's event key and chained to the one before, so a
changed, reordered or missing event shows.

- `nebula events key` prints the event key's fingerprint. Note it
  outside the machine after installing and compare it with the one on the
  *History* page now and then. A restore onto a new machine starts a new
  event key; the chain records the change, and verification continues
  across it.
- `nebula events verify` checks the whole chain on the Nebula machine
  (it talks to the executor directly, so a compromised web server is not
  in the path).
- `nebula events list --json` writes the events with hashes and
  signatures for an offsite copy (`--after N`, `--limit N`). A body that
  is not valid JSON is written with an `error` field and makes the
  command fail, never a silent gap.

The *History* page also lists what was done in the web UI (the server's
audit lines). They are not signed: a compromised server could write any.
Set `"audit_hash_chain": true` in `server.json` to chain them; the page
then shows the chain's head hash, which you can note elsewhere to detect
a rewrite from the start. Audit lines cannot be updated or deleted in
place.

### 10.4 Vulnerability management (Hermes)

Nebula stores and shows vulnerability findings (ADR 0011). It does not
fetch CVE feeds, match packages or run an LLM itself. That is done by
**Hermes**, an agent on its own VM outside this repository. Hermes reads
an inventory export from Nebula and posts its findings back. Findings
are **advisory only**: no finding, score or assessment ever proposes,
schedules or approves a change. Every fix goes through the normal
proposal and approval flow (section 9.1).

**What works in this release, and what is planned.** Read this first.
The rest of this section describes the parts that exist.

- The agent API (inventory export and run protocol), the findings store,
  the *Vulnerabilities* pages, the notifications and the export are in
  place.
- **The host package inventory is fed.** Each successful
  `package.list_installed` result is stored and exported. Container image
  inventories are fed too, from image package leases (see *Container images*
  below; previously: "not fed yet (planned)").
  What is stored, when a host counts as complete, how reads age and what the
  *Vulnerabilities* pages show is in *The package inventory* below. The first
  run is in *First run* below.
- **Closures by NOS's own data.** NOS closes a finding from the stored
  inventory only under closure paths 1 and 2 of ADR 0011 D5, and only from a
  complete read. Hermes asks for closures; a closure that the inventory does
  not confirm is shown as "closed by Hermes, not confirmed by NOS", unless a
  hold guard applies (see *Held closures*), and then it is held for an admin.
- **Ageing is decided but not applied yet.** See *Ageing* below.
- **Maintainer decisions need a fresh security key assertion**
  (previously: "Maintainer decisions are refused for now"). The five
  decisions work: accepting a risk, marking a false positive, confirming a
  held closure, discarding a held closure and resetting a feed mark. Each
  submission asks the maintainer for a fresh security key assertion,
  discarding a held closure included. The server binds the challenge to the
  maintainer and to that one decision; it is valid once and for 2 minutes.
  The decision is applied only when the executor accepts the assertion as
  coming from the maintainer's own security key, and it is written together
  with its audit line. A refused submission changes nothing. The server, not
  the executor, checks this binding; what that leaves open is listed under
  *Not protected* in [`docs/threat-model.md`](../threat-model.md).
- **Priority uses defaults.** Exposure and host criticality are not
  connected yet. The tier is computed as `vu-prio-v1` with exposure
  "unknown" (0.7) and criticality "unset" (counted as HIGH).
- Device findings (network devices, VU-15) and Hermes narratives for
  attack paths are not available. Narratives are not planned at all (see
  *Privacy*).

#### The package inventory

Each successful `package.list_installed` result of a host is stored as one
**read** of that host (ADR 0011 D3). A read holds, for each installed source
package, its binary packages with name, version and architecture; the
running kernel; the ecosystem the host's release maps to; the time of the
read; and whether it is complete. It holds no address, host name label,
secret or raw command output. A stored read is never changed. The export
limits are 20,000 packages per host.

**When a read is complete.** The host's release comes only from its newest
successful `core.facts` result. A read is complete when all of these hold:

- the newest successful `core.facts` result finished no more than 24 hours
  before the list started (a result that finished while the list ran
  counts);
- that `core.facts` result started after the host's last full upgrade
  (`package.install_all`, see below) had finished. A result that started at
  the same second as the upgrade finished does not count;
- no full upgrade ran during that `core.facts` result, and none ran during
  the list. An upgrade that ends exactly when the other run starts counts as
  running during it;
- the package list was complete;
- the release maps to an ecosystem NOS can match: `debian:<codename>` or
  `ubuntu:<VERSION_ID>`. Other releases are not mapped;
- the list belongs to that release: it holds exactly one `base-files`
  package, and its version starts with the release's prefix. On Debian the
  prefix is the `VERSION_ID` and a dot (`12.` for bookworm). On Ubuntu NOS
  knows the prefix only for 20.04 (`11ubuntu`), 22.04 (`12ubuntu`) and 24.04
  (`13ubuntu`); only the 24.04 entry is checked against a real host so far.
  This catches a release upgrade that NOS did not run, such as a manual
  `do-release-upgrade`;
- every source package has a version basis.

Otherwise the read is **partial**. It stores one reason, the first check
that failed, in this order:

| Stored reason | When |
|---|---|
| `release lookup failed` | the `core.facts` result or the upgrade history could not be read, or the start of the list or of `core.facts` is not known |
| `core.facts older than the package list` | the newest `core.facts` finished more than 24 hours before the list started |
| `core.facts not newer than the last full upgrade` | the newest `core.facts` started no later than the last full upgrade finished |
| `full upgrade ran during the list or core.facts` | a full upgrade overlaps the `core.facts` result or the list |
| `package list does not match the release of core.facts` | the list's `base-files` version does not belong to the release (or the list has no `base-files`, or more than one) |
| `package list release not checkable from core.facts` | the release has no prefix NOS knows: Debian without a `VERSION_ID` (testing, sid) or an Ubuntu release other than 20.04, 22.04 and 24.04 |
| the list's own reason, or `package list incomplete` | the package list was not complete, for example because the read failed or the output was cut off |
| `release not supported for package mapping` | there is no successful `core.facts` result, or the release is not mapped |
| `source version basis unknown` | a source package has no version basis |
| `list refused by the store` | the store refused the list (a field over its limit or invalid) |
| `list not stored: store unavailable` | the store could not write the list for another reason |

The two release checks (`does not match` and `not checkable`) run only on a
complete list of a mapped release. A partial read keeps its packages only
when the release is mapped and the reason is the list's own or
`source version basis unknown`; every other partial read holds none. Every
partial read becomes the host's latest inventory, so an older
complete read no longer counts as current. The last complete read is still
kept for closure decisions. There is no waiting for a better order: each new
list is judged again, and it is complete only when every check above holds
for it.

**Full upgrades (`package.install_all`).** A full upgrade is not part of a
read lease; the lease never runs it. You start it like any other change
(section 9.1). After it has finished, lists stay partial with
`core.facts not newer than the last full upgrade` until a `core.facts` run
starts after the upgrade. A lease with `core.facts` runs it again at the
lease's interval, and the next list after that can be complete. A full upgrade
writes no read of its own: until the next list runs (at most 6 hours later
on a lease), the banner still shows the last read from before the upgrade.

A host whose latest read is partial is still exported, marked incomplete.
The agent cannot close findings on it from the inventory.

**Container images.** (Previously: "planned, not fed yet; `image.packages`
results are not stored and the export holds host subjects only".) Each
successful `image.packages` run of an image package lease (section 9.4) is
stored as one **image read** of that host: the image's OS and release, and
for each package its ecosystem, name, version and source package, at most
5,000 packages per image. The rules:

- A read is stored only when the run's own pinned parameter names the image
  and a successful `docker.inspect` result of the same host, finished in the
  24 hours before the run finished, names its repository and digest. A run
  without that parameter (for example one started by a legacy schedule
  grant) is refused with reason `not_granted`; an image no recent inspect
  names is refused with reason `digest_not_in_inspect`. Both are `audit`
  lines `vuln_image_read_refused` in the server log, and nothing is stored.
- A run whose packages are unknown is not stored at all, so it never pushes
  out a kept read. That includes a host without Trivy: the server log has an
  `audit` line `vuln_image_read_unknown` with reason `trivy_absent`.
- NOS keeps the **last three** reads of each image on each host (decision
  E4); hosts never share this count. Older reads are deleted when a new one
  is stored, except reads an inventory snapshot still pins.
- The export carries each image as an **image subject**: one per host and
  image digest, from the newest read. The subject is named by the host ID
  and the digest only; the repository name is not exported. A snapshot
  holds at most **2,000 images**, shared out per host so that one host with
  many images cannot push out the others; images left out are counted in
  the server log ("snapshot omits image reads", `omitted_images`).
- Only images whose OS NOS can name are exported: **Debian 11, 12 and 13**
  (`debian:bullseye`, `debian:bookworm`, `debian:trixie`), **Ubuntu**
  (`ubuntu:<release>`, for example `ubuntu:24.04`) and **Alpine**
  (`alpine:<major>.<minor>`). Only the packages of the image's OS are
  listed. Images of any other OS or release, and language packages (for
  example npm, pip or Go modules) in any image, are not exported, so they
  produce no findings.

Open points (not decided, the code does not settle them):

- **Closing image findings (Q3).** NOS does not close image findings from
  the stored image inventory itself. A closure Hermes asks for on an image
  is shown as "closed by Hermes, not confirmed by NOS", unless a hold guard
  applies (see *Held closures*). Whether that is the intended rule is
  question Q3 of `docs/implementation/vuln-inventory-decisions.md`.
- **Images without a running container (Q6).** Nothing removes an image
  from the export when its container is gone: its newest read stays in the
  export. When an image should leave the export is question Q6.

Troubleshooting image inventories:

| Symptom | Cause and remedy |
| --- | --- |
| The *Image packages* section offers no image ("No container image is known for this host yet") | No successful `docker.inspect` of the container finished in the last 24 hours. Run it with the *inspect* link next to the container on the host page, then choose the host again |
| `vuln_image_read_refused` with reason `digest_not_in_inspect` | No `docker.inspect` of the host in the 24 hours before the read names that image, usually because the container was updated to a new digest or removed. Create a new lease for the new digest; revoke the old one |
| `vuln_image_read_refused` with reason `not_granted` | The `image.packages` run carried no pinned image parameter, for example a run from a legacy schedule grant. Use an image package lease (section 9.4) |
| `vuln_image_read_unknown` with reason `trivy_absent` | Trivy is not installed on the host, so the packages are unknown and nothing is stored. Install Trivy on the host; the next lease run reads the image |
| `vuln_image_read_unknown` with reason `image_not_local` | The pinned digest is no longer on the host (image updated or removed). Create a new lease for the image the container runs now |

**Ageing.** Decided on 2026-11-20 (decision E2): a read counts as too old as
soon as a third read of the same host exists. The rule is count-based and
has **no time limit**. A host that stops reporting keeps its last read. Two
parts of the decision are not in the code yet:

- The export and the classifier do not apply the rule yet. The reading of
  E2 together with E1 (question Q2 of `docs/implementation/vuln-inventory-decisions.md`)
  is still open.
- Host reads are not pruned yet. Decision E1 (keep two reads per host) is
  not implemented, so the store currently keeps every host read.

The Vulnerabilities page shows the read time only for a complete read. A
partial read shows its reason and no time, so the age of an old partial read
is not visible, even though it is not yet treated as too old.

**What the Vulnerabilities page shows.** Open a host's subject page
(*Vulnerabilities*, then the host; the address is `/vulnerabilities/subject/host/<id>`).
Above the findings, a banner **Package inventory** gives one of:

- `read <time>, <n> source packages (<m> binaries), complete`;
- `partial: <reason>`;
- `none stored: no successful package.list_installed run for this host yet`;
- `inventory status unavailable`, when the status lookup fails.

A second banner gives the running kernel, marked "mapped" or as unknown. Images
and devices have no inventory line.

#### First run

Do this once for each set of hosts. The vulnerability agent (section 10.5)
needs the inventory before it can report anything.

1. **Create the lease.** *Operations → Read leases → New read lease*. Scope
   it to the hosts (all hosts, a tag or an environment). Choose the actions
   `core.facts` and `package.list_installed`. The form lists `core.facts`
   first, and the lease runs a host's actions in that order, so each host's
   release is read before its list. Without `core.facts` the release is
   unknown and every read stays partial with
   `release not supported for package mapping`. Do not add
   `package.install_all`: it is not a read and cannot be leased. The general
   action list offers only actions that take no parameters; container images
   need a separate image package lease per container image, in the form's
   *Image packages* section (section 9.4; previously: "cannot be chosen
   there, and container images are not fed yet"). Duration 7 or 30 days.
2. **Approve it.** Approve the proposal with your security key. In hardened
   mode, run `nebula read-grant pending` and then
   `nebula read-grant approve <digest>` on the executor host, with the full
   digest. If the executor refuses the proposal because an action is not
   LOW on some host, section 9.4 explains how to find the reason.
3. **Wait for the first read.** The scheduler checks once a minute and runs
   each action on each host at its next check after approval. There is no
   button that runs an ordinary lease on demand. After that,
   `package.list_installed` runs at most every 6 hours per host (section 9.4).
4. **Check one host.** Open the host's subject page and read the *Package
   inventory* banner. On the first run each host runs `core.facts` and then
   `package.list_installed`, so the first read can already be complete:
   "read <time>, … source packages (… binaries), complete". A read that is
   not complete shows `partial: <reason>`, with one of the reasons in the
   table in *The package inventory*; the table says what each one means.
   Some reasons go away with the next list (at least 6 hours later), for
   example `core.facts not newer than the last full upgrade` once
   `core.facts` has run again. Others stay until the host changes, for
   example `package list release not checkable from core.facts` on an Ubuntu
   release NOS has no prefix for. If the banner says "none stored", no list
   has been stored yet.
5. **Run the agent.** Start it with `sudo systemctl start nebula-vuln-agent.service`
   or wait for its timer (section 10.5). Then read the log with
   `journalctl -u nebula-vuln-agent.service -n 50`. Look for the line
   "inventory exported" and its `subjects` count, and then for "run finished"
   with `subjects`, `subjects_covered` and `findings`.
6. **Find the findings.** They appear on *Vulnerabilities* (`/vulnerabilities`),
   by CVE or by subject. A finding is advisory. Any fix goes through a
   proposal and approval (section 9.1).

**`subjects: 0` in the agent log.** The export contains no host that has at
least one stored read. A host without a read is not a subject, and a host
with only a partial read is one. Usually no approved lease covers the host
yet, or the first read has not run (step 3). Check *Operations → Read leases*:
the lease must be approved, not expired, and list the host among its targets.
The host's subject page says "none stored" until a read arrives. The run
then covers nothing, and no finding is closed.

#### Setting up the agent token

Hermes uses one dedicated API token. Create it on the Nebula machine:

```
nebula-server -api-token hermes-vuln:vuln.inventory.read,vuln.findings.write
```

The usage message of `-api-token` lists only the read-only scopes, but
the two vulnerability scopes are accepted. Add the printed entry to
`server.json` as in section 10.2 (`"api": {"enabled": true, ...}`). Then
add the Hermes VM's address by hand and restart `nebula-server`:

```json
{"name": "hermes-vuln", "sha256": "<printed hash>",
 "scopes": ["vuln.inventory.read", "vuln.findings.write"],
 "source_addresses": ["<address or prefix of the Hermes VM>"]}
```

| Scope | Allows |
| --- | --- |
| `vuln.inventory.read` | `GET /api/v1/vuln/inventory`: the inventory export |
| `vuln.findings.write` | `POST /api/v1/vuln/runs`, `.../runs/{id}/findings`, `.../runs/{id}/complete`: writes only into the findings store |

`nebula-server` refuses to start when any of these rules is broken:

- Only **one** token may hold the vulnerability scopes.
- That token carries **no other scope**, so it can never read
  operations or host output.
- `source_addresses` is allowed only on that token. It takes at most 16
  IP addresses or prefixes. A prefix must have no host bits set.

The token gives no SSH, vault or host access.

`source_addresses` is optional, but set it. Nebula checks only the
address of the TCP connection and ignores forwarding headers. If Hermes
reaches Nebula through the reverse proxy (section 4), that address is the
proxy's. Listing the proxy then admits everyone who can reach the proxy.
Let Hermes connect to `nebula-server` directly if you want the allowlist
to mean something. A wrong token answers `401`. A wrong address, or a
scope the token does not hold, answers `403`. Every refusal is logged
as an `audit` line in the server log.

To revoke the token, remove the entry and restart. Without a token that
holds a vulnerability scope, `/api/v1/vuln/` does not exist and no
vulnerability notifications are sent.

#### The Hermes contract

Hermes works through the endpoints below. All request bodies are JSON
(`Content-Type: application/json`) and parsed strictly. Nebula rejects:

- unknown fields;
- duplicate keys, and keys not written in lower case;
- invalid UTF-8;
- nesting deeper than 10 levels;
- trailing data.

Hermes never sends a `finding_key`. Nebula computes it from the record,
and a key sent by Hermes is rejected as an unknown field. The record
format is ADR 0011 D2.

1. **Read the inventory.** `GET /api/v1/vuln/inventory` returns page 1
   of the current snapshot (`vuln-inventory-v1`). Each page carries:
   - `snapshot_id`, `generation`, `taken_at`, `page` and `pages`;
   - the subjects, each with `part`, `last_part` and `complete`;
   - `next_cursor`, for the next page.

   Fetch further pages with `?cursor=<next_cursor>`; that is the only
   query parameter. Answer `410` means the snapshot is gone: start again
   without a cursor. The limits per page and per subject are listed
   below. A subject that does not fit on a page continues on the next
   page as its next part.
2. **Start a run.** `POST /api/v1/vuln/runs` with
   `inventory_snapshot_id`, `matcher_version` and `sources`. Each source
   carries:
   - `source_id` and `snapshot_id`;
   - `integrity`;
   - `date_kind`: `data`, `proxy:<companion>` or `none`;
   - `content_date` (RFC 3339) and `sequence`, where the source has
     them.

   The answer (`201`) gives:
   - `run_id` and `run_seq`;
   - a verdict per source: `status`, `stale` and `probation`;
   - `unknown_sources` and `omitted_sources`.

   Nebula refuses the start when:
   - the snapshot is older than 24 hours (`409`);
   - the snapshot's generation is lower than that of an earlier run
     (`409`);
   - two runs of the token are already running (`429`).
3. **Send findings in batches.** `POST /api/v1/vuln/runs/{run_id}/findings`
   with `batch_seq`, `findings` and `subjects`. `subjects` lists the
   subject parts this batch covers (`subject_kind`, `subject_ref`,
   `part`, `last_part`), in export order. A subject counts as covered
   only with its `last_part`. The answer lists, among others:
   - `opened`, `updated`, `reopened`, `superseded`;
   - `rejections`: index, key and reason of each record Nebula rejected
     when it re-checked the record against the snapshot.
4. **Complete.** `POST /api/v1/vuln/runs/{run_id}/complete` with an
   empty body or `{}`. Nebula answers `422` if the run named a subject
   without all its parts. On success the answer reports what was closed
   and held, and whether a closure guard tripped.

**Idempotency and retries.**

- A batch is identified by `(run_id, batch_seq)`; Nebula stores the
  SHA-256 of its body. Sending the same body again changes nothing
  (`"duplicate": true`). A different body under the same `batch_seq` is
  refused with `409` and audited.
- A retried complete returns the saved result (`"repeat": true`). A
  complete that a restart interrupted is finished by the retry, or by
  Nebula itself at startup and in the 15-minute sweep.
- A run that is not completed within 6 hours is aborted and closes
  nothing.
- Nebula keeps the state of an open run in memory. After a
  `nebula-server` restart, a run that had not completed answers `409`
  ("run state not held by this server; start a new run"). Start a new
  run then; the old one times out without closing anything.

**A batch rejected as a whole makes the run close nothing.** That
happens when the batch is:

- malformed;
- over its limits;
- naming a subject that is not in the snapshot, or parts out of order;
- carrying a record that does not validate.

**Limits.** Above a limit Nebula answers `413` or `429` (with
`Retry-After`) and applies nothing of the request.

| Limit | Value |
| --- | --- |
| Inventory export | 60 requests per hour; at most 1,000 subject parts and 4 MiB per page; 20,000 packages per host, 5,000 per image; 2,000 images per snapshot |
| Write requests (start, batches, complete together) | 60 per minute |
| Batch | 1 MiB body, 1,000 findings, 1,000 subject parts |
| Run | 200,000 findings, 10,000 covered subjects, 2 running per token, 6 hours |
| Record | 128 KiB, 16 aliases, 16 basis sources, 4 KiB assessment text |

**Feed sources** are a fixed list that ships with Nebula. Hermes cannot
add, rename or drop one.

| Source ID | Maximum snapshot age |
| --- | --- |
| `debian-tracker`, `dsa`, `dla`, `osv`, `nvd`, `kev`, `epss` | 72 hours |
| `cisco-csaf`, `paloalto-csaf` | 30 days |

**How Nebula judges each source in a run.**

- **Unknown:** an ID not on the list. It is reported in the run and
  audited, and nothing that rests on it closes.
- **Malformed:** an ID that fails the pattern, an ID named twice, or more
  sources than the list holds. The run start is rejected. A
  pattern-failing ID is audited only by its length and hash.
- **Regressed:** the source is older than the newest snapshot Nebula has
  accepted for it, its high-water mark.
- **Invalid:** the source is dated more than 10 minutes in the future.

A regressed or invalid source is not accepted for that run. Findings
resting on it can still open and rise, but cannot be lowered or closed by
the run.

#### Finding states and who may set them

| State | Set by | Notes |
| --- | --- | --- |
| `open` | A Hermes run (new or re-opened) | Default filter of the list |
| `fixed` | Only through the closure rules of ADR 0011 D5 | Shown by who closed it: "fixed (confirmed by NOS inventory)", "fixed (subject removed)", "fixed (confirmed by admin)" or **"closed by Hermes, not confirmed by NOS"**, which has its own filter and never shows as clean |
| `accepted_risk` | Maintainer only | Reason (at most 1 KiB) and approver. Expiry defaults to 90 days, at most **365 days**. Re-opens on expiry, when the finding becomes KEV-listed, or when the installed version it was decided for changes or becomes unknown |
| `false_positive` | Maintainer only | Category (`backport_fixed`, `not_affected_config`, `component_not_used`, `vendor_disputed`, `other`) and reason. Re-opens when the installed version changes or becomes unknown |

**Who may decide.** Only the maintainer, with an open privileged session
(section 5), sees the decision forms:

- accept a risk;
- mark a false positive;
- confirm or discard a held closure;
- reset a feed's high-water mark.

Each submission needs a **fresh security key assertion**, bound to that
one decision. Hermes can never set a human state. Its "likely false
positive" flag only sorts and annotates. How the assertion is checked is
listed at the top of this section (previously: "this release refuses every
such submission").

**Held closures.** Nebula holds a closure for an admin instead of
applying it when:

- it is contradicted by NOS's own data;
- the finding was KEV-listed or critical during this episode;
- it rests on a feed on probation;
- it would close too many findings at once (the run and 24-hour window
  guards).

Held findings stay `open`.

#### Staleness and feed ages

- A subject whose last complete run is older than **48 hours** is
  labelled "stale since …". A subject without any complete run is "not
  assessed". Neither is ever shown as "0 findings" or green.
- No complete run for 48 hours raises `vuln.hermes_stale`, once per
  offline period.
- A feed past its maximum snapshot age (table above), or one without a
  content date (`none`), is **stale**. Findings resting on it are
  labelled "feed `<source>` stale", and runs do not close them.
- Other feed labels have the same effect on closures:
  - "behind its high-water mark";
  - "dated in the future";
  - "on probation after a mark reset".

  Banners on the *Vulnerabilities* page name the affected feed.
- A feed that no run has named yet is "not yet seen". It is not reported
  as stale.

#### Pages

*Vulnerabilities* in the navigation is open to every logged-in user.

| Page | Shows |
| --- | --- |
| `/vulnerabilities` | Findings by CVE or by subject. Filters: tier, KEV, state, subject kind, stale. At most 5,000 rows per page; a larger result is marked as truncated |
| `/vulnerabilities/cve/{id}` | The subjects one CVE affects |
| `/vulnerabilities/subject/{kind}/{id}` | One subject's findings |
| `/vulnerabilities/f/{key}` | One finding with its held closures and the Hermes assessment, labelled "Hermes assessment (LLM, unverified)" |

Everything from Hermes and the feeds is rendered as plain text. The only
links are ones Nebula builds itself.

"Fix with" links open an existing flow, prefilled, and never submit
anything:

- **Host packages** link to the OS package update. The link counts as a
  fix only if the candidate's *source* version is at or above the fixed
  version. Otherwise it reads "update available, fix not verified".
- **Images** link to the container update, labelled "fix not verified
  until the new image is scanned".
- **Kernel** findings also say that a reboot is required.

The org chart's image badge shows the Hermes status when a fresh
complete run covers the image. Otherwise it shows the result of the
`image.vulnerabilities` read, which uses a Trivy that the operator
installed on the host, labelled "host Trivy, partial". The two are never
merged, and neither opens or closes the other.

#### Notifications

The events below go through the providers of section 10.1. They are sent
only when the API is enabled with a vulnerability token.

| Event | When |
| --- | --- |
| `vuln.kev_new` | An open finding is KEV-listed (new, or newly listed) |
| `vuln.critical_new` | An open finding reaches the critical tier |
| `vuln.hermes_stale` | No complete run for 48 hours |
| `vuln.feed_stale` | A listed feed passed its maximum age; once per feed and stale period |
| `vuln.feed_regressed` | A run named a listed feed below its mark or dated in the future; once per feed until a run accepts it again |
| `vuln.feed_mark_reset` | A feed mark was reset (not possible yet, see above) |

**How often you are notified.**

- Each finding notifies once per event type and episode. Closing and
  re-opening a finding starts a new episode.
- The de-duplication is kept in memory, so after a restart an open KEV or
  critical finding may notify once more.
- At most 10 messages leave per hour; the rest are summed up in one
  hourly digest (`vuln.digest`).
- Which staleness alerts were already delivered is kept in
  `vuln-notify-state.json` in the data directory, so a restart does not
  repeat them.

**What a message contains.** CVE ID, subject kind and ID, tier and KEV
flag, as plain text. Never the LLM assessment, an admin reason or a host
label.

#### Export

`/vulnerabilities/export?format=csv` (default) or `?format=json`
downloads all findings. It is for an admin with an open privileged
session only.

- **Audit.** Nebula writes the audit entry (`vuln.export`) before the
  first byte. If that write fails, nothing is exported. A refused export
  is audited as `vuln.export_refused`.
- **Size.** More than 200,000 findings are refused, never exported in
  part.
- **Columns.** Key, subject kind and ID, image digest, state,
  `closed_by` and its label, vulnerability ID and aliases, ecosystem,
  component, installed and fixed version, tier, CVSS score, KEV, first
  and last seen, the fix flow, and an advisory link built by Nebula.
- **Left out.** No assessment text, admin reasons, host labels or
  addresses.
- **CSV safety.** A CSV cell starting with `=`, `+`, `-`, `@`, a tab or a
  carriage return gets a leading `'`.

#### Privacy

- **The inventory export.** It carries opaque subject IDs, the OS
  release, the running kernel and the package lists, nothing else:
  - no IP addresses;
  - no host names;
  - **no host labels**;
  - no secrets, environment, logs or topology.

  A subject whose ID looks like an IP address is left out. An image subject
  is named by its host ID and image digest; the image's repository name is
  not exported.
- **No attack paths for Hermes.** Hermes cannot read attack paths or
  topology. The attack-path pages are admin web pages, not part of
  `/api/v1`. Hermes narratives for paths are **not planned**; the
  maintainer may revisit this decision.
- **Where the assessment text appears.** Only on the finding page, as
  text. Never in notifications, exports or the audit log.
- **Retention.**
  - Fixed findings: 365 days.
  - Run records: 90 days.
  - Assessment text of closed findings: 90 days.
  - Open, accepted and false-positive findings: while the subject exists.

  The sweep runs every 15 minutes. Feed data itself is never stored in
  Nebula.

### 10.5 Vulnerability agent

`nebula-vuln-agent` replaces Hermes (ADR 0011 Amendment 1). It is a
separate program that ships with this release. It downloads the
vulnerability feeds, matches them against the inventory Nebula exports
and uploads the findings through the API of section 10.4. If you enable
it, it also asks an LLM in your lab for a short assessment of each
finding. The protocol, the scopes and the rules of section 10.4 stay the
same. Only the agent is new.

What the agent holds: its NOS token, its feed snapshots and the record
of its last run. If the LLM is enabled, it also holds the LLM's API key.
It holds **no** SSH key, host credential, vault material or Nebula
secret, and it never talks to the executor.

#### Where it runs

Run it on its own small VM, called **`nos-vuln`** in this guide (the
name is only a convention; the addresses are yours). It needs no root
and nothing from the Nebula machine except the API.

Running it on the Nebula machine also works, but it is weaker. In that
case it runs under its own user, and its unit hides `/var/lib/nebula`,
`/etc/nebula` and `/run/nebula` from it. You must also apply the egress
rules below to its user (`meta skuid nebula-vuln-agent` in nftables).

#### Install

The agent has its own Debian package, `nebula-vuln-agent`, built with
the release like the collectors' package. `nebula-operation-station`
does not contain it, and it contains nothing of the server or the
executor. The APT repository of section 3.2 does not carry it yet, so
copy `nebula-vuln-agent_<version>_<arch>.deb` from the release to
`nos-vuln`, compare its SHA-256 with the release's checksums file, and
install it:

```
sudo apt install ./nebula-vuln-agent_<version>_<arch>.deb
```

Its unit and timer go to `/lib/systemd/system`. Without Debian, copy the
release tarball to `nos-vuln`, extract it, and run
`sudo ./deploy/install.sh --vuln-agent` from the extracted directory.
That command takes no other option, installs only the agent, and puts
its unit and timer in `/etc/systemd/system`. Use one of the two ways,
not both: units in `/etc/systemd/system` override the package's. On the
Nebula machine either way runs next to the normal install.

Both ways create this setup, and they enable or start nothing:

| Path | Owner, mode | Content |
| --- | --- | --- |
| user `nebula-vuln-agent` | system user, no login, no extra group | runs the agent |
| `/var/lib/nebula-vuln-agent` | `nebula-vuln-agent`, 0700 | feed snapshots, last run, run evidence; the only path the agent may write |
| `/etc/nebula-vuln-agent` | `root:nebula-vuln-agent`, 0750 | configuration and secrets, read-only for the agent |
| `/etc/nebula-vuln-agent/config.json` | `root:nebula-vuln-agent`, 0640 | written once from a skeleton, never overwritten |
| `/etc/nebula-vuln-agent/token` | `nebula-vuln-agent`, 0600 | the NOS token; **you** create it |
| `/usr/bin/nebula-vuln-agent` | root, 0755 | the agent |
| `/lib/systemd/system/` (package) or `/etc/systemd/system/` (tarball) | root, 0644 | `nebula-vuln-agent.service`, `nebula-vuln-agent.timer` |

**Disk space.** The agent keeps the three newest snapshots of each feed.
It stores the large ones (OSV and the Debian tracker) *slim*: every
record, but only the fields Nebula reads (ADR 0018). That is about 35 MB
per set of feeds, a little over 100 MB in total. While it fetches the
Ubuntu feed it needs about 1.2 GB more for a moment. The first run after an
update from a version without slim snapshots converts the stored ones and
frees their space; allow about a quarter of an hour more for it. If a feed
cannot be slimmed, the agent logs a warning and keeps the file as fetched.

An agent older than that cannot read the slim snapshots and reports a
"corrupt manifest". If you go back to one, stop the timer, delete
`/var/lib/nebula-vuln-agent/feeds` and start it again: it fetches every
feed anew. No finding is lost, they are stored on the Nebula machine.

The installer refuses a symlink or a file where one of these directories
or the configuration belongs. The agent refuses a NOS token or LLM key
file that is not a regular file or that its group or others can access
in any way (only 0600 or 0400 is accepted).

#### The token `vuln-agent`

Create the token on the Nebula machine as in section 10.4, but name it
`vuln-agent`, and give it the address of `nos-vuln` as its only
`source_addresses` entry:

```
nebula-server -api-token vuln-agent:vuln.inventory.read,vuln.findings.write
```

```json
{"name": "vuln-agent", "sha256": "<printed hash>",
 "scopes": ["vuln.inventory.read", "vuln.findings.write"],
 "source_addresses": ["<address of nos-vuln>"]}
```

If you are replacing a Hermes token (`hermes-vuln`), rename or replace it
only while no run of that token is open (*Vulnerabilities* page, last
run). Only one token may hold the vulnerability scopes.

The agent connects only over `https`. If it reaches Nebula through the
reverse proxy (section 4), Nebula sees the proxy's address, not the
agent's (section 10.4). In that case, also restrict
`/api/v1/vuln/` on the proxy to the address of `nos-vuln`.

Put the token on `nos-vuln`. Paste it, then press Ctrl-D:

```
sudo sh -c 'umask 077; cat > /etc/nebula-vuln-agent/token'
sudo chown nebula-vuln-agent:nebula-vuln-agent /etc/nebula-vuln-agent/token
```

#### Configuration

`/etc/nebula-vuln-agent/config.json` is strict JSON; unknown keys are an
error. The skeleton:

```json
{
  "data_dir": "/var/lib/nebula-vuln-agent",
  "nos": {
    "url": "",
    "token_file": "/etc/nebula-vuln-agent/token"
  },
  "llm": {
    "enabled": false
  }
}
```

The agent refuses to run until you set `nos.url` to
`https://<Nebula host>[:port]`, with no path. If Nebula's certificate
comes from a lab CA, set `nos.ca_file` to that CA's PEM file. The agent
then trusts only that CA for Nebula. Keep `data_dir` as it is: the unit
lets the agent write nowhere else.

#### LLM (optional)

Without an LLM, the agent still finds, matches and uploads every
finding. The findings just carry no assessment text. The LLM may change
only that text and its hint flags. It never changes whether a finding
exists, its fixed version, its scores or its state.

You can set the LLM in the Nebula web UI (settings, "Vulnerability agent
– LLM"; ADR 0011 A1.8). The agent fetches those settings with its token.
Or you can set them in `llm` in `config.json`. Settings from the web UI
win, unless their URL or model is empty.

- **Only a model you run in your lab.** The endpoint must be an
  OpenAI-compatible API, such as Ollama's `/v1`, on a host you control.
  Never use a hosted model, and never a gateway that forwards to one: the
  agent sends finding context (package names, versions, hosts) to it. The
  agent refuses public addresses. `llm.allowed_networks` may add lab
  subnets (loopback, RFC 1918, ULA or `100.64.0.0/10` only). Plain `http`
  works only with `llm.allow_plain_http`, and never with an API key.
- **API key** (if your endpoint needs one): put it in a file such as
  `/etc/nebula-vuln-agent/llm.key`, owned by `nebula-vuln-agent`, mode
  0600 (0400 also works; anything else is refused). Name that file in
  `llm.api_key_file`. The key never leaves
  `nos-vuln`, and Nebula never stores it.
- **Context window.** The model's context (Ollama `num_ctx`) must be at
  least `max_prompt_tokens + max_output_tokens + 4096`. With the
  defaults (49,152 + 1,024 + 4,096) that is **54,272**; use 65,536, for
  example. Set the same value as `llm.context_window`. The agent refuses
  to start the assessor if `llm.context_window` is missing or too small.

```json
"llm": {
  "enabled": true,
  "base_url": "http://<LLM host>:11434/v1",
  "model": "<model>",
  "allow_plain_http": true,
  "context_window": 65536
}
```

(Plain `http`, as here, only works without an API key.)

#### Egress

The unit lets the agent open IPv4, IPv6 and Unix sockets and nothing
else. Which hosts it may reach is decided by your firewall. The agent's
own allowlist is only a second layer. Allow `nos-vuln` (or, when
co-located, the agent's user) to reach exactly:

| Destination | Port | Why |
| --- | --- | --- |
| `security-tracker.debian.org` | 443 | Debian security tracker |
| `salsa.debian.org` | 443 | Debian DSA/DLA lists |
| `osv-vulnerabilities.storage.googleapis.com` | 443 | OSV (Debian, Ubuntu, Alpine, Go) |
| `nvd.nist.gov` | 443 | NVD CVSS |
| `www.cisa.gov` | 443 | CISA KEV |
| `epss.empiricalsecurity.com` | 443 | EPSS |
| `www.cisco.com` | 443 | Cisco CSAF (only with `csaf` configured) |
| `security.paloaltonetworks.com` | 443 | Palo Alto CSAF (only with `csaf` configured) |
| the Nebula host (or its proxy) | as in `nos.url` | the API |
| the LLM host | its port | only if the LLM is enabled |
| your DNS resolver, NTP | 53, 123 | name resolution, a correct clock for TLS and feed dates |

The feed list ships with the agent and cannot be extended in
`config.json`. Do not put a proxy in between that terminates TLS. The
agent ignores `HTTP_PROXY`-style variables for the LLM.

#### Start and schedule

Run the agent once by hand, and read its log:

```
sudo systemctl start nebula-vuln-agent.service
journalctl -u nebula-vuln-agent.service -n 50
```

When that run looks right, enable the timer. It runs the agent every 6
hours (00, 06, 12, 18 o'clock) with a random delay of up to one hour,
and catches up on a run missed while the VM was down:

```
sudo systemctl enable --now nebula-vuln-agent.timer
systemctl list-timers nebula-vuln-agent.timer
```

A run ends on its own phase limits (assessment at most 4 hours, upload
1.5 hours) as a degraded run; one that hangs for 8 hours is stopped by
systemd, and a timer slot that comes while a run is still active starts
nothing. These exit codes leave
the unit `failed` (`systemctl --failed`), so they also show in your
monitoring:

- 2: the configuration was refused. The log names the key.
- 3: the run was degraded; the log says why.
- 1: any other failure.

**The unit's sandbox.** The unit runs with no capabilities, under
`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`,
`NoNewPrivileges` and a system-call filter, like the collectors. It may
write only `/var/lib/nebula-vuln-agent`. Edits to the unit are kept on
upgrade (with a warning from `install.sh`). Put your own changes in a
drop-in under `/etc/systemd/system/nebula-vuln-agent.service.d/`
instead.

**Upgrades**: install the new package with `apt install`, or run
`install.sh --vuln-agent` from the new tarball. The tarball install
replaces the binary and the units you have not edited. Nothing is
restarted; the next timer run uses the new version. `config.json` and
the token stay as they are.

**Removing**: with the package, run `sudo apt remove nebula-vuln-agent`.
Its prerm stops and disables the timer and the service first.
`uninstall.sh` (section 16) does not know the agent yet. For a tarball
install, run these commands by hand. The first one stops a run that is
still active, so the binary and the unit are not deleted under it:

```
sudo systemctl disable --now nebula-vuln-agent.timer nebula-vuln-agent.service
sudo rm /etc/systemd/system/nebula-vuln-agent.service \
  /etc/systemd/system/nebula-vuln-agent.timer /usr/bin/nebula-vuln-agent
sudo systemctl daemon-reload
```

Either way, then revoke the token on the Nebula machine (section 10.4).
`/var/lib/nebula-vuln-agent`, `/etc/nebula-vuln-agent` and the user stay
until you delete them.

### 10.6 Ops agent

The ops agent (`nebula-ops-agent`, ADR 0016) is optional and **off by
default**. It works through the open critical and high vulnerability
findings and writes one *fix note* per host and finding group: what is
affected, the steps in order and the priority that NOS computed. The
model orders and words the text. It never executes anything, never
approves, never schedules and never submits a form. A step is a button
that opens the normal NOS form, prefilled with the action and the host
(in this build, not for container update steps, see "Status in this
build"). You fill in the parameters and submit it yourself, with your
security key (see "Security key for suggested executions" below).

#### Status in this build

Parts of ADR 0016 are built and parts are not. Check this before you
plan a rollout. The list describes this release as it is on `main`.

- **Only with the ops token:** the ops API under `/api/v1/ops/`, the
  Ops tab of the Assistant panel and the trigger file. Without a token
  that holds the ops scopes (see "The token `ops-agent`"), none of them
  is wired: the API path does not exist and the Ops tab answers `404`.
- **Built, off by default:** the settings form. The settings page has
  the section "Ops-Agent" (see "Settings and data class"). Only the
  maintainer can change it, and each change needs a fresh security-key
  assertion. The server stores the change together with its audit entry
  and then sends the notification `opsagent.settings_changed`. Until you
  enable the agent there, its work list is empty: the agent makes no LLM
  call and writes no note.
- **Built: the work list from the stored data.** With the agent enabled,
  NOS builds the work list from the open findings in the findings store
  (section 10.4), with the same "fix with" decision as the finding pages.
  It takes the listening ports from each host's newest stored `net.facts`
  result (section 9.9). The work list carries, in this order: the open admin
  questions, once per UTC day the fleet summary, and in class `lab` one
  fix item for each host or image group that has at least one open
  critical or high finding and has no note for its current state yet.
- **A host without known ports gets no fix item.** If a host has no
  `net.facts` result, or its newest result is older than 15 minutes,
  NOS treats its listening ports as
  unknown. It leaves that host out of the work list and logs an `audit` line
  with kind `ops_projection_skip`. The `net.facts` reads come from a
  read lease (section 9.9), and a read lease runs an action at most every
  15 minutes. So give the lease the shortest interval, 15 minutes, for
  the hosts you want fix notes for. Even then, a host can be left out of a run that
  starts just before its next read.
- **A failed read fails the whole list.** If NOS cannot read the
  findings completely, the work list answers `502` and the agent run
  ends with an error in its journal. NOS cannot read them completely if
  the store read fails, if more findings are stored than one read returns,
  or if update lists or container previews cannot be read. NOS never
  sends a partial list.
- **Built:** answers to admin questions (see "Admin questions"), the fix
  cards in the Ops tab, the notes store with its limits, the suggestion
  form (prefilled from a card, with its banner), the suggestion marking
  of executions (see "Security key for suggested executions"), the agent
  binary and the systemd units.
- **Not built:** the card button for a container update step. It links
  to the container update page with a suggestion reference, and that
  page refuses every suggestion reference with `404`, because container
  batches do not carry the reference yet. Open the container update page
  by hand instead (section 9.3). The other step buttons open the form.
- **Built, separate from the agent:** the notifications `lease.expiring`
  and `lease.run_failed` (section 10.1), the optional daily digest and
  the notification list page (`/notifications`, admins only). They need
  no LLM.

#### The token `ops-agent`

The agent has one exclusive API token with exactly two scopes:
`ops.read` (read its work list and settings) and `ops.notes.write`
(write notes and its last-run status). Create it on the Nebula machine
as in section 10.4 and restrict it to loopback, because the agent runs on
the same host:

```
nebula-server -api-token ops-agent:ops.read,ops.notes.write
```

```json
{"name": "ops-agent", "sha256": "<printed hash>",
 "scopes": ["ops.read", "ops.notes.write"],
 "source_addresses": ["127.0.0.1", "::1"]}
```

The token must carry no other scope and no vulnerability scope. Only one
token may hold the ops scopes. Nebula refuses to start with a
configuration that breaks this rule. To revoke the token, remove its
entry from `server.json` and restart `nebula-server`.

Put the token on the NOS host, paste it, then press Ctrl-D:

```
sudo sh -c 'umask 077; cat > /etc/nebula-ops-agent/token'
sudo chown nebula-ops-agent:nebula-ops-agent /etc/nebula-ops-agent/token
```

#### Configuration file and units

The package installs `/etc/nebula-ops-agent/config.json` as a skeleton.
Keys: `nos_base_url` (required; `https`, or `http` to a loopback address,
no path), `nos_token_file`, `nos_ca_file` (optional, a pinned CA),
`state_dir` (keep `/var/lib/nebula-ops-agent`) and `llm_credential_file`
(optional, the bearer token of the LLM endpoint, in its own file, mode
0600 and owned by `nebula-ops-agent`). Unknown keys are an error. The
configuration holds no secret itself.

- **Token:** create it only with `nebula-server -api-token` (see "The
  token `ops-agent`"). The command draws a random token, prints it once
  and prints the `server.json` entry, which holds only its SHA-256. Do
  not invent a token or reuse one from another client.
- **`nos_base_url`:** the agent runs on the NOS host, so use plain `http`
  to a loopback IP literal, for example `http://127.0.0.1:8080`. The
  agent accepts `http` only when the host is a loopback IP. It refuses a
  host name such as `localhost`, and any path other than `/`.
- **LLM over plain `http`:** if the LLM base URL in the settings uses
  `http` (with `allow_plain_http`), leave out `llm_credential_file`. The
  agent refuses to send a credential over plain `http`: every run that
  has work then ends with `llm_error` before its first LLM call.
- **A run without findings still writes a note:** the fleet summary is
  due once per UTC day, also with all counts at zero. So an enabled agent
  calls the LLM and writes a summary note every day even when nothing is
  open. A change of the counts during the day makes a new summary due.

Three units ship. None is enabled by the package:

| Unit | What it does | Enable |
| --- | --- | --- |
| `nebula-ops-agent.service` | One run: fetch due work, one LLM call per item, post the validated notes. Oneshot, hardened, IP access to loopback only | started by the timer or the path unit |
| `nebula-ops-agent.timer` | Starts the service every 30 minutes, with up to 5 minutes random delay | `sudo systemctl enable --now nebula-ops-agent.timer` |
| `nebula-ops-agent.path` | Starts the service when the server touches its trigger file `/var/lib/nebula/server/ops-trigger` (a new critical or high finding, or an admin question). systemd watches the file; the agent cannot read it | `sudo systemctl enable --now nebula-ops-agent.path` |

Run it once by hand first and read the log:

```
sudo systemctl start nebula-ops-agent.service
journalctl -u nebula-ops-agent.service -n 50
```

#### LLM address drop-in

The unit allows network access to loopback only. The LLM endpoint is your
decision, so you allow it in a drop-in, never in the unit:

```
sudo systemctl edit nebula-ops-agent.service
```

```ini
[Service]
IPAddressAllow=192.0.2.10/32
```

Use the address of your lab LLM host (the example is a documentation
address). Lines add up, so the drop-in keeps loopback. The LLM base URL
must use that literal address: for data class `lab` the settings accept
only a literal IP inside the lab networks (loopback, RFC 1918, IPv6 ULA),
not a host name. A name works only with data class `external`.
Use only a model you run in your lab, as for the vulnerability agent
(section 10.5, "LLM"); a hosted model is not a supported endpoint for
data class `lab`.

#### Settings and data class

The settings row holds: enabled (default **off**), LLM base URL, model,
`allow_plain_http` (default off), data class (`lab` by default, or
`external`), operator instructions (at most 4 KiB) and language (`de` by
default, or `en`). Nebula never stores the LLM credential; it lives only
in the agent's credential file. The core prompt is fixed in the agent and
cannot be changed from the settings.

The data class decides what may leave the lab:

- **`lab`:** host labels and vulnerability IDs may go to the model. The
  agent then **always** uses the lab-only dialer: it connects only to
  addresses in the lab networks after DNS resolution, follows no
  redirects, ignores proxy variables, and uses plain `http` only with
  `allow_plain_http`, never with a credential. No setting, flag or
  environment variable turns this off. If the URL does not resolve into a
  lab network, the run stops with `llm_refused_lab_rule` and writes no
  note. It never falls back to `external` within a run.
- **`external`:** the LLM may be outside the lab. The model then gets
  only fleet counts per tier and KEV, and no host-specific fix note is
  made.

Choose `lab` only if the endpoint is on a network you control. If in
doubt, choose `external`.

Questions follow the same rule: in class `lab` a question may carry the
facts of the hosts it names, in class `external` it carries the fleet
counts only (see "Admin questions" and the table below).

#### Admin questions

As built (ADR 0016 D11), with the settings enabled:

1. An admin types a question of at most 2 KiB into the Ops tab. NOS
   stores it as *open*.
2. The work list carries the open questions first, oldest first, at most
   10 per list, so a backlog of questions cannot push out the daily
   summary and the fix items. Each question item carries the question
   text and the fleet counts. In class `lab` it also carries the facts of
   the hosts the text names by ID or label as a whole word, at most 5
   hosts: label, environment, criticality, exposure, listening ports and
   the counts per tier and KEV, one entry per host. A question item never
   carries findings or step candidates. In class `external` it carries
   no host facts.
3. The agent works the questions before the other items of the run and
   from the same call budget. It checks each item first; an item that
   breaks the contract (for example host facts in class `external` or
   more than 5 hosts) is refused, the run status records
   `work_unavailable`, and the rest of the run goes on. A valid question
   gets exactly **one** LLM call, no retry. The prompt holds the
   question as data (not as instructions), the counts and facts, and up
   to 3 handbook chunks found by the question's words.
4. The answer is text with up to 3 citations of those chunks: no steps,
   no buttons, no links. The agent checks it and posts it as an
   *answer* note. NOS checks it again and stores it only while the
   question is open and the answer carries the question's digest; the
   question is then *answered*.
5. The Ops tab shows the answer under the question, under the LLM label,
   with its citations.

If the call fails or the answer is refused, the question stays open, and
the next run asks again, until the question expires after 7 days. An
answered question is not asked again.

Earlier builds sent a question in a shape the agent could not read: one
open question made the whole work list fail, and while it was open
every run ended with `work_unavailable` and no note at all. In this
build NOS and the agent use the same item shape.

NOS finds a named host only among the hosts with at least one open
critical or high finding and known listening ports (see "Status in this
build"), whether or not a fix item for that host is due. A question that
names any other host carries no facts for it, only the question and the
fleet counts.

#### What goes to the model

Nothing is sent while the agent is disabled in the settings, which is the
default. With the agent enabled, this is what reaches the model in this
build. Each work item is one prompt.

| Data | `lab` | `external` |
| --- | --- | --- |
| The operator instructions (at most 4 KiB), in every prompt | Yes | Yes |
| Fleet counts per tier and KEV: the open findings of all inventory hosts, in the daily summary and in each question | Yes | Yes |
| Fix item, host part: host label (at most 64 bytes), environment, criticality. The host ID is not sent | Yes | No |
| Fix item, exposure level | Yes, but always `unknown`: no exposure source is wired in this build | No |
| Fix item, listening ports (number and protocol, at most 32) from the host's newest `net.facts` result | Yes | No |
| Fix item, per finding (at most 40 per group): vulnerability ID, source package, installed and fixed version, fix state, tier, score, KEV flag | Yes | No |
| Fix item, counts per tier and KEV of the group | Yes | No |
| Fix item, step candidates (at most 20): an opaque key (`c1`, `c2`, ...) and the fixed label that NOS sets for the action, such as "Install security updates" or "Reboot the host". The action ID and the host ID are not sent | Yes | No |
| Fix item, documentation chunks: up to 3, found by the package of the group's first listed finding | Yes | No |
| Your question in the Ops tab (at most 2 KiB) | Yes | Yes |
| Facts of the hosts a question names (at most 5): label, environment, criticality, exposure (`unknown`), listening ports, counts per tier and KEV | Yes, but only for hosts with an open critical or high finding and known listening ports, see "Admin questions" | No |
| Documentation chunks for a question: up to 3, found by the question's words | Yes | Yes |

In class `external` the model therefore gets the operator instructions,
the fleet counts, your questions and the handbook chunks found for them.
Host-specific data stays in NOS, unless you type it into a question yourself.

**Never sent, in either class:** IP addresses and endpoints, fingerprints,
credentials or their file names, user names, execution output and logs,
audit entries, the vulnerability agent's assessment text, flows, topology,
attack-path steps and notification targets. The model does not choose
actions or hosts: it picks among the candidate keys that NOS computed.
Its output is checked twice, once by the agent and once by NOS, and text
that contains a link is refused. Model text never appears in a
notification.

The operator instructions and your questions reach the model in both
classes. Do not type a secret into them: a question is also stored (see
"Notes, retention and backup"), and with the settings enabled the model
reads it.

#### Security key for suggested executions

Every execution or batch that was opened from an agent suggestion needs a
security-key touch, **also when the action is LOW**. NOS raises its risk
class to at least MEDIUM. The executor then asks for the approval of that
class (spec 05): a security-key assertion with user presence for each
execution or batch. The executor itself is unchanged; it only applies the
higher class that the server proposes.

NOS decides this on the server. An execution counts as suggested in two
ways:

1. The form carries a suggestion reference (`suggestion=<note>.<step>`
   from the card's button, sent back as a hidden field), and NOS finds it
   in its notes store. An unknown, expired or malformed reference is
   refused: the form page answers `404`, and a submitted execution with
   it answers `400`. It never falls back to an unmarked execution.
2. NOS checks every interactively created execution and batch member
   against its stored fix notes. If a stored note has a step of the same
   action family on the same host, the execution is marked, also when no
   reference was sent.

Consequences you will notice:

- A card that you **dismiss** still marks executions. Dismissing hides the
  card and changes nothing else.
- While a fix note for a host is stored (at most 30 days, see below), an
  admin who starts the same kind of action on that host **by hand** also
  needs the key. Nothing on the page says why, in this build: the
  operation page shows the executor's risk (at least MEDIUM for a
  suggested execution) and has no "From an agent suggestion" label. This
  is intended.
- A form opened from a card shows the banner "Opened from an agent
  suggestion. This execution needs a security-key touch." (German:
  "Aus einem Agenten-Vorschlag geöffnet. Diese Ausführung braucht eine
  Security-Key-Berührung."). A form you open by hand shows no banner.
- Schedules and read leases are not affected; the suggestion form offers
  no "schedule this".

Limit: the server decides the marking. A compromised NOS server can omit
it. It already can propose LOW work inside an open privileged session
(spec 05, `v23-05-07`), so the rule adds no new exposure. It protects
against a plausible suggestion and a routine click, not against a
compromised server. As for every browser approval, the authenticator
signs the challenge, not the form on the screen.

#### Notes, retention and backup

- Notes and questions are stored in their own SQLite file,
  `<data_dir>/opsnotes/notes.db`, in a directory with mode 0700. The
  directory is outside the `nebula backup` set.
- Retention: **30 days or 500 notes**, whichever comes first; the oldest
  are pruned first. At most 100 notes are accepted per UTC day.
- **Questions:** the Ops tab's question form stores one question of at
  most 2 KiB. At most 20 questions are open at once and 50 are asked per
  UTC day. An open question expires after 7 days. Questions are pruned
  with the same 30-day retention. An answer is an *answer* note and
  counts against the note limits. The question is answered once; if its
  answer note is pruned first, the question stays answered and shows no
  answer. With the settings disabled, as in a default install, no answer
  is produced (see "Status in this build").
- After a restore, no notes and no questions exist. The agent writes new
  notes on its next run, if the timer runs.
- Only admins see notes and questions. Every other user gets `404`.
- The audit log records each accepted or rejected note with its kind,
  reference, digest, length and SHA-256, never its text. It records each
  stored question with the user, length and a keyed digest, never its
  text. It also records each change of the settings.

#### Residual risk

The residual risk, as ADR 0016 states it:

> Residual risk: an admin follows a plausible but wrong suggestion, fills
> in the parameters and approves it with the key. The card reduces
> reading, not responsibility; the finding page and the cited section stay
> the authority.

Read the finding page and the cited section before you submit a
suggested form.

### 10.7 Help assistant

The help assistant answers questions about Nebula in the assistant panel.
It only advises: it cannot run anything, and it has no path to the
executor or the vault. Its settings are separate from the
vulnerability agent and the ops agent, with its own endpoint.

#### Enabling it

- **Off by default.** While it is off, Nebula makes no call to any
  model, and the panel offers the handbook search only.
- **Configured in `server.json`.** In this release the assistant is set
  in the `assistant` block of `/etc/nebula/server.json`
  ([6.1](#61-etcnebulaserverjson)):

  ```json
  "assistant": {
    "enabled": true,
    "url": "https://<lab-llm-host>:11434/v1",
    "model": "<model>",
    "allow_plain_http": false,
    "credential_ref": "<file name>",
    "source_addresses": ["<NOS address>"]
  }
  ```

  `enabled` is `false` by default; `credential_ref` and
  `source_addresses` (up to four) are optional.
- **Applies at start.** Nebula reads the block at start, so restart
  `nebula-server` after editing it. An invalid block stops
  `nebula-server` from starting, like any other configuration error. If
  only the credential file cannot be read, the assistant stays off;
  Nebula logs a fixed message and keeps running.
- **Settings page not mounted yet.** The settings section "Help
  assistant – LLM" (admin only, a fresh WebAuthn assertion for every
  save, an audit entry and the `assistant.settings_changed` notification,
  copy from the vulnerability agent) is in the code but not mounted in
  this release. Until it is, edit `server.json`.

#### LLM endpoint rules

- **Lab only.** The assistant connects through a dialer that allows lab
  addresses only. Use a model you run yourself, as for the vulnerability
  agent ([10.5](#105-vulnerability-agent)). The assistant has no
  fallback endpoint: enabled with no URL or no model is refused.
- **No redirects.** The client follows none.
- **No proxy variables.** `HTTP_PROXY`-style variables are ignored.
- **TLS, or explicit plain `http`.** TLS is verified. Plain `http` works
  only when you switch it on, and never together with a credential
  reference.
- **Credential.** The setting holds a reference (a plain file name, at
  most 64 bytes), not the secret itself. The secret is read from a file of
  that name in the `assistant-credentials` directory under the data
  directory.

#### What is sent to the model

Each question sends:

- the question text (at most 2 KiB),
- the documentation chunks that the handbook search finds for it, and
- earlier turns of the same conversation (see below).

Inventory facts are sent **only** when the user ticks the per-question
opt-in, and only for the hosts that user can see on the inventory page.

Never sent: secrets, vault contents, SSH credentials and their
fingerprints, the audit log, logs, vulnerability findings and traffic
flows. A question that contains a secret pattern (such as a PEM private
block, an `age` identity, a Nebula token or an `otpauth://` URL) is
refused before any model call.

#### Limits and storage

- 20 questions per hour per user, 1 in flight per user, 300 per day for
  the whole installation.
- Follow-up turns are kept in memory only: at most 6 turns, for at most
  30 minutes. They are cleared at logout and lost on restart.

#### Residual risk

Answers are generated by an LLM and can be wrong or misleading. The
panel flags every command: green (matches the documentation), amber
(check first) or red (not checked, do not run). Check each command
against the cited section before you run it. Red commands cannot be
copied; green and amber ones can. The flag reduces mistakes; it does not
replace reading.

## 11. Operating securely

- **Hardened mode** (`-hardened`, section 6.2): HIGH and CRITICAL
  operations, opening their stages, approving schedules and read leases
  and approving batch rollouts need the CLI on the machine (`nebula
  pending`, `nebula approve`, `nebula read-grant approve`, `nebula batch
  approve`), which shows what the executor will really run, not what the
  web server claims. `nebula approve` shows the Safety
  Scanner's findings and the script's first 40 lines (at most 4 KiB), not
  just its hash; `nebula batch approve` shows every member's hashes,
  parameters and scanner findings, and `nebula read-grant approve` the
  complete grant with each action's artifact and parameters hashes —
  neither of those two shows the script itself. Use it when the web server
  could be exposed to more than you.
- **Lock** when you leave (`nebula lock` or the dashboard). An unlocked
  executor holds keys and secrets in memory.
- **Who is admin** is decided by the executor's `-admin-users`, not by
  group membership alone: membership in `nebula-rpc` only lets a user
  reach the socket. Remove people from both when they leave, then restart
  the executor.
- **Keep the Nebula machine small**: no other services, no shared
  logins, SSH with keys only, automatic security updates, encrypted or no
  swap. Core dumps are disabled for the executor.
- **Never** put secrets on a command line, give the web server's port
  8080 to the network, trust a script you have not read, or add a module
  signer whose fingerprint you got on only one channel.
- **Offsite copies**: back up regularly (section 12) and copy the
  event list offsite (section 10.3). They make a rewrite by root on the
  Nebula machine visible afterwards.
- What Nebula protects against and what not:
  [`docs/threat-model.md`](../threat-model.md).

### 11.1 Locking, unlocking and restarting

`nebula lock` is the hard stop. It revokes every pending and approved
execution permit, discards the pending proposals (permits, pending schedule
and read grants, pending trust decisions), pauses all approved read grants,
wipes the SSH keys, locks the credential vault and resets the WebAuthn
registrar — in that order, so no run can be authorized between the
revocation and the key wipe. Execution IDs stay reserved, so a revoked
request cannot be re-bound to different content under the same ID.

A locked executor starts locked after a restart: the keys stay wiped until
you run `nebula unlock` locally, and no browser session can unlock it.
Approved grants and the run budgets already spent survive the restart and
the lock; only the pending proposals are discarded. Unlocking resumes any
still-valid lease without a browser session — but the time that passed
while paused still counts toward the grant's expiry, so a paused grant may
have already expired by the time you unlock.

Revoke needs no assertion and blocks every future run of that grant. A
read lease is revoked from the web page (*Revoke* on the lease page) or on
the executor host with `nebula read-grant revoke <id>` (the complete
lowercase grant id shown on the lease page). Both make the same executor
call with the same authorization and refuse an unknown, already revoked or
expired lease. (Previously the CLI had no lease revocation.) `nebula lock`
pauses every lease at once. `nebula schedule revoke <id>` revokes a
legacy `read-schedule-v1` schedule grant only, not a read lease. Locking and
revocation are serialized with dispatch, but neither undoes a remote
operation that has already been dispatched — already-dispatched work may
finish. Re-pinning a host, removing it, rotating a credential, withdrawing
trust, or raising the risk floor blocks the affected scope; a change of
identity or artifact version requires a replacement grant. Removing a
security key (WebAuthn credential) or a TOTP recovery login locks the
approval authority as `nebula lock` does, but not the SSH keys or the
vault: it revokes every execution permit, discards every pending proposal
and pauses every approved read grant — all of them, not only those the
key approved — until you review and unlock locally. (Previously this said
only the grants that use the credential are paused.)

## 12. Backup and restore

### 12.1 Set up once

On a machine you keep safe (not the Nebula machine):
`age-keygen -o nebula-backup.key`. Put the printed public key (`age1…`)
into `/etc/nebula/backup-recipients` on the Nebula machine (one recipient
per line; several are allowed). Keep `nebula-backup.key` offline, for
example in your password manager.

### 12.2 Back up

```
sudo nebula backup
```

It runs as root through `sudo` from an admin account (it reads the
server's data itself and asks the executor, as that admin, for its part)
and writes an age-encrypted archive to `~/nebula-backups/` of that admin
(`--out FILE` for another place) while everything keeps running. The
archive holds the inventory, history and configuration
(`server.json`, `backup-recipients`, the systemd drop-ins), the server
database (with execution logs and artifacts, so every backup is a full
one) and the executor's database and SSH key files, still protected by
their passphrase. It never holds the passphrases, decrypted keys,
plaintext secrets or the event key. Each database is copied consistently
and checked, and the archive is read back after writing.

The databases are streamed through the disk, not held in memory. One
database may have up to 8 GiB, a whole backup up to 16 GiB. While it runs,
`/var/tmp` needs free space for a copy of both databases,
`/var/lib/nebula/executor` for a copy of the executor's, and the target for
the archive. A restore needs the size of both databases once in `/var/tmp`
and once in `/var/lib/nebula`; the previous data is kept as well.

The upgrade from 0.9.0-beta.1 or older is a special case: the pre-upgrade
backup asks the executor that is still running, and that one sends at most
48 MiB. If your `executor.db` is larger, the backup stops with "executor.db
is too large"; take a snapshot of the machine and upgrade with
`NEBULA_SKIP_BACKUP=1`. Every later upgrade makes its backup itself.

Copy the archives off the machine, for example with
`restic backup ~/nebula-backups`. `--no-encrypt` writes an unencrypted
archive (you type `unencrypted` to confirm): it has no integrity
protection of its own (its checksums live inside it), so store and move
it only together with a checksum you keep elsewhere.

### 12.3 Restore

On the same machine, or on a new one after `install.sh` (same
`--admin-users` and `--rp-id`):

```
sudo nebula restore --identity nebula-backup.key FILE
```

It shows when, where and by which version the backup was made, checks the
manifest, every checksum and the schema versions before anything changes
(a backup from a newer Nebula is refused), and asks you to type
`restore`. A backup made on another machine also asks for that machine's
name (or `unknown` if the backup names none). It then stops the services,
moves the current data aside (kept as `*.pre-restore-<time>`), puts the
backup's data in place and starts the services locked. The backup's
configuration is written to `/etc/nebula/from-backup-<time>/` for you to
compare; it is not applied. Finish with `nebula unlock` (the keys need
their passphrase) and check `nebula status` and `nebula events verify`.

### 12.4 Container installs

Back up the volumes with the stack stopped and encrypt them on the way
out, because a volume copy holds everything the executor has, including
its event key. Streaming each volume straight into `age` leaves no
unencrypted copy on disk:

```
cd deploy/container
docker compose stop
for v in executor-data server-data; do
  docker run --rm -v nebula_$v:/v:ro debian:12-slim tar -C /v -cz . \
    | age -r age1… -o nebula-$v-$(date +%F).tar.gz.age
done
docker compose start          # then unlock again
```

To restore, stop the stack and stream each archive back into its empty
volume, then start the stack and unlock:

```
age -d -i nebula-backup.key nebula-executor-data-<date>.tar.gz.age \
  | docker run --rm -i -v nebula_executor-data:/v debian:12-slim tar -C /v -xpz
```

## 13. Upgrades

There is no self-updater; every upgrade is a step you take. Migrations
run when the new version starts, forward only, each in a transaction (a
failure rolls back and stops the start). There is no automatic downgrade:
the backup before the upgrade is the way back. Read the release notes
first.

**Tarball:** extract the new tarball and run
`sudo ./deploy/install.sh --admin-users … --rp-id …` from it, as an
admin user through `sudo`. It makes a backup with the new CLI first and
stops without changing anything if it cannot make one (no backup
recipients, no `sudo` from an admin, an executor older than backups) or
if the backup fails. `NEBULA_SKIP_BACKUP=1` upgrades without a backup.
Then it replaces the binaries and the unit files you did not edit, and
restarts the server and the executor when their binaries, units or drop-ins
changed. Other running services, `nebula-pve-collector` among them, restart
only when their unit changed. Run `nebula unlock`.

Unit files follow these rules on every run. `install.sh` records the
checksum of each shipped unit it installs in `/var/lib/nebula/units.sha256`
and compares the file in `/etc/systemd/system` with it:

| The unit file | What happens |
| --- | --- |
| does not exist | The shipped version is installed |
| still has the recorded checksum | Replaced by the shipped version, so shipped fixes arrive |
| has any other content, or is a symlink (for example from `systemctl mask`) | Kept, with a warning and a `diff -u` command that compares it with the shipped version |

A masked unit stays masked: `install.sh` warns, does not enable, start or
restart it, and carries on with the other units. `systemctl unmask` and
another run of `install.sh` bring it back. The same goes for a path or timer
unit whose target is masked, for example `nebula-discovery.path` and
`nebula-discovery.timer` when `nebula-discovery.service` is masked, because
systemd refuses to start them.

If an install stops halfway, `/var/lib/nebula/units.pending` keeps the shipped
versions it wrote. The next run, also from a newer tarball, treats them as
unedited and makes the restarts that were still due, then removes the file.

An edited unit does not get shipped fixes: check the warning after each
upgrade. To take the shipped version, remove the file and run `install.sh`
again. Changes in a drop-in (`systemctl edit nebula-server`) avoid this
altogether, because the unit file itself stays unedited. The executor flags
have their own drop-in (section 6.2).

A host installed before `units.sha256` existed has no recorded checksums.
There a unit counts as unedited if it matches a version Nebula shipped
earlier; any other content is treated as edited and kept. A file you changed
back to exactly such a version is therefore replaced on that first upgrade.

**Debian package:** `apt upgrade` installs the new version but never
restarts the services: the backup needs your `sudo`, which the package
manager does not have. The old version keeps running until you do both
steps yourself:

```
sudo nebula backup && sudo systemctl restart nebula-executor nebula-server
nebula unlock
```

On a host where `install.sh` has run, the upgrade also rewrites the server
drop-in `nebula-server.service.d/20-discovery.conf` to the version `install.sh`
writes, and looks after the PVE spool directories: it creates `results/`,
`guestnet/`, `requests/` and `live/` below `/var/lib/nebula/pve` if they are
missing, and changes the mode of an existing one that deviates back to its
documented mode (2770, `live/` 2750; section 17.1). A directory that already
has the right mode stays untouched, and `pve/` itself is only created if it is
missing. The mode repair happens during the upgrade; the drop-in applies at
the restart above, so you do not need to run `install.sh` for it. Only if the
upgrade warns that it could not update the drop-in, run
`install.sh --from-package` with your `--admin-users` and `--rp-id`. The
restart above does not include the collector; a new `nebula-pve-collector`
binary runs after `sudo systemctl restart nebula-pve-collector`. The executor
drop-in `10-local.conf` holds your
own values and stays as it is; keep local changes to it in `20-local.conf`
(section 6.2), and to the server in a drop-in of your own, because
`20-discovery.conf` is rewritten.

**Containers:** build or pull the new image, back up the volumes
(section 12.4), set `NEBULA_IMAGE` in `.env` to the new tag,
`docker compose up -d`, then unlock.

After any upgrade: `nebula status`, `nebula events verify`, and trust the
built-in actions again if their versions changed: all at once with
`nebula artifact trust-builtins` (section 8.2), or one action at a time
with `nebula artifact trust` (section 8.1). Both write the same per-action
trust the risk decision reads; the web banner shows the executor's
verdict afterwards. In hardened mode the whole upgrade is a CLI
walkthrough on the executor host:

```
sudo nebula backup
sudo systemctl restart nebula-executor nebula-server
nebula unlock
nebula artifact trust-builtins   # section 8.2: review, retain/retire, confirm the digest
nebula artifact list
nebula status && nebula events verify
```

`trust-builtins` runs as your admin user; the executor reads its
configured release bundle and commits (section 8.2). It shows every
changed built-in and needs one digest-bound confirmation; unchanged
actions need none. Trusting an action at its
declared risk does not change how its runs are approved — a HIGH or
CRITICAL built-in still needs the per-run approval (section 8.1).

## 14. Monitoring and logs

- **Services:** `systemctl status nebula-executor nebula-server
  nebula-discovery.path nebula-discovery.timer`.
- **Logs:** the services log JSON to the journal:
  `journalctl -u nebula-executor -u nebula-server -u nebula-discovery`.
  Audit lines have `"msg":"audit"` and a `kind` (for example
  `run_finished`, `unlocked`, `store_error`); host output and secret
  values never appear in logs.
- **State:** `nebula status` (locked or unlocked, keys, session, mode,
  permits, vault).
- **From outside:** the read-only API (section 10.2) and notifications
  (section 10.1); an executor found locked after a restart is notified.
- **Disk:** `/var/lib/nebula/server` grows with execution logs and
  history; keep an eye on it and on the backup archives.

## 15. Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `nebula: … permission denied` on the socket, or `peercred: peer UID holds no role` | Your login is not in `nebula-rpc` yet (log out and in) or not in `-admin-users`. Check `id` and the executor drop-ins. |
| `nebula: this needs a terminal` | `unlock` and other passphrase prompts read from the terminal, never from a pipe; in containers use `docker compose exec` without `-T`. |
| Executor does not start: `-admin-users is required`, `root cannot be an admin user`, `admin user … must not be the server user` | Fix the admin list and run `install.sh` again (or your `20-local.conf`). |
| Executor does not start: `executor.db is missing but executor.db.installed says one existed` | The database was deleted. Restore a backup (`sudo nebula restore`). Only to start empty on purpose (counters and spent execution IDs restart), remove the marker file named in the message. |
| `keyring: … is not passphrase-protected` / `has mode …` / `is owned by uid …` / wrong passphrase | See section 3.4: OpenSSH format with a passphrase, 0600, owned by the executor user, one passphrase for all key files. |
| Server does not start: `serverconfig: invalid config: …` | The message lists every problem: lowercase `https://` origin without a path, absolute paths, `allow_remote_listen` for a non-loopback `listen`, notification values, unknown keys. |
| Server does not start: `… contains notification secrets and is readable or writable by others` | `sudo chmod o-rwx /etc/nebula/server.json`. |
| Login or approval fails in the browser | You do not use `https://<rp-id>` exactly, or the proxy changes the `Host`/`Origin`. The RP ID and `public_origin` must match the address in the browser. |
| `vault_locked` when planning a runbook with secrets | `nebula unlock` (the vault opens with the keys). |
| `secret_unavailable: no vault secret …` | `nebula secret list`; set the secret or choose another one. |
| A schedule is refused | Only actions the executor rates LOW on every host: trust the built-in as LOW and record the host's criticality (section 9.4). |
| Discovery shows as not installed | `discovery_dir` missing or wrong, or the spool directories are absent; run `install.sh` again. |
| Discovery scans fail: `nmap is not installed (install the nmap package on the Nebula machine)` | `sudo apt install nmap`. |
| Scan results never arrive | The spool directories must be mode 2750 (`jobs/` `nebula-server:nebula-discovery`, `results/` the reverse); `install.sh` sets that. Check `systemctl status nebula-discovery.path`. |
| `install.sh`: no pre-upgrade backup was made | Add a recipient to `/etc/nebula/backup-recipients` and run it through `sudo` from an admin account, or use `NEBULA_SKIP_BACKUP=1` knowingly. |
| `nebula backup`: `run this with sudo` | Run `sudo nebula backup` from your admin login (not from a root shell). |
| Restore refuses: schema newer than this binary | The backup comes from a newer Nebula; install that version first. |
| Batch member refused: `batch_host_busy` for a long time, or a host listed as expired by `nebula-executor batch-holds list` | A batch run may still be running there, or its hold expired; see "Held batch targets" in section 9.2. |
| Batch member refused: `batch_hold_store_unavailable` | The executor cannot write `batch-held-targets.json` (disk full, permissions) or cannot read it; see the executor log. The server offers the member again for a while. |
| Operation result `precheck_failed` | Nothing ran. The reason is on the page: disk space, `dpkg` state, apt lock held (another apt run), read-only disk. |
| Result `network_unreachable` | No endpoint answered; nothing was sent. Check the endpoints and the host's firewall; `nebula host test`. |
| Result `host_not_returned` | The host did not come back within 20 minutes after a reboot; check its console. |
| Host blocked after a host-key change | Section 7.3; never re-pin without comparing on the console. |
| Docker actions say the host has no Docker, or fail with permissions | Docker missing, or the SSH user is neither in the `docker` group nor allowed `sudo -n`. |
| Container: `required variable NEBULA_RP_ID is missing a value` | Create `.env` next to `compose.yaml` (section 3.3). |

## 16. Uninstalling

**Tarball install:** `sudo ./deploy/uninstall.sh` from the tarball stops
and removes the units, the drop-ins written by `install.sh` and the
binaries. It keeps the users, the group, `/var/lib/nebula` and
`/etc/nebula`. Make a backup first if you want to keep anything; then,
for a clean slate:

```
sudo rm -rf /var/lib/nebula /etc/nebula
sudo userdel nebula-server; sudo userdel nebula-executor; sudo userdel nebula-discovery
sudo groupdel nebula-rpc
```

**Package:** `sudo apt remove nebula-operation-station` stops and
disables the units and keeps data, configuration and users; remove them
as above.

**Containers:** `docker compose down` keeps the volumes;
`docker compose down -v` deletes them, with every key and all data.

**Managed hosts:** to release a host, remove the `nebula` user's key line
from `~nebula/.ssh/authorized_keys` (or the user: `userdel -r nebula`),
`/etc/sudoers.d/nebula`, `/etc/tmpfiles.d/nebula.conf` and
`/var/lib/nebula/jobs`, then `nebula host unpin HOST` and
`nebula host clear HOST` on the Nebula machine.

## 17. Reference

### 17.1 Users, files and directories

| Path | Owner, mode | Content |
| --- | --- | --- |
| `/usr/bin/nebula`, `nebula-server`, `nebula-executor`, `nebula-discovery`, `nebula-pve-collector` | root, 0755 | The binaries |
| `/etc/systemd/system/nebula-*.service`, `nebula-discovery.path`, `.timer` | root, 0644 | Units (package: `/lib/systemd/system/`) |
| `/etc/systemd/system/nebula-executor.service.d/10-local.conf` | root, 0644 | Executor flags, rewritten by `install.sh` |
| `/etc/systemd/system/nebula-executor.service.d/20-local.conf` | root, 0644 | Your own executor flags (optional) |
| `/etc/systemd/system/nebula-server.service.d/20-discovery.conf` | root, 0644 | Lets the server write the job spool and `pve/requests/`, and unlink in `pve/results/` and `pve/guestnet/` |
| `/var/lib/nebula/units.sha256` | root, 0644 | Checksums of the shipped units `install.sh` installed (section 13; not used by the package) |
| `/etc/nebula/server.json` | `root:nebula-server`, 0640 | Server configuration |
| `/etc/nebula/backup-recipients` | root | age recipients for backups |
| `/var/lib/nebula/executor/` | `nebula-executor`, 0700 | `executor.db` (permits, pins, counters, vault, events), `executor.db.installed`, `events.key`, `keys/<ref>.key` |
| `/var/lib/nebula/server/` | `nebula-server`, 0750 | `server.db` (inventory, operations, logs, runbooks, modules, IPAM, audit) |
| `/var/lib/nebula/discovery/jobs/` | `nebula-server:nebula-discovery`, 2750 | Queued scans |
| `/var/lib/nebula/discovery/results/` | `nebula-discovery:nebula-server`, 2750 | Scan results |
| `/var/lib/nebula/pve/` | `nebula-pve-collector:nebula-rpc`, 2750 | PVE spool root (`pve_spool_dir`; the server only reads it) |
| `/var/lib/nebula/pve/results/`, `guestnet/` | `nebula-pve-collector:nebula-rpc`, 2770 | Observations and guest NIC records (collector writes, server imports and unlinks) |
| `/var/lib/nebula/pve/requests/` | `nebula-pve-collector:nebula-rpc`, 2770 | Live want-list `live.json` (server writes, collector reads; section 9.4) |
| `/var/lib/nebula/pve/live/` | `nebula-pve-collector:nebula-rpc`, 2750 | Live samples `<remote>.json` (collector writes, server reads) |
| `/run/nebula/executor.sock` | `nebula-executor:nebula-rpc`, 0660 | The executor's socket |
| `~<admin>/nebula-backups/` | the admin | Backup archives |

On a managed host: the `nebula` user with its `authorized_keys`,
`/etc/sudoers.d/nebula`, `/etc/tmpfiles.d/nebula.conf`, job directories
in `/var/lib/nebula/jobs/` and run directories (with secrets) in
`/run/nebula/`.

### 17.2 The `nebula` CLI

Run as an admin user on the Nebula machine (`nebula` without a command prints the same list); `backup` and `restore` need `sudo` instead:

| Command | Purpose |
| --- | --- |
| `status`, `unlock`, `lock` | Executor state; decrypt or wipe keys and vault |
| `pending`, `approve <digest>`, `approve --stage N <digest>`, `approve --skip HOST <digest>` | Hardened path: approvals, rollout stages, skipping a host |
| `batch review \| approve \| stage N \| skip MEMBER <digest>` | Batch rollouts: review the plan, approve all (rejects CRITICAL members), open a stage, skip a member |
| `schedule pending \| approve <digest> \| list \| revoke <id>` | Scheduled checks (legacy `read-schedule-v1`, section 9.4) |
| `read-grant pending \| approve <digest> \| revoke <id>` | Read leases (section 9.4); hardened approval, full digest; revoke like the web lease page |
| `artifact trust --action ID --version X.Y.Z --risk LEVEL [--label TEXT] FILE`, `artifact untrust …`, `artifact list` | Trusted scripts |
| `artifact trust-builtins [--yes-digest DIGEST [--pin name@ver] [--retire name@ver]]` | Review the executor's configured release bundle and trust all its changed built-ins at once, exactly like `artifact trust`; retiring an old version revokes its trust (section 8.2) |
| `artifact unpin MODULE@VERSION` | Clear a pin saved by `trust-builtins --pin`; deletes nothing, normal retention applies again (section 8.2) |
| `signer add --name NAME FILE \| list \| remove SHA256:…`, `module confirm-signer MODULE SHA256:…` | Module signers |
| `module pack [--archive OUT.tar.gz] DIR` | Build a module (author side; no executor needed) |
| `backup [--out FILE] [--full] [--no-encrypt] [--pre-upgrade]`, `restore [--identity FILE] ARCHIVE` | With `sudo`; section 12 (`--full` only labels the archive, every backup is full; `--pre-upgrade` asks nothing and exits 3 when it makes no backup) |
| `events [--after N] [--limit N] [--json] \| key \| verify` | Signed event chain |
| `host enroll-script \| probe \| pin \| unpin \| keys \| test \| criticality \| clear \| list` | Enrollment, pins, criticality |
| `webauthn code \| list \| remove ID` | Security keys |
| `totp setup \| status \| remove \| finish-recovery` | TOTP recovery |
| `vault init \| status`, `secret set ID \| list \| rm ID` | Vault secrets |
| `version` | Version |

### 17.3 Risk classes

| Class | Approval |
| --- | --- |
| LOW | Within an open privileged session, issued automatically and logged; can be scheduled |
| MEDIUM | Security key per operation (user presence) |
| HIGH | Security key with user verification per operation (and per stage); hardened mode: only `nebula approve` |
| CRITICAL | As HIGH, plus typing the number of targets; hardened mode: only `nebula approve` |

The executor takes the highest of: the declared risk of a trusted script
(untrusted: at least HIGH), the Safety Scanner's findings, the host's
criticality on the executor (unrecorded hosts count as HIGH) and MEDIUM
for any run with secrets.

## 18. Limits you should know

- The security key signs a challenge, not the text you read in the
  browser. A fully compromised web server could show one operation and
  propose another; `nebula approve` on the machine shows what the executor
  will really run. See [`docs/threat-model.md`](../threat-model.md).
- While unlocked, keys and secrets are in the executor's memory. Root on
  the Nebula machine can take them and rewrite the event chain; offsite
  copies make that visible afterwards.
- On an attached timeout, a remote process can outlive the closed session
  (OpenSSH may ignore the signal); long work belongs in a durable job.
- Known gaps and their state: [`docs/implementation/m0.md`](../implementation/m0.md).
