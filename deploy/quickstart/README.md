# Quick start (lab)

Two scripts set up a Nebula lab from a git checkout. Everything else is in
the [handbook](../../docs/admin/guide.md); this is the short path.

## What you need

| Machine | System | Size |
| --- | --- | --- |
| Nebula machine | Debian 12, Ubuntu 22.04 or 24.04 with systemd, nothing else on it | 2 CPU, 4 GB RAM, 32 GB disk; no swap or encrypted swap |
| Each managed host | Debian 12, Ubuntu 22.04/24.04 or Proxmox VE | 1 CPU, 1–2 GB RAM, 16 GB disk |

Plus a normal login (your admin account, not root) with `sudo` on the
Nebula machine, the full host name (FQDN) you will open the web UI under
(for example `nebula.lab.example.org`, not just the machine's short name)
and a FIDO2 security key, better two. That name is the `--rp-id`: the
security keys are bound to it and work only at exactly
`https://<that name>/`.

## 1. The Nebula machine

Logged in as your admin account:

```
sudo apt install -y git
git clone https://github.com/nebula-operation-station/nebula-operation-station.git
cd nebula-operation-station
sudo ./deploy/quickstart/setup-nebula.sh --rp-id nebula.lab.example.org
```

The script asks for one thing, three times: the **passphrase of the SSH
key** Nebula uses for your hosts (twice when the key is created, once to
unlock Nebula; choose a long one and store it in your password manager,
you type it after every reboot). Everything else runs by
itself:

1. checks CPU, RAM, disk and swap (warnings only);
2. installs nmap, age, Caddy, git, make, curl, openssl, python3,
   ca-certificates and the OpenSSH client;
3. installs Go from go.dev (checksum verified) if it is missing or too old;
4. builds Nebula and runs `deploy/install.sh` (users, directories,
   systemd units, `/etc/nebula/server.json`);
5. creates the backup key `~/nebula-backup.key` and
   `/etc/nebula/backup-recipients`;
6. creates the SSH key for managed hosts;
7. sets up Caddy in front of the web UI, with an internal certificate
   authority (default) or with your own certificate (`--tls-cert`, see
   below); with the internal CA it copies the root certificate to
   `~/nebula-root-ca.crt` (only over the Caddyfile of the Debian/Ubuntu
   package; a Caddyfile with your own sites makes it stop: add the site
   yourself and use `--no-caddy`);
8. unlocks Nebula, writes `~/enroll.sh` for your hosts and prints the
   one-time code for your first security key.

At the end it prints what is left, in this order:

1. Make `nebula.lab.example.org` resolve to the Nebula machine (DNS, or a
   hosts entry on your computer).
2. Import `~/nebula-root-ca.crt` as a trusted root certificate on your
   computer, after comparing the fingerprint the script printed. (With your
   own certificate there is nothing to import: your computer must trust the
   CA that issued it.)
3. Open `https://nebula.lab.example.org/setup`, enter the code, register
   your security key (then the backup key).
4. Copy `~/nebula-backup.key` into your password manager and delete it on
   the machine (`shred -u ~/nebula-backup.key`). Without it no backup can
   be restored.

Options: `--admin-users a,b` (default: you), `--backup-recipient age1…`
(use a key you already have; only on the first run), `--tls-cert FILE`
and `--tls-key FILE` (your own certificate, see below; only together),
`--tls-internal` (back to the internal CA), `--no-caddy` (your own reverse
proxy), `--no-unlock`. Keep the same `--rp-id` on every run: the script
refuses another one (it compares with `server.json` and with the
executor), because the security keys are bound to it.

### Your own certificate (for example a wildcard)

If the web UI should use a certificate you already have, for example a
wildcard certificate for `*.example.org`, instead of the internal CA, pass
the full chain (the server certificate first, then the intermediate
certificates) and its **unencrypted** private key:

```
sudo ./deploy/quickstart/setup-nebula.sh --rp-id nebula.lab.example.org \
  --tls-cert /path/to/fullchain.pem --tls-key /path/to/privkey.pem
```

Before anything on the machine changes, the script checks:

- both files are readable regular files;
- the certificate file holds only `CERTIFICATE` blocks: a bundle that also
  contains the private key (or any other PEM block) is refused, because
  `fullchain.pem` is world-readable; give the key only with `--tls-key`;
- the certificate has a DNS name (subjectAltName) that covers the
  `--rp-id`; a wildcard covers one label only (`*.lab.example.org` covers
  `nebula.lab.example.org`, not `a.b.lab.example.org`);
- the private key belongs to the certificate;
- the certificate is valid for at least 7 more days.

If one check fails, the script stops and names the file and the reason. It
never prints key material. The key is copied only to `/etc/caddy/tls/`.

The copies go to `/etc/caddy/tls/`: `fullchain.pem` (mode 0644) and
`privkey.pem` (mode 0640, group `caddy`, so only root and Caddy can read it).
The Caddy site then says `tls /etc/caddy/tls/fullchain.pem
/etc/caddy/tls/privkey.pem` where the internal CA would be `tls internal`.
In this mode no root certificate is exported.

**Passkeys and security keys keep working.** The RP name (the `--rp-id`)
does not change, so the keys registered under it stay valid. Only the
certificate changes.

**Renewal:** run the same command with the new files. The script checks
the new pair first, replaces the copies and restarts Caddy. Without the
options, a run keeps your certificate and does not touch the copies. If you
replace the two files by hand instead, keep the modes (`install -m 0644
-o root -g caddy …` for the certificate, `install -m 0640 -o root -g caddy …`
for the key) and then run `sudo systemctl reload caddy`. Hand replacement
skips the checks above, so the script is the safer way.

**Back to the internal CA:** `sudo ./deploy/quickstart/setup-nebula.sh
--rp-id nebula.lab.example.org --tls-internal`. The run switches the Caddy
site back to `tls internal`, restarts Caddy and exports the root certificate
to `~/nebula-root-ca.crt` again (import it, as in step 2 above). The files in
`/etc/caddy/tls/` stay; remove them with `sudo rm -r /etc/caddy/tls` if you
do not need them.

## 2. Each managed host

Copy two files from the Nebula machine to the host and run one command
there:

```
scp ~/enroll.sh nebula-operation-station/deploy/quickstart/prepare-target.sh USER@HOST:
ssh -t USER@HOST sudo ./prepare-target.sh --nebula-ip NEBULA-IP --enroll enroll.sh
```

(`USER` is any account on the host that may use `sudo`.) Running it again
is harmless.

`NEBULA-IP` is an address or a range (at most /8, or /16 for IPv6); several
separated by commas. It installs OpenSSH, sudo and curl, lets the Nebula
machine past fail2ban (if it runs; a `jail.d/nebula.local` you edited
yourself stays as it is), runs the enrollment script (which also lets the
`nebula` user past `AllowUsers`/`AllowGroups` in sshd, if those are used) and prints the host's SSH key
fingerprints. Then in the web UI: **Inventory** → add the host →
**Enroll hosts** → **Read host keys**, compare the fingerprints, pin.

## Later

| When | What |
| --- | --- |
| After every reboot of the Nebula machine | `nebula unlock` |
| Renew your own certificate | new files: the same setup-nebula.sh command with `--tls-cert` and `--tls-key` (see above) |
| Back to the internal CA | the same command with `--tls-internal` |
| Upgrade | `git checkout main && git pull`, then `sudo ./deploy/quickstart/setup-nebula.sh --rp-id …` again (it backs up first) |
| Backup | `sudo nebula backup`, copy `~/nebula-backups/` off the machine |
| Anything else | [handbook](../../docs/admin/guide.md) |

The source install creates an empty `/usr/share/nebula/release` (root:root
0755). Without the three signed release attachments the web banner
“Built-in trust status is unreachable” is expected; the directory alone
provides no provenance. See admin guide section 8.2 for provisioning a
matching release bundle, including `NEBULA_RELEASE_BUNDLE_DIR`. Quickstart
never downloads or signs a bundle.
