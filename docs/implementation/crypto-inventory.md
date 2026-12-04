# Cryptographic inventory

Status: inventory by Claude, 2026-12-04, at commit `82210d49` of `main`.
Maintainer request (Axel, 2026-12-04) after the NSA advisory of
2026-12-02 on accelerated post-quantum (PQ) migration. Documentation only:
this file records what the code does today and decides nothing.

## Basis

- `go.mod`: `go 1.26.0`, no `toolchain` line, no `godebug` block, and no
  `//go:debug` directive anywhere in the tree. The `go` line fixes the
  GODEBUG defaults of every binary, so the Go 1.26 defaults apply
  regardless of the newer toolchain used to build (development uses 1.27).
- Cryptographic modules from `go.mod`: `golang.org/x/crypto v0.59.0`,
  `filippo.io/age v1.3.2`, `github.com/go-webauthn/webauthn v0.18.2`,
  `github.com/ProtonMail/go-crypto v1.5.2`. Everything else is the Go
  standard library (`crypto/*`).
- **TLS key exchange default (Go 1.26, `CurvePreferences` unset).** The
  client offers, in this order: `X25519MLKEM768`, `SecP256r1MLKEM768`,
  `SecP384r1MLKEM1024` (hybrid ML-KEM, GODEBUG `tlsmlkem` since Go 1.24 and
  `tlssecpmlkem` since Go 1.26, both on by default), then `X25519`, P-256,
  P-384, P-521. The hybrid groups exist only in TLS 1.3. With TLS 1.2,
  which every client below still allows (`MinVersion: tls.VersionTLS12`),
  and with a TLS 1.3 server that does not support a hybrid group, the key
  exchange is classical (ECDHE).
- **SSH key exchange default (`x/crypto v0.59.0`, `KeyExchanges` unset).**
  The client offers, in this order: `mlkem768x25519-sha256`,
  `curve25519-sha256` (and `curve25519-sha256@libssh.org`),
  `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521`,
  `diffie-hellman-group14-sha256`, `diffie-hellman-group14-sha1`.
  `sntrup761x25519-sha512` is not implemented. The PQ hybrid is used only
  when the server offers `mlkem768x25519-sha256` (OpenSSH 9.9 or later);
  otherwise the exchange is classical. `Ciphers` and `MACs` are unset too:
  default ciphers AES-128/256-GCM, ChaCha20-Poly1305, AES-128/192/256-CTR;
  default MACs HMAC-SHA-256/512 (ETM and plain), `hmac-sha1`,
  `hmac-sha1-96`.
- The `nebula-server` ↔ `nebula-executor` gRPC link uses a Unix socket with
  `SO_PEERCRED` (`internal/peercred`); it carries no cryptography and is
  not listed below.

## Reading the table

- **Kind** separates the two PQ threats:
  - *Key exchange*: recorded traffic or ciphertext can be decrypted later
    by a quantum computer (harvest now, decrypt later). Already exposed
    today if the exchange is classical.
  - *Signature*: a forgery needs a quantum computer at the time of the
    attack (or before the signature is checked). No retroactive exposure,
    but long-lived trust anchors must be replaced before such a computer
    exists.
  - *Symmetric* / *Hash*: at 256-bit keys or digests not PQ-critical
    (Grover halves the security level at most).
- **PQ today**: `hybrid` (classical + ML-KEM, PQ-safe if either holds),
  `hybrid if peer` (offered by NOS, used only if the peer supports it),
  `classical` (broken by a cryptographically relevant quantum computer),
  `n/a` (symmetric or hash at ≥ 256 bit),
  `n/a, < 256 bit` (symmetric, hash or short code below 256 bit; Grover at
  most halves the security level; the row states the parameters and what
  an attacker would need, without a judgement).
- **Peer** is who provides the other end: *NOS* (NOS code or NOS project
  keys), *operator* (software or keys the operator runs or chooses),
  *third party* (an external service or device NOS does not control).

## 1. TLS

All clients below leave `CurvePreferences`, `CipherSuites` and
`MaxVersion` unset, so the TLS key exchange default above applies to every
one. A client without an explicit `tls.Config` (the notification client)
uses the Go default, whose client minimum is also TLS 1.2. Server
authentication is classical in every case (X.509 with RSA or
ECDSA, chosen by the peer). How much a recorded session exposes to harvest
now, decrypt later depends on what it carries; each row names the
credentials sent over it.

| Location | Purpose | Algorithms and parameters | Kind | PQ today | Peer |
|---|---|---|---|---|---|
| Reverse proxy in front of `nebula-server` (`deploy/quickstart/`: Caddy) | Browser, agents and API reach the web UI; `nebula-server` itself terminates no TLS (no `crypto/tls` server in the tree) | Proxy configuration; quickstart uses a Caddy internal CA or an operator certificate. Carries the web session token (cookie `__Host-nebula_session`, 32 random bytes; `internal/web/auth/auth.go` `setCookie` line ~198, `internal/web/auth/session.go` line ~24; idle timeout 24 h, absolute 14 days, lines ~20–21); the WebAuthn ceremonies the server relays to the executor: login options and assertion (`/login/begin`, `/login/finish`, `auth.go` lines ~247–290), registration with the one-time code from `nebula webauthn code`, creation options and attestation (`/setup/begin`, `/setup/finish`, `auth.go` lines ~324–376), privileged-session assertion (`internal/web/auth/privileged.go` lines ~23–45) and approval assertions (`SubmitAssertion`, e.g. `internal/web/ui/deploy.go` line ~1465); the 6-digit TOTP recovery code (`/login/recovery`, `auth.go` line ~295); operation secrets typed into the UI (`secrets`, `internal/web/ui/operations.go` line ~764); the one-step enrollment offer ID, a capability for one download (ADR 0013 D2, line ~278), shown to the browser in the host command (`internal/web/ui/enroll_onestep_command.go` lines ~55–77) and sent by the enrolling host as `https://<origin>/enroll/<offerID>` (unauthenticated route, `internal/web/enroll/enroll.go` lines ~3–10; the dialog's own routes carry only the offer ID's SHA-256, `internal/web/ui/enroll_onestep.go` line ~470); the enrollment script this route or the browser download fallback (`enroll_onestep.go` lines ~590–607) releases, which for a NetBird offer carries the NetBird setup key (ADR 0013 line ~586; `internal/enrollscript/netbird.go` line ~201; read from the executor vault at download, `internal/executor/enroll_offer.go` lines ~562–565; the web dialog does not create NetBird offers yet, `enroll_onestep.go` line ~379); and the agents' bearer tokens of the rows below (checked in `internal/web/api/api.go` line ~106, `ops.go` line ~222, `vuln.go` line ~175). The TOTP enrollment secret and its `otpauth://` URI do not cross this row: `nebula totp setup` prints them on the executor host (`cmd/nebula/totp.go` line ~63; executor RPC over the Unix socket) | Key exchange + signature (certificate) | Depends on the proxy and its TLS library; outside this repository | Operator |
| `internal/opsagent/nosclient/client.go` | Ops agent → NOS (through the proxy) | `MinVersion` TLS 1.2, `CurvePreferences` unset, `RootCAs` from the configured CA file or system pool. Carries the agent's bearer token (`Authorization: Bearer`, line ~402) | Key exchange | hybrid if peer (TLS 1.3) | Operator (proxy) |
| `internal/vulnagent/nosclient/client.go` | Vulnerability agent → NOS | `MinVersion` TLS 1.2, `CurvePreferences` unset, pinned CA file or system pool; `InsecureSkipVerify` never set. Carries the agent's bearer token (line ~405) | Key exchange | hybrid if peer (TLS 1.3) | Operator (proxy) |
| `internal/vulnagent/run/agentcfg.go` | Vulnerability agent reads its settings from NOS | `MinVersion` TLS 1.2, `CurvePreferences` unset, optional CA file. Carries the agent's bearer token (line ~168) | Key exchange | hybrid if peer (TLS 1.3) | Operator (proxy) |
| `internal/llmclient/client.go` | Help assistant → configured LLM endpoint | `MinVersion` TLS 1.2, `CurvePreferences` unset, `RootCAs` from options (both transport paths, lines ~290 and ~300). Carries the LLM API key (bearer token from the credential file, `readAPIKey`) and the assistant questions | Key exchange | hybrid if peer (TLS 1.3) | Operator-chosen endpoint (often third party) |
| `internal/iconfetch/client.go` | Fetch service icons | `MinVersion` TLS 1.2, `CurvePreferences` unset; no credentials | Key exchange | hybrid if peer (TLS 1.3) | Third party |
| `internal/registrymeta/client.go`, `internal/registrymeta/private.go`, `internal/executor/registry_private.go` | Container registry metadata | `MinVersion` TLS 1.2, `CurvePreferences` unset, `RootCAs` system pool or, for a private registry, an administrator-supplied CA bundle (`ca_pem`, at most 32 KiB). Public registries: anonymous. Private registries: Basic credentials or a personal access token from the executor vault (`registry.<id>.cred`), sent to the registry or its approved token realm, plus the bearer token obtained there | Key exchange | hybrid if peer (TLS 1.3) | Third party (public registries); operator (private registries, often operator-run) |
| `internal/registrypull/transport.go`, `internal/registrypull/pull.go` | Container image pull | `MinVersion` TLS 1.2, `CurvePreferences` unset, `RootCAs` as above. Private registries: the vault credential from `registrymeta` (no `Authorization` header to blob redirect endpoints) | Key exchange | hybrid if peer (TLS 1.3) | Third party (public registries); operator (private registries) |
| `internal/vulnfeed/fetch.go` | Vulnerability feed download | `MinVersion` TLS 1.2, `CurvePreferences` unset; no credentials | Key exchange | hybrid if peer (TLS 1.3) | Third party |
| `internal/pvetransport/tls.go` (`Trust.TLSConfig`, used by `pvetransport/client.go`, `internal/executor/pve_read.go` through `NewRoundTripper`, and `internal/panapi`) | Proxmox VE API; firewall API (`panapi`) | `MinVersion` TLS 1.2, `CurvePreferences` unset; `InsecureSkipVerify` with verification only in `VerifyPeerCertificate` against a pin: SHA-256 of the leaf or of the pinned CA certificate. Carries the PVE API token from the executor vault (`Authorization: PVEAPIToken=…`, `pve_read.go` line ~227) and the firewall API key from the vault (`X-PAN-KEY` header, `panapi/client.go` line ~343) | Key exchange | hybrid if peer (TLS 1.3) | Third-party device |
| `internal/executor/pve_admin.go` (`fetchPresentedChain`) | Credential-free first contact: read the PVE certificate chain for pinning | `MinVersion` TLS 1.2, `CurvePreferences` unset, `InsecureSkipVerify` (no credentials sent; admin confirms the fingerprint) | Key exchange | hybrid if peer (TLS 1.3) | Third-party device |
| `internal/executor/netdev_admin.go` (`probeTLS`) | Credential-free first contact with a network device; pin = SHA-256 of the leaf certificate | `MinVersion` TLS 1.2, `CurvePreferences` unset, handshake aborted in `VerifyPeerCertificate` | Key exchange | hybrid if peer (TLS 1.3); no secret is sent | Third-party device |
| `internal/notify/notify.go` (`New`, client nil from `cmd/nebula-server/main.go` → `&http.Client{Timeout: sendTimeout}`) | Notifications: webhook, ntfy, Telegram (`https://api.telegram.org`) | Default `http.Transport`, no own `tls.Config` (Go default: client minimum TLS 1.2, `CurvePreferences` unset, system roots); redirects not followed. Carries the Telegram bot token (in the URL path), the ntfy bearer token and HMAC-SHA-256-signed webhook bodies. Webhook and ntfy URLs may be `http://` (`serverconfig.isHTTPURL`), then without TLS | Key exchange | hybrid if peer (TLS 1.3); none with `http://` | Operator-chosen endpoint / third party (Telegram) |

## 2. SSH

All SSH goes through `internal/sshtransport` (`golang.org/x/crypto/ssh`);
`internal/hostrun`, `internal/cbscli` and the executor RPCs use its
connections. No `ssh.Config` field (`KeyExchanges`, `Ciphers`, `MACs`) is
set anywhere, so the SSH key exchange default above applies.

| Location | Purpose | Algorithms and parameters | Kind | PQ today | Peer |
|---|---|---|---|---|---|
| `internal/sshtransport/sshtransport.go` (`Dial`) | Executor → managed host (root sessions) | Kex: x/crypto default, `KeyExchanges` unset | Key exchange | hybrid if peer (`mlkem768x25519-sha256`) | Operator (host OpenSSH) |
| `internal/sshtransport/sshtransport.go` (`CheckHostKey`, `pinnedAlgorithms`) | Host key pinning | Exact pinned key (wire bytes compared); `HostKeyAlgorithms` restricted to the pinned type: `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, or `rsa-sha2-512` for RSA ≥ 2048 bit (`MinRSABits`); fingerprint OpenSSH SHA-256 | Signature | classical | Operator (host key) |
| `internal/sshtransport/knownhosts.go` | Import of OpenSSH `known_hosts` | Hashed host names: HMAC-SHA-1 (OpenSSH format, salted), used only to match a name to an entry; the imported host key itself is pinned (row above); key type preference Ed25519, ECDSA, RSA | Hash | n/a, < 256 bit (HMAC-SHA-1, name lookup only) | Operator |
| `internal/executor/enroll_pairing.go` (`probeEd25519`) | One-step enrollment probe (ADR 0013) | Offers only `ssh-ed25519` as host key algorithm; kex default | Key exchange + signature | kex hybrid if peer; host key classical | Operator (host) |
| `internal/pairing/pairing.go` | Pairing code over the ed25519 host key blob | SHA-256(domain ‖ 0x00 ‖ 32-byte salt ‖ host key blob), 120 bit shown, constant-time compare | Hash | n/a, < 256 bit (120-bit code; a forger needs a host key whose code matches, a second preimage, before the operator confirms) | NOS |
| `internal/cbscli/pinned.go` | Network switch CLI over SSH | `sshtransport`; pin = SHA-256 of the host key wire format | Key exchange + signature | kex hybrid if peer; host key classical | Third-party device |
| `internal/keyring/keyring.go` | Executor SSH client keys (user authentication) | Ed25519, ECDSA (curves accepted by x/crypto: P-256/384/521), RSA ≥ 3072 bit (`MinRSABits`); passphrase-protected OpenSSH key files, held in an in-process agent keyring | Signature | classical | NOS (keys), verified by the host |

## 3. File encryption (key exchange)

Backups are files at rest: whoever obtains one can keep it and try to
decrypt it later, and backups are kept for a long time. What breaking the
age layer exposes has two parts (archive contents: `pathRe` in
`internal/backup/backup.go` line ~50, `readServerPart` in
`cmd/nebula/backup.go` line ~135):

- **Exposed in plaintext** once the age layer falls: `server/server.db`
  (inventory, execution logs and artifacts, audit data), the configuration
  (`server/config/server.json`, `backup-recipients`, systemd drop-ins) and
  `executor/executor.db` apart from the vault secrets (executor state such as
  the event chain, `trusted_signers` and host key pins). For classical `age1` recipients this
  is the harvest-now-decrypt-later exposure.
- **Second symmetric layer remains**: the vault secrets inside
  `executor.db` stay encrypted with XChaCha20-Poly1305 under a key derived
  from the passphrase with Argon2id (`internal/vault/vault.go`, section 5),
  and the SSH client keys (`executor/keys/*.key`) stay passphrase-protected
  OpenSSH key files (bcrypt KDF, `internal/keyring/keyring.go` line ~104).
  A backup never holds the passphrase, the plaintext vault master key, a
  plaintext secret or the event signing key (package comment of
  `internal/backup/backup.go`). Breaking age therefore turns these into an
  offline passphrase guess at the Argon2id or bcrypt cost, not into a
  disclosure; that layer is not PQ-critical (symmetric).

| Location | Purpose | Algorithms and parameters | Kind | PQ today | Peer |
|---|---|---|---|---|---|
| `internal/backup/backup.go`, `cmd/nebula/backup.go` | Backups (age, or unencrypted on request) | `age.ParseRecipients` (age v1.3.2) accepts `age1…` (X25519) and `age1pq1…` (hybrid ML-KEM-768 + X25519 via HPKE, HKDF-SHA-256, ChaCha20-Poly1305); payload ChaCha20-Poly1305. No SSH recipients (ADR 0004 names X25519 or SSH). `nebula backup --no-encrypt` (`cmd/nebula/backup.go` line ~176) writes a plaintext archive after the operator types `unencrypted`; refused with `--pre-upgrade`; the manifest records `encrypted: false` | Key exchange (harvest now, decrypt later) | classical with `age1`; hybrid with `age1pq1`; none with `--no-encrypt` (operator opt-out: contents readable today, only the second layer above protects vault secrets and SSH keys) | Operator (recipient keys, choice of mode) |

## 4. Signatures

`internal/canonical` and `internal/permit` sign nothing: `canonical`
produces RFC 8785 JSON and SHA-256 digests, `permit` binds a WebAuthn
challenge to it as SHA-256(digest ‖ 32-byte random nonce ‖ expiry). The
signature over that challenge is the WebAuthn assertion below.

| Location | Purpose | Algorithms and parameters | Kind | PQ today | Peer |
|---|---|---|---|---|---|
| `internal/events/events.go` (verifiers: `cmd/nebula/events.go`, `internal/web/ui/history.go`, executor) | Executor event chain | Algorithm-agile (identifier `alg` on key and record), today `ed25519` only (spec [03 v32-03-01](../spec/03-processes-and-data.md#v32-03-01), designfragen #10, 2026-12-04; previously: Ed25519 implied, no identifier; the code does not carry `alg` yet). Ed25519 over `Hash` = SHA-256(PrevHash ‖ Body), Body RFC 8785 JSON; key = 32-byte seed file in the executor data directory; key history as `Key{FirstSeq, PublicKey}` (each key covers events from its `FirstSeq`) | Signature | classical | NOS |
| `internal/release/` with `internal/sshsig/sshsig.go` (`VerifySecurityKey`) | Release manifest, root rotation, built-in bundle, image catalog (`catalog.go`, `image-catalog.json.sig`) | SSHSIG, namespace `nebula-release`, key type `sk-ssh-ed25519@openssh.com` (FIDO/YubiKey) bound to application `ssh:`, user presence required; message hash SHA-256 or SHA-512; anchors compiled in (`rootkeys.txt`), at most 4 active roots | Signature | classical | NOS (project release roots) |
| `internal/sshsig/sshsig.go` (`Verify`), `internal/executor/modules.go`, `internal/executordb` `trusted_signers`, `cmd/nebula/signer.go` | Module signatures | SSHSIG, namespace `nebula-module`, signature over the lock JSON; only `ssh-ed25519` keys; signers stored by OpenSSH SHA-256 fingerprint | Signature | classical | Operator (trusts third-party authors) |
| `internal/webauthnreg/webauthnreg.go` | WebAuthn registration | `pubKeyCredParams`: ES256 (ECDSA P-256, SHA-256), EdDSA (Ed25519), RS256 (RSASSA-PKCS1-v1_5, SHA-256), via go-webauthn; `checkPublicKey` rejects other keys: EC2 only P-256, OKP only Ed25519, RSA ≥ 2048 bit with exponent > 1 | Signature | classical | Operator (authenticator) |
| `internal/webauthnverify/verify.go` | Executor verifies approvals | go-webauthn assertion check against the stored COSE key (algorithm from the COSE key), challenge from `permit` | Signature | classical | Operator (authenticator) |
| `internal/vulnfeed/csaf.go` | CSAF advisory signatures | OpenPGP detached signatures (ProtonMail go-crypto); pinned keys RSA ≥ 2048 bit, ECDSA, EdDSA/Ed25519/Ed448; digests SHA-256/384/512; plus `.sha512`/`.sha256` files | Signature | classical | Third party (feed publisher) |
| TLS server certificates (all clients in section 1) | Server authentication | X.509, RSA or ECDSA as presented by the peer; PVE and network devices pinned by SHA-256 | Signature | classical | Operator / third party |

## 5. Symmetric and hash

Only symmetric primitives and hashes; no key exchange. PQ-uncritical at
256 bit; rows below 256 bit are marked `n/a, < 256 bit` with their
parameters. The age payload cipher belongs to the backup row in section 3,
whose key exchange decides its exposure.

| Location | Purpose | Algorithms and parameters | Kind | PQ today | Peer |
|---|---|---|---|---|---|
| `internal/vault/vault.go` | Executor secret vault | Argon2id (default t=3, 256 MiB, 4 threads; floor t=3, 256 MiB) → KEK → 256-bit master key; per-secret data keys; XChaCha20-Poly1305 with secret ID and version as associated data | Symmetric | n/a | NOS |
| `internal/totp/totp.go` | TOTP second factor | HMAC-SHA-1 (RFC 6238), 160-bit shared secret, 6 digits, 30 s, skew ±1; a forgery needs the secret or a guess of the 6-digit code within the window, the hash's collision resistance is not used | Symmetric | n/a, < 256 bit (160-bit HMAC key) | Operator (authenticator app) |
| `internal/executor/fim_key.go`, `internal/fimscan/hash.go` | Keyed integrity hashes (ADR 0015 D6) | 32-byte installation key; HKDF-SHA-256 per host; HMAC-SHA-256 | Symmetric | n/a | NOS |
| `internal/notify/notify.go` | Webhook signature header | HMAC-SHA-256 (`sha256=<hex>`) | Symmetric | n/a | Operator (receiver) |
| `internal/web/ui/assistant_questions.go` | Audit of assistant questions | HMAC-SHA-256 with a random 32-byte key per process | Symmetric | n/a | NOS |
| `internal/web/auth/session.go`, `internal/web/api/api.go` | Session and API tokens | Random tokens (`crypto/rand`), stored and compared as SHA-256 in constant time | Hash | n/a | NOS |
| `internal/events`, `internal/canonical`, `internal/permit`, `executordb` `module_versions.lock_sha256`, pin fingerprints | Hash chains and content digests | SHA-256 | Hash | n/a | NOS |
| `internal/registrypull/manifest.go`, `internal/vulnfeed/snapshot.go` | OCI and feed content digests | SHA-256 or SHA-512 | Hash | n/a | Third party |

## Signature formats and algorithm agility

What each signature format NOS defines or consumes says about its
algorithm. This records the state only; the decision is designfragen #10
(decided 2026-12-04, option A, for the executor events first: see the
`events.Record` row; previously: open).

| Format | Carries an algorithm identifier? |
|---|---|
| `events.Record` (`Seq`, `Body`, `PrevHash`, `Hash`, `Sig`) | No. `Sig` is bare Ed25519; `Key{FirstSeq, PublicKey}` is a bare 32-byte key. The algorithm is implied by the code. Decided (spec [03 v32-03-01](../spec/03-processes-and-data.md#v32-03-01); previously: "a different algorithm would need a format change"): key and record gain `alg`, today only `ed25519`, missing = `ed25519`, outside the signed body so existing chains stay valid; an unknown identifier is a verification error. Not implemented yet. |
| SSHSIG (releases, modules) | Yes, through the SSH key type in the signature blob (`sk-ssh-ed25519@openssh.com`, `ssh-ed25519`) and the `HashAlg` field (`sha256`/`sha512`). NOS restricts the key type in code (`ErrKeyType`). |
| WebAuthn assertions | Yes: the COSE key stores its `alg`; registration negotiates from the list in `webauthnreg`. |
| OpenPGP (CSAF) | Yes: public key algorithm and hash in the packets. |
| SSH host key pins | Yes: the pinned key's type, which also limits `HostKeyAlgorithms`. |
| `trusted_signers` / module fingerprints | Fingerprint is OpenSSH SHA-256 of the key blob (which contains the key type); the `public_key` column holds the key in authorized_keys form (type first; `executordb` accepts only `ssh-ed25519 `). |
| Pairing code, permit challenge, hash chains | No identifier; SHA-256 is fixed by the format. |

## Out of scope

- NetBird / WireGuard overlay: Noise with Curve25519 (classical key
  exchange). NetBird's Rosenpass PQ add-on is deprecated upstream. NOS
  only drives NetBird (`internal/canonical/netbird.go`,
  `internal/permit/netbird.go`) and implements none of its cryptography.
- The operator's reverse proxy configuration (TLS versions, groups,
  certificates) beyond what the quickstart sets up.
- Key exchanges and algorithms that managed hosts, Proxmox VE, network
  devices and external services offer on their side; the table states
  only what NOS offers and accepts.
