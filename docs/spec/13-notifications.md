<!-- Source: Nebula Operation Station Technical Specification v2.2 (Decision-Frozen). Edits need an architecture revision. -->

# Notifications and integrations

Nebula tells the admin when something needs attention, because nobody keeps an operations UI open all day. Notifications and the API can never trigger an execution. The API is read-only except the findings store, the notes store and the reputation snapshot store: the vulnerability agent API below writes only into the findings store and, with `netsec.reputation.write`, only into the reputation snapshot store ([v31-13-01](#v31-13-01)), and the ops agent API below only into the notes store and the agent's last-run status ([v28-13-01](#v28-13-01); previously: "read-only except the findings store and the notes store"; before that: "The API is read-only except for the vulnerability agent API below, whose one write scope writes only into the findings store"; before that: "Notifications and the API are read-only paths").

**Notification events.**

- Ops State gets worse or recovers (transitions only, never repeats).
- Execution or stage finished with WARNING or FAILED.
- Stage gate waiting for manual continue.
- Host-key mismatch (always sent, cannot be muted).
- Executor locked after a restart, so scheduled checks are paused.
- Optional daily digest; its content is in [v28-13-02](#v28-13-02) (previously: open updates, reboots pending and hosts not READY).

Per-host mute with expiry. Messages carry host, state, reason and execution ID, not log content; including the last log lines is opt-in, because logs are untrusted and may be sensitive.

**Providers in V1.** Generic webhook (JSON, HMAC-signed), ntfy, Telegram. Provider tokens are low-privilege, so they live in the server configuration (owner `nebula-server`, mode 0600), not in the executor vault; the docs say so.

**Read-only API.** `/api/v1`, disabled by default. When enabled: token authentication, scopes `inventory.read`, `operations.read`, `execution_logs.read` (separate, because logs can be sensitive), no anonymous access. This is how Home Assistant, a status page or a script reads Ops State.

<a id="v24-13-01"></a>
<!-- Spec revision (ADR 0011, VU-02): v24-13-01 -->
**Vulnerability agent API (ADR 0011 D3, D5).** Under `/api/v1/vuln/`, separate from the read-only API, two scopes exist for one dedicated agent token (default name `hermes-vuln`, used by the Hermes agent on VM `hermes`):

| Scope | Endpoints | Writes |
| --- | --- | --- |
| `vuln.inventory.read` | `GET /api/v1/vuln/inventory` (`vuln-inventory-v1` export, cursor-paginated, bound to one snapshot ID and generation) | Nothing |
| `vuln.findings.write` | `POST /api/v1/vuln/runs` (run start), `POST /api/v1/vuln/runs/{id}/findings` (batches), `POST /api/v1/vuln/runs/{id}/complete` | Only the findings store: runs, batches and findings with state `open` or a closure through the closure paths of [12-inventory.md](12-inventory.md#v24-12-02) |

- **Exclusive token.** Both scopes live only on that one token, and that token carries no other scope except `netsec.reputation.write` (ADR 0012 Q3, [v31-13-01](#v31-13-01); previously: no other scope at all): it can never hold `inventory.read`, `operations.read` or `execution_logs.read`, and no other token can hold a vuln scope (ADR 0011 D3, D5). The token is server-side like the other API tokens: it is not an executor credential and confers no SSH, vault, permit, proposal or host access. An optional source-address allowlist binds it to the address of `hermes` (D3). *Implementation choices* (not ADR 0011 decisions; `internal/serverconfig` token validation): a configuration that breaks the exclusive-token rule is refused when the configuration is loaded at start, and the allowlist holds at most 16 addresses or prefixes (`serverconfig.MaxSourceAddresses`) and is allowed only on this token and on the ops-agent token, where it is set to loopback ([v28-13-01](#v28-13-01), ADR 0016 D2) (previously: allowed only on this token).
- **`vuln.findings.write` is the first write scope of `/api/v1`** (previously: no scope changed state). It writes nothing outside the findings store: no inventory, host labels, criticality, crown jewels, read leases, proposals, permits, schedules or notification settings. It can never set `accepted_risk` or `false_positive`, confirm or discard a held closure, or reset a feed high-water mark; those are maintainer actions in the UI (Q4). A finding never authorizes, proposes, schedules or approves anything.
- **Export content.** Opaque subject IDs, OS release, running kernel and per subject the component list (source package, `source:Version`, binaries with versions; image packages with source names and versions). No IP addresses, host names, host labels (Q6, decided 2026-11-09: most restrictive, the maintainer may revisit; previously: labels only if the maintainer allowed it), secrets, environment variables, logs, topology or attack-path steps. The export reuses stored observations and never triggers a read.
- **Export limits.** 20,000 packages per host, 5,000 per image, 1,000 subjects and 4 MiB per page, 60 requests per hour per token. A subject that does not fit continues on the next page as parts (`part`, `last_part`); a run that names a subject without all its parts is rejected at `complete`.
- **Write limits (ADR 0011 D5).** Batch 1 MiB and 1,000 findings, 200,000 findings per run, 4 KiB assessment, 16 aliases, 60 requests per minute and two concurrent runs per token; a run not completed within 6 h is aborted (no closures), and a run whose inventory snapshot is more than 24 h older than the current generation is rejected. Unknown JSON fields, invalid UTF-8, URLs and a client-supplied `finding_key` are rejected; batches are idempotent by `(run_id, batch_seq)` (same body hash: no-op; different hash: `409`, audited).
- **Write limits that are implementation choices** (not ADR 0011 numbers; each is the merged constant named): run-start body 64 KiB (`maxStartBytes`, `internal/web/api/vuln.go`); at most 10,000 covered subjects per run (`vulnstore.MaxCoveredPerRun`), which also caps the subjects of one export snapshot (`api.MaxExportSubjects`); the further per-record bounds in [09-untrusted-host-data.md](09-untrusted-host-data.md#v24-09-02).
- **Run start and feed sources.** The start names the inventory snapshot, matcher version and per feed source its ID, snapshot ID, integrity mode, content date with kind (`data`, `proxy:<companion>`, `none`) and bundle `sequence` where present. Source IDs come from a fixed NOS-side list; regressed, future-dated and unknown sources are reported in the start response and run report, never the whole start rejected (rules in [12-inventory.md](12-inventory.md#v24-12-03)).
- **Audit.** Every run, batch rejection, held closure and human state change is audited with token ID, counts and hashes; assessment text is never logged.

<a id="v24-13-02"></a>
<!-- Spec revision (ADR 0011, VU-02): v24-13-02 -->
**Vulnerability notification events (ADR 0011 D9).** Sent through the existing webhook, ntfy and Telegram senders:

- `vuln.kev_new`: an open finding is KEV-listed (new with KEV, or an open finding that becomes KEV-listed).
- `vuln.critical_new`: an open finding enters the critical tier (new, or escalated by a score, KEV or exposure change).
- `vuln.hermes_stale`: no complete Hermes run for more than 48 h (Q5); one message.
- `vuln.feed_stale`: a feed source passed its maximum snapshot age; one message per source and stale episode.
- `vuln.feed_regressed`: a run named a listed source below its high-water mark or dated in the future; one message per source and regression episode (until a run accepts the source again); unknown source IDs raise none.
- `vuln.feed_mark_reset`: the maintainer lowered a source's high-water mark; every reset.

Dedupe per `(finding_key, event type)`; a re-opened finding starts a new episode and may notify again, tier flapping inside one episode does not. At most 10 vulnerability messages per hour, the rest in one hourly digest with counts. Messages carry structured fields only (vulnerability ID, subject, tier, KEV), never the Hermes assessment text. The subject is the subject kind and its opaque subject ID shortened to 40 characters (an image subject also carries its full platform digest), never a host label or host name. ADR 0011 D9 names a "subject label"; the kind-and-ID form and the 40 characters are an *implementation choice* of `internal/vulnnotify` (`maxSubjectID`).

<a id="v26-13-01"></a>
<!-- Spec revision (ADR 0015, IG-01): v26-13-01 -->
**Integrity notification events (ADR 0015 D9).** Sent through the existing webhook, ntfy and Telegram senders (previously: no integrity events):

- `integrity.nos_mismatch`: an I1 finding on the NOS machine (code, unit, built-in module, root key, web asset or configuration differs from its reference).
- `integrity.host_change`: an I2 finding on a managed host.
- `integrity.scan_incomplete`: an I1 check or an I2 run that could not complete (partial or stale scan).
- `integrity.baseline_tamper`: the server's I2 baseline list does not match the executor-stored digest.
- `integrity.reference_conflict`: the executor rejected a package reference that differs from the one admitted for the same `(package, version, arch)` ([10-modules.md](10-modules.md#v26-10-03)).

Messages carry **structured fields only**: host label, class, severity, count and a NOS link. **No host-supplied path or content is put into a notification**, because chat clients render Markdown and links; the path is shown only in the NOS UI under the rules of [09-untrusted-host-data.md](09-untrusted-host-data.md#v26-09-01). Dedupe per `(subject, class, path)`; at most 10 integrity messages per hour, then an hourly digest. A notification never triggers an execution, a restore or any other mutation.

<a id="v27-13-01"></a>
<!-- Spec revision (ADR 0014, AS-02): v27-13-01 -->
**Help assistant settings event (ADR 0014 D5, D6 T3).** Sent through the existing webhook, ntfy and Telegram senders (previously: no assistant events):

- `assistant.settings_changed`: an admin changed an assistant setting: the LLM base URL, the model name, the credential reference, `allow_plain_http`, `assistant.enabled`, the NOS source addresses (Q6) or the lab networks ([01-product.md](01-product.md#v27-01-01), [02-architecture.md](02-architecture.md#v27-02-01)). One message per change: a changed URL is how an attacker with an admin session would redirect questions and inventory facts to their own endpoint (T3), and a changed source address is how they would make the assistant offer a copyable `--from <attacker-address>` (T1, T4), and a widened lab network is how they would let the dialer reach an endpoint in `100.64.0.0/10` outside the former lab set, never a public one ([02-architecture.md](02-architecture.md#v27-02-01); previously: "an endpoint outside the former lab set", which overstated the widening) (T3, T10) (previously: a change of the NOS source addresses raised no event, and the lab networks had no owner).

The message carries structured fields only: the admin, the time, which settings changed, the old and new URL in full (scheme, host, port and path; the URL can hold no user info, query or fragment), the old and new model name, the old and new credential reference name (a name only, never the credential), the old and new value of `allow_plain_http`, the old and new NOS source addresses, the old and new lab networks, the replaced and the new settings version, and the old and new enabled state (previously: only the old and new URL **host**, so a change of scheme, port or path on the same host was not visible). It never carries the credential, a question, an answer or any inventory fact. The same fields go into the audit entry, which is written for every change. The event is informational: it triggers nothing, and the assistant has no API scope (it is reachable only from the web UI panel).

<a id="v28-13-01"></a>
<!-- Spec revision (ADR 0016, ag01): v28-13-01 -->
**Ops agent API (ADR 0016 D2–D7, D14).** Under `/api/v1/ops/`, separate from the read-only API and the vulnerability agent API, two new scopes exist for one dedicated API token (default name `ops-agent`, used by `nebula-ops-agent`, [02-architecture.md](02-architecture.md#v28-02-01)) (previously: no ops scopes):

| Scope | Endpoints | Writes |
| --- | --- | --- |
| `ops.read` | `GET /api/v1/ops/agent-config`, `GET /api/v1/ops/work` | Nothing |
| `ops.notes.write` | `POST /api/v1/ops/notes`, `POST /api/v1/ops/status` | Only the notes store and the agent's last-run status |

- **Exclusive token**, same rule as the vulnerability token: both scopes live only on this token, the token carries no other scope (never `execution_logs.read`, never a vuln scope), at most one such token, and a configuration that breaks the rule is refused at start. A source-address allowlist is allowed on this token; on the NOS host it is set to loopback (previously: the allowlist was allowed only on the vulnerability agent token). Revoking the token means removing it from `server.json`. The token is server-side like the other API tokens: it is not an executor credential and confers no SSH, vault, permit, proposal or host access.
- **No execution through the API (G1).** No scope of `/api/v1` creates a proposal, plan, permit, lease, schedule, approval or batch. `ops.notes.write` writes nothing outside the notes store and the agent's last-run status. A note is never an input to planning, proposals, permits, schedules, leases or the executor; its only effect outside the notes store is the origin rule of [05-authentication.md](05-authentication.md#v28-05-01), which can only make an approval stricter.
- **`GET /api/v1/ops/agent-config`** serves the agent the stored ops agent settings ([03-processes-and-data.md](03-processes-and-data.md#v28-03-01)); never an LLM credential, which the server never stores, and the agent re-validates what it reads against its own rules.
- **Finding groups and work items (D3).** A group is one inventory host and one remediation path: `os` (open host package findings of that host, kernel included) or `image:<image subject ID>` (open findings of one image that runs on that host); device findings get no fix notes. A group is eligible when it has at least one open finding in tier `critical` or `high`; findings in state `accepted_risk` or `false_positive` are left out; medium and low findings of the group are given as counts. The **input digest** is SHA-256 over the canonical JSON of the group's projection; a group is **due** when no stored note carries its current digest. `GET /api/v1/ops/work` returns at most 20 due items, ordered by tier, KEV, score; each item is complete, so the agent needs no second read. Open admin questions come first; a `summary` item is due once per day.
- **Projection (D4).** The server builds every work item from a fixed struct in a projector package (`internal/opsfacts`, with an import-boundary test like `internal/helpfacts`); the projection, not the agent, is the security boundary.

  | Field | Data class `lab` | Data class `external` |
  | --- | --- | --- |
  | Host | Inventory host ID, label (≤ 64 bytes), environment, criticality | Never |
  | Exposure | The `vu-prio-v1` exposure level; listening ports as number and protocol, ≤ 32 (*verify* the source, ADR 0009 listeners) | Never |
  | Findings (≤ 40 per group by score, the rest as counts) | Vulnerability ID, source package, installed version, fixed version or fix state, tier, score, KEV flag | Never |
  | Fix status per finding | The ADR 0011 D8 result: fix verified, update not verified, no candidate, no fix yet, reboot required | Never |
  | Step candidates | Opaque key (`c1`…), action ID, host ID, fixed NOS label | Never |
  | Counts | Per tier and KEV for the group | Per tier and KEV for the whole fleet |
  | Documentation | ≤ 3 chunks from `internal/helpsearch`, picked by the agent | Same |

  Step candidates come only from the suggestion allowlist ([12-inventory.md](12-inventory.md#v28-12-01)). **Never in any item:** addresses, endpoints, fingerprints, credentials or their references, user names, execution output or logs, audit attributes, the vulnerability agent's assessment text, flows, topology, attack-path steps, notification targets. In data class `external` the server serves only `summary` items with counts per tier and no `fix` item; answers get the question, documentation chunks and the same counts. The server decides what it serves from the stored class; the agent cannot ask for more. ADR 0011 Q6 is unchanged for the vulnerability agent export (`vuln-inventory-v1` carries no labels).
- **Bounds (named constants).** Item ≤ 32 KiB, page ≤ 20 items, 60 requests per hour per token.
- **`POST /api/v1/ops/notes` (D6, D7).** One JSON object, checked strictly (unknown fields and invalid UTF-8 rejected):

  | Field | Rule |
  | --- | --- |
  | `kind` | `fix`, `summary` or `answer` |
  | `ref` | Group key (`fix`), day (`summary`) or question ID (`answer`); must exist |
  | `digest` | Must equal the server's **current** input digest for `ref`; a stale digest is refused |
  | Text fields | `fix`: `summary` ≤ 600 bytes, each step's `why` ≤ 300 bytes, ≤ 3 `mitigations` of `text` ≤ 400 bytes, `urgency` ≤ 300 bytes; `summary` and `answer`: `text` ≤ 2 KiB. Printable UTF-8 with newlines; control, bidi and zero-width characters rejected; a text that contains `://` or `www.` is rejected |
  | `steps` | ≤ 6 in order. Each `(action_id, host_id)` must be in the suggestion allowlist, in the catalog, on an existing host that is the group's host, **and** among the candidates the server computes for that digest. No parameters. `answer` notes carry no steps |
  | `citations` | ≤ 3 chunk IDs of the embedded documentation index |

  A `fix` note in data class `external` is refused. On acceptance the server stores, with the note, its own snapshot of the group's facts; the "What" part of the card is rendered from that snapshot, never from model text. Idempotent by `(kind, ref, digest)`: the same body is a no-op, a different one is `409` and audited. A newer note for the same `ref` supersedes the older one. At most 100 notes per day; retention 30 days or 500 notes, whichever is reached first, pruned with injected time. Notes are **visible to admins only**; every other user gets `404`.
- **`POST /api/v1/ops/status`.** The agent's per-run status: items seen, LLM calls, token counts, discarded outputs, refusal reasons; never prompt or answer text, never the token.
- **Audit (D14).** Every API access (existing `api_read`); every accepted or rejected note with token, kind, ref, digest, length and SHA-256, never the text; every question with user and length, never the text; every settings change; the origin of every marked execution ([07-execution-model.md](07-execution-model.md#v28-07-01)).

<a id="v28-13-02"></a>
<!-- Spec revision (ADR 0016, ag01): v28-13-02 -->
**Notifications: server only, outbound only (ADR 0016 D10, D12).** The agent sends nothing; all messages come from `internal/notify` with its existing providers, limits and plain-text rule.

- **Outbound only.** NOS never reads from a notification provider. NOS sends to Telegram, ntfy and the webhook and **never reads** from a provider: no `getUpdates`, no incoming webhook endpoint, no bot commands, no free text. The only Telegram API method NOS calls is `sendMessage`; a test fixes that. Questions are asked only in the NOS UI (previously: not stated).
- **No model text in any message.** Every message is a deterministic server template with structured fields.
- **Notification log and inbox.** Every event the server sends, holds back (rate limit, mute) or fails to deliver is stored with its structured fields and outcome (30 days, at most 5,000 entries). The web UI shows it as the "Notifications" list. It works without the agent (previously: no stored notification list).
- **New deterministic events.** They need no agent and no LLM and are delivered first (previously: none of these; the daily digest was named but not built):

  | Event | Rule |
  | --- | --- |
  | `lease.expiring` | A read lease or schedule grant expires within 7 days, and again within 1 day; once per grant and threshold |
  | `lease.run_failed` | A leased run failed; once per grant, action and host until the next success |
  | Daily digest | Optional, at a configured time: open updates, reboots pending, hosts not READY, grants expiring within 7 days, open findings per tier and KEV count, failed executions of the last 24 h. Counts only |
  | `opsagent.suggestion_new` | A `fix` note was accepted for a group whose top tier is `critical` or `high`. Text: "Neuer Fix-Vorschlag für <host label>, Tier <tier>" (English: "New fix suggestion for <host label>, tier <tier>") plus a link into the NOS UI. Once per group and tier episode, inside the existing hourly limit and digest |
  | `opsagent.settings_changed` | An admin changed an ops agent setting ([03-processes-and-data.md](03-processes-and-data.md#v28-03-01)); the event carries the old and new URL, model and data class |

- If the agent or the LLM is down, every notification is unchanged; the Ops tab shows "no suggestion yet" and the agent's last-run status. A notification never triggers an execution.

<a id="v31-13-01"></a>
<!-- Spec revision (ADR 0012, NS-02): v31-13-01 -->
**Reputation upload scope (ADR 0012 D6; Q3, decided 2026-11-11).** A new scope `netsec.reputation.write` (previously: none) is added to the **existing vulnerability agent token** ([v24-13-01](#v24-13-01); default name `vuln-agent` after ADR 0011 amendment 1, `hermes-vuln` before), in addition to its `vuln.*` scopes; **no new token** is issued (Q3; previously: a separate token or the added scope).

| Scope | Endpoint | Writes |
| --- | --- | --- |
| `netsec.reputation.write` | `POST /api/v1/netsec/reputation/snapshots` (path set by NS-15) | Only the reputation snapshot store: one snapshot per feed, validated by [09-untrusted-host-data.md](09-untrusted-host-data.md#v31-09-02); accepted, held or refused |

- **Exclusive.** No other token may hold `netsec.reputation.write`; a configuration that breaks this is refused at start, like the vuln scopes. The source-address allowlist and rotation of the vulnerability agent token apply.
- **No read.** The scope grants no read, and the agent token gets **no** scope that reads flows, firewall log aggregates, endpoints, reputation hits, advisor findings, reachability verdicts or topology; the upload response carries only counts per drop reason and the snapshot state, never a match or hit.
- **Limits (named constants, *spec choice* of the values).** Body ≤ `MaxReputationSnapshotBytes` = 16 MiB; 60 uploads per hour per token; the entry caps of [09-untrusted-host-data.md](09-untrusted-host-data.md#v31-09-02).
- **Audit.** Every upload with token ID, feed ID, content date, counts, state and body SHA-256; never the entries.
- **No netsec data in the read-only API.** No scope of `/api/v1` reads firewall log aggregates, reputation hits, advisor findings, reachability verdicts, mitigation details, zone classes, management targets or EDL lists, and `GET /api/v1/trafficmap` never carries the Firewall layer ([12-inventory.md](12-inventory.md#v31-12-05)); adding such a scope needs a new decision (ADR 0012 D5, D8). The EDL endpoint `/edl/` is not part of `/api/v1` ([03-processes-and-data.md](03-processes-and-data.md#v31-03-04)).

<a id="v31-13-02"></a>
<!-- Spec revision (ADR 0012, NS-02): v31-13-02 -->
**Network security notification events (ADR 0012 D6; Q8, decided 2026-11-11).** Sent through the existing webhook, ntfy and Telegram senders (previously: no netsec events):

| Event | Rule | Dedupe |
| --- | --- | --- |
| `netsec.reputation_allowed` | Traffic with action allow (or an observed ADR 0009 flow, which implies allow) to or from a listed address, or a hit marked "allowed traffic unknown (incomplete hour)" | Per `(external address, internal endpoint, feed)` episode (ADR 0012 Q8), kept in `netsec_reputation_notify_state` keyed `(hit ID, endpoint reference, feed ID)`: the hit ID stands for the external address in the `netsec_reputation_hits` row, the endpoint reference is a managed host ID, an IPAM asset ID or an opaque `fwlog_endpoints` ID, so the dedupe state adds no address to `nebula.db`; one message per key when its episode opens, none while it stays open; an episode ends 24 h after its last matching hour or on delisting ([03-processes-and-data.md](03-processes-and-data.md#v31-03-02); previously: "kept on the hit and its opaque references", which carry no per-endpoint, per-feed state; before that: no store named) |
| `netsec.threat_critical` | A threat log aggregate with action `allow` or `alert` and severity `critical`; lower severity, or action drop, deny or reset, does not notify | Per `(threat ID, internal endpoint, external address)` episode (ADR 0012 Q8), kept in `fwlog_threat_episodes` in `fwlog.db` under the aggregate rules: external address reduced to /24 or /48 7 days after the last matching hour, row deleted after 30 days, never in a backup; an episode ends 24 h after its last matching hour ([03-processes-and-data.md](03-processes-and-data.md#v31-03-02); previously: no table, owner or retention for this state) |
| `netsec.feed_stale` | A reputation feed passed its 72 h maximum age, or its snapshot was refused for a cap (ADR 0012 D6: the previous one stays, with "feed stale") | Per feed and stale episode |

**Caps (ADR 0012 D8; follow-up ns02g, previously: none named).** Messages over the ADR 0011 D9 rate limit are not queued as messages, only counted per event type for the hourly digest, which carries counts only. The dedupe tables have total caps (`MaxReputationNotifyStateRows`, `MaxFWLogEndpoints`, `MaxFWLogThreatEpisodes`, [03-processes-and-data.md](03-processes-and-data.md#v31-03-05)); a match or critical threat that cannot get a dedupe row because a cap is reached sends no per-episode message and is counted in the digest as "not deduplicated, cap reached", never dropped silently.

- **Structured fields only, never the external address** (Q8; previously: omitted unless the operator enabled it, and no setting enables it now). `netsec.reputation_allowed` carries feed, category, internal endpoint label, direction and allowed sessions; `netsec.threat_critical` carries threat ID, threat name as escaped vendor text, severity, action, direction and internal endpoint label; `netsec.feed_stale` carries feed ID and since when. The external address is shown only inside NOS. The **internal endpoint label** is the label of a managed host or IPAM asset only, otherwise "internal endpoint in zone X"; observed device names (which can name a person) are never sent.
- **Rate limit.** The ADR 0011 D9 rule: at most 10 netsec messages per hour, the rest in one hourly digest with counts. **Denied-only hits** send no message; they appear as a daily count on the "Network security" page and in the daily digest ([v28-13-02](#v28-13-02)).
- The notification log of [v28-13-02](#v28-13-02) stores these events with the same structured fields, so it never holds an external address either. A notification never triggers an execution, an EDL change or any other action.

**Findings export (ADR 0011 D9).** Findings can be exported as CSV or JSON with structured fields only; admin only, and every export is audited before any data is written. CSV cells are prefixed against formula injection ([09-untrusted-host-data.md](09-untrusted-host-data.md#v24-09-02)). D9 excludes the assessment text from CSV by default; the merged export (`internal/vulnnotify`) carries no assessment text, admin reasons, host labels or addresses in either format (implementation choice).

**Later (1.1).** An OpenMetrics endpoint behind the same scopes, so Prometheus or Telegraf can scrape Ops State and update counts into an existing monitoring stack.
