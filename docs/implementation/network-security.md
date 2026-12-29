# Network security advisor plan (ADR 0012)

Status: **plan; pure libraries exist but are not wired (checked 2026-11-21); ADR 0012 Accepted 2026-11-11** (previously: "plan, not started, 2026-11-11")
(previously Proposed with Q1 to Q11 open). The maintainer answered Q1–Q10
on 2026-11-11 09:18 (ADR 0012 "Decisions 2026-11-11"); Q11 stays open,
so NS-04 waits for it. Pure libraries without tables or migrations
(NS-05, NS-09; NS-04 once Q11 says yes) may start now, before the spec
revision NS-02 is merged, as in ADR 0009 and ADR 0010; every ticket that
adds a table, migration, API scope or device method waits for NS-02.

It turns [ADR 0012](../adr/0012-network-security-advisor.md) into PR-sized
steps, in the style of [network-devices.md](network-devices.md).

## What the ADR asks for

| # | Rule | ADR section |
| --- | --- | --- |
| S1 | Advisory only: no device change, no auto-block, no proposal, permit or approval from any result; never lowers an ADR 0010 D5 risk class | D1, Non-goals |
| S2 | Reachability `nr-v1`: placement, same-L2 crossing test → `not_filtered`, NAT first (pre-NAT address, post-NAT zone) with reverse-NAT lookup of the pre-NAT destinations that forward to the host, `netbird` placed on the firewall only when proven (overlay bypass → `not_filtered`, unproven → `unknown`), rules in order with disabled skipped and listed, conditional matches for allow and deny rules (a conditional deny before an allow → `conditional`), private ranges outside IPAM → `unknown`, default rules; verdicts `allowed`/`conditional`/`denied`/`not_filtered`/`unknown`; explanation chain; snapshot hash; determinism | D2 |
| S3 | Inputs only from server stores (ND-16, IPAM, ADR 0009); ADR 0010 D3 limits reused; work limits named; limit hit → `unknown` | D2 |
| S4 | `vu-prio-v2` (accepted, Q7): exposure from reachability; v1 shown beside v2 until retired; own-segment-only reachability is no mitigation while the segment holds untrusted or unknown zones, no 0.3 level; KEV floor unchanged; mitigation never closes, not a state; ADR 0011 D5/D6/D9 unchanged | D3 |
| S5 | Fail closed: stale/incomplete input, policy or object change, `unknown` verdict, or contradiction by observed traffic → v1 exposure, "mitigation unknown" | D3 |
| S6 | Attack-path network edges from the model; `not_filtered` and `unknown` edges "assumed"; `denied` removes the edge only from fresh inputs, and a snapshot without the Q11 elements or with an unevaluable rule on the path never yields `denied` (D2 fail-safe; previously: such a `denied` kept the edge "assumed") | D2, D3 |
| S7 | Advisor checks `na-v1` (shadowed, any-any, allow without profile, zero hits ≥ 30 days with reset time, DNS bypass, management from untrusted, model contradiction); separate store; NOS resolves only on a snapshot complete for the check (incl. Q11 elements), never from "cannot decide" or "data not collected"; admin acknowledge with expiry | D4 |
| S8 | Segmentation proposals `sp-v1` (rule-based) and what-if (findings mitigated, paths cut, flows broken, ADR 0010 CRITICAL flag); no apply | D4 |
| S9 | Logs via executor typed methods `panos.log.traffic_hourly`/`threat_hourly`, read-only, with a separate PAN-OS read role and key for logs, not the phase-1 config role; no syslog receiver (Q1); minimisation in the executor; hourly aggregates with caps and `incomplete` | D5 |
| S10 | Retention (Q2): aggregates 30 days, external non-hit addresses full 7 days then /24 and /48, hits 90 days (internal side follows the source), admin-only, no export (advisor finding exports carry counts only for log- or flow-derived evidence, which follows its source's retention), log aggregates excluded from the instance backup; earlier minimisation of internal addresses not decided | D5, D8 |
| S11 | Feeds fetched only by the agent host: Feodo, SSLBL, Spamhaus DROP/EDROP, FireHOL level1 by default, no API keys (AbuseIPDB/CrowdSec later) (Q3); no per-address lookups; upload via `netsec.reputation.write`, added to the existing vulnerability agent identity, no new token (Q3); NOS-side validation (special/internal ranges dropped, prefix minimum, caps, content dates, plausibility hold) | D6 |
| S12 | Matching in NOS; hits with first/last seen, allowed vs denied, direction, internal endpoints; `netsec.reputation_allowed` and `netsec.threat_critical` (threat logs with action allow/alert at severity critical) with dedupe and the ADR 0011 D9 rate limit; no external address in webhook/ntfy/Telegram text, structured fields only (Q8) | D6 |
| S13 | EDL (allowed by Q4, off by default): HTTPS, required source allowlist, basic credential or mTLS, no token in URL, manual operator-approved entries with assertion only, no automatic rule sets from feeds, refusals, size cap, audit, last-pulled view | D7 |
| S14 | Server runs everything, no internet egress (Q5); one "Network security" overview page linking into firewall view, traffic-map overlay and vulnerability page (Q6); admin-only pages; not in the read-only API; strict CSP; device, log and feed text escaped | D8 |
| S15 | Firewall log aggregates as an own, switchable "Firewall" layer in the traffic map: admin-only (absent, not hidden, for others and in `/api/v1/trafficmap`), same retention and prefix rules, never merged with ADR 0009 flows, no export (maintainer decision 2026-12-01, Axel; spec 12 v31-12-05; not yet in the ADR) | spec 12 |

## Current state and reuse

| What | Where | Use |
| --- | --- | --- |
| Firewall policy, NAT, objects, zones, hit counts (parsers) | `internal/panapi/{rules,nat,objects,zones,hitcount,jobs}.go` | Model inputs; async job polling pattern for log queries (NS-12) |
| Device inventory store | `internal/netdevinventory/` | Snapshot inputs, dataset versions, staleness |
| Device contracts and parse limits | `internal/netdevcontract/` | Reused limits (S3), log record contract (NS-12) |
| PAN-OS redaction allowlist | `internal/netdevredact/` **P** | Allowlist additions (NS-04) |
| Flows, endpoints, guest NICs | `internal/trafficstore/`, `internal/trafficingest/` | Crossing test, contradiction check, segmentation, matching |
| IPAM networks and VLANs | `internal/ipam/` | Placement |
| Priority `vu-prio-v1` | `internal/vulnprio/` | `vu-prio-v2` beside v1 (NS-07) |
| Attack paths | `internal/attackpath/`, `internal/attackpath/sources/` | Edge source from the model (NS-08) |
| Notifications | `internal/notify/`, `internal/vulnnotify/` | Rate limit and digest pattern (NS-16) |
| Agent feed sync | `internal/vulnfeed/` (ADR 0011 amendment 1, va-tickets) | Reputation feeds as a subpackage, inside the A1.2 import allowlist (NS-14) |
| API scopes and tokens | `internal/web/api/`, `internal/serverconfig/` | `netsec.reputation.write` (NS-15) |

Gaps (re-checked 2026-11-21): the libraries exist (`internal/netreach/eval.go`,
`internal/netadvisor/netadvisor.go`, `internal/edl/render.go`,
`internal/reputation/match.go`), but no package outside them imports them, so
nothing is wired: no advisor store, log read methods, log store, reputation
store, EDL endpoint or zone trust classes are reachable from nebula-server.
Previously: "Gaps: no reachability model, no advisor store, no log read methods,
no log store, no reputation store or matcher, no EDL endpoint, no zone trust
classes."

## Tickets

Each row is one agent job: tests first, `make check`, no new dependencies,
no network access in tests (loopback TLS servers and Unix sockets in
temporary directories only, recorded fixtures from NS-03). **P** = touches
a protected path and needs explicit maintainer authorization in that
ticket. Order is the column "After".

### Phase 0: decision and lab facts

| Ticket | Scope / paths | P | After | Acceptance |
| --- | --- | --- | --- | --- |
| NS-01 | This plan, `docs/adr/0012-network-security-advisor.md` | yes (ADR) | — | Done for Q1–Q10: maintainer accepted the ADR on 2026-11-11 09:18, answers recorded in the ADR ("Decisions 2026-11-11") and here (previously: Q1–Q11 open). Q11 still open |
| NS-02 | Spec revision: `docs/spec/{01,03,04,07,09,12,13,16}*.md`, `docs/threat-model.md` | yes | NS-01, NS-03 | Every new table, retention, scope, event, read method and limit mapped; ADR 0012 threat items in the threat model; links resolve |
| NS-03 | Lab verification note `docs/implementation/network-security-lab.md`; sanitized fixtures under `testdata/` of the parser packages (no secrets, public names, real subnets, addresses, serials or exact releases) | no | — (may run before acceptance) | Each *verify* in ADR 0012 answered with device family, release train and document version: NAT/security evaluation order and pre-/post-NAT matching; default security rule element path and overrides; `profile-setting`, `negate-*`, `schedule`, `log-setting` paths; XML API log query (async job, `nlogs` cap, field names, permissions of a separate read-only log role, Q1); custom report aggregation option; log volume per lab hour against the cap; EDL authentication options (basic, client certificate), EDL capacity of the model, behaviour when a pull fails; feed formats, update intervals, terms and shortest prefix per feed (Feodo, SSLBL, Spamhaus DROP/EDROP, FireHOL level1) |

### Phase 1: model, priority and advisor (server only, no new device reads)

| Ticket | Scope / paths | P | After | Acceptance |
| --- | --- | --- | --- | --- |
| NS-04 | PAN-OS allowlist additions and parsers: `internal/netdevredact/` (allowlist), `internal/panapi/{rules,config}.go` (fields), fixtures | yes (`internal/netdevredact/`) | NS-01, NS-03, Q11 = yes | Only if Q11 allows the change to the accepted ADR 0010 allowlist; only the ADR 0012 D2 element paths added; fail-closed keyword rule unchanged and tested on the new elements; profile and group **names** only; unknown elements still dropped with marker; fixtures from NS-03 parse; fuzz |
| NS-05 | Reachability library `nr-v1`: new `internal/netreach/{snapshot,place,nat,eval,explain,limits}.go`, tests, fuzz | no | NS-01 (accepted) | Table tests per verdict; same-L2 → `not_filtered` in a flat-network fixture; NAT pre-NAT address/post-NAT zone; reverse-NAT lookup: a query from `internet` (or another zone) to a host's internal address also evaluates, on its pre-NAT packet, every destination NAT rule that translates to that address and port, so a port-forwarded service with an allow rule → `allowed`, never `denied` via the default interzone rule (test with a WAN-address port forward; without a matching NAT rule the same query stays `denied`; a NAT rule with an unevaluable object → `unknown`; the chain lists every pre-NAT destination tried); `netbird` source: a destination that is a NetBird peer (NetBird interface in `net.facts`) or is reached through a routing peer off the firewall path → `not_filtered` "overlay path bypasses the firewall", missing host data or unknown routing peers → `unknown`, never a firewall `denied` even with a deny rule for the NetBird zone (test per case; a proven firewall-crossing NetBird path still gets the rule verdict); first match wins; disabled skipped and listed; negation; conditional (App-ID, user, URL category, schedule, service `application-default`) continues to the next unconditional match, for allow and deny rules alike; a conditional deny followed by a later allow (conditional or not) or the default intrazone allow → `conditional`, never `denied`, and never counted as mitigating (test per condition kind); a conditional deny whose fall-through is an unconditional or default deny → `denied`; a conditional deny followed by an unevaluable rule → `unknown`; unevaluable rules (ADR 0012 D2 fail-safe, "Required tests (NS-05)" item 1), one test each: a deny rule with `rule-type` intrazone, with `source-hip`/`destination-hip`, with a `<dropped:…>` marker on the rule or a referenced object or group, with another field outside the allowlist, and a snapshot without negation flags or without default rules → `unknown` with the reason "rule <name> unevaluable: <field or marker>", never `denied` or `allowed`, the rule listed in the chain; a NAT rule with a `<dropped:…>` marker (dropped translated-address sub-element) or a field outside the allowlist (`disabled`) → NAT step `unknown`, and a query to the host's internal address gives `unknown` through the reverse-NAT lookup, never `denied`; fixtures reused by NS-07, NS-08, NS-10, NS-16; a private or special-range address (RFC 1918, CGNAT, ULA, link-local, and the other D2 ranges) outside every IPAM subnet → `unknown` "private address outside known subnets", never placed in the WAN zone via the default route and never `denied` (test with source and destination side; a public address outside known subnets still follows its route; a proven specific route for the range still places it); FQDN/EDL/dynamic/region objects → `unknown`; a known IPAM subnet owned by no firewall interface → `unknown` "subnet not on a firewall interface", never `denied` by the default interzone rule (test with source, destination and both sides unowned; same-subnet pair stays `not_filtered`); multi-vsys → `unknown`; stale or `incomplete` input → `unknown`; every limit is a named constant tested at limit and limit+1 with `unknown` "limit reached"; snapshot hash ignores `raw_digest`; determinism (same hash + version → identical output) |
| NS-06 | Reachability job and store: server migration, new `internal/netreachstore/` | no | NS-02, NS-05, ND-16 | Recompute on new dataset version and at most hourly; wall-clock budget; verdicts keyed by snapshot hash and model version; old snapshots pruned with their consumers; a policy or object change marks dependent results void before recomputation |
| NS-07 | `vu-prio-v2` and mitigation records: `internal/vulnprio/`, `internal/vulnstore/` (mitigation table), server migration | no | NS-02, NS-06, VU-10 | Every exposure level and the KEV floor tested; a listening service never below 0.4; `not_filtered` from the own segment or any zone never counts as mitigated (test: all zones `denied` except own segment `not_filtered` → 0.4, summary "not filtered"); reachable only from the own segment while that segment contains a zone of class `untrusted` or `unknown` → no mitigation, 0.4, no 0.3 level (ADR 0012 Q7; test); v1 kept and shown beside v2 until retired; fail-closed cases each a test (stale input, policy change, object change, `unknown`, contradiction by flow or allowed log aggregate in 24 h, port unknown, a path through an unevaluable rule or uncollected default rule (NS-05 fail-safe fixtures), conditional deny followed by an allow) → v1 exposure and "mitigation unknown: <reason>"; a port forward from `internet` to the finding's port (internal address otherwise denied by the default interzone rule) keeps expo 1.0 and is never listed as mitigated (test); a `netbird` overlay path that bypasses the firewall or is not proven keeps expo 0.7, never 0.4 (test); no state, closure or D5 path touched (test: mitigated finding stays `open`, closure preconditions unchanged); tier rise after void raises `vuln.critical_new` under D9 dedupe |
| NS-08 | Attack-path edges from the model: `internal/attackpath/sources/` | no | NS-06, VU-22 | `allowed`/`conditional` → policy edge, `not_filtered` → L2 edge "assumed", `denied` → no edge only from fresh inputs; a path through an unevaluable rule or an uncollected default rule (ADR 0012 D2 fail-safe, for example a snapshot without the Q11 elements) gives `unknown`, never `denied`, so its edge stays flagged "assumed" (test with the NS-05 fail-safe fixtures; previously: a `denied` from a snapshot without the Q11 elements kept the edge "assumed"); `unknown` → "assumed"; graph snapshot hash includes the reachability snapshot hash; `ap-v1` numbers unchanged for golden graphs without firewall data |
| NS-09 | Advisor checks `na-v1`: new `internal/netadvisor/{shadow,anyany,profile,hits,dns,mgmt,contradiction}.go`, tests | no | NS-05 | Shadowed vs partial overlap vs "cannot decide" (also when a shadowed or covering rule is unevaluable, ADR 0012 D2 fail-safe); a check that cannot be evaluated reports "cannot decide" or "data not collected", never "no longer fires" (test per check: `shadowed-rule` with an unevaluable object, or with a shadowed or covering rule that is unevaluable per the NS-05 fail-safe fixtures, `mgmt-from-untrusted` whose path reaches an unevaluable rule or uncollected default rule and is therefore `unknown`, `allow-without-profile` without NS-04 data); any-any variants; profile check only with NS-04 data, else "data not collected"; zero hits only with ≥ 30 days observed since the later of creation and reset, reset time in evidence, never a delete proposal; DNS bypass (53/udp, 53/tcp, 853/tcp) against the designated resolver, which is the firewall only (its interface addresses; Q9; test: DNS to an internal resolver other than the firewall fires), and against permissive DNS rules; management targets × untrusted classes incl. `not_filtered` and `unknown`; unknown zone class counts as untrusted (Q9; test) |
| NS-10 | Advisor store and pages: server migration, new `internal/netadvisorstore/`, `internal/web/ui/` (one "Network security" overview page linking into the ADR 0010 firewall view for rule findings and what-if, the traffic-map overlay for reachability and the vulnerability page for mitigation; Q6), templates | no | NS-02, NS-09, NS-06, ND-20 (Q10) | NOS resolves only on a fresh snapshot complete for the check (every input fresh and not `incomplete`, no rule or default rule the check touches unevaluable per ADR 0012 D2 fail-safe, every element the check needs present); an existing finding is never resolved by "cannot decide", "data not collected", an `unknown` verdict or a snapshot with an unevaluable rule the check touches (for example without the Q11 elements), it stays and shows "not evaluated since" (test per case: `shadowed-rule` and `mgmt-from-untrusted` findings stay open on such a snapshot and resolve on a complete one); acknowledge with reason and expiry (default 90 and maximum 365 days per Q9, named constants tested at maximum and maximum+1) bound to check ID/version, rule UUID and the rule-scoped digest (tests: change to the rule, a referenced object or group member, a covering rule, or the rule's relative position re-opens; an unrelated rule change does not; new check version re-opens); log- and flow-derived evidence stored as references and pruned/reduced with its source (injected time); export carries counts only, no endpoint, destination or flow from logs or the traffic map (test per check); zone trust classes and management targets as audited admin settings; admin-only; device text escaped; strict CSP asserted; explanation chain rendered as text |
| NS-11 | Segmentation proposals `sp-v1` and what-if: `internal/netadvisor/{segment,whatif}.go`, UI | no | NS-07, NS-08, NS-10 | Deterministic grouping by role, tag, kind, then communication; operator overrides; crossing flows aggregated; minimal allow list as text; coverage window stated; what-if on a copied snapshot lists findings mitigated (tier before/after), paths cut, flows broken (traffic map 21 days, log aggregates 30 days per Q2) and the ADR 0010 D5 CRITICAL flag (flat network: any deny overlapping `<lab-net>` or `any`); nothing stored as a proposal; no submit to any change path (test) |

### Phase 2: firewall logs

| Ticket | Scope / paths | P | After | Acceptance |
| --- | --- | --- | --- | --- |
| NS-12 | Typed log reads: `internal/panapi/logs.go` (query, job poll, parse), `internal/executor/` dispatch and minimisation, `internal/netdevcontract/` log aggregate contract, device read-lease methods in `internal/schedgrant/` and `internal/permit/` | yes (`internal/executor/`, `internal/permit/`) | NS-01 (Q1 = API, decided), NS-02, NS-03, ND-13 | The log methods use a separate read-only PAN-OS log role and key held by the executor, never the phase-1 config read key, and that key is used by no other method (Q1; test); parameters only `(device_id, hour)`; fixed query, no caller filter/xpath; every ADR 0012 D5 "dropped always" field absent from every output, one test per field: source-user and every User-ID field, URLs, URL categories, file names, file hashes, packet captures, X-Forwarded-For, host names, device serials of endpoints, session IDs, NAT-translated source ports; hour truncation; per-hour key cap with top-by-sessions and `incomplete` plus dropped count; paging of one hour in at most `MaxFWLogPagesPerHour` = 20 executor-built pages inside the call's request, poll and wall-clock budgets (test: an hour of more than 5,000 records reaches the key cap; every distinct key is kept until the last page and the top-by-sessions selection runs once over all of them, with the working set bounded by `MaxFWLogWorkingKeys` = 100,000 and by the fixed byte budget `MaxFWLogWorkingBytes` = 64 MiB, accounted as `FWLogKeyChargeBytes` = 256 per key plus `FWLogValueChargeBytes` = 64 and the byte length of every set value (previously: the byte length only), checked before admission (spec 09 v31-09-03; previously: "a stated memory budget" set by NS-12) (test: a key that is small on the first pages and large overall is kept; 100,000 distinct keys with one value of at most 16 bytes per set stay inside the budget; 100,000 keys with 32 short values each stop with `memory_cap`; measured heap growth stays below the charged total; keys with 8 maximum-length values per set stop the call with `memory_cap`, a deterministic partial top-by-sessions result, the pages read stored and no further job started); a full last page → `nlogs_cap`; an exhausted budget → `job_failed`; several reasons stored together); XML limits; loopback TLS fixtures; fuzz; lease binds the new methods and budgets; no change dispatch |
| NS-13 | Collector, log store and threat notification: `internal/netdevcollect/` (schedule the two methods), server migration, new `internal/fwlogstore/`, `internal/notify/` (event `netsec.threat_critical`) | no | NS-02, NS-12, ND-14, ND-16 | Hourly aggregates; retention and prefix reduction per Q2 (7-day full external addresses then /24 and /48, 30-day aggregates; no exception for hit addresses, previously exempt) with injected time; `fwlog_evidence` IDs re-pointed on merge and deleted with their row (test); a catch-up hour older than 7 days at ingest is stored with external addresses already reduced to /24 or /48 and merged in the ingest transaction, including a re-read that replaces an already reduced hour, and creates no hit, threat episode or notification (injected time; test: after the re-read no full external address of that hour is in `fwlog.db`); pruning hourly within `MaxNetsecPruneDuration` = 10 min, one transaction per device hour for the reduction and at most 5,000 rows per deletion transaction (spec 03 v31-03-05; tests with injected time: a run that hits the budget commits the transaction in progress, leaves no half-reduced hour and continues next run; overdue rows are shown as "retention overdue" and audited once; readers apply the 7-/30-day boundaries by age, so an overdue unreduced row is shown reduced and never matched); `MaxFWLogThreatEpisodes` = 20,000 with no eviction, and a critical threat without an episode row counted in the digest as "not deduplicated, cap reached" (test); excluded from the instance backup (Q2; test); admin-only access; no export path; `netsec.threat_critical` for threat aggregates with action allow/alert at severity critical (Q8; test: lower severity or action drop/reset does not notify), dedupe per (threat ID, internal endpoint, external address) episode in `fwlog_threat_episodes` inside `fwlog.db` (never in `nebula.db` or a backup; test), external address reduced after 7 days and the row pruned 30 days after the episode's last hour (injected time; test; previously: no store named for this state); two ended episodes whose external addresses fall into the same /24 or /48 merge into one row with the earliest first hour, latest last hour and latest notification time, and a new match after the reduction opens a new unreduced episode (test), ADR 0011 D9 rate limit and digest, structured fields only and never the external address in webhook/ntfy/Telegram text (test) |
| NS-21 | Firewall layer of the traffic map (S15): `internal/web/ui` (admin-only map model with the layer), `internal/web/api/trafficmap` (unchanged contract: never carries the layer), renderer layer toggle | no | NS-02, NS-13, TM19 | Layer off when the map opens and switchable; data only in an admin web session's model, absent for a non-admin and in `GET /api/v1/trafficmap` (test); external addresses older than 7 days shown only as /24 or /48, also when the address has a reputation hit and also for an hour re-read by catch-up when it was already older than 7 days (reduced at ingest), and nothing older than 30 days (injected time; test); never merged into ADR 0009 totals or top-5 sets; `incomplete` hours labelled; no export; text only in the sandboxed iframe |

NS-13b (syslog receiver) is dropped: Q1 decided no syslog receiver
(previously planned only if Q1 chose syslog).

### Phase 3: reputation

| Ticket | Scope / paths | P | After | Acceptance |
| --- | --- | --- | --- | --- |
| NS-14 | Agent reputation feeds: new `internal/vulnfeed/reputation/` (inside the ADR 0011 A1.2 import allowlist), agent config for origins | no | NS-01, ADR 0011 amendment 1 merged, vulnerability agent tickets va01–va08 (Q10) | Feodo, SSLBL, Spamhaus DROP/EDROP and FireHOL level1 enabled by default, no API keys and no keyed feed (AbuseIPDB, CrowdSec later, Q3; previously optional keys); origin allowlist and A1.5 egress; verified TLS, no cross-origin redirects; size and decompression limits; content dates; normalisation to `(CIDR, category)`; no per-address lookup code path exists (test); `TestVulnAgentImportsOnlyAllowlist` still passes |
| NS-15 | Reputation API and store: `internal/web/api/` (upload endpoint), `internal/serverconfig/` (scope `netsec.reputation.write`), server migration, new `internal/reputation/{validate,store}.go` | no; yes if token handling in `internal/web/auth/` changes | NS-14 (contract), NS-02 | Fixed feed ID list; special, private, CGNAT, documentation, reserved ranges and IPAM/NOS-path overlaps dropped and counted; categories `^[a-z0-9][a-z0-9._-]{0,31}$` with `MaxCategoryBytes` = 32, validator aligned with the spec pattern (test at 32 and 33 bytes, a leading `-` or `_` refused, `.` accepted; previously spec 09 said 64 bytes and the validator differs in its character set); prefix minimum /16 IPv4 and /32 IPv6 as named constants (tested at /16 and /15, /32 and /31; no per-feed override until a separate maintainer decision after NS-03, and never from the snapshot); per-feed and total caps (refuse, previous stays, "feed stale"); content date high-water mark and future-date refusal; plausibility hold for an admin, the first snapshot of a feed always held (test); at most one held snapshot per feed, held entries counted toward the 400,000 total (test: repeated implausible uploads do not grow storage); scope `netsec.reputation.write` added to the existing vulnerability agent identity, no new token (Q3; test: the agent token uploads snapshots and still has no read scope for flows, logs, endpoints or findings); scope grants no read; token source-bound and rotatable |
| NS-16 | Matcher, hits and notifications: `internal/reputation/{match,hits}.go`, `internal/notify/`, UI (hits on the "Network security" page and the traffic-map overlay, Q6) | no | NS-13, NS-15 | Prefix trie matcher over log aggregates, flows and endpoints; hits with allowed vs denied, direction, internal endpoints linked to traffic map and assets, first/last seen, snapshot; delisting ends the episode; hit retention per Q2: external address and totals 90 days, internal endpoints and per-endpoint sessions and bytes only as opaque references (`fwlog_evidence` or ADR 0009 row IDs) that follow the source retention, and no row of `netsec_reputation_hit_refs` or `netsec_advisor_evidence_refs` holds an address or prefix (test: scan of `nebula.db` after matching finds no aggregate address except the hit's own external address); only unreduced addresses match (test with injected time: at day 31 the hit shows no internal address, endpoint ID or label, only the endpoint count and totals; at day 91 the hit is pruned); `netsec.reputation_allowed` dedupe per (address, endpoint, feed) episode in `netsec_reputation_notify_state` keyed `(hit ID, endpoint reference, feed ID)`, unlabelled endpoints named only by an opaque `fwlog_endpoints` ID (no extra address in `nebula.db`; previously: "kept on the hit and its opaque references"), tests with injected time: an episode spanning 40 days of hourly matches notifies once per key, also after its first hour's references were pruned at day 30; a second feed or a second endpoint of the same address notifies once each; a match 24 h after the last one notifies again; the same unlabelled endpoint seen in a log aggregate and in a flow is one key; `fwlog_endpoints` retention per source (spec 03 v31-03-06; previously untested), tests with injected time: a flow-only endpoint is deleted 21 days after its last flow hour (and earlier when the admin shortened the ADR 0009 retention), never kept to day 30; a log-only endpoint is deleted 30 days after its last log hour; an endpoint seen in both is kept until the later bound; the matcher updates `last_log_hour` and `last_flow_hour`; no row is deleted under an open dedupe episode with the default 21-day flow retention; with a flow retention shortened below 24 h the flow-only endpoint row is deleted at its flow bound, its dedupe rows are deleted by the next pruning (the episode ends) and the next match notifies again once (previously: no defined behaviour); a dedupe row whose `fwlog:` reference no longer resolves is deleted by the next pruning; with the pruning held back (fail-safe reading, spec 03 v31-03-05; fix round 2), an endpoint row past both its bounds, including a flow bound shortened by the admin after the row was written, is not resolved by the matcher: the next match deletes it and its dedupe rows, creates a new ID and notifies again; the `nebula.db` address scan above also covers this table, 10 per hour plus digest, structured fields only and never the external address in webhook/ntfy/Telegram text, no setting to enable it (Q8; test; previously omitted unless enabled); third-party messages carry only managed-host or IPAM asset labels, otherwise "internal endpoint in zone X", never an observed device name (test); denied-only hits counted daily, no message; `netsec.feed_stale` per feed and episode; job budgets and output caps of spec 03 v31-03-05 (previously: none named), tests with a feed inside the 400,000-entry and /16 limits that matches every aggregate: the matcher stops at `MaxReputationMatchDuration` and each per-run cap after the hour's transaction, writes allowed matches before denied ones, marks the hour `match_truncated` in `netsec_job_runs` with a continuation mark (ordinal position bound to the hour version and the reputation generation, no address), continues that hour at the mark in the next run before any later hour; a snapshot of another feed accepted, superseded, withdrawn or purged between the two runs, and a re-read of the hour, restart the hour at position 0, and the test asserts that every match of the unchanged feeds is written, and for the restarts by snapshot changes written exactly once with its totals counted once; after the re-read it asserts only that no match is lost, since the re-read replaces the source row IDs and totals counted once after a re-read are an open question to the maintainer (follow-up ns02gg, fix round 2; previously: "totals counted once" also asserted after the re-read, which the idempotency per source row ID does not carry; before that: bare position, untested; spec 03 v31-03-05); a restarted hour progresses because matches that write nothing new count toward no cap and does not advance the watermark until it is finished (previously: continued with the next hour, losing the rest), counts an hour or an open rest still unmatched at day 7 as "not matched (budget)" and the allowed matches among them in the digest; accepting a snapshot starts a re-match pass for its feed over the unreduced hours up to the watermark (spec 03 v31-03-07), tests with injected time: a newly accepted snapshot creates hits for an address seen 3 days earlier; a match whose hit already references the same source row adds the feed but not the totals again; the pass stops at `MaxReputationRematchDuration` or `MaxReputationRematchHoursPerRun` and continues at its mark; a newer snapshot of the feed replaces the open pass; hours aged past 7 days are counted as "not re-matched (budget)"; with several snapshots (fix round 2; previously: one snapshot only): a pass walks hours newest first, gets its reserved share and at most half of each per-run cap even when new source hours would fill the run, and leaves the regular matcher the other half; a feed that gets a new snapshot every run, with several sources, still has its newest hours re-matched against each snapshot, and the replacing pass inherits the replaced pass's turn and "not re-matched (budget)" count; with two feeds the one whose pass is replaced every run does not keep the other's pass from progressing; hits link to every snapshot they rest on in `netsec_reputation_hit_snapshots` (fix round 2; previously: one snapshot column), tests: a hit matched under feed A and then extended by a re-match pass of feed B has links to both snapshots; a hit seen under two snapshots of one feed has one link, with the older snapshot as origin and the newer as last confirming snapshot (maintainer decision 2026-12-03; previously in this revision: last-seen snapshot; previously: one link naming the newer snapshot only, follow-up ns02gg; before that: two links), a later match under S' in a later source hour extends only that link's hour range, a match written under a snapshot older than the link's last confirming snapshot leaves the row unchanged, its hour range included (previously: untested), and a feed uploading a new snapshot every hour for 7 days over the same persisting hits leaves exactly one link per hit and feed, reaches neither link cap and marks no hit "snapshot links truncated"; the per-snapshot hit count equals the link rows whose origin is the snapshot (previously: the link rows naming the snapshot); at `MaxReputationHitSnapshotLinksPerHit` and `MaxReputationHitSnapshotLinks` no new hit is created without its first link and an existing hit is marked "snapshot links truncated"; test (fix round 1; previously: no replacement at a cap was tested, so refusing it would pass): with `MaxReputationHitSnapshotLinksPerHit` reached on a hit, and separately with `MaxReputationHitSnapshotLinks` reached, a match of that hit under a newer snapshot of a feed it already has a row for updates only the last confirming snapshot and hour range of that row and keeps its origin, adds no row, does not mark the hit "snapshot links truncated", and counts as extending the hit toward `MaxReputationHitWritesPerRun`; purge acceptance cases, all **final**, nothing provisional (spec 03 v31-03-02, v31-03-08; maintainer decisions 2026-12-03, purge rule 2026-12-03 17:47, and 2026-12-04, designfragen #6, #8 and #9; previously in this revision, fix round 4: case (1) asserted the hit's categories unchanged, which contradicts the reset to the kept snapshot's set, and no case tested the category reset or a row selected only by its last confirming snapshot; before that: the purge of S for a link confirmed by S' was an open question to the maintainer and its assertion was marked provisional; before that: a purge of the older snapshot left the hit unchanged under rule (c) and a purge of the newer one removed the feed or deleted the hit, an assertion marked provisional until the maintainer decided, follow-up ns02gg, fix round 2); in each case S and S' are snapshots of the same feed F whose entries give the hit **different** category sets (for example S {botnet, spam}, S' {spam}), so a kept or a reset category set is visible: (1) a link first written under S and last confirmed by the newer S' stays after the purge of S, with **S' as its new origin**, `origin_categories` and `last_confirming_categories` both equal to the set of S', the categories recorded for F at the hit **reset to the set of S'** and the hit's totals and dedupe rows unchanged, also when F is the hit's only link and when S' is the feed's current accepted snapshot; (2) a link only from S (origin and last confirming snapshot S) is removed by the purge of S: the hit loses F and its categories for F under rule (b), or is deleted under rule (a) if that was its only link; (3) the link of (1) is removed the same way by a purge whose purge set, handled in the same batch, holds both S and S', and by a purge of S' followed by a purge of S (the stated residual risk); (4) a link whose origin S is outside the purge set and whose last confirming snapshot S' is in it (purge of S' alone) is selected by the batch although its origin is not purged, and is **rewritten**: it stays with origin S, its last confirming snapshot is set back to S, its `last_confirming_categories` to its `origin_categories`, the categories recorded for F at the hit are reset to the set of S and the totals stay unchanged; after every purge in (1) to (4) a query over both the origin and the last confirming column finds no link row that refers to a purged snapshot; (5) the per-snapshot hit count on the "Network security" page follows the origin: after the match under S' and before any purge the hit of (1) counts for S and not for S', after the purge of S it counts for S', a link first written under S' counts for S', and the audit entry of each purge in (1) to (4) counts the hits deleted, the hits that lost F, the links deleted, the links whose origin moved and the links set back under (c); test: a match whose dedupe row cannot be created (`MaxReputationNotifyStateRows` or `MaxFWLogEndpoints` reached) or whose new hit is refused by `MaxReputationHits` counts toward no per-run cap on the first walk and on a re-walk after a restart of the cut hour; a snapshot row stays while a link refers to it; an admin purge of a snapshot's hits needs a fresh WebAuthn assertion, selects the link rows whose origin or last confirming snapshot is in the purge set (previously in this revision: whose origin is in it), moves the origin of a selected row whose origin is in the purge set to its last confirming snapshot when that snapshot is outside the purge set, deletes the other selected rows whose origin is in the purge set, and then deletes only hits left without a link with their references and dedupe rows, removes the feed (categories, dedupe rows of the feed, totals unchanged) from a hit left with links to other feeds only, keeps the feed of a hit whose link for the feed has an origin outside the purge set and sets that link's last confirming snapshot back to its origin when it is in the purge set, resets the feed's categories at every kept hit to the kept snapshot's set (cases (1) and (4)), so no link row refers to a purged snapshot (previously in this revision: deleted every link row whose origin is the snapshot and left a link with another origin unchanged; before that: deleted its link rows, and left unchanged a hit whose link named a newer snapshot of the same feed), never deletes a "snapshot links truncated" hit and removes from it only the purged feed, and only when its link for that feed is deleted (previously in this revision: when that link had the purged snapshot as origin; before that: never changed it beyond its link), withdraws a current snapshot so the feed's next snapshot is held, frees the hit cap and is audited without an address; at the total caps (`MaxReputationHits`, `MaxReputationHitRefs`, `MaxReputationHitRefsPerHit`, `MaxReputationNotifyStateRows`, `MaxFWLogEndpoints`) no row is created and no existing row is evicted, a cut hit is marked "references truncated", and a match that cannot write its reference adds no totals (allowed ones set "allowed traffic not counted") but still updates first/last seen, the feed and its dedupe row and notifies (follow-up ns02gg); test: with `MaxReputationHitRefsPerHit` reached on a hit, restarting a cut hour five times by snapshot changes of another feed leaves that hit's totals equal to the sum over its reference rows while the source hours are within their retention (injected time before the reference rows are pruned; follow-up ns02gg, fix round 2; previously: without that bound) and the hour still finishes within the per-run caps (previously: totals as upper bounds, added again on every restart); and a match that would notify without a dedupe row is counted in the digest, never sent per episode; messages over the rate limit are not queued; every truncation is shown on the "Network security" page and `netsec_job_runs` holds no address |

### Phase 4: EDL (Q4 = yes, manual entries only)

| Ticket | Scope / paths | P | After | Acceptance |
| --- | --- | --- | --- | --- |
| NS-17 | EDL lists and entries: server migration, new `internal/edl/` | no | NS-02, NS-15 | Off by default; add by an operator (admin) with fresh WebAuthn assertion (ADR 0011 Q4 rule), reason, expiry; removal audited; no code path adds an entry from feed data, reputation hits or the agent token, and no automatic rule set from feeds exists (Q4; test; a hit only prefills the form); refusals (special ranges, IPAM, NOS path, firewall addresses, protected destinations) on add and publish; size cap → not published, previous stays; deterministic output, ASCII, one entry per line |
| NS-18 | EDL endpoint: `internal/web/` route `/edl/`, credential handling | yes if `internal/web/auth/` changes | NS-17, NS-03 | HTTPS only; basic credential (≥ 32 random bytes, shown once, stored hashed, rotatable) or mTLS per NS-03; no token in URL accepted; no cookies or session; source-address allowlist required (ADR 0012 D7), a pull from any other address refused before the credential check and audited (test); the allowlist refusal, a disabled list, an unknown list ID and a failed credential give byte-identical responses (test: from a non-allowlisted address an existing and an unknown list ID cannot be told apart); `Content-Type: text/plain; charset=us-ascii`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` (each asserted); every pull audited; "last pulled" shown |

### Phase 5: hardening and documentation

| Ticket | Scope / paths | P | After | Acceptance |
| --- | --- | --- | --- | --- |
| NS-19 | Security and browser tests: `test/security/netsec_test.go`, `test/browser/` | yes | NS-11, NS-16, NS-18 | No path from any advisor result, what-if, hit or EDL to a proposal, permit or device method; agent token cannot read flows, logs, endpoints or findings; hostile rule names, threat names and feed categories rendered as text; dropped log fields never stored; EDL refusals hold against a crafted feed; pages admin-only, not in the read-only API |
| NS-20 | Operator guide: `docs/operator/network-security.md` | no | NS-19 | Zone trust classes, management targets, how to read verdicts and "not filtered", setting up the separate read-only PAN-OS log role and key (Q1), retention and personal data (informing household members and guests), default feeds without API keys, EDL setup only in deny rules on untrusted/WAN zones, what NOS never does |

## Order and release

NS-01 (decision, done 2026-11-11 except Q11) and NS-03 (lab) first.
Now, after acceptance: NS-02 (spec revision) and the pure libraries NS-05
and NS-09 in parallel (NS-04 once Q11 says yes); NS-02
must be merged before the first ticket that adds a table, migration,
API scope or device method, that is before NS-06, NS-07, NS-10, NS-12,
NS-13, NS-15 and NS-17 (previously: before the first phase-2 ticket,
which let phase-1 migrations land unspecified). Then NS-06 → NS-07,
NS-08, NS-09 → NS-10 → NS-11 (phase 1 needs only ADR 0010 phase-1 data and
ADR 0011 VU-10/VU-22). Phase 2 needs ND-13/ND-14 (Q1 decided: API, no
syslog). Phase 3 needs ADR 0011 amendment 1 and its agent tickets. Phase 4
is built (Q4 = yes, manual entries only; previously only if Q4 said yes).
NS-04 only if Q11 says yes.

**Release placement (Q10, decided 2026-11-11).** This work package comes
**after ADR 0010 phase 1 (ND-16, ND-20)**; the reputation part (NS-14,
NS-15, NS-16) comes **after the vulnerability agent (va01–va08)**.
(Previously: release placement per Q10.)

## NS-12 state (2026-12-04, branch `agent/ns12-panos-log-reads`)

Built: the two reads as `NetDeviceRead` values and schedgrant read names
(`panos_log_traffic_hourly`, `panos_log_threat_hourly`) with `hour_unix`
as the only extra request field; the fixed query, job poll and allowlist
parser (`internal/panapi/logs.go`); the aggregate contract and limits
(`internal/netdevcontract/fwlog.go`); aggregation with the byte budget and
the read path with its own log key (`internal/executor/netdev_log*.go`,
vault entry `netdev-<scope>-lc`, envelope purpose `l`). Named budgets:
`FWLogPollInterval` = 2 s, `MaxFWLogPollsPerCall` = 240,
`FWLogCallBudget` = 12 min.

Open (outside the ticket's paths, follow-up needed before the collector
schedules the reads, NS-13):

- **Setting the log key**: done (previously open: no RPC or CLI).
  `nebula netdev log-credential set|rotate` calls the admin-only
  `SetNetDeviceLogCredential` / `RotateNetDeviceLogCredential`
  (`internal/executor/netdev_admin.go`), which share the block, commit,
  revoke and unblock steps of the read credential. They are separate RPCs
  so that an older executor refuses them instead of storing the log key as
  the read credential. A key for another family and the device's own read
  key are refused. Without a log key every log read fails closed with "log
  credential unavailable".
- **Lease binding of the log key version** (spec 07 v31-07-01): done
  (previously open: the target bound only the read key's version). A
  target naming a log read binds `permit.NetDeviceTarget.LogCredentialVersion`
  (JSON `log_credential_version`, omitted without log reads) like
  `CredentialVersion`; `netDevTargetMatches` compares it on approval, spend,
  re-check and after the call, so a log key rotated between calls makes the
  lease stale. `NetDeviceInfo.log_credential_version` carries the version
  to the CLI lease builder.
- **NS-03 verify**: field names (`tid`, `threatid`, `repeatcnt`), the
  `skip` paging parameter, the device time zone of `time_generated`, the
  action sets, and the real element count of a log entry. The page size
  is `FWLogPageRecords` = 1,250 (previously 5,000, which at about 100
  elements per entry would hit the ND-09 element limit of 500,000): sized
  for at most `FWLogMaxEntryElements` = 180 elements per entry with a
  reserve factor of 2, so a full page uses at most 45 % of the limit. An
  hour is read up to 20 × 1,250 = 25,000 records (spec 09 allows up to
  100,000); a busier hour is incomplete with `nlogs_cap`.

## NS-13 state (2026-12-05, branch `agent/ns13-fwlog-collector-store`)

Built:

- **Collector** (`internal/netdevcollect/fwlog_poll.go`,
  `cmd/nebula-netdev-collector -fwlog`, off by default): both log reads of
  every PAN-OS device with a log key, once per completed UTC hour,
  `FWLogReadDelay` = 10 min plus up to `FWLogReadJitter` = 10 min after the
  hour; inside the device worker, so one request per device; catch-up hour
  by hour no sooner than the 15-min floor; failures retry the same hour
  with the ADR 0010 backoff; `FWLogMaxCatchUp` = 48 h, older pending hours
  are skipped and logged. No state across restarts (starts with the last
  completed hour); gaps show on the server. Payloads are converted to the
  contract form and validated before they are spooled
  (`panos_log_traffic_hourly`, `panos_log_threat_hourly`,
  `MaxFWLogSpoolBytes` = 96 MiB).
- **Spool take-over** (`internal/netdevcollect/fwlog_import.go`): take,
  strict decode and revalidation, device and trust-generation check, store
  in one transaction, then confirm; a redelivery after a crash between
  commit and confirm is a duplicate (same collection time). The dataset
  importer ignores log files (its "superseded" rule would delete hours).
  The spool's per-device replay watermark does not apply to log hours: a
  log record versions its own hour, and the store versions each hour by
  collection time, so only the exact name of a confirmed record is a
  replay. Previously an hour left in the spool by a transient read failure
  was discarded as a replay once a newer hour of the same device and read
  was confirmed. Every discarded log record is logged with its reason.
- **Store** (`internal/fwlogstore/`, own file `<data_dir>/fwlog/fwlog.db`,
  0700/0600, embedded migration): tables of spec 03 v31-03-02 except
  `fwlog_endpoints` (NS-16 creates its rows); an hour and its
  `fwlog_hours` row in one transaction; a re-read replaces the hour only
  with a newer collection time, and an incomplete re-read never replaces a
  complete hour (*implementation choice*); evidence re-pointed or deleted;
  reduction at ingest for hours older than 7 days (no episode, no
  notification); hourly `Prune` (30-day deletion in transactions of
  5,000 rows, one transaction per device hour for the reduction, 10-min
  budget, overdue count and age, one audit entry per overdue episode);
  readers apply the 7/30-day rules by age (`HourRows`, `Status`).
- **Threat episodes**: `(threat ID, internal, external)` rows opened or
  extended in the ingest transaction for allow/alert + critical, 24-h gap,
  `MaxFWLogThreatEpisodes` = 20,000 without eviction (counted), reduction
  and merge of ended episodes after 7 days, deletion after 30 days. Both
  episode columns are classified by the same internal/external rule, so
  when both ends of a match are external the source in `internal_addr` is
  reduced after 7 days too, and the alert carries no internal address
  (previously only `external_addr` was reduced).
- **Missing hours** (`Status`): counted over the 30 days from the first
  hour the source ever delivered (or the window start, if later) up to the
  last completed UTC hour, with a 1-h pending grace (`PendingGrace`), so
  gaps before, between and after stored hours (collector stopped, behind,
  catch-up skip, log key gone) are visible. Sources come from
  `fwlog_sources` (migration 0002: device, log type, first and newest
  hour, no address, not pruned), so a source silent for more than 30 days
  stays listed with every hour missing (previously it vanished, and the
  gap before the oldest in-window hour was not counted). A source that
  never delivered an hour is not known to the store (the log key lives in
  the executor) and is not listed. A removed device's source stays listed.
- **Overdue count** uses the run's start time, as deletion and reduction
  do (previously a fresh clock read, so an hour crossing a boundary during
  the run could start a spurious overdue episode).
- **Notification** (`internal/notify/netsec.go`): `NetsecGate`, the spec 13
  rule, structured fields only (no address field), 10 per hour, the rest
  and capped matches counted into an hourly digest (logged as `digest`).
- **Server** (`cmd/nebula-server/fwlog.go`): import every 30 s, retention
  hourly, also on the `fwlog/fwlog.db` of every
  `<data_dir>.pre-restore-<time>` copy (symbolic links skipped, no store
  created in a copy without one), admin-only plain-text status line
  `GET /firewall-logs/status` (last hour, incomplete and missing hours,
  overdue).

Open (outside NS-13's paths):

- **Notification log code** for `netsec.threat_critical`
  (`internal/notifylog` KindCode and the server.db CHECK migration). Until
  it exists the gate does not send the per-threat message (it would be
  unlogged, against spec 13) and counts it in the digest instead.
- **Job state in `nebula.db`**: spec 03 names `netsec_job_runs` in
  `nebula.db`; NS-13 keeps only the overdue episode start in
  `fwlog_job_state` inside `fwlog.db` (counts only) and writes the summary
  to the log; the table follows with NS-16 (server migration outside the
  paths of this ticket).
- **Endpoint labels**: messages name the internal endpoint by zone only;
  managed-host and IPAM labels follow with NS-16.
- **Path**: spec 03 names `/var/lib/nebula/server/fwlog.db`; the store
  needs a private 0700 directory, so it is `<data_dir>/fwlog/fwlog.db`
  (as the ops notes). Not in `nebula backup` either way. `nebula restore`
  keeps the old data directory as `*.pre-restore-<time>` including its
  `fwlog/fwlog.db`; the server's hourly retention job now prunes and
  reduces it as well (previously nothing did and the admin guide asked
  the operator to delete it by hand).
- The log key setting (NS-12 open item) is merged (#1006); a key must be
  set per PAN-OS device before any read succeeds (previously: "still
  needed before any read succeeds").

## Budget end of a log hour (spec revision v34-04-01, 2026-12-05)

Decided (maintainer, designfragen #13 option B; spec 07 v34-07-01, spec 09
v34-09-01 and v34-09-02; previously linked as v31-07-01 and v31-09-01): a
budget that ends before the last page marks the hour
`incomplete` with its own reason `budget_exhausted` (previously
`job_failed`); a timed-out or failed job stays `job_failed`; the collector
never re-reads a `budget_exhausted` hour automatically, only on an admin's
request; the reason is shown like every other reason.

Derived rules (not maintainer decisions, v34-04-01): the no-re-read rule
covers an hour whose reasons include `budget_exhausted` next to others; the
hourly schedule, the catch-up and the retry of failed reads all count as
automatic; an admin-requested re-read follows the rules of every re-read.

Open (implementation follow-up; previously the open point of ns12gf1, which
made a used-up lease budget end the hour with `job_failed` instead of
failing the call):

- **Reason value.** `netdevcontract.FWLogReasonBudgetExhausted`, the
  `NetDevFWLogReason` enum in `proto/` (protected) and the executor's
  budget end in `internal/executor/netdev_log.go` (protected; today
  `FWLogReasonJobFailed` on `ErrBudget`); the store's reason set and the
  spec 03 `fwlog_hours` row (spec 03 is outside this revision's paths and
  still lists five reasons).
- **No automatic re-read.** The collector (`internal/netdevcollect/fwlog_poll.go`)
  retries only failed calls and spools an incomplete hour as is, so it does
  not re-read such an hour today; a test must keep it so.
- **Display.** Status line, log view, Firewall layer, advisor evidence and
  the admin guide's reason list name `budget_exhausted`.
- **Admin request** and the line between `budget_exhausted` and
  `job_failed` for the poll count and wall-clock budget: open questions to
  the maintainer in spec 07 v34-07-01; nothing is built before they are
  decided.

## Follow-up items (not phase 1, no ticket)

- **NetBird VPS auth-failure logs (open).** Fail2Ban and Caddy
  authentication-failure logs from the IONOS VPS that hosts NetBird as an
  optional, operator-provided additional reputation and attack source,
  read through the host's normal NOS read path once the VPS is enrolled
  (ADR 0012 "Follow-up items"). Needs its own decision before a ticket.
- **Earlier minimisation of internal addresses** in log aggregates and a
  **shorter per-feed prefix minimum** (after NS-03): not decided with
  Q2/Q3 (ADR 0012 "Decisions 2026-11-11").

## Non-goals

As ADR 0012: no device change, no auto-block, no automatic EDL entries
(no automatic rule sets from feeds, Q4; previously open as Q4b), no
syslog receiver (Q1), no change to ADR 0011 closure rules, no
per-address reputation lookups, no feed egress from the server, no
payload, URL or user identity storage, no host-firewall modelling in
`nr-v1`.
