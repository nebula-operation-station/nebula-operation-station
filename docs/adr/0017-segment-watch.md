# ADR 0017: Segment watch (new devices per segment) and management address directory

Status: **Proposed, 2026-11-30.** Awaiting the maintainer's answers to the
open questions below; do not implement before that decision. Nothing here
is implemented. Every statement about existing code carries a
`file:line` reference checked on `main` on 2026-11-30 (commit `a1acde1b`);
every assumption that could not be checked is marked *verify* and is
checked in the ticket that implements it.

History:

- 2026-11-30: first draft from the maintainer's requirements (Axel, chat
  2026-11-30): feature A "segment watch" and feature B "management address
  directory".
- 2026-11-30, round 1 (Claude): review fixes. S1 ingestion reads the stored
  `net.facts` result itself, because the traffic store keeps no interface
  (D2, D7; previously "from existing stores after the `trafficingest` sync");
  baseline window bounded to 7 days with a visible state and a finding
  "baseline incomplete" (D4); per-source share limit, flood finding,
  admin source purge with audit and 30-day retention for unconfirmed rows
  (D7, T1); network device own MAC narrowed to what the contract carries
  (D3); non-admins get `403` (D9; previously `404`); vendor names limited to a
  fixed character set (D8, D10); a refresh job writes the directory seen
  table, the page GET writes nothing (D11); credential query keys matched
  by whole tokens (D12).
- 2026-11-30, round 2 (Claude): review fixes. Baseline rows no longer
  count against the per-source flood share; only rows that entered as
  `new` do (D7; previously every unconfirmed row). A per-source bound
  across all segments, a separate bound for baseline rows, and a rule
  for the total cap that throttles only the top source instead of every
  segment (D7, T1; previously the total cap was not resolved per
  segment). Silent baseline windows open only on first coverage at
  enable or on an audited re-baseline; a source that first covers an
  already watched segment gets a late window whose rows are flagged
  `late` with one bundled finding per source; pause, purge, stale,
  re-enable and rule edits are defined (D4, T12; previously "starts
  covering later" opened a silent window and was undefined). Host source
  staleness no longer rests on a read cadence that does not exist (D6,
  *verify*); SW-06 may export the `hops.go` filters and lists
  `internal/trafficingest/` (D1, D7, steps); `host-if` names host and
  interface (D2); no link-local fallback across segments (D2); the
  credential text check is case-insensitive, knows `pw`, `pin`,
  `community` and is a best-effort hint only (D12, T7).
- 2026-12-02, follow-up to #922 (Claude): remaining round-2 findings.
  The directory seen table gets a named bound per object and in total,
  an eviction rule for the oldest stale rows, a finding and a size
  estimate (D11; previously unbounded, about 11,500 rows per hostile
  device in 30 days), with threat T13. Credential query keys: list extended and a suffix
  rule for the core words; the key check is best-effort too (D12, T7;
  previously only the text check was). The link-local fallback falls
  through to `prefix` in every failure case (D2; previously "Unassigned"
  and "falls through" both stated). Coverage at first enable is defined
  (D4). "First seen" refers to the `(segment, MAC)` row, not the source
  (D4). Rows from a complete silent baseline keep the 365-day retention
  (D7; previously the 30-day rule covered them). The `host` kind may
  list a DNS name in the Address field (D11; previously the field
  allowed IP literals only).
- 2026-12-02, follow-up to #922, review round 1 (Claude): a compromised
  reporter could fill the segment cap with silent baseline rows that keep
  the 365-day retention. Silent windows now have a per-source share per
  segment (2,048) and, after the source's first complete read, the
  hourly limit; reaching either, or the segment cap, closes the window
  incomplete (D4, D7). The segment cap evicts from the segment's top
  holder like the total cap, and a full segment is a finding (D7;
  previously counted, not stored, until purge). Each row stores its entry
  kind and creating window, so the retention exemption no longer depends
  on flags a re-baseline does not set (D4, D7). Q11 asks whether the
  exemption should need two sources or an admin confirmation. The seen
  table's total-limit eviction picks the largest holder that has a stale
  row (D11; previously undefined when the largest holder had none); the
  IP literal size is 47 bytes (D11; previously 45); T12 and T13 in order.
- 2026-12-02, follow-up to #922, review round 2 (Claude): the segment cap
  and the total cap choose the top holder and evict only by rows that
  entered as `new`; `silent` and `late` rows never count and are never
  evicted (D7, T1; previously every single-source unconfirmed row
  counted, baseline rows were evicted first, and an honest switch with a
  large baseline became the top holder). The top holder's `flooding` mark
  lasts only while it is top holder at the cap. Q12 asks whether the cap
  should evict baseline rows in some form. Only acknowledgement clears
  `unconfirmed baseline`, also after a complete re-baseline (D4, Q11;
  previously undefined). The `flooding` mark of the baseline hourly limit
  ends with that hour (D7; previously no end). T1 names the downgrade of
  honest windows when the segment cap closes all open windows.
- 2026-12-03, follow-up to #941 (Claude): the baseline share
  (`MaxBaselinePerSourceSegment`, 2,048) counts all live single-source
  baseline rows of a source in a segment across all its windows, so a
  re-baseline replaces the source's baseline within the same share
  instead of adding to it (D4, D7, T1; previously the share applied "per
  window", and each audited re-baseline gave a compromised reporter
  another 2,048 non-evictable rows with 365-day retention). Q13 asks
  whether a re-baseline should also re-bind or drop the earlier rows.
- 2026-12-03, follow-up to #941, round 1 of #946 (Claude): the bound of
  the baseline share is stated as what holds, a bound on live rows a
  source alone reports at any time (D7, T1; previously "at most 2,048
  rows that keep 365 days ... in total over the first enable and every
  re-baseline"). Because a second source releases a row, several
  sources or spoofed frames learned by an honest switch can free the
  share and place 365-day rows up to the segment cap; D7 and T1 name
  this as residual, and Q14 asks whether to count by the creating
  source instead. D7 names the honest-churn consequence (rows of
  departed devices keep counting, a later re-baseline can close
  incomplete), and SW-05 tests it.
- 2026-12-03, follow-up to #941, round 2 of #946 (Claude): the baseline
  share is stated as a check when a row is created, not as a bound on
  live rows a source alone holds at any time (D7, T1; previously "at
  most 2,048 live single-source rows ... at any time"). A source purge
  turns rows a second source had released back into single-source rows
  of the remaining source with no re-check or eviction, so one source
  can then hold more than 2,048 non-evictable 365-day rows; D7 and T1
  name this as residual, D7 states that whether the live count is
  recomputed at a purge is open, SW-05 and SW-16 mark the case open,
  and Q15 asks whether to recount, evict or accept.
- 2026-12-03, maintainer decision (Axel, design questions #3), written
  by Claude: the baseline share counts each row against its
  **creating** source, derived from the stored creating window, until
  the row is acknowledged or deleted (D4, D7, T1; previously the share
  counted rows whose only source was the source and released a row once
  a second source reported it). A second source that also reports a row
  does not release it, and a purge of a source B does not move rows
  into the count of A; they keep counting for their creating source.
  The bound "at most 2,048 non-evictable 365-day rows per creating
  source and segment, over the first enable and all re-baselines" is
  now stated as holding (D7, T1; previously D7 claimed no bound and T1
  named the release by a second source and the re-entry after a purge
  as residual), with its limits: it is per creating source and bounds
  live rows. Q14 and Q15 are marked decided. The honest-churn
  consequence is unchanged and now covers rows other sources also
  report; purging a source no longer frees those (D7). SW-05 and SW-16
  get acceptance cases for the decided rule. `docs/threat-model.md`
  does not mirror this T1 and is unchanged.
- 2026-12-03, maintainer decision, review round 1 (Claude): the bound
  of the baseline share is limited to rows with entry kind `silent` or
  `late` (D7, T1; previously "every non-evictable 365-day baseline row
  that the admin has not acknowledged"). A row with entry kind `new`
  that a re-baseline turned into `baseline` and that a second source
  also reports is outside the share; D7 and T1 name it as residual and
  Q16 asks the maintainer. D7 states that such rows a source created
  survive its purge when another source reports them (previously "until
  the admin purges the source ... or acknowledges them"). SW-05 gets
  cases that a co-reporting source loses none of its own share and that
  rows flagged `unconfirmed baseline` count while entry kind `new` does
  not.
- 2026-12-04, maintainer decision, review round 2 (Claude): the
  "segment full" finding shows per source its evictable rows and its
  baseline share count by creating source, so an attacker's rows that a
  second source co-reports stay visible under the attacker (D7, T1;
  previously "its single-source unconfirmed rows split by entry kind",
  which hid them, while the bound text claimed the finding showed the
  k × 2,048 residual). D4, D7, the limits table, T1, Q13 and Q14 name
  the counted rows as entry kind `silent` or `late` (previously
  "baseline rows", which also matched a re-baselined `new` row). D7 and
  T1 state that `MaxBaselinePerSource` across segments still releases a
  row on co-reporting, as a fourth limit of the bound and residual; Q17
  asks the maintainer. The bound sums the first-enable or the late
  window, not both (D7).

## Context

The maintainer wants two things:

- **A. Segment watch.** When a new device appears in a network segment,
  NOS shows it in Ops: as a finding "new device in segment <segment>" and
  in a list per segment, with an admin acknowledgement and a notification.
  Sources are the neighbor tables of managed hosts and the tables of
  switches and firewalls. No active scanning.
- **B. Management address directory.** One page that lists every
  management address and its function, filled automatically from what NOS
  knows and by hand for everything else, so the admin no longer has to
  look up which address a controller, a camera recorder or a switch has.

### What exists on `main` (checked 2026-11-30)

**Host neighbor tables (ADR 0009 D1, `net.facts`).**

- `net.facts` is a built-in read-only action on the read-lease allowlist
  (`internal/permit/lease.go:92-94`). It returns `ip -j neigh` and
  `ip -j -6 neigh` as sections `neigh` and `neigh6`
  (`internal/executions/actions/netfacts/decode.go:82`, spec 09
  `v23-09-06`).
- The parser yields per entry the IP, the interface (`Dev`), the MAC and
  the NUD states (`internal/netfacts/neigh.go:13-27`). An incomplete
  table is flagged (`internal/netfacts/neigh.go:75-80`) and must never be
  shown as complete.
- `internal/trafficingest` turns neighbor entries into observed endpoints
  of ADR 0009 D2 (`internal/trafficingest/extract.go:159-165`). It drops
  entries in state `FAILED` or `INCOMPLETE`
  (`internal/trafficingest/hops.go:78-88`) and MACs that are multicast or
  all-zero (`internal/trafficingest/hops.go:59-73`). Locally administered
  (randomised) MACs are **kept** and not flagged.
- `trafficingest` **does not keep the neighbor's interface**: it reduces
  the device name to a VLAN ID, and only for links of kind `vlan`
  (`internal/trafficingest/extract.go:121-126`, `:139-140`), and drops
  the zone of every address (`internal/trafficingest/extract.go:134`;
  the zone "names the reporter's interface",
  `internal/trafficstore/endpoints.go:42-44`). `trafficstore.Endpoint`
  and `trafficstore.Observation` have no interface field
  (`internal/trafficstore/endpoints.go:34-97`, `:100-110`).
- The stored result itself keeps it: `trafficingest.Source.LatestNetFacts`
  returns the latest successful raw `net.facts` result of a host
  (`internal/trafficingest/ingest.go:39-42`, implemented by
  `ExecutionSource` at `internal/trafficingest/source.go:33`), and
  `nfresult.Decode` (`internal/executions/actions/netfacts/decode.go:211`)
  yields `Facts` with `Addrs`, `Links`, `Neigh` and `Neigh6`
  (`internal/executions/actions/netfacts/decode.go:122-130`): per neighbor
  the `Dev` (`internal/netfacts/neigh.go:16-18`), per interface its name
  and prefixes (`internal/netfacts/addr.go:13-29`). `ListenerReader`
  already reads stored results this way for listening ports
  (`internal/trafficingest/listeners.go:62-84`).
- The traffic store holds endpoints with MAC, addresses, VLAN, OUI (six
  hex digits only, no vendor name), first and last seen and the reporters
  (`internal/trafficstore/endpoints.go:34-97`; OUI derivation at
  `internal/trafficstore/endpoints.go:204`). Bounds: 100,000 endpoints,
  5,000 per reporter (`internal/trafficstore/store.go:80-83`). Endpoints
  not seen for 21 days are **deleted**
  (`internal/trafficstore/store.go:306-307`), so a device that returns
  after three weeks looks new again there.
- `net.facts` also carries the host's own `lldpcli` output, but it is kept
  as raw, unparsed bytes (`internal/executions/actions/netfacts/decode.go:136-141`).
- PVE guest NICs (bridge, VLAN tag, MAC) are stored from the PVE collector
  (`internal/trafficstore/guestnics.go:70-73`).

**Network device reads (ADR 0010).**

- The typed read set is a closed proto enum
  (`proto/nebula/executor/v1/executor.proto:4052-4066`): CBS version,
  VLANs, interfaces, **MAC table** (`NET_DEVICE_READ_CBS_MAC_TABLE`),
  **LLDP** (`NET_DEVICE_READ_CBS_LLDP`); PAN-OS zones, objects, security
  rules, NAT rules, hit counts. **There is no PAN-OS ARP read and no
  DHCP lease read.**
- Contract types exist for MAC entries and LLDP neighbors
  (`internal/netdevcontract/observation.go:282-287`, `:307-314`) with
  limits of 8,192 MAC entries and 1,024 LLDP neighbors per device
  (`internal/netdevcontract/limits.go:51-55`). The PAN-OS part of an
  observation has only `FirewallPolicy` and `HitCounts`
  (`internal/netdevcontract/observation.go:463-464`). Datasets carry
  `available`, `incomplete` (over limit, never a deletion) and
  `unavailable` with a fixed reason
  (`internal/netdevcontract/observation.go:30-58`).
- Parsers for CBS output exist: `ParseMACTable`
  (`internal/cbsparse/mactable.go:91`), `ParseLLDPNeighbors`
  (`internal/cbsparse/lldp.go:125`).
- The executor RPC `ReadNetDevice` authorises the read and then answers
  `Unimplemented` (`internal/executor/netdev_read.go:112`, ND-14). **No
  device data reaches NOS today.**
- The decided path is the collector spool (ADR 0010 amendment
  2026-11-21, variant 1): `internal/netdevcollect` polls with a 15-minute
  floor (`internal/netdevcollect/poll.go:31`), the server imports the
  spool from `/var/lib/nebula/netdev` (`cmd/nebula-server/netdev.go:39`).
- The server store keeps current MAC and LLDP tables
  (`internal/netdevinventory/current.go:34`, `:76`; read kinds at
  `internal/netdevinventory/store.go:56-62`) and marks datasets stale
  (`internal/netdevinventory/store.go:970`). `trafficingest.SwitchEndpoints`
  already maps dynamic MAC entries on edge ports to observed endpoints,
  read only (`internal/trafficingest/netdev.go:129`).

**Management addresses NOS already holds.**

| Object | Where | Server can read it today |
| --- | --- | --- |
| Managed host endpoints | `inventory.Host.Endpoints` (`internal/inventory/inventory.go:65`) | Yes |
| Network device management endpoints | Executor registry, shown via `NetDevRegistryEntry.Endpoints` (`internal/web/ui/netdev.go:105-117`) | Yes, on the admin-only device pages |
| Network device reported management addresses | `netdevcontract.Facts.ManagementAddresses` (`internal/netdevcontract/observation.go:200`) | Only once device reads exist (ND-14) |
| PVE remote endpoints | `pvecontract.Remote.Endpoints` (`internal/pvecontract/remote.go:52`); the server-side `pveinventory.Remote` has no endpoint field (`internal/pveinventory/store.go:147-156`) | *verify* how the server learns them (registry read like network devices, or not at all) |
| IPAM assets | `ipam.Asset.Addresses` with `Kind` (`internal/ipam/ipam.go:76-85`) | Yes |
| NOS server and executor | Server configuration (public origin, listen addresses) | *verify* the exact fields in `internal/serverconfig` |

**UI, roles and notifications.**

- The admin rule of every admin-only page is "the session holds the
  executor's privileged session" (`cmd/nebula-server/vuln.go:603-619`).
  The network device pages answer admins only
  (`cmd/nebula-server/netdev.go:30-32`, `internal/web/ui/netdev.go:538-556`).
- "Ops" today is the admin-only tab of the assistant panel of ADR 0016
  D11 (`GET /assistant/ops`, `internal/web/ui/assistant.go:243`; admin
  rule wired in `cmd/nebula-server/ops_assistant.go:276-283`). Its backend
  is the notes store of the ops agent.
- The finding store of ADR 0011 holds Hermes vulnerability findings only
  (ADR 0011 D2, "There is one finding store (Hermes)"); it has no place
  for a device sighting.
- Other relevant pages: `GET /network` (IPAM, `internal/web/ui/ui.go:701`)
  and `GET /notifications` (notification log, `internal/web/ui/ui.go:613`).
- The server notifier has per-family gates with an hourly limit and an
  hourly digest, for example ten integrity messages per hour
  (`internal/notify/integrity.go:60-62`), and the notification log keeps
  at most 5,000 entries (`internal/notifylog/notifylog.go:46`).
- An approved deep-link pattern for device web UIs exists
  (`netdevDeepLink`, `internal/web/ui/netdev.go:479-513`): IP literal,
  scheme `https` or `http` only, built by NOS.
- The newest server migration is `0059_netdev_device_block.sql`
  (`internal/serverdb/migrations/`); the next number is taken by the
  implementing ticket.

## Guard rails

| # | Guard rail |
| --- | --- |
| G1 | **Read only.** Both features only read data NOS already collects or new typed **read** methods of ADR 0010. Nothing blocks, quarantines, shuts a port, edits a DHCP server or a firewall |
| G2 | **No new write rights for the server and no new executor write RPC.** A new executor **read** method is protected follow-up work (proto, executor) and is marked so in the steps |
| G3 | **No active scanning.** Segment watch never starts an Nmap sweep, a ping sweep, an ARP probe or the discovery job (ADR 0009 D1: "The traffic map never triggers scans on its own" applies here too) |
| G4 | **Everything seen is untrusted** (spec 09): MACs, addresses, DHCP hostnames, LLDP names. Bounded, validated, rendered as text; device-supplied text never enters a notification |
| G5 | **Incomplete or stale data never means "gone".** A missing sighting only stops updating "last seen"; NOS never reports a device as removed |
| G6 | **Nothing is inferred into inventory.** No IPAM asset, managed host, placement or segment is created by a sighting. Promotion stays the existing explicit flows |
| G7 | **No LLM.** Segment watch data and the directory are not in the ops agent projection (ADR 0016 D4 already excludes addresses and topology) |

## Decisions, feature A: segment watch

### D1: Sources, what exists and what is new

| # | Source | Data used | Status on `main` | New work |
| --- | --- | --- | --- | --- |
| S1 | Managed host neighbor tables (`net.facts` `neigh`, `neigh6`) | IP, interface, MAC, NUD state | Read, parsed and ingested (`internal/netfacts/neigh.go:94`, `internal/trafficingest/extract.go:159`); the interface is lost in the traffic store (Context) | Segment watch decodes the stored result itself (D7); no new host read, no change to `trafficstore`, no behaviour change in `trafficingest` (SW-06 only exports its existing `hops.go` filters, D7) |
| S2 | PVE guest NICs | MAC, bridge, VLAN tag | Stored (`internal/trafficstore/guestnics.go:70-73`) | Used for segment mapping and as "known" annotation, not as a sighting source |
| S3 | Switch MAC address table (CBS) | VLAN, MAC, port, type | Enum, contract, parser and store exist; **device I/O missing** (`internal/executor/netdev_read.go:112`, ND-14) | None beyond ND-14; segment watch consumes `CurrentMACTables` |
| S4 | Switch LLDP neighbors (CBS) | Local port, chassis ID, management address | Same as S3 | None beyond ND-14. Used as an annotation (what sits on the port), never as identity (ADR 0010 D4: LLDP is doubly untrusted) |
| S5 | Firewall ARP table (PAN-OS) | Interface, IP, MAC | **Does not exist** (no enum value at `executor.proto:4052-4066`, no dataset at `observation.go:463-464`) | New typed read `NET_DEVICE_READ_PANOS_ARP`: proto, contract dataset with limits, `internal/panapi` parser, executor allowlist, collector schedule. **Protected** (proto, `internal/executor/`) |
| S6 | Firewall DHCP leases (PAN-OS DHCP server) | MAC, IP, lease start and end, client hostname | **Does not exist** | New typed read `NET_DEVICE_READ_PANOS_DHCP_LEASES`, same path as S5. **Protected**. Only when the firewall is the DHCP server (*verify* in the lab facts of ND-03) |

- S5 and S6 follow every ADR 0010 rule: LOW, device read lease, fixed
  request built by the executor from no caller input (exact XML API
  commands *verify*, for example `<show><arp><entry name='all'/></arp></show>`
  and the DHCP server lease query), 1 MiB response cap
  (`internal/netdevcontract/limits.go:98`), new count limits next to the
  code (proposed: 8,192 ARP entries and 8,192 leases per device), the
  `incomplete` and `unavailable` states, the 15-minute floor and stale
  after three missed intervals.
- A DHCP client hostname is chosen by the client, so it is **untrusted
  twice** (like LLDP): bounded to 64 bytes, printable UTF-8, shown as text
  labelled "reported by DHCP client", never used as identity, never in a
  notification.
- **CBS ARP** (`show arp` on layer-3 switches) and **host LLDP parsing**
  are not proposed here; they add little for new-device detection.
- **Coverage, stated plainly.** S1 only sees peers a managed host talked
  to; S3 sees every MAC a switch learned in a VLAN; S5/S6 see what crosses
  or asks the firewall. Without S3–S6 segment watch is a partial view, and
  the page says which sources cover a segment.
- Until ND-14 lands, segment watch runs on S1 alone. Nothing in this ADR
  depends on the executor read path for S1.

### D2: What a segment is and how a sighting maps to one

**A segment is an admin-confirmed record** in the segment watch store:
an ID, a name (≤ 64 bytes, admin text), and up to 16 match rules of
these kinds:

| Rule kind | Matches a sighting when | Typical source of the suggestion |
| --- | --- | --- |
| `prefix` | Its IP lies in the IPv4 or IPv6 prefix | IPAM network (`ipam.Network.Prefix`, `internal/ipam/ipam.go:94-101`), host interface prefixes (`net.facts` `addr`) |
| `vlan` | A switch saw it in that VLAN ID, optionally on one named device | IPAM network VLAN (`internal/ipam/ipam.go:97`), switch VLAN list |
| `host-if` | The rule names **both** a managed host (its inventory host ID, `inventory.Host.ID`, `internal/inventory/inventory.go:61`) and an interface name; it matches only a sighting reported by that host on that interface (the neighbor entry's `Dev`, `internal/netfacts/neigh.go:16-18`, from the stored result, D7). Interface names such as `eth0` repeat across hosts, so a rule without a host is refused by the editor | `net.facts` `addr` and `link` of the host |
| `pve-bridge` | It is a PVE guest NIC on that bridge and tag | PVE guest NICs |

- **Suggestions, never automatic segments.** NOS lists suggestions: one
  per IPAM network (prefix plus VLAN), one per host interface prefix that
  no IPAM network covers, one per PVE bridge and tag, one per switch VLAN
  without an IPAM network. The admin confirms a suggestion (optionally
  editing name and rules) or creates a segment by hand. This keeps the
  ADR 0009 rule "placements are explicit and reviewed, never inferred".
- **Watch is per segment and off by default.** Confirming a segment does
  not start the watch; enabling it starts the baseline (D4).
- **Mapping order for one sighting** (first hit wins):
  1. layer 2 evidence of the source: a switch MAC entry's VLAN (`vlan`),
     a host neighbor's interface (`host-if`), a PVE guest NIC (`pve-bridge`);
  2. the sighting's IP by **longest** matching `prefix`;
  3. otherwise the sighting goes to the pseudo-segment **Unassigned**
     (per source), listed with a count, never notified.
- Two segments with an equal-length prefix or the same VLAN on the same
  device are a configuration conflict shown on the segment page; a
  sighting that hits a conflict is mapped to both and flagged.
- A host neighbor entry on an interface without a `host-if` rule and
  whose IP is link-local (`fe80::/10`, `169.254.0.0/16`) is mapped through
  the interface's own non-link-local prefixes (`Addrs` entry with the same
  `Name` as the neighbor's `Dev`, `internal/netfacts/addr.go:13-29`) from
  the same decoded `net.facts` result. This fallback is part of step 1.
  Each of those prefixes is mapped by longest `prefix` rule; the fallback
  applies only when all of them map to the **same** segment. When they
  map to different segments (or some map and some do not), there is **no
  fallback**. The sighting then carries the flag "interface spans
  segments", and the segment page shows a configuration finding for that
  host and interface suggesting a `host-if` rule. NOS never picks one of
  the segments.
- Both rules need the interface, which only the stored result carries
  (Context: `trafficingest` drops it). They therefore apply to S1
  sightings decoded by segment watch itself (D7), never to rows of the
  traffic store.
- **When the fallback gives no segment, the sighting falls through.**
  This covers a neighbor whose `Dev` is not in the result's `Addrs`
  table, a result whose `addr` section is not complete, an interface
  without a non-link-local prefix, prefixes that map to no segment, and
  an interface that spans segments. In every one of these cases the
  sighting continues at step 2 with its own link-local IP, like any
  other sighting. That IP matches only a `prefix` rule an admin wrote for
  a link-local range, so the sighting normally ends in Unassigned (step 3),
  keeping the flag "interface spans segments" where it applies. There is
  no separate "Unassigned at once" path.

### D3: Device identity

- **Key: `(segment ID, MAC)`.** The MAC is normalised to lowercase colon
  form (as `ipam.NormalizeMAC`, `internal/ipam/ipam.go:169`). Multicast,
  broadcast and all-zero MACs are dropped (the rule of
  `internal/trafficingest/hops.go:59-73`). Sightings without a MAC
  (routed peers, address-only sockets) are **not** tracked: they are not
  layer-2 members of the segment.
- **Addresses are attributes, not identity.** Each device row keeps its
  current IPv4 and IPv6 addresses with first and last seen per address,
  at most 16 per device (oldest by last seen dropped). An IP change
  updates the row and the address history; it never creates a new
  device. **IPv6 temporary (privacy) addresses** therefore never create
  new devices; they only rotate through the bounded address list.
- **Locally administered MACs** (bit `0x02` of the first octet set; phones
  and laptops randomise per network) are flagged "randomised MAC". They
  are still keyed by MAC, because NOS cannot tell a new randomised MAC
  from a new device. Per segment the admin chooses how a new randomised
  MAC is treated: `notify` (default) or `list-only` (listed, finding
  shown, no notification). Q4 asks whether the default should be
  `list-only` for client segments.
- **One MAC on several segments** (a router interface MAC on many VLANs,
  a host with bridged NICs, or a spoof): one row per segment. The page
  shows "also seen in <segments>". A MAC that is new in segment B is a
  new device in B even when it is acknowledged in A; the finding says
  "known in segment A" so the admin can acknowledge quickly.
- **Known by NOS.** A MAC that belongs to a managed host's own interface
  (the traffic store owner rule, `internal/trafficstore/endpoints.go:74-78`),
  a PVE guest NIC or an IPAM asset with that MAC (`internal/ipam/ipam.go:80`)
  is annotated "known: <object>" and enters as `known` (D5) without a
  notification. The annotation is a hint; it never links or edits the
  object.
- **Network device MACs are not a "known" source in v1.** The device
  contract has no own-MAC field (`netdevcontract.Facts`,
  `internal/netdevcontract/observation.go:194-201`), and a MAC table entry
  without a port is only "for example the switch's own address"
  (`internal/netdevcontract/observation.go:280-281`), not reliably so. A
  port-less entry is therefore shown with the hint "on the switch itself
  (no port)" and keeps its normal state; it is never `known` by itself.
  An admin who records the switch as an IPAM asset with its MAC makes it
  `known` through the IPAM rule above. Whether CBS reports the CPU or
  base MAC as a port-less entry is *verify* (ND-03 lab facts).
- **Same MAC on two switch ports at once** (from S3, different
  non-uplink ports, `ipam.UplinkPorts` at `internal/ipam/netdev.go:168`)
  is shown as a hint "MAC on several edge ports". It is not a spoofing
  verdict.

### D4: Baseline on first enable

- Enabling the watch for a segment opens a **baseline window** per
  `(segment, source)`. It closes **complete** when both hold: 24 hours
  have passed **and** the source delivered at least one complete (not
  `incomplete`, not stale, D6) read for the segment.
- **Upper bound.** A window that is not complete after **7 days**
  (`MaxBaselineWindow`, a named constant next to the store code; Q10)
  closes anyway, as **incomplete**. It never stays open longer, so a
  source that is always incomplete or stale cannot keep a segment in
  baseline.
- **Visible state.** Each `(segment, source)` shows its baseline state on
  the segment list and the segment page: `baseline open` (with start and
  the earliest and latest possible end), `baseline complete` (with the
  closing time) or `baseline incomplete` (with the closing time and the
  reason: no complete read, source stale, or one of the baseline limits
  of D7: source over baseline bound, source over baseline share, source
  flooding during baseline, segment cap reached during baseline). The
  segment shows the weakest state of its sources.
- **Finding "baseline incomplete".** A window that closes incomplete is a
  segment-level finding: listed in the inbox of D9 above the `new` rows,
  counted in the Ops line, and notified once per window as
  `segwatch.baseline_incomplete` (D10). It stays until the admin
  re-baselines the segment or acknowledges the finding (audited, like
  D5).
- **Devices collected in an incomplete window** are stored as `baseline`
  with the flag `unconfirmed baseline`. They are not notified one by one,
  but the inbox lists them as a group "N devices from an incomplete
  baseline" with a filter, so the admin reviews them instead of their
  being silently accepted. Acknowledging one (D5) clears the flag; the
  group filter lets the admin acknowledge a selection at once. Only
  acknowledgement clears it: a re-baseline (below) never does, whether
  the new window closes complete or incomplete. The row keeps its entry
  kind and its incomplete creating window (D7), so it stays in the group
  and under the 30-day rule until the admin acknowledges it, the same as
  a `new` row that a re-baseline turns into `baseline`. (Whether a
  complete re-baseline should clear the flag is part of Q11.)
- **"First seen" refers to the row, not the source.** A device is first
  seen when its `(segment, MAC)` row does not exist yet (D3). The window
  that decides the row's state is the one of the source whose sighting
  creates the row.
  - A row created by a source whose window is still open is stored in
    state `baseline`: listed, no finding, no notification.
  - A row created by a source whose window has closed (complete or
    incomplete) is `new`, whatever the source state is later.
  - A sighting of a MAC whose row already exists, in any state, never
    creates a finding. It only adds or updates that source's link (D7),
    even when this source has never reported the MAC before.
- **Silent windows only on first coverage.** A silent baseline window
  (above) opens only (a) for each source that covers the segment at the
  moment the admin first enables its watch, and (b) on an audited
  re-baseline (below). Nothing else ever opens a silent window.
- **Coverage at first enable.** The enable action decides once, from
  stored data only, which sources cover the segment. It makes no read on
  any host or device (G3). A source of kind S1, S3, S4, S5 or S6 covers
  the segment when either holds:
  - a rule of the segment names it: the host of a `host-if` rule, the
    device of a `vlan` rule that names one;
  - its latest stored data that is not stale (D6) holds at least one
    sighting that maps to the segment under the mapping order of D2. For
    S1 that is the latest stored `net.facts` result (D7). For S3–S6 it
    is the current `netdevinventory` dataset.

  S2 is not a sighting source (D1) and gets no window. Each covering
  source gets its coverage record and its silent window at the moment
  of enable. A source named by a rule but stale at enable still gets
  both; its window closes under the 7-day bound like any other. Every
  other source is a late source when it first maps to the segment
  (below). A re-baseline (below) uses the same test to decide which
  sources get a new silent window, together with every source that
  already has a coverage record.
- **Coverage record.** The store keeps one coverage record per
  `(segment, source kind, source ID)`, written the first time a sighting
  of that source maps to the segment while the watch is on (or at first
  enable). It is deleted only with the segment. "A source starts
  covering a segment" means: no coverage record exists yet for it.
- **Late sources.** A source that first covers a segment whose watch is
  already on (for example switch reads after ND-14, a newly added host, a
  host whose interface now maps to the segment after a rule edit) gets a
  **late window** under the same 24-hour, one-complete-read and 7-day
  rules. A row it creates inside that window (the MAC has no row in the
  segment yet, above) is stored as `baseline` with the flag
  `late` ("baseline (late)"): no notification per device, but **one
  bundled finding per `(segment, source)`**, "N devices first reported
  by late source <source>" (inbox and Ops line count, D9; source named
  from NOS records only), and one notification
  `segwatch.late_baseline` when the window closes with N > 0 (D10). The
  finding stays until the admin acknowledges the rows (D5) or the
  finding (audited). A large switch added later therefore does not
  flood, and a new device only it sees is never accepted silently.
- **What does not open a window** (the coverage record exists, so MACs
  first seen afterwards are `new`, subject to the limits of D7):
  - **pause and resume** of a source (D7);
  - **source purge** (D7): it deletes rows and links, never the coverage
    record;
  - a source that turns **stale or incomplete and fresh again** (D6);
  - switching the watch **off and on** again; only re-baseline opens new
    silent windows;
  - a **segment rule edit**, for every source that already has a
    coverage record; a source that maps to the segment for the first
    time because of the edit is a late source (above).
  A source that NOS deletes and re-creates with a new object ID (a host
  removed from and added back to the inventory, *verify* that the
  inventory assigns a new ID) has no coverage record and is a late
  source, so it is visible through the bundled finding.
- The admin can **re-baseline** a segment (audited): every `new` row
  becomes `baseline`, and a new silent window opens per covering source
  under the same rules and the same 7-day bound. Acknowledged rows keep
  their state. This is the only admin action that opens silent windows.
  A row that a re-baseline turns from `new` into `baseline` keeps its
  entry kind `new` and its creating window (D7), so it stays under the
  30-day rule for unconfirmed rows until the admin acknowledges it.
  A re-baseline gives a source **no new baseline share**: the share of
  D7 counts every live, unacknowledged row with entry kind `silent` or
  `late` the source created in the segment, including those of earlier
  windows, so the new window
  can only fill what is left of the 2,048 rows. Its baseline replaces the
  earlier one within the same share instead of adding to it. Rows of
  earlier windows keep their entry kind, creating window and flags
  (D7); whether a re-baseline should also re-bind or drop them is Q13.

### D5: Device states and acknowledgement

| State | Set by | Meaning |
| --- | --- | --- |
| `baseline` | D4 | Present when the watch started |
| `new` | Segment watch | First seen after the baseline; this is the **finding** "new device in segment <segment>" |
| `known` | Admin, or NOS for "known by NOS" (D3) | The admin knows this device |
| `expected` | Admin | Not known individually but expected here (guests, a lab bench) |
| `unknown` | Admin | Looked at, not identified; stays highlighted in red and counted |

- Acknowledging is an admin action (admin rule of
  `cmd/nebula-server/vuln.go:606`), one device or a selection on one
  segment, with an optional note (≤ 256 bytes, printable UTF-8, no URL).
  It is audited: user, segment, MAC, old and new state, note length and
  SHA-256 (never the note text in the audit attribute, as ADR 0016 D14).
- A state change writes only the segment watch store. It never edits IPAM,
  inventory, a device, a firewall or a lease.
- `known`, `expected` and `unknown` never expire by themselves. A row
  pruned by retention (D7) and seen again later is `new` again.
- Q3 asks whether a state change needs a fresh security-key assertion.
  Proposed: **no** (the privileged session suffices), because the store
  grants nothing and a wrong acknowledgement only hides a hint.

### D6: Stale and incomplete source data

- Each `(segment, source)` has a source state: `fresh`, `incomplete`
  (last read cut at a limit or the `net.facts` table flagged incomplete)
  or `stale` (for devices: no successful read within three intervals, as
  `internal/netdevinventory/store.go:970`). **Hosts have no fixed read
  cadence on `main`:** `net.facts` runs whenever someone starts one, and
  the traffic sync only reacts to finished runs, a host-record change or
  a clock hour (`cmd/nebula-server/traffic.go:24-28`). A host source is
  therefore `stale` when its latest successful stored `net.facts` result
  is older than `HostSourceStaleAfter` (named constant, proposed 72
  hours). Whether a scheduled `net.facts` run exists or is planned, and
  which value fits it, is *verify* in SW-06.
- An incomplete read may **add** sightings and update `last seen`; it never
  removes anything. A stale source updates nothing.
- **There is no "device gone" event or finding.** The page shows "last
  seen" per device and per source. A filter "not seen for > N days"
  exists, labelled with the source states of the segment, so "not seen"
  is never shown on a segment whose sources are stale or incomplete
  without that label.
- A segment whose every source is stale shows "no current data" instead
  of a device count.

### D7: Storage, retention and limits

- **Store:** new tables in `server.db` (one migration; `internal/serverdb/migrations/`,
  number *verify*), package `internal/segwatchstore` (new):
  segments with rules and watch settings; devices `(segment, MAC)` with
  state, first and last seen, flags, **entry kind** (`silent`, `late` or
  `new`: how the row was created, D4) and **creating window** (the ID of
  the baseline or late window whose source created the row; none for
  entry kind `new`). Entry kind and creating window are written once at
  creation and never changed, not by a re-baseline and not by
  acknowledgement; per-device addresses; per-device
  sources `(source kind, source ID)` with first and last seen; baseline
  windows per `(segment, source)`. Device-supplied text (DHCP hostname,
  LLDP system name of the port neighbor) is stored per source, bounded.
- **Ingestion** is server-side and reads only data the server already
  stores: after each netdev import pass (S3–S6) from `netdevinventory`,
  after each PVE import (S2) from the guest NIC table. **S1** runs after
  each `trafficingest` sync but does **not** read the traffic store
  (it has no interface, Context): per host it loads the latest stored
  result through the same `trafficingest.Source` interface
  (`internal/trafficingest/ingest.go:39-42`), skips a result whose
  execution ID it already processed, applies the same host, finish-time
  and skew checks as `ingestHost`
  (`internal/trafficingest/ingest.go:306-325`), decodes it with
  `nfresult.Decode`, and applies the NUD and MAC filters of
  `internal/trafficingest/hops.go:59-88`. The filters are reused, not
  copied: SW-06 exports them from `trafficingest` without changing their
  behaviour (`internal/trafficingest/` is in SW-06's path list and is
  not protected); *verify* at implementation whether a shared helper
  package is cleaner, in which case that package replaces
  `internal/trafficingest/` in the path list. Ingestion makes no read on any host or device of
  its own and needs no new lease.
- **Retention:** a device row not seen for **365 days** is deleted with its
  addresses, sources and state; acknowledgements go with it. Admins may
  shorten it per installation, never lengthen it (as ADR 0009 D3). Pruned
  daily with injected time. Q6 asks for the value.
- **Shorter retention for unconfirmed rows:** a row that was never
  acknowledged (state `new` or `baseline`) **and** was only ever reported
  by one source is deleted **30 days** after its last sighting, except
  for rows from a complete silent baseline (next item)
  (`UnconfirmedRetention`, named constant). Random MACs sprayed by one
  reporter are therefore gone after a month, not a year. When such a row
  was `new`, the segment keeps a counter "N unacknowledged devices
  expired" with the time of the last expiry, shown in the inbox for 30
  days, so the finding does not vanish without trace.
- **Rows from a complete silent baseline keep the 365-day retention.**
  The 30-day rule above does not apply to a row for which all of these
  hold, checked from stored columns only: state `baseline`, entry kind
  `silent`, neither the flag `unconfirmed baseline` nor the flag `late`,
  and its creating window closed **complete**. A complete window is the
  accepted state of the segment (D4). Expiring such a row after 30 days
  would turn every device that is offline for a month (a seasonal
  device, a spare) into a `new` finding when it returns.
  - Rows flagged `unconfirmed baseline` or `late` keep the 30-day rule.
    Clearing the flag by acknowledgement (D5) moves the row to the
    365-day retention like every acknowledged row.
  - A row with entry kind `new` or `late` never gets the exemption, even
    when a re-baseline has turned it into `baseline` (D4).
  - The exemption covers retention only. These rows still count for
    `MaxBaselinePerSource` (across segments) while they are
    single-source unconfirmed, so a second source's report releases them
    from that bound, and as unacknowledged rows of their creating source
    for the baseline share per segment, which a second source's report
    does not release (below; the decision of 2026-12-03 changed only the
    share per segment). Like every `silent` or `late` row they
    are not evictable at the segment cap or the total cap (below; Q12).
  - **Baseline limits inside a silent window.** A flood inside a silent
    window (first enable or re-baseline) is bounded by the baseline
    limits below. Reaching any of them closes the window **incomplete**,
    so its rows get the flag `unconfirmed baseline`, the 30-day rule and
    the finding of D4 instead of a year of silent retention. The
    baseline share (below) counts each row with entry kind `silent` or
    `late` against the source that **created** it (maintainer decision
    of 2026-12-03, Q14, Q15) and is checked when a row is created: a
    source cannot create a baseline row in a segment while 2,048 live,
    unacknowledged rows there with entry kind `silent` or `late` were
    created by it. A row leaves that count only by
    acknowledgement or deletion, never because other sources report it
    or lose their link, and a re-baseline does not reset it (the share
    is cumulative, below). The count therefore only grows when the
    source creates a row, and that is the moment it is checked.
  - **Bound.** This gives the bound that holds: in one segment, at any
    time, at most **2,048** live, unacknowledged `silent` or `late` rows
    per creating source, summed over its first-enable window or its late
    window (a source has one of the two per segment, D4) and every
    re-baseline window. Every live, unacknowledged row
    with entry kind `silent` or `late` counts for exactly one creating
    source, so each source can hold at most 2,048 of them per segment,
    whoever else reports them later. Co-reporting by a second source (a
    second compromised reporter, or an honest switch learning sprayed or
    spoofed frames) does not free the share, and a source purge of that
    second source (below) does not move rows into or out of anyone's
    count. Four limits of this bound remain:
    - It covers only entry kind `silent` and `late`. A row with entry
      kind `new` that a re-baseline turned into `baseline` (D4) is
      outside the share for every source. While only one source reports
      it, it stays evictable and under the 30-day rule (above, below).
      Once a second source also reports it, it is neither evictable nor
      under the 30-day rule, so it keeps 365 days unacknowledged. Such a
      row was bounded only when it entered, by the regular flood limits
      (hourly limit, per-source share and bound across segments, below;
      a second source's report releases it from the share and the
      bound), and is bounded afterwards only by the segment cap and the
      total cap. This is residual (T1); Q16 asks the maintainer whether
      it should count too.
    - It is per creating source. k compromised sources that each have a
      silent window in the segment can place up to k × 2,048 such rows,
      bounded by the segment cap; the "segment full" finding shows each
      source's share count by creating source (below), so rows a second
      source also reports stay visible under the source that created
      them. An honest source whose silent window
      creates rows for sprayed or spoofed MACs (for example a switch
      learning them in its CAM) spends its own share on them.
    - It bounds live rows, not rows ever placed: a row deleted by
      retention or purge frees its place, and the source can fill it
      again only while it has an open silent or late window (at most 7
      days, D4); after that, only after an audited re-baseline.
    - It is per segment. The bound across segments
      (`MaxBaselinePerSource`, 8,192, below) still counts only
      single-source unconfirmed baseline rows, so a second source's
      report releases a row from it, while the row keeps counting in the
      share of its segment. Once its rows are co-reported, a source with
      silent windows in many segments is bounded only by 2,048 per
      segment it covers, not by 8,192 in total. This is residual (T1);
      Q17 asks the maintainer whether that bound should count by
      creating source too.
    The segment cap does not evict these rows (below), so they hold
    that room until the admin acknowledges them or they are deleted (the
    "segment full" finding shows each source's share count by creating
    source, below).
    Purging the creating source deletes only the rows whose only source
    it is; rows it created that another source also reports survive the
    purge and keep counting for it until acknowledged (below). Q12 asks
    whether the cap should evict them instead.
- **Limits** (named constants next to the store code):

  | Limit | Value |
  | --- | --- |
  | Segments | 256 |
  | Rules per segment | 16 |
  | Devices per segment | 4,096 |
  | Devices in total | 65,536 |
  | Addresses per device | 16 |
  | Sources per device | 32 |
  | New devices per source and segment per hour (rows entering as `new`) | 256 |
  | New-entered unconfirmed rows per source and segment (share of the segment cap) | 1,024 (25 % of 4,096) |
  | New-entered unconfirmed rows per source across all segments | 4,096 |
  | Single-source unconfirmed baseline rows (silent and `late`) per source across all segments (`MaxBaselinePerSource`) | 8,192 |
  | Live unacknowledged rows with entry kind `silent` or `late` per creating source and segment, over all its windows (`MaxBaselinePerSourceSegment`, share of the segment cap) | 2,048 (50 % of 4,096) |
  | Baseline rows per source and segment per hour, after the source's first complete read in the window | 256 |

- **Which rows count.** A row is *single-source unconfirmed* while it was
  never acknowledged and only one `(source kind, source ID)` reported it.
  The flood limits (hourly limit, share per segment, bound across
  segments) count only single-source unconfirmed rows that **entered as
  `new`**, after the source's baseline or late window for that segment
  had closed. Rows that entered as `baseline` (silent or `late`) never
  count against them, so a switch that alone sees more than 1,024 MACs
  in a large client segment is not marked `flooding` when its legitimate
  baseline lands, and real new devices it reports later are stored.
  Single-source unconfirmed baseline rows have their own bound per
  source across all segments (8,192, `MaxBaselinePerSource`, the per-device MAC table limit of
  `internal/netdevcontract/limits.go:51-55`): further baseline sightings
  of that source are counted, not stored, and each of its open windows
  closes **incomplete** with the reason "source over baseline bound"
  (finding of D4). Baseline rows are also bounded per segment and
  source:
  - **Baseline share.** At most **2,048** live, unacknowledged rows with
    entry kind `silent` or `late` created by one source in one segment (`MaxBaselinePerSourceSegment`; maintainer
    decision of 2026-12-03, Q14, Q15). The creating source is derived
    from the row's stored creating window (each window belongs to one
    `(segment, source)`, D4), never from its current source links. The
    share is **cumulative, not per window**: it counts every live row in
    the segment with entry kind `silent` or `late` whose creating window
    belongs to this source and that was never acknowledged, whatever
    window created it, first enable and every re-baseline included,
    with or without the flag `unconfirmed baseline`. A re-baseline does
    not reset it (D4). A row leaves the count **only** when it is
    acknowledged (D5) or deleted (retention, purge). Reports by further
    sources do not release it, and a purge of another source B, which
    removes B's link from the row, does not change it: the row was never
    out of the count, and it does not become a row of any other
    source. The count changes only when the source creates a row (+1)
    or a row it created is acknowledged or deleted (−1); nothing needs
    to be recomputed at a purge. The share is enforced when a row would
    be created (below), which bounds the live count at all times (bound
    and its limits above, T1). When a
    sighting would create a baseline row beyond the share, it is
    counted, not stored, and the source's open window in that segment
    closes **incomplete** with the reason "source over baseline share";
    if the share is already full when a re-baseline window opens, the
    first such sighting closes it.
  - **Baseline hourly limit.** The source's reads up to and including
    its first complete read in the window land without an hourly limit,
    so a legitimate table arrives in one piece. After that read, rows it
    creates in the window count against the hourly limit of 256 per
    segment. Reaching it marks the source `flooding` for that segment
    (flood finding, below), its window closes **incomplete** with the
    reason "source flooding during baseline", and its further sightings
    there are counted, not stored, until the end of that hour. The mark
    ends with that hour, exactly like the mark of the regular hourly
    limit (below); it does not block the source afterwards. Because its
    window is closed, rows it creates after that hour are `new` and fall
    under the regular flood limits (hourly limit, share, bound across
    segments). The flood finding stays as for any flood finding (below).
  - **Segment cap during a window.** When the segment reaches its cap
    while windows are open, every open window of that segment closes
    **incomplete** with the reason "segment cap reached during baseline",
    including the windows of honest sources. Their rows so far get the
    flag `unconfirmed baseline` and the 30-day rule. This is deliberate:
    the store cannot tell which source's rows filled the segment, and a
    window that missed sightings because the segment was full is not a
    complete baseline. The admin purges the flooding source and
    re-baselines (D4); the rows keep their flag until acknowledged (D4).
  - These limits close a window early; the 24-hour minimum (D4) does not
    hold the window open after such a close. Rows the source creates
    later are `new` and fall under the flood limits. A source that
    legitimately sees more than 2,048 devices alone in one segment
    therefore gets an incomplete baseline for the admin to review (D4).
    The same holds for a re-baseline while the source's earlier
    unacknowledged baseline rows in the segment already fill most of
    the share: acknowledging them (D5) frees the share. This is a known
    consequence of honest device churn, too (unchanged by the decision
    of 2026-12-03, but now also for rows other sources report): rows of
    departed devices keep counting for their creating source until
    acknowledged or deleted, and rows from a complete silent window,
    like every row more than one source reported, are deleted only 365
    days after their last sighting (above). An honest segment with
    normal churn can therefore see a later re-baseline reach the share
    of a source and close that source's window **incomplete**, so its
    new rows get the flag `unconfirmed baseline` and the 30-day rule.
    The remedies in this ADR are acknowledging the earlier rows (D5),
    which frees the share in every case, or purging the source before
    the re-baseline, which deletes only the rows whose only source it
    is: rows it created that another source also reports stay and keep
    counting for it until acknowledged. Q13 asks whether a re-baseline
    should act on them itself.

  Baseline rows stay visible (`unconfirmed baseline` group or `late`
  finding, D4). Rows from an incomplete or late window expire after 30
  days (above); rows from a complete silent window keep the 365-day
  retention (above).
- **Over the segment cap (4,096 devices)** the segment is not silently
  full. Only **evictable rows** take part: single-source unconfirmed
  rows with entry kind `new` (the rows the flood limits count, above;
  this includes a `new` row that a re-baseline turned into `baseline`,
  D4). Rows with entry kind `silent` or `late` are never evictable and
  never count for the choice below, whatever their window or flags; they
  are bounded by the baseline limits instead (baseline share, baseline
  hourly limit, `MaxBaselinePerSource`, above) and leave only by
  retention, purge or acknowledgement. The source holding the most
  evictable rows in that segment (ties broken by the oldest coverage
  record) is the segment's *top holder*: to admit a new row from another
  source the store deletes the top holder's evictable row in that
  segment with the oldest last sighting (added to the "unacknowledged
  devices expired" counter, above). This repeats per admitted row,
  re-evaluating the top holder each time. A sighting from the top holder
  itself, or a sighting when no source holds an evictable row in the
  segment, is counted, not stored; only then is the segment marked
  `capped`. The top holder is marked `flooding` for that segment only
  while it is the top holder and the segment is at its cap; the mark ends
  by itself when either stops holding. A large legitimate baseline
  therefore never makes a source the top holder: a switch that alone
  reports most devices of the segment as `silent` rows keeps them, and
  since each source's evictable rows are bounded by its share (1,024,
  below), no source gains room by mass. Reaching the segment cap is a
  segment-level finding "segment full" (inbox and Ops line, naming the
  top holder from NOS records) with one notification
  `segwatch.limit_reached` per segment and episode; the page shows the
  counts of evicted and refused rows and, per source, its evictable rows
  and its baseline share count (live, unacknowledged rows with entry
  kind `silent` or `late` that it created in the segment, counted by
  creating source as for the share, whoever else reports them; above),
  so a source holding a large baseline is visible to the admin even
  though it is not evicted, also when other sources co-report its rows
  (previously "its single-source unconfirmed rows split by entry kind",
  which hid co-reported rows). A
  device of the top holder that returns after eviction is `new` again.
  Whether the cap should also evict `silent` or `late` rows of some
  source is Q12. A source that hits the hourly
  limit is marked `flooding` for that segment and its further new
  sightings there in that hour are counted, not stored.
- **Per-source share.** New-entered single-source unconfirmed rows of one
  source count against its share of the segment: at most **1,024**
  (`MaxUnconfirmedPerSource`, a quarter of the segment cap). A source at
  its share is marked `flooding` for that segment until the admin acts
  (below) or its rows expire: its further new MACs in that segment are
  counted, not stored, while every other source can still add rows up to
  the segment cap. One compromised reporter can thus fill at most a
  quarter of a segment with `new` rows, and at 256 per hour needs four
  hours for it.
- **Per-source bound across segments.** The same rows of one source
  summed over **all** segments: at most **4,096**
  (`MaxUnconfirmedPerSourceTotal`). A source at this bound is marked
  `flooding` in every segment it covers (its further new MACs are
  counted, not stored, everywhere); every other source is unaffected. A
  compromised S1 host with interfaces in many segments can therefore add
  at most 4,096 `new` rows in total, not 1,024 per segment, and together
  with its baseline bound at most 12,288 rows it alone reports, under a
  fifth of the total cap (its co-reported baseline rows are bounded only
  per segment by the baseline share, above; Q17).
- **Total cap (65,536 devices).** Reaching it never caps every segment.
  The same evictable rows as at the segment cap (entry kind `new`,
  single-source unconfirmed; `silent` and `late` rows never count and are
  never evicted) decide: the source holding the most of them across all
  segments (ties broken by the oldest coverage record) is the *top
  holder*. While it is the top holder and the store is at its cap it is
  marked `flooding` in every segment, and to admit a new row from
  another source the store deletes the top holder's evictable row with
  the oldest last sighting (added to the "unacknowledged devices expired"
  counter of its segment, below). This repeats per admitted row,
  re-evaluating the top holder each time. Only when **no** source holds
  an evictable row is a new row refused; then only the segment that
  received the refused sighting is marked `capped (total)`, and every
  other segment stays open. Reaching the total cap is a
  segment-independent finding "device store full" (inbox, Ops line) and
  one `segwatch.limit_reached` per episode, naming the top holder from NOS
  records.
- **Flood finding.** Reaching the share or the hourly limit is a
  segment-level finding "source <source> flooding" (inbox and Ops line, as
  the baseline finding of D4) and one notification `segwatch.source_flood`
  per `(segment, source)` and episode (D10). Reaching the bound across
  segments is one finding and one `segwatch.source_flood` per source and
  episode, listing the segments it covers; the mark clears when a purge
  or expiry brings the source below the bound. The finding names the source
  kind and the NOS object (host or device name from NOS records), never
  device-supplied text.
- **Admin source purge.** On the segment page the admin can **purge a
  source** for that segment (admin rule of
  `cmd/nebula-server/vuln.go:606`, audited: user, segment, source kind
  and ID, number of rows deleted, number of source links removed):
  - every unconfirmed row whose only source is that source is deleted
    with its addresses;
  - on every other row, that source's link (first and last seen per
    source) is removed; acknowledged rows keep their state; the baseline
    share does not change for any other source, because a row counts
    for its creating source whatever links it has (above; decided, Q15),
    and a row the purged source created that stays because another
    source reports it keeps counting for the purged source until
    acknowledged or deleted;
  - the source's `flooding` mark and the flood finding are cleared;
  - optionally the source is **paused** for the segment (its sightings are
    ignored, shown as "paused by <admin> at <time>") until the admin
    resumes it (audited). Pausing never touches the host or device.
- **Segment reset.** The admin can also clear the `capped` mark by
  purging sources or by re-baselining (D4); neither deletes acknowledged
  rows. This bounds a compromised host or an attacker who sprays random
  MACs (T1): the per-source share and the bound across segments keep room
  for the other sources, the baseline limits keep a silent window from
  filling a segment for a year, the segment cap and the total cap
  throttle only the top holder, the
  findings make the flood visible, the purge removes its rows at once, and
  the 30-day retention removes them anyway.
- **Backup:** the tables are part of `server.db` and therefore of the
  age-encrypted instance backup (*verify* that the backup copies the
  whole database). The MAC and address history is personal data in many
  homes; it is never exported in clear text and has no API scope.

### D8: OUI vendor table

- **Embedded, never fetched at runtime.** A new package `internal/ouitable`
  embeds a reduced table (24-bit OUI → vendor short name) with
  `go:embed`. Lookup is a binary search; no network access, no file read
  at runtime.
- **Vendor names are third-party text** and go into Telegram messages
  (D10), so they are limited, not just escaped: at most 32 bytes from the
  character set `[A-Za-z0-9 .,&-]`; a `.` only when followed by a space or
  at the end (so "Inc." stays, but nothing looks like a domain a chat
  client would turn into a link); no leading or trailing space, no double
  space. The generator maps other characters to a space or drops them and
  drops an entry that ends up empty ("unknown vendor"). A unit test checks
  every embedded name against the same rule, and the lookup re-checks the
  name it returns and answers "unknown vendor" for one that fails, so a
  bad table cannot reach a message. This excludes every markup and link character of chat clients
  (`*`, `_`, `` ` ``, `[`, `]`, `(`, `)`, `<`, `>`, `#`, `@`, `/`, `:`).
  Messages are additionally sent as plain text without `parse_mode` and
  without link previews (`internal/notify/notify.go:663-664`); together
  this meets the spec 13 integrity rule for third-party text.
- **Source:** the IEEE Registration Authority public listing of MA-L
  assignments (`oui.csv`). MA-M and MA-S are out of v1 (the 24-bit prefix
  then names the IEEE block, shown as such).
- **Licence (*verify*, Q7).** The IEEE listing is public, but its terms of
  redistribution must be checked before the data enters an AGPL
  repository. Fallback: the `manuf` file of Wireshark (GPL-2.0-or-later,
  compatible with AGPL-3.0-or-later by the "or later" clause; *verify*).
  The chosen source, its licence text and the snapshot date go into a
  `NOTICE` entry next to the data.
- **Update:** a generator under `internal/ouitable/gen/` (run by hand,
  never at build or runtime) turns a downloaded file into the embedded
  table; the diff is reviewed like code. The page shows the table date.
- A locally administered MAC shows "randomised MAC" instead of a vendor;
  an unknown OUI shows "unknown vendor". The vendor name is a hint only.

### D9: Where "Ops" shows it

Options checked against the code:

| Option | Fit | Problem |
| --- | --- | --- |
| Ops tab of ADR 0016 D11 (`internal/web/ui/assistant.go:243`) | The admin already looks there | Its backend is the ops agent notes store; a full device list in a side panel is cramped; D11 would change |
| Findings pages (`/vulnerabilities`, ADR 0011) | "Finding" wording | The ADR 0011 store is Hermes vulnerability findings only (ADR 0011 D2); a sighting has no `vuln_id`, tier or closure path |
| New page under Network | Room for per-segment lists, filters and acknowledgement | One more page |

**Decision (proposed):**

- A new admin-only page **`/network/segments`** ("Segment watch") with:
  the segment list (name, rules, watch on/off, source states, counts per
  state, `capped`); per segment the device list with MAC, IP(s), OUI
  vendor, first seen, last seen, source(s), segment, state, flags
  ("randomised MAC", "also seen in", "known: <object>"); filters by
  state and by "not seen for > N days"; the acknowledgement form (D5);
  the suggestion list and the segment editor (D2).
- The **finding** "new device in segment <segment>" is the device row in
  state `new`. The top of the page lists all `new` rows across segments
  as the inbox, preceded by the segment-level findings "baseline
  incomplete" and "N devices first reported by late source <source>"
  (D4), "source <source> flooding", "segment full" and "device store
  full" (D7),
  "interface spans segments" (D2), the group of `unconfirmed baseline`
  rows (D4) and the "unacknowledged devices expired" counters (D7).
- The **Ops tab** gets one deterministic, server-rendered line: "N new
  devices in M segments" (plus "K segment findings" when D4 or D7
  findings are open) with a link to `/network/segments?state=new`. It
  comes from the segment watch store, not from the notes store, and works
  without the ops agent. This amends ADR 0016 D11 (content of the Ops
  tab); the separation of backends in D11 is unchanged (the Help tab
  never reads the segment watch store).
- Non-admins do not see the page or the Ops line. Every segment watch
  endpoint (GET and POST) answers **`403`** to a session without the admin
  role, as the network device pages do
  (`internal/web/ui/netdev.go:541`, `:552`); the same holds for the
  directory of D11–D13. The Ops line is simply not rendered for
  non-admins.
- Alternative (Q1): the full inbox inside the Ops tab, or a generic
  "Findings" page for non-vulnerability findings (segment watch,
  later others).

### D10: Notifications

Through the existing server notifier (`internal/notify`, ADR 0016 D10,
spec 13): outbound only, plain-text templates, every message also in the
notification log (`internal/notifylog`).

| Event | Rule |
| --- | --- |
| `segwatch.device_new` | A device enters state `new` in a watched segment whose randomised-MAC mode allows it (D3). Once per `(segment, MAC)` episode; an episode ends only when the row is pruned |
| `segwatch.digest` | The hourly digest of held `segwatch.device_new` messages: counts per segment |
| `segwatch.limit_reached` | D7, a segment cap (once per segment and episode) or the total cap (once per episode) |
| `segwatch.source_flood` | D7, a source reaches its hourly limit or share of a segment (once per `(segment, source)` and episode) or its bound across segments (once per source and episode) |
| `segwatch.baseline_incomplete` | D4, a baseline window closes incomplete; once per window |
| `segwatch.late_baseline` | D4, a late window closes with at least one `late` row; once per window, with the count only |

- **Immediate with a limit, then digest** (proposed): at most **5**
  `segwatch.device_new` messages per hour across all segments, the rest
  held for the hourly `segwatch.digest` (the pattern of
  `internal/notify/integrity.go:60-62`). A **burst rule**: when more than
  10 devices become `new` in one segment within one hour, the further
  ones of that segment go to the digest only, with one line "burst in
  segment <segment>".
- **Message content:** segment name (admin text), OUI vendor from the
  embedded table limited to the D8 character set, or "randomised MAC",
  source kinds, time, NOS link. **No
  IP, no MAC, no DHCP hostname, no LLDP name** in the message: the IP and
  MAC describe the lab layout and leave the lab through Telegram; device
  text can carry Markdown or links (spec 13 integrity rule). Q5 asks
  whether the MAC may be added.
- **Mute** per segment with expiry, like the per-host mute of spec 13.
- The ADR 0016 D10 **daily digest** gains one count: new devices in the
  last 24 hours.
- A notification never triggers anything.

## Decisions, feature B: management address directory

### D11: Rows and sources

One admin-only page **`/network/addresses`** ("Management addresses"),
one table, each row:

| Field | Rule |
| --- | --- |
| Address | IP literal (IPv4 or IPv6, canonical form), optional port. **Exception:** auto rows of kind `host` may hold a DNS name, exactly as the inventory stores it. The inventory validates it: at most 253 bytes, lowercase hostname pattern (`internal/inventory/inventory.go:83`, `:99`, `:213-218`). Manual rows and every other kind accept IP literals only |
| Function | Text ≤ 128 bytes (auto rows: fixed NOS label, for example "Switch management", "Firewall web UI and API", "PVE API", "Managed host SSH", "NOS server") |
| Segment | Segment of D2 by longest prefix, or none. Always none for a DNS name; NOS never resolves it (D12) |
| Object | Auto rows: link to the NOS object (device, host, PVE remote, IPAM asset) |
| URL | Optional, D12 |
| Note | Manual rows only, ≤ 1 KiB printable UTF-8 |
| Source | `manual` or `auto:<kind>` with the object ID |
| First / last listed | Auto rows: when the refresh job first and last found it in its source (seen table, below) |

**Automatic rows** come from what the server already holds. They are
not copied into the manual-row table; a **refresh job** (below) records
per `(kind, object, address)` when a source listed them, and the page
renders from that seen table. Sources:

| Kind | Source | Status |
| --- | --- | --- |
| `netdev` | Executor registry endpoints (`internal/web/ui/netdev.go:112-113`) | Exists |
| `netdev-reported` | `Facts.ManagementAddresses` (`internal/netdevcontract/observation.go:200`) | After ND-14; device-reported, labelled so |
| `host` | `inventory.Host.Endpoints` (`internal/inventory/inventory.go:65`), at most 16 per host (`internal/inventory/inventory.go:85`). Every endpoint becomes a row: an IP literal as usual, a DNS name as the Address exception above. A DNS name row is shown as text, gets no segment and no link, is never resolved, and takes no part in the cross-link to feature A (below) | Exists |
| `pve` | PVE remote endpoints | *verify* (the server store has none, `internal/pveinventory/store.go:147-156`); if the server cannot read them without a protected change, this kind waits and the step says so |
| `ipam` | IPAM assets of kind switch, firewall and similar with addresses (`internal/ipam/ipam.go:76-85`) | Exists; the kinds that count as "management" are fixed in code |
| `nos` | NOS server public origin and executor host | *verify* the configuration fields |

- LLDP management addresses (`internal/netdevcontract/observation.go:312`)
  are device-supplied and doubly untrusted; they appear only as
  **suggestions** ("seen via LLDP on <switch> port <port>") that the admin
  may copy into a manual row. They are never auto rows.
- **Seen table and refresh job:** the server keeps, per
  `(kind, object, address)`, the first and last time a source listed it
  (small table, same migration). Only the server-side refresh job
  `mgmtdir.Refresh` writes it. It reads every auto source of the table
  above, upserts `last listed` for what they list now and leaves the rest
  untouched. It runs:
  - after each netdev import pass (`netdev-reported`; the spool import of
    `cmd/nebula-server/netdev.go`, spool directory at `:39`, interval at
    `:42`; *verify* the exact hook);
  - every 15 minutes (`RefreshInterval`, named constant, injected time) for
    the sources without an import pass of their own (`netdev` registry,
    `host`, `ipam`, `nos`, `pve`); an admin write to IPAM or the
    inventory does **not** hook into the refresh, so a change shows up
    within one interval;
  - once at server start.
  A source whose read fails in a run is skipped for that run (its rows keep
  their `last listed`, the page shows "source not read since <time>").
  Whether the registry read of the `netdev` kind works outside a web
  request (`NetDevRegistryFunc`, `internal/web/ui/netdev.go:122-125`) is
  *verify*.
- **The page GET writes nothing.** `/network/addresses` only reads the seen
  table, the manual rows and the segment watch store; an address a source
  lists but the job has not yet recorded appears after the next run.
- **Stale automatic rows:** a row whose source no longer lists it (its
  `last listed` is older than the source's last successful refresh) is
  shown as "stale since <last listed>" for 30 days, then dropped by the
  refresh job. A row whose source data is stale (device dataset stale) is
  shown with "source stale", never as removed.
- **Seen table limits** (named constants next to the `mgmtdir` store
  code). Without a bound, the `netdev-reported` kind grows without
  limit. Its addresses come from the device itself: at most 16 per read
  (`MaxManagementAddresses`, `internal/netdevcontract/limits.go:121`).
  Stale rows stay for 30 days (above). A hostile device that rotates its
  16 addresses on every hourly read would therefore leave about
  16 × 24 × 30 = 11,520 rows. At the 15-minute collector floor
  (`internal/netdevcollect/poll.go:31`) that would be four times as
  many.

  | Limit | Value |
  | --- | --- |
  | Seen rows per `(kind, object)` (`MaxSeenPerObject`) | 64 |
  | Seen rows in total (`MaxSeenTotal`) | 16,384 |

  - **Why 64.** No source lists more than 16 addresses per object:
    `netdev-reported` 16 (above), `host` 16 (table above), `netdev`
    registry 8 (`MaxEndpointsPerDevice`,
    `internal/netdevcontract/limits.go:119`). An object's current rows
    therefore always fit. The rest of the 64 leaves room for at least 48
    stale rows, so an honest renumbering stays visible as "stale since"
    for the full 30 days. `ipam`, `pve` and `nos` are checked against
    the same 64 at implementation (*verify* their per-object counts).
  - **Per-object limit reached.** To record a new address of an object
    that already holds 64 rows, the refresh job first deletes that
    object's **stale** row (not listed in the current run) with the
    oldest `last listed`. It repeats this per new address. It never
    deletes a row the source lists in the current run, and never a row
    of another object. A hostile device can therefore only push out its
    own old rows and holds at most 64 rows.
  - **Total limit reached.** To record a new row when the table holds
    16,384, the job considers only objects that hold at least one stale
    row. Among them it picks the object that holds the most rows (all
    its rows counted, current and stale), and deletes that object's
    stale row with the oldest `last listed`. Ties between objects go to
    `netdev-reported` before every other kind, then to the object whose
    oldest stale row has the oldest `last listed`. An object without a
    stale row is never picked, however many rows it holds. It repeats
    this per new row. When no object holds a stale row, the new row is
    counted, not stored.
  - **Finding.** Each eviction or refused row counts per object. The
    directory page shows a finding at the top: "address limit reached
    for <object>" (per-object limit) or "address directory full" (total
    limit). It gives the number of evicted or refused rows and the time
    of the last one. The object is named from NOS records only, never
    from device-supplied text. The finding clears 30 days after the last
    eviction, or earlier when the admin acknowledges it (audited, as
    D13). The job also logs one `slog` warning per run with the counts,
    no addresses. There is no notification. The directory is a lookup
    aid, and a flood only displaces stale history, never a current
    address.
  - **Size.** One row holds the kind (≤ 16 bytes), the object ID
    (≤ 64 bytes, *verify* the longest ID among the kinds), the address
    (≤ 47 bytes for an IP literal with port: `[`, a 39-byte IPv6
    address, `]:` and a 5-digit port; ≤ 253 bytes for a `host`
    DNS name) and two timestamps. With the SQLite primary-key index on
    `(kind, object, address)`, which stores the key a second time, a row
    takes at most about 1 KiB and typically about 250 bytes. The table
    therefore holds at most about 16 MiB at the total limit (16,384 ×
    1 KiB; about 4 MiB typical). One device holds at most 64 KiB (about
    16 KiB typical). Without the bound, 11,520 typical rows would take
    about 2.7 MiB.
- **Manual rows** are stored in `server.db` (new table, same or next
  migration, package `internal/mgmtdir`): address, port, function,
  segment override, URL, note, created and changed by and at. At most
  2,048 manual rows. Never deleted automatically.
- **Conflicts:** two rows (auto or manual) with the same address and port
  but a different function are both shown with a "conflict" badge; the
  page has a "conflicts only" filter. A manual row with the same address
  as an auto row and the same function is shown as "confirmed by
  <source>". Nothing is merged or edited automatically.
- **Cross-link to feature A:** when segment watch has a sighting with the
  row's address, the row shows the MAC and its last seen; when no watched
  source saw the address for 30 days, a hint "not seen by segment watch".

### D12: No credentials, safe links, no actions

- **No credentials.** The page and the store have no credential field. A
  URL with user info (`user:pass@`) is refused. A URL whose query has a
  credential-like key is refused. Keys are matched by **whole tokens**,
  not substrings: each query key is split at every character that is not
  a letter or digit and at lower-to-upper case changes (`apiKey` → `api`,
  `Key`), then the key and its tokens are lowercased; the URL is refused when the whole key
  or any token is one of `pass`, `passwd`, `password`, `pwd`, `token`,
  `key`, `apikey`, `secret`, `auth`, `session`, `sessionid`, `sid`, `sig`,
  `signature`, `credential`, `credentials`, `accesstoken`, `authtoken`,
  `apitoken`, `passphrase`, `secretkey`, `privatekey`, `jwt`, `bearer`,
  `otp` (`credentialQueryTokens`, named list next to the validator).
- **Suffix rule for the core words.** Keys written without separators or
  case changes (`accesstoken`, `clientsecret`, `xsrftoken`) give only one
  token. The URL is therefore also refused when the whole key, lowercased
  and with every non-letter-or-digit removed, **ends** in one of
  `token`, `secret`, `password`, `passwd`, `passphrase`
  (`credentialQuerySuffixes`, named list). `key` and `pass` are
  deliberately not suffixes, so that `monkey` and `bypass` stay
  allowed. So `api_key`, `X-Auth-Token`, `sessionid`, `access_token`,
  `clientSecret` and `myapitoken` are refused, while `monkey`,
  `keyboard` or `author` are not.
- **The query key check is best-effort as well.** A key in another
  language, an abbreviation outside the lists, or a secret in a path
  segment or a key without such a name passes. The check catches the
  common names of credential parameters, nothing more. Like the text
  check below, it is not a guarantee (T7).
- **Text check (best-effort hint only).** Function and note texts are
  matched **case-insensitively** against a named keyword list
  (`password`, `passwd`, `pwd`, `pw`, `pin`, `secret`, `token`,
  `community`, `api key` with `-`, `_`, space or nothing between the
  words) as a whole word followed by optional spaces and `=` or `:`
  (for example `(?i)\b(password|passwd|pwd|pw|pin|secret|token|community|api[-_ ]?key)\s*[=:]`);
  a match is refused with a message to use a password manager. This
  catches the common copy-paste mistake and nothing more: a credential
  written in other words, another language or without a separator passes.
  It is **not** a guarantee and T7 does not rest on it. The page states:
  "Do not store credentials here."
- **URL rules (manual rows):** parsed with `net/url`; scheme `http` or
  `https` only (so `javascript:`, `data:`, `file:` and every other scheme
  are refused); host required (IP literal or DNS name, no IDN in v1,
  *verify*); no fragment; at most 512 bytes; printable ASCII only. It is
  rendered through `html/template` as `<a href="…" rel="noopener noreferrer"
  target="_blank">` with the full URL as visible text, so the admin sees
  where it goes (spec 09 `v23-09-05`).
- **Auto rows** get links only from NOS-built templates: network devices
  through `netdevDeepLink` (`internal/web/ui/netdev.go:479`); other kinds
  get no link unless a template is added in the implementing step.
- **No fetch, no preview, no favicon, no reachability check** from this
  page. The server never dials an address or URL from the directory.
- **No NOS action** starts from the page: no SSH, no read, no lease, no
  discovery, no prefilled operation form.

### D13: Permissions and audit

- **Read:** admins only (the admin rule of `cmd/nebula-server/vuln.go:606`),
  the same as the network device pages
  (`cmd/nebula-server/netdev.go:30-32`), and like them it answers `403`
  to non-admins (D9). The directory is a map of the
  management plane; it is reconnaissance gold. Q2 offers "every
  logged-in user may read".
- **Write (manual rows):** admins only, audited: user, action
  (create, change, delete), row ID, address, function, URL host, note
  length and SHA-256. Proposed without a fresh assertion (Q3).
- No API scope, no export, not in the ops agent projection, not in the
  help assistant facts (G7).

## Non-goals

- **Active scanning** of any kind: Nmap sweeps, ping or ARP sweeps, port
  probes, mDNS or SSDP queries. The maintainer chose passive sources only.
  The existing approved discovery job (ADR 0009 D1) stays separate and is
  never triggered by segment watch.
- Blocking, quarantine, network access control, port shutdown, DHCP or
  firewall changes.
- "Device gone" alerts (G5).
- Automatic IPAM assets, managed hosts, placements or segments (G6).
- The passive sensor `nebula-echo` (ADR 0009 D1 tier 3), DHCP or TCP
  fingerprinting, OS detection.
- Alerts on new **connections** (ADR 0009 "later" list); this ADR is about
  devices.
- Device-supplied text in notifications.
- Credentials, password vault, or "open session" buttons in the directory.
- Any LLM use (G7).

## Threats

| # | Threat | Mitigation |
| --- | --- | --- |
| T1 | A compromised host or an attacker on a segment sprays random MACs (neighbor table, switch CAM) to flood findings and notifications | Per-source hourly limit, per-source share of 1,024 new-entered unconfirmed rows per segment and bound of 4,096 across all segments, all with the `flooding` mark; separate per-source baseline bound of 8,192; flood finding and `segwatch.source_flood`; admin source purge and pause with audit; 30-day retention for unconfirmed single-source rows; rows of a complete silent baseline keep 365 days only when the stored entry kind is `silent` and the creating window closed complete; inside silent windows a baseline share of 2,048 live, unacknowledged rows with entry kind `silent` or `late` per creating source and segment (the source derived from the stored creating window; a row leaves the count only by acknowledgement or deletion, never by other sources reporting it or by a purge of another source; maintainer decision of 2026-12-03), cumulative over all its windows so a re-baseline does not reset it, and, after the source's first complete read, the hourly limit, either of which (or the segment cap) closes the window incomplete with the 30-day rule and a finding; segment cap that evicts only rows that entered as `new` from the segment's top holder (chosen by those rows alone, so a large legitimate baseline never makes a source the top holder), with a "segment full" finding showing per source its evictable rows and its baseline share count by creating source, so co-reported rows stay visible under the source that created them, and caps the segment only when the top holder itself or no evictable row is left; total cap that throttles and evicts only the top holder by the same rule and caps only the segment of a refused sighting; notification limit, burst rule and digest (D4, D7, D10). Residual: one compromised reporter can still fill its share and bound and hide new devices it alone would have reported, until the admin purges or pauses it; in its silent windows at enable and at re-baseline it can create silent rows that keep 365 days, but at any time at most 2,048 live, unacknowledged ones per segment that it created, over its first enable and all re-baselines (all may be placed in reads up to its first complete read of a window; co-reporting by a second compromised reporter or by an honest switch learning spoofed frames does not free that share, and purging such a second source does not raise it), which hold half the segment and are not evicted by the cap until the admin purges the source or acknowledges them (Q12); rows of it that another source also reports survive its purge and keep counting for it until acknowledged; the bound is per creating source, so k compromised sources with silent windows in the segment hold up to k × 2,048 such rows, up to the segment cap, and an honest source whose silent window creates rows for sprayed or spoofed MACs spends its own share on them, while a source that only co-reports rows another source created loses none of its share; the share covers only entry kind `silent` and `late`, so a row with entry kind `new` that a re-baseline turned into `baseline` and that a second source also reports is in no share, not evictable and kept 365 days unacknowledged, bounded only by the flood limits at its entry and by the segment cap and total cap (Q16); the bound across segments (`MaxBaselinePerSource`, 8,192) still counts only single-source unconfirmed baseline rows, so once its rows are co-reported a source with silent windows in many segments is bounded only by 2,048 per segment it covers (Q17); a row deleted by retention or purge can be refilled only in an open window of its source, after that only after an audited re-baseline; by filling the segment cap while windows are open it closes every open window of the segment incomplete, so honest sources' rows from that window are downgraded to `unconfirmed baseline` with the 30-day rule until the admin acknowledges them; other sources and segments stay open (Q11) |
| T2 | An attacker clones the MAC of an acknowledged device | Stated limit: segment watch is not access control and cannot see a clone. Hints only: "MAC on several edge ports", address change history |
| T3 | Hostile device text (DHCP hostname, LLDP system name) attacks the browser or a chat client | Spec 09: bounded, printable UTF-8, escaped text; never a link; never in a notification (D10) |
| T4 | A compromised host invents neighbors to make an attacker device look `known` | `known` comes only from NOS objects or an admin, never from a reporter's claim; every sighting shows its source |
| T5 | Lab layout leaks through notifications | No IP, MAC or device text in messages; segment name and vendor only (D10) |
| T6 | Script or phishing link in the directory | Scheme allowlist, no user info, visible URL text, `noopener noreferrer`, admin-only writes, audit (D12) |
| T7 | Credentials stored in the directory | No field for them; URLs with user info refused; page warning (D12). Two checks are best-effort hints for common mistakes, not part of the guarantee: the credential-like query key check (token list and suffix rule) and the case-insensitive keyword check on texts. A credential under an unlisted key name, in a path segment or in other words passes both. Residual: an admin can still store a credential on purpose |
| T8 | Directory used as a target list by a non-admin | Admin-only read, no API, no export (D13) |
| T9 | Stale or incomplete reads presented as "device removed" | G5, D6 |
| T10 | New firewall reads expose more than ARP and leases | Typed read, fixed request, reduced contract fields only (D1); same redaction and limits as ADR 0010 |
| T11 | A compromised server hides new devices or forges acknowledgements | Stated limit: segment watch is advisory and server-side; it grants nothing, so a forged state gains nothing beyond hiding a hint |
| T12 | An admin action (pause, purge, re-enable, rule edit) or a source outage reopens a window in which a new device enters silently as `baseline` | Silent windows only at first enable and on an audited re-baseline; a per-`(segment, source)` coverage record that survives pause, purge, staleness, re-enable and rule edits; sources that first cover an already watched segment get a late window whose rows are flagged `late` with a bundled finding and `segwatch.late_baseline` (D4). Residual: a device that joins inside the first silent window at enable, or inside an admin's re-baseline, is accepted as `baseline` by design |
| T13 | A hostile network device rotates its reported management addresses to fill the directory seen table | `MaxSeenPerObject` (64) per `(kind, object)` with eviction of that object's own oldest stale rows, `MaxSeenTotal` (16,384) with eviction from the largest holder that has a stale row (`netdev-reported` first), current rows never evicted, finding on the directory page and warning log (D11). Residual: the device can push out its own stale history |

## Open questions for the maintainer

1. **Ops placement.** New page `/network/segments` plus one count line in
   the Ops tab (proposed), or the full inbox in the Ops tab, or a generic
   "Findings" page for non-vulnerability findings?
2. **Directory read access.** Admins only (proposed), or every logged-in
   user may read and only admins edit?
3. **Assertions.** Acknowledging devices and editing directory rows with
   the privileged session only (proposed), or with a fresh security-key
   assertion per change?
4. **Randomised MACs.** Default `notify` for every segment (proposed), or
   `list-only` by default and `notify` opt-in per segment?
5. **Notification content.** Segment name and vendor only (proposed), or
   also the MAC (or its last three octets)? IP addresses stay out in
   either case?
6. **Retention.** 365 days after last seen (proposed), or shorter (for
   example 180 days)?
7. **OUI source.** IEEE `oui.csv` if its terms allow redistribution, else
   the Wireshark `manuf` file? Is embedding about 1 MiB of vendor data in
   the server binary acceptable?
8. **Firewall reads.** Is the firewall the DHCP server for the watched
   segments (S6 only makes sense then)? Should S5/S6 wait for the full
   ND-14 chain or be scheduled with it?
9. **Notification limits.** 5 immediate messages per hour and the burst
   threshold of 10 per segment and hour: acceptable?
10. **Baseline window.** 24 hours plus one complete read per source,
    closed as incomplete after at most 7 days (proposed), or longer
    minimum (for example 7 days to catch weekly devices) with a longer
    bound?
11. **Confirming a silent baseline.** Rows of a complete silent window
    that only one source reported keep the 365-day retention
    automatically, bounded by the baseline limits of D7 (proposed). Or
    should they keep it only when at least two sources report the row or
    the admin confirms the baseline of the segment (one audited action),
    and otherwise fall under the 30-day rule? The second option changes
    what "complete" means in D4 and makes every single-source homelab
    segment depend on an admin action, so it is not proposed here.
    Related: a row flagged `unconfirmed baseline` keeps the flag and the
    30-day rule after a re-baseline whose new window closes complete
    (proposed, D4); only acknowledgement clears it. Or should such a
    complete window clear the flag for rows its source reported inside
    it? That would need a stored per-row confirmation and is not
    proposed here.
12. **Segment cap and baseline rows.** At the segment cap and the total
    cap only rows that entered as `new` are evictable; `silent` and
    `late` rows are never evicted (proposed, D7), so a compromised
    reporter's baseline of up to 2,048 rows per segment holds that room
    until the admin purges it. Or should the cap also evict baseline
    rows, for example only from a source whose baseline in the segment
    exceeds a fixed share, or only rows from an incomplete or late
    window? Every such rule must not let a source that reports more
    devices lose its legitimate baseline (the round-1 rule did, by
    counting baseline rows for the top holder), so none is proposed here.
13. **(Claude) Earlier baseline rows at a re-baseline.** The baseline
    share counts all live, unacknowledged rows with entry kind `silent`
    or `late` a source created in a segment, across windows (decided, Q14), so a re-baseline replaces the source's
    baseline within the same 2,048 rows instead of adding another 2,048
    (proposed, D4, D7). The earlier rows stay as they are: entry kind,
    creating window, flags and retention unchanged, and they keep
    taking up the share until acknowledged or deleted (expired or
    purged); a second source reporting them no longer releases them
    (previously "until acknowledged, reported by a second source,
    expired or purged"). Or should a re-baseline also act on them, for
    example re-bind rows the source reports again in the new window to
    that window, or move rows it does not report again to the 30-day
    rule or delete them? Each option changes the write-once rule for
    entry kind and creating window (D7) or the retention of rows from a
    complete window, so none is proposed here.
14. **(Claude) Counting the baseline share by the creating source.**
    **Decided by the maintainer (Axel), 2026-12-03 (design questions
    #3):** the share counts by the **creating** source, derived from the
    stored creating window, until the row is acknowledged or deleted; a
    second source that also reports the row does not release it from the
    share. Written into D4, D7 and T1; the bound of 2,048 live,
    unacknowledged rows with entry kind `silent` or `late` per creating
    source and segment, over
    the first enable and all re-baselines, now holds (D7). Question as
    asked before the decision: the
    share counts live rows whose only source is the source and releases
    a row once a second source reports it (proposed, D7). Several
    sources together (two compromised reporters, or a compromised host
    whose sprayed or spoofed frames an honest switch also learns in its
    CAM) can therefore free the share again, within a window and across
    re-baselines, and place silent, non-evictable 365-day rows up to the
    segment cap (T1). Option: count a baseline row against the share of
    the source that created it, derivable from the stored creating
    window (D7), until it is acknowledged or deleted, whether or not
    other sources report it later. That would bound each source's
    365-day baseline rows per segment over all its windows, but a row
    that honest sources also see would keep holding the creating
    source's share, so it is not proposed here.
15. **(Claude) Re-entry into the baseline share after a purge.**
    **Decided by the maintainer (Axel), 2026-12-03 (design questions
    #3), together with Q14:** there is no re-entry, because a row never
    leaves the count of its creating source except by acknowledgement
    or deletion. A purge of a source B does not turn rows into
    single-source rows of A for the share; they keep counting for their
    creating source, and the count is not recomputed at a purge (D7,
    T1). Question as asked before the decision: the
    share is checked when a row is created (D7). A source purge removes
    the purged source's link from every other row, so a row a second
    source had released becomes a single-source row of the remaining
    source again, and this ADR defines no re-check or eviction (residual
    in D7, T1). Should such a row re-enter the share: recount the live
    count at the purge (and then only block further creation), evict
    rows over the share, or accept the re-entry as residual? This ADR
    also leaves open whether the live count is recomputed at a purge or
    only changed when rows are created, acknowledged, co-reported or
    deleted. Counting by the creating source (Q14) would avoid the
    re-entry, so the two questions belong together; none is proposed
    here.
16. **(Claude) Re-baselined `new` rows that a second source reports.**
    The baseline share counts only rows with entry kind `silent` or
    `late` (decided, Q14). A row with entry kind `new` that a
    re-baseline turned into `baseline` (D4) is in no source's share.
    Once a second source also reports it, it is not evictable and keeps
    the 365-day retention while unacknowledged; it is bounded only by
    the flood limits at entry, which a second source's report releases,
    and by the segment cap and the total cap (residual in D7, T1).
    Should such a row also count against a share of the source that
    first reported it (it has no creating window, D7, so this would
    need a stored creating source), or is it accepted as residual?
    Neither is proposed here; the question goes to the maintainer.
17. **(Claude) Baseline bound across segments after co-reporting.** The
    decision of Q14 changed only the baseline share per segment.
    `MaxBaselinePerSource` (8,192 across all segments, D7) still counts
    only single-source unconfirmed baseline rows, so a second source's
    report releases a row from it while the row keeps counting in the
    share of its segment. A source with silent windows in many segments
    whose rows are co-reported is then bounded only by 2,048 per segment
    it covers (residual in D7, T1). Should that bound also count by the
    creating source until acknowledgement or deletion, or is the
    asymmetry accepted? Neither is proposed here; the question goes to
    the maintainer.

## Implementation steps

Each row is one PR. **P** = touches a protected path and needs a
maintainer review. All steps after SW-01 start only after this ADR is
accepted and the spec revision (SW-02) is merged.

| Step | Content | Paths | Depends on | P |
| --- | --- | --- | --- | --- |
| SW-01 | This ADR (Proposed) | `docs/adr/0017-segment-watch.md` | – | yes |
| SW-02 | Spec revision: segments, device states, retention, limits (spec 03, 12); sighting and directory input rules (spec 09); events `segwatch.*` and daily digest count (spec 13); threat model rows T1–T13; ADR 0016 D11 amendment (Ops line) | `docs/spec/`, `docs/threat-model.md`, `docs/adr/0016-ops-agent.md` | SW-01 accepted | yes |
| SW-03 | OUI table: generator, embedded reduced table, lookup, `NOTICE` entry | `internal/ouitable/` (new), `NOTICE` (*verify* location) | Q7 | no |
| SW-04 | Segment model library: rules, mapping order, longest prefix, conflicts, MAC rules (multicast, randomised), `host-if` with host and interface, link-local fallback only within one segment, baseline and late windows with coverage records, state machine; pure, table tests and fuzz | `internal/segwatch/` (new) | SW-02 | no |
| SW-05 | Store and migration: segments, devices, addresses, sources, baselines with the 7-day bound, coverage records, caps, per-source share and bound across segments counting only new-entered rows, baseline bound per source, baseline share counted by creating source from the stored creating window (cumulative over all windows, not reset by a re-baseline; rows of departed devices from an earlier complete window keep counting until acknowledged or deleted, so an honest re-baseline that reaches the share closes incomplete and acknowledging the earlier rows frees it; tests for the decided rule of Q14 and Q15: a row of A that source B also reports stays in A's count and A still cannot create a row beyond 2,048; purging B leaves A's count unchanged and adds nothing to B's or any other count; purging A deletes only rows whose only source is A, and A's rows that B also reports keep counting for A; a source B that co-reports rows A created (for example an honest switch co-reporting an attacker's rows) loses none of its own share: B's count is unchanged and B can still create 2,048 rows of its own, only A is charged; A's unacknowledged rows flagged `unconfirmed baseline` count toward A's share, while a row with entry kind `new`, also after a re-baseline turned it into `baseline`, counts toward no source's share; acknowledging a row, or deleting it by retention or purge, lowers its creating source's count by one and lets that source create one more row while a window is open) and hourly limit per source and segment that close a window incomplete, entry kind and creating window per row, segment cap and total cap with top-holder eviction, source purge and pause, retention prune (365 days, 30 days for unconfirmed single-source rows, exemption only for entry kind `silent` from a complete window) with injected time | `internal/segwatchstore/` (new), `internal/serverdb/migrations/` | SW-04 | no |
| SW-06 | Ingestion S1 and S2: after `trafficingest` sync and PVE import; source states (host staleness by `HostSourceStaleAfter`, D6), incomplete never removes; export of the `hops.go` NUD and MAC filters without behaviour change | `internal/segwatch/`, `internal/trafficingest/` (export only), `cmd/nebula-server/` (wiring file) | SW-05 | no |
| SW-07 | Ingestion S3 and S4 from `netdevinventory` current tables (tested with store fixtures; real data after ND-14) | `internal/segwatch/` | SW-05 | no |
| SW-08 | Page `/network/segments`: suggestions, segment editor, device lists, filters, acknowledgement with audit, baseline and flood findings, source purge and pause with audit, 403 for non-admins | `internal/web/ui/`, templates, `cmd/nebula-server/` | SW-06 | no |
| SW-09 | Notifications: gate with hourly limit, burst rule, digest, mute per segment, notification log entries, daily digest count | `internal/notify/`, `internal/opsdigest/` (*verify*) | SW-06 | no |
| SW-10 | Ops tab count line | `internal/web/ui/assistant.go`, templates | SW-08, SW-02 | no |
| SW-11 | PAN-OS ARP and DHCP lease reads: enum values, contract datasets and limits, `internal/panapi` parsers with fixtures and fuzz, executor allowlist, collector schedule, `netdevinventory` read kinds | `proto/`, `internal/executor/`, `internal/netdevcontract/`, `internal/panapi/`, `internal/netdevcollect/`, `internal/netdevinventory/` | ND-14 real reads, ND-07, Q8 | yes |
| SW-12 | Ingestion S5 and S6 | `internal/segwatch/` | SW-11, SW-05 | no |
| SW-13 | Directory store and migration: manual rows, auto-row seen table with `MaxSeenPerObject` and `MaxSeenTotal` and stale-first eviction, validation (URL, credential query tokens and suffixes, text patterns, lengths, `host` DNS names) | `internal/mgmtdir/` (new), `internal/serverdb/migrations/` | SW-02 | no |
| SW-14 | Directory auto sources and the refresh job `mgmtdir.Refresh` (sole writer of the seen table; the page GET writes nothing): netdev registry, hosts, IPAM, NOS; seen-limit finding and warning log; PVE only if readable without a protected change (else a follow-up note) | `internal/mgmtdir/`, `cmd/nebula-server/` | SW-13 | no |
| SW-15 | Directory page `/network/addresses`: table, conflicts, stale, suggestions from LLDP, edit forms with audit, safe links | `internal/web/ui/`, templates | SW-14 | no |
| SW-16 | Security and browser tests: MAC flood caps, per-source share and bound across segments, a MAC spray inside a silent window at enable and at re-baseline (baseline share, hourly limit, window closes incomplete, no 365-day baseline row created beyond 2,048 live unacknowledged rows per creating source and segment, also after repeated re-baselines; co-reporting by a second source, whether a second compromised reporter or an honest switch learning the spoofed MACs, does not free the attacker's share; after the admin purges that second source the attacker still holds at most 2,048 such rows and cannot create more; only acknowledgement or deletion of the attacker's rows frees its share; segment cap evicting from the top holder), total cap throttling only the top holder, no silent baseline after pause, purge or re-enable, hostile DHCP and LLDP names, a device rotating its management addresses against the seen table limits, URL schemes, user info, credential query keys (tokens and suffixes), 403 for non-admins, no device text in notifications, vendor names limited to the D8 character set | `test/security/`, `test/browser/` | SW-08, SW-09, SW-15 | yes |
| SW-17 | Operator documentation and handbook (English and German) | `docs/operator/`, `docs/handbook/` | SW-08, SW-15 | no |

SW-03, SW-04 and SW-13 have no dependency on each other and can run in
parallel. SW-11 is the only step that adds an executor read method; it
adds no write method.

## Consequences

- NOS gains a passive view of who joins a segment, built on data it
  already reads, and a single place to look up management addresses.
- Without switch reads (ND-14) segment watch sees only peers of managed
  hosts; the page says so per segment.
- The server stores a year of MAC and address history per watched segment;
  this is personal data in many homes and is admin-only, bounded and
  backed up encrypted.
- About 1 MiB of embedded vendor data and a manual update routine for it.
- No new dependency. No change to `internal/permit/`, no new executor
  write RPC; one protected step (SW-11) adds two typed read methods.
