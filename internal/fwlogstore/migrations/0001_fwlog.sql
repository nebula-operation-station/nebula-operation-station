-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Firewall log store (spec 03 v31-03-02, NS-13). Lives in fwlog.db, never in
-- server.db and never in a backup. Hours are UTC hour starts in Unix
-- seconds; addresses are canonical net/netip text, or the /24 or /48 prefix
-- text when the column's reduced flag is set.

CREATE TABLE fwlog_hours (
    device_id         TEXT    NOT NULL,
    log_type          TEXT    NOT NULL CHECK (log_type IN ('traffic', 'threat')),
    hour              INTEGER NOT NULL,
    state             TEXT    NOT NULL CHECK (state IN ('complete', 'incomplete')),
    -- reasons is the sorted, comma-separated set of incomplete reasons,
    -- empty exactly when the hour is complete.
    reasons           TEXT    NOT NULL,
    dropped_keys      INTEGER NOT NULL CHECK (dropped_keys >= 0),
    invalid_records   INTEGER NOT NULL CHECK (invalid_records >= 0),
    pages_read        INTEGER NOT NULL CHECK (pages_read >= 0),
    records_read      INTEGER NOT NULL CHECK (records_read >= 0),
    row_count         INTEGER NOT NULL CHECK (row_count >= 0),
    -- observed_at (Unix nanoseconds) is the collection time of the read and
    -- the hour version: a re-read replaces the hour only with a newer one.
    observed_at       INTEGER NOT NULL,
    ingested_at       INTEGER NOT NULL,
    -- reduced is 1 once every external address of the hour is stored as its
    -- /24 or /48 prefix (at ingest of an hour older than 7 days, or by the
    -- hourly reduction).
    reduced           INTEGER NOT NULL CHECK (reduced IN (0, 1)),
    PRIMARY KEY (device_id, log_type, hour),
    CHECK ((state = 'complete') = (reasons = ''))
) WITHOUT ROWID;

CREATE INDEX fwlog_hours_reduce ON fwlog_hours (reduced, hour);
CREATE INDEX fwlog_hours_hour ON fwlog_hours (hour);

CREATE TABLE fwlog_traffic_hourly (
    id           INTEGER PRIMARY KEY,
    device_id    TEXT    NOT NULL,
    hour         INTEGER NOT NULL,
    src          TEXT    NOT NULL,
    dst          TEXT    NOT NULL,
    proto        TEXT    NOT NULL,
    dst_port     INTEGER NOT NULL CHECK (dst_port BETWEEN 0 AND 65535),
    action       TEXT    NOT NULL,
    rule_uuid    TEXT    NOT NULL,
    src_reduced  INTEGER NOT NULL CHECK (src_reduced IN (0, 1)),
    dst_reduced  INTEGER NOT NULL CHECK (dst_reduced IN (0, 1)),
    sessions     INTEGER NOT NULL CHECK (sessions >= 0),
    bytes        INTEGER NOT NULL CHECK (bytes >= 0),
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    rule_names   TEXT    NOT NULL,
    applications TEXT    NOT NULL,
    src_zones    TEXT    NOT NULL,
    dst_zones    TEXT    NOT NULL,
    UNIQUE (device_id, hour, src, dst, proto, dst_port, action, rule_uuid)
);

CREATE INDEX fwlog_traffic_hour ON fwlog_traffic_hourly (hour);

CREATE TABLE fwlog_threat_hourly (
    id           INTEGER PRIMARY KEY,
    device_id    TEXT    NOT NULL,
    hour         INTEGER NOT NULL,
    src          TEXT    NOT NULL,
    dst          TEXT    NOT NULL,
    threat_id    INTEGER NOT NULL CHECK (threat_id >= 0),
    action       TEXT    NOT NULL,
    src_reduced  INTEGER NOT NULL CHECK (src_reduced IN (0, 1)),
    dst_reduced  INTEGER NOT NULL CHECK (dst_reduced IN (0, 1)),
    sessions     INTEGER NOT NULL CHECK (sessions >= 0),
    bytes        INTEGER NOT NULL CHECK (bytes >= 0),
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    rule_names   TEXT    NOT NULL,
    applications TEXT    NOT NULL,
    src_zones    TEXT    NOT NULL,
    dst_zones    TEXT    NOT NULL,
    threat_names TEXT    NOT NULL,
    severities   TEXT    NOT NULL,
    directions   TEXT    NOT NULL,
    UNIQUE (device_id, hour, src, dst, threat_id, action)
);

CREATE INDEX fwlog_threat_hour ON fwlog_threat_hourly (hour);

-- fwlog_evidence: opaque IDs (128 random bits) that data outside fwlog.db
-- uses to refer to one aggregate row. Re-pointed on merge and re-read,
-- deleted with the row.
CREATE TABLE fwlog_evidence (
    evidence_id TEXT    PRIMARY KEY,
    log_type    TEXT    NOT NULL CHECK (log_type IN ('traffic', 'threat')),
    row_id      INTEGER NOT NULL
) WITHOUT ROWID;

CREATE INDEX fwlog_evidence_row ON fwlog_evidence (log_type, row_id);

-- fwlog_threat_episodes: the dedupe state of netsec.threat_critical per
-- (threat ID, internal address, external address) episode. The reduced flag
-- is part of the key, so a reduced and an unreduced row never merge.
CREATE TABLE fwlog_threat_episodes (
    threat_id     INTEGER NOT NULL,
    internal_addr TEXT    NOT NULL,
    external_addr TEXT    NOT NULL,
    reduced       INTEGER NOT NULL CHECK (reduced IN (0, 1)),
    first_hour    INTEGER NOT NULL,
    last_hour     INTEGER NOT NULL,
    -- last_notified is the Unix second the episode was last notified, 0 if
    -- it never was (cap or a catch-up hour).
    last_notified INTEGER NOT NULL,
    PRIMARY KEY (threat_id, internal_addr, external_addr, reduced)
) WITHOUT ROWID;

CREATE INDEX fwlog_threat_episodes_last ON fwlog_threat_episodes (reduced, last_hour);

-- fwlog_job_state: counts and times of the pruning job only, never an
-- address (the overdue episode start, so it is audited once).
CREATE TABLE fwlog_job_state (
    name  TEXT    PRIMARY KEY,
    value INTEGER NOT NULL
) WITHOUT ROWID;
