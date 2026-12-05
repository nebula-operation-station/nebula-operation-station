-- SPDX-License-Identifier: AGPL-3.0-or-later
-- fwlog_sources: every device and log type that ever delivered an hour, with
-- its first and newest stored hour (UTC hour starts, Unix seconds). It holds
-- no address and no row data and is not pruned with the hours, so a source
-- that stops delivering (collector stopped, log key removed) stays in the
-- status with its missing hours instead of vanishing after Retention.

CREATE TABLE fwlog_sources (
    device_id  TEXT    NOT NULL,
    log_type   TEXT    NOT NULL CHECK (log_type IN ('traffic', 'threat')),
    first_hour INTEGER NOT NULL,
    last_hour  INTEGER NOT NULL,
    PRIMARY KEY (device_id, log_type),
    CHECK (first_hour <= last_hour)
) WITHOUT ROWID;

INSERT INTO fwlog_sources (device_id, log_type, first_hour, last_hour)
    SELECT device_id, log_type, MIN(hour), MAX(hour) FROM fwlog_hours GROUP BY device_id, log_type;
