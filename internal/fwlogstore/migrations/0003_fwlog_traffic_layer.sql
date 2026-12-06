-- SPDX-License-Identifier: AGPL-3.0-or-later
-- fwlog_traffic_layer: the covering index of the traffic map's Firewall
-- layer read (fwlogstore.(*Store).TrafficLayer, ticket ns-tm02). The read
-- is a range over hour that needs exactly these columns, so SQLite answers
-- it from the index alone, newest hour first, without a row lookup per hit
-- and without a sort; external ends are folded while the rows stream. The
-- price is a second copy of these columns on disk (rule_names included).

CREATE INDEX fwlog_traffic_layer ON fwlog_traffic_hourly
    (hour, device_id, src_reduced, src, dst_reduced, dst, action, rule_uuid, rule_names, sessions, bytes);
