-- 0032_pve_remote_guest_provision.sql (spec 06 v23-06-03 "Guest
-- provisioning profile", maintainer decision 2026-12-03, pi16): the
-- per-remote opt-in of the PVE action token's guest provisioning profile.
-- Only the local admin sets it (nebula pve remote guest-provision). The
-- defaults are "off": no template pool, no VMID range, no storage, no
-- bridge. Storage IDs and bridge entries are kept sorted and
-- comma-separated (neither ever contains a comma). VMIDs are bounded to the
-- 32-bit range of the /vms/<vmid> ACL path check.
ALTER TABLE pve_remotes ADD COLUMN guest_template_pool TEXT NOT NULL DEFAULT ''
    CHECK (length(guest_template_pool) <= 64);
ALTER TABLE pve_remotes ADD COLUMN guest_min_vmid INTEGER NOT NULL DEFAULT 0
    CHECK (guest_min_vmid BETWEEN 0 AND 4294967295);
ALTER TABLE pve_remotes ADD COLUMN guest_max_vmid INTEGER NOT NULL DEFAULT 0
    CHECK (guest_max_vmid BETWEEN 0 AND 4294967295 AND guest_min_vmid <= guest_max_vmid);
ALTER TABLE pve_remotes ADD COLUMN guest_storages TEXT NOT NULL DEFAULT ''
    CHECK (length(guest_storages) <= 1100);
ALTER TABLE pve_remotes ADD COLUMN guest_bridges TEXT NOT NULL DEFAULT ''
    CHECK (length(guest_bridges) <= 1100);

-- The append-only change trail gains the 'guest_provision' change type.
-- SQLite cannot alter a CHECK constraint, so the table is rebuilt with its
-- rows and ids (as in 0019 and 0030). The detail limit grows from 2560 to
-- 6144 bytes so that one entry holds the old and the new guest
-- provisioning scope in full (two scopes of a pool, a VMID range, 16
-- storage IDs and 16 bridge entries of 64 bytes each).
CREATE TABLE pve_remote_changes_new (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    remote_id   TEXT NOT NULL,
    change_type TEXT NOT NULL CHECK (change_type IN ('created', 're_added', 'endpoint_change', 'trust_repin', 'blocked', 'unblocked', 'credentials', 'removed', 'site', 'image_prepare', 'guest_provision')),
    detail      TEXT NOT NULL CHECK (length(detail) <= 6144),
    actor       TEXT NOT NULL CHECK (length(actor) BETWEEN 1 AND 64),
    at          INTEGER NOT NULL
);
INSERT INTO pve_remote_changes_new (id, remote_id, change_type, detail, actor, at)
    SELECT id, remote_id, change_type, detail, actor, at FROM pve_remote_changes;
DROP TABLE pve_remote_changes;
ALTER TABLE pve_remote_changes_new RENAME TO pve_remote_changes;
CREATE INDEX pve_remote_changes_remote_idx ON pve_remote_changes (remote_id, id);
