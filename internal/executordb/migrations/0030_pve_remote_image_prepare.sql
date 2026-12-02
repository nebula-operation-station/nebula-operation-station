-- 0030_pve_remote_image_prepare.sql (spec 06 v23-06-03 "Image preparation
-- extension", maintainer decision 2026-11-29, pi14t): the per-remote scope
-- of the PVE action token's image preparation extension. Only the local
-- admin sets it (nebula pve remote add / image-prepare). The defaults are
-- "off": no storage, no template pool, no VMID range. Storage IDs are kept
-- sorted and comma-separated (an ID never contains a comma). VMIDs are
-- bounded to the 32-bit range of the /vms/<vmid> ACL path check.
ALTER TABLE pve_remotes ADD COLUMN image_storages TEXT NOT NULL DEFAULT ''
    CHECK (length(image_storages) <= 1100);
ALTER TABLE pve_remotes ADD COLUMN image_pool TEXT NOT NULL DEFAULT ''
    CHECK (length(image_pool) <= 64);
ALTER TABLE pve_remotes ADD COLUMN image_min_vmid INTEGER NOT NULL DEFAULT 0
    CHECK (image_min_vmid BETWEEN 0 AND 4294967295);
ALTER TABLE pve_remotes ADD COLUMN image_max_vmid INTEGER NOT NULL DEFAULT 0
    CHECK (image_max_vmid BETWEEN 0 AND 4294967295 AND image_min_vmid <= image_max_vmid);

-- The append-only change trail gains the 'image_prepare' change type.
-- SQLite cannot alter a CHECK constraint, so the table is rebuilt with its
-- rows and ids (as in 0019). The detail limit grows from 512 to 2560
-- bytes so that one entry holds the old and the new scope in full (two
-- scopes of 16 storage IDs of 64 bytes, a pool and a VMID range).
CREATE TABLE pve_remote_changes_new (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    remote_id   TEXT NOT NULL,
    change_type TEXT NOT NULL CHECK (change_type IN ('created', 're_added', 'endpoint_change', 'trust_repin', 'blocked', 'unblocked', 'credentials', 'removed', 'site', 'image_prepare')),
    detail      TEXT NOT NULL CHECK (length(detail) <= 2560),
    actor       TEXT NOT NULL CHECK (length(actor) BETWEEN 1 AND 64),
    at          INTEGER NOT NULL
);
INSERT INTO pve_remote_changes_new (id, remote_id, change_type, detail, actor, at)
    SELECT id, remote_id, change_type, detail, actor, at FROM pve_remote_changes;
DROP TABLE pve_remote_changes;
ALTER TABLE pve_remote_changes_new RENAME TO pve_remote_changes;
CREATE INDEX pve_remote_changes_remote_idx ON pve_remote_changes (remote_id, id);
