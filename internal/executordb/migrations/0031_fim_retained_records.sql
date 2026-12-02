-- 0031_fim_retained_records.sql (ADR 0015 D7 "The executor alone decides
-- what goes into a baseline", D6, D9; IG-05 intake, fi06).
--
-- A durable fim.scan run records the mode and the profile frozen by its
-- read grant when it is dispatched, so the collect after an executor
-- restart parses the result with the same options. Both are '' for every
-- other run.
ALTER TABLE runs ADD COLUMN fim_mode TEXT NOT NULL DEFAULT ''
    CHECK (fim_mode IN ('', 'full', 'incremental'));
ALTER TABLE runs ADD COLUMN fim_profile TEXT NOT NULL DEFAULT ''
    CHECK (length(fim_profile) <= 64 AND fim_profile NOT GLOB '*[^a-z0-9._-]*');

-- The retained records of the latest complete fim.scan run per host, in
-- executor-owned storage. fim_retained_sets names the current generation
-- of a host; fim_retained_records holds the records of that generation and,
-- while a new set is being written in batches, of the next one. A set
-- becomes current only in the one transaction that switches the generation
-- and deletes the old rows, so an interrupted write replaces nothing; rows
-- of a generation that never became current are removed by the next write.
--
-- Content hashes are stored in their D6 form only: HMAC-SHA-256 under
-- k_host (hash_kind 2), or the plain SHA-256 of a path on the D6 plain-hash
-- allowlist (hash_kind 1). Paths and symlink targets are raw host bytes.
CREATE TABLE fim_retained_sets (
    host_id        TEXT    PRIMARY KEY CHECK (length(host_id) BETWEEN 1 AND 255),
    generation     INTEGER NOT NULL CHECK (generation >= 1),
    execution_id   TEXT    NOT NULL CHECK (length(execution_id) = 36),
    profile_id     TEXT    NOT NULL CHECK (length(profile_id) BETWEEN 1 AND 64
                       AND profile_id NOT GLOB '*[^a-z0-9._-]*'),
    mode           TEXT    NOT NULL CHECK (mode IN ('full', 'incremental')),
    record_count   INTEGER NOT NULL CHECK (record_count BETWEEN 0 AND 300000),
    -- created_at of the run the set came from; an older run never
    -- replaces a newer one.
    run_created_at INTEGER NOT NULL,
    retained_at    INTEGER NOT NULL
);

CREATE TABLE fim_retained_records (
    host_id     TEXT    NOT NULL CHECK (length(host_id) BETWEEN 1 AND 255),
    generation  INTEGER NOT NULL CHECK (generation >= 1),
    path        BLOB    NOT NULL CHECK (length(path) BETWEEN 1 AND 4096),
    type        INTEGER NOT NULL CHECK (type BETWEEN 1 AND 4),
    size        INTEGER NOT NULL CHECK (size >= 0),
    mode        INTEGER NOT NULL CHECK (mode BETWEEN 0 AND 4095),
    uid         INTEGER NOT NULL CHECK (uid BETWEEN 0 AND 4294967294),
    gid         INTEGER NOT NULL CHECK (gid BETWEEN 0 AND 4294967294),
    -- The inode is an unsigned 64-bit value stored bit for bit as INTEGER.
    inode       INTEGER NOT NULL,
    mtime       INTEGER NOT NULL,
    ctime       INTEGER NOT NULL,
    hash_kind   INTEGER NOT NULL CHECK (hash_kind IN (0, 1, 2)),
    hash_secret INTEGER NOT NULL CHECK (hash_secret IN (0, 1)),
    hash        BLOB,
    link        BLOB,
    PRIMARY KEY (host_id, generation, path),
    CHECK ((hash_kind = 0 AND hash IS NULL AND hash_secret = 0)
        OR (hash_kind = 1 AND length(hash) = 32 AND hash_secret = 0 AND type = 1)
        OR (hash_kind = 2 AND length(hash) = 32 AND type = 1)),
    CHECK ((type = 3 AND length(link) BETWEEN 1 AND 4096) OR (type <> 3 AND link IS NULL))
) WITHOUT ROWID;
