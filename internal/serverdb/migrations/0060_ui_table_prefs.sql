-- Per-user table layouts of the web UI (nl05a).
--
-- One row per (user, table, width class). prefs is the canonical JSON the
-- server wrote after checking it against the table's column register
-- (internal/web/ui/tablelayout); it is checked again on every read, so a
-- row that no longer fits the register is ignored, never rendered.
--
-- user_name: the session user (web_sessions.user_name), at most 64 bytes.
-- table_id: a registered table ID such as "inventory".
-- width_class: 'narrow' or 'wide'; a user keeps one layout per class.
-- prefs: at most 4096 bytes.
-- updated_at: RFC 3339 UTC.
--
-- Additive only: a new table, no existing row is touched. No row means the
-- default layout, which is exactly the layout before this migration.

CREATE TABLE ui_table_prefs (
    user_name   TEXT NOT NULL CHECK (length(CAST(user_name AS BLOB)) BETWEEN 1 AND 64),
    table_id    TEXT NOT NULL CHECK (length(CAST(table_id AS BLOB)) BETWEEN 1 AND 64),
    width_class TEXT NOT NULL CHECK (width_class IN ('narrow', 'wide')),
    prefs       TEXT NOT NULL CHECK (length(CAST(prefs AS BLOB)) BETWEEN 2 AND 4096),
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (user_name, table_id, width_class)
) WITHOUT ROWID;
