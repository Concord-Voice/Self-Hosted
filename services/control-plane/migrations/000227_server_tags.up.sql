-- 000227_server_tags.up.sql
-- Adds server-scoped tag columns on servers and the user-worn opt-in badge
-- pointer on users.
--
-- Lock order: alters users BEFORE servers to preserve the canonical
-- users -> servers lock-acquisition order.
--
-- No foreign key on users.badge_server_id: deliberately omitted to avoid
-- servers -> users lock acquisition (and SQLSTATE 40P01 deadlocks) during
-- DeleteServer or owner account erasure (ON DELETE CASCADE) against concurrent
-- RemoveMember, BanMember, and PATCH /users/me transactions that follow the
-- canonical users -> servers order. Read paths join server_members and servers
-- for immediate fail-closed revocation safety, and migration 000228 adds a
-- partial index concurrently for bounded post-commit wearer cleanup.
--
-- All four columns are nullable with no default (metadata-only on PG16).
-- servers_tag_tuple_consistency is permanently NOT VALID: every existing row
-- starts with all three tag columns NULL, so no validation scan is needed and
-- every future write is enforced.

SET LOCAL lock_timeout = '3s';

-- User-worn opt-in badge pointer (default NULL = opt-out; intentionally no FK).
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS badge_server_id UUID NULL;

-- Server-scoped tag tuple on servers (metadata-only nullable ADD COLUMN on PG16).
ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS tag_text  VARCHAR(20) NULL,
    ADD COLUMN IF NOT EXISTS tag_icon  VARCHAR(32) NULL,
    ADD COLUMN IF NOT EXISTS tag_color VARCHAR(16) NULL;

-- All-or-nothing tuple invariant (permanently NOT VALID — zero table scan, validates all future writes).
ALTER TABLE servers
    ADD CONSTRAINT servers_tag_tuple_consistency CHECK (
        (tag_text IS NULL AND tag_icon IS NULL AND tag_color IS NULL)
        OR
        (tag_text IS NOT NULL AND tag_icon IS NOT NULL AND tag_color IS NOT NULL
         AND char_length(tag_text) BETWEEN 2 AND 5
         AND octet_length(tag_text) <= 20
         AND char_length(tag_icon) BETWEEN 1 AND 32
         AND char_length(tag_color) BETWEEN 1 AND 16)
    ) NOT VALID;
