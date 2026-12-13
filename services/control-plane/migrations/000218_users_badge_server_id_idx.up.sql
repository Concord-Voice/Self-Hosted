-- 000218_users_badge_server_id_idx.up.sql
-- Partial index on users.badge_server_id supporting bounded post-commit cleanup
-- and profile_updated fanout when a server tag is cleared or a server is deleted.
--
-- Single statement only (no BEGIN/COMMIT, no SET LOCAL): golang-migrate sends
-- each file as one simple-query Exec, so a single-statement file runs outside
-- an implicit transaction, allowing CREATE INDEX CONCURRENTLY.
--
-- Note: IF NOT EXISTS satisfies squawk for concurrent index builds, but does
-- not recover a failed build that left an INVALID index behind. Before
-- replaying a failed run, inspect pg_index WHERE NOT indisvalid and drop or
-- reindex concurrently.

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_users_badge_server_id
    ON users (badge_server_id)
    WHERE badge_server_id IS NOT NULL;
