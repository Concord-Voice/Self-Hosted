-- 000218_users_badge_server_id_idx.down.sql
-- Drops the partial index on users.badge_server_id concurrently.
-- Single statement only (no BEGIN/COMMIT, no SET LOCAL) so PostgreSQL runs
-- DROP INDEX CONCURRENTLY outside an implicit transaction.

DROP INDEX CONCURRENTLY IF EXISTS idx_users_badge_server_id;
