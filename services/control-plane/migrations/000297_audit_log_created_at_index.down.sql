-- 000297_audit_log_created_at_index.down.sql
-- Drops only the index 000297 added; no data is lost.
DROP INDEX CONCURRENTLY IF EXISTS idx_audit_log_created_at;
