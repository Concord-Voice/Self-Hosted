-- 000298_audit_log_created_at_index.down.sql
-- Drops only the index 000298 added; no data is lost.
DROP INDEX CONCURRENTLY IF EXISTS idx_audit_log_created_at;
