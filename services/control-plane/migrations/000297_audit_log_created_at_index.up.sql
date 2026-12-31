-- 000297_audit_log_created_at_index.up.sql
-- Serves expire_audit_records (000296) and its count, which look for old rows
-- every hour. The older indexes lead with server_id and actor_id, so each look
-- read the whole table.
--
-- One statement, so CONCURRENTLY runs outside a transaction block (see 000203).
-- If the build fails, drop the INVALID index before you force the version.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_audit_log_created_at ON audit_log (created_at);
