-- 000212_tier1_erasure_obligation_key_c_index.down.sql
-- Drops only the index 000212 added; no data is lost. One statement, so
-- CONCURRENTLY runs outside a transaction block.
DROP INDEX CONCURRENTLY IF EXISTS idx_tier1_erasure_obligations_key_c;
