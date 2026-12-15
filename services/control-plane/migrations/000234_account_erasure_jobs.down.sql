-- 000234_account_erasure_jobs.down.sql
-- Drops the account erasure job tables. A job still pending is lost; its
-- account stays disabled until it is erased again.
DROP TABLE IF EXISTS account_erasure_fence_progress;
DROP TABLE IF EXISTS account_erasure_jobs;
