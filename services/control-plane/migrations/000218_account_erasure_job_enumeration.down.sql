-- 000218_account_erasure_job_enumeration.down.sql
-- Drops the enumeration cursor. A job still pending keeps its recorded
-- channels; channels it had not enumerated yet are not fenced by the older
-- code, which expects the request to record them.
ALTER TABLE account_erasure_jobs
    DROP COLUMN IF EXISTS enumerated_through,
    DROP COLUMN IF EXISTS enumerated;
