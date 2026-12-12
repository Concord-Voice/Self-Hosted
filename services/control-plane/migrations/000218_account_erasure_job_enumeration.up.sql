-- 000218_account_erasure_job_enumeration.up.sql
-- The erasure request no longer records the channels to fence under the
-- account's users lock. The job enumerates them into
-- account_erasure_fence_progress in bounded chunks, server by server in
-- server-ID order: enumerated_through is the last server a committed chunk
-- recorded, and enumerated is set when no server is left. The final step
-- refuses until enumerated is set.
ALTER TABLE account_erasure_jobs
    ADD COLUMN enumerated BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN enumerated_through UUID;
