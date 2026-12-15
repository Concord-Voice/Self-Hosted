-- 000234_account_erasure_jobs.up.sql
-- Account erasure runs as a job. The request disables the account, leaves its
-- non-owned servers, records every channel of those servers here, and stores
-- the custom-text audience it captured. A worker fences the recorded channels
-- in committed batches of at most 50, marking each batch done in the fence's
-- transaction, and deletes the account only when no channel is pending. A
-- retry resumes from the pending rows. Deleting the account cascades both
-- tables.
CREATE TABLE account_erasure_jobs (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    custom_text_audience UUID[] NOT NULL DEFAULT '{}',
    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    lease_until TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0)
);

CREATE INDEX idx_account_erasure_jobs_lease ON account_erasure_jobs (lease_until);

CREATE TABLE account_erasure_fence_progress (
    user_id UUID NOT NULL REFERENCES account_erasure_jobs(user_id) ON DELETE CASCADE,
    server_id UUID NOT NULL,
    channel_id UUID NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    done BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (user_id, channel_id)
);

CREATE INDEX idx_account_erasure_fence_progress_pending
    ON account_erasure_fence_progress (user_id, server_id, channel_id)
    WHERE NOT done;
