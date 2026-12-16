-- 000235_account_erasure_jobs.up.sql
-- Account erasure runs as a job. The request disables the account, stores the
-- Custom Status audience it computed and the graph-presence audience (the same
-- set when the account shows a Custom Status, otherwise empty), and enqueues
-- one account_erasure_jobs row. It records no channel, so its users lock
-- covers a fixed amount of work.
--
-- The job enumerates the channels to fence into
-- account_erasure_fence_progress in committed chunks of whole servers, in
-- server-ID order: enumerated_through is the last server a committed chunk
-- recorded, and enumerated is set when no server is left. It then fences the
-- recorded channels in committed batches of at most 50; each batch leaves its
-- servers, fences their channels and marks their rows done in the same
-- transaction. The final step refuses until enumerated is set and no channel
-- is pending, hands graph_presence_audience to the graph-presence capture as
-- its prior audience, and deletes the account last. A retry resumes from the
-- cursor and the pending rows. Deleting the account cascades both tables;
-- deleting a channel cascades its progress rows.
SET LOCAL lock_timeout = '3s';

CREATE TABLE account_erasure_jobs (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    custom_text_audience UUID[] NOT NULL DEFAULT '{}',
    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    lease_until TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    enumerated BOOLEAN NOT NULL DEFAULT FALSE,
    enumerated_through UUID,
    graph_presence_audience UUID[] NOT NULL DEFAULT '{}'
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

-- The channels ON DELETE CASCADE looks progress rows up by channel_id, which
-- the (user_id, channel_id) primary key cannot serve.
CREATE INDEX idx_account_erasure_fence_progress_channel
    ON account_erasure_fence_progress (channel_id);
