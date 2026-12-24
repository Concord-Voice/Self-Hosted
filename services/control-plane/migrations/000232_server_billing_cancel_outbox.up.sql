-- 000232_server_billing_cancel_outbox.up.sql
-- Durable obligations to set cancel_at_period_end on Stripe server
-- subscriptions when their server is deleted (issue #1556, Slice 1).
--
-- No server_id and no foreign key: an obligation must outlive the deleted
-- servers row and its cleared server_subscriptions.server_id pointer.
CREATE TABLE IF NOT EXISTS server_billing_cancel_outbox (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    stripe_subscription_id TEXT NOT NULL UNIQUE,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    attempts               INTEGER NOT NULL DEFAULT 0
                               CONSTRAINT server_billing_cancel_outbox_attempts_check
                               CHECK (attempts >= 0),
    next_attempt_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error_class       VARCHAR(32) NULL
);
