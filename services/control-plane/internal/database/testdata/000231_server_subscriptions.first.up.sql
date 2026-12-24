-- Test fixture: the first version of migration 000231 as merged, before it
-- gained the code-row CHECK and the roles strip. A database that applied it
-- relies on 000236 for both. Never edit; never run outside tests.

-- 000231_server_subscriptions.up.sql
-- Mach server-boost subscriptions (issue #1556, Slice 1).
--
-- server_subscriptions stores per-server Mach tier subscriptions.
-- server_id intentionally has NO foreign key to servers(id), matching
-- users.badge_server_id (000227) so canonical users -> servers lock order is
-- preserved and DeleteServer can null out server_id without 40P01 deadlocks
-- while enqueueing cancellation in server_billing_cancel_outbox (000232).

SET LOCAL lock_timeout = '3s';

CREATE TABLE IF NOT EXISTS server_subscriptions (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    server_id              UUID NULL,
    payer_user_id          UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    tier                   VARCHAR(32) NOT NULL
                               CONSTRAINT server_subscriptions_tier_check
                               CHECK (tier IN ('mach1', 'mach2', 'mach3')),
    status                 VARCHAR(32) NOT NULL
                               CONSTRAINT server_subscriptions_status_check
                               CHECK (status IN (
                                   'active', 'trialing', 'past_due',
                                   'canceled', 'incomplete',
                                   'incomplete_expired', 'unpaid', 'paused'
                               )),
    source                 VARCHAR(32) NOT NULL DEFAULT 'stripe'
                               CONSTRAINT server_subscriptions_source_check
                               CHECK (source IN ('stripe', 'code')),
    stripe_subscription_id TEXT NULL,
    stripe_customer_id     TEXT NULL,
    current_period_start   TIMESTAMPTZ NULL,
    current_period_end     TIMESTAMPTZ NULL,
    cancel_at_period_end   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT server_subscriptions_stripe_ids_check
        CHECK (
            source <> 'stripe'
            OR (
                stripe_subscription_id IS NOT NULL
                AND stripe_customer_id IS NOT NULL
                AND current_period_end IS NOT NULL
            )
        )
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_server_subscriptions_live_server
    ON server_subscriptions (server_id)
    WHERE server_id IS NOT NULL AND status IN ('active', 'trialing', 'past_due');

CREATE UNIQUE INDEX IF NOT EXISTS idx_server_subscriptions_stripe_sub_id
    ON server_subscriptions (stripe_subscription_id)
    WHERE stripe_subscription_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_server_subscriptions_payer_user
    ON server_subscriptions (payer_user_id)
    WHERE payer_user_id IS NOT NULL;

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS allow_role_subscription_management BOOLEAN NOT NULL DEFAULT FALSE;
