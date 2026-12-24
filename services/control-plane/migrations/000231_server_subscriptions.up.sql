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
        ),
    -- A code row carries no Stripe ids, so it can never take a slot in
    -- idx_server_subscriptions_stripe_sub_id that a real Stripe row needs.
    CONSTRAINT server_subscriptions_code_no_stripe_ids_check
        CHECK (
            source <> 'code'
            OR (stripe_subscription_id IS NULL AND stripe_customer_id IS NULL)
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

-- Bit 36 (manage_subscription, rbac.PermManageSubscription) gains its meaning
-- with this migration. Until now roles.permissions was bound only gte=0, so a
-- role can hold bit 36, or any other undefined bit (31-32, 37-61), as
-- meaningless garbage from an Administrator's or the owner's role write. Keep
-- only the bits that were defined before this migration, rbac.DefinedPermissions
-- without bit 36 (4611686080704413695, pinned by
-- TestMigration000231_StripMaskIsDefinedPermissions), before any reader exists,
-- as 000213 step 1 did for bits 33-35. Role writes now refuse undefined bits,
-- so a role can never again hold a bit before it is named. Override rows are
-- not touched here: their catalog CHECKs (000213) bound them separately.
LOCK TABLE roles IN SHARE ROW EXCLUSIVE MODE;
DO $$
DECLARE
    stripped BIGINT;
BEGIN
    UPDATE roles
       SET permissions = permissions & 4611686080704413695::bigint
     WHERE permissions & ~4611686080704413695::bigint <> 0;
    GET DIAGNOSTICS stripped = ROW_COUNT;
    RAISE NOTICE '000231 strip: % role(s) held undefined permission bits', stripped;
END $$;
