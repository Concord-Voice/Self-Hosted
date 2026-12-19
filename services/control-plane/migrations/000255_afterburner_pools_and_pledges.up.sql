SET LOCAL lock_timeout = '3s';

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS allow_afterburner BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS afterburner_pools (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    server_id             UUID NOT NULL,
    created_by_user_id    UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    target_tier           VARCHAR(16) NOT NULL
                              CONSTRAINT afterburner_pools_target_tier_check
                              CHECK (target_tier IN ('mach2', 'mach3')),
    target_net_cents      BIGINT NOT NULL
                              CONSTRAINT afterburner_pools_target_net_check
                              CHECK (target_net_cents > 0),
    min_pledge_net_cents  BIGINT NOT NULL
                              CONSTRAINT afterburner_pools_min_pledge_check
                              CHECK (min_pledge_net_cents > 0),
    founders_pricing      BOOLEAN NOT NULL DEFAULT FALSE,
    state                 VARCHAR(16) NOT NULL
                              CONSTRAINT afterburner_pools_state_check
                              CHECK (state IN ('pledging', 'activating', 'active', 'dissolving', 'dissolved', 'canceled')),
    billing_cycle_anchor  TIMESTAMPTZ NULL,
    current_cycle_start   TIMESTAMPTZ NULL,
    current_cycle_end     TIMESTAMPTZ NULL,
    dissolve_at_cycle_end BOOLEAN NOT NULL DEFAULT FALSE,
    dissolve_reason       VARCHAR(32) NULL
                              CONSTRAINT afterburner_pools_dissolve_reason_check
                              CHECK (
                                  dissolve_reason IS NULL
                                  OR dissolve_reason IN (
                                      'admin_canceled',
                                      'afterburner_disabled',
                                      'server_deleted',
                                      'activation_failed',
                                      'underfunded_at_rollover'
                                  )
                              ),
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_afterburner_pools_open_server
    ON afterburner_pools (server_id)
    WHERE state IN ('pledging', 'activating', 'active', 'dissolving');

CREATE INDEX IF NOT EXISTS idx_afterburner_pools_rollover
    ON afterburner_pools (current_cycle_end)
    WHERE state IN ('active', 'dissolving') AND current_cycle_end IS NOT NULL;

CREATE TABLE IF NOT EXISTS afterburner_pledges (
    id                         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    pool_id                    UUID NOT NULL REFERENCES afterburner_pools(id) ON DELETE CASCADE,
    user_id                    UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    pledge_net_cents           BIGINT NOT NULL
                                   CONSTRAINT afterburner_pledges_net_check
                                   CHECK (pledge_net_cents > 0),
    charge_gross_cents         BIGINT NOT NULL
                                   CONSTRAINT afterburner_pledges_gross_check
                                   CHECK (charge_gross_cents >= pledge_net_cents),
    state                      VARCHAR(24) NOT NULL
                                   CONSTRAINT afterburner_pledges_state_check
                                   CHECK (state IN (
                                       'setup_pending',
                                       'pledged',
                                       'queued_next_cycle',
                                       'active',
                                       'canceling',
                                       'canceled',
                                       'expired',
                                       'payment_failed'
                                   )),
    stripe_customer_id         VARCHAR(255) NULL,
    stripe_checkout_session_id VARCHAR(255) NULL,
    stripe_setup_intent_id     VARCHAR(255) NULL,
    stripe_payment_method_id   VARCHAR(255) NULL,
    stripe_subscription_id     VARCHAR(255) NULL,
    stripe_latest_invoice_id   VARCHAR(255) NULL,
    cancel_at_period_end       BOOLEAN NOT NULL DEFAULT FALSE,
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_afterburner_pledges_open_user
    ON afterburner_pledges (pool_id, user_id)
    WHERE user_id IS NOT NULL
      AND state IN ('setup_pending', 'pledged', 'queued_next_cycle', 'active', 'canceling');

CREATE UNIQUE INDEX IF NOT EXISTS idx_afterburner_pledges_checkout_session
    ON afterburner_pledges (stripe_checkout_session_id)
    WHERE stripe_checkout_session_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_afterburner_pledges_stripe_sub
    ON afterburner_pledges (stripe_subscription_id)
    WHERE stripe_subscription_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_afterburner_pledges_pool_state
    ON afterburner_pledges (pool_id, state);

CREATE TABLE IF NOT EXISTS afterburner_stripe_outbox (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    pool_id          UUID NOT NULL REFERENCES afterburner_pools(id) ON DELETE CASCADE,
    pledge_id        UUID NOT NULL REFERENCES afterburner_pledges(id) ON DELETE CASCADE,
    action           VARCHAR(32) NOT NULL
                         CONSTRAINT afterburner_stripe_outbox_action_check
                         CHECK (action IN ('create_sub', 'cancel_sub_now', 'cancel_sub_at_period_end', 'refund_and_cancel')),
    idempotency_key  VARCHAR(128) NOT NULL UNIQUE,
    attempts         INTEGER NOT NULL DEFAULT 0,
    next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    leased_until     TIMESTAMPTZ NULL,
    completed_at     TIMESTAMPTZ NULL,
    last_error_class VARCHAR(64) NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_afterburner_stripe_outbox_due
    ON afterburner_stripe_outbox (next_attempt_at)
    WHERE completed_at IS NULL;

ALTER TABLE server_subscriptions
    ADD COLUMN IF NOT EXISTS afterburner_pool_id UUID NULL;

ALTER TABLE server_subscriptions
    ADD CONSTRAINT server_subscriptions_afterburner_pool_id_fkey
        FOREIGN KEY (afterburner_pool_id) REFERENCES afterburner_pools(id) ON DELETE CASCADE NOT VALID;

ALTER TABLE server_subscriptions
    ADD CONSTRAINT server_subscriptions_afterburner_pool_check
        CHECK (
            ((source = 'afterburner') = (afterburner_pool_id IS NOT NULL))
            AND (
                source <> 'afterburner'
                OR (stripe_subscription_id IS NULL AND current_period_end IS NOT NULL)
            )
        ) NOT VALID;
