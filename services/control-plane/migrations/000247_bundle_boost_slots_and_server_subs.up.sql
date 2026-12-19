SET LOCAL lock_timeout = '3s';

CREATE TABLE IF NOT EXISTS bundle_boost_slots (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    subscription_id      UUID NOT NULL UNIQUE REFERENCES subscriptions(id) ON DELETE CASCADE,
    owner_user_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tier                 VARCHAR(32) NOT NULL
                             CONSTRAINT bundle_boost_slots_tier_check
                             CHECK (tier IN ('mach1', 'mach2', 'mach3')),
    assigned_server_id   UUID NULL REFERENCES servers(id) ON DELETE SET NULL,
    requested_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    assigned_at          TIMESTAMPTZ NULL,
    cooldown_until       TIMESTAMPTZ NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_bundle_boost_slots_owner
    ON bundle_boost_slots (owner_user_id);

CREATE INDEX IF NOT EXISTS idx_bundle_boost_slots_assigned_server
    ON bundle_boost_slots (assigned_server_id)
    WHERE assigned_server_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS bundle_boost_slot_requests (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slot_id           UUID NOT NULL REFERENCES bundle_boost_slots(id) ON DELETE CASCADE,
    requester_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_server_id  UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    state             VARCHAR(16) NOT NULL
                          CONSTRAINT bundle_boost_slot_requests_state_check
                          CHECK (state IN ('pending', 'approved', 'denied', 'auto_approved', 'canceled', 'failed_conflict')),
    auto_approve_at   TIMESTAMPTZ NOT NULL,
    resolved_at       TIMESTAMPTZ NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_bundle_boost_slot_requests_open
    ON bundle_boost_slot_requests (slot_id)
    WHERE state = 'pending';

CREATE INDEX IF NOT EXISTS idx_bundle_boost_slot_requests_due
    ON bundle_boost_slot_requests (auto_approve_at)
    WHERE state = 'pending';

ALTER TABLE server_subscriptions
    ADD COLUMN IF NOT EXISTS bundle_slot_id UUID NULL;

ALTER TABLE server_subscriptions
    ADD CONSTRAINT server_subscriptions_bundle_slot_id_fkey
        FOREIGN KEY (bundle_slot_id) REFERENCES bundle_boost_slots(id) ON DELETE CASCADE NOT VALID;

-- Replaced in the next statement within the same transaction by the widened source allowlist.
ALTER TABLE server_subscriptions
-- squawk-ignore ban-drop-constraint
    DROP CONSTRAINT IF EXISTS server_subscriptions_source_check,
-- squawk-ignore ban-drop-constraint
    DROP CONSTRAINT IF EXISTS server_subscriptions_bundle_slot_check;

ALTER TABLE server_subscriptions
    ADD CONSTRAINT server_subscriptions_source_check
        CHECK (source IN ('stripe', 'code', 'bundle_slot', 'afterburner')) NOT VALID,
    ADD CONSTRAINT server_subscriptions_bundle_slot_check
        CHECK (
            ((source = 'bundle_slot') = (bundle_slot_id IS NOT NULL))
            AND (
                source <> 'bundle_slot'
                OR (stripe_subscription_id IS NULL AND current_period_end IS NOT NULL)
            )
        ) NOT VALID;
