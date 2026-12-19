SET LOCAL lock_timeout = '3s';

ALTER TABLE subscription_seats
    ADD COLUMN IF NOT EXISTS leaving_at TIMESTAMPTZ NULL;

ALTER TABLE subscription_seats
-- squawk-ignore ban-drop-constraint
    DROP CONSTRAINT IF EXISTS subscription_seats_state_check,
-- squawk-ignore ban-drop-constraint
    DROP CONSTRAINT IF EXISTS subscription_seats_end_reason_check,
-- squawk-ignore ban-drop-constraint
    DROP CONSTRAINT IF EXISTS subscription_seats_active_check,
-- squawk-ignore ban-drop-constraint
    DROP CONSTRAINT IF EXISTS subscription_seats_terminal_check;

ALTER TABLE subscription_seats
    ADD CONSTRAINT subscription_seats_state_check
        CHECK (state IN ('pending', 'active', 'leaving', 'declined', 'expired', 'revoked', 'left')) NOT VALID,
    ADD CONSTRAINT subscription_seats_end_reason_check
        CHECK (end_reason IS NULL OR end_reason IN (
            'payer_withdrew', 'payer_revoked', 'payer_swapped',
            'holder_left', 'holder_subscribed', 'plan_changed',
            'subscription_ended', 'declined', 'invite_expired',
            'pair_ineligible', 'capacity_reduced'
        )) NOT VALID,
    ADD CONSTRAINT subscription_seats_active_check
        CHECK (state NOT IN ('active', 'leaving') OR (activated_at IS NOT NULL AND ended_at IS NULL AND end_reason IS NULL)) NOT VALID,
    ADD CONSTRAINT subscription_seats_leaving_check
        CHECK (state <> 'leaving' OR (leaving_at IS NOT NULL AND activated_at IS NOT NULL AND ended_at IS NULL AND end_reason IS NULL)) NOT VALID,
    ADD CONSTRAINT subscription_seats_terminal_check
        CHECK (state IN ('pending', 'active', 'leaving') OR (ended_at IS NOT NULL AND end_reason IS NOT NULL)) NOT VALID;

CREATE TABLE IF NOT EXISTS user_conversion_graces (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    source_plan       VARCHAR(32) NOT NULL,
    grace_until       TIMESTAMPTZ NOT NULL,
    grace_consumed_at TIMESTAMPTZ NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_user_conversion_graces_live
    ON user_conversion_graces (user_id, grace_until)
    WHERE grace_consumed_at IS NULL;
