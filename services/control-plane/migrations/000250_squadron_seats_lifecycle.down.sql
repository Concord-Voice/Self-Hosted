SET LOCAL lock_timeout = '3s';

LOCK TABLE subscription_seats, user_conversion_graces IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM subscription_seats WHERE state = 'leaving') THEN
        RAISE EXCEPTION 'cannot roll back 000250 while leaving seats exist'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM subscription_seats WHERE end_reason = 'capacity_reduced') THEN
        RAISE EXCEPTION 'cannot roll back 000250 while capacity_reduced seats exist'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM user_conversion_graces WHERE grace_consumed_at IS NULL) THEN
        RAISE EXCEPTION 'cannot roll back 000250 while live user_conversion_graces exist'
            USING ERRCODE = 'restrict_violation';
    END IF;
END $$;

DROP TABLE IF EXISTS user_conversion_graces;

ALTER TABLE subscription_seats
-- squawk-ignore ban-drop-constraint
    DROP CONSTRAINT IF EXISTS subscription_seats_leaving_check,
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
        CHECK (state IN ('pending', 'active', 'declined', 'expired', 'revoked', 'left')),
    ADD CONSTRAINT subscription_seats_end_reason_check
        CHECK (end_reason IN (
            'payer_withdrew', 'payer_revoked', 'payer_swapped',
            'holder_left', 'holder_subscribed', 'plan_changed',
            'subscription_ended', 'declined', 'invite_expired',
            'pair_ineligible'
        )),
    ADD CONSTRAINT subscription_seats_active_check
        CHECK (state <> 'active' OR (activated_at IS NOT NULL AND ended_at IS NULL AND end_reason IS NULL)),
    ADD CONSTRAINT subscription_seats_terminal_check
        CHECK (state IN ('pending', 'active') OR (ended_at IS NOT NULL AND end_reason IS NOT NULL));

ALTER TABLE subscription_seats
    DROP COLUMN IF EXISTS leaving_at;
