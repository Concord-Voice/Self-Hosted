SET LOCAL lock_timeout = '3s';

LOCK TABLE subscription_seats IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM subscription_seats
        WHERE state IN ('pending', 'active', 'leaving')
        GROUP BY subscription_id
        HAVING COUNT(*) > 1
    ) THEN
        RAISE EXCEPTION 'cannot restore idx_subscription_seats_open_per_subscription while multi-seat subscriptions exist'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM subscription_seats WHERE state = 'leaving') THEN
        RAISE EXCEPTION 'cannot restore idx_subscription_seats_active_holder while leaving seats exist'
            USING ERRCODE = 'restrict_violation';
    END IF;
END $$;

-- squawk-ignore require-concurrent-index-creation
CREATE UNIQUE INDEX IF NOT EXISTS idx_subscription_seats_open_per_subscription
    ON subscription_seats (subscription_id) WHERE state IN ('pending', 'active');
-- squawk-ignore require-concurrent-index-creation
CREATE UNIQUE INDEX IF NOT EXISTS idx_subscription_seats_active_holder
    ON subscription_seats (holder_user_id) WHERE state = 'active';
