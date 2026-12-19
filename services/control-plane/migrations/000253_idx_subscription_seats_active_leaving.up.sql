CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_subscription_seats_active_leaving
    ON subscription_seats (holder_user_id)
    WHERE state IN ('active', 'leaving');
