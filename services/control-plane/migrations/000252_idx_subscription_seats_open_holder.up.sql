CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_subscription_seats_open_holder
    ON subscription_seats (subscription_id, holder_user_id)
    WHERE state IN ('pending', 'active', 'leaving');
