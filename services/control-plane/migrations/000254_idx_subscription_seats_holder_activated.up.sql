CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_subscription_seats_holder_activated
    ON subscription_seats (holder_user_id, activated_at DESC)
    WHERE activated_at IS NOT NULL;
