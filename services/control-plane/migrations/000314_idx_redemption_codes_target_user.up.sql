CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_redemption_codes_target_user
    ON redemption_codes (target_user_id)
    WHERE target_user_id IS NOT NULL;
