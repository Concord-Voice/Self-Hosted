CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_dm_conversations_one_personal_per_user
    ON dm_conversations (created_by)
    WHERE is_personal = TRUE;
