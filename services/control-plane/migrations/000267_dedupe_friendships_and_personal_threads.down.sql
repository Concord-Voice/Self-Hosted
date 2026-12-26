-- 000267_dedupe_friendships_and_personal_threads.down.sql
-- WARNING: this data deduplication is intentionally irreversible because
-- removed duplicate friendship rows and cleared duplicate is_personal flags
-- are not retained.
SELECT 1;
