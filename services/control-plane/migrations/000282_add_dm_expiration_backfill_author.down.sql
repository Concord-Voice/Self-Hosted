DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM dm_conversations
    WHERE expiration_backfill_author_id IS NOT NULL
  ) THEN
    RAISE EXCEPTION 'cannot drop expiration_backfill_author_id while author-scoped DM expiration backfills are pending';
  END IF;
END $$;

ALTER TABLE dm_conversations
DROP COLUMN IF EXISTS expiration_backfill_author_id;
