ALTER TABLE dm_conversations
ADD COLUMN IF NOT EXISTS expiration_backfill_author_id UUID;
