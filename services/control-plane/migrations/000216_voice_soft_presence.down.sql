-- 000216_voice_soft_presence.down.sql
-- Removes the soft-presence disconnect columns, CHECK constraints, and partial
-- indexes added by 000216 from voice_participants and dm_voice_participants.
-- Preserves the canonical voice_participants -> dm_voice_participants lock
-- acquisition order.

SET LOCAL lock_timeout = '3s';

DROP INDEX IF EXISTS idx_voice_participants_user_soft_disconnect;
DROP INDEX IF EXISTS idx_voice_participants_disconnect_expires;
ALTER TABLE voice_participants
    DROP CONSTRAINT IF EXISTS voice_participants_soft_disconnect_order,
    DROP CONSTRAINT IF EXISTS voice_participants_soft_disconnect_pair,
    DROP COLUMN IF EXISTS disconnect_expires_at,
    DROP COLUMN IF EXISTS disconnected_at;

DROP INDEX IF EXISTS idx_dm_voice_participants_user_soft_disconnect;
DROP INDEX IF EXISTS idx_dm_voice_participants_disconnect_expires;
ALTER TABLE dm_voice_participants
    DROP CONSTRAINT IF EXISTS dm_voice_participants_soft_disconnect_order,
    DROP CONSTRAINT IF EXISTS dm_voice_participants_soft_disconnect_pair,
    DROP COLUMN IF EXISTS disconnect_expires_at,
    DROP COLUMN IF EXISTS disconnected_at;
