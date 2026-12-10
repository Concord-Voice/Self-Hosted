-- 000215_voice_soft_presence.up.sql
-- Adds nullable soft-presence disconnect timestamps, pair/order CHECK
-- constraints, and partial reaper/self-lookup indexes on voice_participants
-- and dm_voice_participants (spec
-- docs/superpowers/specs/2026-12-10-realtime-voice-participant-tracking-design.md §4.1).
--
-- Preserves the canonical voice_participants -> dm_voice_participants lock
-- acquisition order. Both tables hold only ephemeral live-occupancy rows, both
-- new columns start NULL on every existing row (so the CHECKs hold trivially
-- and the partial indexes start empty), and golang-migrate sends this
-- multi-statement file as one implicit transaction where CONCURRENTLY is
-- disallowed.

SET LOCAL lock_timeout = '3s';

-- voice_participants is a small ephemeral live-occupancy table and both new columns start NULL.
ALTER TABLE voice_participants
    ADD COLUMN disconnected_at TIMESTAMPTZ NULL,
    ADD COLUMN disconnect_expires_at TIMESTAMPTZ NULL,
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT voice_participants_soft_disconnect_pair
        CHECK ((disconnected_at IS NULL) = (disconnect_expires_at IS NULL)),
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT voice_participants_soft_disconnect_order
        CHECK (disconnected_at IS NULL OR disconnect_expires_at >= disconnected_at);

-- voice_participants is a small ephemeral table, the partial index starts empty, and multi-statement files run in one implicit transaction.
-- squawk-ignore require-concurrent-index-creation
CREATE INDEX idx_voice_participants_disconnect_expires
    ON voice_participants (disconnect_expires_at)
    WHERE disconnect_expires_at IS NOT NULL;

-- voice_participants is a small ephemeral table, the partial index starts empty, and multi-statement files run in one implicit transaction.
-- squawk-ignore require-concurrent-index-creation
CREATE INDEX idx_voice_participants_user_soft_disconnect
    ON voice_participants (user_id)
    WHERE disconnected_at IS NOT NULL;

-- dm_voice_participants is a small ephemeral live-occupancy table and both new columns start NULL.
ALTER TABLE dm_voice_participants
    ADD COLUMN disconnected_at TIMESTAMPTZ NULL,
    ADD COLUMN disconnect_expires_at TIMESTAMPTZ NULL,
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT dm_voice_participants_soft_disconnect_pair
        CHECK ((disconnected_at IS NULL) = (disconnect_expires_at IS NULL)),
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT dm_voice_participants_soft_disconnect_order
        CHECK (disconnected_at IS NULL OR disconnect_expires_at >= disconnected_at);

-- dm_voice_participants is a small ephemeral table, the partial index starts empty, and multi-statement files run in one implicit transaction.
-- squawk-ignore require-concurrent-index-creation
CREATE INDEX idx_dm_voice_participants_disconnect_expires
    ON dm_voice_participants (disconnect_expires_at)
    WHERE disconnect_expires_at IS NOT NULL;

-- dm_voice_participants is a small ephemeral table, the partial index starts empty, and multi-statement files run in one implicit transaction.
-- squawk-ignore require-concurrent-index-creation
CREATE INDEX idx_dm_voice_participants_user_soft_disconnect
    ON dm_voice_participants (user_id)
    WHERE disconnected_at IS NOT NULL;
