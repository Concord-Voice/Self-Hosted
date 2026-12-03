-- 000210: a voice channel's chat uses its voice channel's permissions (#467).
-- Design: docs/superpowers/specs/2026-11-29-467-linked-chat-voice-authority-design.md
-- section 6.9.
--
-- A linked chat is a channel row with linked_voice_channel_id IS NOT NULL. After
-- #467 its effective permissions come from its voice channel, so the chat's own
-- channel_permission_overrides rows and its sync_permissions flag are dead state.
-- This migration removes them, reversibly:
--   1. sync_permissions is cleared on every linked chat where it is TRUE.
--   2. every override row on a linked chat whose allow and deny both lack bit 62
--      is deleted.
-- Rows that carry bit 62 (PermAdministrator, 4611686018427387904) are NOT touched
-- here. Removing a bit-62 allow and its paired deny has to happen together, per
-- channel, through the authority-capture path (the Go linked-chat cleanup step),
-- which also purges the chat keys the upgrade took away. The NOT VALID *_no_admin
-- checks from 000209 already stop any new bit-62 row.
--
-- RECEIPTS. Both receipt tables are written in the same statement as the change
-- they record, so the down migration can put the state back:
--   linked_chat_sync_receipts      the channel ids whose sync_permissions was TRUE.
--   linked_chat_override_receipts  full copies of the deleted override rows
--                                  (LIKE ... INCLUDING DEFAULTS: same columns, no
--                                  FK, no CHECK, no key; the evidence-table
--                                  pattern, so a receipt outlives its channel).
-- The Go cleanup step later writes the bit-62 rows it deletes into the same
-- override receipt table with bit 62 cleared from allow and deny; the down
-- restores those rows too. Receipts hold IDs and bitfields only, no content.
-- A user target's receipt keeps a user ID with no foreign key, so account
-- erasure deletes that user's receipts, and the Go cleanup step deletes every
-- user receipt whose user no longer exists and every receipt whose channel no
-- longer exists.
--
-- NO OLD BINARY ON 210. A pre-#467 binary decides a chat's access from the
-- chat's own overrides, which this deletes, so on this schema it opens every
-- chat a chat-level deny kept private. Roll the binary back only after the down.
--
-- ORDER. Channels first, then overrides, matching the application's
-- channel-then-override order. No LOCK TABLE: the statements take only row locks,
-- so channels never sees ACCESS EXCLUSIVE. The synced chat rows are locked first
-- in id order, the #467 D16 channel lock order (every row in the set is a chat),
-- so the flag UPDATE cannot deadlock with an application writer.
--
-- INDEX. Account erasure deletes a user's receipts and the Go cleanup step
-- deletes receipts whose user is gone; the partial index on user targets keeps
-- both off a full scan. The table is new and empty, so a plain CREATE INDEX.
--
-- updated_at is left alone on channels: no persisted outcome the application
-- reads changes (the 000209 and 000144 precedent).
SET LOCAL lock_timeout = '3s';

CREATE TABLE linked_chat_override_receipts (LIKE channel_permission_overrides INCLUDING DEFAULTS);

CREATE INDEX linked_chat_override_receipts_user_target_idx
    ON linked_chat_override_receipts (target_id)
 WHERE target_type = 'user';

CREATE TABLE linked_chat_sync_receipts (
    channel_id UUID PRIMARY KEY
);

DO $$
DECLARE
    sync_rows     BIGINT;
    override_rows BIGINT;
    orphan_chats  BIGINT;
BEGIN
    -- Lock the rows the UPDATE below changes, in the D16 order (#467).
    PERFORM 1
       FROM channels
      WHERE linked_voice_channel_id IS NOT NULL
        AND sync_permissions
      ORDER BY id
        FOR NO KEY UPDATE;

    -- One statement: the receipt holds exactly the ids the UPDATE cleared.
    WITH rec AS (
        INSERT INTO linked_chat_sync_receipts (channel_id)
        SELECT id
          FROM channels
         WHERE linked_voice_channel_id IS NOT NULL
           AND sync_permissions
        RETURNING channel_id
    )
    UPDATE channels c
       SET sync_permissions = FALSE
      FROM rec
     WHERE c.id = rec.channel_id;
    GET DIAGNOSTICS sync_rows = ROW_COUNT;

    -- One statement: the receipt holds exactly the rows the DELETE removed.
    WITH del AS (
        DELETE FROM channel_permission_overrides o
         USING channels c
         WHERE c.id = o.channel_id
           AND c.linked_voice_channel_id IS NOT NULL
           AND ((o.allow | o.deny) & 4611686018427387904::bigint) = 0
        RETURNING o.*
    )
    INSERT INTO linked_chat_override_receipts
    SELECT * FROM del;
    GET DIAGNOSTICS override_rows = ROW_COUNT;

    -- Chats the resolvers now refuse and hide for everyone (#467 D15): the
    -- linked parent is missing, not a voice channel, or in another server.
    SELECT count(*)
      INTO orphan_chats
      FROM channels c
      LEFT JOIN channels p ON p.id = c.linked_voice_channel_id
     WHERE c.linked_voice_channel_id IS NOT NULL
       AND (p.id IS NULL OR p.type IS DISTINCT FROM 'voice' OR p.server_id <> c.server_id);

    RAISE NOTICE '000210: cleared sync_permissions on % linked chat(s), deleted % linked chat override row(s), % linked chat(s) under a parent that is not a voice channel of the same server',
        sync_rows, override_rows, orphan_chats;
END $$;
