-- Reverse migration 000210.
--
-- Puts back what the up migration and the Go linked-chat cleanup step removed,
-- from the two receipt tables, then drops them:
--   * sync_permissions = TRUE on every channel in linked_chat_sync_receipts.
--   * every row in linked_chat_override_receipts whose channel still exists,
--     skipping target_type = 'user' rows whose user no longer exists (target_id
--     has no foreign key, so an erased user's row would otherwise come back as an
--     orphan), and skipping temporary move grants (is_temporary with reason
--     'move_granted'): their voice session ended long ago, and a restored one
--     would grant the chat until the old binary's sweeper found it.
--     ON CONFLICT DO NOTHING keeps any row that was written since. When one
--     target has more than one receipt (an old process wrote the chat override
--     again during a blue-green overlap and the cleanup step deleted it), only
--     the newest (updated_at, then created_at) is restored.
-- The receipt table holds both the rows the up deleted and the rows the Go
-- cleanup step deleted (written there with bit 62 already cleared).
--
-- RE-INSERTED ROWS AND THE 000209 CHECKS. channel_permission_overrides carries
-- the catalog checks (allow/deny only inside C | bit 62), the NOT VALID
-- *_no_admin checks (no bit 62 in either column; NOT VALID still checks every
-- new row) and the 000144 >= 0 checks. A restored row passes all of them:
--   * catalog and >= 0: every receipt row was copied from a row that already
--     satisfied them, and clearing a bit keeps a row inside the catalog.
--   * no_admin: up receipts have no bit 62 by construction, the Go step clears it
--     before writing, and this restore also masks bit 62 out of both columns, so a
--     receipt with bit 62 cannot make the INSERT fail.
-- This down runs before the 000209 down (reverse order), while those checks
-- exist; it does not depend on them being present.
--
-- NOT RESTORABLE:
--   * Bit 62 on rows the Go cleanup step deleted. They come back without it,
--     which is safe (#452 D-P1: dropping the administrator bit from a channel
--     override only narrows access), and the channel_override_administrator_revoked
--     audit rows keep the old values.
--   * Rows whose channel was deleted since the up, user rows whose user was
--     erased, and temporary move grants (all skipped, see above).
--   * Chat keys the Go cleanup step purged and the rotations it triggered. Down
--     restores permission rows only.
-- Receipts hold IDs and bitfields only.
--
-- Same lock_timeout as the up. Each receipt table is locked ACCESS EXCLUSIVE
-- before it is read, so no receipt can be written after the read and lost to
-- the DROP (the DROP takes that lock anyway). Channels first, then overrides,
-- as in the up. Each step is guarded by to_regclass, so a partial earlier run
-- (a receipt table already dropped) does not fail the file.
SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF to_regclass(format('%I.linked_chat_sync_receipts', current_schema())) IS NOT NULL THEN
        EXECUTE format('LOCK TABLE %I.linked_chat_sync_receipts IN ACCESS EXCLUSIVE MODE', current_schema());
        UPDATE channels c
           SET sync_permissions = TRUE
          FROM linked_chat_sync_receipts r
         WHERE c.id = r.channel_id;
    END IF;

    IF to_regclass(format('%I.linked_chat_override_receipts', current_schema())) IS NOT NULL THEN
        EXECUTE format('LOCK TABLE %I.linked_chat_override_receipts IN ACCESS EXCLUSIVE MODE', current_schema());
        INSERT INTO channel_permission_overrides
               (id, channel_id, target_type, target_id, allow, deny,
                created_at, updated_at, is_temporary, temporary_reason, granted_at)
        SELECT r.id, r.channel_id, r.target_type, r.target_id,
               r.allow & ~4611686018427387904::bigint,
               r.deny  & ~4611686018427387904::bigint,
               r.created_at, r.updated_at, r.is_temporary, r.temporary_reason, r.granted_at
          FROM (SELECT DISTINCT ON (channel_id, target_type, target_id) *
                  FROM linked_chat_override_receipts
                 ORDER BY channel_id, target_type, target_id,
                          updated_at DESC NULLS LAST, created_at DESC NULLS LAST) r
         WHERE EXISTS (SELECT 1 FROM channels c WHERE c.id = r.channel_id)
           AND (r.target_type <> 'user'
                OR EXISTS (SELECT 1 FROM users u WHERE u.id = r.target_id))
           AND (r.is_temporary AND r.temporary_reason = 'move_granted') IS NOT TRUE
        ON CONFLICT DO NOTHING;
    END IF;
END $$;

DROP TABLE IF EXISTS linked_chat_override_receipts;
DROP TABLE IF EXISTS linked_chat_sync_receipts;
