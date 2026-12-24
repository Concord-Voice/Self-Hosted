-- Reverse migration 000209.
--
-- Drops the six constraints, puts back the bits the up migration stripped (from
-- permission_override_strip_receipts, by row id), and drops the receipt table.
--
-- RESTORE RULE. The restore does not read channels. Per column it uses one keep
-- mask on every row, whatever the channel's type is now or was at the up:
--   allow  x | (prior & ~(494927360 | bit 30 | bit 62))   the union of the type
--          allow keeps, so an allow the up KEPT (voice-only bits on a voice
--          channel) is never re-added to a channel that is now text.
--   deny   x | (prior & ~(222361608 | bit 30 | bit 62))   the intersection of the
--          text and voice deny keeps (222362632 & 494926344); putting a deny back
--          only narrows access, so over-restoring one is safe.
-- Consequence: a voice-only allow the up stripped from a text channel is NOT
-- restored; it was inert there. A stripped deny is restored on every type.
--
-- NOT RESTORABLE:
--   * Bit-62 allow and deny values that the Go cleanup runner removed from channel
--     rows after the up migration. The up migration kept them, so no receipt holds
--     them; only the channel_override_administrator_revoked audit rows record them.
--   * Anything after PR 3 drops the receipt table: a down past that point restores
--     no stripped bits at all (the restore is skipped when the table is absent).
--   * Rows deleted since the up migration (their receipts match nothing).
--   * Voice-only allow bits the up stripped from a text channel (see the restore
--     rule above).
--   * Bit 62 on category rows. The up stripped it from category overrides; a
--     restored category bit-62 allow would be copied by the next sync onto
--     channels the cleanup already cleared.
--   * Bit 30 on any table, deliberately (see the restore below). The 'role'
--     receipts stay unread and go with the table.
-- Restore is an OR of the stripped bits only, so an allow changed since the up is
-- never overwritten; a deny may be re-added, which only narrows access.
--
-- KEYS. Down restores a stripped view deny with no key_revocations row and no
-- key purge. That deny is bit 9 on a row that is now text, or bit 10 on a row
-- that is now voice, and it arises only when the channel's type changed after
-- the up. A member it hides keeps the wrapped keys they already hold until the
-- channel's next rotation. Down is a rollback tool: run it only through the
-- runbook.
--
-- Same lock_timeout and lock, in the same order, as the up.
SET LOCAL lock_timeout = '3s';

LOCK TABLE roles, channel_permission_overrides, category_permission_overrides
    IN ACCESS EXCLUSIVE MODE;

ALTER TABLE channel_permission_overrides
    DROP CONSTRAINT IF EXISTS channel_permission_overrides_deny_no_admin,
    DROP CONSTRAINT IF EXISTS channel_permission_overrides_allow_no_admin,
    DROP CONSTRAINT IF EXISTS channel_permission_overrides_deny_catalog,
    DROP CONSTRAINT IF EXISTS channel_permission_overrides_allow_catalog;

ALTER TABLE category_permission_overrides
    DROP CONSTRAINT IF EXISTS category_permission_overrides_deny_catalog,
    DROP CONSTRAINT IF EXISTS category_permission_overrides_allow_catalog;

DO $$
BEGIN
    IF to_regclass(format('%I.permission_override_strip_receipts', current_schema())) IS NOT NULL THEN
        -- x = x | (prior & ~(keep | bit 30 | bit 62)); see the restore rule in the
        -- header (union of type keeps for allow, intersection for deny, no
        -- channels read). Bit 30 (1073741824) is never restored, here or on roles:
        -- it was inert before 000209, but a binary that reads it as Manage
        -- Permissions would turn a restored bit into a real grant.
        UPDATE channel_permission_overrides o
           SET allow = o.allow | (r.prior_allow & ~(494927360::bigint | 1073741824::bigint | 4611686018427387904::bigint)),
               deny  = o.deny  | (r.prior_deny  & ~(222361608::bigint | 1073741824::bigint | 4611686018427387904::bigint))
          FROM permission_override_strip_receipts r
         WHERE r.override_table = 'channel' AND r.row_id = o.id;

        UPDATE category_permission_overrides o
           SET allow = o.allow | (r.prior_allow & ~(494927360::bigint | 1073741824::bigint | 4611686018427387904::bigint)),
               deny  = o.deny  | (r.prior_deny  & ~(494927368::bigint | 1073741824::bigint | 4611686018427387904::bigint))
          FROM permission_override_strip_receipts r
         WHERE r.override_table = 'category' AND r.row_id = o.id;
    END IF;
END $$;

DROP TABLE IF EXISTS permission_override_strip_receipts;
