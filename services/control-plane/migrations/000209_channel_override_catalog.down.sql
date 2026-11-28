-- Reverse migration 000209.
--
-- Drops the six constraints, puts back the bits the up migration stripped (from
-- permission_override_strip_receipts, by row id), and drops the receipt table.
--
-- PER TYPE. The up strips a channel override to its channel type (voice keeps all
-- of C0; every other type keeps the text subset). The restore reads the channel
-- type AT DOWN TIME by joining channels and puts back only the bits that type's
-- strip removes: x | (prior & ~(type_keep | bit 30 | bit 62)). A NULL or unknown
-- type takes the text masks, as in the up. Overrides whose channel is gone are
-- skipped (inner join).
--
-- NOT RESTORABLE:
--   * Bit-62 allow and deny values that the Go cleanup runner removed from channel
--     rows after the up migration. The up migration kept them, so no receipt holds
--     them; only the channel_override_administrator_revoked audit rows record them.
--   * Anything after PR 3 drops the receipt table: a down past that point restores
--     no stripped bits at all (the restore is skipped when the table is absent).
--   * Rows deleted since the up migration (their receipts match nothing).
--   * A channel whose type changed since the up: it restores against its CURRENT
--     type, so the bits put back can differ from the ones the up stripped.
--   * Bit 30 on any table, deliberately (see the restore below). The 'role'
--     receipts stay unread and go with the table.
-- Restore is an OR of the stripped bits only, so a value changed since the up is
-- never overwritten.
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
    IF to_regclass('permission_override_strip_receipts') IS NOT NULL THEN
        -- x = x | (prior & ~(type_keep | bit 30 | bit 62)); the keep masks are the
        -- up migration's, chosen per channel type as read now. Bit 30 (1073741824) is never restored, here or on roles:
        -- it was inert before 000209, but a binary that reads it as Manage
        -- Permissions would turn a restored bit into a real grant.
        UPDATE channel_permission_overrides o
           SET allow = o.allow | (r.prior_allow & ~(CASE WHEN c.type = 'voice' THEN 494927360::bigint ELSE 222362624::bigint END | 1073741824::bigint | 4611686018427387904::bigint)),
               deny  = o.deny  | (r.prior_deny  & ~(CASE WHEN c.type = 'voice' THEN 494927368::bigint ELSE 222362632::bigint END | 1073741824::bigint | 4611686018427387904::bigint))
          FROM permission_override_strip_receipts r, channels c
         WHERE r.override_table = 'channel' AND r.row_id = o.id AND c.id = o.channel_id;

        UPDATE category_permission_overrides o
           SET allow = o.allow | (r.prior_allow & ~(494927360::bigint | 1073741824::bigint)),
               deny  = o.deny  | (r.prior_deny  & ~(494927368::bigint | 1073741824::bigint))
          FROM permission_override_strip_receipts r
         WHERE r.override_table = 'category' AND r.row_id = o.id;
    END IF;
END $$;

DROP TABLE IF EXISTS permission_override_strip_receipts;
