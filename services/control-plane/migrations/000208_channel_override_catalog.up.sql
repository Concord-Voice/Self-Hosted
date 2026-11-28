-- 000208: close the channel/category override permission catalog (#452, PR 1).
-- Design: docs/superpowers/specs/2026-11-28-452-channel-scoped-overrides-design.md
-- section 6 (catalog) and section 7.1 (migration).
--
-- A channel or category override may only carry bits from the channel catalog
-- C = 0x5D7FFE08 = 1568669192 (bits 3, 9-22, 24, 26-28, 30). PR 1 accepts
-- C0 = C &^ bit30 = 0x1D7FFE08 = 494927368; bit 30 (manage_channel_permissions)
-- opens in PR 2. Every other bit is server-scoped and has no meaning on a channel.
--
-- Literals (each pinned by a Go test against the rbac constants):
--   C                     1568669192
--   C0                    494927368
--   allow keep-mask       494927360   (C0 &^ bit3: an allow of bit 3 is inert)
--   bit 62 (admin)        4611686018427387904
--   bit 30                1073741824
--
-- WHAT THE STRIP DOES.
--   channel rows   allow &= (494927360 | bit62), deny &= (494927368 | bit62).
--                  Bit 62 is KEPT in both columns here: removing a bit-62 allow
--                  and its paired deny must happen together, per channel, through
--                  the authority-capture path (the Go cleanup runner), or a user
--                  deny of bit 62 could be dropped while a role allow survives.
--                  The NOT VALID CHECKs below stop any NEW bit-62 row.
--   category rows  allow &= 494927360, deny &= 494927368.
--   roles          permissions &= ~bit30. A role that already holds bit 30 must
--                  not be promoted to a real grant when the bit gets a meaning.
-- updated_at is left alone: no permission outcome changes (every stripped bit is
-- inert today), the 000144 precedent.
--
-- RECEIPTS. permission_override_strip_receipts records the prior value of every
-- row the strip changes, BEFORE the strip runs, so the down migration can put the
-- stripped bits back. It has no FK (evidence-table pattern): a row may be deleted
-- while its receipt is outstanding, and the down skips it.
--
-- CONSTRAINTS (six). The four *_catalog checks are VALID: the strip above proves
-- no row violates them. channel_permission_overrides_{allow,deny}_no_admin are
-- NOT VALID on purpose: legacy bit-62 rows are removed afterwards by the Go
-- cleanup runner, and NOT VALID still rejects every new row version.
-- NOT VALID hazard: PostgreSQL checks a NOT VALID CHECK on EVERY new row version,
-- including an UPDATE of an unrelated column, so a writer that only touches
-- metadata on a surviving bit-62 row would fail. Every current writer overwrites
-- allow and deny, or deletes the row. Do not add a VALIDATE migration until the
-- cleanup has run everywhere.
--
-- The 000144 `>= 0` checks stay.
SET LOCAL lock_timeout = '3s';

-- Every statement below needs ACCESS EXCLUSIVE anyway (ADD CONSTRAINT). Taking it
-- first keeps writers from landing a row between the strip and the checks. Same
-- order as 000144.
LOCK TABLE roles, channel_permission_overrides, category_permission_overrides
    IN ACCESS EXCLUSIVE MODE;

CREATE TABLE permission_override_strip_receipts (
    override_table TEXT NOT NULL CHECK (override_table IN ('channel', 'category', 'role')),
    row_id         UUID NOT NULL,
    prior_allow    BIGINT NOT NULL,  -- roles.permissions for 'role'
    prior_deny     BIGINT,           -- NULL for 'role'
    stripped_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (override_table, row_id)
);

-- Receipts first, from the same predicate the strips use.
INSERT INTO permission_override_strip_receipts (override_table, row_id, prior_allow, prior_deny)
SELECT 'channel', id, allow, deny
  FROM channel_permission_overrides
 WHERE allow <> (allow & (494927360::bigint | 4611686018427387904::bigint))
    OR deny  <> (deny  & (494927368::bigint | 4611686018427387904::bigint));

INSERT INTO permission_override_strip_receipts (override_table, row_id, prior_allow, prior_deny)
SELECT 'category', id, allow, deny
  FROM category_permission_overrides
 WHERE allow <> (allow & 494927360::bigint)
    OR deny  <> (deny  & 494927368::bigint);

INSERT INTO permission_override_strip_receipts (override_table, row_id, prior_allow, prior_deny)
SELECT 'role', id, permissions, NULL
  FROM roles
 WHERE (permissions & 1073741824::bigint) <> 0;

DO $$
DECLARE
    channel_rows  BIGINT;
    category_rows BIGINT;
    role_rows     BIGINT;
BEGIN
    UPDATE channel_permission_overrides
       SET allow = allow & (494927360::bigint | 4611686018427387904::bigint),
           deny  = deny  & (494927368::bigint | 4611686018427387904::bigint)
     WHERE allow <> (allow & (494927360::bigint | 4611686018427387904::bigint))
        OR deny  <> (deny  & (494927368::bigint | 4611686018427387904::bigint));
    GET DIAGNOSTICS channel_rows = ROW_COUNT;

    UPDATE category_permission_overrides
       SET allow = allow & 494927360::bigint,
           deny  = deny  & 494927368::bigint
     WHERE allow <> (allow & 494927360::bigint)
        OR deny  <> (deny  & 494927368::bigint);
    GET DIAGNOSTICS category_rows = ROW_COUNT;

    UPDATE roles
       SET permissions = permissions & ~1073741824::bigint
     WHERE (permissions & 1073741824::bigint) <> 0;
    GET DIAGNOSTICS role_rows = ROW_COUNT;

    RAISE NOTICE '000208 strip: % channel override row(s), % category override row(s), % role(s) changed',
        channel_rows, category_rows, role_rows;
END $$;

-- The strip above proves no row violates these two checks, and the ACCESS
-- EXCLUSIVE lock is already held, so a NOT VALID + VALIDATE split saves nothing.
-- squawk-ignore constraint-missing-not-valid
ALTER TABLE channel_permission_overrides
    ADD CONSTRAINT channel_permission_overrides_allow_catalog
        CHECK ((allow & ~(1568669192::bigint | 4611686018427387904::bigint)) = 0),
    ADD CONSTRAINT channel_permission_overrides_deny_catalog
        CHECK ((deny  & ~(1568669192::bigint | 4611686018427387904::bigint)) = 0);

ALTER TABLE channel_permission_overrides
    ADD CONSTRAINT channel_permission_overrides_allow_no_admin
        CHECK ((allow & 4611686018427387904::bigint) = 0) NOT VALID,
    ADD CONSTRAINT channel_permission_overrides_deny_no_admin
        CHECK ((deny  & 4611686018427387904::bigint) = 0) NOT VALID;

-- Same reasoning as the channel catalog checks above.
-- squawk-ignore constraint-missing-not-valid
ALTER TABLE category_permission_overrides
    ADD CONSTRAINT category_permission_overrides_allow_catalog
        CHECK ((allow & ~1568669192::bigint) = 0),
    ADD CONSTRAINT category_permission_overrides_deny_catalog
        CHECK ((deny  & ~1568669192::bigint) = 0);
