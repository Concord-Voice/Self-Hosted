-- 000209: close the channel/category override permission catalog (#452, PR 1).
-- Design: docs/superpowers/specs/2026-11-28-452-channel-scoped-overrides-design.md
-- section 6 (catalog) and section 7.1 (migration).
--
-- A channel or category override may only carry bits from the channel catalog
-- C = 0x5D7FFE08 = 1568669192 (bits 3, 9-22, 24, 26-28, 30). PR 1 accepts
-- C0 = C &^ bit30 = 0x1D7FFE08 = 494927368; bit 30 (manage_channel_permissions)
-- opens in PR 2. Every other bit is server-scoped and has no meaning on a channel.
-- C is the union over channel types; a given channel keeps only the bits that
-- mean something for ITS type (voice-only bits do not survive on a text channel,
-- and bit 10 does not survive on a voice channel, D-M12).
--
-- Literals (each pinned by a Go test against the rbac constants):
--   C                     1568669192
--   C0                    494927368
--   allow keep-mask       494927360   (C0 &^ bit3: an allow of bit 3 is inert)
--   text allow/deny keep  222362624 / 222362632  (the C0 bits meaningful on a text channel)
--   voice allow/deny keep 494926336 / 494926344  (the C0 bits meaningful on a voice channel;
--                         D-M12: bit 10 is excluded, a voice channel's visibility is bit 9)
--   bit 62 (admin)        4611686018427387904
--   bit 30                1073741824
--
-- WHAT THE STRIP DOES.
--   channel rows   per channel type, read from channels.type through a join:
--                    voice           allow &= (494926336 | bit62), deny &= (494926344 | bit62)
--                    any other type  allow &= (222362624 | bit62), deny &= (222362632 | bit62)
--                  "Any other type" is text, bulletin, an unknown type, or NULL:
--                  `c.type = 'voice'` is NULL for a NULL type, so the CASE takes
--                  the text masks. That is the intended fail-closed path.
--                  channels is read through the join only and is NOT locked.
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
-- stripped bits back. The channel receipts and the channel UPDATE are ONE
-- statement over one snapshot of channels.type (a CTE feeds both), so the receipt
-- always holds the value the UPDATE actually stripped. It has no FK
-- (evidence-table pattern): a row may be deleted while its receipt is
-- outstanding, and the down skips it.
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

-- Category and role receipts first, from the same predicate the strips use. The
-- channel receipts are written by the channel strip itself (one statement, below).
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
    -- t: the rows the strip changes, with their per-type keep masks, read once.
    -- rec: the receipts, from t. The UPDATE is driven from the same t.
    WITH t AS MATERIALIZED (
        SELECT o.id,
               o.allow AS prior_allow,
               o.deny  AS prior_deny,
               (CASE WHEN c.type = 'voice' THEN 494926336::bigint ELSE 222362624::bigint END | 4611686018427387904::bigint) AS keep_allow,
               (CASE WHEN c.type = 'voice' THEN 494926344::bigint ELSE 222362632::bigint END | 4611686018427387904::bigint) AS keep_deny
          FROM channel_permission_overrides o
          JOIN channels c ON c.id = o.channel_id
    ),
    ch AS MATERIALIZED (
        SELECT * FROM t
         WHERE prior_allow <> (prior_allow & keep_allow)
            OR prior_deny  <> (prior_deny  & keep_deny)
    ),
    rec AS (
        INSERT INTO permission_override_strip_receipts (override_table, row_id, prior_allow, prior_deny)
        SELECT 'channel', id, prior_allow, prior_deny FROM ch
    )
    UPDATE channel_permission_overrides o
       SET allow = o.allow & ch.keep_allow,
           deny  = o.deny  & ch.keep_deny
      FROM ch
     WHERE o.id = ch.id;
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

    RAISE NOTICE '000209 strip: % channel override row(s), % category override row(s), % role(s) changed',
        channel_rows, category_rows, role_rows;
END $$;

-- The strip above left every row inside the catalog under the ACCESS EXCLUSIVE lock already held, so validation cannot fail, and the override tables are small.
ALTER TABLE channel_permission_overrides
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT channel_permission_overrides_allow_catalog
        CHECK ((allow & ~(1568669192::bigint | 4611686018427387904::bigint)) = 0);

-- The strip above left every row inside the catalog under the ACCESS EXCLUSIVE lock already held, so validation cannot fail, and the override tables are small.
ALTER TABLE channel_permission_overrides
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT channel_permission_overrides_deny_catalog
        CHECK ((deny  & ~(1568669192::bigint | 4611686018427387904::bigint)) = 0);

ALTER TABLE channel_permission_overrides
    ADD CONSTRAINT channel_permission_overrides_allow_no_admin
        CHECK ((allow & 4611686018427387904::bigint) = 0) NOT VALID,
    ADD CONSTRAINT channel_permission_overrides_deny_no_admin
        CHECK ((deny  & 4611686018427387904::bigint) = 0) NOT VALID;

-- The strip above left every row inside the catalog under the ACCESS EXCLUSIVE lock already held, so validation cannot fail, and the override tables are small.
ALTER TABLE category_permission_overrides
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT category_permission_overrides_allow_catalog
        CHECK ((allow & ~1568669192::bigint) = 0);

-- The strip above left every row inside the catalog under the ACCESS EXCLUSIVE lock already held, so validation cannot fail, and the override tables are small.
ALTER TABLE category_permission_overrides
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT category_permission_overrides_deny_catalog
        CHECK ((deny  & ~1568669192::bigint) = 0);
