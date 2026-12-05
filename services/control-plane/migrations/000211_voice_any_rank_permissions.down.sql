-- Reverse migration 000211.
--
-- THIS DOWN LOSES NO FLAG. Before it strips anything it saves every flag in
-- any_rank_rollback_state and LEAVES that table in place. An older binary ignores
-- the table, and the next up puts every flag back by saved row id and drops it (the
-- up's steps 2 and 7). It loses only the up's step-1 garbage: stored bits 33-35 that
-- sat in roles.permissions before the up ran are never put back, the same rule 000209
-- applies to bit 30.
--
-- The table is created in current_schema(), where the up looks for it, and named only
-- through current_schema() (the 000170 shape, migrations.md "Down guards", #2624;
-- never a public. prefix). Columns: kind 'role', 'channel' or 'category'; parent_id
-- the role, channel or category id; row_id the override row's id (the up matches by
-- it); merged_any_rank (live | inactive_any_rank) & S; held_move, on a role row,
-- whether the role held Move (bit 20), so the up's step 2 skips only those roles and
-- backfills a role given Move while rolled back. It has no target column: the up
-- matches by row id only, so the table holds no user id that could outlive an erased
-- account (migrations.md, the 000210 receipts rule).
--
-- Same lock order as the up and 000144. `channels` is never locked.

SET LOCAL lock_timeout = '3s';

LOCK TABLE roles, channel_permission_overrides, category_permission_overrides
    IN ACCESS EXCLUSIVE MODE;

-- 1. Save every flag before any strip: one row for EVERY role, one for each override
-- row whose merged S is not 0. A stale table from an earlier rollback is replaced:
-- the schema being rolled back now is the authority.
DO $$
DECLARE
    migration_schema TEXT := current_schema();
BEGIN
    EXECUTE format('DROP TABLE IF EXISTS %I.any_rank_rollback_state', migration_schema);
    EXECUTE format($q$CREATE TABLE %1$I.any_rank_rollback_state (
        kind            TEXT NOT NULL,
        parent_id       UUID NOT NULL,
        row_id          UUID,
        merged_any_rank BIGINT NOT NULL,
        held_move       BOOLEAN NOT NULL DEFAULT FALSE)$q$, migration_schema);
    EXECUTE format($q$INSERT INTO %1$I.any_rank_rollback_state (kind, parent_id, merged_any_rank, held_move)
        SELECT 'role', id, (permissions | inactive_any_rank) & 60129542144::bigint,
               permissions & 1048576::bigint <> 0
          FROM roles$q$, migration_schema);
    EXECUTE format($q$INSERT INTO %1$I.any_rank_rollback_state (kind, parent_id, row_id, merged_any_rank)
        SELECT 'channel', channel_id, id, (allow | inactive_any_rank) & 60129542144::bigint
          FROM channel_permission_overrides
         WHERE (allow | inactive_any_rank) & 60129542144::bigint <> 0$q$, migration_schema);
    EXECUTE format($q$INSERT INTO %1$I.any_rank_rollback_state (kind, parent_id, row_id, merged_any_rank)
        SELECT 'category', category_id, id, (allow | inactive_any_rank) & 60129542144::bigint
          FROM category_permission_overrides
         WHERE (allow | inactive_any_rank) & 60129542144::bigint <> 0$q$, migration_schema);
END $$;

-- 2. Drop the six inactive CHECKs, then the inactive_any_rank column on the three tables.
ALTER TABLE roles
    DROP CONSTRAINT IF EXISTS roles_inactive_any_rank_parent_off,
    DROP CONSTRAINT IF EXISTS roles_inactive_any_rank_subset;
ALTER TABLE channel_permission_overrides
    DROP CONSTRAINT IF EXISTS channel_permission_overrides_inactive_any_rank_parent_off,
    DROP CONSTRAINT IF EXISTS channel_permission_overrides_inactive_any_rank_subset;
ALTER TABLE category_permission_overrides
    DROP CONSTRAINT IF EXISTS category_permission_overrides_inactive_any_rank_parent_off,
    DROP CONSTRAINT IF EXISTS category_permission_overrides_inactive_any_rank_subset;

ALTER TABLE roles
    DROP COLUMN IF EXISTS inactive_any_rank;
ALTER TABLE channel_permission_overrides
    DROP COLUMN IF EXISTS inactive_any_rank;
ALTER TABLE category_permission_overrides
    DROP COLUMN IF EXISTS inactive_any_rank;

-- 3. Drop the five live CHECKs and the four widened catalog CHECKs.
ALTER TABLE roles
    DROP CONSTRAINT IF EXISTS roles_permissions_any_rank_parent;
ALTER TABLE channel_permission_overrides
    DROP CONSTRAINT IF EXISTS channel_permission_overrides_deny_no_any_rank,
    DROP CONSTRAINT IF EXISTS channel_permission_overrides_allow_any_rank_parent,
    DROP CONSTRAINT IF EXISTS channel_permission_overrides_deny_catalog,
    DROP CONSTRAINT IF EXISTS channel_permission_overrides_allow_catalog;
ALTER TABLE category_permission_overrides
    DROP CONSTRAINT IF EXISTS category_permission_overrides_deny_no_any_rank,
    DROP CONSTRAINT IF EXISTS category_permission_overrides_allow_any_rank_parent,
    DROP CONSTRAINT IF EXISTS category_permission_overrides_deny_catalog,
    DROP CONSTRAINT IF EXISTS category_permission_overrides_allow_catalog;

-- 4. Strip S from roles.permissions and both override allow columns (deny cannot hold it).
UPDATE roles
   SET permissions = permissions & ~60129542144::bigint
 WHERE permissions & 60129542144::bigint <> 0;
UPDATE channel_permission_overrides
   SET allow = allow & ~60129542144::bigint
 WHERE allow & 60129542144::bigint <> 0;
UPDATE category_permission_overrides
   SET allow = allow & ~60129542144::bigint
 WHERE allow & 60129542144::bigint <> 0;

-- 5. Re-add 000209's four catalog CHECKs with C = 1568669192 (channel tables C | bit 62).
ALTER TABLE channel_permission_overrides
    ADD CONSTRAINT channel_permission_overrides_allow_catalog
        CHECK ((allow & ~(1568669192::bigint | 4611686018427387904::bigint)) = 0),
    ADD CONSTRAINT channel_permission_overrides_deny_catalog
        CHECK ((deny  & ~(1568669192::bigint | 4611686018427387904::bigint)) = 0);
ALTER TABLE category_permission_overrides
    ADD CONSTRAINT category_permission_overrides_allow_catalog
        CHECK ((allow & ~1568669192::bigint) = 0),
    ADD CONSTRAINT category_permission_overrides_deny_catalog
        CHECK ((deny  & ~1568669192::bigint) = 0);
