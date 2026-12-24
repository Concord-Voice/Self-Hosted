-- 000211: voice any-rank permission bits 33-35 (Security#71, SH PR 1).
-- Design: docs/superpowers/specs/2026-11-28-security-71-voice-rank-override-design.md
-- section 7.1 (migration) and section 8 (rollout).
--
-- Bits 33, 34 and 35 are the "any rank" flags for Mute Members (bit 18), Deafen
-- Members (bit 19) and Move Members (bit 20). S is their union:
--   S                     60129542144   (bits 33, 34, 35)
--   bit 35 (Move any)     34359738368
--   C_new                 61698211336   (C 1568669192 | S)
--   bit 62 (admin)        4611686018427387904
--
-- ONE TRANSACTION, THE 000144 LOCK ORDER. SET LOCAL lock_timeout, then one LOCK TABLE
-- of the three RBAC tables. `channels` is read in step 7 (type, sync_permissions,
-- group_id) and is deliberately NOT locked (an app transaction can hold a channels
-- row lock while it waits on the override tables, which would deadlock until the
-- timeout).
--
-- WHAT THE UP DOES, in order.
--   1. Strip stored bits 33-35 from roles.permissions (roles.permissions is bound
--      only gte=0, so garbage can be there and has no reader yet). Override rows need
--      no strip: 000209's catalog CHECKs, added VALID, keep these bits out of them.
--   2. Backfill bit 35 into every role holding bit 20 (Move keeps its old reach).
--      After a rollback the down left any_rank_rollback_state in current_schema():
--      only the roles that did not hold Move when the down ran are backfilled, so
--      a role given Move while rolled back gets it like a new role. Step 7
--      restores the listed roles' saved flags. A table an older down left has no
--      held_move column, and then every role it lists is skipped.
--   3. Widen 000209's four catalog CHECKs to C_new.
--   4. Add the five live CHECKs: each sub-bit implies its parent in the same value,
--      and neither override deny column may hold a sub-bit.
--   5. Add inactive_any_rank BIGINT NOT NULL DEFAULT 0 to the three tables.
--   6. Add the six inactive CHECKs (inactive holds only S; an inactive bit's base
--      permission is absent from the row's live value).
--   7. After a rollback only: put every saved flag back by saved row id, copy a
--      synced channel's flags from its category's row, and drop the table. It
--      never rewrites a legacy bit-62 channel row or a row whose value would not
--      change.
--
-- NAMING THE ROLLBACK TABLE. Steps 2 and 7 name any_rank_rollback_state only through
-- current_schema(), where the down created it (the 000170 shape, migrations.md
-- "Down guards", #2624): to_regclass(format('%I.any_rank_rollback_state', ...)) and
-- %1$I inside EXECUTE. Never a public. prefix. A copy in another schema is never
-- read. The RBAC tables stay unqualified so every statement reaches the tables the
-- LOCK took. EXECUTE plans its statement only when it runs, so the branch not taken
-- never reads a missing table.
--
-- All new CHECKs are VALID: after steps 1-2 no role can violate step 4, the catalog
-- CHECKs already keep bits 33-35 out of every override row, and every inactive value
-- is 0 when step 6 runs. The ADD COLUMN default is a constant, so it adds no rewrite.
-- 000209's *_no_admin (NOT VALID) and 000144's *_non_negative CHECKs are not touched.

SET LOCAL lock_timeout = '3s';

LOCK TABLE roles, channel_permission_overrides, category_permission_overrides
    IN ACCESS EXCLUSIVE MODE;

-- 1. Strip stored bits 33-35 from roles.
DO $$
DECLARE
    stripped BIGINT;
BEGIN
    UPDATE roles
       SET permissions = permissions & ~60129542144::bigint
     WHERE permissions & 60129542144::bigint <> 0;
    GET DIAGNOSTICS stripped = ROW_COUNT;
    RAISE NOTICE '000211 strip: % role(s) held stored any-rank bits', stripped;
END $$;

-- 2. Backfill Move any rank, skipping the roles that held Move when a rollback's down
-- ran. A table an older down left has no held_move column: then skip every role it
-- lists, as that down's up did, rather than fail on the column.
DO $$
DECLARE
    migration_schema TEXT := current_schema();
    backfilled       BIGINT;
BEGIN
    IF to_regclass(format('%I.any_rank_rollback_state', migration_schema)) IS NULL THEN
        UPDATE roles
           SET permissions = permissions | 34359738368::bigint
         WHERE permissions & 1048576::bigint <> 0;
    ELSIF NOT EXISTS (SELECT 1 FROM information_schema.columns
                       WHERE table_schema = migration_schema
                         AND table_name = 'any_rank_rollback_state'
                         AND column_name = 'held_move') THEN
        EXECUTE format($q$UPDATE roles r
               SET permissions = r.permissions | 34359738368::bigint
             WHERE r.permissions & 1048576::bigint <> 0
               AND NOT EXISTS (SELECT 1 FROM %1$I.any_rank_rollback_state s
                                WHERE s.kind = 'role' AND s.parent_id = r.id)$q$, migration_schema);
    ELSE
        EXECUTE format($q$UPDATE roles r
               SET permissions = r.permissions | 34359738368::bigint
             WHERE r.permissions & 1048576::bigint <> 0
               AND NOT EXISTS (SELECT 1 FROM %1$I.any_rank_rollback_state s
                                WHERE s.kind = 'role' AND s.parent_id = r.id AND s.held_move)$q$, migration_schema);
    END IF;
    GET DIAGNOSTICS backfilled = ROW_COUNT;
    RAISE NOTICE '000211 backfill: % role(s) gained Move any rank', backfilled;
END $$;

-- 3. Widen the four catalog CHECKs (names as 000209 created them).
-- The rows already satisfy the wider catalog (it only adds S), under the lock held.
-- Each DROP is re-added under the same name in the same ALTER and transaction.
ALTER TABLE channel_permission_overrides
-- squawk-ignore ban-drop-constraint
    DROP CONSTRAINT channel_permission_overrides_allow_catalog,
-- squawk-ignore ban-drop-constraint
    DROP CONSTRAINT channel_permission_overrides_deny_catalog,
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT channel_permission_overrides_allow_catalog
        CHECK ((allow & ~(61698211336::bigint | 4611686018427387904::bigint)) = 0),
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT channel_permission_overrides_deny_catalog
        CHECK ((deny  & ~(61698211336::bigint | 4611686018427387904::bigint)) = 0);

ALTER TABLE category_permission_overrides
-- squawk-ignore ban-drop-constraint
    DROP CONSTRAINT category_permission_overrides_allow_catalog,
-- squawk-ignore ban-drop-constraint
    DROP CONSTRAINT category_permission_overrides_deny_catalog,
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT category_permission_overrides_allow_catalog
        CHECK ((allow & ~61698211336::bigint) = 0),
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT category_permission_overrides_deny_catalog
        CHECK ((deny  & ~61698211336::bigint) = 0);

-- 4. Parent rule on the live value, and no sub-bit in any deny. Steps 1 and 2 left
-- every role inside the rule, and no override row holds S, so validation cannot fail.
ALTER TABLE roles
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT roles_permissions_any_rank_parent
        CHECK ((permissions & 8589934592::bigint = 0 OR permissions & 262144::bigint <> 0)
           AND (permissions & 17179869184::bigint = 0 OR permissions & 524288::bigint <> 0)
           AND (permissions & 34359738368::bigint = 0 OR permissions & 1048576::bigint <> 0));

ALTER TABLE channel_permission_overrides
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT channel_permission_overrides_allow_any_rank_parent
        CHECK ((allow & 8589934592::bigint = 0 OR allow & 262144::bigint <> 0)
           AND (allow & 17179869184::bigint = 0 OR allow & 524288::bigint <> 0)
           AND (allow & 34359738368::bigint = 0 OR allow & 1048576::bigint <> 0)),
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT channel_permission_overrides_deny_no_any_rank
        CHECK ((deny & 60129542144::bigint) = 0);

ALTER TABLE category_permission_overrides
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT category_permission_overrides_allow_any_rank_parent
        CHECK ((allow & 8589934592::bigint = 0 OR allow & 262144::bigint <> 0)
           AND (allow & 17179869184::bigint = 0 OR allow & 524288::bigint <> 0)
           AND (allow & 34359738368::bigint = 0 OR allow & 1048576::bigint <> 0)),
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT category_permission_overrides_deny_no_any_rank
        CHECK ((deny & 60129542144::bigint) = 0);

-- 5. Inactive flags: S bits whose base permission is off in that row. Every row starts at 0.
ALTER TABLE roles
    ADD COLUMN inactive_any_rank BIGINT NOT NULL DEFAULT 0;
ALTER TABLE channel_permission_overrides
    ADD COLUMN inactive_any_rank BIGINT NOT NULL DEFAULT 0;
ALTER TABLE category_permission_overrides
    ADD COLUMN inactive_any_rank BIGINT NOT NULL DEFAULT 0;

-- 6. Inactive CHECKs. Every inactive value is 0 here, so validation cannot fail.
ALTER TABLE roles
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT roles_inactive_any_rank_subset
        CHECK ((inactive_any_rank & ~60129542144::bigint) = 0),
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT roles_inactive_any_rank_parent_off
        CHECK ((inactive_any_rank & 8589934592::bigint = 0 OR permissions & 262144::bigint = 0)
           AND (inactive_any_rank & 17179869184::bigint = 0 OR permissions & 524288::bigint = 0)
           AND (inactive_any_rank & 34359738368::bigint = 0 OR permissions & 1048576::bigint = 0));

ALTER TABLE channel_permission_overrides
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT channel_permission_overrides_inactive_any_rank_subset
        CHECK ((inactive_any_rank & ~60129542144::bigint) = 0),
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT channel_permission_overrides_inactive_any_rank_parent_off
        CHECK ((inactive_any_rank & 8589934592::bigint = 0 OR allow & 262144::bigint = 0)
           AND (inactive_any_rank & 17179869184::bigint = 0 OR allow & 524288::bigint = 0)
           AND (inactive_any_rank & 34359738368::bigint = 0 OR allow & 1048576::bigint = 0));

ALTER TABLE category_permission_overrides
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT category_permission_overrides_inactive_any_rank_subset
        CHECK ((inactive_any_rank & ~60129542144::bigint) = 0),
-- squawk-ignore constraint-missing-not-valid
    ADD CONSTRAINT category_permission_overrides_inactive_any_rank_parent_off
        CHECK ((inactive_any_rank & 8589934592::bigint = 0 OR allow & 262144::bigint = 0)
           AND (inactive_any_rank & 17179869184::bigint = 0 OR allow & 524288::bigint = 0)
           AND (inactive_any_rank & 34359738368::bigint = 0 OR allow & 1048576::bigint = 0));

-- 7. Re-upgrade after a rollback: put back every flag the down saved, split by the
-- row's CURRENT base bits (live where the base permission is on, inactive where it
-- is off). Override rows match by the saved row id, so a row deleted while rolled
-- back, or deleted and recreated under the same target (sync enable deletes the
-- channel's rows and inserts copies under new ids), has no match and is skipped. A
-- channel row is masked by the channel's current type (a non-voice channel gets 0).
-- A synced channel restores no saved row of its own: after the category restore,
-- every row of a channel with sync_permissions = TRUE takes S from its category's
-- row for the same (target_type, target_id), as the sync copy does, and a row with
-- no category counterpart keeps 0.
-- Both channel UPDATEs skip a legacy bit-62 row (bit 62 in allow or deny) and leave
-- it for #452's audited cleanup runner: 000209's NOT VALID *_no_admin CHECKs refuse
-- every new version of such a row, even one that changes nothing. No such row can
-- hold a saved flag, and a synced child skipped this way keeps fewer flags than its
-- category (the fail-closed direction) until the runner strips it and the next
-- category write re-copies. The role and channel UPDATEs also skip a row whose
-- (live, inactive_any_rank) would not change, by repeating the SET expressions; a
-- category row with a saved flag always changes.
--   on col : (((col >> 18) & 7) << 33), the sub-bits whose base permission is on
--   voice  : CASE WHEN ch.type = 'voice' THEN 60129542144 ELSE 0 END
--   cat S  : (c.allow | c.inactive_any_rank) & 60129542144
DO $$
DECLARE
    migration_schema TEXT := current_schema();
    role_rows        BIGINT;
    channel_rows     BIGINT;
    category_rows    BIGINT;
    synced_rows      BIGINT;
BEGIN
    IF to_regclass(format('%I.any_rank_rollback_state', migration_schema)) IS NOT NULL THEN
        EXECUTE format($q$UPDATE roles r
               SET permissions       = r.permissions | (s.merged_any_rank & (((r.permissions >> 18) & 7::bigint) << 33)),
                   inactive_any_rank = s.merged_any_rank & ~(((r.permissions >> 18) & 7::bigint) << 33)
              FROM %1$I.any_rank_rollback_state s
             WHERE s.kind = 'role' AND s.parent_id = r.id
               AND (r.permissions | (s.merged_any_rank & (((r.permissions >> 18) & 7::bigint) << 33)),
                    s.merged_any_rank & ~(((r.permissions >> 18) & 7::bigint) << 33))
                   IS DISTINCT FROM (r.permissions, r.inactive_any_rank)$q$, migration_schema);
        GET DIAGNOSTICS role_rows = ROW_COUNT;

        EXECUTE format($q$UPDATE channel_permission_overrides o
               SET allow             = o.allow | (s.merged_any_rank & (((o.allow >> 18) & 7::bigint) << 33)
                                                  & (CASE WHEN ch.type = 'voice' THEN 60129542144::bigint ELSE 0::bigint END)),
                   inactive_any_rank = s.merged_any_rank & ~(((o.allow >> 18) & 7::bigint) << 33)
                                                  & (CASE WHEN ch.type = 'voice' THEN 60129542144::bigint ELSE 0::bigint END)
              FROM %1$I.any_rank_rollback_state s
              JOIN channels ch ON ch.id = s.parent_id
             WHERE s.kind = 'channel' AND s.row_id = o.id AND NOT ch.sync_permissions
               AND (o.allow | o.deny) & 4611686018427387904::bigint = 0
               AND (o.allow | (s.merged_any_rank & (((o.allow >> 18) & 7::bigint) << 33)
                               & (CASE WHEN ch.type = 'voice' THEN 60129542144::bigint ELSE 0::bigint END)),
                    s.merged_any_rank & ~(((o.allow >> 18) & 7::bigint) << 33)
                               & (CASE WHEN ch.type = 'voice' THEN 60129542144::bigint ELSE 0::bigint END))
                   IS DISTINCT FROM (o.allow, o.inactive_any_rank)$q$, migration_schema);
        GET DIAGNOSTICS channel_rows = ROW_COUNT;

        EXECUTE format($q$UPDATE category_permission_overrides o
               SET allow             = o.allow | (s.merged_any_rank & (((o.allow >> 18) & 7::bigint) << 33)),
                   inactive_any_rank = s.merged_any_rank & ~(((o.allow >> 18) & 7::bigint) << 33)
              FROM %1$I.any_rank_rollback_state s
             WHERE s.kind = 'category' AND s.row_id = o.id$q$, migration_schema);
        GET DIAGNOSTICS category_rows = ROW_COUNT;

        -- The sync copy, after the category restore: the child's own base bits decide
        -- live or inactive. No saved table is read here.
        UPDATE channel_permission_overrides o
           SET allow             = o.allow | (((c.allow | c.inactive_any_rank) & 60129542144::bigint)
                                              & (((o.allow >> 18) & 7::bigint) << 33)
                                              & (CASE WHEN ch.type = 'voice' THEN 60129542144::bigint ELSE 0::bigint END)),
               inactive_any_rank = ((c.allow | c.inactive_any_rank) & 60129542144::bigint)
                                   & ~(((o.allow >> 18) & 7::bigint) << 33)
                                   & (CASE WHEN ch.type = 'voice' THEN 60129542144::bigint ELSE 0::bigint END)
          FROM channels ch
          JOIN category_permission_overrides c ON c.category_id = ch.group_id
         WHERE ch.id = o.channel_id
           AND ch.sync_permissions
           AND c.target_type = o.target_type
           AND c.target_id = o.target_id
           AND (o.allow | o.deny) & 4611686018427387904::bigint = 0
           AND (o.allow | (((c.allow | c.inactive_any_rank) & 60129542144::bigint)
                           & (((o.allow >> 18) & 7::bigint) << 33)
                           & (CASE WHEN ch.type = 'voice' THEN 60129542144::bigint ELSE 0::bigint END)),
                ((c.allow | c.inactive_any_rank) & 60129542144::bigint)
                & ~(((o.allow >> 18) & 7::bigint) << 33)
                & (CASE WHEN ch.type = 'voice' THEN 60129542144::bigint ELSE 0::bigint END))
               IS DISTINCT FROM (o.allow, o.inactive_any_rank);
        GET DIAGNOSTICS synced_rows = ROW_COUNT;

        EXECUTE format('DROP TABLE %I.any_rank_rollback_state', migration_schema);

        RAISE NOTICE '000211 restore: % role(s), % channel override row(s), % category override row(s), % synced copy row(s)',
            role_rows, channel_rows, category_rows, synced_rows;
    END IF;
END $$;
