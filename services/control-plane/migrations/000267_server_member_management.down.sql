-- Suspend collection and drain receipts before rollback. Refuse a rollback
-- that would lose observations or an in-flight confirmation.
SET LOCAL lock_timeout = '3s';
LOCK TABLE member_prune_targets, member_prune_previews,
    member_activity_coverage, server_member_activity IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM member_prune_targets)
        OR EXISTS (SELECT 1 FROM member_prune_previews)
        OR EXISTS (SELECT 1 FROM member_activity_coverage)
        OR EXISTS (SELECT 1 FROM server_member_activity) THEN
        RAISE EXCEPTION 'cannot roll back 000267 while activity or prune data exists'
            USING ERRCODE = 'restrict_violation';
    END IF;
END $$;

DROP TABLE IF EXISTS member_prune_targets;
DROP TABLE IF EXISTS member_prune_previews;
DROP TABLE IF EXISTS member_activity_coverage;
DROP TABLE IF EXISTS server_member_activity;
