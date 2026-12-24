-- 000213 down: stop carrying sanctions across membership gaps.
-- Not guarded, on purpose. Kept rows are moderation state, not evidence or a
-- privacy obligation (contrast 000098). Dropping them returns departed members
-- to pre-000213 behaviour: they rejoin unsanctioned. A guard would refuse after
-- the first kick of a muted member and remove the rollback for good.
-- Dropping a trigger, and dropping an FK with its table, takes ACCESS EXCLUSIVE
-- on that table and on each referenced table. Take them all now, in canonical
-- order, so no lock is upgraded mid-file. Catalog-only, so the hold is brief.
SET LOCAL lock_timeout = '3s';
LOCK TABLE users, servers, dm_conversations, server_members, dm_participants
    IN ACCESS EXCLUSIVE MODE;
DROP TRIGGER IF EXISTS restore_dm_participant_sanctions ON dm_participants;
DROP TRIGGER IF EXISTS retain_dm_participant_sanctions ON dm_participants;
DROP TRIGGER IF EXISTS restore_server_member_sanctions ON server_members;
DROP TRIGGER IF EXISTS retain_server_member_sanctions ON server_members;
DROP FUNCTION IF EXISTS restore_dm_participant_sanctions();
DROP FUNCTION IF EXISTS retain_dm_participant_sanctions();
DROP FUNCTION IF EXISTS restore_server_member_sanctions();
DROP FUNCTION IF EXISTS retain_server_member_sanctions();
DROP TABLE IF EXISTS departed_dm_participant_sanctions;
DROP TABLE IF EXISTS departed_server_member_sanctions;
