-- Server mute, server deafen and a running timeout survive leaving and
-- rejoining (fix for 000054 and 000080).
--
-- 000054 says server_members.server_muted / server_deafened (and the
-- dm_participants pair) persist until a moderator (servers) or group admin (DMs)
-- removes them. 000080's server_members.timed_out_until bars a member from
-- sending messages and joining voice until it passes. All of them lived only on
-- the membership row: kick, self-leave, ban, group-DM removal or leave, and DM
-- block reconciliation delete that row, and invite join, direct add and
-- group-DM re-add insert a fresh one with both flags false and no timeout.
-- Group DMs have no timeout.
--
-- Like 000146's reject_blocked_dm_participant, these triggers are the backstop
-- for every writer that takes the removal lock below, including processes
-- still running a pre-000213 binary. Restore reads the kept row only after its
-- parent-lock wait. Its FOR KEY SHARE on servers waits only for FOR UPDATE. In
-- a group DM, the block guard's FOR NO KEY UPDATE on the conversation waits
-- for FOR NO KEY UPDATE or stronger. So a writer that deletes a membership
-- row, direct SQL included, must first lock the servers row FOR UPDATE, or the
-- dm_conversations row FOR NO KEY UPDATE. Without that lock, a rejoin at the
-- same moment reads before the removal commits, waits on the deleted row, and
-- lands with no sanction beside the kept row. Every removal path takes the
-- lock. The restoring insert must run at READ COMMITTED.
--
-- AFTER DELETE keeps a set flag or a running timeout. BEFORE INSERT applies it
-- and deletes it. The triggers act only on a running timeout: retain
-- stores timed_out_until only when it is later than now(), and restore applies
-- a kept timeout only when it is still later than now(), keeping the later of
-- the kept and the new value. now() is the transaction start, so retain's test
-- and the stored value always agree.
-- The hourly cleanup (members.SweepLapsedKeptTimeouts) deletes a kept row whose
-- only content is a timeout that has passed, and sets a passed timeout to NULL
-- on a row that still holds a flag. It locks only kept rows, SKIP LOCKED, so it
-- never waits in the lock order below.
--
-- The live row always wins. Direct SQL, or a writer with triggers off (a
-- data-only restore, or session_replication_role = replica), can leave a kept
-- row beside a live row. When that live row is deleted with a set flag or a
-- running timeout, retain overwrites the kept row. When it has neither, retain
-- deletes the kept row and inserts nothing, because the CHECKs refuse a row
-- that keeps nothing. So a sanction cleared on the live row stays cleared.
-- Retain therefore runs for every deleted row and has no WHEN clause: a WHEN
-- clause cannot read the kept table. On a server delete it runs once per
-- member and returns after one primary-key read of servers. server_members
-- already fires one RI trigger per deleted row, for member_roles.
--
-- Cascades keep nothing. The retirement sweeper, server delete and account
-- erasure delete the parent first, so the cascade reaches a membership row
-- whose parent is already gone. Retain checks that first, for every row, and
-- returns. An insert would fail this table's own FK and abort the delete. The
-- unflagged delete would do no harm, because the parent's own cascade removes
-- the same kept rows, but it would cost one kept-table lookup per row. The
-- check must stay a plain read: a locking read would lock a surviving member's
-- users row inside owner erasure. DeleteGroup and the DM block reconciler's
-- empty-conversation delete remove participants first: retain keeps their
-- flags, and the conversation delete in the same transaction cascades those
-- rows away. Kept rows leave with their parents through ON DELETE CASCADE.
--
-- Locks. Every explicit removal holds the users row, and the servers row FOR
-- UPDATE or the dm_conversations row FOR NO KEY UPDATE, before its DELETE.
-- So the FK checks of a flagged row's kept
-- row take no new lock. An unflagged row's kept-row delete takes only that
-- row's lock, because a delete runs no FK check against its parents. Either
-- way the kept row is locked after its parents. A new writer that deletes a
-- membership row must hold the same locks first, flagged or not. Restore takes
-- the FOR KEY SHARE locks that the new row's own FKs take, users first, BEFORE
-- it deletes the kept row. So the kept row is always locked after its parents,
-- the same order as a parent delete's cascade. Restore never raises on a
-- missing parent: the membership row's own FK error stays the signal
-- (AddMember maps server_members_server_id_fkey to errServerGone).

SET LOCAL lock_timeout = '3s';

-- The FKs and triggers below take SHARE ROW EXCLUSIVE on these tables until
-- COMMIT. Take them all now, users first, then the domain parents.
LOCK TABLE users, servers, dm_conversations, server_members, dm_participants
    IN SHARE ROW EXCLUSIVE MODE;

CREATE TABLE departed_server_member_sanctions (
    user_id         UUID        NOT NULL,
    server_id       UUID        NOT NULL,
    server_muted    BOOLEAN     NOT NULL,
    server_deafened BOOLEAN     NOT NULL,
    timed_out_until TIMESTAMPTZ,
    CONSTRAINT departed_server_member_sanctions_pkey PRIMARY KEY (server_id, user_id),
    CONSTRAINT departed_server_member_sanctions_set
        CHECK (server_muted OR server_deafened OR timed_out_until IS NOT NULL),
    CONSTRAINT departed_server_member_sanctions_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT departed_server_member_sanctions_server_id_fkey
        FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX idx_departed_server_member_sanctions_user
    ON departed_server_member_sanctions (user_id);

CREATE TABLE departed_dm_participant_sanctions (
    user_id         UUID        NOT NULL,
    conversation_id UUID        NOT NULL,
    server_muted    BOOLEAN     NOT NULL,
    server_deafened BOOLEAN     NOT NULL,
    CONSTRAINT departed_dm_participant_sanctions_pkey PRIMARY KEY (conversation_id, user_id),
    CONSTRAINT departed_dm_participant_sanctions_set CHECK (server_muted OR server_deafened),
    CONSTRAINT departed_dm_participant_sanctions_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT departed_dm_participant_sanctions_conversation_id_fkey
        FOREIGN KEY (conversation_id) REFERENCES dm_conversations(id) ON DELETE CASCADE
);
CREATE INDEX idx_departed_dm_participant_sanctions_user
    ON departed_dm_participant_sanctions (user_id);

CREATE FUNCTION retain_server_member_sanctions() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    -- Cascade from a server delete or account erasure: a parent is already gone.
    IF NOT EXISTS (SELECT 1 FROM servers WHERE id = OLD.server_id)
       OR NOT EXISTS (SELECT 1 FROM users WHERE id = OLD.user_id) THEN
        RETURN NULL;
    END IF;
    -- The live row wins over a kept row left from an earlier departure. With
    -- nothing to keep, drop that kept row. The CHECK refuses an empty one.
    IF (OLD.server_muted OR OLD.server_deafened OR OLD.timed_out_until > now()) IS NOT TRUE THEN
        DELETE FROM departed_server_member_sanctions
        WHERE server_id = OLD.server_id AND user_id = OLD.user_id;
        RETURN NULL;
    END IF;
    INSERT INTO departed_server_member_sanctions
        (user_id, server_id, server_muted, server_deafened, timed_out_until)
    VALUES (OLD.user_id, OLD.server_id, OLD.server_muted, OLD.server_deafened,
            CASE WHEN OLD.timed_out_until > now() THEN OLD.timed_out_until END)
    ON CONFLICT (server_id, user_id) DO UPDATE
        SET server_muted = EXCLUDED.server_muted,
            server_deafened = EXCLUDED.server_deafened,
            timed_out_until = EXCLUDED.timed_out_until;
    RETURN NULL;
END;
$$;

CREATE FUNCTION restore_server_member_sanctions() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    kept_muted    BOOLEAN;
    kept_deafened BOOLEAN;
    kept_timeout  TIMESTAMPTZ;
BEGIN
    PERFORM 1 FROM users WHERE id = NEW.user_id FOR KEY SHARE;
    PERFORM 1 FROM servers WHERE id = NEW.server_id FOR KEY SHARE;
    DELETE FROM departed_server_member_sanctions
    WHERE server_id = NEW.server_id AND user_id = NEW.user_id
    RETURNING server_muted, server_deafened, timed_out_until
        INTO kept_muted, kept_deafened, kept_timeout;
    IF FOUND THEN
        NEW.server_muted := NEW.server_muted OR kept_muted;
        NEW.server_deafened := NEW.server_deafened OR kept_deafened;
        -- A timeout that ran out while the member was away is dropped.
        IF kept_timeout > now() THEN
            NEW.timed_out_until := GREATEST(NEW.timed_out_until, kept_timeout);
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

-- No WHEN clause: an unflagged delete must reach the kept table, and a WHEN
-- clause cannot read it.
CREATE TRIGGER retain_server_member_sanctions
    AFTER DELETE ON server_members
    FOR EACH ROW EXECUTE FUNCTION retain_server_member_sanctions();

CREATE TRIGGER restore_server_member_sanctions
    BEFORE INSERT ON server_members
    FOR EACH ROW EXECUTE FUNCTION restore_server_member_sanctions();

CREATE FUNCTION retain_dm_participant_sanctions() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    -- Cascade from a conversation delete or account erasure: a parent is already gone.
    IF NOT EXISTS (SELECT 1 FROM dm_conversations WHERE id = OLD.conversation_id)
       OR NOT EXISTS (SELECT 1 FROM users WHERE id = OLD.user_id) THEN
        RETURN NULL;
    END IF;
    -- The live row wins over a kept row left from an earlier departure. With
    -- nothing to keep, drop that kept row. The CHECK refuses an empty one.
    IF (OLD.server_muted OR OLD.server_deafened) IS NOT TRUE THEN
        DELETE FROM departed_dm_participant_sanctions
        WHERE conversation_id = OLD.conversation_id AND user_id = OLD.user_id;
        RETURN NULL;
    END IF;
    INSERT INTO departed_dm_participant_sanctions (user_id, conversation_id, server_muted, server_deafened)
    VALUES (OLD.user_id, OLD.conversation_id, OLD.server_muted, OLD.server_deafened)
    ON CONFLICT (conversation_id, user_id) DO UPDATE
        SET server_muted = EXCLUDED.server_muted,
            server_deafened = EXCLUDED.server_deafened;
    RETURN NULL;
END;
$$;

CREATE FUNCTION restore_dm_participant_sanctions() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    kept_muted    BOOLEAN;
    kept_deafened BOOLEAN;
BEGIN
    PERFORM 1 FROM users WHERE id = NEW.user_id FOR KEY SHARE;
    PERFORM 1 FROM dm_conversations WHERE id = NEW.conversation_id FOR KEY SHARE;
    DELETE FROM departed_dm_participant_sanctions
    WHERE conversation_id = NEW.conversation_id AND user_id = NEW.user_id
    RETURNING server_muted, server_deafened INTO kept_muted, kept_deafened;
    IF FOUND THEN
        NEW.server_muted := NEW.server_muted OR kept_muted;
        NEW.server_deafened := NEW.server_deafened OR kept_deafened;
    END IF;
    RETURN NEW;
END;
$$;

-- No WHEN clause, as for server_members.
CREATE TRIGGER retain_dm_participant_sanctions
    AFTER DELETE ON dm_participants
    FOR EACH ROW EXECUTE FUNCTION retain_dm_participant_sanctions();

-- Sorts after 000146's reject_blocked_dm_participant, so the block guard runs
-- first (and has already locked the users rows and the conversation).
CREATE TRIGGER restore_dm_participant_sanctions
    BEFORE INSERT ON dm_participants
    FOR EACH ROW EXECUTE FUNCTION restore_dm_participant_sanctions();

COMMENT ON TABLE departed_server_member_sanctions IS
    'Server mute/deafen and running timeout of a member whose server_members row was removed (leave, kick, ban). Written and consumed by the 000213 triggers. The hourly cleanup removes a timeout once it has passed, and the whole row when it holds nothing else.';
COMMENT ON TABLE departed_dm_participant_sanctions IS
    'Group-DM admin mute/deafen of a participant whose dm_participants row was removed (leave, kick, block reconciliation); written and consumed only by the 000213 triggers.';
