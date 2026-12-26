-- Tracking starts empty. No operator setting or application path inserts the
-- sentinel. Activation needs a drained writer pool and a fresh inventory.
SET LOCAL lock_timeout = '3s';

-- Run the existing-row scan after the column DDL in 271 has committed.
ALTER TABLE dm_conversations VALIDATE CONSTRAINT dm_conversations_creator_departure_state_ck;

CREATE TABLE erasure_history_tracking (
    id BOOLEAN PRIMARY KEY CHECK (id),
    generation UUID NOT NULL DEFAULT gen_random_uuid()
);
CREATE TABLE erasure_history_revisions (
    domain_id UUID PRIMARY KEY,
    revision BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0)
);

-- Serialize both directions on the same subject lock, including a legacy
-- binary unaware of the new queue. No legacy worker selects scoped rows.
-- Bind each queue's row shape at trigger creation. A table rename during a
-- migration must not switch a legacy job to the scoped subject_id branch.
CREATE FUNCTION erasure_history_exclude_other_queue() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_ARGV[0] = 'legacy' THEN
        IF NOT EXISTS (SELECT FROM erasure_history_tracking) THEN
            RETURN NEW;
        END IF;
        PERFORM 1 FROM users WHERE id = NEW.user_id FOR UPDATE;
        IF EXISTS (SELECT FROM erasure_history_operations
                   WHERE subject_id = NEW.user_id AND state NOT IN ('expired','cancelled','completed')) THEN
            RAISE EXCEPTION 'scoped erasure already active' USING ERRCODE = '23505';
        END IF;
    ELSIF TG_ARGV[0] = 'scoped' THEN
        PERFORM 1 FROM users WHERE id = NEW.subject_id AND NOT disabled FOR UPDATE;
        IF NOT FOUND OR NOT EXISTS (SELECT FROM erasure_history_tracking)
            OR EXISTS (SELECT FROM account_erasure_jobs WHERE user_id = NEW.subject_id) THEN
            RAISE EXCEPTION 'subject unavailable for scoped erasure' USING ERRCODE = '23505';
        END IF;
    ELSE
        RAISE EXCEPTION 'unknown erasure queue';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER erasure_history_exclusion BEFORE INSERT ON account_erasure_jobs
    FOR EACH ROW EXECUTE FUNCTION erasure_history_exclude_other_queue('legacy');
-- Defer the subject lock until all candidate reads and grant staging finish.
CREATE CONSTRAINT TRIGGER erasure_history_exclusion AFTER INSERT ON erasure_history_operations
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION erasure_history_exclude_other_queue('scoped');

-- Existing user cascades are still required by the legacy path. The scoped
-- worker may NOT use them to implement content or recovery handoffs.
CREATE FUNCTION erasure_history_guard_subject() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT FROM erasure_history_operations WHERE subject_id = OLD.id
               AND state IN ('erasure_in_progress','restricted')) THEN
        RAISE EXCEPTION 'outstanding erasure obligations' USING ERRCODE = '23514';
    END IF;
    RETURN OLD;
END $$;
CREATE TRIGGER erasure_history_guard_subject BEFORE DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION erasure_history_guard_subject();

-- A revision represents either an author, a context, or (for indirect
-- inputs without a local context FK) the conservative shared domain. A
-- collision only invalidates extra reviews. Bump OLD as well as NEW to
-- cover transfers and moves. Never serialize message content into a log.
CREATE FUNCTION erasure_history_change() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    domains UUID[] := '{}';
    affected UUID;
    author UUID;
    room UUID;
BEGIN
    IF TG_OP = 'INSERT' AND TG_TABLE_NAME IN
        ('dm_messages','dm_participants','dm_channel_keys','dm_pending_key_requests','dm_voice_participants') THEN
        IF EXISTS (SELECT FROM dm_conversations WHERE id=NEW.conversation_id AND history_read_only) THEN
            RAISE EXCEPTION 'read-only conversation' USING ERRCODE = '23514';
        END IF;
    END IF;
    IF NOT EXISTS (SELECT FROM erasure_history_tracking) THEN
        RETURN NULL;
    END IF;
    IF TG_NARGS = 0 THEN
        domains := ARRAY['00000000-0000-0000-0000-000000000000'::UUID];
    ELSE
        FOR i IN 0..TG_NARGS-1 LOOP
            IF TG_OP <> 'INSERT' THEN
                EXECUTE format('SELECT ($1).%I', TG_ARGV[i]) INTO affected USING OLD;
                domains := array_append(domains, affected);
            END IF;
            IF TG_OP <> 'DELETE' THEN
                EXECUTE format('SELECT ($1).%I', TG_ARGV[i]) INTO affected USING NEW;
                domains := array_append(domains, affected);
            END IF;
        END LOOP;
    END IF;
    INSERT INTO erasure_history_revisions AS r(domain_id,revision)
      SELECT DISTINCT d, 1 FROM unnest(domains) d WHERE d IS NOT NULL ORDER BY d
      ON CONFLICT (domain_id) DO UPDATE SET revision = r.revision + 1;

    -- This check follows revision locking. A writer that lost to admission
    -- must observe the new fence or abort under snapshot isolation.
    IF TG_OP <> 'DELETE' THEN
        CASE TG_TABLE_NAME
          WHEN 'messages','channel_keys','pending_key_requests' THEN
            author := NEW.user_id;
            room := NEW.channel_id;
          WHEN 'dm_messages','dm_channel_keys','dm_pending_key_requests','dm_voice_participants' THEN
            author := NEW.user_id;
            room := NEW.conversation_id;
          WHEN 'media_files' THEN
            author := NEW.uploader_id;
            room := COALESCE(NEW.channel_id, NEW.conversation_id);
          WHEN 'server_members','dm_participants' THEN
            author := NEW.user_id;
          ELSE NULL;
        END CASE;
        IF author IS NOT NULL AND EXISTS (
            SELECT FROM erasure_history_operations WHERE subject_id = author
              AND state IN ('erasure_in_progress','restricted')
        ) THEN
            RAISE EXCEPTION 'subject access revoked' USING ERRCODE = '23514';
        END IF;
        IF room IS NOT NULL AND EXISTS (
            SELECT FROM erasure_history_contexts c
            JOIN erasure_history_operations o USING (operation_id)
            WHERE c.context_id = room AND c.completed_at IS NULL
              AND o.state IN ('erasure_in_progress','restricted')
        ) THEN
            RAISE EXCEPTION 'context revocation pending' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NULL;
END $$;

-- Explicit writer registry. A missing relation or a renamed key is a
-- migration failure, never an argument for considering a review current.
DO $$
DECLARE
    spec TEXT[];
    relation_name TEXT;
    arguments TEXT;
    input TEXT;
BEGIN
    FOREACH input IN ARRAY ARRAY[
        'servers id owner_id','channels id server_id','channel_groups server_id',
        'ownership_transfers server_id from_user_id to_user_id',
        'server_members server_id user_id','server_bans server_id user_id',
        'roles server_id','member_roles server_id user_id','channel_permission_overrides channel_id',
        'category_permission_overrides','channel_keys channel_id user_id',
        'channel_initial_key_distributions channel_id','key_revocations channel_id',
        'pending_key_requests channel_id user_id','channel_read_states channel_id user_id',
        'messages channel_id user_id','dm_conversations id created_by','dm_participants conversation_id user_id',
        'dm_messages conversation_id user_id','dm_message_hidden_ranges conversation_id user_id',
        'dm_read_states conversation_id user_id','dm_voice_participants conversation_id user_id',
        'dm_channel_keys conversation_id user_id','dm_key_revocations conversation_id',
        'dm_pending_key_requests conversation_id user_id','media_files uploader_id channel_id conversation_id',
        'message_attachments','dm_message_attachments','message_reactions','dm_message_reactions',
        'message_purges context_id','message_purges_kept_pins','friendships requester_id addressee_id',
        'user_keys user_id','public_keys user_id','voice_participants channel_id user_id'
    ] LOOP
        spec := string_to_array(input,' ');
        relation_name := spec[1];
        IF EXISTS (
            SELECT FROM unnest(spec[2:]) AS field
            WHERE NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid = relation_name::regclass
                AND attname = field AND atttypid = 'uuid'::regtype AND NOT attisdropped)
        ) THEN
            RAISE EXCEPTION 'unknown erasure revision input on %', relation_name;
        END IF;
        SELECT string_agg(quote_literal(field), ',') INTO arguments FROM unnest(spec[2:]) AS field;
        EXECUTE format('CREATE TRIGGER erasure_history_change AFTER INSERT OR UPDATE OR DELETE ON %I
                        FOR EACH ROW EXECUTE FUNCTION erasure_history_change(%s)', relation_name,arguments);
    END LOOP;
END $$;
