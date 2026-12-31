SET LOCAL lock_timeout = '3s';

-- file_id has no foreign key here or in the reclaim state. A server, channel,
-- conversation or account delete removes media_files rows, but the object still
-- has to be found and removed afterwards. The guards below check the live row.
CREATE TABLE erasure_media_generation_registry (
    generation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    file_id UUID NOT NULL,
    artifact_kind TEXT NOT NULL CHECK (artifact_kind IN ('original', 'derivative', 'multipart_part')),
    derivative_type TEXT,
    storage_backend TEXT NOT NULL CHECK (length(storage_backend) > 0),
    storage_namespace TEXT NOT NULL CHECK (length(storage_namespace) > 0),
    storage_key TEXT NOT NULL CHECK (length(storage_key) > 0),
    immutable_generation TEXT NOT NULL CHECK (length(immutable_generation) > 0),
    upload_id TEXT,
    finalized_at TIMESTAMPTZ,
    completion_revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT erasure_media_generation_registry_shape CHECK (
        (artifact_kind = 'original' AND derivative_type IS NULL)
        OR (artifact_kind = 'derivative' AND derivative_type IS NOT NULL AND length(derivative_type) > 0)
        OR (artifact_kind = 'multipart_part' AND upload_id IS NOT NULL AND length(upload_id) > 0)
    ),
    CONSTRAINT erasure_media_generation_registry_identity UNIQUE
        (storage_backend, storage_namespace, storage_key, immutable_generation),
    CONSTRAINT erasure_media_generation_registry_file_generation UNIQUE
        (file_id, immutable_generation)
);

CREATE TABLE erasure_media_reclaim_states (
    file_id UUID PRIMARY KEY,
    operation_id UUID NOT NULL REFERENCES erasure_history_operations(operation_id) ON DELETE RESTRICT,
    event_id UUID NOT NULL REFERENCES erasure_history_mutations(event_id) ON DELETE RESTRICT,
    staged_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX erasure_media_reclaim_states_operation_idx
    ON erasure_media_reclaim_states(operation_id);

CREATE TABLE erasure_media_reclaim_obligations (
    obligation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    operation_id UUID NOT NULL REFERENCES erasure_history_operations(operation_id) ON DELETE RESTRICT,
    generation_id UUID NOT NULL REFERENCES erasure_media_generation_registry(generation_id) ON DELETE RESTRICT,
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'leased', 'deleting', 'retry', 'deleted')),
    lease_owner UUID,
    lease_token BIGINT NOT NULL DEFAULT 0 CHECK (lease_token >= 0),
    lease_until TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    last_failure_class TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    completed_at TIMESTAMPTZ,
    CONSTRAINT erasure_media_reclaim_obligation_lease CHECK ((lease_owner IS NULL AND lease_until IS NULL) OR (lease_owner IS NOT NULL AND lease_until IS NOT NULL)),
    CONSTRAINT erasure_media_reclaim_obligation_once UNIQUE (operation_id, generation_id)
);
CREATE INDEX erasure_media_reclaim_obligations_due_idx
    ON erasure_media_reclaim_obligations(next_attempt_at, obligation_id)
    WHERE state IN ('pending', 'retry');
CREATE INDEX erasure_media_reclaim_obligations_expired_idx
    ON erasure_media_reclaim_obligations(lease_until, obligation_id)
    WHERE state IN ('leased', 'deleting');

CREATE FUNCTION erasure_media_reclaim_deny_link() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    PERFORM 1 FROM media_files WHERE id = NEW.file_id FOR KEY SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'attachment file is unavailable' USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM erasure_media_reclaim_states WHERE file_id = NEW.file_id) THEN
        RAISE EXCEPTION 'attachment generation is unavailable for new links' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
-- A single statement can insert the file in a sibling data-modifying CTE.
-- Check after the statement's writes are visible, still in the linking
-- transaction and under the same file-row lock used by last-link staging.
CREATE TRIGGER erasure_media_reclaim_deny_channel_link AFTER INSERT OR UPDATE OF file_id ON message_attachments FOR EACH ROW EXECUTE FUNCTION erasure_media_reclaim_deny_link();
CREATE TRIGGER erasure_media_reclaim_deny_dm_link AFTER INSERT OR UPDATE OF file_id ON dm_message_attachments FOR EACH ROW EXECUTE FUNCTION erasure_media_reclaim_deny_link();

CREATE FUNCTION erasure_media_reclaim_guard_generation() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    -- A writer that updates a row must lock its media_files row first, as
    -- StageLastLink does. An UPDATE has already locked the registry row here.
    PERFORM 1 FROM media_files WHERE id = NEW.file_id FOR KEY SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'attachment file is unavailable' USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM erasure_media_reclaim_states WHERE file_id = NEW.file_id)
        OR (TG_OP = 'UPDATE' AND EXISTS (SELECT 1 FROM erasure_media_reclaim_states WHERE file_id = OLD.file_id)) THEN
        RAISE EXCEPTION 'attachment generation is unavailable for registration' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER erasure_media_reclaim_guard_generation_write BEFORE INSERT OR UPDATE OF file_id, artifact_kind, derivative_type, storage_backend, storage_namespace, storage_key, immutable_generation, upload_id, finalized_at ON erasure_media_generation_registry FOR EACH ROW EXECUTE FUNCTION erasure_media_reclaim_guard_generation();

CREATE FUNCTION erasure_media_reclaim_guard_file_identity() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM erasure_media_reclaim_states WHERE file_id = NEW.id)
        AND (NEW.storage_key IS DISTINCT FROM OLD.storage_key OR NEW.storage_backend IS DISTINCT FROM OLD.storage_backend) THEN
        RAISE EXCEPTION 'staged attachment identity cannot change' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER erasure_media_reclaim_guard_file_identity_write BEFORE UPDATE OF storage_key, storage_backend ON media_files FOR EACH ROW EXECUTE FUNCTION erasure_media_reclaim_guard_file_identity();

CREATE FUNCTION erasure_media_reclaim_hold_fence() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    target_id UUID;
BEGIN
    -- A release must work after the target is gone.
    IF NEW.released_at IS NOT NULL THEN
        RETURN NEW;
    END IF;
    -- Lock the operation before its item, in the order the content worker uses.
    PERFORM 1 FROM erasure_history_operations WHERE operation_id = NEW.operation_id FOR KEY SHARE;
    CASE NEW.kind
    WHEN 'channel' THEN
        SELECT id INTO target_id FROM messages WHERE id = NEW.item_id FOR KEY SHARE;
    WHEN 'dm' THEN
        SELECT id INTO target_id FROM dm_messages WHERE id = NEW.item_id FOR KEY SHARE;
    WHEN 'account' THEN
        SELECT id INTO target_id FROM users WHERE id = NEW.item_id FOR KEY SHARE;
    WHEN 'file' THEN
        SELECT id INTO target_id FROM media_files WHERE id = NEW.item_id FOR KEY SHARE;
    WHEN 'derivative' THEN
        SELECT mf.id INTO target_id
        FROM erasure_media_generation_registry g
        JOIN media_files mf ON mf.id = g.file_id
        WHERE g.generation_id = NEW.item_id FOR KEY SHARE OF mf;
    END CASE;
    IF target_id IS NULL THEN
        RAISE EXCEPTION 'hold target is unavailable' USING ERRCODE = '23514';
    END IF;
    IF NEW.kind IN ('file', 'derivative')
        AND EXISTS (SELECT 1 FROM erasure_media_reclaim_states WHERE file_id = target_id) THEN
        RAISE EXCEPTION 'hold arrived after media reclaim staging' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER erasure_media_reclaim_hold_fence_write BEFORE INSERT OR UPDATE OF kind, item_id, released_at ON erasure_history_holds FOR EACH ROW EXECUTE FUNCTION erasure_media_reclaim_hold_fence();

-- 000229 grants the runtime role all four rights by default. No runtime path
-- deletes disposal evidence.
DO $$
DECLARE
    rt text := 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
BEGIN
    EXECUTE format('REVOKE DELETE ON TABLE erasure_media_generation_registry, erasure_media_reclaim_states, erasure_media_reclaim_obligations FROM %I', rt);
END $$;
