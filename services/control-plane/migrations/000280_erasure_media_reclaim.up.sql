SET LOCAL lock_timeout = '3s';

CREATE TABLE erasure_media_generation_registry (
    generation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    file_id UUID NOT NULL REFERENCES media_files(id) ON DELETE RESTRICT,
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
CREATE INDEX erasure_media_generation_registry_file_idx
    ON erasure_media_generation_registry(file_id, artifact_kind);

CREATE TABLE erasure_media_reclaim_states (
    file_id UUID PRIMARY KEY REFERENCES media_files(id) ON DELETE RESTRICT,
    operation_id UUID NOT NULL REFERENCES erasure_history_operations(operation_id) ON DELETE RESTRICT,
    event_id UUID NOT NULL REFERENCES erasure_history_mutations(event_id) ON DELETE RESTRICT,
    staged_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    completion_revoked_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX erasure_media_reclaim_states_operation_idx
    ON erasure_media_reclaim_states(operation_id);

CREATE TABLE erasure_media_reclaim_obligations (
    obligation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    operation_id UUID NOT NULL REFERENCES erasure_history_operations(operation_id) ON DELETE RESTRICT,
    generation_id UUID NOT NULL REFERENCES erasure_media_generation_registry(generation_id) ON DELETE RESTRICT,
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'leased', 'deleting', 'retry', 'deleted', 'retained')),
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

CREATE FUNCTION erasure_media_reclaim_deny_link() RETURNS trigger LANGUAGE plpgsql AS $$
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

CREATE FUNCTION erasure_media_reclaim_guard_generation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM 1 FROM media_files WHERE id = NEW.file_id FOR KEY SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'attachment file is unavailable' USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM erasure_media_reclaim_states WHERE file_id = NEW.file_id) THEN
        RAISE EXCEPTION 'attachment generation is unavailable for registration' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER erasure_media_reclaim_guard_generation_write BEFORE INSERT OR UPDATE OF file_id, storage_backend, storage_namespace, storage_key, immutable_generation, upload_id, finalized_at ON erasure_media_generation_registry FOR EACH ROW EXECUTE FUNCTION erasure_media_reclaim_guard_generation();

CREATE FUNCTION erasure_media_reclaim_guard_file_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM erasure_media_reclaim_states WHERE file_id = NEW.id)
        AND (NEW.storage_key IS DISTINCT FROM OLD.storage_key OR NEW.storage_backend IS DISTINCT FROM OLD.storage_backend) THEN
        RAISE EXCEPTION 'staged attachment identity cannot change' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER erasure_media_reclaim_guard_file_identity_write BEFORE UPDATE OF storage_key, storage_backend ON media_files FOR EACH ROW EXECUTE FUNCTION erasure_media_reclaim_guard_file_identity();

CREATE FUNCTION erasure_media_reclaim_hold_fence() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    target_file_id UUID;
BEGIN
    IF NEW.kind = 'file' THEN
        SELECT id INTO target_file_id FROM media_files WHERE id = NEW.item_id FOR KEY SHARE;
    ELSIF NEW.kind = 'derivative' THEN
        SELECT mf.id INTO target_file_id
        FROM erasure_media_generation_registry g
        JOIN media_files mf ON mf.id = g.file_id
        WHERE g.generation_id = NEW.item_id FOR KEY SHARE OF mf;
    ELSE
        RETURN NEW;
    END IF;
    IF target_file_id IS NULL THEN
        RAISE EXCEPTION 'hold target file is unavailable' USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM erasure_media_reclaim_states WHERE file_id = target_file_id) THEN
        RAISE EXCEPTION 'hold arrived after media reclaim staging' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER erasure_media_reclaim_hold_fence_write BEFORE INSERT OR UPDATE OF kind, item_id, released_at ON erasure_history_holds FOR EACH ROW EXECUTE FUNCTION erasure_media_reclaim_hold_fence();
