SET LOCAL lock_timeout = '3s';

-- Allow a DM creator to depart without implicitly assigning creator authority.
-- The legacy users FK and its ON DELETE CASCADE behavior remain unchanged in
-- this compatibility migration; coordinated erasure work must clear the live
-- reference before relying on the departed state.

ALTER TABLE dm_conversations
    ALTER COLUMN created_by DROP NOT NULL,
    ADD COLUMN creator_departed BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN history_read_only BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE dm_conversations
    ADD CONSTRAINT dm_conversations_creator_departure_state_ck
        CHECK ((created_by IS NULL) = creator_departed) NOT VALID;

COMMENT ON COLUMN dm_conversations.created_by IS
    'Original creator of the conversation; NULL only after the creator has departed.';
COMMENT ON COLUMN dm_conversations.creator_departed IS
    'Whether the original creator attribution has been cleared by coordinated departure handling.';
COMMENT ON COLUMN dm_conversations.history_read_only IS
    'Whether the conversation retains history but disallows future writes or calls.';


-- Durable account-erasure operation state.
CREATE TABLE erasure_history_operations (
    operation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(), subject_id UUID, family_id UUID, binding BYTEA,
    nonce UUID NOT NULL, action TEXT NOT NULL CHECK (action IN ('keep_eligible', 'purge_authored')),
    review_revision TEXT NOT NULL, scope_revision TEXT NOT NULL, capability_version TEXT NOT NULL, disclosure_version TEXT NOT NULL,
    manifest JSONB, receipt_digest BYTEA NOT NULL CHECK (octet_length(receipt_digest) = 32),
    state TEXT NOT NULL CHECK (state IN ('ready', 'email_confirmation_required', 'erasure_in_progress', 'completed', 'restricted', 'expired', 'cancelled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), expires_at TIMESTAMPTZ NOT NULL, receipt_expires_at TIMESTAMPTZ NOT NULL,
    email_digest BYTEA CHECK (email_digest IS NULL OR octet_length(email_digest) = 32), email_expires_at TIMESTAMPTZ, admitted_at TIMESTAMPTZ,
    resolved_at TIMESTAMPTZ,
    active_done BOOLEAN NOT NULL DEFAULT FALSE, delivery_done BOOLEAN NOT NULL DEFAULT FALSE, storage_done BOOLEAN NOT NULL DEFAULT FALSE,
    CHECK (expires_at > created_at),
    CHECK (state IN ('completed','cancelled','expired') OR
           (subject_id IS NOT NULL AND family_id IS NOT NULL AND binding IS NOT NULL AND manifest IS NOT NULL)),
    CHECK ((admitted_at IS NOT NULL) = (state IN ('erasure_in_progress','restricted','completed'))),
    CHECK ((state = 'completed') = (resolved_at IS NOT NULL)),
    CHECK (state <> 'completed' OR active_done),
    CHECK ((state = 'email_confirmation_required') = (email_digest IS NOT NULL)),
    CHECK ((state = 'email_confirmation_required') = (email_expires_at IS NOT NULL)),
    CHECK (email_expires_at IS NULL OR email_expires_at <= expires_at),
    CONSTRAINT erasure_history_operations_binding_length_ck CHECK (binding IS NULL OR octet_length(binding) = 32)
);
CREATE INDEX erasure_history_candidates_expiry_idx ON erasure_history_operations (expires_at,operation_id)
WHERE state IN ('ready','email_confirmation_required');
CREATE UNIQUE INDEX erasure_history_operations_active_subject_uidx ON erasure_history_operations (subject_id)
WHERE subject_id IS NOT NULL AND state IN ('ready', 'email_confirmation_required', 'erasure_in_progress', 'restricted');
CREATE UNIQUE INDEX erasure_history_operations_subject_nonce_uidx ON erasure_history_operations (subject_id, nonce);
CREATE FUNCTION erasure_history_guard_operation_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    settling BOOLEAN := NEW.state IN ('completed','expired','cancelled');
    accepting BOOLEAN := OLD.state IN ('ready','email_confirmation_required') AND NEW.state = 'erasure_in_progress';
BEGIN
    IF (OLD.operation_id, OLD.nonce, OLD.action, OLD.review_revision, OLD.scope_revision,
        OLD.capability_version, OLD.disclosure_version, OLD.receipt_digest, OLD.created_at, OLD.expires_at)
        IS DISTINCT FROM
       (NEW.operation_id, NEW.nonce, NEW.action, NEW.review_revision, NEW.scope_revision,
        NEW.capability_version, NEW.disclosure_version, NEW.receipt_digest, NEW.created_at, NEW.expires_at) THEN
        RAISE EXCEPTION 'immutable erasure decision';
    END IF;
    IF settling THEN
        IF NEW.subject_id IS NOT NULL OR NEW.family_id IS NOT NULL OR NEW.binding IS NOT NULL
            OR NEW.manifest IS NOT NULL THEN
            RAISE EXCEPTION 'terminal operation must scrub private inventory';
        END IF;
    ELSIF (NEW.subject_id, NEW.family_id, NEW.binding, NEW.manifest) IS DISTINCT FROM
          (OLD.subject_id, OLD.family_id, OLD.binding, OLD.manifest) THEN
        RAISE EXCEPTION 'cannot rebind reviewed inventory';
    END IF;
    IF NOT (accepting OR
        (OLD.state = 'ready' AND NEW.state = 'email_confirmation_required') OR
        (OLD.state IN ('ready','email_confirmation_required') AND NEW.state IN ('expired','cancelled')) OR
        (OLD.state IN ('erasure_in_progress','restricted') AND NEW.state IN ('erasure_in_progress','restricted','completed')) OR
        (OLD.state = 'completed' AND NEW.state = 'completed')) THEN
        RAISE EXCEPTION 'invalid erasure operation transition';
    END IF;
    IF NEW.resolved_at IS DISTINCT FROM OLD.resolved_at OR
        (NOT accepting AND NEW.admitted_at IS DISTINCT FROM OLD.admitted_at) OR
        NEW.receipt_expires_at > OLD.receipt_expires_at THEN
        RAISE EXCEPTION 'cannot renew erasure authority';
    END IF;
    -- An unresolved operation needs operator review before the stall limit.
    -- Only first resolution starts the normal post-completion receipt window.
    -- Never revive an expired receipt or undo an earlier operator cutoff.
    IF accepting THEN
        NEW.receipt_expires_at := NEW.admitted_at + interval '720 hours';
    ELSIF NEW.state = 'completed' AND OLD.state <> 'completed' THEN
        NEW.resolved_at := clock_timestamp();
        IF OLD.receipt_expires_at > NEW.resolved_at
            AND OLD.receipt_expires_at = OLD.admitted_at + interval '720 hours'
            AND NEW.receipt_expires_at = OLD.receipt_expires_at THEN
            NEW.receipt_expires_at := NEW.resolved_at + interval '720 hours';
        END IF;
    END IF;
    IF (OLD.active_done AND NOT NEW.active_done) OR (OLD.delivery_done AND NOT NEW.delivery_done)
        OR (OLD.storage_done AND NOT NEW.storage_done)
        OR (OLD.admitted_at IS NULL AND (NEW.active_done OR NEW.delivery_done OR NEW.storage_done)) THEN
        RAISE EXCEPTION 'invalid erasure progress';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER erasure_history_operations_immutable_trg BEFORE UPDATE ON erasure_history_operations FOR EACH ROW EXECUTE FUNCTION erasure_history_guard_operation_mutation();
CREATE TABLE erasure_history_jobs (
    operation_id UUID PRIMARY KEY REFERENCES erasure_history_operations(operation_id) ON DELETE RESTRICT,
    generation INTEGER NOT NULL, lease_owner UUID, lease_token BIGINT NOT NULL DEFAULT 0, lease_until TIMESTAMPTZ, attempts INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE erasure_history_contexts (
    operation_id UUID NOT NULL REFERENCES erasure_history_operations(operation_id) ON DELETE RESTRICT, kind TEXT NOT NULL, context_id UUID NOT NULL,
    revision TEXT NOT NULL, effect TEXT NOT NULL, epoch BIGINT NOT NULL, completed_at TIMESTAMPTZ, PRIMARY KEY (operation_id, kind, context_id)
);
CREATE INDEX erasure_history_contexts_pending_context_idx ON erasure_history_contexts (context_id) WHERE completed_at IS NULL;
CREATE TABLE erasure_history_outbox (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, operation_id UUID NOT NULL REFERENCES erasure_history_operations(operation_id) ON DELETE RESTRICT,
    event TEXT NOT NULL, event_key TEXT NOT NULL, payload JSONB NOT NULL DEFAULT '{}', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), delivered_at TIMESTAMPTZ,
    UNIQUE (operation_id, event, event_key)
);
CREATE TABLE erasure_history_reader_grants (
    operation_id UUID NOT NULL REFERENCES erasure_history_operations(operation_id) ON DELETE RESTRICT, kind TEXT NOT NULL, item_id UUID NOT NULL, viewer_id UUID NOT NULL,
    PRIMARY KEY (operation_id, kind, item_id, viewer_id)
);
COMMENT ON TABLE erasure_history_operations IS 'Durable account-erasure choices and lifecycle state.';
COMMENT ON TABLE erasure_history_jobs IS 'Leases and retry state for erasure operations.';
COMMENT ON TABLE erasure_history_contexts IS 'Per-context erasure effects and progress.';
COMMENT ON TABLE erasure_history_outbox IS 'Durable event obligations for erasure operations.';
COMMENT ON TABLE erasure_history_reader_grants IS 'Explicit historical reader grants for an erasure operation.';
