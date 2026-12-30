SET LOCAL lock_timeout = '3s';
CREATE TABLE erasure_history_mutations (
    event_id UUID PRIMARY KEY,
    operation_id UUID NOT NULL REFERENCES erasure_history_operations(operation_id) ON DELETE RESTRICT,
    deployment_id UUID NOT NULL,
    generation UUID NOT NULL,
    kind TEXT NOT NULL,
    revision BIGINT NOT NULL CHECK (revision >= 0),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (deployment_id, generation, revision)
);
CREATE INDEX erasure_history_mutations_operation_revision_idx ON erasure_history_mutations(operation_id, revision, event_id);
COMMENT ON TABLE erasure_history_mutations IS 'Ordered, payload-free local mutation receipts used to reconcile independent recovery evidence.';
COMMENT ON COLUMN erasure_history_mutations.event_id IS 'Stable idempotency identity supplied by the covered writer.';
COMMENT ON COLUMN erasure_history_mutations.deployment_id IS 'Deployment identity required to match the independent journal witness.';
COMMENT ON COLUMN erasure_history_mutations.generation IS 'Writer generation required to reject stale replay records.';
COMMENT ON COLUMN erasure_history_mutations.revision IS 'Journal stream position within the deployment and writer generation.';

-- 000229 grants the runtime role all four rights by default. Recovery evidence is
-- append-only.
DO $$
DECLARE
    rt text := 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
BEGIN
    EXECUTE format('REVOKE UPDATE, DELETE ON TABLE erasure_history_mutations FROM %I', rt);
END $$;
