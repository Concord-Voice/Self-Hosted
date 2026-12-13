-- Find recovery proofs when an expired operation is removed.
-- Run alone so PostgreSQL can keep writes available during the build.
CREATE INDEX CONCURRENTLY IF NOT EXISTS mfa_recovery_phone_proofs_operation_idx
    ON mfa_recovery_phone_proofs (operation_id) WHERE operation_id IS NOT NULL;
