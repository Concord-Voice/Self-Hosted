-- Find recovery proofs when a verified factor is removed.
-- Run alone so PostgreSQL can keep writes available during the build.
CREATE INDEX CONCURRENTLY IF NOT EXISTS mfa_recovery_phone_proofs_factor_idx
    ON mfa_recovery_phone_proofs (factor_id) WHERE factor_id IS NOT NULL;
