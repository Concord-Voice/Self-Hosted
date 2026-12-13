-- Find consent receipts when a verified factor is removed.
-- Run alone so PostgreSQL can keep writes available during the build.
CREATE INDEX CONCURRENTLY IF NOT EXISTS phone_mfa_consent_events_factor_idx
    ON phone_mfa_consent_events (factor_id) WHERE factor_id IS NOT NULL;
