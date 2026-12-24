-- Remove only the lookup index added by 224.
DROP INDEX CONCURRENTLY IF EXISTS phone_mfa_consent_events_factor_idx;
