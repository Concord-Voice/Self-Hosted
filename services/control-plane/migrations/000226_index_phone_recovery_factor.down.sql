-- Remove only the lookup index added by 226.
DROP INDEX CONCURRENTLY IF EXISTS mfa_recovery_phone_proofs_factor_idx;
