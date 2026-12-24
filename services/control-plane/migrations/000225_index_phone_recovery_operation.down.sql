-- Remove only the lookup index added by 225.
DROP INDEX CONCURRENTLY IF EXISTS mfa_recovery_phone_proofs_operation_idx;
