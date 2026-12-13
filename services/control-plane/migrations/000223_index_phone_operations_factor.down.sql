-- Remove only the lookup index added by 223.
DROP INDEX CONCURRENTLY IF EXISTS phone_mfa_operations_factor_idx;
