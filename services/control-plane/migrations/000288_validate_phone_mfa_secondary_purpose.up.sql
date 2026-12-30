-- 000288_validate_phone_mfa_secondary_purpose.up.sql
-- Validate the widened phone_mfa_operations_purpose_check constraint in a
-- separate transaction so 000287 releases its ACCESS EXCLUSIVE lock first.

SET LOCAL lock_timeout = '3s';

ALTER TABLE phone_mfa_operations
    VALIDATE CONSTRAINT phone_mfa_operations_purpose_check;
