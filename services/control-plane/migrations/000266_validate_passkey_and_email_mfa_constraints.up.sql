-- 000266_validate_passkey_and_email_mfa_constraints.up.sql
-- Validate NOT VALID constraints added in 000263 and 000265 in a separate transaction.

SET LOCAL lock_timeout = '3s';

ALTER TABLE user_mfa_webauthn
    VALIDATE CONSTRAINT user_mfa_webauthn_backup_flags_check;

ALTER TABLE users
    VALIDATE CONSTRAINT users_email_mfa_target_fkey;
