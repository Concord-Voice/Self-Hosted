-- 000259_passkeys_webauthn.down.sql

SET LOCAL lock_timeout = '3s';

ALTER TABLE user_mfa_webauthn
    DROP CONSTRAINT IF EXISTS user_mfa_webauthn_backup_flags_check,
    DROP COLUMN IF EXISTS credential_algorithm,
    DROP COLUMN IF EXISTS backup_state,
    DROP COLUMN IF EXISTS backup_eligible,
    DROP COLUMN IF EXISTS is_passkey;
