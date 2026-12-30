SET LOCAL lock_timeout = '3s';

ALTER TABLE user_mfa_totp
    DROP CONSTRAINT IF EXISTS user_mfa_totp_authenticator_name_check,
    DROP COLUMN IF EXISTS last_used_at,
    DROP COLUMN IF EXISTS authenticator_name;
