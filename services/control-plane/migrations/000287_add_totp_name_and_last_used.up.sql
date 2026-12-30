-- Add user-editable authenticator name and last-used timestamp to user_mfa_totp.
-- Both are metadata-only operations in PostgreSQL 16 (constant DEFAULT, nullable
-- TIMESTAMPTZ). The CHECK constraint is added NOT VALID here and validated in
-- 000288 so the lock window remains minimal.

SET LOCAL lock_timeout = '3s';

ALTER TABLE user_mfa_totp
    ADD COLUMN authenticator_name TEXT NOT NULL DEFAULT 'Authenticator App',
    ADD COLUMN last_used_at TIMESTAMPTZ;

ALTER TABLE user_mfa_totp
    ADD CONSTRAINT user_mfa_totp_authenticator_name_check
    CHECK (
        char_length(btrim(authenticator_name)) BETWEEN 1 AND 64
        AND authenticator_name !~ '[\x00-\x1f\x7f]'
    ) NOT VALID;
