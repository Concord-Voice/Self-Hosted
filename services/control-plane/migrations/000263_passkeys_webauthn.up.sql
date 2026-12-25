-- 000263_passkeys_webauthn.up.sql
-- Add passkey metadata and WebAuthn backup flags to user_mfa_webauthn (#109, C7).
-- UserVerified is never latched in storage; it is evaluated per live assertion.

SET LOCAL lock_timeout = '3s';

ALTER TABLE user_mfa_webauthn
    ADD COLUMN IF NOT EXISTS is_passkey BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS backup_state BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS credential_algorithm INTEGER;

ALTER TABLE user_mfa_webauthn
    ADD CONSTRAINT user_mfa_webauthn_backup_flags_check
        CHECK (backup_eligible OR NOT backup_state) NOT VALID;

ALTER TABLE user_mfa_webauthn
    VALIDATE CONSTRAINT user_mfa_webauthn_backup_flags_check;
