-- Migration: add_totp_name_and_last_used (up)
-- Purpose: a user-chosen name and a last-used time for the authenticator app.
--
-- Both columns are metadata-only additions (constant DEFAULT, nullable TIMESTAMPTZ), so no row is
-- rewritten. The name column is new and its default is valid, so no existing row can violate the
-- CHECK. It is NOT VALID, which already covers every new and updated row, and no later migration
-- needs to validate it.
SET LOCAL lock_timeout = '3s';

ALTER TABLE user_mfa_totp
    ADD COLUMN authenticator_name TEXT NOT NULL DEFAULT 'Authenticator App',
    ADD COLUMN last_used_at TIMESTAMPTZ,
    ADD CONSTRAINT user_mfa_totp_authenticator_name_check CHECK (
        char_length(authenticator_name) <= 64
        AND char_length(btrim(authenticator_name)) >= 1
        AND authenticator_name !~ '[\x00-\x1f\x7f]'
    ) NOT VALID;
