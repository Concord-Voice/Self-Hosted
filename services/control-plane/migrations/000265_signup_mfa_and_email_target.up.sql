-- 000265_signup_mfa_and_email_target.up.sql
-- Mandatory MFA at sign-up gate (setup_completed_at), Postgres email-MFA
-- state/target, and explicit Terms/Privacy acceptance timestamps (#110).

SET LOCAL lock_timeout = '3s';

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS setup_completed_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS email_mfa_enabled  BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS email_mfa_target_id UUID NULL,
    ADD COLUMN IF NOT EXISTS terms_accepted_at  TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS privacy_accepted_at TIMESTAMPTZ;

-- Pre-existing accounts are exempt from the sign-up MFA gate.
UPDATE users
SET setup_completed_at = COALESCE(created_at, '1970-01-01Z')
WHERE setup_completed_at IS NULL;

ALTER TABLE users
    ADD CONSTRAINT users_email_mfa_target_fkey
        FOREIGN KEY (email_mfa_target_id, id)
        REFERENCES user_backup_emails (id, user_id)
        ON DELETE SET NULL (email_mfa_target_id) NOT VALID;

ALTER TABLE users
    VALIDATE CONSTRAINT users_email_mfa_target_fkey;

ALTER TABLE pending_registrations
    ADD COLUMN IF NOT EXISTS terms_accepted   BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS privacy_accepted BOOLEAN NOT NULL DEFAULT FALSE;
