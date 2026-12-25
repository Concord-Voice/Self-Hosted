-- 000261_signup_mfa_and_email_target.down.sql

SET LOCAL lock_timeout = '3s';

ALTER TABLE pending_registrations
    DROP COLUMN IF EXISTS privacy_accepted,
    DROP COLUMN IF EXISTS terms_accepted;

ALTER TABLE users
    DROP CONSTRAINT IF EXISTS users_email_mfa_target_fkey,
    DROP COLUMN IF EXISTS privacy_accepted_at,
    DROP COLUMN IF EXISTS terms_accepted_at,
    DROP COLUMN IF EXISTS email_mfa_target_id,
    DROP COLUMN IF EXISTS email_mfa_enabled,
    DROP COLUMN IF EXISTS setup_completed_at;
