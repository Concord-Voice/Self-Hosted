-- Migration: independent_email_phone_mfa (down)
-- Check and drop under one lock so a concurrent opt-in cannot be lost.
SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    LOCK TABLE users IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (
        SELECT 1 FROM users
        WHERE email_phone_hardened OR email_phone_revision <> 0
           OR last_login_mfa_method IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'Preserve or migrate email and phone MFA policy, revisions and sign-in preferences before rolling back migration 259'
            USING ERRCODE = 'restrict_violation';
    END IF;

    ALTER TABLE users
        DROP COLUMN last_login_mfa_method,
        DROP COLUMN email_phone_revision,
        DROP COLUMN email_phone_hardened;
END
$$;
