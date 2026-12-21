-- Migration: independent_email_phone_mfa (down)
-- Purpose: Remove the explicit paired Email + Phone sign-in policy and
-- last-method state.

ALTER TABLE users
    DROP COLUMN IF EXISTS last_login_mfa_method,
    DROP COLUMN IF EXISTS email_phone_revision,
    DROP COLUMN IF EXISTS email_phone_hardened;
