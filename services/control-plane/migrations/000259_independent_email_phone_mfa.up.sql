-- Migration: independent_email_phone_mfa (up)
-- Purpose: Persist the explicit paired Email + Phone sign-in policy and the
-- last fully completed MFA method without changing legacy recovery_hardened.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS email_phone_hardened BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS email_phone_revision BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_login_mfa_method TEXT;
